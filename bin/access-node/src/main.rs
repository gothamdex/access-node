//! Access node entry point.
//!
//! `run` follows the validators and serves the public API. In the mode
//! `full` it also keeps history in a ClickHouse server; in the mode
//! `gateway` it keeps none and needs no ClickHouse. A binary built without
//! the feature `history` is a gateway only. `register` enters the node in
//! the AccessNodeRegistry on L1, once.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "history")]
use access_api::history::{self, History};
use access_core::replica::{Config, Replica};
use alloy::network::EthereumWallet;
use alloy::providers::ProviderBuilder;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use alloy_primitives::{Address, B256};
use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use gothamdex_verifier::genesis::Genesis;
use gothamdex_verifier::key;
use tracing::info;
#[cfg(feature = "history")]
use tracing::warn;

sol! {
    #[sol(rpc)]
    interface IAccessNodeRegistry {
        function fee() external view returns (uint256);
        function operatorOf(bytes32 pubkey) external view returns (address);
        function register(bytes32 pubkey, string calldata discovery, string calldata meta) external payable;
    }
}

#[derive(Parser, Debug)]
#[command(version, about = "GothamDEX access node")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Follow the validators and serve the public API.
    Run(Box<Run>),
    /// Enter the node in the AccessNodeRegistry on L1. Once: the registry
    /// has no update and no removal.
    Register(Register),
}

/// What the node does beside taking orders and serving market data and
/// proofs.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The API and history in ClickHouse.
    Full,
    /// The API only. Trades, candles and account history are not served.
    Gateway,
}

impl Mode {
    /// The mode a node runs in when it is told none: all this binary can
    /// do.
    const DEFAULT: Self = if cfg!(feature = "history") {
        Self::Full
    } else {
        Self::Gateway
    };
}

#[derive(Args, Debug)]
struct Run {
    /// `full` keeps history in ClickHouse and needs `--clickhouse-url`;
    /// `gateway` keeps none. A binary built without history runs as a
    /// gateway only.
    #[arg(long, value_enum, default_value_t = Mode::DEFAULT)]
    mode: Mode,
    /// Directory of the state.
    #[arg(long)]
    data_dir: PathBuf,
    /// The genesis file of the network.
    #[arg(long)]
    genesis: PathBuf,
    /// URL of the HTTP interface of a validator node. May be given several
    /// times; they are asked in this order.
    #[arg(long = "upstream", required = true)]
    upstreams: Vec<String>,
    /// Address the public API listens on.
    #[arg(long, default_value = "127.0.0.1:8646")]
    listen: SocketAddr,
    /// URL of an Ethereum node. Without it nothing is reported as posted
    /// or final, and no proof is given.
    #[arg(long)]
    l1_rpc: Option<String>,
    /// Milliseconds before asking again for a step no validator has yet.
    #[arg(long, default_value_t = 50)]
    poll_ms: u64,
    /// Milliseconds between two looks at L1.
    #[arg(long, default_value_t = 12_000)]
    l1_poll_ms: u64,
    /// Pages of each state tree's table, 4 KiB each, fixed when the state
    /// is first created.
    #[arg(long, default_value_t = 64_000)]
    tree_buckets: u32,
    /// Messages one address may send in a second.
    #[arg(long, default_value_t = NonZeroU32::new(20).unwrap_or(NonZeroU32::MIN))]
    per_second: NonZeroU32,
    /// Messages one address may send at once.
    #[arg(long, default_value_t = NonZeroU32::new(40).unwrap_or(NonZeroU32::MIN))]
    burst: NonZeroU32,
    /// File with the Ed25519 key the node is registered with: 32 bytes in
    /// hex, readable by the owner only. With it receipts are signed.
    #[arg(long)]
    node_key_file: Option<PathBuf>,
    /// HTTP interface of a ClickHouse server, as `http://127.0.0.1:8123`.
    /// The mode `full` needs it; the mode `gateway` refuses it.
    #[cfg(feature = "history")]
    #[arg(long)]
    clickhouse_url: Option<String>,
    #[cfg(feature = "history")]
    #[arg(long, default_value = "gothamdex")]
    clickhouse_database: String,
    #[cfg(feature = "history")]
    #[arg(long)]
    clickhouse_user: Option<String>,
    /// File with the ClickHouse password, readable by the owner only.
    #[cfg(feature = "history")]
    #[arg(long)]
    clickhouse_password_file: Option<PathBuf>,
}

/// Refuses a mode the node cannot run in as it is built and started. A
/// node that was asked for history and cannot keep it does not start: it
/// would otherwise serve for days with a hole nobody sees.
fn check_mode(args: &Run) -> anyhow::Result<()> {
    #[cfg(feature = "history")]
    match (args.mode, &args.clickhouse_url) {
        (Mode::Full, None) => bail!(
            "the mode full keeps history and needs --clickhouse-url; \
             give --mode gateway to run without history"
        ),
        (Mode::Gateway, Some(_)) => {
            bail!("the mode gateway keeps no history; drop --clickhouse-url or give --mode full")
        }
        _ => {}
    }
    #[cfg(not(feature = "history"))]
    if args.mode == Mode::Full {
        bail!("this binary was built without history and runs as a gateway only");
    }
    Ok(())
}

#[derive(Args, Debug)]
struct Register {
    /// URL of an Ethereum node.
    #[arg(long)]
    l1_rpc: String,
    /// The AccessNodeRegistry contract.
    #[arg(long)]
    registry: Address,
    /// File with the key of the operator, which pays the fee: 32 bytes in
    /// hex, readable by the owner only.
    #[arg(long)]
    l1_key_file: PathBuf,
    /// File with the Ed25519 key of the node.
    #[arg(long)]
    node_key_file: PathBuf,
    /// Domain under which the node publishes its endpoints.
    #[arg(long)]
    discovery: String,
    /// Free text for explorers.
    #[arg(long, default_value = "")]
    meta: String,
}

fn node_key(path: &Path) -> anyhow::Result<SigningKey> {
    Ok(SigningKey::from_bytes(&key::read(path)?.0))
}

/// Reads a secret that is text, from a file others cannot read.
#[cfg(feature = "history")]
fn read_secret(path: &Path) -> anyhow::Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode();
        anyhow::ensure!(
            mode & 0o077 == 0,
            "{} can be read by others; set its mode to 600",
            path.display()
        );
    }
    Ok(std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_owned())
}

async fn run(args: Run) -> anyhow::Result<()> {
    check_mode(&args)?;
    info!(mode = ?args.mode, "mode");
    let genesis = Genesis::read(&args.genesis)?;
    let chain_id = genesis.chain_id;
    let info = genesis.info(false);
    let core = Arc::new(Replica::start(Config {
        data_dir: args.data_dir,
        genesis,
        tree_buckets: args.tree_buckets,
        upstreams: args.upstreams,
        poll: Duration::from_millis(args.poll_ms.max(10)),
        l1_rpc: args.l1_rpc,
        l1_poll: Duration::from_millis(args.l1_poll_ms.max(1_000)),
        capacity: 65_536,
    })?);

    #[cfg(feature = "history")]
    let history = match &args.clickhouse_url {
        Some(url) => {
            let password = args
                .clickhouse_password_file
                .as_deref()
                .map(read_secret)
                .transpose()?;
            let history = History::new(
                url,
                &args.clickhouse_database,
                args.clickhouse_user.clone(),
                password,
            )?;
            // History is beside the way of orders: the node starts without
            // it and the writer keeps trying.
            if let Err(error) = history.prepare().await {
                warn!(%error, "ClickHouse is not ready; history starts once it is");
            }
            tokio::spawn(history::record(Arc::clone(&core), history.clone()));
            Some(history)
        }
        None => None,
    };
    let node_key = args.node_key_file.as_deref().map(node_key).transpose()?;
    let router = access_api::router(
        core,
        access_api::Options {
            info,
            chain_id,
            per_second: args.per_second,
            burst: args.burst,
            node_key,
            #[cfg(feature = "history")]
            history,
        },
    );
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listening on {}", args.listen))?;
    info!(address = %args.listen, "listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

async fn register(args: Register) -> anyhow::Result<()> {
    let pubkey = B256::from(node_key(&args.node_key_file)?.verifying_key().to_bytes());
    let signer = PrivateKeySigner::from_bytes(&key::read(&args.l1_key_file)?)
        .context("the L1 key is not a secp256k1 key")?;
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .connect_http(args.l1_rpc.parse().context("the L1 URL")?);
    let registry = IAccessNodeRegistry::new(args.registry, &provider);
    let holder = registry.operatorOf(pubkey).call().await?;
    if !holder.is_zero() {
        bail!("the node key is already registered, by {holder}");
    }
    let fee = registry.fee().call().await?;
    info!(%pubkey, discovery = args.discovery, %fee, "registering");
    let pending = registry
        .register(pubkey, args.discovery, args.meta)
        .value(fee)
        .send()
        .await?;
    let hash = *pending.tx_hash();
    let receipt = pending.get_receipt().await?;
    if !receipt.status() {
        bail!("the registration reverted in {hash}");
    }
    info!(tx = %hash, "registered");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    info!(
        name = access_core::NAME,
        version = env!("CARGO_PKG_VERSION"),
        "access-node"
    );
    match Cli::parse().command {
        Command::Run(args) => run(*args).await,
        Command::Register(args) => register(args).await,
    }
}
