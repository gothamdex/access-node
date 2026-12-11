//! `escape-cli`: takes an account's funds out through the escape hatch on
//! L1 when the exchange is frozen.
//!
//! It needs an Ethereum node and one of two things: any access node, or the
//! genesis file and any node that still serves batch data (`rebuild`). It
//! does not need the team's website, access nodes or servers, and it does
//! not trust what it is served: every proof is checked against the roots
//! the escape hatch holds before anything is sent.
//!
//! Anyone may send the exit of any account; the money goes to the account's
//! own address. The key this tool is given only pays the gas.

use std::path::PathBuf;

use alloy::network::EthereumWallet;
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::{Address, B256, Bytes};
use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use gothamdex_verifier::key;

use hatch::{IEscapeHatch, Price};
use proofs::Evidence;

mod hatch;
mod proofs;
mod rebuild;
mod steps;

/// Tries a call on L1 and, when a key was given, sends it and waits for
/// it. A call L1 would refuse is never sent. Gives whether it was sent.
macro_rules! deliver {
    ($call:expr, $can_send:expr) => {{
        let call = $call;
        call.call().await.context("L1 would refuse this call")?;
        if $can_send {
            let pending = call.send().await?;
            let hash: alloy_primitives::B256 = *pending.tx_hash();
            println!("Sent: {hash}");
            let receipt = pending.get_receipt().await?;
            if !receipt.status() {
                anyhow::bail!("the call reverted in {hash}");
            }
            true
        } else {
            println!("L1 would take this call. Give --key-file to send it.");
            false
        }
    }};
}
pub(crate) use deliver;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "GothamDEX escape tool: exit to L1 without the team's infrastructure"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug)]
struct Chain {
    /// URL of an Ethereum node.
    #[arg(long)]
    rpc: String,
    /// The EscapeHatch contract.
    #[arg(long)]
    escape_hatch: Address,
}

/// Where the proofs come from.
#[derive(Args, Debug)]
struct Origin {
    /// URL of an access node. May be given several times; they are asked
    /// in this order until one serves a proof that holds.
    #[arg(long = "node")]
    nodes: Vec<String>,
    /// Directory of a state made by `rebuild`, used in place of an access
    /// node. Needs `--genesis`.
    #[arg(long, requires = "genesis")]
    data_dir: Option<PathBuf>,
    /// The genesis file of the network.
    #[arg(long)]
    genesis: Option<PathBuf>,
    /// As given to `rebuild`.
    #[arg(long, default_value_t = 64_000)]
    tree_buckets: u32,
}

/// Where the Vault's deposit events are looked for on L1.
#[derive(Args, Debug)]
struct Logs {
    /// The block the Vault was deployed in, or any block before it.
    #[arg(long, default_value_t = 0)]
    from_block: u64,
    /// Blocks asked for in one request; lower it when the Ethereum node
    /// refuses the range.
    #[arg(long, default_value_t = 50_000)]
    block_range: u64,
}

#[derive(Args, Debug)]
struct Sender {
    /// File with the key that pays the gas: 32 bytes in hex, readable by
    /// the owner only. Without it the call is only tried, not sent.
    #[arg(long)]
    key_file: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Shows how far the exit has come on L1.
    Status {
        #[command(flatten)]
        chain: Chain,
        /// Also says whether this account has exited.
        #[arg(long)]
        account: Option<Address>,
    },
    /// Rebuilds the state on this machine from batch data, checking every
    /// batch against L1. For those who trust no access node.
    Rebuild {
        /// URL of an Ethereum node.
        #[arg(long)]
        rpc: String,
        /// The genesis file of the network.
        #[arg(long)]
        genesis: PathBuf,
        /// Directory the state is kept in. A later run continues there.
        #[arg(long)]
        data_dir: PathBuf,
        /// URL of a node that serves batch data: an access node or a
        /// validator. May be given several times.
        #[arg(long = "source", required = true)]
        sources: Vec<String>,
        /// Pages of the state tree's table, 4 KiB each, fixed when the
        /// state is first created.
        #[arg(long, default_value_t = 64_000)]
        tree_buckets: u32,
    },
    /// Fixes the state exits are paid from: that of the last batch whose
    /// challenge period is over. Needed once, by anyone, after the freeze.
    Begin {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        sender: Sender,
        /// URL of a node that serves batch data: an access node or a
        /// validator. May be given several times. Only the header of the
        /// last final batch is asked for, and it is checked against L1.
        #[arg(long = "source")]
        sources: Vec<String>,
    },
    /// Counts the deposits the exit state had not applied, which go back
    /// to their senders. Run after `begin`, by anyone, until none is left.
    Tally {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        sender: Sender,
        #[command(flatten)]
        logs: Logs,
        /// Deposits counted in one transaction.
        #[arg(long, default_value_t = 100)]
        chunk: u64,
    },
    /// Sets the share each token is paid at and opens the exits. Run once
    /// every deposit is counted, by anyone.
    Seal {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        sender: Sender,
    },
    /// Sends back the deposits of an account that the exit state had not
    /// applied, in full, to the account.
    Refund {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        sender: Sender,
        #[command(flatten)]
        logs: Logs,
        #[arg(long)]
        account: Address,
    },
    /// Pays an account everything the exit state holds for it, to the
    /// account's own address.
    Exit {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        origin: Origin,
        #[command(flatten)]
        sender: Sender,
        #[arg(long)]
        account: Address,
    },
    /// Reads what the LP vault holds, so that accounts with its shares can
    /// be paid. Needed once, by anyone, before such an account exits.
    OpenVault {
        #[command(flatten)]
        chain: Chain,
        #[command(flatten)]
        origin: Origin,
        #[command(flatten)]
        sender: Sender,
    },
}

/// A provider that reads, and sends when a key was given.
fn provider(rpc: &str, sender: Option<&Sender>) -> anyhow::Result<(DynProvider, bool)> {
    let url = rpc.parse().context("the URL of the Ethereum node")?;
    match sender.and_then(|sender| sender.key_file.as_ref()) {
        Some(path) => {
            let signer = PrivateKeySigner::from_bytes(&key::read(path)?)
                .context("the key is not a secp256k1 key")?;
            let provider = ProviderBuilder::new()
                .wallet(EthereumWallet::from(signer))
                .connect_http(url)
                .erased();
            Ok((provider, true))
        }
        None => Ok((ProviderBuilder::new().connect_http(url).erased(), false)),
    }
}

/// The evidence of `account` from the first origin whose proofs hold
/// against the roots on L1.
async fn evidence(
    origin: &Origin,
    account: Address,
    accounts_root: B256,
    prices_root: B256,
) -> anyhow::Result<Evidence> {
    if let (Some(data_dir), Some(genesis)) = (&origin.data_dir, &origin.genesis) {
        let found = proofs::from_state(data_dir, genesis, origin.tree_buckets, account)?;
        found
            .check(account, accounts_root, prices_root)
            .context("the rebuilt state is not the one the exit is paid from; run rebuild again")?;
        return Ok(found);
    }
    if origin.nodes.is_empty() {
        bail!("give an access node with --node, or a rebuilt state with --data-dir and --genesis");
    }
    for node in &origin.nodes {
        let found = match proofs::from_node(node, account).await {
            Ok(found) => found,
            Err(error) => {
                println!("{node}: {error:#}");
                continue;
            }
        };
        match found.check(account, accounts_root, prices_root) {
            Ok(()) => return Ok(found),
            Err(error) => println!("{node}: its proof was refused here: {error:#}"),
        }
    }
    bail!("no access node served a proof that holds against the roots on L1")
}

fn show(found: &Evidence) -> anyhow::Result<()> {
    let account = found.account()?;
    println!("The exit state holds for {}:", account.address);
    for (token, amount) in &account.balances {
        println!("  token {token}: {amount} (smallest units)");
    }
    for position in &account.positions {
        println!(
            "  position in market {}: {} lots, closed at the committed price",
            position.market, position.size
        );
    }
    if account.lp_shares > 0 {
        println!("  shares of the LP vault: {}", account.lp_shares);
    }
    println!("What is paid is this, times the share L1 can pay of each token.");
    Ok(())
}

/// The arguments of `exit` and `openVault`.
fn arguments(found: Evidence) -> (Bytes, Vec<B256>, Vec<Price>, Vec<Vec<B256>>) {
    let mut prices = Vec::with_capacity(found.prices.len());
    let mut paths = Vec::with_capacity(found.prices.len());
    for item in found.prices {
        prices.push(Price {
            market: item.market,
            price: item.price,
            unit: item.unit,
            fundingLong: item.funding_long,
            fundingShort: item.funding_short,
        });
        paths.push(item.proof);
    }
    (found.leaf.into(), found.siblings, prices, paths)
}

async fn status(chain: &Chain, account: Option<Address>) -> anyhow::Result<()> {
    let (provider, _) = provider(&chain.rpc, None)?;
    let stage = hatch::stage(&provider, chain.escape_hatch).await?;
    println!("Batch manager: {}", stage.batch_manager);
    println!("Frozen: {}", stage.frozen);
    println!(
        "Batches posted: {}, of them past their challenge period: {}",
        stage.tip, stage.finalized_tip
    );
    println!("Exit state fixed (begin): {}", stage.begun);
    println!(
        "Deposits counted (tally): {} of {}",
        stage.tallied, stage.deposit_count
    );
    println!("Sealed for exits: {}", stage.sealed);
    println!("LP vault opened: {}", stage.vault_opened);
    if stage.begun {
        println!("Accounts root of the exit state: {}", stage.accounts_root);
        println!("Prices root of the exit state: {}", stage.prices_root);
    }
    match stage.waits_for() {
        Some(reason) => println!("Exits are not open: {reason}."),
        None => println!("Exits are open."),
    }
    if let Some(account) = account {
        let exited = IEscapeHatch::new(chain.escape_hatch, &provider)
            .exited(account)
            .call()
            .await?;
        println!("{account} has exited: {exited}");
    }
    Ok(())
}

async fn exit(
    chain: &Chain,
    origin: &Origin,
    sender: &Sender,
    account: Address,
) -> anyhow::Result<()> {
    let (provider, can_send) = provider(&chain.rpc, Some(sender))?;
    let stage = hatch::stage(&provider, chain.escape_hatch).await?;
    stage.require_open()?;
    if account == stage.lp_vault {
        bail!("the LP vault does not exit: use open-vault");
    }
    let contract = IEscapeHatch::new(chain.escape_hatch, &provider);
    if contract.exited(account).call().await? {
        bail!("{account} has exited already");
    }
    let found = evidence(origin, account, stage.accounts_root, stage.prices_root).await?;
    show(&found)?;
    if found.account()?.lp_shares > 0 && !stage.vault_opened {
        bail!(
            "the account holds shares of the LP vault, and the vault was not opened yet: \
             run open-vault first"
        );
    }
    let (leaf, siblings, prices, paths) = arguments(found);
    if deliver!(contract.exit(leaf, siblings, prices, paths), can_send) {
        println!("Done. The funds were paid to {account}.");
    }
    Ok(())
}

async fn open_vault(chain: &Chain, origin: &Origin, sender: &Sender) -> anyhow::Result<()> {
    let (provider, can_send) = provider(&chain.rpc, Some(sender))?;
    let stage = hatch::stage(&provider, chain.escape_hatch).await?;
    stage.require_open()?;
    if stage.vault_opened {
        println!("The LP vault was opened already.");
        return Ok(());
    }
    let found = evidence(
        origin,
        stage.lp_vault,
        stage.accounts_root,
        stage.prices_root,
    )
    .await?;
    let (leaf, siblings, prices, paths) = arguments(found);
    let contract = IEscapeHatch::new(chain.escape_hatch, &provider);
    if deliver!(contract.openVault(leaf, siblings, prices, paths), can_send) {
        println!("Done. Accounts with shares of the LP vault can exit now.");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Status { chain, account } => status(&chain, account).await,
        Command::Rebuild {
            rpc,
            genesis,
            data_dir,
            sources,
            tree_buckets,
        } => {
            let (provider, _) = provider(&rpc, None)?;
            rebuild::run(&provider, &genesis, &data_dir, tree_buckets, &sources).await
        }
        Command::Begin {
            chain,
            sender,
            sources,
        } => {
            let (provider, can_send) = provider(&chain.rpc, Some(&sender))?;
            steps::begin(&provider, chain.escape_hatch, &sources, can_send).await
        }
        Command::Tally {
            chain,
            sender,
            logs,
            chunk,
        } => {
            let (provider, can_send) = provider(&chain.rpc, Some(&sender))?;
            let range = (logs.from_block, logs.block_range);
            steps::tally(&provider, chain.escape_hatch, range, chunk, can_send).await
        }
        Command::Seal { chain, sender } => {
            let (provider, can_send) = provider(&chain.rpc, Some(&sender))?;
            steps::seal(&provider, chain.escape_hatch, can_send).await
        }
        Command::Refund {
            chain,
            sender,
            logs,
            account,
        } => {
            let (provider, can_send) = provider(&chain.rpc, Some(&sender))?;
            let range = (logs.from_block, logs.block_range);
            steps::refund(&provider, chain.escape_hatch, range, account, can_send).await
        }
        Command::Exit {
            chain,
            origin,
            sender,
            account,
        } => exit(&chain, &origin, &sender, account).await,
        Command::OpenVault {
            chain,
            origin,
            sender,
        } => open_vault(&chain, &origin, &sender).await,
    }
}
