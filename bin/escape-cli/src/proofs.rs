//! What an exit shows L1, where it comes from, and the check that L1 will
//! take it.
//!
//! Nothing a node or a local state says is believed: every proof is
//! checked here against the two roots the escape hatch itself holds, by
//! the rules of the contract (`EscapeHatch._inTree`, and the sorted-pair
//! tree of the prices). Only what passes is sent.

use std::path::Path;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, I256, U256, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, bail, ensure};
use gothamdex_engine::account::Account;
use gothamdex_engine::merkle;
use gothamdex_verifier::core::Core;
use gothamdex_verifier::genesis::Genesis;
use serde::Deserialize;

/// First word of every price leaf (`merkle.rs` of the engine).
const PRICE_TAG: &[u8] = b"GothamDEX price leaf v0";

/// The committed price of one market with its proof.
#[derive(Debug, Clone)]
pub struct PriceItem {
    pub market: u32,
    pub price: u64,
    pub unit: u64,
    pub funding_long: I256,
    pub funding_short: I256,
    pub proof: Vec<B256>,
}

/// Everything `exit` and `openVault` take.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// The account's leaf of the state tree, as the engine stores it.
    pub leaf: Vec<u8>,
    /// Its path to the root, from the leaf up.
    pub siblings: Vec<B256>,
    /// One for each position of the account, in their order.
    pub prices: Vec<PriceItem>,
}

/// The node of the state tree above `node` and `sibling`.
fn parent(node: &B256, sibling: &B256, node_is_right: bool) -> B256 {
    let mut pair = [0_u8; 64];
    let (left, right) = pair.split_at_mut(32);
    if node_is_right {
        left.copy_from_slice(sibling.as_slice());
        right.copy_from_slice(node.as_slice());
    } else {
        left.copy_from_slice(node.as_slice());
        right.copy_from_slice(sibling.as_slice());
    }
    keccak256(pair)
}

/// Sets or clears the top bit of a node: set for a leaf, clear for an
/// inner node.
fn tagged(mut node: B256, leaf: bool) -> B256 {
    if let Some(first) = node.0.first_mut() {
        if leaf {
            *first |= 0x80;
        } else {
            *first &= 0x7f;
        }
    }
    node
}

/// Whether the leaf `key` → `value_hash` is under `root` by the path
/// `siblings`: `EscapeHatch._inTree`.
pub fn in_tree(root: B256, key: B256, value_hash: B256, siblings: &[B256]) -> bool {
    let depth = siblings.len();
    if depth > 256 {
        return false;
    }
    let mut pair = [0_u8; 64];
    let (left, right) = pair.split_at_mut(32);
    left.copy_from_slice(key.as_slice());
    right.copy_from_slice(value_hash.as_slice());
    let mut node = tagged(keccak256(pair), true);
    for (level, sibling) in siblings.iter().enumerate() {
        // The path is read from the deepest bit of the key up.
        let Some(bit) = depth.checked_sub(level).and_then(|at| at.checked_sub(1)) else {
            return false;
        };
        let Some(byte) = key.0.get(bit / 8) else {
            return false;
        };
        let is_right = byte & (0x80_u8 >> (bit % 8)) != 0;
        node = tagged(parent(&node, sibling, is_right), false);
    }
    node == root
}

/// The root a leaf leads to in a tree of sorted pairs: `MerkleProofLib` of
/// the contracts.
fn sorted_root(leaf: B256, proof: &[B256]) -> B256 {
    let mut node = leaf;
    for sibling in proof {
        let node_is_right = node > *sibling;
        node = parent(&node, sibling, node_is_right);
    }
    node
}

impl PriceItem {
    /// The leaf of the prices tree: `EscapeHatch._priceLeaf`.
    fn leaf(&self) -> B256 {
        let body = (
            U256::from(self.market),
            U256::from(self.price),
            U256::from(self.unit),
            self.funding_long,
            self.funding_short,
        )
            .abi_encode();
        let mut data = Vec::with_capacity(192);
        data.extend_from_slice(keccak256(PRICE_TAG).as_slice());
        data.extend_from_slice(&body);
        keccak256(data)
    }
}

impl Evidence {
    /// The account the leaf is of, decoded.
    pub fn account(&self) -> anyhow::Result<Account> {
        borsh::from_slice(&self.leaf).context("the leaf is not an account of this engine version")
    }

    /// Checks the evidence as L1 will: the leaf is `account`'s and is under
    /// `accounts_root`, and there is a price under `prices_root` for each
    /// of its positions, in their order.
    pub fn check(
        &self,
        account: Address,
        accounts_root: B256,
        prices_root: B256,
    ) -> anyhow::Result<()> {
        let decoded = self.account()?;
        ensure!(
            decoded.address == account,
            "the leaf belongs to {}, not to {account}",
            decoded.address
        );
        ensure!(
            in_tree(
                accounts_root,
                keccak256(account),
                keccak256(&self.leaf),
                &self.siblings
            ),
            "the account's proof does not lead to the root on L1"
        );
        ensure!(
            decoded.positions.len() == self.prices.len(),
            "the account has {} positions and {} prices were given",
            decoded.positions.len(),
            self.prices.len()
        );
        for (position, price) in decoded.positions.iter().zip(&self.prices) {
            ensure!(
                position.market == price.market,
                "a price is of market {}, the position of market {}",
                price.market,
                position.market
            );
            ensure!(
                sorted_root(price.leaf(), &price.proof) == prices_root,
                "the price of market {} does not lead to the prices root on L1",
                price.market
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct ProofBody {
    leaf: Bytes,
    proof: Vec<B256>,
}

async fn get(client: &reqwest::Client, url: &str) -> anyhow::Result<ProofBody> {
    let response = client.get(url).send().await?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        bail!("{url} answered {status}: {text}");
    }
    response
        .json::<ProofBody>()
        .await
        .with_context(|| format!("{url} did not answer with a proof"))
}

/// Asks one access node for the evidence of an account.
pub async fn from_node(base: &str, account: Address) -> anyhow::Result<Evidence> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("the HTTP client")?;
    let base = base.trim_end_matches('/');
    let body = get(&client, &format!("{base}/v1/proofs/accounts/{account}")).await?;
    let mut evidence = Evidence {
        leaf: body.leaf.to_vec(),
        siblings: body.proof,
        prices: Vec::new(),
    };
    for position in &evidence.account()?.positions {
        let market = position.market;
        let body = get(&client, &format!("{base}/v1/proofs/prices/{market}")).await?;
        let (named, price, unit, funding_long, funding_short) =
            <(U256, U256, U256, I256, I256)>::abi_decode(&body.leaf)
                .context("the node's price leaf does not decode")?;
        evidence.prices.push(PriceItem {
            market: u32::try_from(named).context("market number")?,
            price: u64::try_from(price).context("price")?,
            unit: u64::try_from(unit).context("unit")?,
            funding_long,
            funding_short,
            proof: body.proof,
        });
    }
    Ok(evidence)
}

/// Takes the evidence of an account from a state rebuilt on this machine
/// (`rebuild`).
pub fn from_state(
    data_dir: &Path,
    genesis: &Path,
    tree_buckets: u32,
    account: Address,
) -> anyhow::Result<Evidence> {
    let genesis = Genesis::read(genesis)?;
    let core = Core::open(data_dir, genesis, tree_buckets).context("opening the rebuilt state")?;
    let (leaf, siblings) = core
        .account_proof(account)?
        .context("the rebuilt state has no such account")?;
    let mut evidence = Evidence {
        leaf,
        siblings,
        prices: Vec::new(),
    };
    let settlement = core.settlement();
    let meta = settlement.meta();
    let config = &settlement.config;
    for position in &evidence.account()?.positions {
        let market = position.market;
        let proof = merkle::price_proof(&meta.prices, config, &meta.markets, market)
            .map_err(|fault| anyhow::anyhow!("the prices tree: {fault}"))?
            .with_context(|| format!("market {market} has no price in the rebuilt state"))?;
        let price = meta
            .prices
            .get(&market)
            .copied()
            .with_context(|| format!("market {market} has no price"))?;
        let unit = config
            .market(market)
            .with_context(|| format!("market {market} is not known"))?
            .unit;
        let sums = meta
            .markets
            .get(&market)
            .map(gothamdex_engine::perp::MarketState::sums)
            .unwrap_or_default();
        evidence.prices.push(PriceItem {
            market,
            price,
            unit,
            funding_long: I256::try_from(sums.long).context("funding sum")?,
            funding_short: I256::try_from(sums.short).context("funding sum")?,
            proof,
        });
    }
    Ok(evidence)
}
