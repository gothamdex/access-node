//! The steps of the escape hatch that come before and beside the exits:
//! fixing the exit state, counting the deposits it had not applied, opening
//! the exits, and sending such deposits back.
//!
//! Each is a call anyone may make. What is sent comes from L1 itself (the
//! Vault's deposit events) or is checked against it (the header), and the
//! contract checks all of it again.

use alloy::providers::Provider;
use alloy::rpc::types::Filter;
use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolEvent, SolValue};
use anyhow::{Context, bail, ensure};
use gothamdex_verifier::source::Source;

use crate::deliver;
use crate::hatch::{self, BatchHeader, Deposit, IBatchManager, IEscapeHatch, IVault};

/// The deposits of the Vault that match `filter`, ascending by index, and
/// the block of the last of them. The chain is read `range.1` blocks at a
/// time from block `range.0`, and no further once `enough` are found.
async fn deposits(
    provider: &impl Provider,
    filter: Filter,
    range: (u64, u64),
    enough: Option<usize>,
) -> anyhow::Result<(Vec<Deposit>, Option<u64>)> {
    let head = provider.get_block_number().await?;
    let step = range.1.max(1);
    let mut from = range.0;
    let mut found = Vec::new();
    let mut last_block = None;
    while from <= head && enough.is_none_or(|enough| found.len() < enough) {
        let to = head.min(from.saturating_add(step - 1));
        let page = filter.clone().from_block(from).to_block(to);
        for log in provider
            .get_logs(&page)
            .await
            .context("reading the Vault's deposits; try a lower --block-range")?
        {
            last_block = last_block.max(log.block_number);
            let event = log.log_decode::<IVault::Deposited>()?.inner.data;
            found.push(Deposit {
                index: event.index,
                account: event.account,
                token: event.token,
                amount: u128::try_from(event.amount)
                    .context("a deposit above what the Vault can record")?,
            });
        }
        let Some(next) = to.checked_add(1) else {
            break;
        };
        from = next;
    }
    found.sort_by_key(|deposit| deposit.index);
    found.dedup_by_key(|deposit| deposit.index);
    Ok((found, last_block))
}

fn deposit_filter(vault: Address) -> Filter {
    Filter::new()
        .address(vault)
        .event_signature(IVault::Deposited::SIGNATURE_HASH)
}

/// Fixes the exit state: `EscapeHatch.begin`.
pub async fn begin(
    provider: &impl Provider,
    hatch: Address,
    sources: &[String],
    can_send: bool,
) -> anyhow::Result<()> {
    let stage = hatch::stage(provider, hatch).await?;
    ensure!(stage.frozen, "the exchange is not frozen");
    ensure!(
        stage.tip == stage.finalized_tip,
        "batches posted before the freeze are still in their challenge period"
    );
    if stage.begun {
        println!("The exit state is fixed already.");
        return Ok(());
    }
    let last = stage.finalized_tip;
    // With no final batch no account has anything in the state, and the
    // contract does not look at the header.
    let mut header = BatchHeader::default();
    if last != 0 {
        let wanted = IBatchManager::new(stage.batch_manager, provider)
            .finalizedHeaderHash(last)
            .call()
            .await?;
        let mut found = None;
        for url in sources {
            let source = Source::new(url)?;
            match source.batch(last).await {
                Ok(Some(published)) if keccak256(&published.header) == wanted => {
                    found = Some(published.header);
                    break;
                }
                Ok(Some(_)) => println!("{url} holds another header than L1 for batch {last}"),
                Ok(None) => println!("{url} does not have batch {last}"),
                Err(error) => println!("{url}: {error:#}"),
            }
        }
        let bytes = found.with_context(|| {
            format!("no source gave the header of batch {last}; give one with --source")
        })?;
        header = BatchHeader::abi_decode(&bytes).context("decoding the header")?;
        ensure!(
            header.abi_encode() == bytes,
            "the header does not survive re-encoding"
        );
    }
    let contract = IEscapeHatch::new(hatch, provider);
    if deliver!(contract.begin(header), can_send) {
        println!("Done. The exit state is that of batch {last}. Next: tally.");
    }
    Ok(())
}

/// Counts the deposits the exit state had not applied: `EscapeHatch.tally`,
/// `chunk` deposits at a time.
pub async fn tally(
    provider: &impl Provider,
    hatch: Address,
    range: (u64, u64),
    chunk: u64,
    can_send: bool,
) -> anyhow::Result<()> {
    let stage = hatch::stage(provider, hatch).await?;
    ensure!(stage.begun, "the exit state is not fixed yet: run begin");
    if stage.sealed {
        println!("The exits are open already.");
        return Ok(());
    }
    let contract = IEscapeHatch::new(hatch, provider);
    let chunk = chunk.max(1);
    let mut next = stage.tallied;
    // Deposits are numbered in the order of their blocks: a chunk is looked
    // for from the block the chunk before it ended in.
    let mut range = range;
    while next < stage.deposit_count {
        let end = stage.deposit_count.min(next.saturating_add(chunk));
        let wanted: Vec<B256> = (next..end)
            .map(|index| B256::from(U256::from(index)))
            .collect();
        let count = usize::try_from(end - next).unwrap_or(usize::MAX);
        let (found, last_block) = deposits(
            provider,
            deposit_filter(stage.vault).topic1(wanted),
            range,
            Some(count),
        )
        .await?;
        let complete = found.len() == count
            && found
                .iter()
                .zip(next..end)
                .all(|(d, index)| d.index == index);
        ensure!(
            complete,
            "the Ethereum node did not give every deposit from {next} to {}; \
             is --from-block at or before the Vault's first block?",
            end - 1
        );
        println!("Counting deposits {next} to {}.", end - 1);
        if !deliver!(contract.tally(found), can_send) {
            // Without a key the next chunk cannot be tried: it builds on this one.
            return Ok(());
        }
        next = end;
        if let Some(block) = last_block {
            range.0 = block;
        }
    }
    println!("Every deposit is counted. Next: seal.");
    Ok(())
}

/// Opens the exits: `EscapeHatch.seal`.
pub async fn seal(provider: &impl Provider, hatch: Address, can_send: bool) -> anyhow::Result<()> {
    let stage = hatch::stage(provider, hatch).await?;
    ensure!(stage.begun, "the exit state is not fixed yet: run begin");
    if stage.sealed {
        println!("The exits are open already.");
        return Ok(());
    }
    ensure!(
        stage.tallied == stage.deposit_count,
        "{} deposits are not counted yet: run tally",
        stage.deposit_count.saturating_sub(stage.tallied)
    );
    let contract = IEscapeHatch::new(hatch, provider);
    if deliver!(contract.seal(), can_send) {
        println!("Done. The exits are open.");
    }
    Ok(())
}

/// Sends back every deposit of `account` that the exit state had not
/// applied: `EscapeHatch.refund`.
pub async fn refund(
    provider: &impl Provider,
    hatch: Address,
    range: (u64, u64),
    account: Address,
    can_send: bool,
) -> anyhow::Result<()> {
    let stage = hatch::stage(provider, hatch).await?;
    if !stage.sealed {
        bail!("refunds open with the exits: the escape hatch is not sealed yet");
    }
    let contract = IEscapeHatch::new(hatch, provider);
    let (made, _) = deposits(
        provider,
        deposit_filter(stage.vault).topic2(account.into_word()),
        range,
        None,
    )
    .await?;
    let mut owed = Vec::new();
    for deposit in made {
        if deposit.index >= stage.exit_deposit_count
            && !contract.isRefunded(deposit.index).call().await?
        {
            owed.push(deposit);
        }
    }
    if owed.is_empty() {
        println!("No deposit of {account} waits to be sent back.");
        return Ok(());
    }
    for deposit in owed {
        println!(
            "Deposit {}: {} of token {} goes back to {account}.",
            deposit.index, deposit.amount, deposit.token
        );
        deliver!(contract.refund(deposit), can_send);
    }
    Ok(())
}
