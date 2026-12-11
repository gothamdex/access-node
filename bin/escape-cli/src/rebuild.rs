//! Rebuilds the state of the exchange on this machine from the data of
//! its batches, for a user who trusts no access node.
//!
//! The data may come from any node that serves it: a batch is used only
//! when its header is the one L1 holds, and its inputs only when applying
//! them gives that header. So a wrong source can refuse to help, and
//! cannot make the state wrong.

use std::path::Path;
use std::time::Duration;

use alloy::providers::Provider;
use alloy_primitives::keccak256;
use alloy_sol_types::SolValue;
use anyhow::{Context, bail};
use gothamdex_types::header::BatchHeader;
use gothamdex_verifier::chain;
use gothamdex_verifier::check::{self, Finding};
use gothamdex_verifier::core::{Core, Input};
use gothamdex_verifier::genesis::Genesis;
use gothamdex_verifier::source::Source;

/// Times a source is asked again when it fails, a second apart: a public
/// node limits how fast it is asked.
const TRIES: u32 = 5;

/// The header of batch `id` and the inputs of its steps from one source,
/// when it has all of them and the header is L1's.
async fn fetch(
    source: &Source,
    core: &Core,
    id: u64,
    header_hash: alloy_primitives::B256,
) -> anyhow::Result<Option<(BatchHeader, Vec<Input>)>> {
    let Some(published) = source.batch(id).await? else {
        return Ok(None);
    };
    if keccak256(&published.header) != header_hash {
        println!(
            "  {} holds another header than L1 for batch {id}",
            source.name()
        );
        return Ok(None);
    }
    let header = BatchHeader::abi_decode(&published.header).context("decoding the header")?;
    let first = core.step().checked_add(1).context("step number overflow")?;
    let mut inputs = Vec::new();
    for step in first..=header.round {
        let Some(bytes) = source.input(step).await? else {
            return Ok(None);
        };
        inputs.push(borsh::from_slice::<Input>(&bytes).context("decoding an input")?);
    }
    Ok(Some((header, inputs)))
}

async fn fetch_any(
    sources: &[Source],
    core: &Core,
    id: u64,
    header_hash: alloy_primitives::B256,
) -> anyhow::Result<(BatchHeader, Vec<Input>)> {
    for attempt in 0..TRIES {
        for source in sources {
            match fetch(source, core, id, header_hash).await {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {}
                Err(error) => println!("  {}: {error:#}", source.name()),
            }
        }
        if attempt.saturating_add(1) < TRIES {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    bail!("no source serves the data of batch {id}")
}

/// Replays every batch whose challenge period is over into the state under
/// `data_dir`, continuing where an earlier run stopped.
pub async fn run(
    provider: &impl Provider,
    genesis: &Path,
    data_dir: &Path,
    tree_buckets: u32,
    sources: &[String],
) -> anyhow::Result<()> {
    let genesis = Genesis::read(genesis)?;
    let inbox = genesis.inbox;
    let sources: Vec<Source> = sources
        .iter()
        .map(|url| Source::new(url))
        .collect::<Result<_, _>>()?;
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("creating {}", data_dir.display()))?;
    let mut core = Core::open(data_dir, genesis, tree_buckets).context("opening the state")?;
    let (_, finalized) = chain::tips(provider, inbox).await?;
    println!(
        "The state holds {} batches; L1 holds {finalized} whose challenge period is over.",
        core.batches_sealed()
    );
    while core.batches_sealed() < finalized {
        let id = core
            .batches_sealed()
            .checked_add(1)
            .context("batch number overflow")?;
        let posted = chain::posted(provider, inbox, id)
            .await?
            .with_context(|| format!("L1 does not hold batch {id}"))?;
        let (header, inputs) = fetch_any(&sources, &core, id, posted.header_hash).await?;
        if inputs.is_empty() {
            bail!(
                "batch {id} on L1 ends at step {}, which the state is already past",
                header.round
            );
        }
        check::check_form(&core, &inputs)
            .with_context(|| format!("the inputs of batch {id} are malformed"))?;
        let replayed = check::replay(&mut core, &inputs)
            .with_context(|| format!("batch {id} cannot be replayed from its data"))?;
        match check::compare(&header, &replayed) {
            Finding::Agrees => println!("batch {id}: agrees with L1"),
            other => bail!(
                "batch {id} does not replay to the header on L1 ({other:?}). \
                 The state under {} is past a batch that does not agree: start again \
                 from an empty directory, with other sources",
                data_dir.display()
            ),
        }
    }
    println!(
        "Done. The state is that of batch {}: accounts root {}.",
        core.batches_sealed(),
        core.accounts_root()
    );
    Ok(())
}
