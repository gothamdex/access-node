//! The real core of an access node: a replica of the exchange.
//!
//! It reads the input of every step from validator nodes, applies it with
//! the engine of the validator node, and turns what the engine did into the
//! event stream of [`boundary`](crate::boundary). It forwards signed
//! messages to the validators after checking what can be checked without
//! them. It follows the BatchManager on L1 and compares every batch there
//! with its own; proofs for L1 come from a second copy of the state that
//! stays at the last final batch (`state`).
//!
//! Until validators open connections to access nodes and send certificates
//! with the data, the replica asks the HTTP interface of the validators it
//! is given, and what they serve is checked against L1 only once a batch
//! is posted. A validator that serves data it did not decide can make the
//! replica stop, but not make it report a batch as posted or final.

mod state;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use alloy::providers::ProviderBuilder;
use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::Eip712Domain;
use anyhow::Context;
use gothamdex_types::auth::{SignedAction, verify};
use gothamdex_types::batch::{MarketId, ShardId};
use gothamdex_types::eip712::{self, Action};
use gothamdex_verifier::chain;
use gothamdex_verifier::core::Core as Exchange;
use gothamdex_verifier::genesis::Genesis;
use gothamdex_verifier::source::Source;
use reqwest::StatusCode;
use tokio::sync::{broadcast, oneshot};
use tracing::{info, warn};

use crate::boundary::{
    AccountSnapshot, BatchData, BookSnapshot, Core, Event, Granted, Proof, ProofError,
    ProofRequest, QueryError, Receipt, Status, SubmitError, Subscription,
};
use state::{Command, Compared, State};

#[derive(Debug, Clone)]
pub struct Config {
    /// Directory of the two copies of the state.
    pub data_dir: PathBuf,
    pub genesis: Genesis,
    /// Pages of each state tree's table, fixed when the state is created.
    pub tree_buckets: u32,
    /// HTTP interfaces of validator nodes. They are asked for the input of
    /// each step and given the messages of users, in this order.
    pub upstreams: Vec<String>,
    /// Pause before asking again for a step no validator has yet.
    pub poll: Duration,
    /// URL of an Ethereum node. Without it nothing is reported as posted
    /// or final, and no proof is given.
    pub l1_rpc: Option<String>,
    pub l1_poll: Duration,
    /// Events kept for a subscriber that reads slowly.
    pub capacity: usize,
}

/// Ids of the messages forwarded last, to refuse one sent twice.
#[derive(Debug, Default)]
struct Recent {
    order: VecDeque<B256>,
    known: BTreeSet<B256>,
}

const RECENT: usize = 65_536;

impl Recent {
    /// False when the id was already there.
    fn insert(&mut self, id: B256) -> bool {
        if !self.known.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > RECENT
            && let Some(old) = self.order.pop_front()
        {
            self.known.remove(&old);
        }
        true
    }

    fn remove(&mut self, id: B256) {
        self.known.remove(&id);
    }
}

#[derive(Debug)]
struct Inner {
    commands: Sender<Command>,
    events: broadcast::Sender<Arc<Event>>,
    status: Arc<Mutex<Status>>,
    stopped: Arc<AtomicBool>,
    homes: Arc<RwLock<BTreeMap<MarketId, ShardId>>>,
    domain: Eip712Domain,
    upstreams: Vec<String>,
    client: reqwest::Client,
    recent: Mutex<Recent>,
}

#[derive(Debug, Clone)]
pub struct Replica {
    inner: Arc<Inner>,
}

impl Replica {
    /// Opens the state and starts following. Must be called inside a tokio
    /// runtime; opening reads the disk and may take a while.
    pub fn start(config: Config) -> anyhow::Result<Self> {
        let Config {
            data_dir,
            genesis,
            tree_buckets,
            upstreams,
            poll,
            l1_rpc,
            l1_poll,
            capacity,
        } = config;
        anyhow::ensure!(!upstreams.is_empty(), "no validator to follow");
        let domain = eip712::domain(genesis.chain_id, genesis.vault);
        let inbox = genesis.inbox;
        let live = Exchange::open(&data_dir.join("live"), genesis.clone(), tree_buckets)
            .context("opening the live state")?;
        let finalized = Exchange::open(&data_dir.join("finalized"), genesis, tree_buckets)
            .context("opening the finalized state")?;
        info!(
            step = live.step(),
            final_batch = finalized.batches_sealed(),
            "state opened"
        );

        let (events, _) = broadcast::channel(capacity.max(16));
        let status = Arc::new(Mutex::new(Status::default()));
        let stopped = Arc::new(AtomicBool::new(false));
        let homes = Arc::new(RwLock::new(BTreeMap::new()));
        let (commands, receiver) = std::sync::mpsc::channel();
        let state = State::new(
            live,
            finalized,
            events.clone(),
            Arc::clone(&status),
            Arc::clone(&homes),
            Arc::clone(&stopped),
        );
        let next_step = state.live.step().saturating_add(1);
        let next_batch = state.next_batch();
        std::thread::Builder::new()
            .name("state".to_owned())
            .spawn(move || state.run(&receiver))
            .context("starting the state thread")?;

        let sources = upstreams
            .iter()
            .map(|url| Source::new(url))
            .collect::<Result<Vec<_>, _>>()?;
        tokio::spawn(follow(
            sources,
            commands.clone(),
            Arc::clone(&status),
            next_step,
            poll,
        ));
        if let Some(rpc) = l1_rpc {
            let commands = commands.clone();
            tokio::spawn(async move {
                if let Err(error) = watch_l1(&rpc, inbox, &commands, next_batch, l1_poll).await {
                    warn!(%error, "following L1 stopped");
                }
            });
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .context("the HTTP client")?;
        Ok(Self {
            inner: Arc::new(Inner {
                commands,
                events,
                status,
                stopped,
                homes,
                domain,
                upstreams: upstreams
                    .into_iter()
                    .map(|url| url.trim_end_matches('/').to_owned())
                    .collect(),
                client,
                recent: Mutex::new(Recent::default()),
            }),
        })
    }

    async fn ask<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Command) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.inner.commands.send(make(reply)).ok()?;
        answer.await.ok()
    }

    /// Gives the message to the first validator that takes it.
    async fn forward(&self, signed: &SignedAction) -> Result<(), SubmitError> {
        let body = borsh::to_vec(signed).map_err(|_| SubmitError::Malformed)?;
        let mut busy = false;
        for upstream in &self.inner.upstreams {
            let sent = self
                .inner
                .client
                .post(format!("{upstream}/v1/actions/raw"))
                .body(body.clone())
                .send()
                .await;
            match sent {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) if response.status() == StatusCode::TOO_MANY_REQUESTS => busy = true,
                Ok(response) if response.status() == StatusCode::BAD_REQUEST => {
                    return Err(SubmitError::Malformed);
                }
                Ok(response) => {
                    warn!(upstream, status = %response.status(), "a validator refused a message");
                }
                Err(error) => warn!(upstream, %error, "a validator cannot be reached"),
            }
        }
        Err(if busy {
            SubmitError::Busy
        } else {
            SubmitError::Unavailable
        })
    }
}

/// The market a message is matched in, and the nonce it uses up.
fn target(action: &Action) -> (Option<MarketId>, Option<u64>) {
    match action {
        Action::Order(m) => (Some(m.market), Some(m.nonce)),
        Action::Stop(m) => (Some(m.market), Some(m.nonce)),
        // A cancel names the nonce of the order it takes back, which is
        // used already when the order is open.
        Action::Cancel(_) | Action::CancelAll(_) => (None, None),
        Action::Withdraw(m) => (None, Some(m.nonce)),
        Action::SetReferrer(m) => (None, Some(m.nonce)),
        Action::SetReferralSplit(m) => (None, Some(m.nonce)),
        Action::LpDeposit(m) => (None, Some(m.nonce)),
        Action::LpWithdraw(m) => (None, Some(m.nonce)),
    }
}

impl Core for Replica {
    async fn submit(&self, action: SignedAction) -> Result<Receipt, SubmitError> {
        verify(&self.inner.domain, &action).map_err(SubmitError::Invalid)?;
        let (market, nonce) = target(&action.action);
        let shard = match market {
            Some(market) => Some(
                self.inner
                    .homes
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&market)
                    .copied()
                    .ok_or(SubmitError::UnknownMarket)?,
            ),
            None => None,
        };
        if let Action::Order(order) = &action.action
            && (order.qty == 0 || order.price == 0 || !order.flags_valid())
        {
            return Err(SubmitError::Malformed);
        }
        // A first look at the nonce, so that most repeats stop here. The
        // engine decides; this state may be a few steps behind it.
        if let Some(nonce) = nonce {
            let account = action.action.account();
            let free = self
                .ask(|reply| Command::NonceFree(account, nonce, reply))
                .await
                .ok_or(SubmitError::Unavailable)?;
            if !free {
                return Err(SubmitError::Duplicate);
            }
        }
        let id = action.action.signing_hash(&self.inner.domain);
        let fresh = self
            .inner
            .recent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
        if !fresh {
            return Err(SubmitError::Duplicate);
        }
        if let Err(error) = self.forward(&action).await {
            // Not taken by anyone: the same message may be sent again.
            self.inner
                .recent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
            return Err(error);
        }
        Ok(Receipt { id, shard })
    }

    fn subscribe(&self) -> Subscription {
        Subscription::new(self.inner.events.subscribe())
    }

    async fn book(&self, market: MarketId) -> Result<BookSnapshot, QueryError> {
        self.ask(|reply| Command::Book(market, reply))
            .await
            .unwrap_or(Err(QueryError::NotSynced))
    }

    async fn account(&self, account: Address) -> Result<AccountSnapshot, QueryError> {
        self.ask(|reply| Command::Account(account, reply))
            .await
            .unwrap_or(Err(QueryError::NotSynced))
    }

    async fn withdrawals(&self, account: Address) -> Result<Vec<Granted>, QueryError> {
        self.ask(|reply| Command::Withdrawals(account, reply))
            .await
            .ok_or(QueryError::NotSynced)
    }

    async fn batch_data(&self, id: u64) -> Result<Option<BatchData>, QueryError> {
        self.ask(|reply| Command::BatchData(id, reply))
            .await
            .ok_or(QueryError::NotSynced)
    }

    async fn step_input(&self, step: u64) -> Result<Option<Bytes>, QueryError> {
        self.ask(|reply| Command::StepInput(step, reply))
            .await
            .ok_or(QueryError::NotSynced)
    }

    async fn proof(&self, request: ProofRequest) -> Result<Proof, ProofError> {
        self.ask(|reply| Command::Proof(request, reply))
            .await
            .unwrap_or(Err(ProofError::NotSynced))
    }

    fn status(&self) -> Status {
        let mut status = *self
            .inner
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        status.synced = status.synced && !self.inner.stopped.load(Ordering::Relaxed);
        status
    }
}

/// Asks the validators for the input of each next step and hands it to the
/// state thread. Ends when the state thread is gone.
async fn follow(
    sources: Vec<Source>,
    commands: Sender<Command>,
    status: Arc<Mutex<Status>>,
    mut next: u64,
    poll: Duration,
) {
    let set_synced = |synced: bool| {
        status.lock().unwrap_or_else(PoisonError::into_inner).synced = synced;
    };
    loop {
        let mut input = None;
        let mut at_head = false;
        for source in &sources {
            match source.input(next).await {
                Ok(Some(bytes)) => {
                    input = Some(bytes);
                    break;
                }
                // The validator answers and has no such step yet.
                Ok(None) => at_head = true,
                Err(error) => warn!(source = source.name(), %error, "asking for a step failed"),
            }
        }
        let Some(bytes) = input else {
            set_synced(at_head);
            tokio::time::sleep(poll).await;
            continue;
        };
        let (reply, answer) = oneshot::channel();
        if commands.send(Command::Step(bytes, reply)).is_err() {
            return;
        }
        match answer.await {
            Ok(Ok(step)) => next = step.saturating_add(1),
            Ok(Err(_)) => {
                set_synced(false);
                tokio::time::sleep(poll.saturating_mul(20)).await;
            }
            Err(_) => return,
        }
    }
}

/// Compares each batch L1 holds with the replica's and tells how far the
/// challenge periods have passed.
async fn watch_l1(
    rpc: &str,
    inbox: Address,
    commands: &Sender<Command>,
    mut next: u64,
    poll: Duration,
) -> anyhow::Result<()> {
    let provider = ProviderBuilder::new().connect_http(rpc.parse().context("the L1 URL")?);
    loop {
        match chain::tips(&provider, inbox).await {
            Ok((tip, final_tip)) => {
                while next <= tip {
                    let posted = match chain::posted(&provider, inbox, next).await {
                        Ok(Some(posted)) => posted,
                        Ok(None) => break,
                        Err(error) => {
                            warn!(%error, "reading a batch from L1 failed");
                            break;
                        }
                    };
                    let (reply, answer) = oneshot::channel();
                    if commands
                        .send(Command::Posted(next, posted.header_hash, reply))
                        .is_err()
                    {
                        return Ok(());
                    }
                    match answer.await {
                        Ok(Compared::Agrees) => next = next.saturating_add(1),
                        Ok(Compared::NotYet) => break,
                        Ok(Compared::Differs) => {
                            anyhow::bail!("batch {next} on L1 differs from the replica's")
                        }
                        Err(_) => return Ok(()),
                    }
                }
                if commands.send(Command::Finalized(final_tip)).is_err() {
                    return Ok(());
                }
            }
            Err(error) => warn!(%error, "reading L1 failed"),
        }
        tokio::time::sleep(poll).await;
    }
}
