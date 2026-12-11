//! The thread that owns the state of a replica.
//!
//! It holds two copies of the exchange. The live one applies every step as
//! soon as it arrives and feeds the event stream. The finalized one stops
//! at the last step of the last batch whose challenge period is over on L1:
//! proofs for L1 are made from it, because L1 only knows the roots of
//! finalized batches.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, bail};
use gothamdex_engine::account::Account;
use gothamdex_engine::flow::{self, Outcome};
use gothamdex_engine::merkle;
use gothamdex_engine::settlement::{Reject, Verdict};
use gothamdex_engine::spot;
use gothamdex_types::batch::{MarketId, ShardId};
use gothamdex_types::eip712::Action;
use gothamdex_types::header::BatchHeader;
use gothamdex_verifier::batch::BatchRecord;
use gothamdex_verifier::core::{Core, Input, StepOutput};
use tokio::sync::{broadcast, oneshot};
use tracing::{error, info, warn};

use crate::boundary::{
    AccountChange, AccountFees, AccountSnapshot, AccountUpdate, Balance, BatchData, BookDelta,
    BookSnapshot, CloseReason, Event, EventBody, Granted, Level, MicroBatchRef, OpenOrder,
    Position, Progress, Proof, ProofError, ProofRequest, QueryError, RejectReason, Status, Stop,
    Trade,
};

/// Balances and positions a step may have brought to nothing.
#[derive(Debug, Default)]
struct Spent {
    /// Account and token.
    tokens: Vec<(Address, Address)>,
    /// Account and perp market.
    positions: Vec<(Address, MarketId)>,
}

/// How a batch on L1 compares with the replica's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compared {
    Agrees,
    /// The replica has not applied the steps of the batch yet.
    NotYet,
    Differs,
}

pub enum Command {
    /// The input of the next step, as a validator logged it. Replies with
    /// the number of the last step applied.
    Step(Vec<u8>, oneshot::Sender<anyhow::Result<u64>>),
    Book(MarketId, oneshot::Sender<Result<BookSnapshot, QueryError>>),
    Account(
        Address,
        oneshot::Sender<Result<AccountSnapshot, QueryError>>,
    ),
    Withdrawals(Address, oneshot::Sender<Vec<Granted>>),
    BatchData(u64, oneshot::Sender<Option<BatchData>>),
    StepInput(u64, oneshot::Sender<Option<Bytes>>),
    Proof(ProofRequest, oneshot::Sender<Result<Proof, ProofError>>),
    /// Whether the account can still use the nonce; true for an account the
    /// replica does not know.
    NonceFree(Address, u64, oneshot::Sender<bool>),
    /// L1 holds a batch with this header hash.
    Posted(u64, B256, oneshot::Sender<Compared>),
    /// The challenge period of every batch up to this one is over.
    Finalized(u64),
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Step(..) => "Step",
            Self::Book(..) => "Book",
            Self::Account(..) => "Account",
            Self::Withdrawals(..) => "Withdrawals",
            Self::BatchData(..) => "BatchData",
            Self::StepInput(..) => "StepInput",
            Self::Proof(..) => "Proof",
            Self::NonceFree(..) => "NonceFree",
            Self::Posted(..) => "Posted",
            Self::Finalized(..) => "Finalized",
        })
    }
}

/// Levels of one side of a book, by price.
type Side = BTreeMap<u64, u128>;

/// Steps of the finalized copy applied between two looks at the commands.
const FINALIZED_STRIDE: u32 = 16;

pub struct State {
    pub live: Core,
    pub finalized: Core,
    pub events: broadcast::Sender<Arc<Event>>,
    pub status: Arc<Mutex<Status>>,
    pub homes: Arc<RwLock<BTreeMap<MarketId, ShardId>>>,
    seq: u64,
    /// The book levels the stream has reported, by market: bids and asks.
    books: BTreeMap<MarketId, (Side, Side)>,
    /// Last batch L1 holds that agrees with the replica's.
    posted: u64,
    /// Last batch whose challenge period is over on L1.
    final_tip: u64,
    /// The withdrawals of every batch the replica holds, by account.
    withdrawals: BTreeMap<Address, Vec<Granted>>,
    /// Set when a batch on L1 differs from the replica's, or a step could
    /// not be applied: nothing is applied or reported as posted or final
    /// after that.
    disagrees: bool,
    /// The same, for whoever asks the status.
    stopped: Arc<AtomicBool>,
}

impl core::fmt::Debug for State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State")
            .field("step", &self.live.step())
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

fn lots(qty: u128) -> u64 {
    u64::try_from(qty).unwrap_or(u64::MAX)
}

fn reject_reason(reject: Reject) -> RejectReason {
    match reject {
        Reject::InsufficientMargin | Reject::InsufficientBalance => {
            RejectReason::InsufficientCollateral
        }
        Reject::NotReducing => RejectReason::ReduceOnlyWouldIncrease,
        Reject::Expired => RejectReason::Expired,
        Reject::Epoch => RejectReason::WrongEpoch,
        Reject::NonceUsed => RejectReason::NonceUsed,
        Reject::UnknownMarket => RejectReason::UnknownMarket,
        other => RejectReason::Other(reject_code(other)),
    }
}

/// A number for the reasons the stream has no name for. Stable: a reason
/// keeps its number, new ones are added at the end.
fn reject_code(reject: Reject) -> u16 {
    match reject {
        Reject::Signature(_) => 1,
        Reject::UnknownAccount => 2,
        Reject::Flags => 3,
        Reject::WrongShard => 4,
        Reject::MarketClosed => 5,
        Reject::NoPrice => 6,
        Reject::QtyTooSmall => 7,
        Reject::QtyTooLarge => 8,
        Reject::NotionalTooSmall => 9,
        Reject::PriceOutOfBand => 10,
        Reject::TooManyOrders => 11,
        Reject::TooManyPositions => 12,
        Reject::RateLimited => 13,
        Reject::UnknownToken => 14,
        Reject::ZeroAmount => 15,
        Reject::CancelledInBatch => 16,
        Reject::Unsupported => 17,
        Reject::Exiting => 18,
        Reject::OpenInterestCap => 19,
        Reject::Liquidating => 20,
        Reject::LpExitPending => 21,
        Reject::SpotMarket => 22,
        Reject::Referral => 23,
        Reject::InsufficientMargin
        | Reject::InsufficientBalance
        | Reject::NotReducing
        | Reject::Expired
        | Reject::Epoch
        | Reject::NonceUsed
        | Reject::UnknownMarket => 0,
    }
}

/// The nonce a message is known by in the stream; none for a cancel-all.
fn nonce_of(action: &Action) -> Option<u64> {
    match action {
        Action::Order(m) => Some(m.nonce),
        Action::Cancel(m) => Some(m.nonce),
        Action::CancelAll(_) => None,
        Action::Withdraw(m) => Some(m.nonce),
        Action::SetReferrer(m) => Some(m.nonce),
        Action::SetReferralSplit(m) => Some(m.nonce),
        Action::Stop(m) => Some(m.nonce),
        Action::LpDeposit(m) => Some(m.nonce),
        Action::LpWithdraw(m) => Some(m.nonce),
    }
}

impl State {
    pub fn new(
        live: Core,
        finalized: Core,
        events: broadcast::Sender<Arc<Event>>,
        status: Arc<Mutex<Status>>,
        homes: Arc<RwLock<BTreeMap<MarketId, ShardId>>>,
        stopped: Arc<AtomicBool>,
    ) -> Self {
        // What the finalized copy holds was final and agreed with L1 when
        // it was applied; L1 is asked again only for what comes after.
        let known = finalized.batches_sealed();
        let mut state = Self {
            live,
            finalized,
            events,
            status,
            homes,
            seq: 0,
            books: BTreeMap::new(),
            posted: known,
            final_tip: known,
            withdrawals: BTreeMap::new(),
            disagrees: false,
            stopped,
        };
        // The withdrawals are found again in the batch records.
        for id in 1..=state.live.batches_sealed() {
            match state.record(id) {
                Ok(Some(record)) => state.note_withdrawals(&record),
                Ok(None) => {}
                Err(error) => error!(%error, batch = id, "reading a batch record failed"),
            }
        }
        // The stream starts from the books as they are: what a snapshot
        // shows is what later changes are measured against.
        let markets: Vec<MarketId> = state
            .live
            .settlement()
            .meta()
            .homes
            .keys()
            .copied()
            .collect();
        for market in markets {
            let levels = state.levels(market);
            state.books.insert(market, levels);
        }
        state.publish_homes();
        state.publish_status();
        state
    }

    /// Runs until every sender of commands is gone.
    pub fn run(mut self, commands: &Receiver<Command>) {
        loop {
            match commands.recv_timeout(Duration::from_millis(50)) {
                Ok(command) => self.handle(command),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if let Err(error) = self.advance_finalized() {
                error!(%error, "the finalized copy cannot follow; proofs stop here");
            }
        }
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::Step(bytes, reply) => {
                let result = self.step(&bytes).map(|()| self.live.step());
                if let Err(error) = &result {
                    warn!(%error, "a step was not applied");
                }
                let _ = reply.send(result);
            }
            Command::Book(market, reply) => {
                let _ = reply.send(self.book(market));
            }
            Command::Account(address, reply) => {
                let _ = reply.send(self.account(address));
            }
            Command::Withdrawals(address, reply) => {
                let _ = reply.send(self.withdrawals.get(&address).cloned().unwrap_or_default());
            }
            Command::BatchData(id, reply) => {
                let data = self.record(id).ok().flatten().map(|record| BatchData {
                    header: record.header.into(),
                    signers: record.bitmap.into(),
                });
                let _ = reply.send(data);
            }
            Command::StepInput(step, reply) => {
                let input = self.live.input_bytes(step).ok().flatten().map(Bytes::from);
                let _ = reply.send(input);
            }
            Command::Proof(request, reply) => {
                let _ = reply.send(self.proof(request));
            }
            Command::NonceFree(address, nonce, reply) => {
                let free = self
                    .live
                    .account(address)
                    .is_none_or(|account| account.nonces.is_free(nonce));
                let _ = reply.send(free);
            }
            Command::Posted(id, hash, reply) => {
                let _ = reply.send(self.posted(id, hash));
            }
            Command::Finalized(tip) => {
                // Only batches the replica agrees with count as final here.
                let tip = tip.min(self.posted);
                if tip > self.final_tip && !self.disagrees {
                    for id in self.final_tip.saturating_add(1)..=tip {
                        self.emit(EventBody::Progress(Progress::Finalized { batch_id: id }));
                    }
                    self.final_tip = tip;
                    self.publish_status();
                }
            }
        }
    }

    // ------------------------------------------------------------- stepping

    fn stop(&mut self) {
        self.disagrees = true;
        self.stopped.store(true, Ordering::Relaxed);
    }

    /// The batch L1 is asked about first.
    pub const fn next_batch(&self) -> u64 {
        self.posted.saturating_add(1)
    }

    fn step(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        if self.disagrees {
            bail!("the node stopped following; see the alert in its log");
        }
        let input: Input = borsh::from_slice(bytes).context("decoding the input")?;
        if input.step <= self.live.step() {
            return Ok(());
        }
        if self.live.step().checked_add(1) != Some(input.step) {
            bail!(
                "step {} does not follow step {}",
                input.step,
                self.live.step()
            );
        }
        // From here on a failure leaves the state part of the way through
        // a step, so nothing more may be built on it.
        let output = match self.live.run(&input) {
            Ok(output) => output,
            Err(error) => {
                self.stop();
                error!(step = input.step, %error, "ALERT: a step cannot be applied; the node stops following");
                return Err(error);
            }
        };
        if input.seal.is_some() {
            self.record_batch()?;
        }
        if !input.markets.is_empty() {
            self.publish_homes();
        }
        self.report(&input, &output);
        self.publish_status();
        Ok(())
    }

    /// Keeps the header of the batch the last step sealed, with the leaves
    /// of its withdrawals root.
    fn record_batch(&mut self) -> anyhow::Result<()> {
        let Some(sealed) = self.live.sealed()? else {
            bail!("the step sealed no batch");
        };
        let record = BatchRecord {
            id: sealed.header.batchId,
            header: sealed.header.abi_encode(),
            withdrawals: sealed.withdrawals,
            first_step: sealed.first_step,
            last_step: sealed.last_step,
            bitmap: Vec::new(),
            signature: Vec::new(),
        };
        self.live.put_batch(record.id, &borsh::to_vec(&record)?)?;
        self.note_withdrawals(&record);
        Ok(())
    }

    fn note_withdrawals(&mut self, record: &BatchRecord) {
        for withdrawal in &record.withdrawals {
            self.withdrawals
                .entry(withdrawal.account)
                .or_default()
                .push(Granted {
                    batch_id: record.id,
                    index: withdrawal.index,
                    to: withdrawal.to,
                    token: withdrawal.token,
                    amount: withdrawal.amount,
                });
        }
    }

    fn record(&self, id: u64) -> anyhow::Result<Option<BatchRecord>> {
        let Some(bytes) = self.live.batch_bytes(id)? else {
            return Ok(None);
        };
        Ok(Some(
            borsh::from_slice(&bytes).context("decoding a batch record")?,
        ))
    }

    fn posted(&mut self, id: u64, hash: B256) -> Compared {
        if self.disagrees {
            return Compared::Differs;
        }
        if id <= self.posted {
            return Compared::Agrees;
        }
        let record = match self.record(id) {
            Ok(Some(record)) => record,
            Ok(None) => return Compared::NotYet,
            Err(error) => {
                error!(%error, batch = id, "reading a batch record failed");
                return Compared::NotYet;
            }
        };
        if keccak256(&record.header) != hash {
            self.stop();
            error!(
                batch = id,
                ours = %keccak256(&record.header),
                on_l1 = %hash,
                "ALERT: the batch on L1 is not the one this node computed"
            );
            self.publish_status();
            return Compared::Differs;
        }
        let state_root = BatchHeader::abi_decode(&record.header)
            .map(|header| header.stateRoot)
            .unwrap_or_default();
        self.posted = id;
        self.emit(EventBody::Progress(Progress::Posted {
            batch_id: id,
            state_root,
        }));
        self.publish_status();
        Compared::Agrees
    }

    /// Brings the finalized copy closer to the last step of the last final
    /// batch, a few steps at a time so that commands are not kept waiting.
    fn advance_finalized(&mut self) -> anyhow::Result<()> {
        if self.finalized.batches_sealed() >= self.final_tip {
            return Ok(());
        }
        let Some(record) = self.record(self.final_tip)? else {
            return Ok(());
        };
        for _ in 0..FINALIZED_STRIDE {
            let next = self
                .finalized
                .step()
                .checked_add(1)
                .context("step number overflow")?;
            if next > record.last_step {
                break;
            }
            let bytes = self
                .live
                .input_bytes(next)?
                .with_context(|| format!("the log lacks the input of step {next}"))?;
            let input: Input = borsh::from_slice(&bytes).context("decoding an input")?;
            self.finalized.run(&input)?;
        }
        if self.finalized.step() == record.last_step {
            info!(
                batch = self.final_tip,
                "the finalized copy is at the last final batch"
            );
        }
        Ok(())
    }

    // -------------------------------------------------------------- events

    fn emit(&mut self, body: EventBody) {
        self.seq = self.seq.saturating_add(1);
        // No receiver is not an error: nobody is subscribed.
        let _ = self.events.send(Arc::new(Event {
            seq: self.seq,
            body,
        }));
    }

    fn publish_status(&self) {
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        status.seq = self.seq;
        status.round = self.live.step();
        status.posted_batch = (self.posted > 0).then_some(self.posted);
        status.finalized_batch = (self.final_tip > 0).then_some(self.final_tip);
    }

    fn publish_homes(&self) {
        let homes = self.live.settlement().meta().homes.clone();
        *self.homes.write().unwrap_or_else(PoisonError::into_inner) = homes;
    }

    fn address(&self, id: gothamdex_engine::account::AccountId) -> Option<Address> {
        self.live
            .settlement()
            .accounts()
            .get(id)
            .map(|account| account.address)
    }

    /// Every level of a book, bids then asks.
    fn levels(&self, market: MarketId) -> (Side, Side) {
        let depth =
            usize::try_from(self.live.settlement().config.params.book_ticks).unwrap_or(usize::MAX);
        let book = self
            .live
            .settlement()
            .meta()
            .homes
            .get(&market)
            .and_then(|shard| self.live.shard(*shard))
            .and_then(|shard| shard.book(market));
        let side = |is_buy: bool| -> Side {
            book.map(|book| book.depth(is_buy, depth).into_iter().collect())
                .unwrap_or_default()
        };
        (side(true), side(false))
    }

    /// Turns what a step did into events, in a fixed order: for each
    /// micro-batch what became of its messages, then for each shard its
    /// fills, closed orders and trades, then the books, then the accounts
    /// that were touched.
    fn report(&mut self, input: &Input, output: &StepOutput) {
        let mut touched: Vec<Address> = Vec::new();
        // Balances and positions that may have gone to nothing, which the
        // engine then no longer keeps: they are told as zero.
        let mut spent = Spent::default();
        for deposit in &input.deposits {
            touched.push(deposit.account);
        }
        for forced in &input.forced {
            touched.push(forced.account);
        }
        for (batch, verdicts) in input.batches.iter().zip(&output.verdicts) {
            let origin = MicroBatchRef {
                shard: batch.shard,
                start: batch.start,
                height: batch.height,
            };
            for (signed, verdict) in batch.actions.iter().zip(verdicts) {
                let account = signed.action.account();
                touched.push(account);
                if let (Verdict::Accepted, Action::Withdraw(request)) = (verdict, &signed.action) {
                    spent.tokens.push((account, request.token));
                }
                let change = match (verdict, &signed.action) {
                    (Verdict::Accepted, Action::Order(order)) => AccountChange::OrderAccepted {
                        market: order.market,
                        nonce: order.nonce,
                        is_buy: order.isBuy,
                        price: order.price,
                        qty: order.qty,
                    },
                    (Verdict::Rejected(reject), action) => {
                        let Some(nonce) = nonce_of(action) else {
                            continue;
                        };
                        AccountChange::OrderRejected {
                            nonce,
                            reason: reject_reason(*reject),
                        }
                    }
                    (Verdict::Accepted, _) => continue,
                };
                self.emit(EventBody::Account(AccountUpdate {
                    origin: Some(origin),
                    account,
                    change,
                }));
            }
        }
        for outcome in &output.outcomes {
            self.report_outcome(outcome, output, &mut touched, &mut spent);
        }
        self.report_books();
        touched.sort_unstable();
        touched.dedup();
        for account in touched {
            self.report_account(account);
        }
        self.report_spent(spent);
    }

    fn report_outcome(
        &mut self,
        outcome: &Outcome,
        output: &StepOutput,
        touched: &mut Vec<Address>,
        spent: &mut Spent,
    ) {
        let origin = MicroBatchRef {
            shard: outcome.shard,
            start: outcome.start,
            height: outcome.height,
        };
        for fill in &outcome.fills {
            let Some(account) = self.address(fill.key.account) else {
                continue;
            };
            touched.push(account);
            let settlement = self.live.settlement();
            let config = &settlement.config;
            match config.market(fill.key.market).and_then(|spec| spec.spot) {
                Some(pair) => {
                    for id in [pair.base, config.params.settlement_token] {
                        if let Some(token) = config.token(id) {
                            spent.tokens.push((account, token.address));
                        }
                    }
                }
                None => spent.positions.push((account, fill.key.market)),
            }
            // Whoever referred the one who took is paid a part of the fee.
            if !fill.maker
                && let Some(referrer) = settlement
                    .accounts()
                    .get(fill.key.account)
                    .and_then(|account| account.referrer)
            {
                touched.push(referrer);
            }
            self.emit(EventBody::Account(AccountUpdate {
                origin: Some(origin),
                account,
                change: AccountChange::Fill {
                    nonce: fill.key.nonce,
                    price: fill.price,
                    qty: fill.qty,
                },
            }));
            if fill.left == 0 {
                self.emit(EventBody::Account(AccountUpdate {
                    origin: Some(origin),
                    account,
                    change: AccountChange::OrderClosed {
                        nonce: fill.key.nonce,
                        reason: CloseReason::Filled,
                    },
                }));
            }
            // A trade is told once, from the side of the order that took.
            if !fill.maker {
                self.emit(EventBody::Trade(Trade {
                    origin,
                    market: fill.key.market,
                    price: fill.price,
                    qty: fill.qty,
                    taker_is_buy: fill.is_buy,
                    time_ms: output.time_ms,
                }));
            }
        }
        for closed in &outcome.closed {
            let Some(account) = self.address(closed.key.account) else {
                continue;
            };
            touched.push(account);
            let reason = match closed.reason {
                flow::CloseReason::Expired => CloseReason::Expired,
                flow::CloseReason::IocRemainder => CloseReason::Remainder,
                flow::CloseReason::Cancelled
                | flow::CloseReason::PostOnlyCross
                | flow::CloseReason::OutOfRange
                | flow::CloseReason::MarketClosed => CloseReason::Cancelled,
            };
            self.emit(EventBody::Account(AccountUpdate {
                origin: Some(origin),
                account,
                change: AccountChange::OrderClosed {
                    nonce: closed.key.nonce,
                    reason,
                },
            }));
        }
        // One node settles a micro-batch in the step that carries it.
        self.emit(EventBody::Progress(Progress::Settled {
            origin,
            round: output.step,
        }));
    }

    /// Compares every book with what the stream last said of it and tells
    /// each level that changed.
    fn report_books(&mut self) {
        let markets: Vec<(MarketId, ShardId)> = self
            .live
            .settlement()
            .meta()
            .homes
            .iter()
            .map(|(market, shard)| (*market, *shard))
            .collect();
        for (market, shard) in markets {
            let (bids, asks) = self.levels(market);
            let (old_bids, old_asks) = self.books.remove(&market).unwrap_or_default();
            // The stream names a book change by the micro-batch it came
            // from; the books are compared once a step, so the height is
            // that of the shard's last micro-batch.
            let origin = MicroBatchRef {
                shard,
                start: 0,
                height: self.live.step(),
            };
            for (is_bid, old, new) in [(true, &old_bids, &bids), (false, &old_asks, &asks)] {
                let mut deltas = Vec::new();
                for (price, qty) in new {
                    if old.get(price) != Some(qty) {
                        deltas.push((*price, lots(*qty)));
                    }
                }
                for price in old.keys() {
                    if !new.contains_key(price) {
                        deltas.push((*price, 0));
                    }
                }
                for (price, qty) in deltas {
                    self.emit(EventBody::Book(BookDelta {
                        origin,
                        market,
                        is_bid,
                        price,
                        qty,
                    }));
                }
            }
            self.books.insert(market, (bids, asks));
        }
    }

    fn balances(&self, account: &Account) -> Vec<Balance> {
        let config = &self.live.settlement().config;
        // What open spot orders hold. The margin of perp positions is not
        // a part of any one balance and is not shown here.
        let held = spot::held(account, config).unwrap_or_default();
        account
            .balances
            .iter()
            .filter_map(|(id, amount)| {
                let token = config.token(*id)?.address;
                Some(Balance {
                    token,
                    // A balance below zero is a debt the positions cover;
                    // the stream shows what can be held, which is none.
                    total: u128::try_from(*amount).unwrap_or(0),
                    reserved: held.get(id).copied().unwrap_or(0),
                })
            })
            .collect()
    }

    fn positions(&self, account: &Account) -> Vec<Position> {
        let config = &self.live.settlement().config;
        account
            .positions
            .iter()
            .map(|position| {
                let unit = config
                    .market(position.market)
                    .map_or(1, |spec| u128::from(spec.unit.max(1)));
                let lots = u128::from(position.size.unsigned_abs()).max(1);
                let entry = position
                    .cost
                    .unsigned_abs()
                    .checked_div(lots.saturating_mul(unit))
                    .unwrap_or(0);
                Position {
                    market: position.market,
                    size: position.size,
                    entry_price: u64::try_from(entry).unwrap_or(u64::MAX),
                }
            })
            .collect()
    }

    fn report_account(&mut self, address: Address) {
        let Some(account) = self.live.account(address) else {
            return;
        };
        let balances = self.balances(account);
        let positions = self.positions(account);
        for balance in balances {
            self.emit(EventBody::Account(AccountUpdate {
                origin: None,
                account: address,
                change: AccountChange::Balance {
                    token: balance.token,
                    total: balance.total,
                    reserved: balance.reserved,
                },
            }));
        }
        for position in positions {
            self.emit(EventBody::Account(AccountUpdate {
                origin: None,
                account: address,
                change: AccountChange::Position {
                    market: position.market,
                    size: position.size,
                    entry_price: position.entry_price,
                },
            }));
        }
    }

    /// Tells as zero each of the balances and positions named that the
    /// account no longer has.
    fn report_spent(&mut self, mut spent: Spent) {
        spent.tokens.sort_unstable();
        spent.tokens.dedup();
        spent.positions.sort_unstable();
        spent.positions.dedup();
        for (address, token) in spent.tokens {
            let Some(account) = self.live.account(address) else {
                continue;
            };
            let config = &self.live.settlement().config;
            let held = config
                .tokens
                .iter()
                .find(|listed| listed.address == token)
                .is_some_and(|listed| account.balance(listed.id) != 0);
            if !held {
                self.emit(EventBody::Account(AccountUpdate {
                    origin: None,
                    account: address,
                    change: AccountChange::Balance {
                        token,
                        total: 0,
                        reserved: 0,
                    },
                }));
            }
        }
        for (address, market) in spent.positions {
            let Some(account) = self.live.account(address) else {
                continue;
            };
            if account.size(market) == 0 {
                self.emit(EventBody::Account(AccountUpdate {
                    origin: None,
                    account: address,
                    change: AccountChange::Position {
                        market,
                        size: 0,
                        entry_price: 0,
                    },
                }));
            }
        }
    }

    // ------------------------------------------------------------- queries

    fn book(&self, market: MarketId) -> Result<BookSnapshot, QueryError> {
        if !self.live.settlement().meta().homes.contains_key(&market) {
            return Err(QueryError::UnknownMarket);
        }
        let (bids, asks) = self.levels(market);
        let level = |(price, qty): (&u64, &u128)| Level {
            price: *price,
            qty: lots(*qty),
        };
        let meta = self.live.settlement().meta();
        let state = meta.markets.get(&market);
        Ok(BookSnapshot {
            market,
            seq: self.seq,
            // Best first on both sides.
            bids: bids.iter().rev().map(level).collect(),
            asks: asks.iter().map(level).collect(),
            oracle_price: meta.prices.get(&market).copied(),
            mark_price: meta.marks.get(&market).copied(),
            last_price: state.map(|state| state.last).filter(|last| *last > 0),
            open_interest: state.map_or(0, |state| state.open_interest),
        })
    }

    fn account(&self, address: Address) -> Result<AccountSnapshot, QueryError> {
        let account = self
            .live
            .account(address)
            .ok_or(QueryError::UnknownAccount)?;
        let settlement = self.live.settlement();
        let fees = settlement
            .accounts()
            .id(address)
            .and_then(|id| settlement.fee_status(id).ok())
            .map(|status| AccountFees {
                volume: status.traded,
                maker_volume: status.made,
                all_maker_volume: status.all_made,
                discount_bps: status.discount_bps,
                maker_rebate: status.rebated,
                referrer: status.referrer,
                referrer_share_bps: status.referrer_share_bps,
            })
            .unwrap_or_default();
        Ok(AccountSnapshot {
            account: address,
            seq: self.seq,
            cancel_epoch: account.cancel_epoch,
            balances: self.balances(account),
            orders: account
                .orders
                .iter()
                .map(|order| OpenOrder {
                    market: order.market,
                    nonce: order.nonce,
                    is_buy: order.is_buy,
                    price: order.price,
                    // The engine keeps what is left of an order, not what
                    // it began with.
                    qty: order.qty,
                    filled: 0,
                })
                .collect(),
            stops: account
                .triggers
                .iter()
                .map(|stop| Stop {
                    market: stop.market,
                    nonce: stop.nonce,
                    is_buy: stop.is_buy,
                    trigger_price: stop.trigger_price,
                    trigger_above: stop.above,
                    price: stop.price,
                    qty: stop.qty,
                    flags: stop.flags,
                })
                .collect(),
            positions: self.positions(account),
            lp_shares: account.lp_shares,
            lp_shares_leaving: account.lp_locked,
            fees,
        })
    }

    fn proof(&self, request: ProofRequest) -> Result<Proof, ProofError> {
        if self.disagrees {
            return Err(ProofError::NotSynced);
        }
        match request {
            ProofRequest::Withdrawal {
                batch_id,
                account,
                index,
            } => {
                if batch_id == 0 || batch_id > self.final_tip {
                    return Err(ProofError::NotFinalized);
                }
                let record = self
                    .record(batch_id)
                    .ok()
                    .flatten()
                    .ok_or(ProofError::NotSynced)?;
                let place = record
                    .withdrawals
                    .iter()
                    .position(|w| w.index == index && w.account == account)
                    .ok_or(ProofError::UnknownWithdrawal)?;
                let withdrawal = record
                    .withdrawals
                    .get(place)
                    .ok_or(ProofError::UnknownWithdrawal)?;
                let path = merkle::withdrawal_proof(&record.withdrawals, place)
                    .ok_or(ProofError::UnknownWithdrawal)?;
                let header =
                    BatchHeader::abi_decode(&record.header).map_err(|_| ProofError::NotSynced)?;
                Ok(Proof {
                    batch_id,
                    root: header.withdrawalsRoot,
                    leaf: (
                        U256::from(withdrawal.index),
                        withdrawal.account,
                        withdrawal.to,
                        withdrawal.token,
                        U256::from(withdrawal.amount),
                    )
                        .abi_encode()
                        .into(),
                    proof: join(&path),
                })
            }
            ProofRequest::Account { account } => {
                let batch_id = self.final_copy()?;
                let (leaf, path) = self
                    .finalized
                    .account_proof(account)
                    .map_err(|_| ProofError::NotSynced)?
                    .ok_or(ProofError::UnknownAccount)?;
                Ok(Proof {
                    batch_id,
                    root: self.finalized.accounts_root(),
                    leaf: leaf.into(),
                    proof: join(&path),
                })
            }
            ProofRequest::Price { market } => {
                let batch_id = self.final_copy()?;
                let settlement = self.finalized.settlement();
                let meta = settlement.meta();
                let config = &settlement.config;
                let path = merkle::price_proof(&meta.prices, config, &meta.markets, market)
                    .map_err(|_| ProofError::NotSynced)?
                    .ok_or(ProofError::UnknownMarket)?;
                let root = merkle::prices_root(&meta.prices, config, &meta.markets)
                    .map_err(|_| ProofError::NotSynced)?;
                let price = meta
                    .prices
                    .get(&market)
                    .copied()
                    .ok_or(ProofError::UnknownMarket)?;
                let unit = config.market(market).ok_or(ProofError::UnknownMarket)?.unit;
                let sums = meta
                    .markets
                    .get(&market)
                    .map(gothamdex_engine::perp::MarketState::sums)
                    .unwrap_or_default();
                // `EscapeHatch.Price`: market, price, unit, fundingLong,
                // fundingShort.
                let leaf = (
                    U256::from(market),
                    U256::from(price),
                    U256::from(unit),
                    alloy_primitives::I256::try_from(sums.long).unwrap_or_default(),
                    alloy_primitives::I256::try_from(sums.short).unwrap_or_default(),
                )
                    .abi_encode();
                Ok(Proof {
                    batch_id,
                    root,
                    leaf: leaf.into(),
                    proof: join(&path),
                })
            }
        }
    }

    /// The batch the finalized copy stands at, when that is the last final
    /// one.
    fn final_copy(&self) -> Result<u64, ProofError> {
        if self.final_tip == 0 {
            return Err(ProofError::NotFinalized);
        }
        let at = self.finalized.batches_sealed();
        let last_step = self
            .record(self.final_tip)
            .ok()
            .flatten()
            .map(|record| record.last_step);
        if at != self.final_tip || last_step != Some(self.finalized.step()) {
            return Err(ProofError::NotSynced);
        }
        Ok(at)
    }
}

/// Nodes of a path side by side, 32 bytes each.
fn join(path: &[B256]) -> Bytes {
    let mut bytes = Vec::with_capacity(path.len().saturating_mul(32));
    for node in path {
        bytes.extend_from_slice(node.as_slice());
    }
    bytes.into()
}
