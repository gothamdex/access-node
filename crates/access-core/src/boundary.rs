//! The boundary between the core and the API of the access node.
//!
//! The core follows the validators: it receives micro-batches and rounds,
//! replays the engine and keeps the state. The API serves the apps: REST,
//! WebSocket, history. The API reaches the core only through [`Core`]:
//!
//! - it hands in signed messages with [`Core::submit`];
//! - it reads what happened from one ordered stream of [`Event`]s;
//! - it asks for the present state of a book or an account, and for proofs.
//!
//! Version 0. The shapes of accounts and positions grow with the engine.
//!
//! # Following the stream
//!
//! Every event has a number, `seq`, one higher than the event before. A
//! snapshot says up to which `seq` it is complete. To follow a book or an
//! account: subscribe, take the snapshot, then apply the events whose `seq`
//! is higher than the snapshot's. A subscriber that is too slow loses
//! events and is told so ([`StreamError::Lagged`]); it then takes the
//! snapshots again.
//!
//! # What is final
//!
//! A trade is first reported when its shard has matched it. It is final for
//! the exchange only once a settlement round has applied it, which
//! [`Progress::Settled`] reports. A micro-batch that is matched and not
//! settled in time is void: [`Progress::Voided`] reports it, and what was
//! reported for it must be taken back. The API must not show a matched
//! trade as final.

use std::future::Future;
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes};
use gothamdex_types::auth::{AuthError, SignedAction};
use gothamdex_types::batch::{MarketId, ShardId};
use tokio::sync::broadcast;

/// What the API can ask of the core.
pub trait Core: Send + Sync + 'static {
    /// Hands a signed message to the validators of the shard that handles
    /// it. The receipt says the message was passed on, not that it was
    /// accepted: what became of it arrives as [`AccountChange`] events.
    fn submit(
        &self,
        action: SignedAction,
    ) -> impl Future<Output = Result<Receipt, SubmitError>> + Send;

    /// The stream of events, from now on.
    fn subscribe(&self) -> Subscription;

    /// The order book of a market as it is now.
    fn book(
        &self,
        market: MarketId,
    ) -> impl Future<Output = Result<BookSnapshot, QueryError>> + Send;

    /// An account as it is now.
    fn account(
        &self,
        account: Address,
    ) -> impl Future<Output = Result<AccountSnapshot, QueryError>> + Send;

    /// The withdrawals granted to an account, oldest first. Each is paid
    /// on L1 against a proof, once its batch is final there. Empty for an
    /// account the core does not know.
    fn withdrawals(
        &self,
        account: Address,
    ) -> impl Future<Output = Result<Vec<Granted>, QueryError>> + Send;

    /// What a batch was sealed with, for whoever replays the exchange
    /// itself and trusts no node: the header, which L1 holds the hash of.
    /// `None` for a batch the core does not hold.
    fn batch_data(
        &self,
        id: u64,
    ) -> impl Future<Output = Result<Option<BatchData>, QueryError>> + Send;

    /// The input of a step as the validators logged it: every step of a
    /// batch, applied in order, gives the header of the batch. `None` for a
    /// step the core does not hold.
    fn step_input(
        &self,
        step: u64,
    ) -> impl Future<Output = Result<Option<Bytes>, QueryError>> + Send;

    /// A Merkle proof that the L1 contracts accept.
    fn proof(
        &self,
        request: ProofRequest,
    ) -> impl Future<Output = Result<Proof, ProofError>> + Send;

    /// How far the core has followed the validators and L1.
    fn status(&self) -> Status;
}

/// A micro-batch, named the way the validators name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MicroBatchRef {
    pub shard: ShardId,
    /// How many times the shard has been reset.
    pub start: u32,
    pub height: u64,
}

/// The message was passed on to the validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// The EIP-712 signing hash of the message. It names the message in
    /// later events and makes a second submission recognisable.
    pub id: B256,
    /// The shard the message went to; `None` for a message that concerns
    /// the account and no market.
    pub shard: Option<ShardId>,
}

/// Why a message was not passed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError {
    /// The signature or the scheme is not valid.
    Invalid(AuthError),
    /// The message has a field with a value that is never valid.
    Malformed,
    /// The market is not listed.
    UnknownMarket,
    /// The same message was handed in before.
    Duplicate,
    /// No validator of the shard is connected right now.
    Unavailable,
    /// Too many messages are waiting; try again later.
    Busy,
}

/// One thing that happened, in the order in which it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// One higher than the event before. Starts at 1.
    pub seq: u64,
    pub body: EventBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBody {
    Trade(Trade),
    Book(BookDelta),
    Account(AccountUpdate),
    Progress(Progress),
}

/// Two orders were matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trade {
    /// The micro-batch that matched them. See "What is final" above.
    pub origin: MicroBatchRef,
    pub market: MarketId,
    /// In ticks of the market.
    pub price: u64,
    /// In lots of the market.
    pub qty: u64,
    pub taker_is_buy: bool,
    /// Time of the micro-batch, Unix milliseconds.
    pub time_ms: u64,
}

/// One price level of a book changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookDelta {
    pub origin: MicroBatchRef,
    pub market: MarketId,
    pub is_bid: bool,
    pub price: u64,
    /// The whole quantity now resting at the price; 0 removes the level.
    pub qty: u64,
}

/// Something changed for one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountUpdate {
    /// The micro-batch that caused it; `None` for changes that come from
    /// L1, such as a deposit.
    pub origin: Option<MicroBatchRef>,
    pub account: Address,
    pub change: AccountChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountChange {
    /// The order was taken. What is matched at once follows as `Fill`s;
    /// the rest rests in the book until an `OrderClosed`.
    OrderAccepted {
        market: MarketId,
        nonce: u64,
        is_buy: bool,
        price: u64,
        qty: u64,
    },
    OrderRejected {
        nonce: u64,
        reason: RejectReason,
    },
    /// Part or all of the order was matched.
    Fill {
        nonce: u64,
        price: u64,
        qty: u64,
    },
    /// The order is no longer in the book.
    OrderClosed {
        nonce: u64,
        reason: CloseReason,
    },
    /// The balance of a token, in its smallest unit. `reserved` is the part
    /// held for open orders and positions.
    Balance {
        token: Address,
        total: u128,
        reserved: u128,
    },
    /// The position in a perp market: lots, negative for short.
    Position {
        market: MarketId,
        size: i64,
        entry_price: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    InsufficientCollateral,
    PostOnlyWouldMatch,
    ReduceOnlyWouldIncrease,
    Expired,
    WrongEpoch,
    NonceUsed,
    UnknownMarket,
    /// A reason this version of the boundary has no name for.
    Other(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Filled,
    Cancelled,
    Expired,
    /// Immediate-or-cancel: the rest was not matched.
    Remainder,
}

/// How far a result has come on its way to being final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// A settlement round applied the results of the micro-batch. From now
    /// on they are final for the exchange.
    Settled { origin: MicroBatchRef, round: u64 },
    /// The micro-batch will not be settled. Its trades did not happen. The
    /// books of `markets` and the accounts that had events for it must be
    /// read again from snapshots.
    Voided {
        origin: MicroBatchRef,
        markets: Vec<MarketId>,
    },
    /// A batch header is on L1 and its challenge window is running.
    Posted { batch_id: u64, state_root: B256 },
    /// The challenge window of the batch has passed. Withdrawals of the
    /// batch can be claimed.
    Finalized { batch_id: u64 },
}

/// The stream of events for one reader.
#[derive(Debug)]
pub struct Subscription {
    events: broadcast::Receiver<Arc<Event>>,
}

/// Why the stream has no next event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The reader was too slow and this many events are lost to it. The
    /// stream goes on with the oldest event still held; the reader must
    /// take its snapshots again.
    Lagged { missed: u64 },
    /// The core has stopped.
    Closed,
}

impl Subscription {
    /// For implementations of [`Core`].
    #[must_use]
    pub const fn new(events: broadcast::Receiver<Arc<Event>>) -> Self {
        Self { events }
    }

    /// Waits for the next event.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError::Lagged`] once when events were lost, and
    /// [`StreamError::Closed`] when the core has stopped.
    pub async fn next(&mut self) -> Result<Arc<Event>, StreamError> {
        self.events.recv().await.map_err(|error| match error {
            broadcast::error::RecvError::Lagged(missed) => StreamError::Lagged { missed },
            broadcast::error::RecvError::Closed => StreamError::Closed,
        })
    }
}

/// One price level: the whole quantity resting at a price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level {
    pub price: u64,
    pub qty: u64,
}

/// A book as it is after event `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookSnapshot {
    pub market: MarketId,
    /// Every event up to and including this one is in the snapshot.
    pub seq: u64,
    /// Best price first: highest bid, lowest ask.
    pub bids: Vec<Level>,
    pub asks: Vec<Level>,
    /// Reference price of the market, in ticks; none before the first.
    pub oracle_price: Option<u64>,
    /// Price positions are valued at, in ticks; none before the first.
    pub mark_price: Option<u64>,
    /// Price of the last trade, in ticks; none before the first.
    pub last_price: Option<u64>,
    /// Lots held long, which is also the lots held short.
    pub open_interest: u128,
}

/// An account as it is after event `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub account: Address,
    /// Every event up to and including this one is in the snapshot.
    pub seq: u64,
    /// The epoch an order of the account must name to be taken.
    pub cancel_epoch: u32,
    pub balances: Vec<Balance>,
    pub orders: Vec<OpenOrder>,
    /// Orders that wait for the mark price.
    pub stops: Vec<Stop>,
    pub positions: Vec<Position>,
    /// Shares of the LP vault the account holds, with those it asked to be
    /// paid for, and of them those still waiting.
    pub lp_shares: u128,
    pub lp_shares_leaving: u128,
    pub fees: AccountFees,
}

/// Where an account stands with the fees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountFees {
    /// What the account traded in the last 14 days, in the settlement
    /// token, a spot trade counted twice; and what of its trades it made.
    pub volume: u128,
    pub maker_volume: u128,
    /// What all accounts made in that time.
    pub all_maker_volume: u128,
    /// What its tier takes off its fees, in basis points.
    pub discount_bps: u32,
    /// Whether it gets the maker rebate now.
    pub maker_rebate: bool,
    pub referrer: Option<Address>,
    /// What it keeps of the referrals of those it referred, in basis
    /// points.
    pub referrer_share_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Balance {
    pub token: Address,
    pub total: u128,
    pub reserved: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOrder {
    pub market: MarketId,
    pub nonce: u64,
    pub is_buy: bool,
    pub price: u64,
    pub qty: u64,
    pub filled: u64,
}

/// A withdrawal the engine granted: a leaf under the withdrawals root of
/// batch `batch_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted {
    pub batch_id: u64,
    /// Counts every withdrawal since genesis, from 0.
    pub index: u64,
    /// L1 address that receives the funds.
    pub to: Address,
    pub token: Address,
    pub amount: u128,
}

/// An order that is placed when the mark price reaches `trigger_price`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stop {
    pub market: MarketId,
    pub nonce: u64,
    pub is_buy: bool,
    pub trigger_price: u64,
    /// Placed at or above the trigger price; otherwise at or below.
    pub trigger_above: bool,
    /// Limit price of the order it places.
    pub price: u64,
    pub qty: u64,
    pub flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub market: MarketId,
    /// In lots; negative for short.
    pub size: i64,
    pub entry_price: u64,
}

/// Why a snapshot cannot be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryError {
    UnknownMarket,
    /// The account has never held anything.
    UnknownAccount,
    /// The core is still catching up with the validators.
    NotSynced,
}

/// A sealed batch as a node serves it to whoever replays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchData {
    /// `abi.encode(header)`.
    pub header: Bytes,
    /// Bitmap of the certificate the batch was posted with; empty when the
    /// core does not hold it.
    pub signers: Bytes,
}

/// Which proof is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofRequest {
    /// The account under the state root of the last finalized batch: what
    /// the escape hatch needs.
    Account { account: Address },
    /// One withdrawal under the withdrawals root of a finalized batch:
    /// what `Vault.withdraw` needs.
    Withdrawal {
        batch_id: u64,
        account: Address,
        /// `index` of the withdrawal: its number among all withdrawals
        /// since genesis.
        index: u64,
    },
    /// The price of a market under the prices root of the last finalized
    /// batch: what the escape hatch needs for each position of an account.
    Price { market: MarketId },
}

/// A Merkle proof with what it proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub batch_id: u64,
    /// The root on L1 the proof leads to.
    pub root: B256,
    /// The leaf, encoded as the contract expects it.
    pub leaf: Bytes,
    /// The proof, encoded as the contract expects it.
    pub proof: Bytes,
}

/// Why a proof cannot be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    UnknownAccount,
    UnknownWithdrawal,
    /// The market has no price in the last finalized batch.
    UnknownMarket,
    /// The batch is not finalized on L1 yet; a proof against it would not
    /// be accepted.
    NotFinalized,
    NotSynced,
}

/// How far the core has followed the validators and L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Status {
    /// Number of the last event. 0 before the first.
    pub seq: u64,
    /// The last settlement round applied.
    pub round: u64,
    /// The last batch whose header is on L1.
    pub posted_batch: Option<u64>,
    /// The last batch whose challenge window has passed.
    pub finalized_batch: Option<u64>,
    /// Whether the core is up to date with the validators. Snapshots and
    /// proofs are refused while it is not.
    pub synced: bool,
}
