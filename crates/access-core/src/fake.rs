//! A core that tests script by hand.
//!
//! [`FakeCore`] implements [`Core`] without validators, an engine or a
//! state tree. A test lists markets, hands in messages, and says what
//! happens with [`FakeCore::emit`]. The fake keeps books and accounts in
//! step with the events it is told to emit, so a snapshot followed by the
//! later events gives the same picture as the events alone, which is what
//! an API must rely on.
//!
//! It checks signatures like the real core, so tests need signed messages:
//! [`TestWallet`] signs them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::Eip712Domain;
use gothamdex_types::auth::{AuthScheme, SigScheme, SignedAction, verify};
use gothamdex_types::batch::{MarketId, ShardId};
use gothamdex_types::eip712::{Action, domain};
use k256::ecdsa::SigningKey;
use tokio::sync::broadcast;

use crate::boundary::{
    AccountChange, AccountFees, AccountSnapshot, Balance, BatchData, BookDelta, BookSnapshot, Core,
    Event, EventBody, Granted, Level, OpenOrder, Position, Progress, Proof, ProofError,
    ProofRequest, QueryError, Receipt, Status, SubmitError, Subscription,
};

/// How many events the fake holds for a slow reader unless told otherwise.
pub const DEFAULT_CAPACITY: usize = 1024;

/// A key that signs test messages. Never use one of these keys for funds.
#[derive(Debug, Clone)]
pub struct TestWallet {
    key: SigningKey,
}

impl TestWallet {
    /// A wallet from a seed: the same seed gives the same address.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is 0, which is not a valid key.
    #[must_use]
    pub fn new(seed: u8) -> Self {
        let mut secret = [0_u8; 32];
        secret[31] = seed;
        let key = SigningKey::from_bytes(&secret.into()).expect("a seed above 0 is a valid key");
        Self { key }
    }

    #[must_use]
    pub fn address(&self) -> Address {
        Address::from_private_key(&self.key)
    }

    /// Signs `action` the way a wallet does: EIP-712, `r ‖ s ‖ v`.
    ///
    /// # Panics
    ///
    /// Panics if the signing library fails, which it does not for a valid
    /// key and a 32-byte hash.
    #[must_use]
    pub fn sign(&self, domain: &Eip712Domain, action: Action) -> SignedAction {
        let hash = action.signing_hash(domain);
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(hash.as_slice())
            .expect("signing a 32-byte hash");
        let mut raw = signature.to_bytes().to_vec();
        raw.push(27 + recovery.to_byte());
        SignedAction {
            auth: AuthScheme::Eoa,
            sig_scheme: SigScheme::EcdsaSecp256k1,
            action,
            signature: Bytes::from(raw),
        }
    }
}

#[derive(Debug, Default)]
struct Book {
    bids: BTreeMap<u64, u64>,
    asks: BTreeMap<u64, u64>,
}

#[derive(Debug)]
struct State {
    status: Status,
    available: bool,
    markets: BTreeMap<MarketId, ShardId>,
    books: BTreeMap<MarketId, Book>,
    accounts: BTreeMap<Address, AccountSnapshot>,
    proofs: BTreeMap<ProofRequest, Proof>,
    submitted: Vec<(B256, SignedAction)>,
}

/// See the module documentation.
#[derive(Debug)]
pub struct FakeCore {
    domain: Eip712Domain,
    state: Mutex<State>,
    events: broadcast::Sender<Arc<Event>>,
}

impl FakeCore {
    /// A fake core for one deployment: signatures must be made for this
    /// chain and this Vault. It starts synced, available and empty.
    #[must_use]
    pub fn new(chain_id: u64, vault: Address) -> Self {
        Self::with_capacity(chain_id, vault, DEFAULT_CAPACITY)
    }

    /// As [`FakeCore::new`], holding `capacity` events for a slow reader.
    /// A small capacity makes a reader lag in a test.
    #[must_use]
    pub fn with_capacity(chain_id: u64, vault: Address, capacity: usize) -> Self {
        let (events, _) = broadcast::channel(capacity);
        Self {
            domain: domain(chain_id, vault),
            state: Mutex::new(State {
                status: Status {
                    synced: true,
                    ..Status::default()
                },
                available: true,
                markets: BTreeMap::new(),
                books: BTreeMap::new(),
                accounts: BTreeMap::new(),
                proofs: BTreeMap::new(),
                submitted: Vec::new(),
            }),
            events,
        }
    }

    /// The domain test messages must be signed for.
    #[must_use]
    pub const fn domain(&self) -> &Eip712Domain {
        &self.domain
    }

    /// Lists a market, handled by `shard`, with an empty book.
    pub fn list_market(&self, market: MarketId, shard: ShardId) {
        let mut state = self.lock();
        state.markets.insert(market, shard);
        state.books.entry(market).or_default();
    }

    /// Whether a validator is connected: while not, messages are refused
    /// with [`SubmitError::Unavailable`].
    pub fn set_available(&self, available: bool) {
        self.lock().available = available;
    }

    /// Whether the core is up to date: while not, snapshots and proofs are
    /// refused.
    pub fn set_synced(&self, synced: bool) {
        self.lock().status.synced = synced;
    }

    /// The answer to a proof request.
    pub fn set_proof(&self, request: ProofRequest, proof: Proof) {
        self.lock().proofs.insert(request, proof);
    }

    /// The messages passed on so far, in order.
    #[must_use]
    pub fn submitted(&self) -> Vec<SignedAction> {
        self.lock()
            .submitted
            .iter()
            .map(|(_, action)| action.clone())
            .collect()
    }

    /// Makes something happen: gives the event its number, brings books,
    /// accounts and the status in step, and sends it to every reader.
    /// Returns the number of the event.
    pub fn emit(&self, body: EventBody) -> u64 {
        let mut state = self.lock();
        state.status.seq += 1;
        let seq = state.status.seq;
        state.apply(&body);
        // Sent under the lock, so that events leave in the order of their
        // numbers. Sending fails only when nobody reads, which is fine.
        let _ = self.events.send(Arc::new(Event { seq, body }));
        seq
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn apply(&mut self, body: &EventBody) {
        match body {
            EventBody::Trade(_) => {}
            EventBody::Book(delta) => self.apply_book(delta),
            EventBody::Account(update) => {
                let account = update.account;
                let snapshot = self
                    .accounts
                    .entry(account)
                    .or_insert_with(|| AccountSnapshot {
                        account,
                        seq: 0,
                        balances: Vec::new(),
                        orders: Vec::new(),
                        stops: Vec::new(),
                        positions: Vec::new(),
                        cancel_epoch: 0,
                        lp_shares: 0,
                        lp_shares_leaving: 0,
                        fees: AccountFees::default(),
                    });
                apply_account(snapshot, update.change);
            }
            EventBody::Progress(progress) => match progress {
                Progress::Settled { round, .. } => {
                    self.status.round = self.status.round.max(*round);
                }
                Progress::Voided { .. } => {}
                Progress::Posted { batch_id, .. } => {
                    self.status.posted_batch = self.status.posted_batch.max(Some(*batch_id));
                }
                Progress::Finalized { batch_id } => {
                    self.status.finalized_batch = self.status.finalized_batch.max(Some(*batch_id));
                }
            },
        }
    }

    fn apply_book(&mut self, delta: &BookDelta) {
        let book = self.books.entry(delta.market).or_default();
        let side = if delta.is_bid {
            &mut book.bids
        } else {
            &mut book.asks
        };
        if delta.qty == 0 {
            side.remove(&delta.price);
        } else {
            side.insert(delta.price, delta.qty);
        }
    }
}

fn apply_account(snapshot: &mut AccountSnapshot, change: AccountChange) {
    match change {
        AccountChange::OrderAccepted {
            market,
            nonce,
            is_buy,
            price,
            qty,
        } => {
            snapshot.orders.push(OpenOrder {
                market,
                nonce,
                is_buy,
                price,
                qty,
                filled: 0,
            });
        }
        AccountChange::OrderRejected { .. } => {}
        AccountChange::Fill { nonce, qty, .. } => {
            if let Some(order) = snapshot
                .orders
                .iter_mut()
                .find(|order| order.nonce == nonce)
            {
                order.filled = order.filled.saturating_add(qty);
            }
        }
        AccountChange::OrderClosed { nonce, .. } => {
            snapshot.orders.retain(|order| order.nonce != nonce);
        }
        AccountChange::Balance {
            token,
            total,
            reserved,
        } => {
            snapshot.balances.retain(|balance| balance.token != token);
            snapshot.balances.push(Balance {
                token,
                total,
                reserved,
            });
            snapshot.balances.sort_by_key(|balance| balance.token);
        }
        AccountChange::Position {
            market,
            size,
            entry_price,
        } => {
            snapshot
                .positions
                .retain(|position| position.market != market);
            if size != 0 {
                snapshot.positions.push(Position {
                    market,
                    size,
                    entry_price,
                });
                snapshot.positions.sort_by_key(|position| position.market);
            }
        }
    }
}

impl Core for FakeCore {
    async fn submit(&self, action: SignedAction) -> Result<Receipt, SubmitError> {
        let mut state = self.lock();
        if !state.available {
            return Err(SubmitError::Unavailable);
        }
        verify(&self.domain, &action).map_err(SubmitError::Invalid)?;
        let shard = match &action.action {
            Action::Order(order) => {
                if !order.flags_valid() {
                    return Err(SubmitError::Malformed);
                }
                Some(
                    *state
                        .markets
                        .get(&order.market)
                        .ok_or(SubmitError::UnknownMarket)?,
                )
            }
            _ => None,
        };
        let id = action.action.signing_hash(&self.domain);
        if state.submitted.iter().any(|(seen, _)| *seen == id) {
            return Err(SubmitError::Duplicate);
        }
        state.submitted.push((id, action));
        Ok(Receipt { id, shard })
    }

    fn subscribe(&self) -> Subscription {
        Subscription::new(self.events.subscribe())
    }

    async fn book(&self, market: MarketId) -> Result<BookSnapshot, QueryError> {
        let state = self.lock();
        if !state.status.synced {
            return Err(QueryError::NotSynced);
        }
        let book = state.books.get(&market).ok_or(QueryError::UnknownMarket)?;
        let level = |(price, qty): (&u64, &u64)| Level {
            price: *price,
            qty: *qty,
        };
        Ok(BookSnapshot {
            market,
            seq: state.status.seq,
            bids: book.bids.iter().rev().map(level).collect(),
            asks: book.asks.iter().map(level).collect(),
            oracle_price: None,
            mark_price: None,
            last_price: None,
            open_interest: 0,
        })
    }

    async fn batch_data(&self, _id: u64) -> Result<Option<BatchData>, QueryError> {
        // The fake seals no batch.
        Ok(None)
    }

    async fn step_input(&self, _step: u64) -> Result<Option<Bytes>, QueryError> {
        Ok(None)
    }

    async fn withdrawals(&self, _account: Address) -> Result<Vec<Granted>, QueryError> {
        if !self.lock().status.synced {
            return Err(QueryError::NotSynced);
        }
        // The fake grants no withdrawal.
        Ok(Vec::new())
    }

    async fn account(&self, account: Address) -> Result<AccountSnapshot, QueryError> {
        let state = self.lock();
        if !state.status.synced {
            return Err(QueryError::NotSynced);
        }
        let mut snapshot = state
            .accounts
            .get(&account)
            .ok_or(QueryError::UnknownAccount)?
            .clone();
        snapshot.seq = state.status.seq;
        Ok(snapshot)
    }

    async fn proof(&self, request: ProofRequest) -> Result<Proof, ProofError> {
        let state = self.lock();
        if !state.status.synced {
            return Err(ProofError::NotSynced);
        }
        let missing = match request {
            ProofRequest::Account { .. } => {
                if state.status.finalized_batch.is_none() {
                    return Err(ProofError::NotFinalized);
                }
                ProofError::UnknownAccount
            }
            ProofRequest::Withdrawal { batch_id, .. } => {
                if state.status.finalized_batch < Some(batch_id) {
                    return Err(ProofError::NotFinalized);
                }
                ProofError::UnknownWithdrawal
            }
            ProofRequest::Price { .. } => {
                if state.status.finalized_batch.is_none() {
                    return Err(ProofError::NotFinalized);
                }
                ProofError::UnknownMarket
            }
        };
        state.proofs.get(&request).cloned().ok_or(missing)
    }

    fn status(&self) -> Status {
        self.lock().status
    }
}
