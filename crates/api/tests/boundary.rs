//! The API side of the boundary, tested without a real core.
//!
//! Everything here is written against the trait `Core`, the way API code
//! is, and run with the fake core. It shows the two rules an API handler
//! must follow: build a view from a snapshot plus the later events, and
//! treat a matched trade as final only once it is settled.

use std::collections::BTreeMap;

use access_api::boundary::{
    BookDelta, BookSnapshot, Core, Event, EventBody, Level, MicroBatchRef, Progress, Receipt,
    StreamError, SubmitError, Subscription, Trade,
};
use access_core::fake::{FakeCore, TestWallet};
use alloy_primitives::Address;
use gothamdex_types::auth::SignedAction;
use gothamdex_types::eip712::{Action, Order};

const MARKET: u32 = 3;

/// What an order endpoint does: nothing but hand the message to the core.
async fn place<C: Core>(core: &C, action: SignedAction) -> Result<Receipt, SubmitError> {
    core.submit(action).await
}

/// What a market-data handler keeps for one market.
#[derive(Debug, Default)]
struct MarketView {
    seq: u64,
    bids: BTreeMap<u64, u64>,
    asks: BTreeMap<u64, u64>,
    /// Matched, not yet settled: shown as pending.
    pending: Vec<Trade>,
    /// Settled: shown as done.
    done: Vec<Trade>,
    resyncs: u32,
}

impl MarketView {
    async fn start<C: Core>(core: &C) -> Self {
        let mut view = Self::default();
        view.load(core).await;
        view
    }

    async fn load<C: Core>(&mut self, core: &C) {
        let BookSnapshot {
            seq, bids, asks, ..
        } = core.book(MARKET).await.unwrap();
        self.seq = seq;
        self.bids = bids.iter().map(|level| (level.price, level.qty)).collect();
        self.asks = asks.iter().map(|level| (level.price, level.qty)).collect();
    }

    /// Reads events until the stream has none ready.
    async fn catch_up<C: Core>(&mut self, core: &C, stream: &mut Subscription, upto: u64) {
        while self.seq < upto {
            match stream.next().await {
                Ok(event) => self.apply(core, &event).await,
                Err(StreamError::Lagged { .. }) => {
                    self.resyncs += 1;
                    self.pending.clear();
                    self.load(core).await;
                }
                Err(StreamError::Closed) => return,
            }
        }
    }

    async fn apply<C: Core>(&mut self, core: &C, event: &Event) {
        // Already in the snapshot.
        if event.seq <= self.seq {
            return;
        }
        self.seq = event.seq;
        match &event.body {
            EventBody::Book(BookDelta {
                market,
                is_bid,
                price,
                qty,
                ..
            }) if *market == MARKET => {
                let side = if *is_bid {
                    &mut self.bids
                } else {
                    &mut self.asks
                };
                if *qty == 0 {
                    side.remove(price);
                } else {
                    side.insert(*price, *qty);
                }
            }
            EventBody::Trade(trade) if trade.market == MARKET => self.pending.push(*trade),
            EventBody::Progress(Progress::Settled { origin, .. }) => {
                let (settled, waiting) = self
                    .pending
                    .iter()
                    .partition(|trade| trade.origin == *origin);
                self.pending = waiting;
                self.done.extend::<Vec<Trade>>(settled);
            }
            EventBody::Progress(Progress::Voided { origin, markets }) => {
                self.pending.retain(|trade| trade.origin != *origin);
                if markets.contains(&MARKET) {
                    self.resyncs += 1;
                    let seq = self.seq;
                    self.load(core).await;
                    self.seq = self.seq.max(seq);
                }
            }
            _ => {}
        }
    }

    fn levels(side: &BTreeMap<u64, u64>) -> Vec<Level> {
        side.iter()
            .map(|(price, qty)| Level {
                price: *price,
                qty: *qty,
            })
            .collect()
    }
}

fn fake() -> FakeCore {
    let core = FakeCore::new(31_337, Address::repeat_byte(0x0d));
    core.list_market(MARKET, 0);
    core
}

fn origin(height: u64) -> MicroBatchRef {
    MicroBatchRef {
        shard: 0,
        start: 0,
        height,
    }
}

fn delta(height: u64, is_bid: bool, price: u64, qty: u64) -> EventBody {
    EventBody::Book(BookDelta {
        origin: origin(height),
        market: MARKET,
        is_bid,
        price,
        qty,
    })
}

fn trade(height: u64, price: u64, qty: u64) -> EventBody {
    EventBody::Trade(Trade {
        origin: origin(height),
        market: MARKET,
        price,
        qty,
        taker_is_buy: true,
        time_ms: 1_796_860_800_000 + height * 200,
    })
}

#[tokio::test]
async fn an_order_endpoint_needs_only_the_trait() {
    let core = fake();
    let alice = TestWallet::new(7);
    let order = Action::Order(Order {
        account: alice.address(),
        signer: alice.address(),
        market: MARKET,
        isBuy: false,
        price: 100,
        qty: 5,
        flags: 0,
        nonce: 1,
        epoch: 0,
        deadline: 1_800_000_000,
    });
    let signed = alice.sign(core.domain(), order);
    let receipt = place(&core, signed.clone()).await.unwrap();
    assert_eq!(receipt.shard, Some(0));
    assert_eq!(place(&core, signed).await, Err(SubmitError::Duplicate));
}

#[tokio::test]
async fn a_snapshot_and_the_later_events_give_the_same_book_as_the_core_has() {
    let core = fake();
    // Subscribe first, then take the snapshot: nothing can fall in between.
    let mut stream = core.subscribe();
    core.emit(delta(1, true, 99, 10));
    core.emit(delta(1, false, 101, 7));
    core.emit(delta(2, true, 98, 4));

    let mut view = MarketView::start(&core).await;
    assert_eq!(view.seq, 3);

    core.emit(delta(3, true, 99, 6));
    core.emit(delta(3, false, 101, 0));
    core.emit(delta(3, false, 102, 9));
    // The stream still holds events 1 to 3, which the snapshot has already.
    view.catch_up(&core, &mut stream, 6).await;

    let now = core.book(MARKET).await.unwrap();
    assert_eq!(now.seq, 6);
    let mut bids = MarketView::levels(&view.bids);
    bids.reverse();
    assert_eq!(bids, now.bids);
    assert_eq!(MarketView::levels(&view.asks), now.asks);
    assert_eq!(
        now.bids,
        [Level { price: 99, qty: 6 }, Level { price: 98, qty: 4 }]
    );
    assert_eq!(now.asks, [Level { price: 102, qty: 9 }]);
    assert_eq!(view.resyncs, 0);
}

#[tokio::test]
async fn a_reader_that_lags_takes_the_snapshot_again_and_ends_up_right() {
    let core = FakeCore::with_capacity(31_337, Address::repeat_byte(0x0d), 4);
    core.list_market(MARKET, 0);
    let mut stream = core.subscribe();
    let mut view = MarketView::start(&core).await;

    for price in 1..=20 {
        core.emit(delta(1, true, price, price));
    }
    view.catch_up(&core, &mut stream, 20).await;

    assert_eq!(view.resyncs, 1);
    let mut bids = MarketView::levels(&view.bids);
    bids.reverse();
    assert_eq!(bids, core.book(MARKET).await.unwrap().bids);
    assert_eq!(view.bids.len(), 20);
}

#[tokio::test]
async fn a_trade_is_shown_as_done_only_when_its_micro_batch_is_settled() {
    let core = fake();
    let mut stream = core.subscribe();
    let mut view = MarketView::start(&core).await;

    core.emit(delta(5, false, 101, 3));
    core.emit(trade(5, 101, 2));
    core.emit(trade(6, 101, 1));
    view.catch_up(&core, &mut stream, 3).await;
    assert_eq!(view.pending.len(), 2);
    assert!(view.done.is_empty(), "matched is not final");

    let last = core.emit(EventBody::Progress(Progress::Settled {
        origin: origin(5),
        round: 40,
    }));
    view.catch_up(&core, &mut stream, last).await;
    assert_eq!(view.done.len(), 1);
    assert_eq!(view.done[0].origin, origin(5));
    assert_eq!(view.pending.len(), 1);
    assert_eq!(core.status().round, 40);

    // Height 6 is not settled in time. The core puts the book back and
    // says so; the trade of height 6 never happened.
    core.emit(delta(6, false, 101, 3));
    let last = core.emit(EventBody::Progress(Progress::Voided {
        origin: origin(6),
        markets: vec![MARKET],
    }));
    view.catch_up(&core, &mut stream, last).await;
    assert!(view.pending.is_empty());
    assert_eq!(view.done.len(), 1);
    assert_eq!(view.resyncs, 1);
    assert_eq!(
        MarketView::levels(&view.asks),
        core.book(MARKET).await.unwrap().asks
    );
}
