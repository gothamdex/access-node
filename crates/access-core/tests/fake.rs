//! The fake core keeps the promises of the boundary, so that an API tested
//! against it is tested against the rules the real core will follow.

use access_core::boundary::{
    AccountChange, AccountUpdate, Balance, BookDelta, CloseReason, Core, EventBody, MicroBatchRef,
    OpenOrder, Position, Progress, Proof, ProofError, ProofRequest, QueryError, StreamError,
    SubmitError,
};
use access_core::fake::{FakeCore, TestWallet};
use alloy_primitives::{Address, B256, Bytes};
use gothamdex_types::auth::AuthError;
use gothamdex_types::eip712::{Action, Cancel, Order, domain};

const CHAIN: u64 = 11_155_111;
const VAULT: Address = Address::repeat_byte(0x0d);
const MARKET: u32 = 3;
const ORIGIN: MicroBatchRef = MicroBatchRef {
    shard: 1,
    start: 0,
    height: 7,
};

fn core() -> FakeCore {
    let core = FakeCore::new(CHAIN, VAULT);
    core.list_market(MARKET, 1);
    core
}

fn order(wallet: &TestWallet, market: u32, nonce: u64, flags: u8) -> Action {
    Action::Order(Order {
        account: wallet.address(),
        signer: wallet.address(),
        market,
        isBuy: true,
        price: 345_012,
        qty: 1_500,
        flags,
        nonce,
        epoch: 0,
        deadline: 1_800_000_000,
    })
}

#[tokio::test]
async fn a_signed_order_is_passed_on_to_the_shard_of_its_market() {
    let core = core();
    let alice = TestWallet::new(1);
    let signed = alice.sign(core.domain(), order(&alice, MARKET, 1, 0));

    let receipt = core.submit(signed.clone()).await.unwrap();
    assert_eq!(receipt.shard, Some(1));
    assert_eq!(receipt.id, signed.action.signing_hash(core.domain()));
    assert_eq!(core.submitted(), std::slice::from_ref(&signed));

    // The same message a second time is not passed on again.
    assert_eq!(core.submit(signed).await, Err(SubmitError::Duplicate));
    assert_eq!(core.submitted().len(), 1);

    // A message about the account and no market has no shard.
    let cancel = Action::Cancel(Cancel {
        account: alice.address(),
        signer: alice.address(),
        nonce: 1,
    });
    let receipt = core
        .submit(alice.sign(core.domain(), cancel))
        .await
        .unwrap();
    assert_eq!(receipt.shard, None);
}

#[tokio::test]
async fn a_message_that_cannot_be_valid_is_not_passed_on() {
    let core = core();
    let alice = TestWallet::new(1);
    let bob = TestWallet::new(2);

    // Signed for another chain.
    let other_chain = alice.sign(&domain(1, VAULT), order(&alice, MARKET, 1, 0));
    assert_eq!(
        core.submit(other_chain).await,
        Err(SubmitError::Invalid(AuthError::WrongSigner))
    );
    // Signed by somebody else.
    let forged = bob.sign(core.domain(), order(&alice, MARKET, 1, 0));
    assert_eq!(
        core.submit(forged).await,
        Err(SubmitError::Invalid(AuthError::WrongSigner))
    );
    // A changed field after signing.
    let mut changed = alice.sign(core.domain(), order(&alice, MARKET, 1, 0));
    if let Action::Order(order) = &mut changed.action {
        order.qty += 1;
    }
    assert_eq!(
        core.submit(changed).await,
        Err(SubmitError::Invalid(AuthError::WrongSigner))
    );
    // Post-only together with immediate-or-cancel is never valid.
    let malformed = alice.sign(core.domain(), order(&alice, MARKET, 2, 1 | 4));
    assert_eq!(core.submit(malformed).await, Err(SubmitError::Malformed));
    // A market that is not listed.
    let unlisted = alice.sign(core.domain(), order(&alice, 99, 3, 0));
    assert_eq!(core.submit(unlisted).await, Err(SubmitError::UnknownMarket));
    // No validator connected.
    core.set_available(false);
    let good = alice.sign(core.domain(), order(&alice, MARKET, 4, 0));
    assert_eq!(
        core.submit(good.clone()).await,
        Err(SubmitError::Unavailable)
    );
    core.set_available(true);
    assert!(core.submit(good).await.is_ok());

    assert_eq!(core.submitted().len(), 1);
}

#[tokio::test]
async fn events_are_numbered_without_gaps_and_a_slow_reader_is_told() {
    let core = FakeCore::with_capacity(CHAIN, VAULT, 2);
    core.list_market(MARKET, 1);
    let mut fast = core.subscribe();
    let mut slow = core.subscribe();
    let delta = |price| {
        EventBody::Book(BookDelta {
            origin: ORIGIN,
            market: MARKET,
            is_bid: true,
            price,
            qty: 1,
        })
    };

    assert_eq!(core.emit(delta(10)), 1);
    assert_eq!(core.emit(delta(11)), 2);
    assert_eq!(fast.next().await.unwrap().seq, 1);
    assert_eq!(fast.next().await.unwrap().seq, 2);
    assert_eq!(core.status().seq, 2);

    // Three more while `slow` has read nothing: it holds only the last two.
    for price in 12..15 {
        core.emit(delta(price));
    }
    assert_eq!(slow.next().await, Err(StreamError::Lagged { missed: 3 }));
    assert_eq!(slow.next().await.unwrap().seq, 4);
    assert_eq!(slow.next().await.unwrap().seq, 5);

    // The snapshot the slow reader now takes covers what it lost.
    let book = core.book(MARKET).await.unwrap();
    assert_eq!(book.seq, 5);
    assert_eq!(book.bids.len(), 5);
    assert_eq!(book.bids[0].price, 14, "best bid first");

    drop(core);
    assert_eq!(slow.next().await, Err(StreamError::Closed));
}

#[tokio::test]
async fn an_account_snapshot_is_what_its_events_add_up_to() {
    let core = core();
    let alice = Address::repeat_byte(0xa1);
    let usdc = Address::repeat_byte(0xc0);
    let tell = |change| {
        core.emit(EventBody::Account(AccountUpdate {
            origin: Some(ORIGIN),
            account: alice,
            change,
        }))
    };
    assert_eq!(core.account(alice).await, Err(QueryError::UnknownAccount));

    tell(AccountChange::Balance {
        token: usdc,
        total: 1_000,
        reserved: 0,
    });
    tell(AccountChange::OrderAccepted {
        market: MARKET,
        nonce: 1,
        is_buy: true,
        price: 50,
        qty: 10,
    });
    tell(AccountChange::OrderAccepted {
        market: MARKET,
        nonce: 2,
        is_buy: false,
        price: 60,
        qty: 4,
    });
    tell(AccountChange::Fill {
        nonce: 1,
        price: 50,
        qty: 3,
    });
    tell(AccountChange::Position {
        market: MARKET,
        size: 3,
        entry_price: 50,
    });
    tell(AccountChange::Balance {
        token: usdc,
        total: 1_000,
        reserved: 350,
    });
    tell(AccountChange::OrderClosed {
        nonce: 2,
        reason: CloseReason::Cancelled,
    });

    let snapshot = core.account(alice).await.unwrap();
    assert_eq!(snapshot.seq, 7);
    assert_eq!(
        snapshot.balances,
        [Balance {
            token: usdc,
            total: 1_000,
            reserved: 350
        }]
    );
    assert_eq!(
        snapshot.orders,
        [OpenOrder {
            market: MARKET,
            nonce: 1,
            is_buy: true,
            price: 50,
            qty: 10,
            filled: 3
        }]
    );
    assert_eq!(
        snapshot.positions,
        [Position {
            market: MARKET,
            size: 3,
            entry_price: 50
        }]
    );

    // A position that is closed is gone, not listed with size 0.
    tell(AccountChange::Position {
        market: MARKET,
        size: 0,
        entry_price: 0,
    });
    assert!(core.account(alice).await.unwrap().positions.is_empty());

    core.set_synced(false);
    assert_eq!(core.account(alice).await, Err(QueryError::NotSynced));
    assert_eq!(core.book(MARKET).await, Err(QueryError::NotSynced));
    core.set_synced(true);
    assert_eq!(core.book(99).await, Err(QueryError::UnknownMarket));
}

#[tokio::test]
async fn a_proof_is_given_only_against_a_finalized_batch() {
    let core = core();
    let alice = Address::repeat_byte(0xa1);
    let withdrawal = ProofRequest::Withdrawal {
        batch_id: 7,
        account: alice,
        index: 2,
    };
    let account = ProofRequest::Account { account: alice };
    let proof = Proof {
        batch_id: 7,
        root: B256::repeat_byte(7),
        leaf: Bytes::from_static(b"leaf"),
        proof: Bytes::from_static(b"path"),
    };
    core.set_proof(withdrawal, proof.clone());
    core.set_proof(account, proof.clone());

    assert_eq!(core.proof(withdrawal).await, Err(ProofError::NotFinalized));
    assert_eq!(core.proof(account).await, Err(ProofError::NotFinalized));

    // On L1, but the challenge window is still running.
    core.emit(EventBody::Progress(Progress::Posted {
        batch_id: 7,
        state_root: proof.root,
    }));
    assert_eq!(core.status().posted_batch, Some(7));
    assert_eq!(core.proof(withdrawal).await, Err(ProofError::NotFinalized));

    core.emit(EventBody::Progress(Progress::Finalized { batch_id: 6 }));
    assert_eq!(core.proof(withdrawal).await, Err(ProofError::NotFinalized));
    assert_eq!(core.proof(account).await, Ok(proof.clone()));

    core.emit(EventBody::Progress(Progress::Finalized { batch_id: 7 }));
    assert_eq!(core.status().finalized_batch, Some(7));
    assert_eq!(core.proof(withdrawal).await, Ok(proof));

    let other = ProofRequest::Withdrawal {
        batch_id: 7,
        account: alice,
        index: 3,
    };
    assert_eq!(core.proof(other).await, Err(ProofError::UnknownWithdrawal));
    let stranger = ProofRequest::Account {
        account: Address::repeat_byte(0xee),
    };
    assert_eq!(core.proof(stranger).await, Err(ProofError::UnknownAccount));

    core.set_synced(false);
    assert_eq!(core.proof(withdrawal).await, Err(ProofError::NotSynced));
}
