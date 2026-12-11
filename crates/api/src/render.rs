//! How the events of the core are written for clients.
//!
//! Prices, quantities, amounts and nonces are decimal strings: they do not
//! all fit a JSON number.

use access_core::boundary::{
    AccountChange, AccountSnapshot, AccountUpdate, BookDelta, BookSnapshot, CloseReason, Event,
    EventBody, MicroBatchRef, Progress, RejectReason, Trade,
};
use serde_json::{Value, json};

fn origin(origin: &MicroBatchRef) -> Value {
    json!({ "shard": origin.shard, "start": origin.start, "height": origin.height.to_string() })
}

fn reject(reason: RejectReason) -> Value {
    match reason {
        RejectReason::InsufficientCollateral => json!("insufficientCollateral"),
        RejectReason::PostOnlyWouldMatch => json!("postOnlyWouldMatch"),
        RejectReason::ReduceOnlyWouldIncrease => json!("reduceOnlyWouldIncrease"),
        RejectReason::Expired => json!("expired"),
        RejectReason::WrongEpoch => json!("wrongEpoch"),
        RejectReason::NonceUsed => json!("nonceUsed"),
        RejectReason::UnknownMarket => json!("unknownMarket"),
        RejectReason::Other(code) => json!({ "other": code }),
    }
}

const fn close(reason: CloseReason) -> &'static str {
    match reason {
        CloseReason::Filled => "filled",
        CloseReason::Cancelled => "cancelled",
        CloseReason::Expired => "expired",
        CloseReason::Remainder => "remainder",
    }
}

pub fn trade(seq: u64, trade: &Trade) -> Value {
    json!({
        "seq": seq.to_string(),
        "type": "trade",
        "market": trade.market,
        "price": trade.price.to_string(),
        "qty": trade.qty.to_string(),
        "takerIsBuy": trade.taker_is_buy,
        "timeMs": trade.time_ms.to_string(),
        "origin": origin(&trade.origin),
    })
}

pub fn book_delta(seq: u64, delta: &BookDelta) -> Value {
    json!({
        "seq": seq.to_string(),
        "type": "book",
        "market": delta.market,
        "side": if delta.is_bid { "bid" } else { "ask" },
        "price": delta.price.to_string(),
        "qty": delta.qty.to_string(),
    })
}

/// The kind of an account change and its fields.
pub fn change(change: &AccountChange) -> (&'static str, Value) {
    match change {
        AccountChange::OrderAccepted {
            market,
            nonce,
            is_buy,
            price,
            qty,
        } => (
            "orderAccepted",
            json!({
                "market": market,
                "nonce": nonce.to_string(),
                "isBuy": is_buy,
                "price": price.to_string(),
                "qty": qty.to_string(),
            }),
        ),
        AccountChange::OrderRejected { nonce, reason } => (
            "orderRejected",
            json!({ "nonce": nonce.to_string(), "reason": reject(*reason) }),
        ),
        AccountChange::Fill { nonce, price, qty } => (
            "fill",
            json!({
                "nonce": nonce.to_string(),
                "price": price.to_string(),
                "qty": qty.to_string(),
            }),
        ),
        AccountChange::OrderClosed { nonce, reason } => (
            "orderClosed",
            json!({ "nonce": nonce.to_string(), "reason": close(*reason) }),
        ),
        AccountChange::Balance {
            token,
            total,
            reserved,
        } => (
            "balance",
            json!({
                "token": token,
                "total": total.to_string(),
                "reserved": reserved.to_string(),
            }),
        ),
        AccountChange::Position {
            market,
            size,
            entry_price,
        } => (
            "position",
            json!({
                "market": market,
                "size": size.to_string(),
                "entryPrice": entry_price.to_string(),
            }),
        ),
    }
}

pub fn account_update(seq: u64, update: &AccountUpdate) -> Value {
    let (kind, fields) = change(&update.change);
    json!({
        "seq": seq.to_string(),
        "type": "account",
        "account": update.account,
        "change": kind,
        "fields": fields,
        "origin": update.origin.as_ref().map(origin),
    })
}

pub fn progress(seq: u64, progress: &Progress) -> Value {
    let seq = seq.to_string();
    match progress {
        Progress::Settled {
            origin: from,
            round,
        } => json!({
            "seq": seq, "type": "settled", "origin": origin(from), "round": round.to_string(),
        }),
        Progress::Voided {
            origin: from,
            markets,
        } => json!({
            "seq": seq, "type": "voided", "origin": origin(from), "markets": markets,
        }),
        Progress::Posted {
            batch_id,
            state_root,
        } => json!({
            "seq": seq, "type": "posted", "batchId": batch_id.to_string(), "stateRoot": state_root,
        }),
        Progress::Finalized { batch_id } => json!({
            "seq": seq, "type": "finalized", "batchId": batch_id.to_string(),
        }),
    }
}

pub fn event(event: &Event) -> Value {
    match &event.body {
        EventBody::Trade(body) => trade(event.seq, body),
        EventBody::Book(body) => book_delta(event.seq, body),
        EventBody::Account(body) => account_update(event.seq, body),
        EventBody::Progress(body) => progress(event.seq, body),
    }
}

pub fn book(snapshot: &BookSnapshot, depth: usize) -> Value {
    let levels = |side: &[access_core::boundary::Level]| -> Vec<Value> {
        side.iter()
            .take(depth)
            .map(|level| json!([level.price.to_string(), level.qty.to_string()]))
            .collect()
    };
    json!({
        "market": snapshot.market,
        "seq": snapshot.seq.to_string(),
        "bids": levels(&snapshot.bids),
        "asks": levels(&snapshot.asks),
        "oraclePrice": snapshot.oracle_price.map(|price| price.to_string()),
        "markPrice": snapshot.mark_price.map(|price| price.to_string()),
        "lastPrice": snapshot.last_price.map(|price| price.to_string()),
        "openInterest": snapshot.open_interest.to_string(),
    })
}

pub fn account(snapshot: &AccountSnapshot) -> Value {
    json!({
        "address": snapshot.account,
        "seq": snapshot.seq.to_string(),
        "cancelEpoch": snapshot.cancel_epoch,
        "balances": snapshot.balances.iter().map(|b| json!({
            "token": b.token,
            "total": b.total.to_string(),
            "reserved": b.reserved.to_string(),
        })).collect::<Vec<_>>(),
        "orders": snapshot.orders.iter().map(|o| json!({
            "market": o.market,
            "nonce": o.nonce.to_string(),
            "isBuy": o.is_buy,
            "price": o.price.to_string(),
            "qty": o.qty.to_string(),
            "filled": o.filled.to_string(),
        })).collect::<Vec<_>>(),
        "stops": snapshot.stops.iter().map(|s| json!({
            "market": s.market,
            "nonce": s.nonce.to_string(),
            "isBuy": s.is_buy,
            "triggerPrice": s.trigger_price.to_string(),
            "triggerAbove": s.trigger_above,
            "price": s.price.to_string(),
            "qty": s.qty.to_string(),
            "flags": s.flags,
        })).collect::<Vec<_>>(),
        "lpShares": snapshot.lp_shares.to_string(),
        "lpSharesLeaving": snapshot.lp_shares_leaving.to_string(),
        "fees": {
            "volume": snapshot.fees.volume.to_string(),
            "makerVolume": snapshot.fees.maker_volume.to_string(),
            "allMakerVolume": snapshot.fees.all_maker_volume.to_string(),
            "discountBps": snapshot.fees.discount_bps,
            "makerRebate": snapshot.fees.maker_rebate,
            "referrer": snapshot.fees.referrer,
            "referrerShareBps": snapshot.fees.referrer_share_bps,
        },
        "positions": snapshot.positions.iter().map(|p| json!({
            "market": p.market,
            "size": p.size.to_string(),
            "entryPrice": p.entry_price.to_string(),
        })).collect::<Vec<_>>(),
    })
}
