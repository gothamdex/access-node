//! The WebSocket stream of market data and account updates.
//!
//! A client subscribes to channels and receives the events of the core
//! that belong to them, each with its number in the stream:
//!
//! ```text
//! {"op":"subscribe","channel":"book","market":1}
//! {"op":"subscribe","channel":"trades","market":1}
//! {"op":"subscribe","channel":"account","account":"0x…"}
//! {"op":"subscribe","channel":"progress"}
//! {"op":"unsubscribe","channel":"book","market":1}
//! ```
//!
//! A book is followed by reading its snapshot over REST and applying the
//! changes whose number is above the snapshot's. A client that reads too
//! slowly is told how many events it missed (`{"type":"lagged"}`) and has
//! to read the snapshots again.

use std::collections::BTreeSet;
use std::sync::Arc;

use access_core::boundary::{Core, Event, EventBody, StreamError};
use alloy_primitives::Address;
use axum::extract::ws::{Message, WebSocket};
use gothamdex_types::batch::MarketId;
use serde::Deserialize;
use serde_json::json;

use crate::render;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Channel {
    Book(MarketId),
    Trades(MarketId),
    Account(Address),
    Progress,
}

#[derive(Deserialize)]
struct Request {
    op: String,
    channel: String,
    market: Option<MarketId>,
    account: Option<Address>,
}

/// Channels one connection may follow.
const MAX_CHANNELS: usize = 64;

fn channel(request: &Request) -> Option<Channel> {
    match request.channel.as_str() {
        "book" => request.market.map(Channel::Book),
        "trades" => request.market.map(Channel::Trades),
        "account" => request.account.map(Channel::Account),
        "progress" => Some(Channel::Progress),
        _ => None,
    }
}

fn wanted(channels: &BTreeSet<Channel>, event: &Event) -> bool {
    match &event.body {
        EventBody::Trade(trade) => channels.contains(&Channel::Trades(trade.market)),
        EventBody::Book(delta) => channels.contains(&Channel::Book(delta.market)),
        EventBody::Account(update) => channels.contains(&Channel::Account(update.account)),
        EventBody::Progress(_) => channels.contains(&Channel::Progress),
    }
}

async fn say(socket: &mut WebSocket, value: &serde_json::Value) -> bool {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

/// Serves one connection until it closes.
pub async fn serve<C: Core>(mut socket: WebSocket, core: Arc<C>) {
    let mut events = core.subscribe();
    let mut channels: BTreeSet<Channel> = BTreeSet::new();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                let text = match incoming {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => continue,
                };
                let Ok(request) = serde_json::from_str::<Request>(text.as_str()) else {
                    if !say(&mut socket, &json!({ "type": "error", "message": "not a request" })).await {
                        return;
                    }
                    continue;
                };
                let Some(named) = channel(&request) else {
                    if !say(&mut socket, &json!({ "type": "error", "message": "unknown channel" })).await {
                        return;
                    }
                    continue;
                };
                let answer = match request.op.as_str() {
                    "subscribe" if channels.len() >= MAX_CHANNELS && !channels.contains(&named) => {
                        json!({ "type": "error", "message": "too many channels" })
                    }
                    "subscribe" => {
                        channels.insert(named);
                        json!({ "type": "subscribed", "channel": request.channel, "seq": core.status().seq.to_string() })
                    }
                    "unsubscribe" => {
                        channels.remove(&named);
                        json!({ "type": "unsubscribed", "channel": request.channel })
                    }
                    _ => json!({ "type": "error", "message": "unknown op" }),
                };
                if !say(&mut socket, &answer).await {
                    return;
                }
            }
            event = events.next() => match event {
                Ok(event) => {
                    if wanted(&channels, &event) && !say(&mut socket, &render::event(&event)).await {
                        return;
                    }
                }
                Err(StreamError::Lagged { missed }) => {
                    if !say(&mut socket, &json!({ "type": "lagged", "missed": missed.to_string() })).await {
                        return;
                    }
                }
                Err(StreamError::Closed) => return,
            },
        }
    }
}
