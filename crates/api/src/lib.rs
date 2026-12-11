//! Public API of the access node: order intake over REST, market data over
//! WebSocket, proofs, and history backed by ClickHouse. The API is kept off
//! the realtime path's critical dependencies: if history storage stalls,
//! order intake and market data keep running.
//!
//! History is behind the feature `history`. Without it the crate holds no
//! code that speaks to ClickHouse, and the three routes of history answer
//! as they do on a node that was given no ClickHouse server.
//!
//! The API reaches the core of the access node only through
//! [`boundary::Core`]. Its tests run against `access_core::fake::FakeCore`,
//! so they need no validator, engine or state tree.
//!
//! Integers that may not fit a JSON number (prices, quantities, amounts,
//! nonces) are decimal strings in answers and may be strings or numbers in
//! requests.

pub use access_core::boundary;

#[cfg(feature = "history")]
pub mod history;
pub mod render;
pub mod ws;

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use access_core::boundary::{Core, ProofError, ProofRequest, QueryError, SubmitError};
use alloy_primitives::{Address, B256, Bytes, keccak256};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use gothamdex_types::auth::SignedAction;
use gothamdex_wire::SignedBody;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::cors::CorsLayer;

#[cfg(feature = "history")]
use crate::history::History;

/// What the API is started with.
#[derive(Debug)]
pub struct Options {
    /// What the network is: chain, contracts, tokens and markets. Served
    /// as it is.
    pub info: Value,
    pub chain_id: u64,
    /// Messages one address may send in a second, and how many at once.
    pub per_second: NonZeroU32,
    pub burst: NonZeroU32,
    /// The key the node is registered with. With it every receipt is
    /// signed.
    pub node_key: Option<SigningKey>,
    #[cfg(feature = "history")]
    pub history: Option<History>,
}

struct Shared<C> {
    core: Arc<C>,
    info: Value,
    chain_id: u64,
    limiter: DefaultKeyedRateLimiter<IpAddr>,
    node_key: Option<SigningKey>,
    #[cfg(feature = "history")]
    history: Option<History>,
}

type Api<C> = State<Arc<Shared<C>>>;
type Failure = (StatusCode, Json<Value>);

fn failure(status: StatusCode, message: &str) -> Failure {
    (status, Json(json!({ "error": message })))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// What the node signs when it takes a message:
/// `keccak256("GothamDEX receipt v0" ‖ chain id ‖ message id ‖ time)`, the
/// numbers as 8 bytes big-endian, the time in Unix milliseconds. It says
/// that this node had the message at that time, not that the engine took
/// it.
#[must_use]
pub fn receipt_digest(chain_id: u64, id: B256, received_ms: u64) -> B256 {
    let mut data = Vec::with_capacity(68);
    data.extend_from_slice(b"GothamDEX receipt v0");
    data.extend_from_slice(&chain_id.to_be_bytes());
    data.extend_from_slice(id.as_slice());
    data.extend_from_slice(&received_ms.to_be_bytes());
    keccak256(data)
}

async fn submit<C: Core>(
    State(api): Api<C>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<SignedBody>,
) -> Result<Json<Value>, Failure> {
    if api.limiter.check_key(&peer.ip()).is_err() {
        return Err(failure(StatusCode::TOO_MANY_REQUESTS, "too many messages"));
    }
    let signed = SignedAction::try_from(body)
        .map_err(|error| failure(StatusCode::BAD_REQUEST, &error.to_string()))?;
    let receipt = api.core.submit(signed).await.map_err(|error| match error {
        SubmitError::Invalid(reason) => failure(
            StatusCode::BAD_REQUEST,
            &format!("the signature does not hold: {reason:?}"),
        ),
        SubmitError::Malformed => failure(StatusCode::BAD_REQUEST, "malformed message"),
        SubmitError::UnknownMarket => failure(StatusCode::NOT_FOUND, "unknown market"),
        SubmitError::Duplicate => {
            failure(StatusCode::CONFLICT, "the message or its nonce was used")
        }
        SubmitError::Unavailable => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "no validator can be reached",
        ),
        SubmitError::Busy => failure(StatusCode::TOO_MANY_REQUESTS, "the validators are busy"),
    })?;
    let received_ms = now_ms();
    let signature = api.node_key.as_ref().map(|key| {
        Bytes::copy_from_slice(
            &key.sign(receipt_digest(api.chain_id, receipt.id, received_ms).as_slice())
                .to_bytes(),
        )
    });
    Ok(Json(json!({
        "id": receipt.id,
        "shard": receipt.shard,
        "receivedMs": received_ms.to_string(),
        "signature": signature,
    })))
}

#[derive(Deserialize)]
struct Depth {
    depth: Option<usize>,
}

fn query_failure(error: QueryError) -> Failure {
    match error {
        QueryError::UnknownMarket => failure(StatusCode::NOT_FOUND, "unknown market"),
        QueryError::UnknownAccount => failure(StatusCode::NOT_FOUND, "the account never deposited"),
        QueryError::NotSynced => {
            failure(StatusCode::SERVICE_UNAVAILABLE, "the node is catching up")
        }
    }
}

async fn book<C: Core>(
    State(api): Api<C>,
    Path(market): Path<u32>,
    Query(query): Query<Depth>,
) -> Result<Json<Value>, Failure> {
    let depth = query.depth.unwrap_or(20).min(5_000);
    let snapshot = api.core.book(market).await.map_err(query_failure)?;
    Ok(Json(render::book(&snapshot, depth)))
}

async fn account<C: Core>(
    State(api): Api<C>,
    Path(address): Path<Address>,
) -> Result<Json<Value>, Failure> {
    let snapshot = api.core.account(address).await.map_err(query_failure)?;
    Ok(Json(render::account(&snapshot)))
}

/// The header of a sealed batch, in the form a validator node serves it:
/// an access node is a source of batch data like any other.
async fn batch_data<C: Core>(
    State(api): Api<C>,
    Path(id): Path<u64>,
) -> Result<Json<Value>, Failure> {
    let data = api
        .core
        .batch_data(id)
        .await
        .map_err(query_failure)?
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "no such batch"))?;
    Ok(Json(json!({
        "id": id,
        "header": data.header,
        "signers": data.signers,
    })))
}

async fn step_input<C: Core>(
    State(api): Api<C>,
    Path(step): Path<u64>,
) -> Result<Json<Value>, Failure> {
    let input = api
        .core
        .step_input(step)
        .await
        .map_err(query_failure)?
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "no such step"))?;
    Ok(Json(json!({ "step": step, "input": input })))
}

async fn withdrawals<C: Core>(
    State(api): Api<C>,
    Path(address): Path<Address>,
) -> Result<Json<Value>, Failure> {
    let granted = api.core.withdrawals(address).await.map_err(query_failure)?;
    let rows: Vec<Value> = granted
        .iter()
        .map(|w| {
            json!({
                "batchId": w.batch_id.to_string(),
                "index": w.index.to_string(),
                "to": w.to,
                "token": w.token,
                "amount": w.amount.to_string(),
            })
        })
        .collect();
    Ok(Json(json!({
        "account": address,
        "finalizedBatch": api.core.status().finalized_batch.map(|id| id.to_string()),
        "withdrawals": rows,
    })))
}

async fn info<C: Core>(State(api): Api<C>) -> Json<Value> {
    Json(api.info.clone())
}

async fn status<C: Core>(State(api): Api<C>) -> Json<Value> {
    let status = api.core.status();
    Json(json!({
        "seq": status.seq.to_string(),
        "round": status.round.to_string(),
        "postedBatch": status.posted_batch.map(|id| id.to_string()),
        "finalizedBatch": status.finalized_batch.map(|id| id.to_string()),
        "synced": status.synced,
    }))
}

async fn proof<C: Core>(api: &Shared<C>, request: ProofRequest) -> Result<Json<Value>, Failure> {
    let proof = api.core.proof(request).await.map_err(|error| match error {
        ProofError::UnknownAccount => failure(StatusCode::NOT_FOUND, "the account never deposited"),
        ProofError::UnknownWithdrawal => failure(StatusCode::NOT_FOUND, "no such withdrawal"),
        ProofError::UnknownMarket => failure(StatusCode::NOT_FOUND, "the market has no price"),
        ProofError::NotFinalized => failure(StatusCode::CONFLICT, "the batch is not final on L1"),
        ProofError::NotSynced => {
            failure(StatusCode::SERVICE_UNAVAILABLE, "the node is catching up")
        }
    })?;
    // A path is a row of 32-byte nodes, from the leaf up.
    let path: Vec<B256> = proof
        .proof
        .as_chunks::<32>()
        .0
        .iter()
        .map(|node| B256::from(*node))
        .collect();
    Ok(Json(json!({
        "batchId": proof.batch_id.to_string(),
        "root": proof.root,
        "leaf": proof.leaf,
        "proof": path,
    })))
}

async fn account_proof<C: Core>(
    State(api): Api<C>,
    Path(account): Path<Address>,
) -> Result<Json<Value>, Failure> {
    proof(&api, ProofRequest::Account { account }).await
}

async fn price_proof<C: Core>(
    State(api): Api<C>,
    Path(market): Path<u32>,
) -> Result<Json<Value>, Failure> {
    proof(&api, ProofRequest::Price { market }).await
}

async fn withdrawal_proof<C: Core>(
    State(api): Api<C>,
    Path((batch_id, account, index)): Path<(u64, Address, u64)>,
) -> Result<Json<Value>, Failure> {
    proof(
        &api,
        ProofRequest::Withdrawal {
            batch_id,
            account,
            index,
        },
    )
    .await
}

async fn stream<C: Core>(State(api): Api<C>, upgrade: WebSocketUpgrade) -> Response {
    let core = Arc::clone(&api.core);
    upgrade.on_upgrade(move |socket| ws::serve(socket, core))
}

fn no_history() -> Failure {
    failure(StatusCode::NOT_FOUND, "this node keeps no history")
}

/// What a gateway answers on the routes of history.
#[cfg(not(feature = "history"))]
async fn gateway_only() -> Failure {
    no_history()
}

#[cfg(feature = "history")]
fn history_of<C>(api: &Shared<C>) -> Result<&History, Failure> {
    api.history.as_ref().ok_or_else(no_history)
}

#[cfg(feature = "history")]
fn history_failure(error: &anyhow::Error) -> Failure {
    tracing::warn!(%error, "a history query failed");
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "history cannot be read now",
    )
}

#[cfg(feature = "history")]
#[derive(Deserialize)]
struct Limit {
    limit: Option<u32>,
}

#[cfg(feature = "history")]
async fn trades<C: Core>(
    State(api): Api<C>,
    Path(market): Path<u32>,
    Query(query): Query<Limit>,
) -> Result<Json<Value>, Failure> {
    let rows = history_of(&api)?
        .trades(market, query.limit.unwrap_or(100).min(1_000))
        .await
        .map_err(|error| history_failure(&error))?;
    Ok(Json(json!({ "market": market, "trades": rows })))
}

#[cfg(feature = "history")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CandleQuery {
    interval: u32,
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    limit: Option<u32>,
}

/// Lengths of a candle, in seconds.
#[cfg(feature = "history")]
const INTERVALS: [u32; 7] = [60, 300, 900, 3_600, 14_400, 86_400, 604_800];

#[cfg(feature = "history")]
async fn candles<C: Core>(
    State(api): Api<C>,
    Path(market): Path<u32>,
    Query(query): Query<CandleQuery>,
) -> Result<Json<Value>, Failure> {
    if !INTERVALS.contains(&query.interval) {
        return Err(failure(StatusCode::BAD_REQUEST, "unknown interval"));
    }
    let to_ms = query.to_ms.unwrap_or_else(now_ms);
    let limit = query.limit.unwrap_or(500).min(2_000);
    let span = u64::from(query.interval)
        .saturating_mul(1_000)
        .saturating_mul(u64::from(limit));
    let from_ms = query.from_ms.unwrap_or_else(|| to_ms.saturating_sub(span));
    let rows = history_of(&api)?
        .candles(market, query.interval, from_ms, to_ms, limit)
        .await
        .map_err(|error| history_failure(&error))?;
    Ok(Json(
        json!({ "market": market, "interval": query.interval, "candles": rows }),
    ))
}

#[cfg(feature = "history")]
#[derive(Deserialize)]
struct Before {
    before: Option<String>,
    limit: Option<u32>,
}

#[cfg(feature = "history")]
async fn account_history<C: Core>(
    State(api): Api<C>,
    Path(account): Path<Address>,
    Query(query): Query<Before>,
) -> Result<Json<Value>, Failure> {
    let before = match &query.before {
        Some(text) => text
            .parse()
            .map_err(|_| failure(StatusCode::BAD_REQUEST, "before is not a number"))?,
        None => u64::MAX,
    };
    let rows = history_of(&api)?
        .account_events(account, before, query.limit.unwrap_or(100).min(1_000))
        .await
        .map_err(|error| history_failure(&error))?;
    Ok(Json(json!({ "account": account, "events": rows })))
}

/// The routes of the API over a core. Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`: the limit on
/// messages is counted by the address of the peer.
pub fn router<C: Core>(core: Arc<C>, options: Options) -> Router {
    let limiter =
        RateLimiter::keyed(Quota::per_second(options.per_second).allow_burst(options.burst));
    let shared = Arc::new(Shared {
        core,
        info: options.info,
        chain_id: options.chain_id,
        limiter,
        node_key: options.node_key,
        #[cfg(feature = "history")]
        history: options.history,
    });
    // The table of addresses would grow without end otherwise.
    let sweep = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            sweep.limiter.retain_recent();
        }
    });
    #[cfg(feature = "history")]
    let history = Router::new()
        .route("/v1/markets/{market}/trades", get(trades::<C>))
        .route("/v1/markets/{market}/candles", get(candles::<C>))
        .route("/v1/accounts/{address}/history", get(account_history::<C>));
    #[cfg(not(feature = "history"))]
    let history = Router::new()
        .route("/v1/markets/{market}/trades", get(gateway_only))
        .route("/v1/markets/{market}/candles", get(gateway_only))
        .route("/v1/accounts/{address}/history", get(gateway_only));
    history
        .route("/v1/actions", post(submit::<C>))
        .route("/v1/markets/{market}/book", get(book::<C>))
        .route("/v1/accounts/{address}", get(account::<C>))
        .route("/v1/accounts/{address}/withdrawals", get(withdrawals::<C>))
        .route("/v1/proofs/accounts/{address}", get(account_proof::<C>))
        .route("/v1/proofs/prices/{market}", get(price_proof::<C>))
        .route(
            "/v1/proofs/withdrawals/{batch}/{account}/{index}",
            get(withdrawal_proof::<C>),
        )
        .route("/v1/batches/{id}", get(batch_data::<C>))
        .route("/v1/steps/{step}/input", get(step_input::<C>))
        .route("/v1/info", get(info::<C>))
        .route("/v1/status", get(status::<C>))
        .route("/v1/ws", get(stream::<C>))
        .layer(CorsLayer::permissive())
        .with_state(shared)
}
