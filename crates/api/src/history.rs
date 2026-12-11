//! History in ClickHouse: trades and what happened to accounts, written
//! from the event stream by a task of its own.
//!
//! Nothing on the way of an order or of market data waits for this: when
//! ClickHouse is slow or away, rows wait in a bounded buffer and the oldest
//! are dropped. ClickHouse is spoken to over its HTTP interface, with
//! values passed as query parameters, never put into the SQL text.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use access_core::boundary::{Core, EventBody, StreamError};
use alloy_primitives::Address;
use anyhow::{Context, bail, ensure};
use serde_json::{Value, json};
use tracing::warn;

use crate::render;

/// Rows kept while ClickHouse cannot take them.
const BUFFER: usize = 200_000;
/// Rows sent in one insert.
const CHUNK: usize = 5_000;
const FLUSH: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct History {
    client: reqwest::Client,
    url: String,
    database: String,
    user: Option<String>,
    password: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl History {
    /// `url` is the HTTP interface of ClickHouse, as `http://127.0.0.1:8123`.
    pub fn new(
        url: &str,
        database: &str,
        user: Option<String>,
        password: Option<String>,
    ) -> anyhow::Result<Self> {
        // The name goes into the SQL text, so only a plain name is taken.
        ensure!(
            !database.is_empty()
                && database
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "the database name may hold letters, digits and _ only"
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .context("the HTTP client")?;
        Ok(Self {
            client,
            url: url.trim_end_matches('/').to_owned(),
            database: database.to_owned(),
            user,
            password,
        })
    }

    async fn send(
        &self,
        sql: &str,
        params: &[(&str, String)],
        body: String,
    ) -> anyhow::Result<String> {
        let mut query: Vec<(String, String)> = vec![("query".to_owned(), sql.to_owned())];
        for (name, value) in params {
            query.push((format!("param_{name}"), value.clone()));
        }
        let mut request = self.client.post(&self.url).query(&query).body(body);
        if let Some(user) = &self.user {
            request = request.header("X-ClickHouse-User", user);
        }
        if let Some(password) = &self.password {
            request = request.header("X-ClickHouse-Key", password);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            bail!("ClickHouse answered {status}: {}", text.trim());
        }
        Ok(text)
    }

    /// Makes the tables if they are not there.
    pub async fn prepare(&self) -> anyhow::Result<()> {
        let db = &self.database;
        self.send(
            &format!(
                "CREATE TABLE IF NOT EXISTS {db}.trades (
                    seq UInt64, time DateTime64(3), market UInt32, price UInt64, qty UInt64,
                    taker_is_buy UInt8, shard UInt16, height UInt64
                ) ENGINE = ReplacingMergeTree ORDER BY (market, time, seq)"
            ),
            &[],
            String::new(),
        )
        .await?;
        self.send(
            &format!(
                "CREATE TABLE IF NOT EXISTS {db}.account_events (
                    seq UInt64, time DateTime64(3), account FixedString(42),
                    kind LowCardinality(String), fields String
                ) ENGINE = ReplacingMergeTree ORDER BY (account, seq)"
            ),
            &[],
            String::new(),
        )
        .await?;
        Ok(())
    }

    async fn insert(&self, table: &str, rows: &[Value]) -> anyhow::Result<()> {
        let mut body = String::new();
        for row in rows {
            body.push_str(&row.to_string());
            body.push('\n');
        }
        self.send(
            &format!("INSERT INTO {}.{table} FORMAT JSONEachRow", self.database),
            &[],
            body,
        )
        .await?;
        Ok(())
    }

    async fn select(&self, sql: &str, params: &[(&str, String)]) -> anyhow::Result<Vec<Value>> {
        let text = self.send(sql, params, String::new()).await?;
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).context("a row of ClickHouse"))
            .collect()
    }

    /// The last trades of a market, newest first.
    pub async fn trades(&self, market: u32, limit: u32) -> anyhow::Result<Vec<Value>> {
        self.select(
            &format!(
                "SELECT seq, toUnixTimestamp64Milli(time) AS timeMs, price, qty,
                        taker_is_buy = 1 AS takerIsBuy
                 FROM {}.trades FINAL
                 WHERE market = {{market:UInt32}}
                 ORDER BY time DESC, seq DESC LIMIT {{limit:UInt32}}
                 FORMAT JSONEachRow",
                self.database
            ),
            &[("market", market.to_string()), ("limit", limit.to_string())],
        )
        .await
    }

    /// Candles of a market: open, high, low, close and volume of each
    /// interval that had a trade, oldest first. Times are Unix milliseconds.
    pub async fn candles(
        &self,
        market: u32,
        interval_seconds: u32,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> anyhow::Result<Vec<Value>> {
        self.select(
            &format!(
                "SELECT toUnixTimestamp(toStartOfInterval(time, toIntervalSecond({{interval:UInt32}}))) * 1000 AS timeMs,
                        argMin(price, (time, seq)) AS open, max(price) AS high,
                        min(price) AS low, argMax(price, (time, seq)) AS close,
                        sum(qty) AS volume
                 FROM {}.trades FINAL
                 WHERE market = {{market:UInt32}}
                   AND time >= fromUnixTimestamp64Milli({{from:Int64}})
                   AND time < fromUnixTimestamp64Milli({{to:Int64}})
                 GROUP BY timeMs ORDER BY timeMs LIMIT {{limit:UInt32}}
                 FORMAT JSONEachRow",
                self.database
            ),
            &[
                ("market", market.to_string()),
                ("interval", interval_seconds.to_string()),
                ("from", from_ms.min(i64::MAX.unsigned_abs()).to_string()),
                ("to", to_ms.min(i64::MAX.unsigned_abs()).to_string()),
                ("limit", limit.to_string()),
            ],
        )
        .await
    }

    /// What happened to an account, newest first, before the event `before`.
    pub async fn account_events(
        &self,
        account: Address,
        before: u64,
        limit: u32,
    ) -> anyhow::Result<Vec<Value>> {
        self.select(
            &format!(
                "SELECT seq, toUnixTimestamp64Milli(time) AS timeMs, kind, fields
                 FROM {}.account_events FINAL
                 WHERE account = {{account:String}} AND seq < {{before:UInt64}}
                 ORDER BY seq DESC LIMIT {{limit:UInt32}}
                 FORMAT JSONEachRow",
                self.database
            ),
            &[
                ("account", format!("{account:#x}")),
                ("before", before.to_string()),
                ("limit", limit.to_string()),
            ],
        )
        .await
    }
}

/// Writes the events of the core to ClickHouse until the core is gone.
/// Balances and positions are not history; they are read from the node.
pub async fn record<C: Core>(core: Arc<C>, history: History) {
    let mut events = core.subscribe();
    let mut trades: VecDeque<Value> = VecDeque::new();
    let mut accounts: VecDeque<Value> = VecDeque::new();
    let mut tick = tokio::time::interval(FLUSH);
    loop {
        tokio::select! {
            event = events.next() => match event {
                Ok(event) => match &event.body {
                    EventBody::Trade(trade) => trades.push_back(json!({
                        "seq": event.seq.to_string(),
                        "time": trade.time_ms,
                        "market": trade.market,
                        "price": trade.price.to_string(),
                        "qty": trade.qty.to_string(),
                        "taker_is_buy": u8::from(trade.taker_is_buy),
                        "shard": trade.origin.shard,
                        "height": trade.origin.height.to_string(),
                    })),
                    EventBody::Account(update) => {
                        let (kind, fields) = render::change(&update.change);
                        if kind != "balance" && kind != "position" {
                            accounts.push_back(json!({
                                "seq": event.seq.to_string(),
                                "time": now_ms(),
                                "account": format!("{:#x}", update.account),
                                "kind": kind,
                                "fields": fields.to_string(),
                            }));
                        }
                    }
                    EventBody::Book(_) | EventBody::Progress(_) => {}
                },
                Err(StreamError::Lagged { missed }) => {
                    warn!(missed, "history fell behind the event stream; these events are not in it");
                }
                Err(StreamError::Closed) => return,
            },
            _ = tick.tick() => {
                for (table, rows) in [("trades", &mut trades), ("account_events", &mut accounts)] {
                    while !rows.is_empty() {
                        let chunk: Vec<Value> = rows.iter().take(CHUNK).cloned().collect();
                        if let Err(error) = history.insert(table, &chunk).await {
                            warn!(%error, table, waiting = rows.len(), "writing history failed");
                            break;
                        }
                        rows.drain(..chunk.len());
                    }
                    if rows.len() > BUFFER {
                        let over = rows.len().saturating_sub(BUFFER);
                        warn!(table, dropped = over, "history buffer full; the oldest rows are dropped");
                        rows.drain(..over);
                    }
                }
            }
        }
    }
}
