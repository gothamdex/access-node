# access-node

> **Under active development.** Not ready to run. Not audited. Do not use with real funds.

Access node for GothamDEX. It is the public entry point of the exchange and
anyone can run one.

- **Gateway:** receives wallet-signed orders over REST and WebSocket, checks
  signatures and nonces, and forwards them to the validator committee.
- **Market data and history:** order book, trades, candles, positions and
  funding history.
- **Proofs:** Merkle proofs for withdrawals and for the escape hatch.
- **Batch data:** the header of every batch and the input of every step, so
  that anyone can replay the exchange from an access node alone.
- **Verifier:** replays every batch with the same engine as the validators and
  raises an alert, or a challenge on L1, when a posted root is wrong.

Validators connect out to access nodes; access nodes never connect to
validators.

## Workspace

| Path | Purpose |
| --- | --- |
| `crates/access-core` | The boundary to the API (`boundary`), the real core that replays the validators' engine, follows L1 and gives proofs (`replica`), and a fake core for tests (`fake`) |
| `crates/api` | REST and WebSocket API, signed receipts, rate limit, history in ClickHouse (feature `history`) |
| `bin/access-node` | Access node binary: `run` and `register` |
| `bin/escape-cli` | Standalone escape tool, released as its own small binary |

## Modes

A node runs in one of two modes, chosen when it starts:

- **full** serves the whole API and keeps history (trades, candles, what
  happened to an account) in a ClickHouse server. A full node that is not
  told where its ClickHouse server is does not start.
- **gateway** takes orders and serves the order book, the live streams,
  account snapshots, proofs and batch data, and keeps no history. It needs
  no ClickHouse and fits a small server. The routes of history answer that
  the node keeps none, and the app then builds its chart from the live
  stream alone.

History is also a cargo feature of the binary, `history`, on by default. A
binary built without it runs as a gateway only and holds no code that
speaks to ClickHouse.

## Core and API

The API reaches the core only through the trait `access_core::boundary::Core`:
it hands in signed messages, reads one numbered stream of events (trades,
book changes, account changes, progress towards finality) and asks for
snapshots and Merkle proofs. A trade is reported when it is matched and is
final only when a later event says it is settled; a micro-batch that is not
settled in time is reported as void.

API code is tested against `access_core::fake::FakeCore` (feature `fake`),
without validators, an engine or a state tree. `crates/api/tests/boundary.rs`
shows how.

The message types, the engine and the replay of batches come from the
`validator-node` repository, so there is one implementation of each. Until
it has a release tag, the build expects a checkout of it next to this
repository (`../validator-node`).

Until validators open connections to access nodes, the node reads the input
of each step from the HTTP interface of the validators it is given, and
compares every batch with the one posted to L1.

## Escape tool

`escape-cli` takes an account's funds out through the escape hatch on L1
once the exchange is frozen. It needs an Ethereum node and any one access
node, and nothing of the team's: no website, no server, no access node of
ours. Its commands:

- `status` shows how far the exit has come on L1 and what it still waits
  for.
- `begin`, `tally` and `seal` are the three steps that open the exits after
  a freeze: fixing the state exits are paid from, counting the deposits
  that state had not applied, and setting the share each token is paid at.
  Anyone may run them, once for everyone.
- `refund` sends the deposits of an account that the exit state had not
  applied back to the account, in full.
- `exit` fetches the proofs of an account, checks them against the roots
  the escape hatch holds, tries the call, and sends it when it is given a
  key. Anyone may send the exit of any account: the money goes to the
  account's own address, and the key only pays the gas.
- `open-vault` does the one call that lets accounts with shares of the LP
  vault be paid.
- `rebuild` is for those who trust no access node: it replays every batch
  from its data on the user's machine, comparing each with L1, and `exit`
  then takes its proofs from that state. Batch data may come from any node
  that serves it; a wrong source can refuse to help but cannot make the
  state wrong.

A proof that does not hold against L1 is never sent, wherever it came from.

## Status

Under active development: the team is still updating this repository, and
setup and build instructions will be added once it is ready. Not audited. Do
not use with real funds.

## License

Apache-2.0
