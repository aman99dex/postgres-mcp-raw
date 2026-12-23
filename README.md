<img src="docs/banner.svg" width="100%" alt="Postgres MCP. With a read-only login a SELECT goes through and a DELETE is stopped by Postgres itself.">

# Postgres MCP server in Go, with no SDK

A Model Context Protocol server for Postgres, written directly on JSON-RPC in Go. No MCP SDK.
An AI agent can look at tables, run queries and, if its token allows it, change rows.

The protocol is half of it. The other half is the question every database owner asks first:
**what stops the agent from doing more than it was allowed to?** Here the answer is Postgres
itself, not a filter that reads SQL.

| Claim | Proof |
|---|---|
| Speaks MCP `2026-07-28` (stateless) and the older `2025-11-25` / `2025-06-18` handshake | `scripts/e2e.py`: official Python SDK, both modes, stdio and HTTP |
| Follows the spec in places its author did not think of | official conformance suite, [results below](#conformance) |
| A read token cannot write, even if every check in this repo fails | `TestReaderLoginIsTheBoundary` |
| `UPDATE` without `WHERE` is rolled back, also when hidden in a CTE or a cascade | `TestWriterLimits` |
| One caller's settings and locks never reach the next caller | `TestNothingLeaksToTheNextCaller` |
| Cancelling a call stops the query inside Postgres | `TestCancelStopsTheQueryInPostgres` |
| A 5 MB value or an endless query cannot exhaust the server | `TestResultCaps` |
| Forged, expired, wrong-audience and `alg: none` tokens are refused | `internal/auth/auth_test.go` |
| It will not start with a login that has too many rights, or without the revokes in `setup.sql` | `TestOpenRefusesOverprivilegedLogins` |

## Architecture

```mermaid
flowchart LR
    C1[Local agent] -- "stdio<br/>one JSON per line" --> S
    C2[Remote agent] -- "HTTP POST /mcp<br/>Bearer token" --> O{Origin ok?}
    O --> T{"Token valid?<br/>issuer, audience, expiry"}
    T -- no --> E401["401 + where to get a token"]
    T --> H{"Headers match body?"}
    H --> S[handle request]
    S --> SC{"Token has the<br/>tool's scope?"}
    SC -- no --> E403["403 insufficient_scope"]
    SC -- db:read --> R["cursor in a read-only<br/>transaction"]
    SC -- db:write --> W["transaction, count rows,<br/>commit or roll back"]
    R -- login mcp_reader --> PG[(Postgres)]
    W -- login mcp_writer --> PG
```

| Tool | Scope | What it does |
|---|---|---|
| `list_tables` | `db:read` | tables this login can read |
| `describe_table` | `db:read` | columns, constraints, indexes |
| `query` | `db:read` | one `SELECT` / `VALUES` / `WITH`, capped at 500 rows and 1 MiB |
| `execute` | `db:write` | one `INSERT` / `UPDATE` / `DELETE` / `MERGE`, at most 100 rows changed |

## Quick start

Needs Go 1.27 and Docker.

```bash
docker compose up -d --wait          # demo database with setup.sql applied
go build -o bin/postgres-mcp-raw .

export MCP_READER_URL=postgres://mcp_reader:reader@127.0.0.1:55433/demo
export MCP_WRITER_URL=postgres://mcp_writer:writer@127.0.0.1:55433/demo   # optional
```

**Local client over stdio.** Run `postgres-mcp-raw stdio` as the server command. It gets `db:read`
unless `MCP_SCOPES="db:read db:write"` is set.

**Over HTTP**, with a throwaway key standing in for a real authorization server:

```bash
TOKEN=$(./bin/postgres-mcp-raw dev-token -scope "db:read")
./bin/postgres-mcp-raw http -issuer http://dev.invalid -jwks .dev/jwks.json
```

For a real deployment, point `-issuer` and `-jwks` at your identity provider and `-resource` at the
server's public URL, and put TLS in front.

**On your own database:** read [`setup.sql`](setup.sql) first. It creates the two logins and revokes
some defaults that every role gets, which can affect other users of that database.

## What it looks like

Real output, shortened to the text the agent sees:

```
query    select id, amount, status from invoices where customer_id = $1 order by id limit 2   [7]
  ->     [[6,"106.00","paid"],[56,"156.00","open"]]

query    select 1; drop table invoices
  ->     cannot insert multiple commands into a prepared statement (SQLSTATE 42601)

execute  update invoices set status = 'void'
  ->     rolled back: the statement changed 2000 rows and the limit is 100. Narrow the WHERE clause.
```

Started with the writer login where the reader belongs:

```
"fatal","error":"reader: login has more privilege than its scope allows: can write to customers; can write to invoices"
```

## Conformance

`@modelcontextprotocol/conformance` 0.2.0, run by `scripts/e2e.py`:

| Revision | Scenario | Checks |
|---|---|---|
| 2026-07-28 | http-header-validation | 14/14 |
| 2026-07-28 | tools-list | 4/4 |
| 2026-07-28 | dns-rebinding-protection | 2/2 |
| 2026-07-28 | server-stateless | 21/25, the other 4 need fixture tools only a test server has |
| 2026-07-28 | caching | 4/7, the other 3 need prompts and resources |
| 2025-11-25 | server-initialize, ping, tools-list, dns-rebinding-protection | 9/9 |

The remaining scenarios test features this server does not have (prompts, resources, elicitation,
streaming) and are not run.

## Cost

`select 1` from client to Postgres and back over stdio: **3.9 ms median, 9.2 ms p99** (1,000 calls,
Windows 11, Postgres in Docker). That is several round trips: begin, declare, fetch, rollback, reset.
A bare connection pool would be faster and would leak state between callers.

## Limits, honestly

- The changed-rows cap stops accidents, not a determined caller, who can make ten small calls.
- Text in the database can contain instructions aimed at the model. The server says so in its
  instructions, and scopes limit the damage. Nothing here detects it.
- Extensions can add functions that every role may call. Review yours the way `setup.sql` reviews the built-in ones.
- Tokens are checked until they expire. There is no revocation list, so keep lifetimes short.
- Logs contain the SQL and its parameters. Treat them as sensitive.
- Per-tenant isolation needs a login per tenant. [ADR 0001](docs/adr/0001-separate-logins-not-set-role.md) says why.
- Not tested against a real identity provider, only against keys generated by the tests.

## Tests

```bash
docker run -d --name mcp-test -e POSTGRES_PASSWORD=dev -p 127.0.0.1:55432:5432 postgres:17
MCP_TEST_ADMIN_URL=postgres://postgres:dev@127.0.0.1:55432/postgres go test ./...
uv run scripts/e2e.py bin/postgres-mcp-raw     # needs the compose database and npx
```

Use a disposable Postgres: the tests drop and create roles.

## Read more

[`docs/WHAT_BROKE.md`](docs/WHAT_BROKE.md) · [`docs/adr/`](docs/adr/) · [`LEARN.md`](LEARN.md), the project taught from zero

## Related projects

- [agent-code-sandbox](https://github.com/aman99dex/agent-code-sandbox): run AI-generated Python safely in gVisor
- [agent-approval-gate](https://github.com/aman99dex/agent-approval-gate): human approval before an agent does anything risky
- [orbis](https://github.com/aman99dex/orbis): local-first knowledge base with a built-in MCP server

## License

[MIT](LICENSE).
