# 0001. One Postgres login per scope, not SET ROLE

## Context
The server must run a read-only caller's SQL with fewer rights than a writer's. The common
approach is one powerful login plus `SET LOCAL ROLE reader` before the caller's statement.

## Decision
Each scope has its own login and its own pool. `db:read` uses `mcp_reader`, `db:write` uses
`mcp_writer`. Neither is a member of any other role. At startup the server inspects both logins,
and every role they could switch to, and refuses to start if either can do more than its scope.

## Alternatives rejected
- **`SET LOCAL ROLE`.** Tested on Postgres 17 and broken by one statement, because the session
  still belongs to the powerful login:
  `do $$ begin reset role; delete from t where id = 1; end $$` ran as `postgres` and deleted the row.
- **Parsing SQL and blocking dangerous statements.** A blocklist has to be right about every
  function and every future Postgres version. Grants have to be right once.
- **Row-level security keyed on a session setting** (for per-tenant tokens). The caller's SQL can
  call `set_config` on that setting too. Real tenant isolation here needs a login per tenant.

## Consequences
- Two pools, so twice the connections.
- An admin has to run `setup.sql` once. It also revokes some `PUBLIC` defaults, which affects other
  roles in that database. The file says so at the top.
- The read-only transaction and the cursor are second layers. `TestReaderLoginIsTheBoundary`
  checks the grants with both of them absent.
