# 0002. Reads go through a cursor

## Context
A model will write `select * from events`. Postgres would compute and send every row, and the
server would throw most of them away. `LIMIT` cannot be appended safely to SQL we did not write.

## Decision
`query` sends `DECLARE mcp_cursor CURSOR FOR <sql>` and then `FETCH 501`. The statement goes over
the extended protocol, which accepts exactly one statement, so `select 1; delete ...` is a syntax
error. Values are sent separately as `$1`, `$2`.

## Consequences
- Postgres stops working at the cap. An endless recursive query returns 500 rows right away.
- `DECLARE` accepts only `SELECT`, `VALUES` and `WITH`, and refuses data-changing CTEs.
- `EXPLAIN` and `SHOW` do not work through `query`. Nobody has needed them yet.
- A row cap does not bound size: one value can be 1 GB. There is a byte cap on the result and a
  cap on a single wire message, and a test for each.
