# 0003. Roll back a write that changes too many rows

## Context
The classic agent accident is `UPDATE` without `WHERE`. The token allows it and Postgres allows it.

## Decision
`execute` counts changed rows before committing and rolls back above 100. The count is the
difference in `pg_stat_xact_user_tables` before and after the statement.

## Alternatives rejected
- **The command tag (`UPDATE 1`).** It reports only the outer statement.
  `with x as (update everything) update one row` reports 1. Cascading deletes are missed as well.
- **Requiring a `WHERE` clause.** `where true` satisfies it.

## Consequences
- CTEs, triggers and cascades are all counted.
- The counters can still hold numbers from an earlier transaction on the same connection. This
  showed up in the first experiment (6 before any write), which is why it is a difference.
- It counts rows in tables. Large objects are not rows, so `setup.sql` revokes them entirely and
  startup fails if that was not done.
- It limits accidents. A caller that wants to change 1,000 rows can do it in ten calls.
