# What broke

Kept while building. Go 1.27, pgx 5.13, Postgres 17, Windows 11.

## 1. `SET LOCAL ROLE` is not a boundary
The first design used one login and switched role per call. Before writing it I tried to break it:
`do $$ begin reset role; delete from t where id = 1; end $$` escaped and deleted the row. That is
why there are two logins.

## 2. I expected read-only transactions to be breakable too. They were not
The same trick with `set transaction read write` failed: "must be set before any query". So the
read-only transaction stayed, as a second layer behind the grants.

## 3. A pooled connection remembered the last caller
After `commit`, `search_path` was still `evil` and an advisory lock was still held. The next caller
would have run with both. Every call now ends with `DISCARD ALL`, or the connection is closed.

## 4. The row counter did not start at zero
`pg_stat_xact_user_tables` showed 6 changed rows in a transaction that had changed none. The
counters can carry over from earlier work on the connection. The cap uses a before/after difference.

## 5. Reads failed exactly when the size cap worked
Cutting off an oversized result closes the connection. The code then tried to `COMMIT` on it, so
the caller got "conn closed" instead of the truncated rows. Reads no longer commit at all.

## 6. An oversized `RETURNING` said "internal error"
Same cause on the write path. The write was rolled back, which is right, but the message was
useless. It now says what happened.

## 7. `ping` returned a reply with no result
`encoding/json/v2` changed `omitempty` to drop empty objects, so `"result": {}` disappeared. Found
by reading the v2 documentation before running it. The field uses `omitzero`.

## 8. The conformance suite found a bug my tests did not
A request marked as `2026-07-28` could still call `initialize`, which that revision removed. It has
to be 404. My tests only covered legacy `initialize`. Fixed, with a test.

## 9. A reviewer with fresh eyes got past the rows-changed cap
All my attack tests passed. A review whose only job was to break it then found:
- **200 MB written, "0 rows changed".** Postgres *large objects* live in a system table. No table
  grant covers them and the row counters do not see them. Every role may use them by default.
- **One caller could read another's running SQL.** I had revoked `pg_stat_activity` and missed
  `pg_stat_get_backend_activity`, which returns the same text.
- **One line over 1 MiB ended the stdio session**, because the line scanner cannot continue.
- **A signing key removed by the issuer stayed trusted** until a restart.

The fix for the first two is revokes in `setup.sql`. A forgotten revoke would be silent, so the
server now checks that list at startup and refuses to run without it. The lesson: I had tested the
doors I knew about. In Postgres, "what may every role do by default?" is a question to put to the
catalog, not to memory.

## 10. One end-to-end run stalled, and I do not know why
It timed out once with no output, while another heavy job ran on the machine. Eleven further runs
passed, one of them under the same conditions. The script now prints as it goes and gives each
scenario its own time limit, so a second stall would leave evidence.

## 11. Two conformance failures were my setup
The DNS rebinding check needs its own origin on the allow-list, as a real browser client would.
