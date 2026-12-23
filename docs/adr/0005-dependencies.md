# 0005. Two dependencies: pgx and golang-jwt

## Context
The goal is to implement MCP without an SDK, not to avoid every library.

## Decision
JSON-RPC, both transports, version handling and the OAuth resource-server rules are written here
on the Go standard library. The Postgres wire protocol (`pgx`) and JWT signature checks
(`golang-jwt`) come from libraries.

## Consequences
- Signature checking is where a small mistake is a full bypass, so it stays in reviewed code. What
  is ours is the configuration (allowed algorithms, issuer, audience, expiry) and a test per rule.
- `encoding/json/v2` is used for messages because it rejects duplicate keys and matches names
  exactly. A proxy and this server then cannot read different methods out of one body.
