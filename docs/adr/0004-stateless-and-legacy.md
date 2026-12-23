# 0004. Serve the stateless revision and the handshake revisions

## Context
MCP 2026-07-28 removed `initialize`, sessions and `ping`. Every request now states its own version
in `_meta`. Many clients still start with `initialize`.

## Decision
Support 2026-07-28, 2025-11-25 and 2025-06-18 with one code path. A request that carries modern
`_meta` is modern. Otherwise it is legacy, and only if the transport has seen evidence of that:
the version header over HTTP, or a completed `initialize` over stdio. No session id is ever issued.

## Consequences
- A modern client that forgets `_meta` gets an error naming it, instead of being treated as legacy.
- Any instance can answer any request, so the HTTP server scales without sticky sessions.
- Responses are always plain JSON. No tool streams, so there is no SSE.
