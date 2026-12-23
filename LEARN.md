# LEARN: a Postgres MCP server from zero

Each section is one idea and climbs the same ladder: **analogy**, **plain words**, **example**,
**deeper**, **code**, **why**, **interview**. Take one section at a time.

1. What MCP is
2. JSON-RPC, the envelope
3. Two transports: stdio and HTTP
4. From a handshake to stateless
5. Two kinds of failure
6. Tokens: who are you, and is this token for me?
7. Scopes: 401 and 403
8. Why a role switch does not protect you
9. One statement at a time
10. Cursors: stop the work, not only the output
11. Counting what a write really changed
12. The connection that remembered
13. Cancelling
14. The project in two minutes

---

## 1. What MCP is

**Analogy.** A wall socket. Lamp makers and power companies never meet, but every lamp fits because
both follow the same socket shape. The analogy breaks here: a socket only delivers power, while MCP
also lets the lamp ask "what can you do?".

**Plain words.** A language model only produces text. To do something it needs *tools*: functions
that another program runs for it. MCP (Model Context Protocol) is the agreed shape of the messages
between the AI application (the *client*) and the program that has the tools (the *server*).

**Example.** The client asks `tools/list`. We answer with four tools. The model picks `query` and
the client sends `tools/call` with the SQL. We run it and send rows back.

**Deeper.** Each tool carries a JSON Schema, a machine-readable description of its arguments. The
model reads the name, description and schema to decide how to call it.

**Code.** The `Tool` struct in `internal/mcp/server.go`. `Scope` and `Handler` are tagged `json:"-"`,
so they never leave the server.

**Why.** Without a standard, every AI app needs custom code for every data source.

**Interview.** *"What does MCP give you over a REST API?"* Discovery. The client learns at run time
which tools exist and what arguments they take, so one client works with servers it has never seen.

## 2. JSON-RPC, the envelope

**Analogy.** A numbered order slip. The kitchen can finish slip 7 before slip 6, and the number says
whose food it is.

**Plain words.** *RPC* means remote procedure call: asking another program to run a function.
JSON-RPC is a small format for that. A *request* has an `id` and gets an answer with the same `id`.
A *notification* has no `id` and gets no answer.

**Example.**
```
-> {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{...}}
<- {"jsonrpc":"2.0","id":1,"result":{...}}
```

**Deeper.** What if a body contains `"method"` twice? Some parsers keep the first, others the last.
If a security proxy reads the first (`tools/list`, harmless) and the server the last (`tools/call`),
the attacker has passed the guard. This family is called *request smuggling*.

**Code.** `parseRequest` in `jsonrpc.go`. `encoding/json/v2` rejects duplicate names and does not
accept `METHOD` for `method`. The older `encoding/json` accepts both.

**Why.** `checkHeaders` in `http.go` closes the same hole between headers and body: if `Mcp-Method`
says one thing and the body another, the request is refused.

**Interview.** *"Name a parser differential."* Duplicate JSON keys. Two correct-looking parsers
disagree, and the attacker lives in the gap.

## 3. Two transports: stdio and HTTP

**Analogy.** Talking to someone in your room, or posting letters. In the room you need no ID card.
By post, every letter must prove who sent it.

**Plain words.** *stdio* is a program's standard input and output. The client starts our server as a
child program and they exchange lines of text. *HTTP* is for a server on another machine.

**Example.** On stdio, one message is one line. That is all the framing there is.

**Deeper.** On stdio, a stray `print` corrupts the conversation, so logs go to *stderr*, a separate
stream. On HTTP, a web page you visit could make your browser call a server on your own laptop. The
browser attaches an `Origin` header naming the page, and we refuse origins we do not know.

**Code.** `ServeStdio` in `stdio.go`, `httpHandler.mcp` in `http.go`. The order in the HTTP handler
is deliberate: origin, then token, then body. A stranger costs us as little as possible.

**Interview.** *"Why check Origin on a server bound to localhost?"* DNS rebinding: a page can point
its own hostname at 127.0.0.1 and reach local services through the victim's browser.

## 4. From a handshake to stateless

**Analogy.** A phone call against postcards. On a call you say who you are once. On postcards you
write it every time, and any clerk can handle any card.

**Plain words.** Older MCP began with `initialize`, and the server remembered the client. The July
2026 revision removed that. Every request now carries its protocol version and the client's abilities.

**Example.** `"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", ...}` in every request.

**Deeper.** With memory, request 2 must reach the same machine as request 1 (*sticky sessions*), and
a restart loses everybody. Without memory, any copy of the server can answer anything.

**Code.** `handle` in `server.go`. `metaProtocol()` decides modern or legacy, and one code path serves both.

**Why both?** Many clients still speak the old way. A server only new clients can use is not much use.

**Interview.** *"How do you support two protocol versions without two code bases?"* Decide the version
at the edge, then share everything after it. Here only five places know the difference.

## 5. Two kinds of failure

**Analogy.** A letter returned because the address is unreadable, and a letter that arrived and got
the answer "no". Different problems, different fixes.

**Plain words.** If the *message* is wrong, we send a JSON-RPC `error`. If the message was fine but
the *work* failed, we send a normal result marked `isError: true`.

**Example.** Unknown tool: protocol error. A typo in a column name: a tool result saying
`column "nme" does not exist (SQLSTATE 42703) at character 8`.

**Deeper.** The model reads tool results. Protocol errors are mostly handled by the client program.
So a mistake the model can fix must arrive as a tool result, with enough detail to fix it.

**Code.** `ToolError` in `server.go`, and `explain` in `pg/store.go`, which turns database errors
into it. Every other error is logged, and the caller sees only "internal error", because internal
errors can contain passwords. The test looks for `hunter2`.

**Interview.** *"How should a tool report errors to an agent?"* As feedback it can act on, and never
with internals it should not see.

## 6. Tokens: who are you, and is this token for me?

**Analogy.** A festival wristband. The guard checks it is genuine, is for *this* festival, and is for today.

**Plain words.** An *access token* is a signed note from an identity server: "this is agent-7, it may
read, until 15:00". We verify the signature with the identity server's public key.

**Example.** The payload is `iss` (who signed), `aud` (who it is for), `sub` (who it is about),
`scope` (what it may do) and `exp` (until when).

**Deeper.** Three classic attacks, each with a test:
- **Wrong audience.** A token for the calendar service, stolen or passed on, must not open the
  database. That is what `aud` is for.
- **`alg: none`.** A token that says "I am not signed", accepted by careless libraries.
- **Algorithm confusion.** The public key is public. If the server also accepts HMAC, where one key
  both signs and checks, an attacker signs with the public key and passes.

**Code.** `NewVerifier` in `internal/auth/auth.go`: a fixed list of three asymmetric algorithms, plus
issuer, audience and a required expiry.

**Interview.** *"What do you check on a JWT?"* Signature with an algorithm I chose, issuer, audience,
expiry. Most people forget audience.

## 7. Scopes: 401 and 403

**Analogy.** 401: "show me your badge." 403: "that is your badge, but it does not open this door."

**Plain words.** A *scope* is a permission named in the token. `db:read` opens three tools and
`db:write` opens one.

**Example.** A read token calls `execute`:
`403` with `WWW-Authenticate: Bearer ... scope="db:write", error="insufficient_scope"`.

**Deeper.** That header is for the client program. It can send the user to approve exactly the
missing scope and then retry. A 401 also names a metadata URL that says where to get a token.

**Code.** `callTool` compares scopes, and `setChallenge` writes the header.

**Why does `tools/list` show `execute` to a read token?** So the client can discover that it exists
and ask for access. Hiding it would not protect anything.

**Interview.** *"401 or 403?"* 401 when I do not know you. 403 when I do and the answer is no.

## 8. Why a role switch does not protect you

**Analogy.** A manager puts on a cleaner's jacket to be "limited". The office keys are still in the pocket.

**Plain words.** In Postgres, a *role* is a user with rights. You can log in as a powerful role and
temporarily act as a weaker one. The session still belongs to the powerful one, and SQL can switch back.

**Example.** I ran this as the "limited" role, and it deleted a row as `postgres`:
```sql
do $$ begin reset role; delete from t where id = 1; end $$
```

**Deeper.** The rule: *a limit does not hold if the limited party can lift it.* The same rule rules
out tenant checks based on a session setting. It is also why `temp_file_limit` is set by a superuser
in `setup.sql`: only a superuser may change it.

**Code.** Two pools in `Store`. `checkPrivileges` refuses logins that are too strong. It checks every
role the login is a *member* of, because a `NOINHERIT` membership shows no rights until it is used.

**Interview.** *"How do you let an LLM run SQL safely?"* I do not judge the SQL. I give the connection
only the rights it needs, so the worst possible statement is still allowed to be harmless.

## 9. One statement at a time

**Analogy.** A form with one box, against a blank page. On a blank page someone can add a line.

**Plain words.** Postgres has two ways to receive SQL. The *simple* one accepts several statements in
one string. The *extended* one accepts exactly one, with values sent separately.

**Example.** `select 1; drop table invoices` gives "cannot insert multiple commands into a prepared statement".

**Deeper.** This also decides SQL injection. A value sent as `$1` is never parsed as SQL. The test
inserts a customer named `Robert'); drop table customers;--`, and it is only a strange name.

**Code.** `exec` in `store.go` uses `ExecParams`.

**Interview.** *"What prevents SQL injection?"* Keeping code and data in separate channels. Escaping
is a way to live without that.

## 10. Cursors: stop the work, not only the output

**Analogy.** Asking a librarian for "all books on history" and stopping after 500 have been carried
over, or asking for 500 and the librarian stops walking.

**Plain words.** A *cursor* is a bookmark in a result. You fetch some rows, and Postgres computes no more than that.

**Example.** A query that counts upwards forever returns its first 500 rows at once.

**Deeper.** Rows are not a measure of size. One row can hold 1 GB. So there are three caps: rows
(501 fetched, 500 returned, which is how we know to say `truncated`), total bytes, and the size of
one wire message.

**Code.** `Query` in `store.go`.

**Interview.** *"A user asks for everything. What happens?"* The cap belongs where the work is done.
Trimming in the API protects the client, and the database still suffers.

## 11. Counting what a write really changed

**Analogy.** A contractor says "I changed one lamp". The electricity meter says otherwise. Read the meter.

**Plain words.** Before committing a write we ask how many rows changed. Over 100, we undo it.

**Example.** `with x as (update customers set name='x' returning 1) update customers set name='y' where id=1`
reports "UPDATE 1" and changes 1,000 rows. Deleting one customer reports 1 and removes 200 orders
through a *cascade*, a rule that deletes dependent rows.

**Deeper.** Postgres keeps statistics about every row it touches, however it got there. We read them
before and after, inside the same transaction. The difference is the truth.

**What it missed.** A meter only measures what runs through it. Postgres can also store *large
objects*, files kept outside your tables. A reviewer wrote 200 MB of them and the meter said 0. They
are now switched off in `setup.sql`, and the server checks that at startup.

**Code.** `tuplesWritten` and `Execute`.

**Interview.** *"How do you limit the blast radius of an agent?"* Measure the effect inside the
transaction and decide before committing. Then say what it does not cover: many small writes.

## 12. The connection that remembered

**Analogy.** A hotel room that is not cleaned between guests. You find the last guest's alarm set for 4 am.

**Plain words.** Opening a database connection is slow, so servers keep some open and share them.
That is a *pool*. Settings made on a connection stay on it.

**Example.** Caller A sets `search_path` (where Postgres looks for tables) to `evil`. Caller B gets
the same connection, and B's `select * from orders` reads `evil.orders`.

**Deeper.** Ending the transaction is not enough. Session settings, advisory locks and prepared
statements outlive it. `DISCARD ALL` clears them. If even that fails, the connection is closed.

**Code.** The end of `inTx`. The test forces a pool of one, so the second call must reuse the connection.

**Interview.** *"What can go wrong with connection pooling?"* Session state crossing between users.

## 13. Cancelling

**Analogy.** Hanging up does not stop the kitchen from cooking. Someone has to tell the kitchen.

**Plain words.** When a client gives up, the query must stop in the database, not only in our program.

**Example.** On stdio the client sends `notifications/cancelled` with the request's id. On HTTP it closes the connection.

**Deeper.** To hear "cancel" while a query runs, the reading loop cannot be busy with that query. So
each request runs in its own *goroutine*, a lightweight thread, and the loop keeps reading.

**Code.** The `inFlight` map in `stdio.go`. In Go, a `context` carries the cancellation all the way
into the driver, which tells Postgres. The test watches `pg_stat_activity` until the query is gone.

**Interview.** *"How do you know cancellation works?"* I look on the other side. The client returning
early proves nothing about the server.

## 14. The project in two minutes

"I built an MCP server for Postgres without an SDK, to understand the protocol. It speaks the new
stateless revision and the older handshake, and I check it with the official SDK and conformance
suite, which found a bug I had missed.

The interesting part is security. The common approach is to switch to a weaker role before running
the agent's SQL. I tested that and escaped it with one statement. So each permission has its own
database login, and the server refuses to start if a login is too powerful. Reads go through a
cursor, so a huge query stops early. Writes are measured inside the transaction and rolled back if
they touch too many rows, including rows changed by cascades.

What it does not do: it cannot detect instructions hidden in the data, and the row cap stops
accidents, not a determined attacker."
