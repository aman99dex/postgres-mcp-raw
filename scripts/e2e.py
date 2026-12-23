# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp==2.4.1"]
# ///
"""Checks the built server with clients this project did not write.

  uv run scripts/e2e.py path/to/binary

1. the official MCP Python SDK, over stdio and over HTTP with a token
2. the official conformance suite (needs npx), for the scenarios that apply

Needs the demo database: docker compose up -d --wait
"""
import asyncio, http.server, os, re, shutil, subprocess, sys, tempfile, threading, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

sys.stdout.reconfigure(line_buffering=True)
BIN = os.path.abspath(sys.argv[1])
URL = "http://127.0.0.1:18080/mcp"
ENV = os.environ | {
    "MCP_READER_URL": "postgres://mcp_reader:reader@127.0.0.1:55433/demo",
    "MCP_WRITER_URL": "postgres://mcp_writer:writer@127.0.0.1:55433/demo",
}
# Scenarios for features this server has, per revision. The suite's other
# scenarios need fixture tools, resources, prompts or elicitation.
CONFORMANCE = {
    "2026-07-28": ["server-stateless", "tools-list", "caching", "http-header-validation", "dns-rebinding-protection"],
    "2025-11-25": ["server-initialize", "ping", "tools-list", "dns-rebinding-protection"],
}


# Some checks need prompts, resources, or fixture tools that only a test server has.
# Those may fail; anything else failing is a real failure.
NOT_OFFERED = re.compile(r"Method not found: (prompts|resources)/|Not testable: server does not list the diagnostic tool")


async def exercise(transport, mode, writes):
    async with Client(transport, mode=mode) as c:
        names = [t.name for t in (await c.list_tools()).tools]
        assert names == ["list_tables", "describe_table", "query", "execute"], names
        r = await c.call_tool("query", {"sql": "select count(*)::int from invoices where status = $1", "params": ["open"]})
        assert r.structured_content["rows"] == [[1334]], r
        r = await c.call_tool("query", {"sql": "delete from invoices"})
        assert r.is_error, r
        try:
            r = await c.call_tool("execute", {"sql": "update invoices set status = 'void'"})
            assert writes and r.is_error and "changed 2000 rows" in r.content[0].text, r
        except Exception as e:
            assert not writes, e
            print("   execute without db:write ->", str(e)[:90])


def token(tmp, scope):
    return subprocess.run([BIN, "dev-token", "-dir", tmp, "-audience", URL, "-scope", scope],
                          check=True, capture_output=True, text=True).stdout.strip()


def auth_proxy(tok):
    """The conformance runner cannot send a token, so this adds one."""
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def forward(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
            req = urllib.request.Request(URL, body or None, hdrs | {"Authorization": "Bearer " + tok}, method=self.command)
            try:
                resp = urllib.request.urlopen(req)
            except urllib.error.HTTPError as e:
                resp = e
            data = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.headers.get("Content-Type", "text/plain"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_POST = do_GET = do_DELETE = forward
        def log_message(self, *a): pass
    class Quiet(http.server.ThreadingHTTPServer):
        def handle_error(self, *a): pass  # clients that hang up on keep-alive connections
    s = Quiet(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{s.server_port}/mcp"


def conformance(job):
    url, version, scenario = job
    try:
        p = subprocess.run([shutil.which("npx"), "-y", "@modelcontextprotocol/conformance@0.2.0", "server", "--url", url,
                            "--scenario", scenario, "--spec-version", version], capture_output=True, text=True, encoding="utf-8", timeout=60)
    except subprocess.TimeoutExpired as e:
        return version, scenario, 1, f"no result within {e.timeout} s"
    return version, scenario, p.returncode, p.stdout + p.stderr


async def main():
    for mode in ("auto", "legacy"):
        for scopes in ("db:read", "db:read db:write"):
            print("stdio", mode, scopes)
            params = StdioServerParameters(command=BIN, args=["stdio"], env=ENV | {"MCP_SCOPES": scopes})
            await exercise(stdio_client(params, errlog=subprocess.DEVNULL), mode, "write" in scopes)

    with tempfile.TemporaryDirectory() as tmp:
        rw, ro = token(tmp, "db:read db:write"), token(tmp, "db:read")
        log = open(os.path.join(tmp, "server.log"), "w")
        url = auth_proxy(rw)
        srv = subprocess.Popen([BIN, "http", "-origins", url.removesuffix("/mcp"), "-addr", "127.0.0.1:18080", "-resource", URL, "-issuer", "http://dev.invalid",
                                "-jwks", os.path.join(tmp, "jwks.json")], env=ENV, stderr=log)
        try:
            for _ in range(50):
                try:
                    urllib.request.urlopen("http://127.0.0.1:18080/.well-known/oauth-protected-resource").close(); break
                except OSError: await asyncio.sleep(0.1)
            for mode in ("auto", "legacy"):
                for tok, writes in ((ro, False), (rw, True)):
                    print("http", mode, "read+write" if writes else "read only")
                    async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + tok}) as hc:
                        await exercise(streamable_http_client(URL, http_client=hc), mode, writes)
            jobs = [(url, v, s) for v, ss in CONFORMANCE.items() for s in ss]
            failed = False
            first = conformance(jobs[0])  # fills the npx cache before the parallel ones
            with ThreadPoolExecutor(6) as ex:
                for version, scenario, code, out in [first, *ex.map(conformance, jobs[1:])]:
                    summary = re.findall(r"Passed: .*", out)
                    print("conformance", version, scenario, "ok" if code == 0 else "not ok", *summary[-1:])
                    errors = re.findall(r"^    Error: (.*)", out, re.M)
                    if code and errors and all(NOT_OFFERED.search(e) for e in errors):
                        print("   only failed on features this server does not offer:", len(errors))
                    elif code:
                        failed = True; print(out[-3500:])
            sys.exit(failed)
        finally:
            srv.terminate(); srv.wait(); log.close()

asyncio.run(main())
