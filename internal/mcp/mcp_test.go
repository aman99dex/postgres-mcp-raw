package mcp

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testServer(started chan<- struct{}) *Server {
	obj := jsontext.Value(`{"type":"object"}`)
	return &Server{
		Name: "t", Version: "1", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tools: []Tool{
			{Name: "echo", Scope: "r", InputSchema: obj, Handler: func(_ context.Context, a jsontext.Value) (any, error) { return a, nil }},
			{Name: "fail", Scope: "r", InputSchema: obj, Handler: func(context.Context, jsontext.Value) (any, error) { return nil, &ToolError{"try again"} }},
			{Name: "crash", Scope: "r", InputSchema: obj, Handler: func(context.Context, jsontext.Value) (any, error) { return nil, errors.New("password=hunter2") }},
			{Name: "write", Scope: "w", InputSchema: obj, Handler: func(context.Context, jsontext.Value) (any, error) { return 1, nil }},
			{Name: "block", Scope: "r", InputSchema: obj, Handler: func(ctx context.Context, _ jsontext.Value) (any, error) {
				started <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}},
		},
	}
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

func call(tool string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"a":1},` + meta + `}}`
}

func TestHTTP(t *testing.T) {
	h, err := testServer(nil).Handler(HTTPConfig{
		Resource: "https://db.test/mcp", AuthServer: "https://as.test", AllowedOrigins: []string{"https://ok.test"},
		Authenticate: func(_ *http.Request, tok string) (Principal, error) {
			if tok != "good" {
				return Principal{}, errors.New("bad token")
			}
			return Principal{Subject: "s", Scopes: []string{"r"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	list := `{"jsonrpc":"2.0","id":"x","method":"tools/list","params":{` + meta + `}}`
	type hd = map[string]string
	for _, tc := range []struct {
		name, body string
		hdr        hd // overrides; "" removes
		status     int
		want       string
	}{
		{"list", list, hd{"Mcp-Method": "tools/list"}, 200, `"resultType":"complete"`},
		{"call", call("echo"), nil, 200, `"structuredContent":{"a":1}`},
		{"base64 name", call("echo"), hd{"Mcp-Name": "=?base64?ZWNobw==?="}, 200, `"structuredContent"`},
		{"discover", strings.Replace(list, "tools/list", "server/discover", 1), hd{"Mcp-Method": "server/discover"}, 200, `"supportedVersions":["2026-07-28"`},
		{"tool error", call("fail"), hd{"Mcp-Name": "fail"}, 200, `"isError":true`},
		{"internal error hides detail", call("crash"), hd{"Mcp-Name": "crash"}, 200, `internal error`},
		{"unknown tool", call("nope"), hd{"Mcp-Name": "nope"}, 200, `-32602`},
		{"missing scope", call("write"), hd{"Mcp-Name": "write"}, 403, `insufficient_scope`},
		{"no token", list, hd{"Authorization": ""}, 401, ``},
		{"bad token", list, hd{"Authorization": "Bearer nope"}, 401, ``},
		{"foreign origin", list, hd{"Origin": "https://evil.test"}, 403, `origin`},
		{"allowed origin", list, hd{"Origin": "https://ok.test", "Mcp-Method": "tools/list"}, 200, ``},
		{"form post", list, hd{"Content-Type": "text/plain"}, 415, ``},
		{"method header lies", call("write"), hd{"Mcp-Method": "tools/list"}, 400, `-32020`},
		{"name header lies", call("write"), hd{"Mcp-Name": "echo"}, 400, `-32020`},
		{"version header lies", list, hd{"MCP-Protocol-Version": "2025-11-25"}, 400, `-32020`},
		{"no version header", list, hd{"MCP-Protocol-Version": ""}, 400, `-32020`},
		{"unknown version", strings.Replace(list, "2026-07-28", "1900-01-01", 1), hd{"MCP-Protocol-Version": "1900-01-01"}, 400, `"requested":"1900-01-01"`},
		{"no _meta", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, hd{"Mcp-Method": "tools/list"}, 400, `-32602`},
		{"no capabilities", strings.Replace(list, `,"io.modelcontextprotocol/clientCapabilities":{}`, "", 1), hd{"Mcp-Method": "tools/list"}, 400, `clientCapabilities`},
		{"unknown method", strings.Replace(list, "tools/list", "nope", 1), hd{"Mcp-Method": "nope"}, 404, `-32601`},
		{"ping is gone", strings.Replace(list, "tools/list", "ping", 1), hd{"Mcp-Method": "ping"}, 404, `-32601`},
		{"initialize is gone", strings.Replace(list, "tools/list", "initialize", 1), hd{"Mcp-Method": "initialize"}, 404, `-32601`},
		{"duplicate key", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`, nil, 400, `-3`},
		{"wrong case key", `{"jsonrpc":"2.0","id":1,"METHOD":"tools/list"}`, nil, 400, `-32600`},
		{"batch", `[` + list + `]`, nil, 400, `batching`},
		{"not json", `{`, nil, 400, `-32700`},
		{"null id", strings.Replace(list, `"x"`, `null`, 1), nil, 400, `-32600`},
		{"fraction id", strings.Replace(list, `"x"`, `1.5`, 1), nil, 400, `-32600`},
		{"too big", `"` + strings.Repeat("x", maxMessage) + `"`, nil, 413, ``},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{` + meta + `}}`, hd{"Mcp-Method": "notifications/cancelled"}, 202, ``},
		{"legacy initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, hd{"MCP-Protocol-Version": ""}, 200, `"protocolVersion":"2025-06-18"`},
		{"legacy initialize, future version", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}`, hd{"MCP-Protocol-Version": ""}, 200, `"protocolVersion":"2025-11-25"`},
		{"legacy ping", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, hd{"MCP-Protocol-Version": "2025-11-25"}, 200, `"result":{}`},
		{"legacy unknown method", `{"jsonrpc":"2.0","id":1,"method":"nope"}`, hd{"MCP-Protocol-Version": "2025-11-25"}, 200, `-32601`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/mcp", strings.NewReader(tc.body))
			for k, v := range (hd{"Authorization": "Bearer good", "Content-Type": "application/json", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "echo"}) {
				r.Header.Set(k, v)
			}
			for k, v := range tc.hdr {
				r.Header.Del(k)
				if v != "" {
					r.Header.Set(k, v)
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != tc.status || !strings.Contains(body, tc.want) {
				t.Fatalf("got %d %s", w.Code, body)
			}
			if strings.Contains(body, "hunter2") {
				t.Fatal("leaked an internal error")
			}
			challenge := w.Header().Get("WWW-Authenticate")
			if w.Code == 401 && !strings.Contains(challenge, `resource_metadata="https://db.test/.well-known/oauth-protected-resource/mcp"`) {
				t.Fatalf("challenge: %q", challenge)
			}
			if strings.Contains(body, "insufficient_scope") && !strings.Contains(challenge, `scope="w"`) {
				t.Fatalf("challenge: %q", challenge)
			}
		})
	}
	for path, want := range map[string]int{metadataPath: 200, metadataPath + "/mcp": 200, "/mcp": 405} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("GET %s: %d", path, w.Code)
		}
		if want == 200 && !strings.Contains(w.Body.String(), `"scopes_supported":["r","w"]`) {
			t.Error(w.Body.String())
		}
	}
}

func TestStdio(t *testing.T) {
	started := make(chan struct{}, 1)
	in, send := io.Pipe()
	recv, out := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- testServer(started).ServeStdio(context.Background(), Principal{Scopes: []string{"r"}}, in, out)
		out.Close()
	}()
	replies := bufio.NewScanner(recv)
	write := func(s string) {
		t.Helper()
		if _, err := io.WriteString(send, s+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(id, want string) {
		t.Helper()
		if !replies.Scan() {
			t.Fatal("no reply")
		}
		var r struct {
			ID jsontext.Value `json:"id"`
		}
		if err := json.Unmarshal(replies.Bytes(), &r, json.MatchCaseInsensitiveNames(false)); err != nil {
			t.Fatal(err)
		}
		if string(r.ID) != id || !strings.Contains(replies.Text(), want) {
			t.Fatalf("want id %s with %q, got %s", id, want, replies.Text())
		}
	}
	withID := func(s, id string) string { return strings.Replace(s, `"id":1`, `"id":`+id, 1) }

	write(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	expect("1", "-32602") // neither modern _meta nor a legacy handshake
	write("garbage")
	expect("null", "-32700")
	write(strings.Repeat("x", 3*maxMessage)) // the session survives it
	expect("null", "larger than")
	write(call("echo"))
	expect("1", "structuredContent")

	// A running call: others still get answered, a reused id is refused, and once
	// cancelled it is never answered.
	write(withID(call("block"), `"b"`))
	<-started
	write(withID(call("echo"), "2"))
	expect("2", "structuredContent")
	write(withID(call("echo"), `"b"`))
	expect(`"b"`, "already in use")
	write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"unknown"}}`)
	write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"b"}}`)

	write(`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	expect("3", "serverInfo")
	write(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	write(`{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	expect("4", `"result":{}`)

	send.Close()
	if replies.Scan() {
		t.Fatalf("unexpected reply %s", replies.Text())
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit at EOF")
	}
}
