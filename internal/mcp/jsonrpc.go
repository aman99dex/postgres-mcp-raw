// Package mcp implements the server side of the Model Context Protocol directly
// on JSON-RPC 2.0, without an SDK. It knows nothing about Postgres.
package mcp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
)

// JSON-RPC and MCP error codes.
const (
	codeParse              = -32700
	codeInvalidRequest     = -32600
	codeMethodNotFound     = -32601
	codeInvalidParams      = -32602
	codeInternal           = -32603
	codeHeaderMismatch     = -32020
	codeUnsupportedVersion = -32022
)

// request is one JSON-RPC request, or a notification when ID is empty.
type request struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id,omitempty"`
	Method  string         `json:"method"`
	Params  jsontext.Value `json:"params,omitempty"`
}

func (r *request) isNotification() bool { return len(r.ID) == 0 }

type response struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id"`
	Result  any            `json:"result,omitzero"`
	Error   *rpcError      `json:"error,omitzero"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`

	// status is the HTTP status the Streamable HTTP transport must use.
	status int
	// needScope is set when the caller's token lacks a scope (HTTP 403).
	needScope string
}

func newError(status, code int, format string, args ...any) *rpcError {
	return &rpcError{Code: code, Message: fmt.Sprintf(format, args...), status: status}
}

// parseRequest decodes exactly one message. encoding/json/v2 matters here: it
// matches keys case-sensitively and rejects duplicate keys, so this server and a
// proxy in front of it cannot read two different methods out of one body.
func parseRequest(body []byte) (*request, *rpcError) {
	body = bytes.TrimSpace(body)
	if !jsontext.Value(body).IsValid() {
		return nil, newError(http.StatusBadRequest, codeParse, "body is not valid JSON")
	}
	if body[0] == '[' {
		return nil, newError(http.StatusBadRequest, codeInvalidRequest, "JSON-RPC batching is not supported")
	}
	var r request
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, newError(http.StatusBadRequest, codeInvalidRequest, "malformed JSON-RPC message")
	}
	if len(r.ID) > 0 && !validID(r.ID) {
		return nil, newError(http.StatusBadRequest, codeInvalidRequest, "id must be a string or an integer")
	}
	if r.JSONRPC != "2.0" || r.Method == "" {
		return &r, newError(http.StatusBadRequest, codeInvalidRequest, `expected a request with "jsonrpc": "2.0" and a method`)
	}
	if len(r.Params) > 0 && r.Params.Kind() != '{' {
		return &r, newError(http.StatusBadRequest, codeInvalidParams, "params must be an object")
	}
	return &r, nil
}

func validID(id jsontext.Value) bool {
	switch id.Kind() {
	case '"':
		return true
	case '0':
		return !bytes.ContainsAny(id, ".eE")
	}
	return false
}

func encodeResponse(id jsontext.Value, result any, e *rpcError) []byte {
	if len(id) == 0 {
		id = jsontext.Value("null")
	}
	resp := response{JSONRPC: "2.0", ID: id, Result: result, Error: e}
	b, err := json.Marshal(resp, json.Deterministic(true))
	if err != nil {
		b, _ = json.Marshal(response{JSONRPC: "2.0", ID: id, Error: newError(500, codeInternal, "could not encode the result")})
	}
	return b
}
