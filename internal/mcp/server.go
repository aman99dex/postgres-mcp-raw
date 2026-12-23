package mcp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"
)

// modernVersion is the stateless revision: no handshake, no session, every
// request states its own version. The legacy revisions start with `initialize`.
const modernVersion = "2026-07-28"

var legacyVersions = []string{"2025-11-25", "2025-06-18"}

const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"
)

// Tool is one callable tool. Handler returns the structured result.
type Tool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description,omitempty"`
	InputSchema  jsontext.Value `json:"inputSchema"`
	OutputSchema jsontext.Value `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`

	Scope   string                                                      `json:"-"`
	Handler func(ctx context.Context, args jsontext.Value) (any, error) `json:"-"`
}

// ToolError is a failure the model should read and react to (bad SQL, a missing
// table). Any other error from a handler is logged and reported as internal.
type ToolError struct{ Message string }

func (e *ToolError) Error() string { return e.Message }

// Principal is the authenticated caller.
type Principal struct {
	Subject string
	Scopes  []string
}

type Server struct {
	Name, Version, Instructions string
	Tools                       []Tool
	Log                         *slog.Logger
}

// envelope is the part of params this layer reads.
type envelope struct {
	Meta      map[string]jsontext.Value `json:"_meta"`
	Name      string                    `json:"name"`
	Arguments jsontext.Value            `json:"arguments"`
	Protocol  string                    `json:"protocolVersion"`
}

func parseEnvelope(params jsontext.Value) (envelope, *rpcError) {
	var env envelope
	if len(params) == 0 {
		return env, nil
	}
	if err := json.Unmarshal(params, &env); err != nil {
		return env, newError(http.StatusBadRequest, codeInvalidParams, "malformed params")
	}
	return env, nil
}

// metaProtocol returns the version a modern request declares, if it declares one.
func (e envelope) metaProtocol() (string, bool) {
	raw, ok := e.Meta[metaVersion]
	if !ok {
		return "", false
	}
	var v string
	_ = json.Unmarshal(raw, &v) // a non-string becomes "", which is unsupported
	return v, true
}

func unsupportedVersion(requested string) *rpcError {
	e := newError(http.StatusBadRequest, codeUnsupportedVersion, "Unsupported protocol version")
	e.Data = map[string]any{"supported": supportedVersions(), "requested": requested}
	return e
}

func supportedVersions() []string { return append([]string{modernVersion}, legacyVersions...) }

// handle runs one request. legacyOK says whether the transport has established
// that this peer speaks a legacy revision; it is not enough for a modern client
// to forget its _meta.
func (s *Server) handle(ctx context.Context, p Principal, r *request, env envelope, legacyOK bool) (any, *rpcError) {
	version, modern := env.metaProtocol()
	if r.Method == "initialize" && !modern { // removed from the modern revision
		return s.initialize(env), nil
	}
	switch {
	case modern && version != modernVersion:
		return nil, unsupportedVersion(version)
	case modern:
		if caps := env.Meta[metaCapabilities]; caps.Kind() != '{' {
			return nil, newError(http.StatusBadRequest, codeInvalidParams, "_meta is missing %s", metaCapabilities)
		}
	case !legacyOK:
		return nil, newError(http.StatusBadRequest, codeInvalidParams,
			"_meta is missing %s (supported: %v)", metaVersion, supportedVersions())
	}

	var result map[string]any
	var rerr *rpcError
	switch {
	case r.Method == "server/discover" && modern:
		result = map[string]any{
			"supportedVersions": supportedVersions(),
			"capabilities":      capabilities(),
			"instructions":      s.Instructions,
		}
		cacheable(result)
	case r.Method == "ping" && !modern:
		result = map[string]any{}
	case r.Method == "tools/list":
		// Every caller sees the same list. Scopes are enforced on call, where the
		// 403 tells the client which scope to ask for.
		result = map[string]any{"tools": s.Tools}
		if modern {
			cacheable(result)
		}
	case r.Method == "tools/call":
		result, rerr = s.callTool(ctx, p, env)
	default:
		return nil, newError(http.StatusNotFound, codeMethodNotFound, "Method not found: %s", r.Method)
	}
	if rerr != nil {
		return nil, rerr
	}
	if modern {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServerInfo: s.info()}
	}
	return result, nil
}

func (s *Server) initialize(env envelope) map[string]any {
	version := env.Protocol
	if !slices.Contains(legacyVersions, version) {
		version = legacyVersions[0]
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    capabilities(),
		"serverInfo":      s.info(),
		"instructions":    s.Instructions,
	}
}

func (s *Server) info() map[string]any {
	return map[string]any{"name": s.Name, "version": s.Version}
}

func capabilities() map[string]any { return map[string]any{"tools": map[string]any{}} }

func cacheable(result map[string]any) {
	maps.Copy(result, map[string]any{"ttlMs": 300_000, "cacheScope": "public"})
}

func (s *Server) callTool(ctx context.Context, p Principal, env envelope) (map[string]any, *rpcError) {
	i := slices.IndexFunc(s.Tools, func(t Tool) bool { return t.Name == env.Name })
	if i < 0 {
		return nil, newError(http.StatusOK, codeInvalidParams, "Unknown tool: %s", env.Name)
	}
	tool := s.Tools[i]
	log := s.Log.With("subject", p.Subject, "tool", tool.Name)
	if !slices.Contains(p.Scopes, tool.Scope) {
		log.Warn("tool call", "outcome", "denied", "missing_scope", tool.Scope)
		e := newError(http.StatusForbidden, codeInvalidRequest, "insufficient_scope: %s requires %s", tool.Name, tool.Scope)
		e.needScope = tool.Scope
		return nil, e
	}

	args := env.Arguments
	if len(args) == 0 {
		args = jsontext.Value("{}")
	}
	start := time.Now()
	out, err := tool.Handler(ctx, args)
	log = log.With("ms", time.Since(start).Milliseconds(), "args", clip(string(args), 2000))

	var te *ToolError
	switch {
	case err == nil:
		log.Info("tool call", "outcome", "ok")
	case errors.As(err, &te):
		log.Info("tool call", "outcome", "tool_error", "error", te.Message)
		return textResult(te.Message, true), nil
	case ctx.Err() != nil:
		log.Info("tool call", "outcome", "cancelled")
		return textResult("cancelled", true), nil
	default:
		log.Error("tool call", "outcome", "internal_error", "error", err)
		return textResult("internal error; the server log has the details", true), nil
	}

	structured, err := json.Marshal(out)
	if err != nil {
		log.Error("encode tool result", "error", err)
		return nil, newError(http.StatusInternalServerError, codeInternal, "could not encode the result")
	}
	// Clients that predate structuredContent read the same JSON from the text block.
	result := textResult(string(structured), false)
	result["structuredContent"] = jsontext.Value(structured)
	return result, nil
}

func textResult(text string, isError bool) map[string]any {
	r := map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}
	if isError {
		r["isError"] = true
	}
	return r
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
