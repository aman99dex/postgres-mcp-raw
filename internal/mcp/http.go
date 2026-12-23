package mcp

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// HTTPConfig configures the Streamable HTTP transport.
type HTTPConfig struct {
	// Resource is this server's public URL, e.g. https://db.example.com/mcp. It is
	// also the audience every access token must carry.
	Resource string
	// AuthServer is the issuer clients are sent to for a token.
	AuthServer string
	// AllowedOrigins lists browser origins that may call the server. Requests
	// without an Origin header do not come from a browser page and are allowed.
	AllowedOrigins []string
	// Authenticate validates a bearer token.
	Authenticate func(r *http.Request, token string) (Principal, error)
}

const metadataPath = "/.well-known/oauth-protected-resource"

// Handler serves the MCP endpoint and its protected resource metadata (RFC 9728).
func (s *Server) Handler(cfg HTTPConfig) (http.Handler, error) {
	u, err := url.Parse(cfg.Resource)
	if err != nil || u.Host == "" || u.Path == "" || u.Path == "/" {
		return nil, fmt.Errorf("resource must be an absolute URL with a path, got %q", cfg.Resource)
	}
	h := &httpHandler{Server: s, cfg: cfg, metadataURL: u.Scheme + "://" + u.Host + metadataPath + u.Path}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+metadataPath, h.metadata)
	mux.HandleFunc("GET "+metadataPath+u.Path, h.metadata)
	mux.HandleFunc(u.Path, h.mcp)
	return mux, nil
}

type httpHandler struct {
	*Server
	cfg         HTTPConfig
	metadataURL string
}

func (h *httpHandler) scopes() []string {
	var out []string
	for _, t := range h.Tools {
		if !slices.Contains(out, t.Scope) {
			out = append(out, t.Scope)
		}
	}
	return out
}

func (h *httpHandler) metadata(w http.ResponseWriter, _ *http.Request) {
	b, _ := json.Marshal(map[string]any{
		"resource":                 h.cfg.Resource,
		"authorization_servers":    []string{h.cfg.AuthServer},
		"scopes_supported":         h.scopes(),
		"bearer_methods_supported": []string{"header"},
	}, json.Deterministic(true))
	writeJSON(w, http.StatusOK, b)
}

func (h *httpHandler) mcp(w http.ResponseWriter, r *http.Request) {
	// Order matters: refuse foreign browser pages first, then unauthenticated
	// callers, and only then spend anything on parsing the body.
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(h.cfg.AllowedOrigins, o) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		h.challenge(w, http.StatusUnauthorized, "", h.scopes()[0])
		return
	}
	p, err := h.cfg.Authenticate(r, token)
	if err != nil {
		h.Log.Warn("token rejected", "error", err)
		h.challenge(w, http.StatusUnauthorized, "invalid_token", h.scopes()[0])
		return
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		status := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "could not read the body", status)
		return
	}

	req, rerr := parseRequest(body)
	if rerr != nil {
		h.reply(w, req, nil, rerr)
		return
	}
	env, rerr := parseEnvelope(req.Params)
	if rerr == nil {
		rerr = checkHeaders(r.Header, req, env)
	}
	if rerr != nil {
		h.reply(w, req, nil, rerr)
		return
	}
	if req.isNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	legacyOK := slices.Contains(legacyVersions, r.Header.Get("MCP-Protocol-Version"))
	// The request context ends when the client disconnects, which is how a
	// Streamable HTTP client cancels.
	result, rerr := h.handle(r.Context(), p, req, env, legacyOK)
	if rerr != nil && legacyOK && rerr.status != http.StatusForbidden {
		rerr.status = http.StatusOK // legacy clients expect JSON-RPC errors in a 200
	}
	h.reply(w, req, result, rerr)
}

// checkHeaders verifies that the routing headers agree with the body, so a proxy
// that authorizes on headers and this server that acts on the body cannot differ.
func checkHeaders(hdr http.Header, req *request, env envelope) *rpcError {
	version := hdr.Get("MCP-Protocol-Version")
	bodyVersion, modern := env.metaProtocol()
	if req.Method == "initialize" && !modern {
		return nil
	}
	mismatch := func(name, got, want string) *rpcError {
		return newError(http.StatusBadRequest, codeHeaderMismatch,
			"Header mismatch: %s header value '%s' does not match body value '%s'", name, got, want)
	}
	if version == "" {
		return newError(http.StatusBadRequest, codeHeaderMismatch, "MCP-Protocol-Version header is required")
	}
	if modern && version != bodyVersion {
		return mismatch("MCP-Protocol-Version", version, bodyVersion)
	}
	if !slices.Contains(supportedVersions(), version) {
		return unsupportedVersion(version)
	}
	if version != modernVersion {
		return nil // Mcp-Method and Mcp-Name do not exist in legacy revisions
	}
	if got := hdr.Get("Mcp-Method"); got != req.Method {
		return mismatch("Mcp-Method", got, req.Method)
	}
	if req.Method == "tools/call" {
		if got, ok := decodeHeader(hdr.Get("Mcp-Name")); !ok || got != env.Name {
			return mismatch("Mcp-Name", hdr.Get("Mcp-Name"), env.Name)
		}
	}
	return nil
}

// decodeHeader undoes the =?base64?...?= form used for values that are not plain ASCII.
func decodeHeader(v string) (string, bool) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, true
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	b, err := base64.StdEncoding.DecodeString(inner)
	return string(b), ok && err == nil
}

func (h *httpHandler) reply(w http.ResponseWriter, req *request, result any, rerr *rpcError) {
	if rerr == nil {
		writeJSON(w, http.StatusOK, encodeResponse(req.ID, result, nil))
		return
	}
	if rerr.needScope != "" {
		h.setChallenge(w, "insufficient_scope", rerr.needScope)
	}
	if req == nil {
		req = &request{}
	}
	writeJSON(w, rerr.status, encodeResponse(req.ID, nil, rerr))
}

func (h *httpHandler) challenge(w http.ResponseWriter, status int, code, scope string) {
	h.setChallenge(w, code, scope)
	http.Error(w, http.StatusText(status), status)
}

func (h *httpHandler) setChallenge(w http.ResponseWriter, code, scope string) {
	v := fmt.Sprintf(`Bearer resource_metadata=%q, scope=%q`, h.metadataURL, scope)
	if code != "" {
		v += fmt.Sprintf(`, error=%q`, code)
	}
	w.Header().Set("WWW-Authenticate", v)
}

func writeJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
