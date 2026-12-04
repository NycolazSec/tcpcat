package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The self-hosted AI stack: model servers (Ollama, vLLM, llama.cpp and any
// other OpenAI-compatible API), the web interfaces in front of them (Open
// WebUI, ComfyUI) and MCP servers, which give AI agents tools. Most of them
// have no login, or none until someone sets one up, and tens of thousands
// answer anyone on the internet. Behind every port that answers HTTP, -sV
// asks a few questions that change nothing on the server:
//
//	GET  /              the page: "Ollama is running", Open WebUI, ComfyUI
//	GET  /api/version   Ollama's version; /api/tags, its models
//	GET  /api/config    Open WebUI: its version, whether login is on, whether
//	                    an administrator exists yet, whether sign-up is open
//	GET  /system_stats  ComfyUI's version
//	GET  /v1/models     an OpenAI-compatible API that answers without a key
//	POST /mcp           an MCP server: server/discover (MCP 2026-07-28), or
//	                    initialize for older servers, then tools/list
//	GET  /sse           an MCP server on the older HTTP+SSE transport
//
// An answer only counts when it has the product's own shape (its JSON
// fields, not just a 200), so a site that answers 200 to every path is not
// mistaken for one. A finding is only stated when an answer proves it.

// ClientVersion is tcpcat's version, sent as the MCP client's version.
var ClientVersion = "dev"

const (
	aiBodyLimit = 256 << 10
	// mcpModern is the MCP revision without the initialize handshake.
	mcpModern = "2026-07-28"
	// mcpLegacy is the revision tcpcat asks for in an initialize request.
	// A server that does not support it answers with one it does.
	mcpLegacy = "2025-06-18"
)

// withAIStack names the AI service behind an HTTP answer, when there is one,
// and keeps what the HTTP answer already said (OS, TLS, posture).
func withAIStack(info ServiceInfo, ip string, port int, hostname string, timeout time.Duration, useTLS bool) ServiceInfo {
	if info.Name == "kubernetes-api" {
		return info
	}
	ai, ok := probeAIStack(ip, port, hostname, timeout, useTLS)
	if !ok {
		return info
	}
	info.Name, info.Version = ai.Name, ai.Version
	if ai.Banner != "" {
		info.Banner = ai.Banner
	}
	info.Findings = append(info.Findings, ai.Findings...)
	return info
}

// probeAIStack looks for the AI stack behind an HTTP service. ok is false
// when nothing answered like one.
func probeAIStack(ip string, port int, hostname string, timeout time.Duration, useTLS bool) (ServiceInfo, bool) {
	c := newAIClient(ip, port, hostname, timeout, useTLS)
	defer c.close()

	root, err := c.get("/")
	if err != nil {
		return ServiceInfo{}, false
	}
	page := string(root.body)
	switch {
	case strings.TrimSpace(page) == "Ollama is running":
		return c.ollama(), true
	case strings.Contains(page, "Open WebUI"):
		if info, ok := c.openWebUI(); ok {
			return info, true
		}
	case strings.Contains(page, "ComfyUI") || port == 8188:
		if info, ok := c.comfyUI(); ok {
			return info, true
		}
	}
	// The other questions do not depend on each other: ask them at once, so
	// a web port that is none of these costs about one round trip more.
	checks := []func() (ServiceInfo, bool){
		c.openAIModels,
		func() (ServiceInfo, bool) { return c.mcpStreamable("/mcp") },
		func() (ServiceInfo, bool) { return c.mcpSSE("/sse") },
	}
	type answer struct {
		info ServiceInfo
		ok   bool
	}
	answers := make([]answer, len(checks))
	var wg sync.WaitGroup
	for i, check := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, ok := check()
			answers[i] = answer{info, ok}
		}()
	}
	wg.Wait()
	for _, a := range answers {
		if a.ok {
			return a.info, true
		}
	}
	return ServiceInfo{}, false
}

// ---------------------------------------------------------------- products

func (c *aiClient) ollama() ServiceInfo {
	info := ServiceInfo{Name: "ollama"}
	var v struct {
		Version string `json:"version"`
	}
	if c.getJSON("/api/version", &v) {
		info.Version = clean(v.Version)
	}
	var tags struct {
		Models *[]json.RawMessage `json:"models"`
	}
	if c.getJSON("/api/tags", &tags) && tags.Models != nil {
		info.Findings = append(info.Findings,
			fmt.Sprintf("no authentication: anyone can use its %d model(s)", len(*tags.Models)))
	}
	return info
}

func (c *aiClient) openWebUI() (ServiceInfo, bool) {
	var cfg struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		Onboarding bool   `json:"onboarding"`
		Features   *struct {
			Auth         *bool `json:"auth"`
			EnableSignup *bool `json:"enable_signup"`
		} `json:"features"`
	}
	// The name is "Open WebUI", or the one its admin chose followed by
	// " (Open WebUI)".
	if !c.getJSON("/api/config", &cfg) || !strings.Contains(cfg.Name, "Open WebUI") {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "open-webui", Version: clean(cfg.Version)}
	f := cfg.Features
	switch {
	case f != nil && f.Auth != nil && !*f.Auth:
		info.Findings = append(info.Findings, "login turned off (WEBUI_AUTH=False): anyone gets in as admin")
	case cfg.Onboarding:
		// Open WebUI makes the first account its administrator.
		info.Findings = append(info.Findings, "no account yet: the first to sign up becomes admin")
	case f != nil && f.EnableSignup != nil && *f.EnableSignup:
		info.Findings = append(info.Findings, "sign-up is open to anyone")
	}
	return info, true
}

func (c *aiClient) comfyUI() (ServiceInfo, bool) {
	var st struct {
		System *struct {
			Version string `json:"comfyui_version"`
		} `json:"system"`
		Devices *[]json.RawMessage `json:"devices"`
	}
	if !c.getJSON("/system_stats", &st) || st.System == nil || st.Devices == nil {
		return ServiceInfo{}, false
	}
	return ServiceInfo{
		Name:     "comfyui",
		Version:  clean(st.System.Version),
		Findings: []string{"no login: anyone can run jobs on it and see its images"},
	}, true
}

// openAIModels finds an OpenAI-compatible API that lists its models without
// an API key. vLLM and llama.cpp guard /v1/models with their --api-key, so
// a list proves the models can be used by anyone.
func (c *aiClient) openAIModels() (ServiceInfo, bool) {
	var list struct {
		Object string `json:"object"`
		Data   *[]struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if !c.getJSON("/v1/models", &list) || list.Object != "list" || list.Data == nil {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "openai-api"}
	for _, m := range *list.Data {
		if m.ID == "" {
			return ServiceInfo{}, false
		}
		switch m.OwnedBy {
		case "vllm":
			info.Name = "vllm"
		case "llamacpp":
			info.Name = "llama.cpp"
		}
	}
	if info.Name == "vllm" {
		var v struct {
			Version string `json:"version"`
		}
		if c.getJSON("/version", &v) {
			info.Version = clean(v.Version)
		}
	}
	info.Findings = []string{fmt.Sprintf("no API key: anyone can use its %d model(s)", len(*list.Data))}
	return info, true
}

// mcpStreamable talks to an MCP endpoint over Streamable HTTP. It asks the
// way MCP 2026-07-28 does first (server/discover), then the way earlier
// revisions do (initialize), as the specification's backward-compatibility
// section describes.
func (c *aiClient) mcpStreamable(path string) (ServiceInfo, bool) {
	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    mcpModern,
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "tcpcat", "version": ClientVersion},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	modern := func(method string) map[string]string {
		return map[string]string{"MCP-Protocol-Version": mcpModern, "Mcp-Method": method}
	}
	r, err := c.rpc(path, 1, "server/discover", map[string]any{"_meta": meta}, modern("server/discover"))
	if err != nil {
		return ServiceInfo{}, false
	}
	if mcpChallenge(r) {
		return ServiceInfo{Name: "mcp-oauth"}, true
	}
	if msg, ok := r.message(); ok && msg.Result != nil {
		var d struct {
			SupportedVersions []string                   `json:"supportedVersions"`
			Meta              map[string]json.RawMessage `json:"_meta"`
		}
		if json.Unmarshal(msg.Result, &d) == nil && len(d.SupportedVersions) > 0 {
			info := ServiceInfo{Name: "mcp", Banner: implementation(d.Meta["io.modelcontextprotocol/serverInfo"])}
			n := -1
			if t, err := c.rpc(path, 2, "tools/list", map[string]any{"_meta": meta}, modern("tools/list")); err == nil {
				n = toolCount(t)
			}
			info.Findings = []string{mcpOpen(n)}
			return info, true
		}
	}
	// Not a modern server. A web page or a 405 says there is no MCP
	// endpoint here at all; anything else may be an older one.
	if _, ok := r.message(); !ok && (r.status == http.StatusNotFound || r.status == http.StatusMethodNotAllowed) {
		return ServiceInfo{}, false
	}
	params := map[string]any{
		"protocolVersion": mcpLegacy,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "tcpcat", "version": ClientVersion},
	}
	r, err = c.rpc(path, 1, "initialize", params, nil)
	if err != nil {
		return ServiceInfo{}, false
	}
	if mcpChallenge(r) {
		return ServiceInfo{Name: "mcp-oauth"}, true
	}
	msg, ok := r.message()
	if !ok || msg.Result == nil {
		return ServiceInfo{}, false
	}
	var init struct {
		ProtocolVersion string          `json:"protocolVersion"`
		ServerInfo      json.RawMessage `json:"serverInfo"`
	}
	if json.Unmarshal(msg.Result, &init) != nil || init.ProtocolVersion == "" || init.ServerInfo == nil {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "mcp", Banner: implementation(init.ServerInfo)}
	hdr := map[string]string{"MCP-Protocol-Version": init.ProtocolVersion}
	if s := r.header.Get("Mcp-Session-Id"); s != "" {
		hdr["Mcp-Session-Id"] = s
		defer func() { _, _ = c.do(http.MethodDelete, path, nil, hdr) }()
	}
	n := -1
	if _, err := c.rpc(path, 0, "notifications/initialized", nil, hdr); err == nil {
		if t, err := c.rpc(path, 2, "tools/list", nil, hdr); err == nil {
			n = toolCount(t)
		}
	}
	info.Findings = []string{mcpOpen(n)}
	return info, true
}

// mcpSSE finds an MCP server on the HTTP+SSE transport (MCP 2024-11-05):
// its stream starts with an "endpoint" event.
func (c *aiClient) mcpSSE(path string) (ServiceInfo, bool) {
	hdr := map[string]string{"Accept": "text/event-stream"}
	r, err := c.doUntil(http.MethodGet, path, nil, hdr, func(b []byte) bool {
		i := bytes.Index(b, []byte("event: endpoint"))
		return i >= 0 && bytes.Contains(b[i:], []byte("\ndata:"))
	})
	if err != nil {
		return ServiceInfo{}, false
	}
	if mcpChallenge(r) {
		return ServiceInfo{Name: "mcp-oauth"}, true
	}
	if r.status != http.StatusOK || !strings.HasPrefix(r.header.Get("Content-Type"), "text/event-stream") ||
		!bytes.Contains(r.body, []byte("event: endpoint")) {
		return ServiceInfo{}, false
	}
	return ServiceInfo{Name: "mcp", Findings: []string{"no authentication: anyone can connect (old SSE transport)"}}, true
}

func mcpOpen(tools int) string {
	if tools < 0 {
		return "no authentication: anyone can connect"
	}
	return fmt.Sprintf("no authentication: anyone can call its %d tool(s)", tools)
}

// mcpChallenge recognises an MCP server that requires authorization: since
// MCP 2025-06-18 its 401 points to its OAuth protected-resource metadata.
func mcpChallenge(r *aiResponse) bool {
	return r.status == http.StatusUnauthorized &&
		strings.Contains(strings.ToLower(r.header.Get("WWW-Authenticate")), "resource_metadata")
}

func toolCount(r *aiResponse) int {
	msg, ok := r.message()
	if !ok || msg.Result == nil {
		return -1
	}
	var res struct {
		Tools *[]json.RawMessage `json:"tools"`
	}
	if json.Unmarshal(msg.Result, &res) != nil || res.Tools == nil {
		return -1
	}
	return len(*res.Tools)
}

// implementation renders an MCP Implementation ({"name", "version"}).
func implementation(raw json.RawMessage) string {
	var impl struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if raw == nil || json.Unmarshal(raw, &impl) != nil {
		return ""
	}
	return clean(strings.TrimSpace(impl.Name + " " + impl.Version))
}

// clean makes a value a server reported safe to print and store.
func clean(s string) string {
	s = sanitizeBanner(s)
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60])
	}
	return s
}

// ------------------------------------------------------------------ client

type aiClient struct {
	base      string
	host      string
	ctx       context.Context
	cancel    context.CancelFunc
	client    *http.Client
	transport *http.Transport
}

type aiResponse struct {
	status int
	header http.Header
	body   []byte
}

// rpcMessage is a JSON-RPC response.
type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

func newAIClient(ip string, port int, hostname string, timeout time.Duration, useTLS bool) *aiClient {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			// Identification, not certificate validation: a self-signed
			// Ollama is still an Ollama, and nothing sent is secret.
			InsecureSkipVerify: true, // #nosec G402
			ServerName:         hostname,
			NextProtos:         []string{"h2", "http/1.1"},
		},
		Protocols: new(http.Protocols),
	}
	transport.Protocols.SetHTTP1(true)
	transport.Protocols.SetHTTP2(true)
	// Every question shares one budget, so a server that answers slowly
	// costs a few timeouts, not one per question.
	ctx, cancel := context.WithTimeout(context.Background(), 3*timeout)
	return &aiClient{
		base:   scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port)),
		host:   hostname,
		ctx:    ctx,
		cancel: cancel,
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport: transport,
	}
}

func (c *aiClient) close() {
	c.cancel()
	c.transport.CloseIdleConnections()
}

func (c *aiClient) get(path string) (*aiResponse, error) {
	return c.do(http.MethodGet, path, nil, nil)
}

// getJSON decodes a 200 answer to GET path into v.
func (c *aiClient) getJSON(path string, v any) bool {
	r, err := c.get(path)
	return err == nil && r.status == http.StatusOK && json.Unmarshal(r.body, v) == nil
}

func (c *aiClient) do(method, path string, body []byte, hdr map[string]string) (*aiResponse, error) {
	return c.doUntil(method, path, body, hdr, nil)
}

// doUntil sends one request and reads the answer until EOF, aiBodyLimit or
// enough(body), so an event stream that stays open is not read to the
// timeout.
func (c *aiClient) doUntil(method, path string, body []byte, hdr map[string]string, enough func([]byte) bool) (*aiResponse, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(c.ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if c.host != "" {
		req.Host = c.host
	}
	req.Header.Set("User-Agent", "tcpcat")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := &aiResponse{status: resp.StatusCode, header: resp.Header}
	buf := make([]byte, 4096)
	for len(out.body) < aiBodyLimit {
		n, err := resp.Body.Read(buf)
		out.body = append(out.body, buf[:n]...)
		if err != nil || enough != nil && enough(out.body) {
			break
		}
	}
	return out, nil
}

// rpc posts one JSON-RPC request (id > 0) or notification (id 0) to an MCP
// endpoint. Its answer is read until the response message is complete.
func (c *aiClient) rpc(path string, id int, method string, params any, hdr map[string]string) (*aiResponse, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if id > 0 {
		msg["id"] = id
	}
	if params != nil {
		msg["params"] = params
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Accept": "application/json, text/event-stream"}
	for k, v := range hdr {
		h[k] = v
	}
	return c.doUntil(http.MethodPost, path, body, h, func(b []byte) bool {
		_, ok := parseRPC(b)
		return ok
	})
}

// message is the JSON-RPC response in an MCP answer, sent as JSON or as an
// event stream.
func (r *aiResponse) message() (rpcMessage, bool) {
	return parseRPC(r.body)
}

func parseRPC(b []byte) (rpcMessage, bool) {
	var m rpcMessage
	if json.Unmarshal(bytes.TrimSpace(b), &m) == nil {
		return m, m.JSONRPC == "2.0" && (m.Result != nil || m.Error != nil)
	}
	// An event stream: "event: message", then "data: {...}" lines.
	for _, line := range strings.Split(string(b), "\n") {
		data, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data:")
		if !ok {
			continue
		}
		m = rpcMessage{}
		if json.Unmarshal([]byte(strings.TrimSpace(data)), &m) == nil && m.JSONRPC == "2.0" && (m.Result != nil || m.Error != nil) {
			return m, true
		}
	}
	return rpcMessage{}, false
}
