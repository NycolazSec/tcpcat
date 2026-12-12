package service

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The answers below follow the products' own code: Ollama's server/routes.go,
// Open WebUI's /api/config in backend/open_webui/main.py, ComfyUI's
// /system_stats in server.py, vLLM's ModelCard (owned_by "vllm") and
// llama.cpp's get_res_model_info (owned_by "llamacpp"), the MCP
// specification (2025-06-18 and 2026-07-28 Streamable HTTP, 2024-11-05
// HTTP+SSE) and the A2A specification (the agent card). Those of LiteLLM,
// Qdrant, Chroma, Weaviate and Milvus are what their official images
// answered, with and without a key (LiteLLM, Qdrant 1.20, Chroma 1.0,
// Weaviate 1.41, Milvus 3.0).

// detect runs the whole service detection against srv, which listens on a
// port tcpcat has no probe for, so the HTTP fallback and the AI checks run.
func detect(t *testing.T, srv *httptest.Server) ServiceInfo {
	t.Helper()
	ip, port := hostPort(t, srv.Listener.Addr().String())
	return DetectService(ip, port, 2*time.Second, true, "", false, false)
}

func routes(m map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := m[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(body, "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = io.WriteString(w, body)
	}
}

func wantAI(t *testing.T, got ServiceInfo, name, version string, findings ...string) {
	t.Helper()
	if got.Name != name || got.Version != version {
		t.Fatalf("got %q %q, want %q %q (%+v)", got.Name, got.Version, name, version, got)
	}
	if strings.Join(got.Findings, "|") != strings.Join(findings, "|") {
		t.Fatalf("findings %q, want %q", got.Findings, findings)
	}
}

func TestOllama(t *testing.T) {
	srv := httptest.NewServer(routes(map[string]string{
		"/":            "Ollama is running",
		"/api/version": `{"version":"0.13.5"}`,
		"/api/tags":    `{"models":[{"name":"llama3.2:latest"},{"name":"qwen3:8b"}]}`,
	}))
	defer srv.Close()
	wantAI(t, detect(t, srv), "ollama", "0.13.5", "no authentication: anyone can use its 2 model(s)")
}

// Behind a proxy that guards the API, Ollama is still Ollama, but nothing
// proves its models are open.
func TestOllamaBehindAGuardedProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, "Ollama is running")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	wantAI(t, detect(t, srv), "ollama", "")
}

func TestOllamaOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(routes(map[string]string{
		"/":            "Ollama is running",
		"/api/version": `{"version":"0.13.5"}`,
		"/api/tags":    `{"models":[]}`,
	}))
	defer srv.Close()
	got := detect(t, srv)
	wantAI(t, got, "ollama", "0.13.5", "no authentication: anyone can use its 0 model(s)")
	if got.TLS == nil {
		t.Error("the TLS details were lost")
	}
}

func TestOpenWebUI(t *testing.T) {
	page := "<!doctype html><html><head><title>Open WebUI</title></head></html>"
	for _, tc := range []struct {
		name, config, finding string
	}{
		{"unclaimed", `{"onboarding":true,"status":true,"name":"Open WebUI","version":"0.8.3","features":{"auth":true,"enable_signup":false}}`,
			"no account yet: the first to sign up becomes admin"},
		{"no login", `{"status":true,"name":"Open WebUI","version":"0.8.3","features":{"auth":false,"enable_signup":false}}`,
			"login turned off (WEBUI_AUTH=False): anyone gets in as admin"},
		{"open sign-up", `{"status":true,"name":"Acme AI (Open WebUI)","version":"0.8.3","features":{"auth":true,"enable_signup":true}}`,
			"sign-up is open to anyone"},
		{"closed", `{"status":true,"name":"Open WebUI","version":"0.8.3","features":{"auth":true,"enable_signup":false}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(routes(map[string]string{"/": page, "/api/config": tc.config}))
			defer srv.Close()
			var want []string
			if tc.finding != "" {
				want = append(want, tc.finding)
			}
			wantAI(t, detect(t, srv), "open-webui", "0.8.3", want...)
		})
	}
}

func TestComfyUI(t *testing.T) {
	srv := httptest.NewServer(routes(map[string]string{
		"/":             `<!doctype html><html><body><div id="splash-loader" role="status" aria-label="Loading ComfyUI"></div></body></html>`,
		"/system_stats": `{"system":{"os":"linux","comfyui_version":"0.4.2","python_version":"3.12.3"},"devices":[{"name":"cuda:0","type":"cuda"}]}`,
	}))
	defer srv.Close()
	wantAI(t, detect(t, srv), "comfyui", "0.4.2", "no login: anyone can run jobs on it and see its images")
}

func TestOpenAICompatibleAPIs(t *testing.T) {
	for _, tc := range []struct{ owner, name, version string }{
		{"vllm", "vllm", "0.11.0"},
		{"llamacpp", "llama.cpp", ""},
		{"organization_owner", "openai-api", ""},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			srv := httptest.NewServer(routes(map[string]string{
				"/v1/models": fmt.Sprintf(`{"object":"list","data":[{"id":"Qwen/Qwen3-8B","object":"model","owned_by":%q}]}`, tc.owner),
				"/version":   `{"version":"0.11.0"}`,
			}))
			defer srv.Close()
			wantAI(t, detect(t, srv), tc.name, tc.version, "no API key: anyone can use its 1 model(s)")
		})
	}
}

// A model server started with --api-key answers 401: nothing to report.
func TestOpenAIAPIWithAKeyIsNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "uvicorn")
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"Unauthorized"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	if got := detect(t, srv); got.Name != "http" || got.Banner != "uvicorn" || len(got.Findings) > 0 {
		t.Fatalf("got %+v", got)
	}
}

// mcpServer answers like an MCP server of the given era.
type mcpServer struct {
	modern  bool
	sse     bool // answer requests with an event stream
	mu      sync.Mutex
	headers []http.Header
	deleted bool
}

func (m *mcpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	m.mu.Lock()
	m.headers = append(m.headers, r.Header.Clone())
	if r.Method == http.MethodDelete {
		m.deleted = true
	}
	m.mu.Unlock()
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	reply := func(status int, msg string) {
		if m.sse {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, "event: message\r\ndata: %s\r\n\r\n", msg)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, msg)
	}
	switch {
	case req.Method == "server/discover" && m.modern:
		reply(200, `{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"files","version":"1.2.0"}}}}`)
	case req.Method == "server/discover":
		// What a stateful server of the 2025 revisions says to a request
		// that is not initialize and carries no session.
		reply(400, `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Bad Request: No valid session ID provided"}}`)
	case req.Method == "initialize":
		w.Header().Set("Mcp-Session-Id", "4f1c")
		reply(200, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"legacy-srv","version":"0.9.1"}}}`)
	case req.Method == "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case req.Method == "tools/list" && m.modern:
		reply(200, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_file"},{"name":"write_file"}]}}`)
	case req.Method == "tools/list":
		if r.Header.Get("Mcp-Session-Id") != "4f1c" {
			reply(400, `{"jsonrpc":"2.0","id":2,"error":{"code":-32600,"message":"no session"}}`)
			return
		}
		reply(200, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"a"},{"name":"b"},{"name":"c"}]}}`)
	default:
		reply(404, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`)
	}
}

func TestMCPModern(t *testing.T) {
	m := &mcpServer{modern: true}
	srv := httptest.NewServer(m)
	defer srv.Close()
	got := detect(t, srv)
	wantAI(t, got, "mcp", "", "no authentication: anyone can call its 2 tool(s)")
	if got.Banner != "files 1.2.0" {
		t.Errorf("banner %q", got.Banner)
	}
	h := m.headers[0]
	if h.Get("MCP-Protocol-Version") != "2026-07-28" || h.Get("Mcp-Method") != "server/discover" ||
		!strings.Contains(h.Get("Accept"), "text/event-stream") {
		t.Errorf("request headers %v", h)
	}
}

func TestMCPLegacyStatefulOverSSE(t *testing.T) {
	m := &mcpServer{sse: true}
	srv := httptest.NewServer(m)
	defer srv.Close()
	got := detect(t, srv)
	wantAI(t, got, "mcp", "", "no authentication: anyone can call its 3 tool(s)")
	if got.Banner != "legacy-srv 0.9.1" {
		t.Errorf("banner %q", got.Banner)
	}
	if !m.deleted {
		t.Error("the session was left open")
	}
}

func TestMCPWithAuthorization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	wantAI(t, detect(t, srv), "mcp-oauth", "")
}

// The HTTP+SSE transport keeps its stream open: the probe reads the first
// event and leaves.
func TestMCPOverSSE(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sse" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: endpoint\r\ndata: /messages/?session_id=9b2e\r\n\r\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	defer srv.Close()
	defer close(done)
	start := time.Now()
	wantAI(t, detect(t, srv), "mcp", "", "no authentication: anyone can connect (old SSE transport)")
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v: the stream was read to the timeout", d)
	}
}

// A website is not an AI service, even one that answers 200 to every path,
// and costs few questions.
func TestWebsitesAreNotAIServices(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	for _, spa := range []bool{false, true} {
		asked = nil
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			asked = append(asked, r.Method+" "+r.URL.Path)
			mu.Unlock()
			w.Header().Set("Server", "nginx/1.24.0")
			if !spa {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, "<!doctype html><html><body>Ollama, Open WebUI and ComfyUI tutorials</body></html>")
		}))
		got := detect(t, srv)
		srv.Close()
		if got.Name != "nginx" || len(got.Findings) > 0 {
			t.Fatalf("spa=%v: got %+v", spa, got)
		}
		mu.Lock()
		n := len(asked)
		mu.Unlock()
		// The detector's own GET, then /, /v1/models, /mcp, /sse and the
		// two places of an A2A agent card. A 404 page adds Chroma's two
		// heartbeats and Milvus's two questions; the page that names Open
		// WebUI adds /api/config, and /mcp answered by a page rather than a
		// 404 is asked a second time (initialize).
		limit := 11
		if spa {
			limit = 9
		}
		if n > limit {
			t.Errorf("spa=%v: %d requests: %v", spa, n, asked)
		}
	}
}

func TestParseRPC(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"jsonrpc":"2.0","id":1,"result":{}}`, true},
		{"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n", true},
		{"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601}}\r\n\r\n", true},
		{`{"jsonrpc":"2.0","method":"notifications/message"}`, false},
		{`<html>`, false},
		{`{"result":{}}`, false},
	} {
		if _, ok := parseRPC([]byte(tc.body)); ok != tc.ok {
			t.Errorf("parseRPC(%q) = %v", tc.body, ok)
		}
	}
}

func TestLiteLLM(t *testing.T) {
	page := `<!DOCTYPE html><html><head><title>LiteLLM API - Swagger UI</title></head><body><div id="swagger-ui"></div></body></html>`
	open := httptest.NewServer(routes(map[string]string{
		"/":                  page,
		"/health/liveliness": `"I'm alive!"`,
		"/v1/models":         `{"data":[{"id":"gpt-4o-mini","object":"model","created":1677610602,"owned_by":"openai"}],"object":"list"}`,
	}))
	defer open.Close()
	wantAI(t, detect(t, open), "litellm", "", "no API key: anyone can use its 1 model(s)")

	keyed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, page)
		case "/health/liveliness":
			_, _ = io.WriteString(w, `"I'm alive!"`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"Authentication Error, No api key passed in.","type":"auth_error","param":"None","code":"401"}}`)
		}
	}))
	defer keyed.Close()
	wantAI(t, detect(t, keyed), "litellm", "")
}

func TestQdrant(t *testing.T) {
	root := `{"title":"qdrant - vector search engine","version":"1.20.3","commit":"6f3a0c9e"}`
	open := httptest.NewServer(routes(map[string]string{
		"/":            root,
		"/collections": `{"result":{"collections":[{"name":"docs"},{"name":"tickets"}]},"status":"ok","time":0.000012}`,
	}))
	defer open.Close()
	wantAI(t, detect(t, open), "qdrant", "1.20.3", "no authentication: anyone can read its 2 collection(s)")

	keyed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, root)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "Must provide an API key or an Authorization bearer token")
	}))
	defer keyed.Close()
	wantAI(t, detect(t, keyed), "qdrant", "1.20.3")
}

func TestChroma(t *testing.T) {
	// Chroma 1.0 answers 404 with no body to / and 410 to /api/v1.
	v2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/heartbeat":
			_, _ = io.WriteString(w, `{"nanosecond heartbeat":1765546000000000000}`)
		case "/api/v2/version":
			_, _ = io.WriteString(w, `"1.0.0"`)
		case "/api/v2/tenants/default_tenant/databases/default_database/collections_count":
			_, _ = io.WriteString(w, `3`)
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/") {
				w.WriteHeader(http.StatusGone)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v2.Close()
	wantAI(t, detect(t, v2), "chroma", "1.0.0", "no authentication: anyone can read its 3 collection(s)")

	v1 := httptest.NewServer(routes(map[string]string{
		"/api/v1/heartbeat":   `{"nanosecond heartbeat":1734000000000000000}`,
		"/api/v1/version":     `"0.5.23"`,
		"/api/v1/collections": `[{"name":"docs","id":"4b9d7e1a-0000-4000-8000-000000000001","metadata":null}]`,
	}))
	defer v1.Close()
	wantAI(t, detect(t, v1), "chroma", "0.5.23", "no authentication: anyone can read its 1 collection(s)")
}

func TestWeaviate(t *testing.T) {
	root := func(w http.ResponseWriter) {
		w.Header().Set("Location", "/v1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = io.WriteString(w, `{"links":{"href":"/v1","name":"api v1","documentationHref":"https://docs.weaviate.io/weaviate"}}`)
	}
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			root(w)
		case "/v1/meta":
			_, _ = io.WriteString(w, `{"grpcMaxMessageSize":104858000,"hostname":"http://[::]:8080","modules":{},"version":"1.41.3"}`)
		case "/v1/schema":
			_, _ = io.WriteString(w, `{"classes":[{"class":"Docs","properties":[]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer open.Close()
	wantAI(t, detect(t, open), "weaviate", "1.41.3", "no authentication: anyone can read its 1 collection(s)")

	keyed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			root(w)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":401,"message":"anonymous access not enabled, please provide an auth scheme such as OIDC"}`)
	}))
	defer keyed.Close()
	wantAI(t, detect(t, keyed), "weaviate", "")
}

func TestMilvus(t *testing.T) {
	// Its RESTful API, on 19530, without authorization: Go's own 404 page.
	open := httptest.NewServer(routes(map[string]string{
		"/v2/vectordb/collections/list": `{"code":0,"data":["docs"]}`,
	}))
	defer open.Close()
	wantAI(t, detect(t, open), "milvus", "", "no authentication: anyone can read its 1 collection(s)")

	// With authorization on, every path answers the same 401.
	authorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":1800,"message":"user hasn't authenticated"}`)
	}))
	defer authorized.Close()
	wantAI(t, detect(t, authorized), "milvus", "")

	// Its management port, 9091.
	management := httptest.NewServer(routes(map[string]string{
		"/healthz":              "OK",
		"/api/v1/_cluster/info": `{"nodes_info":[{"identifier":1,"infos":{"has_error":false,"type":"proxy","system_info":{"ip":"10.0.0.5","build_version":"3.0-20261127-8847de5afda","deploy_mode":"STANDALONE"}}}]}`,
	}))
	defer management.Close()
	wantAI(t, detect(t, management), "milvus", "3.0", "no authentication: anyone can see its nodes, their addresses and versions")
}

func TestA2AAgent(t *testing.T) {
	card := `{"name":"Docs helper","description":"Answers questions about the docs","version":"0.4.1",` +
		`"supportedInterfaces":[{"url":"https://agents.example.com/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],` +
		`"capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],` +
		`"skills":[{"id":"search","name":"Search the docs","description":"Search","tags":["docs"]},{"id":"summarize","name":"Summarize","description":"Summarize","tags":["docs"]}]%s}`
	for _, tc := range []struct {
		name, path, extra string
		findings          []string
	}{
		{"open", "/.well-known/agent-card.json", "", []string{"agent card declares no authentication for its 2 skill(s)"}},
		{"before A2A 0.3", "/.well-known/agent.json", "", []string{"agent card declares no authentication for its 2 skill(s)"}},
		{"bearer", "/.well-known/agent-card.json",
			`,"securitySchemes":{"bearer":{"httpAuthSecurityScheme":{"scheme":"Bearer"}}},"securityRequirements":[{"schemes":{"bearer":{"list":[]}}}]`, nil},
		{"before A2A 0.2", "/.well-known/agent.json", `,"authentication":{"schemes":["Bearer"]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(routes(map[string]string{tc.path: fmt.Sprintf(card, tc.extra)}))
			defer srv.Close()
			got := detect(t, srv)
			wantAI(t, got, "a2a-agent", "", tc.findings...)
			if got.Banner != "Docs helper 0.4.1" {
				t.Fatalf("banner %q", got.Banner)
			}
		})
	}
}
