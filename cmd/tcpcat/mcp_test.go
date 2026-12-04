package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NycolazSec/tcpcat/internal/ai"
)

// connect starts tcpcat's MCP server with this scope and returns a client
// session to it, as an MCP client would have.
func connect(t *testing.T, allow string) *mcp.ClientSession {
	t.Helper()
	tools, err := newMCPTools("", allow, "en")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := tools.server().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var text []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text = append(text, tc.Text)
		}
	}
	return res, strings.Join(text, "\n")
}

func TestMCPListsItsTools(t *testing.T) {
	cs := connect(t, "")
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		got[tool.Name] = tool
	}
	for name, openWorld := range map[string]bool{"scan": true, "check_ai_stack": true, "explain_service": false, "identify_banner": false} {
		tool := got[name]
		if tool == nil {
			t.Fatalf("no %s tool in %v", name, res.Tools)
		}
		a := tool.Annotations
		if a == nil || !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint || a.OpenWorldHint == nil || *a.OpenWorldHint != openWorld {
			t.Errorf("%s: annotations %+v", name, a)
		}
		if tool.OutputSchema == nil {
			t.Errorf("%s: no output schema", name)
		}
	}
	if !strings.Contains(got["scan"].Description, "No target is authorized") {
		t.Errorf("without a scope, the scan tool must say so: %q", got["scan"].Description)
	}
}

func TestMCPExplainService(t *testing.T) {
	cs := connect(t, "")
	res, _ := call(t, cs, "explain_service", map[string]any{"service": "ollama", "lang": "fr"})
	var out explainOutput
	decode(t, res, &out)
	if len(out.Services) != 1 || out.Services[0].ID != "ollama" || out.Services[0].Exposure != "private" ||
		!strings.Contains(out.Services[0].Hint, "OLLAMA_HOST") || !strings.Contains(out.Services[0].Why, "authentification") {
		t.Fatalf("got %+v", out)
	}
	res, _ = call(t, cs, "explain_service", map[string]any{"port": 6379})
	decode(t, res, &out)
	if len(out.Services) == 0 || out.Services[0].ID != "redis" {
		t.Fatalf("port 6379: %+v", out)
	}
	if res, text := call(t, cs, "explain_service", map[string]any{"service": "no-such-thing"}); !res.IsError || !strings.Contains(text, "does not know") {
		t.Fatalf("unknown service: %v %q", res.IsError, text)
	}
}

func TestMCPIdentifyBanner(t *testing.T) {
	cs := connect(t, "")
	res, _ := call(t, cs, "identify_banner", map[string]any{"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "port": 22})
	var out identifyOutput
	decode(t, res, &out)
	if out.Identification.ID != "openssh" || len(out.Guesses) == 0 {
		t.Fatalf("got %+v", out)
	}
}

// The assistant cannot scan what the person did not authorize, whatever it
// asks for.
func TestMCPScanStaysInScope(t *testing.T) {
	for _, tc := range []struct {
		allow, target, want string
	}{
		{"", "127.0.0.1", "no target is authorized"},
		{"127.0.0.1", "192.0.2.10", "outside the scope"},
		{"127.0.0.1", "127.0.0.0/30", "outside the scope"},
		{"10.0.0.0/8", "10.1.2.0/24", "at most 64"},
		{"127.0.0.1", "127.0.0.1,192.0.2.10", "one target per call"},
		{"127.0.0.1", "", "give a target"},
	} {
		cs := connect(t, tc.allow)
		res, text := call(t, cs, "scan", map[string]any{"target": tc.target})
		if !res.IsError || !strings.Contains(text, tc.want) {
			t.Errorf("allow %q, target %q: error %v, %q; want %q", tc.allow, tc.target, res.IsError, text, tc.want)
		}
	}
	cs := connect(t, "127.0.0.1")
	if res, text := call(t, cs, "scan", map[string]any{"target": "127.0.0.1", "ports": "1-2000"}); !res.IsError || !strings.Contains(text, "at most 1000 ports") {
		t.Errorf("2000 ports: %v %q", res.IsError, text)
	}
}

func TestMCPScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("Ollama is running"))
			return
		}
		if r.URL.Path == "/api/tags" {
			_, _ = w.Write([]byte(`{"models":[{"name":"llama3.2:latest"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)

	cs := connect(t, "127.0.0.1")
	res, text := call(t, cs, "scan", map[string]any{"target": "127.0.0.1", "ports": p, "lang": "fr"})
	if res.IsError {
		t.Fatalf("scan failed: %s", text)
	}
	var rep ai.Report
	decode(t, res, &rep)
	if rep.Lang != "fr" || rep.Vantage != ai.Internal || len(rep.Findings) != 1 {
		t.Fatalf("got %+v", rep)
	}
	f := rep.Findings[0]
	if f.Port != port || f.Service.ID != "ollama" || !strings.Contains(strings.Join(f.Evidence, " "), "1 modèle(s)") {
		t.Fatalf("finding %+v", f)
	}
}

// Nothing open is an empty list of findings, which clients can count.
func TestMCPScanWithNothingOpen(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close() // a port that was just free
	cs := connect(t, "127.0.0.1")
	res, _ := call(t, cs, "scan", map[string]any{"target": "127.0.0.1", "ports": p})
	if res.IsError {
		t.Fatal("scan failed")
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"findings":[]`) {
		t.Fatalf("got %s", raw)
	}
}

func decode(t *testing.T, res *mcp.CallToolResult, v any) {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %+v", res.Content)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
