package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NycolazSec/tcpcat/config"
	"github.com/NycolazSec/tcpcat/internal/ai"
	"github.com/NycolazSec/tcpcat/internal/ai/kb"
	"github.com/NycolazSec/tcpcat/internal/ports"
	"github.com/NycolazSec/tcpcat/internal/scan"
	"github.com/NycolazSec/tcpcat/internal/service"
	"github.com/NycolazSec/tcpcat/internal/target"
	"github.com/NycolazSec/tcpcat/internal/vuln"
)

// tcpcat mcp: tcpcat as an MCP server, so an AI assistant (Claude, Cursor,
// any MCP client) can check what a server exposes and explain it. It speaks
// MCP over stdin and stdout, the way a client starts a local tool, through
// the official Go SDK, which negotiates every revision up to 2026-07-28.
//
// An assistant can be steered by what it reads (a web page, an issue, a
// file), so what it may scan is decided by the person who starts the
// server, never by the assistant:
//   - targets must be inside the scope given on the command line
//     (--scope-file, --allow); with no scope, the scanning tools refuse;
//   - at most mcpMaxHosts addresses and mcpMaxPorts ports a call, and one
//     scan at a time;
//   - a TCP connect scan with service detection and nothing else: no raw
//     packets, no evasion options, nothing the assistant can turn on.

const (
	mcpMaxHosts  = 64
	mcpMaxPorts  = 1000
	mcpMaxProbes = 16384 // addresses x ports in one call
)

type mcpTools struct {
	scope    *target.Scope
	scopeTxt []string // as the person wrote it, to show in errors
	lang     string
	analyzer *ai.Analyzer
	busy     chan struct{} // one scan at a time
	// run scans; replaced in tests.
	run func(targets []string, ports []int) []scan.TargetResult
}

func runMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopeFile := fs.String("scope-file", "", "File of the targets the assistant may scan (CIDRs, IPs, host names; one per line)")
	allow := fs.String("allow", "", "Comma-separated targets the assistant may scan (CIDRs, IPs, host names)")
	lang := fs.String("lang", defaultLang(), "Default language of the explanations: "+strings.Join(ai.Languages(), ", "))
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, mcpUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	t, err := newMCPTools(*scopeFile, *allow, *lang)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcpcat mcp: %v\n", err)
		return exitError
	}

	// Standard output carries the protocol. Everything the scanner prints
	// goes to standard error, which MCP clients keep as the server's log.
	wire := os.Stdout
	os.Stdout = os.Stderr
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(os.Stderr, "tcpcat mcp speaks MCP on stdin and stdout: start it from an MCP client (see tcpcat mcp -h). Ctrl-C to quit.")
	}
	if t.scope == nil {
		fmt.Fprintln(os.Stderr, "tcpcat mcp: no scope given, so the scanning tools will refuse every target (use --scope-file or --allow)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := t.server().Run(ctx, &mcp.IOTransport{Reader: os.Stdin, Writer: wire}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "tcpcat mcp: %v\n", err)
		return exitError
	}
	return exitOK
}

const mcpUsage = `Usage: tcpcat mcp [--scope-file <file>] [--allow <targets>] [--lang <code>]

Runs tcpcat as an MCP server on stdin/stdout, for AI assistants such as
Claude, Cursor or any MCP client. Its tools:

  scan              what a host exposes, port by port, judged and explained
  check_ai_stack    the same on the ports of the self-hosted AI stack:
                    Ollama, Open WebUI, ComfyUI, vLLM, llama.cpp, LiteLLM,
                    vector databases, MCP servers and A2A agents
  explain_service   what a service or port is, and whether it should be
                    reachable from the internet (offline)
  identify_banner   which service a banner comes from (offline)

The assistant may only scan the targets you give here. Example, in an MCP
client's configuration:

  {"mcpServers": {"tcpcat": {"command": "tcpcat",
    "args": ["mcp", "--allow", "203.0.113.10,myserver.example.com"]}}}

Options:
`

func newMCPTools(scopeFile, allow, lang string) (*mcpTools, error) {
	t := &mcpTools{lang: ai.Lang(lang), busy: make(chan struct{}, 1), run: connectScan}
	var entries []string
	if scopeFile != "" {
		data, err := os.ReadFile(scopeFile) // #nosec G304 -- a path the person starting the server gave
		if err != nil {
			return nil, fmt.Errorf("read scope file: %w", err)
		}
		entries = append(entries, strings.Split(string(data), "\n")...)
	}
	entries = append(entries, strings.Split(allow, ",")...)
	for _, e := range entries {
		if e = strings.TrimSpace(strings.SplitN(e, "#", 2)[0]); e != "" {
			t.scopeTxt = append(t.scopeTxt, e)
		}
	}
	if len(t.scopeTxt) > 0 {
		s, err := target.ParseScope(t.scopeTxt)
		if err != nil {
			return nil, err
		}
		t.scope = s
	}
	a, err := ai.New()
	if err != nil {
		return nil, err
	}
	t.analyzer = a
	return t, nil
}

func (t *mcpTools) server() *mcp.Server {
	scope := "No target is authorized yet: the scanning tools refuse until the person running tcpcat mcp adds a scope (--scope-file or --allow)."
	if t.scope != nil {
		scope = "Authorized targets: " + shortList(t.scopeTxt, 12) + "."
	}
	s := mcp.NewServer(&mcp.Implementation{
		Name:       "tcpcat",
		Title:      "tcpcat: know what your servers expose",
		Version:    version,
		WebsiteURL: "https://tcpcat.io",
	}, &mcp.ServerOptions{
		Instructions: "tcpcat looks at servers from the outside, the way an attacker would: which ports are open, " +
			"what answers on them, which ones are dangerous and how to close them. It scans only targets the user " +
			"authorized when starting it. " + scope,
	})
	yes, no := true, false
	scanning := &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &no, OpenWorldHint: &yes}
	offline := &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &no, OpenWorldHint: &no, IdempotentHint: true}

	mcp.AddTool(s, &mcp.Tool{
		Name:  "scan",
		Title: "Check what a host exposes",
		Description: "Scans a host (TCP connect scan with service detection) and says, port by port, what answers, " +
			"whether it should be reachable, why, and how to fix it, with the evidence behind each verdict. " +
			"It also says which SSH and TLS services offer a post-quantum key exchange (post_quantum), the check " +
			"behind OpenSSH's \"not using a post-quantum key exchange algorithm\" warning. " +
			fmt.Sprintf("At most %d addresses and %d ports a call; the 100 most useful ports when none are given. ", mcpMaxHosts, mcpMaxPorts) +
			scope,
		Annotations: scanning,
	}, t.scan)
	mcp.AddTool(s, &mcp.Tool{
		Name:  "check_ai_stack",
		Title: "Check a host's self-hosted AI services",
		Description: "Scans the ports of the self-hosted AI stack (" + config.AIDefaultPorts + ") and recognizes Ollama, " +
			"Open WebUI, ComfyUI, vLLM, llama.cpp, other OpenAI-compatible APIs, LiteLLM, the vector databases Qdrant, " +
			"Chroma, Weaviate and Milvus, MCP servers and A2A agents, with what their answers prove: models anyone can " +
			"use, an Open WebUI with login off or no admin yet, collections anyone can read, an MCP server whose tools " +
			"anyone can call, an agent card that declares no authentication. " + scope,
		Annotations: scanning,
	}, t.checkAIStack)
	mcp.AddTool(s, &mcp.Tool{
		Name:  "explain_service",
		Title: "Explain a service or a port",
		Description: "Says what a network service is (by name, such as redis or ollama, or by TCP port), whether it " +
			"should be reachable from the internet, why, and how to restrict it, from tcpcat's dictionary. Sends nothing " +
			"on the network.",
		Annotations: offline,
	}, t.explainService)
	mcp.AddTool(s, &mcp.Tool{
		Name:  "identify_banner",
		Title: "Identify a service from its banner",
		Description: "Says which service sent a banner (the first bytes a service sends, such as SSH-2.0-OpenSSH_9.6), " +
			"with tcpcat's offline model, and how sure it is. Sends nothing on the network.",
		Annotations: offline,
	}, t.identifyBanner)
	return s
}

// ------------------------------------------------------------------ inputs

type scanInput struct {
	Target string `json:"target" jsonschema:"host name, IP address or CIDR to scan; it must be inside the scope the user authorized"`
	Ports  string `json:"ports,omitempty" jsonschema:"ports to scan, as tcpcat -p takes them (22,80,443 or 1-1024); the 100 most useful ports when empty"`
	Lang   string `json:"lang,omitempty" jsonschema:"language of the explanations: en, fr, es or bn"`
}

type aiStackInput struct {
	Target string `json:"target" jsonschema:"host name, IP address or CIDR to check; it must be inside the scope the user authorized"`
	Lang   string `json:"lang,omitempty" jsonschema:"language of the explanations: en, fr, es or bn"`
}

type explainInput struct {
	Service string `json:"service,omitempty" jsonschema:"service or product name, such as ssh, redis, ollama or open-webui"`
	Port    int    `json:"port,omitempty" jsonschema:"TCP port number, to list the services that conventionally use it"`
	Lang    string `json:"lang,omitempty" jsonschema:"language of the explanations: en or fr"`
}

type identifyInput struct {
	Banner string `json:"banner" jsonschema:"the banner, as the service sent it"`
	Port   int    `json:"port,omitempty" jsonschema:"the port it came from, if known"`
	Lang   string `json:"lang,omitempty" jsonschema:"language of the answer: en, fr, es or bn"`
}

// ----------------------------------------------------------------- outputs

type serviceEntry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	Ports    []int  `json:"ports,omitempty"`
	Exposure string `json:"exposure" jsonschema:"public (meant for anyone), restricted (better limited to known addresses) or private (never from the internet)"`
	Risk     string `json:"risk" jsonschema:"how bad it is when a restricted or private service is reachable: info, low, medium, high or critical"`
	What     string `json:"what"`
	Why      string `json:"why,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

type explainOutput struct {
	Services []serviceEntry `json:"services"`
}

type guess struct {
	Service     string  `json:"service"`
	Probability float64 `json:"probability"`
}

type identifyOutput struct {
	Identification ai.Identification `json:"identification"`
	Guesses        []guess           `json:"guesses,omitempty"`
}

// ----------------------------------------------------------------- handlers

func (t *mcpTools) scan(ctx context.Context, _ *mcp.CallToolRequest, in scanInput) (*mcp.CallToolResult, ai.Report, error) {
	rep, err := t.scanAndJudge(ctx, in.Target, in.Ports, 100, in.Lang)
	return nil, rep, err
}

func (t *mcpTools) checkAIStack(ctx context.Context, _ *mcp.CallToolRequest, in aiStackInput) (*mcp.CallToolResult, ai.Report, error) {
	rep, err := t.scanAndJudge(ctx, in.Target, config.AIDefaultPorts, 0, in.Lang)
	return nil, rep, err
}

func (t *mcpTools) explainService(_ context.Context, _ *mcp.CallToolRequest, in explainInput) (*mcp.CallToolResult, explainOutput, error) {
	lang := t.langOf(in.Lang)
	d := t.analyzer.Dict
	var found []*kb.Service
	switch {
	case strings.TrimSpace(in.Service) != "":
		s := d.ByName(in.Service)
		if s == nil {
			return nil, explainOutput{}, fmt.Errorf("tcpcat's dictionary does not know %q; try a port number, or identify_banner with what the service sent", in.Service)
		}
		found = append(found, s)
	case in.Port > 0 && in.Port <= 65535:
		found = d.ByPort(in.Port)
		if len(found) == 0 {
			return nil, explainOutput{}, fmt.Errorf("no service in tcpcat's dictionary conventionally uses TCP port %d", in.Port)
		}
	default:
		return nil, explainOutput{}, errors.New("give a service name or a port")
	}
	var out explainOutput
	for _, s := range found {
		out.Services = append(out.Services, serviceEntry{
			ID: s.ID, Name: s.DisplayName(lang), Category: s.Category, Ports: s.Ports,
			Exposure: s.Exposure, Risk: s.Risk,
			What: s.What.In(lang), Why: s.Why.In(lang), Hint: s.Hint.In(lang),
		})
	}
	return nil, out, nil
}

func (t *mcpTools) identifyBanner(_ context.Context, _ *mcp.CallToolRequest, in identifyInput) (*mcp.CallToolResult, identifyOutput, error) {
	if strings.TrimSpace(in.Banner) == "" {
		return nil, identifyOutput{}, errors.New("give the banner the service sent")
	}
	lang := t.langOf(in.Lang)
	a := t.analyzer
	out := identifyOutput{Identification: a.Identify(scan.TargetResult{Port: in.Port, Banner: in.Banner, State: "OPEN"}, lang)}
	for i, g := range a.Model.Classify(in.Banner, in.Port) {
		if i == 3 || g.P < 0.01 {
			break
		}
		name := g.ID
		if s := a.Dict.Get(g.ID); s != nil {
			name = s.DisplayName(lang)
		}
		out.Guesses = append(out.Guesses, guess{Service: name, Probability: float64(int(g.P*1000)) / 1000})
	}
	return nil, out, nil
}

// --------------------------------------------------------------- scanning

func (t *mcpTools) langOf(lang string) string {
	if strings.TrimSpace(lang) == "" {
		return t.lang
	}
	return ai.Lang(lang)
}

func (t *mcpTools) scanAndJudge(ctx context.Context, spec, portSpec string, top int, lang string) (ai.Report, error) {
	targets, names, err := t.authorize(spec)
	if err != nil {
		return ai.Report{}, err
	}
	if strings.TrimSpace(portSpec) != "" {
		top = 0
	}
	list, err := ports.ParsePorts(portSpec, top)
	if err != nil {
		return ai.Report{}, err
	}
	if len(list) > mcpMaxPorts {
		return ai.Report{}, fmt.Errorf("%d ports asked for; tcpcat mcp scans at most %d ports a call", len(list), mcpMaxPorts)
	}
	if n := len(targets) * len(list); n > mcpMaxProbes {
		return ai.Report{}, fmt.Errorf("%d addresses x %d ports is %d probes; tcpcat mcp sends at most %d a call: scan fewer ports or a smaller range",
			len(targets), len(list), n, mcpMaxProbes)
	}
	select {
	case t.busy <- struct{}{}:
		defer func() { <-t.busy }()
	case <-ctx.Done():
		return ai.Report{}, ctx.Err()
	}
	results := t.run(targets, list)
	detectServices(results, names)
	opt := ai.Options{Lang: t.langOf(lang), Vantage: vantageFor(results, ""), FromClusterNode: onClusterNode(), BehindNAT: behindNAT(results), ThroughVPN: throughVPN(results)}
	rep := t.analyzer.Analyze(results, opt)
	if rep.Findings == nil {
		rep.Findings = []ai.Finding{} // nothing open: an empty list, not null
	}
	return rep, nil
}

// authorize resolves spec and checks every address against the scope.
func (t *mcpTools) authorize(spec string) ([]string, map[string]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil, errors.New("give a target: a host name, an IP address or a CIDR")
	}
	if t.scope == nil {
		return nil, nil, errors.New("no target is authorized: the person running tcpcat mcp must start it with --scope-file or --allow; the assistant cannot add targets")
	}
	if strings.Contains(spec, ",") || strings.ContainsAny(spec, " \t") {
		return nil, nil, errors.New("give one target per call: a host name, an IP address or a CIDR")
	}
	targets, names, err := target.ParseTargetsWithNames([]string{spec})
	if err != nil {
		return nil, nil, err
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("%s resolves to no address", spec)
	}
	if len(targets) > mcpMaxHosts {
		return nil, nil, fmt.Errorf("%s is %d addresses; tcpcat mcp scans at most %d a call", spec, len(targets), mcpMaxHosts)
	}
	var outside []string
	for _, ip := range targets {
		if !t.scope.Allows(ip) {
			outside = append(outside, ip)
		}
	}
	if len(outside) > 0 {
		return nil, nil, fmt.Errorf("not authorized: %s is outside the scope the user gave (%s); only the person running tcpcat mcp can add targets",
			shortList(outside, 5), shortList(t.scopeTxt, 5))
	}
	return targets, names, nil
}

// connectScan is the only scan the assistant can run: a TCP connect scan
// at a moderate rate, as an unprivileged user can.
func connectScan(targets []string, list []int) []scan.TargetResult {
	opts := &config.Options{
		ConnectScan:   true,
		SkipDiscovery: true,
		MaxWorkers:    64,
		RateLimit:     500,
		Timing:        3,
		ServiceDetect: true,
	}
	return scan.NewEngine(opts).Execute(targets, list)
}

// detectServices runs service detection and an offline CVE lookup on the
// open ports, as the scan's -sV does.
func detectServices(results []scan.TargetResult, names map[string]string) {
	cves, _ := vuln.NewOfflineScanner()
	for i := range results {
		r := &results[i]
		if r.State != scan.StateOpen {
			continue
		}
		svc := service.DetectService(r.IP, r.Port, 2*time.Second, false, names[r.IP], false, false)
		r.Service, r.Banner, r.Version = svc.Name, svc.Banner, svc.Version
		if svc.OS != "" && svc.OS != "unknown" {
			r.OS = svc.OS
		}
		r.TLS, r.JARM, r.HTTPPosture, r.SSHPosture, r.Findings = svc.TLS, svc.JARM, svc.HTTPPosture, svc.SSHPosture, svc.Findings
		if cves == nil || r.Version == "" || r.Service == "unknown" {
			continue
		}
		if found, err := cves.GetForSoftware(r.Service, r.Version); err == nil && len(found) > 0 {
			sort.Slice(found, func(a, b int) bool { return found[a].CVSS > found[b].CVSS })
			r.Vulnerabilities = vuln.Enrich(found)
			r.RiskSeverity = r.Vulnerabilities[0].Severity
		}
	}
}

func shortList(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}
