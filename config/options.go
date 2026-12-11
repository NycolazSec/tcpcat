package config

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// tcpcat's console palette is red/white/black by design: Red for anything
// that needs attention (warnings, alerts, active status), White for primary
// output, and Gray (bright black) for secondary/de-emphasized detail (tips,
// timings, background info). Green and Yellow are kept only for the startup
// banner and the OPEN/CLOSED port result, which stay their traditional
// colors.
const (
	Reset  = "\033[0m"
	Bold   = "\033[1m"
	Red    = "\033[91m"
	Green  = "\033[92m"
	Yellow = "\033[93m"
	White  = "\033[97m"
	Gray   = "\033[90m"
)

const bannerTemplate = `
%s  [eth0]====-%s._     _,-'""'-._%s       %s%s _____ ____ ____   ____    _  _____ %s
%s         (,-.'._,'(       |\'-/|%s      %s%s|_   _/ ___|  _ \ / ___|  / \|_   _|%s
%s             '-.-' \ )-'( , %s%so o%s%s)%s      %s%s  | || |   | |_) | |     / _ \ | |  %s
%s                   '-    \'_'"'-%s      %s%s  | || |___|  __/| |___ / ___ \| |  %s
%s    <--[SYN]--(sniffing)--[ACK]-->%s    %s%s  |_| \____|_|    \____/_/   \_\_|  %s
                                           %s%sKnow what your servers expose%s
                                         %s[ eBPF / AF_XDP ] %sby NycolazSec%s
`

// RenderBanner renders the startup banner. iface is accepted for call-site
// compatibility (main.go passes the interface actually in play) but the
// banner itself always shows the generic "[eth0]" placeholder.
func RenderBanner(_ string) string {
	return fmt.Sprintf(bannerTemplate,
		White, Red, Reset, Red, Bold, Reset,
		Red, Reset, Red, Bold, Reset,
		Red, Green, Bold, Reset, Red, Reset, Red, Bold, Reset,
		Red, Reset, Red, Bold, Reset,
		Yellow, Reset, Red, Bold, Reset,
		White, Bold, Reset,
		Yellow, White, Reset,
	)
}

// Banner is the generic-interface rendering, used wherever the real
// interface isn't known yet (see RenderBanner).
var Banner = RenderBanner("")

type Options struct {
	Target      string
	InputFile   string
	ExcludeHost string
	Interface   string

	PingScan         bool
	SkipDiscovery    bool
	UdpPing          int
	Traceroute       bool
	MaxHops          int
	DiscoveryTimeout int

	SynScan     bool
	ConnectScan bool
	AckScan     bool
	WindowScan  bool
	NullScan    bool
	FinScan     bool
	XmasScan    bool
	ZombieHost  string
	UdpScan     bool
	UseXDP      bool
	// EBPFCopy keeps the AF_XDP engine when it can only run in copy mode;
	// by default tcpcat then uses the raw-socket engine (see main.go).
	EBPFCopy   bool
	OnlyOpen   bool
	ShowClosed bool

	Ports    string
	TopPorts int

	ServiceDetect bool
	OsDetect      bool
	MPTCP         bool
	JARM          bool
	OTProbe       bool

	SourcePort   int
	TTL          int
	DataString   string
	DataHex      string
	Fragment     bool
	TTLJitter    bool
	SpoofedSrcIP net.IP
	DecoyIPs     string
	RelayServer  string

	Jitter         float64
	EvasionMode    string
	TTLMode        string
	WindowSize     int
	SourcePortMode string
	PoliteMode     bool
	ProbeTTL       int

	DeepInspect     bool
	OSIVerbosity    int
	HexDump         bool
	TimingAnalysis  bool
	PayloadAnalysis bool
	ProtocolTracing bool

	Timing       int
	RateLimit    int
	AdaptiveRate bool
	MaxRetries   int
	NoRandomize  bool
	MaxWorkers   int
	// WorkersAuto is set when -w was not given and MaxWorkers was derived
	// from the CPU count: the raw packet paths then adapt how many probes
	// are in flight (see internal/scan/probe_window.go).
	WorkersAuto    bool
	BatchSize      int
	ConnPoolSize   int
	UnsafeNoLimits bool
	InsecureTLS    bool
	Verbose        bool
	Debug          bool
	JsonOutput     string
	ScopeFile      string
	Resume         string
	Profile        string
	AuditLog       string
	BaselineFile   string
	ChangesOutput  string
	NotifyWebhook  string
	ConfigFile     string
	SARIFOutput    string
	XMLOutput      string
	HTMLOutput     string
	GrepableOutput string
	NormalOutput   string
	ScriptPath     string
	VulnersAPIKey  string
	ExploitIntel   bool
	AI             bool   // --ai: tcpcat's AI judges the results (internal/ai)
	AILang         string // --ai-lang: fr or en; empty follows $LANG
	AIFrom         string // --ai-from: internet or internal; empty guesses from the addresses
	AIDeep         bool   // --ai-deep: thorough analysis with read-only follow-up probes
	AIVint         bool   // --ai-vint: with --ai, ask Vint about the ports the dictionary does not know (default true)
	DualStack      bool
	EvidenceOutput string
	EvidenceKey    string
	FingerprintOut string
	// Quiet suppresses the scan engine's per-port console lines (callers
	// that render their own report, like `tcpcat explain`, set it).
	Quiet       bool
	SmartBypass bool

	AWSRegion string
	AWSTags   string

	Web         bool
	WebAddr     string
	Update      bool
	ShowVersion bool
	ShowLicense bool
}

// looksLikeFlagValue reports whether s should be consumed as the value for
// the preceding value-flag, rather than treated as the start of the next
// flag. A bare "starts with -" check misreads a negative number (e.g. the
// "-1" in "--rate -1") as another flag, drops it, and prints a misleading
// "no value provided" warning even though the value is real -- so a "-"
// immediately followed by a valid number still counts as a value here.
func looksLikeFlagValue(s string) bool {
	if !strings.HasPrefix(s, "-") {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

// configArgsFromArgs looks for a --config/-config <file> in args and, if
// present, returns that file's entries as flag tokens (`--key=value`) ready to
// be spliced ahead of the command line. No --config means no tokens and no
// error. The --config token itself is left in args so flag.Parse still records
// it; re-reading it there is harmless.
func configArgsFromArgs(args []string) ([]string, error) {
	path := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "-config" {
			if i+1 < len(args) {
				path = args[i+1]
			}
			break
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			path = v
			break
		}
		if v, ok := strings.CutPrefix(a, "-config="); ok {
			path = v
			break
		}
	}
	if path == "" {
		return nil, nil
	}
	return parseConfigFile(path)
}

// parseConfigFile reads a flat `key: value` (or `key = value`) config file into
// flag tokens. Blank lines and `#` comments are ignored; keys may be written
// with or without leading dashes; surrounding quotes on a value are stripped. A
// key with no value is skipped. Boolean flags are written `key: true` /
// `key: false`. Nested structures are not supported -- every tcpcat flag is a
// flat scalar, so a flat file is all that's needed (and a flat YAML file parses
// here too).
func parseConfigFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	var tokens []string
	for n, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Allow a trailing `# comment` after the value.
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}

		var key, val string
		if i := strings.IndexAny(line, ":="); i >= 0 {
			key = strings.TrimSpace(line[:i])
			val = strings.TrimSpace(line[i+1:])
		} else {
			return nil, fmt.Errorf("config %s line %d: expected `key: value`, got %q", path, n+1, line)
		}

		key = strings.TrimLeft(key, "-")
		if key == "" {
			return nil, fmt.Errorf("config %s line %d: empty key", path, n+1)
		}
		if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
			val = val[1 : len(val)-1]
		}
		if val == "" {
			continue
		}
		tokens = append(tokens, "--"+key+"="+val)
	}
	return tokens, nil
}

// DefineFlags registers the scanner options on fs without parsing its arguments.
func DefineFlags(fs *flag.FlagSet, opts *Options) *bool {
	fs.StringVar(&opts.Ports, "p", "", "Port(s) to scan (e.g. 80 | 22,80,443 | 1-1000)")
	fs.StringVar(&opts.Interface, "i", "", "Network interface to use (bypasses auto-detection)")
	fs.StringVar(&opts.Interface, "interface", "", "Alias for -i")
	fs.StringVar(&opts.InputFile, "iL", "", "Input target list from file")
	fs.BoolVar(&opts.PingScan, "sn", false, "Ping Scan - disable port scan")
	fs.BoolVar(&opts.SkipDiscovery, "Pn", false, "Treat all hosts as online")
	fs.IntVar(&opts.UdpPing, "PU", 0, "UDP Ping discovery port")
	fs.BoolVar(&opts.Traceroute, "traceroute", false, "Trace hop path to target")
	fs.IntVar(&opts.MaxHops, "max-hops", 30, "Maximum hops for --traceroute")
	fs.IntVar(&opts.DiscoveryTimeout, "discovery-timeout", 250, "Per-host timeout in milliseconds for ICMP/TCP host discovery (raise this for scans across high-latency/WAN links)")

	fs.BoolVar(&opts.AckScan, "sA", false, "ACK Scan (Firewall mapping)")
	fs.BoolVar(&opts.WindowScan, "sW", false, "TCP Window Scan")
	fs.BoolVar(&opts.SynScan, "sS", false, "TCP SYN scan (half-open; needs root)")
	fs.BoolVar(&opts.ConnectScan, "sT", false, "TCP Connect Scan")
	fs.BoolVar(&opts.NullScan, "sN", false, "TCP NULL scan")
	fs.BoolVar(&opts.FinScan, "sF", false, "TCP FIN scan")
	fs.BoolVar(&opts.XmasScan, "sX", false, "TCP Xmas scan")
	fs.StringVar(&opts.ZombieHost, "sI", "", "Idle scan using <zombie_host>")
	fs.BoolVar(&opts.UdpScan, "sU", false, "UDP Port Scan")
	fs.IntVar(&opts.TopPorts, "top-ports", 0, "Scan <number> most common ports")
	fs.BoolVar(&opts.UseXDP, "ebpf", false, "Enable experimental AF_XDP/eBPF engine")
	fs.BoolVar(&opts.EBPFCopy, "ebpf-copy", false, "Keep the AF_XDP engine even when it can only run in copy mode (no zero-copy driver), where the raw-socket engine is faster")
	fs.BoolVar(&opts.OnlyOpen, "open", false, "Show only open ports")
	fs.BoolVar(&opts.ShowClosed, "show-closed", false, "Show CLOSED ports individually instead of a per-host summary count")

	fs.BoolVar(&opts.ServiceDetect, "sV", false, "Probe open ports for service/version info")
	fs.BoolVar(&opts.OsDetect, "O", false, "Enable OS detection")
	fs.BoolVar(&opts.MPTCP, "mptcp", false, "Advertise MP_CAPABLE in SYN probes and flag Multipath-TCP-capable hosts (needs -sS or --ebpf)")
	fs.BoolVar(&opts.JARM, "jarm", false, "Compute an active JARM TLS fingerprint on TLS ports (10 extra non-standard ClientHellos per target)")
	fs.BoolVar(&opts.OTProbe, "ot-probe", false, "Send one well-formed, read-only protocol query to identified OT ports (e.g. Modbus) to read exact vendor/version. Opt-in; use only within an authorized maintenance window")

	fs.IntVar(&opts.SourcePort, "g", 0, "Use given source port number")
	fs.IntVar(&opts.TTL, "ttl", 0, "Set IP time-to-live field")
	fs.StringVar(&opts.DataString, "data-string", "", "Append custom ASCII string to probes")
	fs.StringVar(&opts.DataHex, "data", "", "Append custom hex string to probes")
	fs.BoolVar(&opts.Fragment, "frag", false, "Fragment packets for authorized monitoring validation")
	fs.BoolVar(&opts.Fragment, "fragment", false, "Alias for --frag")
	fs.StringVar(&opts.RelayServer, "relay-server", "", "IP address of a relay server for IP-in-IP encapsulation")

	fs.Float64Var(&opts.Jitter, "jitter", 0.0, "Timing jitter (0.0-1.0: variation percentage)")
	fs.BoolVar(&opts.TTLJitter, "ttl-jitter", false, "Randomize TTL values with timing jitter")
	fs.StringVar(&opts.EvasionMode, "evasion", "off", "Packet variation mode: off, light, moderate, aggressive, stealthy")
	fs.StringVar(&opts.TTLMode, "ttl-mode", "fixed", "TTL mode: fixed, random, probe")
	fs.IntVar(&opts.WindowSize, "window-size", 0, "TCP window size (0=auto)")
	fs.StringVar(&opts.SourcePortMode, "source-port-mode", "fixed", "Source port mode: fixed, random")
	fs.BoolVar(&opts.PoliteMode, "timing", false, "Enable polite/paranoid timing (synonym for slower -T)")
	fs.IntVar(&opts.ProbeTTL, "probe-ttl", 64, "TTL value for probe packets")

	fs.BoolVar(&opts.DeepInspect, "deep-inspect", false, "Deprecated: packet-level analysis of each open port")
	fs.IntVar(&opts.OSIVerbosity, "osi-verbosity", 4, "OSI layer detail level (1=L3 only, 7=full stack analysis)")
	fs.BoolVar(&opts.HexDump, "hex-dump", false, "Display packet hex dump + ASCII representation")
	fs.BoolVar(&opts.TimingAnalysis, "timing-analysis", false, "Show inter-packet timing and latency metrics")
	fs.BoolVar(&opts.PayloadAnalysis, "payload-analysis", false, "Dissect L7 application layer data and protocols")
	fs.BoolVar(&opts.ProtocolTracing, "protocol-trace", false, "Trace full protocol negotiation sequence (3-way handshake, etc)")

	fs.IntVar(&opts.Timing, "T", 3, "Set timing template (0-5, higher is faster)")
	fs.IntVar(&opts.MaxWorkers, "w", 0, "Number of parallel workers (default: CPU cores × 32, adapted to the network on SYN/raw scans; 32 for a connect scan through a home router)")
	fs.IntVar(&opts.MaxWorkers, "workers", 0, "Number of parallel workers (alias for -w)")
	fs.IntVar(&opts.BatchSize, "batch-size", 1000, "Number of jobs dispatched per batch")
	fs.IntVar(&opts.ConnPoolSize, "conn-pool", 64, "Max idle TCP connections kept per address (for -sT scans)")
	fs.IntVar(&opts.RateLimit, "rate", 1000, "Max packets per second for discovery and scans")
	fs.BoolVar(&opts.AdaptiveRate, "adaptive-rate", false, "Adjust send rate automatically from observed RTT/loss (AIMD) instead of a fixed --rate")
	fs.IntVar(&opts.MaxRetries, "max-retries", 2, "Resend a probe this many times before marking a port filtered (0 disables retries)")
	fs.BoolVar(&opts.NoRandomize, "no-randomize", false, "Dispatch probes in target/port list order instead of a randomized permutation")
	fs.BoolVar(&opts.UnsafeNoLimits, "unsafe-no-limits", false, "Disable concurrency limits (DANGEROUS: may cause OOM killer)")
	fs.BoolVar(&opts.Verbose, "v", false, "Enable verbose output")
	fs.BoolVar(&opts.Debug, "debug", false, "Show low-level engine/eBPF diagnostics (interface auto-detection, XDP hook lifecycle, timings)")
	fs.BoolVar(&opts.InsecureTLS, "k", false, "Allow insecure server connections (alias --insecure)")
	fs.StringVar(&opts.JsonOutput, "j", "", "Export results to JSON file")
	fs.StringVar(&opts.ScopeFile, "scope-file", "", "Authorized scope file (CIDRs, IPs, or domains)")
	fs.StringVar(&opts.Resume, "resume", "", "Checkpoint file: skip target/ports already recorded there and append new results (re-run the same command to resume)")
	fs.StringVar(&opts.ExcludeHost, "exclude", "", "Comma-separated hosts, CIDRs, or names to exclude from the scan")
	fs.StringVar(&opts.Profile, "profile", "", "Scan profile: safe-production | ot (industrial/OT: slow + per-target latency circuit breaker) | ai (the self-hosted AI stack: Ollama, Open WebUI, ComfyUI, vLLM, LiteLLM, vector databases, MCP servers, A2A agents)")
	fs.StringVar(&opts.AuditLog, "audit-log", "", "Append one audit record per scan to a JSONL file")
	fs.StringVar(&opts.BaselineFile, "baseline", "", "Prior JSON report used as a comparison baseline")
	fs.StringVar(&opts.ConfigFile, "config", "", "Load flag defaults from a config file (key: value); command-line flags override it")
	fs.StringVar(&opts.ChangesOutput, "changes", "", "Write scan changes to a JSON file (requires --baseline)")
	fs.StringVar(&opts.NotifyWebhook, "notify-webhook", "", "POST an alert to this Discord/Slack/HTTP webhook when changes vs --baseline are found")
	fs.StringVar(&opts.SARIFOutput, "sarif", "", "Export security findings as SARIF 2.1.0")
	fs.StringVar(&opts.EvidenceOutput, "evidence", "", "Write an evidence bundle (every open port: when, from where, how it answered) for audit and `tcpcat replay`")
	fs.StringVar(&opts.FingerprintOut, "fingerprints-out", "", "With -sV, export unrecognized-service groups as anonymized banner templates (no addresses, no raw banners)")
	fs.StringVar(&opts.EvidenceKey, "evidence-key", "", "Sign the --evidence bundle with this Ed25519 private key (see `tcpcat evidence keygen`)")
	fs.StringVar(&opts.XMLOutput, "oX", "", "Export results as XML")
	fs.StringVar(&opts.HTMLOutput, "oH", "", "Export results as a self-contained HTML report")
	fs.StringVar(&opts.GrepableOutput, "oG", "", "Export results in grepable format")
	fs.StringVar(&opts.NormalOutput, "oN", "", "Export results as a plain-text report")
	fs.StringVar(&opts.ScriptPath, "scripts", "", "Directory of WebAssembly detection modules (*.wasm); see docs/WASM_SDK.md")
	fs.StringVar(&opts.VulnersAPIKey, "vulners-apikey", "", "Vulners.com API key for CVE lookup")
	fs.BoolVar(&opts.ExploitIntel, "exploit-intel", false, "Enrich CVEs with CISA KEV (known-exploited) + EPSS scores and prioritize by them")
	fs.BoolVar(&opts.AI, "ai", false, "Let tcpcat's AI judge the results: what to fix, why, and how")
	fs.StringVar(&opts.AILang, "ai-lang", "", "Language of the AI's answers: en, fr or a translation in internal/ai/locales (default: from $LANG)")
	fs.StringVar(&opts.AIFrom, "ai-from", "", "Where the scan runs from, for the AI: internet or internal (default: guessed)")
	fs.BoolVar(&opts.AIDeep, "ai-deep", false, "Thorough AI analysis: verifies its hypotheses with read-only probes, profiles the machine, plans the fixes")
	fs.BoolVar(&opts.AIVint, "ai-vint", true, "With --ai: ask Vint, tcpcat's assistant, about the ports the dictionary does not know, when it is installed (--ai-vint=false: never)")
	fs.BoolVar(&opts.DualStack, "dual-stack", false, "Also scan the IPv6 address published (DNS AAAA) for each IPv4 target and report ports open on IPv6 only")
	fs.BoolVar(&opts.SmartBypass, "smart-bypass", false, "Enable advanced monitoring validation on filtered ports")
	fs.BoolVar(&opts.SmartBypass, "spoof-agent", false, "Alias for --smart-bypass")
	fs.StringVar(&opts.DecoyIPs, "decoy", "", "Comma-separated list of decoy IPs (e.g., 1.1.1.1,2.2.2.2). Without a value, a default decoy pool is used.")

	fs.StringVar(&opts.AWSRegion, "aws-region", "", "AWS region for tag-based target discovery")
	fs.StringVar(&opts.AWSTags, "aws-tags", "", "Scan EC2 instances matching tags (e.g., 'Key=App,Value=Web')")
	fs.BoolVar(&opts.Web, "web", false, "Start the local web interface")
	fs.StringVar(&opts.WebAddr, "web-addr", "127.0.0.1:8080", "Web interface listen address")
	fs.BoolVar(&opts.Update, "update", false, "Check GitHub and update the tcpcat binary")
	fs.BoolVar(&opts.ShowVersion, "version", false, "Print version information and exit")
	fs.BoolVar(&opts.ShowLicense, "license", false, "Print the license terms (GNU AGPL-3.0) and exit")

	fs.BoolVar(&opts.InsecureTLS, "insecure", false, "Allow insecure server connections")

	return fs.Bool("help-all", false, "Show every option")
}

func ParseFlags() (*Options, error) {
	opts := &Options{}

	rawArgs := os.Args[1:]

	// A --config <file> loads flag defaults from a file, so a repeatable scan
	// doesn't need a long command line. Its entries are spliced in *before* the
	// rest of the arguments, so anything also given on the command line wins
	// (flag.Parse keeps the last value for a repeated flag). A parse error here
	// is fatal rather than warned-about: a config the operator can't see was
	// applied cleanly is worse than a clear up-front failure.
	if cfgArgs, err := configArgsFromArgs(rawArgs); err != nil {
		return nil, err
	} else if len(cfgArgs) > 0 {
		rawArgs = append(cfgArgs, rawArgs...)
	}

	var flagsArgs []string
	var posArgs []string

	valueFlags := map[string]bool{
		"-p":                  true,
		"-i":                  true,
		"--interface":         true,
		"-iL":                 true,
		"-j":                  true,
		"-w":                  true,
		"--workers":           true,
		"-g":                  true,
		"--ttl":               true,
		"--data-string":       true,
		"--data":              true,
		"--top-ports":         true,
		"--decoy":             true,
		"-sI":                 true,
		"--scripts":           true,
		"-T":                  true,
		"--vulners-apikey":    true,
		"--rate":              true,
		"--max-retries":       true,
		"--aws-region":        true,
		"--aws-tags":          true,
		"--web-addr":          true,
		"--batch-size":        true,
		"--conn-pool":         true,
		"--relay-server":      true,
		"-PU":                 true,
		"--max-hops":          true,
		"--discovery-timeout": true,
		"--scope-file":        true,
		"--resume":            true,
		"--profile":           true,
		"--audit-log":         true,
		"--baseline":          true,
		"--changes":           true,
		"--notify-webhook":    true,
		"--config":            true,
		"--sarif":             true,
		"--evidence":          true,
		"--evidence-key":      true,
		"--fingerprints-out":  true,
		"--ai-lang":           true,
		"--ai-from":           true,
		"--exclude":           true,
		"-oX":                 true,
		"-oH":                 true,
		"-oG":                 true,
		"-oN":                 true,

		"--jitter":           true,
		"--evasion":          true,
		"--ttl-mode":         true,
		"--window-size":      true,
		"--source-port-mode": true,
		"--probe-ttl":        true,

		"--osi-verbosity": true,
	}

	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if strings.HasPrefix(arg, "-") {
			// Nmap's "-p-" (and "-p -") means every port.
			if arg == "-p-" || arg == "-p" && i+1 < len(rawArgs) && rawArgs[i+1] == "-" {
				if arg == "-p" {
					i++
				}
				flagsArgs = append(flagsArgs, "-p", "1-65535")
				continue
			}
			if arg == "--decoy" {
				flagsArgs = append(flagsArgs, arg)
				if i+1 < len(rawArgs) && looksLikeFlagValue(rawArgs[i+1]) {
					flagsArgs = append(flagsArgs, rawArgs[i+1])
					i++
				} else {
					flagsArgs = append(flagsArgs, "auto")
				}
				continue
			}
			if valueFlags[arg] {
				// A value-flag with nothing usable after it must be
				// dropped entirely here, not just left unpaired: if
				// "--rate" alone reached flag.Parse() below, it would
				// consume whatever token comes next -- typically the
				// following flag, e.g. "-sT" -- as --rate's own value,
				// fail to parse it as a number, and abort into a usage
				// dump instead of the graceful "ignored" this warns about.
				if i+1 < len(rawArgs) && looksLikeFlagValue(rawArgs[i+1]) {
					flagsArgs = append(flagsArgs, arg, rawArgs[i+1])
					i++
				} else {
					fmt.Printf("%s[!] Warning: flag %s expects a value but none was provided. It will be ignored.%s\n", Red, arg, Reset)
				}
			} else {
				flagsArgs = append(flagsArgs, arg)
			}
		} else {
			posArgs = append(posArgs, arg)
		}
	}
	os.Args = append([]string{os.Args[0]}, append(flagsArgs, posArgs...)...)

	helpAll := DefineFlags(flag.CommandLine, opts)
	fullHelp := func() {
		fmt.Println(Banner)
		fmt.Printf("%sUsage:%s tcpcat <target> [options]\n\n", Bold, Reset)
		fmt.Println(Bold + Red + "TARGET & DISCOVERY SPECIFICATION:" + Reset)
		fmt.Printf("  %s<target>%s         Hostnames, IP addresses, CIDRs\n", White, Reset)
		fmt.Printf("  %s-i, --interface <iface>%s : Network interface to use (bypasses auto-detection)\n", White, Reset)
		fmt.Printf("  %s-iL <file>%s       Input target list from file\n", White, Reset)
		fmt.Printf("  %s--exclude <list>%s Comma-separated hosts/CIDRs/names to skip\n", White, Reset)
		fmt.Printf("  %s--scope-file <file>%s Restrict scans to authorized CIDRs, IPs, or domains\n", White, Reset)
		fmt.Printf("  %s--resume <file>%s   Skip target/ports already in <file>; append new results (resume an interrupted scan)\n", White, Reset)
		fmt.Printf("  %s-sn%s             Ping Scan - disable port scan\n", White, Reset)
		fmt.Println(Bold + Red + "\nCLOUD-AWARE TARGETING:" + Reset)
		fmt.Printf("  %s--aws-region <region>%s AWS region for tag-based discovery\n", White, Reset)
		fmt.Printf("  %s--aws-tags <tags>%s   Scan EC2 instances matching tags (e.g., 'Key=App,Value=Web')\n", White, Reset)
		fmt.Printf("  %s-Pn%s             Treat all hosts as online\n", White, Reset)
		fmt.Printf("  %s-PU <port>%s      UDP Ping discovery port\n", White, Reset)
		fmt.Printf("  %s--discovery-timeout <ms>%s Per-host discovery timeout in ms (default: 250; raise for WAN/high-latency targets)\n", White, Reset)
		fmt.Println(Bold + Red + "\nPORT & SCAN SPECIFICATION:" + Reset)
		fmt.Printf("  %s-p <ports>%s      Ports to scan (e.g. 80,443 | 1-1024)\n", White, Reset)
		fmt.Printf("  %s--top-ports <n>%s Scan n most common ports\n", White, Reset)
		fmt.Printf("  %s-sS%s             TCP SYN scan (half-open; needs root)\n", White, Reset)
		fmt.Printf("  %s-sT%s             TCP Connect Scan\n", White, Reset)
		fmt.Printf("  %s-sA%s             TCP ACK Scan (Firewall rules detection)\n", White, Reset)
		fmt.Printf("  %s-sW%s             TCP Window Scan\n", White, Reset)
		fmt.Printf("  %s-sN%s             TCP NULL scan\n", White, Reset)
		fmt.Printf("  %s-sF%s             TCP FIN scan\n", White, Reset)
		fmt.Printf("  %s-sX%s             TCP Xmas scan\n", White, Reset)
		fmt.Printf("  %s-sI <zombie>%s   TCP idle scan (deprecated, removed in 2.0)\n", White, Reset)
		fmt.Printf("  %s-sU%s             UDP Port Scan\n", White, Reset)
		fmt.Printf("  %s--open%s          Show only open ports\n", White, Reset)
		fmt.Printf("  %s--show-closed%s   Show CLOSED ports individually instead of a per-host summary count\n", White, Reset)
		fmt.Printf("  %s--ebpf%s          Enable experimental AF_XDP/eBPF engine (zero-copy NICs; in copy mode tcpcat uses the raw-socket engine)\n", White, Reset)
		fmt.Printf("  %s--ebpf-copy%s     Keep AF_XDP even in copy mode, where it is slower than the raw-socket engine\n", White, Reset)
		fmt.Println(Bold + Red + "\nSERVICE & OS DETECTION:" + Reset)
		fmt.Printf("  %s-sV%s             Service & Version detection\n", White, Reset)
		fmt.Printf("  %s--scripts <dir>%s Run scripts from directory for advanced detection\n", White, Reset)
		fmt.Printf("  %s--vulners-apikey <key>%s Perform CVE lookup for detected services\n", White, Reset)
		fmt.Printf("  %s--exploit-intel%s Enrich CVEs with CISA KEV + EPSS and prioritize by real-world exploitation\n", White, Reset)
		fmt.Printf("  %s--ai%s            tcpcat's AI judges the results: what to fix, why, how (offline; --ai-lang en|fr|…)\n", White, Reset)
		fmt.Printf("  %s--fingerprints-out <file>%s With -sV: export unknown-service groups as anonymized templates + suggested signatures\n", White, Reset)
		fmt.Printf("  %s--dual-stack%s    Scan each target's IPv6 address (DNS AAAA) too; flag ports open on IPv6 but not IPv4\n", White, Reset)
		fmt.Printf("  %s-O%s              Enable OS detection\n", White, Reset)
		fmt.Printf("  %s--mptcp%s         Detect Multipath-TCP-capable hosts (MP_CAPABLE in SYN; needs -sS or --ebpf)\n", White, Reset)
		fmt.Printf("  %s--jarm%s          Compute an active JARM TLS fingerprint on TLS ports (10 extra probes/target)\n", White, Reset)
		fmt.Printf("  %s--ot-probe%s      Read exact vendor/version from OT ports (Modbus...) via one well-formed read-only query\n", White, Reset)
		fmt.Println(Bold + Red + "\nPACKET OPTIONS:" + Reset)
		fmt.Printf("  %s-g <port>%s       Use specified source port\n", White, Reset)
		fmt.Printf("  %s--ttl <val>%s     Set custom IP Time-To-Live\n", White, Reset)
		fmt.Printf("  %s--data-string%s   Append custom ASCII payload\n", White, Reset)
		fmt.Printf("  %s--data%s          Append custom HEX payload\n", White, Reset)
		fmt.Printf("  %s--traceroute%s    Trace hop path to target (uses the first -p port, default 80)\n", White, Reset)
		fmt.Printf("  %s--max-hops <n>%s   Maximum hops for --traceroute (default 30)\n", White, Reset)
		fmt.Println(Bold + Red + "\nIDS/IPS VISIBILITY TESTING (deprecated, removed in 2.0; see docs/IDS_VISIBILITY.md):" + Reset)
		fmt.Printf("  %s--evasion <mode>%s       Packet variation mode: off, light, moderate, aggressive, stealthy\n", White, Reset)
		fmt.Printf("  %s--relay-server <ip>%s Use a relay server for IP-in-IP encapsulation\n", White, Reset)
		fmt.Printf("  %s--decoy <ips>%s   Comma-separated list of decoy IPs\n", White, Reset)
		fmt.Printf("  %s--frag%s              Fragment packets for authorized monitoring validation\n", White, Reset)
		fmt.Printf("  %s--smart-bypass%s  Enable advanced validation on filtered ports\n", White, Reset)
		fmt.Printf("  %s--jitter <0.0-1.0>%s    Timing jitter for authorized monitoring validation\n", White, Reset)
		fmt.Printf("  %s--ttl-mode <mode>%s     TTL mode: fixed, random, probe (default: fixed)\n", White, Reset)
		fmt.Printf("  %s--probe-ttl <val>%s     Probe TTL value (default: 64)\n", White, Reset)
		fmt.Printf("  %s--window-size <bytes>%s TCP window size manipulation (0=auto)\n", White, Reset)
		fmt.Printf("  %s--source-port-mode <mode>%s Source port: fixed, random\n", White, Reset)
		fmt.Println(Bold + Red + "\nPACKET DEBUGGING (deprecated, removed in 2.0):" + Reset)
		fmt.Printf("  %s--deep-inspect%s         Packet-level analysis of each open port\n", White, Reset)
		fmt.Println("                             Shows L2-L7 OSI stack details, hex dumps, timing analysis")
		fmt.Printf("                             %sWARNING: Significantly slower, for network professionals only%s\n", White, Reset)
		fmt.Printf("  %s--osi-verbosity <1-7>%s OSI detail level (1=L3, 4=default, 7=full protocol dissection)\n", White, Reset)
		fmt.Printf("  %s--hex-dump%s             Display raw packet hex dump + ASCII representation\n", White, Reset)
		fmt.Printf("  %s--timing-analysis%s     Show inter-packet timing and latency metrics\n", White, Reset)
		fmt.Printf("  %s--payload-analysis%s    Dissect L7 application layer data and protocols\n", White, Reset)
		fmt.Printf("  %s--protocol-trace%s      Trace full protocol negotiation (3-way handshake, etc)\n", White, Reset)
		fmt.Println(Bold + Red + "\nTIMING & OUTPUT:" + Reset)
		fmt.Printf("  %s-T <0-5>%s        Set timing template\n", White, Reset)
		fmt.Printf("  %s--rate <pps>%s    Set max packets per second for discovery and scans\n", White, Reset)
		fmt.Printf("  %s-w, --workers <n>%s Parallel workers (default: auto, adapts on raw scans)\n", White, Reset)
		fmt.Printf("  %s--batch-size <n>%s  Jobs dispatched per batch (default: 1000)\n", White, Reset)
		fmt.Printf("  %s--conn-pool <n>%s   Max idle TCP connections per address (default: 64)\n", White, Reset)
		fmt.Printf("  %s-v%s              Enable verbose output\n", White, Reset)
		fmt.Printf("  %s--debug%s         Show low-level engine/eBPF diagnostics (interface detection, XDP hook lifecycle, timings)\n", White, Reset)
		fmt.Printf("  %s-j <file>%s       Export results to JSON file\n", White, Reset)
		fmt.Printf("  %s--sarif <file>%s  Export findings as SARIF 2.1.0\n", White, Reset)
		fmt.Printf("  %s--evidence <file>%s Write a verifiable evidence bundle of open ports (re-check later with `tcpcat replay`)\n", White, Reset)
		fmt.Printf("  %s--evidence-key <key>%s Sign the evidence bundle (Ed25519; create one with `tcpcat evidence keygen`)\n", White, Reset)
		fmt.Printf("  %s-oX <file>%s      Export results as XML\n", White, Reset)
		fmt.Printf("  %s-oH <file>%s      Export a self-contained HTML report (shareable; shows KEV/EPSS when enabled)\n", White, Reset)
		fmt.Printf("  %s-oG <file>%s      Export results in grepable format\n", White, Reset)
		fmt.Printf("  %s-oN <file>%s      Export results as a plain-text report\n", White, Reset)
		fmt.Printf("  %s--audit-log <file>%s Append an audit record in JSONL\n", White, Reset)
		fmt.Printf("  %s--baseline <file>%s Compare with a prior JSON report\n", White, Reset)
		fmt.Printf("  %s--config <file>%s  Load flag defaults from a file (key: value); CLI flags override it\n", White, Reset)
		fmt.Printf("  %s--changes <file>%s Write comparison results (requires --baseline)\n", White, Reset)
		fmt.Printf("  %s--notify-webhook <url>%s Alert a Discord/Slack/HTTP webhook on changes (requires --baseline)\n", White, Reset)
		fmt.Printf("  %s--profile safe-production%s Conservative authorized-production profile\n", White, Reset)
		fmt.Printf("  %s--profile ot%s   Gentle profile for fragile industrial/OT networks (PLC/RTU/ICS)\n", White, Reset)
		fmt.Printf("  %s--profile ai%s   Check the self-hosted AI stack: Ollama, Open WebUI, vLLM, LiteLLM, vector databases, MCP, A2A\n", White, Reset)
		fmt.Printf("  %s--update%s        Check the latest GitHub release and update this binary\n", White, Reset)
		fmt.Printf("  %s-k, --insecure%s  Allow insecure SSL/TLS connections\n", White, Reset)
		fmt.Printf("  %s--unsafe-no-limits%s Disable all concurrency limits (DANGEROUS)\n", White, Reset)
		fmt.Printf("  %s--adaptive-rate%s Adjust send rate from observed RTT/loss instead of a fixed --rate\n", White, Reset)
		fmt.Printf("  %s--max-retries <n>%s Resend a probe up to <n> times before marking filtered (default 2)\n", White, Reset)
		fmt.Printf("  %s--no-randomize%s  Dispatch probes in list order instead of a randomized permutation\n", White, Reset)
	}
	flag.Usage = shortHelp

	flag.Parse()
	if *helpAll {
		fullHelp()
		os.Exit(0)
	}
	warnDeprecated()

	if opts.Interface != "" {
		if _, err := net.InterfaceByName(opts.Interface); err != nil {
			return nil, fmt.Errorf("interface %q not found: %v", opts.Interface, err)
		}
	}

	if opts.Timing < 0 || opts.Timing > 5 {
		return nil, fmt.Errorf("timing must be between 0 and 5")
	}

	if opts.DiscoveryTimeout <= 0 {
		opts.DiscoveryTimeout = 250
	}

	if opts.MaxWorkers <= 0 {
		cpuBased := runtime.NumCPU() * 32
		if cpuBased > 1024 {
			cpuBased = 1024
		}
		if cpuBased < 100 {
			cpuBased = 100
		}
		opts.MaxWorkers = cpuBased
		opts.WorkersAuto = true
	}

	if opts.TTLJitter {
		opts.TTLMode = "random"
		if opts.Jitter == 0 {
			opts.Jitter = 0.4
		}
	}
	if opts.DecoyIPs == "auto" {
		opts.DecoyIPs = "1.1.1.1,8.8.8.8,9.9.9.9"
	}
	if err := validateOptions(opts); err != nil {
		return nil, err
	}

	// Every positional argument is a target ("tcpcat 10.0.0.1 10.0.0.2"), and
	// each may itself be a comma-separated list. Only the first one used to
	// be kept, the rest silently dropped -- so a scan (or a benchmark) of two
	// hosts quietly covered one.
	opts.Target = strings.Join(flag.Args(), ",")

	if !opts.Update && !opts.Web && !opts.ShowVersion && !opts.ShowLicense && opts.Target == "" && opts.InputFile == "" && opts.AWSTags == "" {
		flag.Usage()
		os.Exit(1)
	}

	if err := ValidateScanCompatibility(opts); err != nil {
		return nil, err
	}

	return opts, nil
}

// validateOptions checks the parsed options for out-of-range values and
// mutually exclusive combinations, and normalizes a couple of derived flags
// (DeepInspect turning on its sub-modes). Split out of ParseFlags so this
// logic can be unit-tested directly without touching global flag state.
func validateOptions(opts *Options) error {
	if opts.RateLimit < 0 {
		return fmt.Errorf("rate must not be negative")
	}
	if opts.TopPorts < 0 {
		return fmt.Errorf("top-ports must not be negative")
	}
	if opts.TopPorts > 0 && strings.TrimSpace(opts.Ports) != "" {
		return fmt.Errorf("ports and top-ports cannot be used together")
	}
	if opts.ChangesOutput != "" && opts.BaselineFile == "" {
		return fmt.Errorf("changes requires a baseline file")
	}
	if opts.NotifyWebhook != "" && opts.BaselineFile == "" {
		return fmt.Errorf("notify-webhook requires a baseline file")
	}
	if opts.FingerprintOut != "" && !opts.ServiceDetect {
		return fmt.Errorf("fingerprints-out requires -sV (service detection)")
	}
	if opts.EvidenceKey != "" && opts.EvidenceOutput == "" {
		return fmt.Errorf("evidence-key requires --evidence <file>")
	}
	if opts.Profile != "" && opts.Profile != "safe-production" && opts.Profile != "ot" && opts.Profile != "ai" {
		return fmt.Errorf("profile must be safe-production, ot or ai")
	}
	if opts.UdpPing < 0 || opts.UdpPing > 65535 {
		return fmt.Errorf("UDP ping port must be 0 or between 1 and 65535")
	}
	if opts.SourcePort < 0 || opts.SourcePort > 65535 {
		return fmt.Errorf("source port must be between 1 and 65535")
	}
	if opts.TTL < 0 || opts.TTL > 255 {
		return fmt.Errorf("TTL must be between 1 and 255")
	}
	if opts.Jitter < 0 || opts.Jitter > 1.0 {
		return fmt.Errorf("jitter must be between 0.0 and 1.0")
	}

	validEvasionModes := map[string]bool{
		"off": true, "light": true, "moderate": true, "aggressive": true, "stealthy": true,
	}
	if !validEvasionModes[opts.EvasionMode] {
		return fmt.Errorf("evasion mode must be: off, light, moderate, aggressive, or stealthy")
	}

	validTTLModes := map[string]bool{
		"fixed": true, "random": true, "probe": true,
	}
	if !validTTLModes[opts.TTLMode] {
		return fmt.Errorf("ttl-mode must be: fixed, random, or probe")
	}

	validSourcePortModes := map[string]bool{
		"fixed": true, "random": true,
	}
	if !validSourcePortModes[opts.SourcePortMode] {
		return fmt.Errorf("source-port-mode must be: fixed or random")
	}

	if opts.ProbeTTL < 1 || opts.ProbeTTL > 255 {
		return fmt.Errorf("probe-ttl must be between 1 and 255")
	}
	if opts.WindowSize < 0 || opts.WindowSize > 65535 {
		return fmt.Errorf("window-size must be between 0 (auto) and 65535")
	}
	if opts.OSIVerbosity < 1 || opts.OSIVerbosity > 7 {
		return fmt.Errorf("osi-verbosity must be between 1 (minimal) and 7 (full dissection)")
	}

	if opts.DeepInspect {
		opts.HexDump = true
		opts.TimingAnalysis = true
		opts.ProtocolTracing = true
		if opts.Verbose {
			fmt.Printf("%s[*] Deep Inspection Mode: Enabled surgical packet analysis%s\n", Gray, Reset)
			fmt.Printf("    OSI Verbosity: %d (1=minimal, 7=maximum)%s\n", opts.OSIVerbosity, Reset)
		}
	}

	scanTypes := 0
	for _, enabled := range []bool{
		opts.SynScan, opts.ConnectScan, opts.AckScan, opts.WindowScan,
		opts.NullScan, opts.FinScan, opts.XmasScan, opts.UdpScan,
	} {
		if enabled {
			scanTypes++
		}
	}
	if scanTypes > 1 {
		return fmt.Errorf("scan types are mutually exclusive")
	}

	return nil
}

// OTDefaultPorts are the well-known TCP ports of industrial / OT protocols,
// used as the default port set for --profile ot when the operator gives no
// -p / --top-ports. Each is a control-plane protocol whose device is often
// a PLC or field controller that must not be stressed.
var OTDefaultPorts = "102,502,789,1089,1091,1911,1962,2222,2404,2455,4840,4911,9600,20000,20547,34962,34964,44818,47808"

// AIDefaultPorts are where the self-hosted AI stack listens by default, used
// for --profile ai when the operator gives no -p / --top-ports: web ports
// (a reverse proxy in front), LM Studio (1234), Open WebUI (3000 as its
// Docker guide maps it, 8080), LiteLLM (4000), Gradio apps (7860), vLLM,
// Chroma and the MCP Python SDK (8000), llama.cpp and Weaviate (8080),
// ComfyUI (8188), Jupyter (8888), Qdrant (6333), Milvus (19530, and 9091
// for its management API) and Ollama (11434).
var AIDefaultPorts = "80,443,1234,3000,4000,6333,7860,8000,8080,8188,8443,8888,9091,11434,19530"

func ApplyProfile(opts *Options) {
	switch opts.Profile {
	case "ai":
		// Not a gentler or faster scan: the same scan, with service
		// detection on (that is what asks the AI services who they are) and
		// their usual ports when none were named.
		opts.ServiceDetect = true
		if strings.TrimSpace(opts.Ports) == "" && opts.TopPorts == 0 {
			opts.Ports = AIDefaultPorts
		}

	case "safe-production":
		opts.Timing = 2
		opts.RateLimit = 300
		opts.UnsafeNoLimits = false
		opts.EvasionMode = "off"
		opts.Jitter = 0
		opts.TTLJitter = false
		opts.Fragment = false
		opts.DecoyIPs = ""
		opts.SmartBypass = false
		opts.ServiceDetect = true
		opts.WorkersAuto = false // a fixed worker count, no adaptive window

	case "ot":
		// Industrial control gear (PLCs, RTUs, field controllers) can fault
		// on ordinary scanning: a half-open SYN can wedge a small TCP stack,
		// parallelism and high rates overrun tiny connection tables, and a
		// malformed/fragmented/decoy packet is exactly the kind of input
		// that trips fragile firmware. This profile is deliberately gentle,
		// not stealthy: full TCP connect() with a clean close, one target at
		// a time, a handful of probes per second, and nothing crafted.
		opts.ConnectScan = true
		opts.SynScan = false
		opts.UdpScan = false
		opts.AckScan = false
		opts.WindowScan = false
		opts.NullScan = false
		opts.FinScan = false
		opts.XmasScan = false
		opts.UseXDP = false
		opts.MaxWorkers = 1
		opts.WorkersAuto = false
		opts.BatchSize = 1
		opts.Timing = 1
		opts.RateLimit = 5
		opts.MaxRetries = 1
		opts.UnsafeNoLimits = false
		opts.EvasionMode = "off"
		opts.Jitter = 0
		opts.TTLJitter = false
		opts.Fragment = false
		opts.DecoyIPs = ""
		opts.SmartBypass = false
		opts.DeepInspect = false
		opts.ServiceDetect = true
		// Only steer the port set when the operator named none, so an
		// explicit -p / --top-ports still wins.
		if strings.TrimSpace(opts.Ports) == "" && opts.TopPorts == 0 {
			opts.Ports = OTDefaultPorts
		}
	}
}

func ValidateScanCompatibility(opts *Options) error {

	if opts.ConnectScan {

		incompatible := []string{}
		if opts.Fragment {
			incompatible = append(incompatible, "fragment")
		}
		if opts.TTLJitter {
			incompatible = append(incompatible, "ttl-jitter")
		}
		if opts.SmartBypass {
			incompatible = append(incompatible, "smart-bypass/spoof-agent")
		}
		if opts.DecoyIPs != "" {
			incompatible = append(incompatible, "decoy")
		}

		if len(incompatible) > 0 {
			fmt.Printf("%s[!] WARNING: TCP Connect scan (-sT) with incompatible options: %s%s\n",
				Red, strings.Join(incompatible, ", "), Reset)
			fmt.Printf("%s    These options require raw packet scans (-sS, -sA, etc.) to have effect.%s\n", Red, Reset)
		}
	}

	if opts.EvasionMode != "off" && opts.ConnectScan {
		fmt.Printf("%s[!] WARNING: Evasion mode with TCP Connect (-sT) has limited effect.%s\n", Red, Reset)
		fmt.Printf("%s    Consider using raw packet scans (-sS) for better evasion.%s\n", Red, Reset)
	}

	if opts.SmartBypass && opts.ConnectScan {
		fmt.Printf("%s[*] INFO: Smart bypass mode is bypassed for TCP Connect scans.%s\n", Gray, Reset)
		opts.SmartBypass = false
	}

	if opts.Fragment && opts.UdpScan {
		fmt.Printf("%s[*] INFO: UDP fragmentation enabled (requires UDP-capable network stack).%s\n", Gray, Reset)
	}

	return nil
}

// shortHelp is what `tcpcat` and `tcpcat -h` print: the options that answer
// the tool's purpose, in its order (see, decide, prove). --help-all prints
// every option.
func shortHelp() {
	fmt.Println(Banner)
	opt := func(name, desc string) { fmt.Printf("  %s%-20s%s %s\n", White, name, Reset, desc) }
	cmd := func(name, desc string) { fmt.Printf("  %s%-50s%s %s\n", White, name, Reset, desc) }
	fmt.Printf("%sUsage:%s tcpcat <targets> [options]   (hosts, IPs, CIDRs; -iL <file> for a list)\n", Bold, Reset)
	fmt.Println(Bold + Red + "\nSEE: what is reachable" + Reset)
	opt("-p <ports>", "Ports: 22,80,443 | 1-1024 | - (all 65,535)")
	opt("--top-ports <n>", "The n most useful ports (default without -p: 100)")
	opt("-sS | -sT | -sU", "SYN scan (needs root) | connect scan | UDP scan")
	opt("-sV", "Service and version detection, with known CVEs")
	opt("-O", "Operating-system detection")
	opt("--exploit-intel", "Rank CVEs by real-world exploitation (CISA KEV + EPSS)")
	opt("--ai", "tcpcat's AI: what to fix, why and how (--ai-lang en|fr|…)")
	opt("--ai-deep", "The AI takes its time: verifies, profiles the machine, plans the fixes")
	opt("--ai-vint=false", "Don't ask Vint (tcpcat vint) about the ports the dictionary does not know")
	opt("--profile ai", "The self-hosted AI stack: Ollama, vLLM, vector databases, MCP")
	opt("-Pn", "Skip host discovery: treat every host as up")
	opt("--rate <pps>", "Max packets per second (default 1000)")
	fmt.Println(Bold + Red + "\nDECIDE: what should be reachable" + Reset)
	cmd("tcpcat policy check <rules.yaml> --from internet", "check exposure rules (exit 1 on a gap)")
	cmd("tcpcat ai policy <scan.json>", "draft those rules from a scan")
	cmd("tcpcat inventory | tcpcat explain", "who listens behind each port")
	opt("--scope-file <file>", "Refuse to scan anything outside an authorized scope")
	fmt.Println(Bold + Red + "\nPROVE: that it is fixed, and stays fixed" + Reset)
	opt("--evidence <file>", "Signed record of every open port (re-check: tcpcat replay)")
	opt("--baseline <file>", "Compare with the previous run (alert: --notify-webhook <url>)")
	fmt.Println(Bold + Red + "\nOUTPUT" + Reset)
	opt("-j <file>", "JSON report")
	opt("--sarif <file>", "SARIF 2.1.0, for CI and code scanning")
	opt("-oH <file>", "HTML report to share")
	opt("-v", "Verbose")
	fmt.Printf("\n  %stcpcat --help-all%s  every option (timing, eBPF engine, WASM scripts, OT, UDP...)\n", Bold, Reset)
	fmt.Printf("  %stcpcat ai --help%s   tcpcat's AI. Docs: https://github.com/NycolazSec/tcpcat\n", Bold, Reset)
	fmt.Printf("  %stcpcat mcp -h%s      tcpcat as an MCP server, for Claude, Cursor and other AI assistants\n", Bold, Reset)
	fmt.Printf("  %stcpcat vint%s        Vint, tcpcat's own assistant: ask it network and security questions (separate install)\n", Bold, Reset)
}

// deprecatedFlags will be removed in tcpcat 2.0 (see docs/IDS_VISIBILITY.md).
var deprecatedFlags = []string{
	"evasion", "jitter", "ttl-jitter", "ttl-mode", "probe-ttl", "window-size", "source-port-mode",
	"frag", "fragment", "decoy", "smart-bypass", "spoof-agent", "relay-server", "sI",
	"deep-inspect", "osi-verbosity", "hex-dump", "timing-analysis", "payload-analysis", "protocol-trace",
}

// warnDeprecated names the deprecated options this run uses.
func warnDeprecated() {
	deprecated := map[string]bool{}
	for _, f := range deprecatedFlags {
		deprecated[f] = true
	}
	var used []string
	flag.Visit(func(f *flag.Flag) {
		if !deprecated[f.Name] {
			return
		}
		if len(f.Name) <= 2 {
			used = append(used, "-"+f.Name)
		} else {
			used = append(used, "--"+f.Name)
		}
	})
	if len(used) > 0 {
		fmt.Printf("%s[!] Deprecated, removed in tcpcat 2.0: %s. tcpcat checks what your own servers expose; see docs/IDS_VISIBILITY.md.%s\n",
			Yellow, strings.Join(used, ", "), Reset)
	}
}
