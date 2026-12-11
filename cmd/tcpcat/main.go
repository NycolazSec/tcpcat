package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NycolazSec/tcpcat/config"
	"github.com/NycolazSec/tcpcat/internal/ai"
	"github.com/NycolazSec/tcpcat/internal/compare"
	"github.com/NycolazSec/tcpcat/internal/discovery"
	"github.com/NycolazSec/tcpcat/internal/dualstack"
	"github.com/NycolazSec/tcpcat/internal/netiface"
	"github.com/NycolazSec/tcpcat/internal/notify"
	"github.com/NycolazSec/tcpcat/internal/output"
	"github.com/NycolazSec/tcpcat/internal/ports"
	"github.com/NycolazSec/tcpcat/internal/scan"
	"github.com/NycolazSec/tcpcat/internal/service"
	"github.com/NycolazSec/tcpcat/internal/target"
	"github.com/NycolazSec/tcpcat/internal/update"
	"github.com/NycolazSec/tcpcat/internal/vuln"
	"github.com/NycolazSec/tcpcat/internal/web"
)

// Injected at build time by GoReleaser's ldflags (-X main.version=...).
// The defaults are what a plain `go build` or `go install` produces.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// maxCVEShown caps how many CVEs the console prints per port. A host running an
// old OpenSSH can match 60+ CVEs; dumping all of them buries the rest of the
// scan. The full list is always kept in the JSON/SARIF report (-j / --sarif).
const maxCVEShown = 8

// condenseList shortens a "label: a, b, c, d, ..." finding for the console so a
// long enumerated list (e.g. every weak cipher a server offers) doesn't wrap
// across several lines and drown out the rest of the output. It emits as many
// items as fit in budget characters, then "(+N more)". Because item names vary
// a lot in length (a 3-char cipher vs a 30-char MAC), a character budget keeps
// the printed line a consistent width where a fixed item count could not. The
// full, unabbreviated finding is unaffected in the JSON and XML reports, which
// read the strings directly.
func condenseList(s string, budget int) string {
	i := strings.Index(s, ": ")
	if i < 0 {
		return s
	}
	head, rest := s[:i+2], s[i+2:]
	items := strings.Split(rest, ", ")
	shown, width := 0, 0
	for shown < len(items) {
		w := len(items[shown])
		if shown > 0 {
			w += 2 // ", "
		}
		if shown > 0 && width+w > budget {
			break
		}
		width += w
		shown++
	}
	if shown >= len(items) {
		return s
	}
	return fmt.Sprintf("%s%s (+%d more)", head, strings.Join(items[:shown], ", "), len(items)-shown)
}

func main() {
	service.ClientVersion = version
	// Audit subcommands have their own flags and run before the scanner's
	// flag parsing, which would otherwise read "policy" as a target name.
	if len(os.Args) > 1 {
		if run, ok := subcommands[os.Args[1]]; ok {
			// Subcommands print a report, not the banner: it is the scanner's
			// greeting, and repeated before every report it is noise.
			os.Exit(run(os.Args[2:]))
		}
	}

	opts, err := config.ParseFlags()
	if err != nil {
		fmt.Printf("%s[!] Configuration error: %v%s\n", config.Red, err, config.Reset)
		os.Exit(1)
	}
	config.ApplyProfile(opts)

	// A panic anywhere in main()'s own call stack must not skip the
	// deferred scan.ShutdownXDPEngine() below: on --ebpf, that hook stays
	// attached and keeps redirecting matching traffic on the interface
	// until something detaches it, which an unrecovered panic (defers
	// never run past it) would leave to happen only on next reboot or a
	// manual `ip link set <iface> xdp off`. This only covers panics in
	// main's own goroutine; per-job worker panics are recovered in
	// engine.go instead, where they actually occur.
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("%s[!] Fatal error: %v%s\n", config.Red, r, config.Reset)
			if opts.UseXDP && runtime.GOOS == "linux" {
				scan.ShutdownXDPEngine()
			}
			os.Exit(1)
		}
	}()

	if opts.ShowVersion {
		fmt.Printf("tcpcat %s (commit %s, built %s)\n", version, commit, date)
		fmt.Println(licenseShort)
		return
	}
	if opts.ShowLicense {
		fmt.Print(licenseNotice)
		return
	}

	bannerIface := opts.Interface
	if bannerIface == "" {
		if name, err := netiface.DefaultInterfaceName(); err == nil {
			bannerIface = name
		}
	}
	fmt.Println(config.RenderBanner(bannerIface))

	if opts.Profile == "safe-production" {
		fmt.Printf("%s[*] Profile: safe-production active -- rate capped at %d pps, timing T%d, evasion/fragmentation/decoys disabled, -sV forced on.%s\n",
			config.Gray, opts.RateLimit, opts.Timing, config.Reset)
	}

	if opts.Profile == "ai" {
		fmt.Printf("%s[*] Profile: ai active -- -sV on; every port that answers HTTP is asked whether it is Ollama, Open WebUI, ComfyUI, vLLM, llama.cpp, an OpenAI-compatible API, LiteLLM, a vector database (Qdrant, Chroma, Weaviate, Milvus), an MCP server or an A2A agent.%s\n",
			config.Gray, config.Reset)
	}

	if opts.Profile == "ot" {
		fmt.Printf("%s[*] Profile: ot (industrial) active -- TCP connect only, 1 worker, %d pps, no evasion/fragmentation/decoys. Gentle on fragile PLC/RTU stacks.%s\n",
			config.Gray, opts.RateLimit, config.Reset)
	}

	if opts.Update {
		if err := update.Run(os.Args[0], "NycolazSec", "tcpcat"); err != nil {
			fmt.Printf("%s[!] Update failed: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		return
	}

	if opts.Web {
		if err := web.Run(opts.WebAddr); err != nil {
			fmt.Printf("%s[!] Web server error: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		return
	}

	if opts.UseXDP && runtime.GOOS != "linux" {
		fmt.Printf("%s[!] Error: The --ebpf option is only supported on Linux.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] On this OS, please use a different scan type like -sT (TCP Connect) or remove the --ebpf flag.%s\n", config.Gray, config.Reset)
		os.Exit(1)
	}

	isRawScan := opts.SynScan || opts.AckScan || opts.WindowScan || opts.NullScan || opts.FinScan || opts.XmasScan
	if isRawScan && runtime.GOOS == "linux" && !opts.UseXDP {
		fmt.Printf("%s[!] Warning: Raw packet scans (-sS, -sA, etc.) on Linux without --ebpf can be unreliable due to kernel interference.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] Tip: For best results, add --ebpf to use the high-performance XDP engine.%s\n", config.Gray, config.Reset)
	}

	if opts.UseXDP && runtime.GOOS == "linux" {
		ifaceDesc := "the auto-detected network interface"
		if opts.Interface != "" {
			ifaceDesc = fmt.Sprintf("interface '%s'", opts.Interface)
		}
		fmt.Printf("%s[!] Warning: --ebpf attaches an XDP hook (native driver mode where the NIC supports it, generic/SKB otherwise) to %s. That may be the SAME interface carrying your own SSH/management connection.%s\n", config.Red, ifaceDesc, config.Reset)
		fmt.Printf("%s[*] Tip: a large or fast scan can saturate that interface's own RX path -- including the session you're connected through. Test from console/out-of-band access first, or start with a conservative --rate, before scanning at scale from a remote box you administer over the same link.%s\n", config.Gray, config.Reset)
	}

	// OS fingerprinting reads the target's stack characteristics off a raw
	// SYN/ACK, so it needs a scan type that actually sees one: the AF_XDP
	// engine, or a raw-socket SYN scan. -sT/-sU and friends go through the
	// kernel socket API and never see the reply, so -O there has nothing to
	// read -- say so rather than reporting no OS and letting it look like
	// the target simply couldn't be identified.
	if opts.OsDetect && !opts.SynScan && (!opts.UseXDP || runtime.GOOS != "linux") {
		fmt.Printf("%s[!] Warning: -O needs a raw SYN/ACK to read; this scan type never sees one, so no OS will be reported.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] Tip: use -sS (or --ebpf on Linux), as root, for OS fingerprinting.%s\n", config.Gray, config.Reset)
	}

	// --mptcp puts MP_CAPABLE in the SYN, so it only does anything on a scan
	// that actually crafts the SYN: -sS or --ebpf. A connect scan (-sT) goes
	// through the kernel stack and can neither add the option nor read the
	// reply's, so warn rather than silently do nothing.
	if opts.MPTCP && !opts.SynScan && (!opts.UseXDP || runtime.GOOS != "linux") {
		fmt.Printf("%s[!] Warning: --mptcp needs a raw SYN scan to craft the option; this scan type can't, so no MPTCP will be reported.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] Tip: use -sS (or --ebpf on Linux), as root, for MPTCP detection.%s\n", config.Gray, config.Reset)
	}

	if opts.VulnersAPIKey != "" && !opts.ServiceDetect {
		fmt.Printf("%s[!] Warning: --vulners-apikey was provided without -sV. CVE lookup requires service detection.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] Tip: Add -sV to your command to enable service detection and CVE lookup.%s\n", config.Gray, config.Reset)
	}

	if opts.DecoyIPs != "" {

		isSpoofableScan := opts.SynScan || opts.AckScan || opts.WindowScan || opts.NullScan || opts.FinScan || opts.XmasScan || opts.UdpScan || opts.ZombieHost != ""
		if isSpoofableScan {
			fmt.Printf("%s[*] Decoy scan enabled. Target will also see packets from: %s%s\n", config.Gray, opts.DecoyIPs, config.Reset)
		} else {
			fmt.Printf("%s[!] Warning: Decoy scanning is only effective with raw packet scan types (e.g., -sS, -sU, -sA) and will be ignored for TCP Connect scans (-sT).%s\n", config.Red, config.Reset)
		}
	}

	if opts.RelayServer != "" {
		fmt.Printf("%s[*] Relay server enabled: %s%s\n", config.Gray, opts.RelayServer, config.Reset)
		fmt.Printf("%s[!] Warning: When using --relay-server, tcpcat sends encapsulated packets to the relay.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[!] Warning: Direct responses from the target will not be received. Scan results may be unreliable or show as FILTERED.%s\n", config.Red, config.Reset)
		fmt.Printf("%s[*] Tip: This mode is primarily for bypassing local uRPF filters on outgoing traffic.%s\n", config.Gray, config.Reset)
	}

	var rawTargets []string

	rawTargets = append(rawTargets, target.SplitList(opts.Target)...)

	if opts.InputFile != "" {
		fileTargets, err := target.LoadFromFile(opts.InputFile)
		if err != nil {
			fmt.Printf("%s[!] Input File Error: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		rawTargets = append(rawTargets, fileTargets...)
	}

	if opts.AWSTags != "" {
		fmt.Printf("%s[*] Loading targets from AWS EC2 tags...%s\n", config.White, config.Reset)
		awsTargets, err := target.LoadFromAWSTags(opts.AWSRegion, opts.AWSTags)
		if err != nil {
			fmt.Printf("%s[!] AWS Target Error: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		rawTargets = append(rawTargets, awsTargets...)
	}

	if len(rawTargets) == 0 {
		fmt.Printf("%s[!] Error: No target specified.%s\n", config.Red, config.Reset)
		flag.Usage()
		os.Exit(1)
	}

	targetIPs, targetNames, err := target.ParseTargetsWithNames(rawTargets)
	if err != nil {
		fmt.Printf("%s[!] Target Error: %v%s\n", config.Red, err, config.Reset)
		os.Exit(1)
	}
	if opts.ScopeFile != "" {
		targetIPs, err = target.FilterByScope(targetIPs, opts.ScopeFile)
		if err != nil {
			fmt.Printf("%s[!] Scope Error: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		if len(targetIPs) == 0 {
			fmt.Printf("%s[!] Scope Error: no resolved targets are authorized by %s.%s\n", config.Red, opts.ScopeFile, config.Reset)
			os.Exit(1)
		}
	}

	if opts.ExcludeHost != "" {
		excluded, failed := target.ExpandExclusions(strings.Split(opts.ExcludeHost, ","))
		// An entry that resolves to nothing excludes nothing, and staying
		// quiet about it would leave the operator believing a host is off
		// limits while it gets scanned anyway.
		for _, entry := range failed {
			fmt.Printf("%s[!] Exclusion Warning: could not resolve %q -- it excludes nothing.%s\n", config.Red, entry, config.Reset)
		}

		before := len(targetIPs)
		targetIPs = target.FilterExcluded(targetIPs, excluded)
		if removed := before - len(targetIPs); removed > 0 {
			fmt.Printf("%s[*] Excluded %d target(s) via --exclude.%s\n", config.White, removed, config.Reset)
		}
		if len(targetIPs) == 0 {
			fmt.Printf("%s[!] Exclusion Error: every resolved target was excluded.%s\n", config.Red, config.Reset)
			os.Exit(1)
		}
	}

	displayTarget := opts.Target
	if displayTarget == "" {
		displayTarget = opts.InputFile
	}
	if displayTarget == "" && opts.AWSTags != "" {
		displayTarget = fmt.Sprintf("AWS Tags in %s", opts.AWSRegion)
	}

	fmt.Printf("%s[*] Target loaded: %s%s (%d IP(s) resolved)%s\n",
		config.Bold, config.Red, displayTarget, len(targetIPs), config.Reset)

	if opts.Traceroute {
		// Probe the first port the user actually asked for, falling back to
		// 80 -- the old call hard-coded 80 and ignored -p entirely, so
		// `--traceroute -p 443` traced port 80 while claiming otherwise.
		traceroutePort := 80
		if tports, err := ports.ParsePorts(opts.Ports, opts.TopPorts); err == nil && len(tports) > 0 {
			traceroutePort = tports[0]
		}
		maxHops := opts.MaxHops
		if maxHops <= 0 {
			maxHops = 30
		}

		fmt.Printf("%s[*] Executing TCP Traceroute to %s:%d (max %d hops)...%s\n", config.Red, targetIPs[0], traceroutePort, maxHops, config.Reset)
		fmt.Printf("%s%-4s %-25s %-30s %-10s%s\n", config.Bold, "Hop", "IP Address", "Hostname", "Latency", config.Reset)
		fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)

		hops := discovery.RunTraceroute(targetIPs[0], traceroutePort, maxHops, 2*time.Second)
		for _, h := range hops {
			ipDisp := h.IP
			if ipDisp == "*" {
				fmt.Printf("%s%-4d %-25s %-30s %-10s%s\n", config.Red, h.Hop, "*", "*", "Timeout", config.Reset)
			} else {
				fmt.Printf("%s%-4d %s%-25s%s %-30s %s%.2f ms%s\n",
					config.Gray, h.Hop, config.White, ipDisp, config.Reset, h.Hostname, config.Bold, h.LatencyMs, config.Reset)
			}
		}
		os.Exit(0)
	}

	discoveryStart := time.Now()
	var activeTargets []string
	if opts.SkipDiscovery {
		activeTargets = targetIPs
		fmt.Printf("%s[*] Host discovery skipped (-Pn). All %d target(s) will be scanned.%s\n", config.Red, len(targetIPs), config.Reset)
	} else {
		// Host discovery always uses the ARP + ping path below, including
		// under --ebpf: the AF_XDP engine is only brought up later (just
		// before the port scan, see InitXDPEngine), so it isn't available
		// here. The eBPF speedup is in the port scan, not discovery, which
		// is a quick one-time step. scan.DiscoverHostsXDP remains a library
		// function for a future wiring (see internal/scan/xdp_asm.go).
		fmt.Printf("%s[*] Running Host Discovery...%s\n", config.White, config.Reset)

		discoveryTimeout := time.Duration(opts.DiscoveryTimeout) * time.Millisecond
		var wg sync.WaitGroup
		var mu sync.Mutex

		// Targets inside the local interface's own subnet get resolved by a
		// native ARP sweep first: ARP never crosses a router, doesn't shell
		// out to ping(1), and is authoritative for local-segment liveness --
		// a host that doesn't answer ARP can't be reached by a follow-up
		// ICMP/TCP probe either, since the kernel has no way to address a
		// frame at it. That settles most of a LAN /24 in milliseconds
		// instead of paying every unresponsive host's full discovery
		// timeout. Only IPs it can't (or didn't) resolve fall through to
		// the pre-existing ping-based pool below.
		pendingIPs := targetIPs
		if _, localSubnet, err := netiface.Lookup(bannerIface); err == nil && localSubnet != nil {
			var arpEligible []string
			var rest []string
			for _, ip := range targetIPs {
				if parsed := net.ParseIP(ip); parsed != nil && localSubnet.Contains(parsed) {
					arpEligible = append(arpEligible, ip)
				} else {
					rest = append(rest, ip)
				}
			}

			arpTimeout := 30 * time.Millisecond
			if discoveryTimeout < arpTimeout {
				arpTimeout = discoveryTimeout
			}
			arpResults, arpErr := discovery.ARPScan(arpEligible, bannerIface, arpTimeout)
			if arpErr != nil {
				// No CAP_NET_RAW, not Linux, or some other reason the raw
				// socket couldn't be used: fall back to ping for these too
				// rather than silently reporting them all down.
				rest = append(rest, arpEligible...)
			} else {
				for _, ip := range arpEligible {
					if arpResults[ip] {
						activeTargets = append(activeTargets, ip)
						fmt.Printf("    ├─ %s[UP]%s %s\n", config.White, config.Reset, ip)
					} else if opts.Verbose {
						fmt.Printf("    ├─ %s[DOWN]%s %s\n", config.Red, config.Reset, ip)
					}
				}
			}
			pendingIPs = rest
		}

		if opts.UnsafeNoLimits {
			fmt.Printf("%s[!] Running host discovery with unlimited concurrency (--unsafe-no-limits). This may crash your system.%s\n", config.Red, config.Reset)
			for _, ip := range pendingIPs {
				wg.Add(1)
				go func(ip string) {
					defer wg.Done()
					if discovery.DiscoverHost(ip, opts.UdpPing, discoveryTimeout) {
						mu.Lock()
						activeTargets = append(activeTargets, ip)
						mu.Unlock()
						fmt.Printf("    ├─ %s[UP]%s %s\n", config.White, config.Reset, ip)
					} else if opts.Verbose {
						fmt.Printf("    ├─ %s[DOWN]%s %s\n", config.Red, config.Reset, ip)
					}
				}(ip)
			}
		} else {
			sem := make(chan struct{}, opts.MaxWorkers)

			var limiter *time.Ticker
			if opts.RateLimit > 0 {
				limiter = time.NewTicker(time.Second / time.Duration(opts.RateLimit))
				defer limiter.Stop()
			}

			for _, ip := range pendingIPs {
				if limiter != nil {
					<-limiter.C
				}
				wg.Add(1)
				sem <- struct{}{}

				go func(ip string) {
					defer wg.Done()
					defer func() { <-sem }()

					if discovery.DiscoverHost(ip, opts.UdpPing, discoveryTimeout) {
						mu.Lock()
						activeTargets = append(activeTargets, ip)
						mu.Unlock()
						fmt.Printf("    ├─ %s[UP]%s %s\n", config.White, config.Reset, ip)
					} else if opts.Verbose {
						fmt.Printf("    ├─ %s[DOWN]%s %s\n", config.Red, config.Reset, ip)
					}
				}(ip)
			}
		}

		wg.Wait()

		if len(activeTargets) == 0 {
			fmt.Printf("%s[!] No active hosts found. Use -Pn to skip host discovery.%s\n", config.Red, config.Reset)
			os.Exit(0)
		}
	}

	if opts.Debug {
		fmt.Printf("%s[i] Host discovery phase: %v%s\n", config.Gray, time.Since(discoveryStart), config.Reset)
	}

	if opts.PingScan {
		fmt.Printf("%s[✓] Host discovery complete. %d/%d host(s) up.%s\n",
			config.White, len(activeTargets), len(targetIPs), config.Reset)
		os.Exit(0)
	}

	targetedPorts, err := ports.ParsePorts(opts.Ports, opts.TopPorts)
	if err != nil {
		fmt.Printf("%s[!] Port Parsing Error: %v%s\n", config.Red, err, config.Reset)
		os.Exit(1)
	}

	fmt.Printf("%s[*] Ports loaded: %d port(s) targeted%s\n", config.White, len(targetedPorts), config.Reset)
	fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Printf("\n%s[!] Scan interrupted by user.%s\n", config.Red, config.Reset)
		if opts.UseXDP && runtime.GOOS == "linux" {
			scan.ShutdownXDPEngine()
		}
		os.Exit(1)
	}()

	if opts.UseXDP {
		if opts.Debug {
			fmt.Printf("%s[*] Booting experimental AF_XDP Engine...%s\n", config.Red, config.Reset)
		}

		xdpInitStart := time.Now()
		xsk, err := scan.InitXDPEngine(opts.Interface, opts)
		if err != nil {
			fmt.Printf("%s[!] Fatal XDP Error: %v%s\n", config.Red, err, config.Reset)
			os.Exit(1)
		}
		if opts.Debug {
			fmt.Printf("%s[i] XDP engine init phase: %v%s\n", config.Gray, time.Since(xdpInitStart), config.Reset)
		}

		if scan.UseRawInsteadOfCopyModeXDP(opts, scan.XDPCopyMode()) {
			// Copy mode: AF_XDP has nothing to win here and sends from one
			// thread; the raw-socket engine sends from every core.
			scan.ShutdownXDPEngine()
			scan.FallBackToRawEngine(opts)
			iface := opts.Interface
			if iface == "" {
				iface = "this interface"
			}
			fmt.Printf("%s[i] AF_XDP can only run in copy mode on %s (its driver has no zero-copy support). There it is slower than the raw-socket engine, so this scan uses the raw-socket engine. Pass --ebpf-copy to keep AF_XDP.%s\n", config.Gray, iface, config.Reset)
		} else {
			scan.GlobalXsk = xsk
			defer scan.ShutdownXDPEngine()
		}
	}

	t0 := time.Now()
	engine := scan.NewEngine(opts)
	if engine == nil {
		fmt.Printf("%s[!] Failed to initialize scan engine. Exiting.%s\n", config.Red, config.Reset)
		os.Exit(1)
	}

	scan.ApplyEvasionOptions(engine, opts)

	if opts.EvasionMode != "off" {
		fmt.Printf("%s[*] Evasion Mode: %s (Jitter: %.1f%%, Fragmentation: %v)%s\n",
			config.Red, opts.EvasionMode, opts.Jitter*100, opts.Fragment, config.Reset)
	}

	results := engine.Execute(activeTargets, targetedPorts)

	// --dual-stack: scan the IPv6 address published for each IPv4 target on
	// the same ports. Its results join the main list so -sV / vulnerability
	// lookup / exports cover them; the IPv4-vs-IPv6 comparison runs after
	// service detection (which rewrites each result's findings).
	var dualPairs []dualstack.Pair
	if opts.DualStack {
		dualPairs, results = runDualStackScan(opts, activeTargets, targetNames, targetedPorts, results)
	}

	if opts.DeepInspect || opts.ProtocolTracing || opts.TimingAnalysis || opts.PayloadAnalysis {
		fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
		fmt.Printf("%s[*] Running Deep Packet Inspection...%s\n", config.Red, config.Reset)
		osiV := opts.OSIVerbosity
		if osiV == 0 {
			osiV = 4
		}
		for _, r := range results {
			if r.State == scan.StateOpen {
				scan.RunDeepInspect(r.IP, r.Port, osiV, opts.HexDump, opts.ProtocolTracing, opts.TimingAnalysis, opts.PayloadAnalysis)
			}
		}
	}

	var reusedCerts []service.CertReuseGroup
	if opts.ServiceDetect {
		fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
		fmt.Printf("%s[*] Running Service & Version Detection...%s\n", config.Red, config.Reset)
		for i := range results {
			if results[i].State == scan.StateOpen {
				svc := service.DetectService(results[i].IP, results[i].Port, 2*time.Second, opts.InsecureTLS, targetNames[results[i].IP], opts.JARM, opts.OTProbe)
				results[i].Service = svc.Name
				results[i].Banner = svc.Banner
				results[i].Version = svc.Version

				bannerDisp := ""
				if svc.Banner != "" {
					bannerDisp = fmt.Sprintf(" | banner=[%s]", svc.Banner)
				}
				osDisp := ""
				if svc.OS != "" && svc.OS != "unknown" {
					osDisp = fmt.Sprintf(" (OS: %s)", svc.OS)
				}
				// Don't clobber a real -O TCP-fingerprint guess (already on
				// results[i].OS from the scan itself) with an empty/unknown
				// banner-derived one -- -sV's banner parsing frequently has
				// no OS opinion at all, and used to silently erase -O's
				// result whenever both ran together (exactly opts.OsDetect
				// && opts.ServiceDetect, which --profile safe-production
				// forces on unconditionally).
				if svc.OS != "" && svc.OS != "unknown" {
					results[i].OS = svc.OS
				}
				results[i].TLS = svc.TLS
				results[i].JARM = svc.JARM
				results[i].HTTPPosture = svc.HTTPPosture
				results[i].SSHPosture = svc.SSHPosture
				results[i].Findings = svc.Findings
				fmt.Printf("%s[v] %s:%-5d ─ SERVICE: %s%s %s%s%s%s\n",
					config.Bold, results[i].IP, results[i].Port, config.Bold, svc.Name, svc.Version, osDisp, config.Reset, bannerDisp)

				for _, finding := range svc.Findings {
					fmt.Printf("    %s[!] %s%s\n", config.Red, condenseList(finding, 56), config.Reset)
				}

				if svc.TLS != nil {
					fmt.Printf("    %s[tls] %s | %s%s\n", config.Gray, svc.TLS.Version, svc.TLS.CipherSuite, config.Reset)
					if svc.TLS.PQCGroup != "" {
						pqcStatus := "not post-quantum"
						if svc.TLS.PQCReady {
							pqcStatus = "post-quantum ready"
						}
						fmt.Printf("    %s[tls] key exchange: %s (%s)%s\n", config.Gray, svc.TLS.PQCGroup, pqcStatus, config.Reset)
					}
					if svc.TLS.CertSubject != "" {
						fmt.Printf("    %s[tls] cert: %s (issuer: %s, expires %s)%s\n",
							config.Gray, svc.TLS.CertSubject, svc.TLS.CertIssuer, svc.TLS.CertExpiresAt, config.Reset)
					}
					if len(svc.TLS.SupportedVersions) > 0 {
						fmt.Printf("    %s[tls] accepted versions: %s%s\n", config.Gray, strings.Join(svc.TLS.SupportedVersions, ", "), config.Reset)
					}
					for _, warning := range svc.TLS.Warnings {
						// A severity prefix picks the color and is stripped
						// from the printed text (still present verbatim in
						// JSON/XML export, which reads Warnings directly) --
						// CRITICAL for an escalated cert-expiry finding,
						// INFO for the "expected when scanning by IP" SAN
						// note, plain "[!] tls:" otherwise.
						label, color := "[!] tls:", config.Red
						switch {
						case strings.HasPrefix(warning, "CRITICAL: "):
							label, color, warning = "[!!] tls:", config.Red, strings.TrimPrefix(warning, "CRITICAL: ")
						case strings.HasPrefix(warning, "INFO: "):
							label, color, warning = "[i] tls:", config.Gray, strings.TrimPrefix(warning, "INFO: ")
						}
						fmt.Printf("    %s%s %s%s\n", color, label, warning, config.Reset)
					}
				}

				if svc.JARM != nil {
					fmt.Printf("    %s[tls] jarm: %s%s\n", config.Gray, svc.JARM.Hash, config.Reset)
					if svc.JARM.Label != "" {
						fmt.Printf("    %s[!] jarm match: %s%s\n", config.Red, svc.JARM.Label, config.Reset)
					}
				}

				if svc.HTTPPosture != nil {
					for _, warning := range svc.HTTPPosture.Warnings {
						fmt.Printf("    %s[!] http: %s%s\n", config.Red, condenseList(warning, 56), config.Reset)
					}
				}

				if svc.SSHPosture != nil {
					if kex, _ := svc.SSHPosture.PostQuantum(); kex != "" {
						fmt.Printf("    %s[ssh] key exchange: %s offered (post-quantum ready)%s\n", config.Gray, kex, config.Reset)
					}
					for _, warning := range svc.SSHPosture.Warnings {
						fmt.Printf("    %s[!] ssh: %s%s\n", config.Red, condenseList(warning, 56), config.Reset)
					}
				}
			}
		}

		reusedCerts = service.FindReusedCertificates()
		if len(reusedCerts) > 0 {
			fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
			for _, group := range reusedCerts {
				var parts []string
				for _, obs := range group.Hosts {
					if obs.JARM != "" {
						parts = append(parts, fmt.Sprintf("%s:%d (JARM %s)", obs.Host, obs.Port, obs.JARM))
					} else {
						parts = append(parts, fmt.Sprintf("%s:%d", obs.Host, obs.Port))
					}
				}
				fmt.Printf("%s[i] Certificate reused across %d hosts: %s%s\n",
					config.Gray, len(group.Hosts), strings.Join(parts, ", "), config.Reset)
			}
		}

		if pq := ai.CountPostQuantum(results, "en"); pq != nil {
			fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
			fmt.Printf("%s[i] %s%s\n", config.Gray, pq.Summary, config.Reset)
			if line := pq.MissingLine("en"); line != "" {
				fmt.Printf("%s[!] %s%s\n", config.Yellow, line, config.Reset)
				if pq.Note != "" {
					fmt.Printf("    %s%s%s\n", config.Gray, pq.Note, config.Reset)
				}
			}
		}

		reportUnknownServices(opts, results)

		var vulnScanner vuln.Scanner
		var err error
		var offlineScanner *vuln.OfflineScanner
		offlineScanner, offlineErr := vuln.NewOfflineScanner()
		if offlineErr != nil {
			fmt.Printf("%s[!] Could not load offline vulnerability database: %v%s\n", config.Red, offlineErr, config.Reset)
		}

		if opts.VulnersAPIKey != "" {
			vulnScanner, err = vuln.NewVulnersScanner(opts.VulnersAPIKey)
		} else {
			// OSV.dev needs no API key and covers real-world software
			// (npm, PyPI, Debian, Alpine, Go, ...) far beyond the
			// ~15-entry embedded database in offline.go, which now
			// serves purely as the last-resort fallback below when a
			// lookup errors (e.g. no network reachability).
			vulnScanner = vuln.NewOSVScanner()
		}

		if err != nil {
			fmt.Printf("%s[!] Error initializing vulnerability scanner: %v%s\n", config.Red, err, config.Reset)
		} else if vulnScanner == nil {
			fmt.Printf("%s[!] No vulnerability scanner is available.%s\n", config.Red, config.Reset)
		} else {
			fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
			fmt.Printf("%s[*] Running Vulnerability Lookup (Source: %s)...%s\n", config.Red, vulnScanner.SourceName(), config.Reset)

			// Exploit intelligence is opt-in (it adds live KEV/EPSS lookups).
			// The enricher is created once and reused across every port so the
			// multi-MB KEV catalog is downloaded at most once for the whole scan.
			var exploitEnricher *vuln.ExploitEnricher
			if opts.ExploitIntel {
				exploitEnricher = vuln.NewExploitEnricher()
				fmt.Printf("%s[*] Exploit intelligence enabled: enriching CVEs with CISA KEV + EPSS.%s\n", config.Gray, config.Reset)
			}

			for i := range results {
				r := &results[i]
				if r.State != scan.StateOpen {
					continue
				}

				r.Assessment = scan.VulnerabilityAssessment{
					Status:     "not_assessed",
					Source:     vulnScanner.SourceName(),
					AssessedAt: time.Now().UTC(),
				}
				if r.Service == "unknown" || r.Version == "" {
					r.Assessment.Reason = "No reliable service version was detected."
					fmt.Printf("    %s[~] %s:%-5d - vulnerability lookup skipped (no reliable service version detected)%s\n", config.White, r.IP, r.Port, config.Reset)
					continue
				}

				if r.Service != "unknown" && r.Version != "" {
					allVulnerabilities, err := vulnScanner.GetForSoftware(r.Service, r.Version)

					if err != nil && offlineScanner != nil {
						fmt.Printf("    %s[~] %s lookup failed, falling back to offline DB for %s:%d%s\n", config.Red, vulnScanner.SourceName(), r.IP, r.Port, config.Reset)
						allVulnerabilities, err = offlineScanner.GetForSoftware(r.Service, r.Version)
					}

					if err != nil {
						r.Assessment.Status = "error"
						r.Assessment.Reason = fmt.Sprintf("Vulnerability lookup failed for %s %s: %v", r.Service, r.Version, err)
						continue
					}

					// Distro-aware refinement: a banner carrying a
					// recognisable Debian/Ubuntu packaging suffix (e.g.
					// MariaDB's "-0+deb13u1") often lags the *upstream*
					// fix while the distro already backported it into its
					// own package revision -- an upstream-only match can
					// flag a host as vulnerable to something already
					// patched. Only meaningful for OSV (Vulners has no
					// ecosystem concept) and only when a suffix is
					// actually recognised (see DetectDistroPackage).
					if osvScanner, isOSV := vulnScanner.(*vuln.OSVScanner); isOSV {
						if pkg, found := vuln.DetectDistroPackage(r.Service, r.Version, r.Banner); found {
							if distroVulns, known, dErr := osvScanner.LookupDistroPackage(pkg); dErr == nil {
								if known {
									// The distro tracks this package: its answer replaces
									// the upstream match, which cannot see backported fixes.
									for i := range distroVulns {
										distroVulns[i].Confidence = "distro-backport-confirmed"
									}
									allVulnerabilities = distroVulns
								} else {
									for i := range allVulnerabilities {
										allVulnerabilities[i].Confidence = "potential (upstream version match)"
									}
								}
							}
						}
					}

					initialCount := len(allVulnerabilities)
					vulnerabilities := vuln.FilterRelevantCVEs(allVulnerabilities, r.OS)
					filteredCount := initialCount - len(vulnerabilities)

					sort.Slice(vulnerabilities, func(i, j int) bool {
						return vulnerabilities[i].CVSS > vulnerabilities[j].CVSS
					})
					vulnerabilities = vuln.Enrich(vulnerabilities)
					vulnerabilities = vuln.AnnotateApplicability(vulnerabilities, r.OS)
					if exploitEnricher != nil {
						// Tag with KEV/EPSS, then reorder so known-exploited and
						// high-EPSS CVEs lead -- this also feeds the RiskSeverity
						// pick below, which takes the first applicable entry.
						vulnerabilities = exploitEnricher.Enrich(vulnerabilities)
						vuln.PrioritizeExploitability(vulnerabilities)
					}
					r.Vulnerabilities = vulnerabilities
					if len(vulnerabilities) > 0 {
						// The headline severity should reflect what this host is
						// actually at risk from -- the highest-CVSS entry among
						// those with no flagged precondition (see
						// AnnotateApplicability), not just index 0 blindly, which
						// could be a Windows-only CVE on a Linux host outscoring
						// every entry that's actually applicable here.
						r.RiskSeverity = vulnerabilities[0].Severity
						for _, v := range vulnerabilities {
							if v.Applicability == "" {
								r.RiskSeverity = v.Severity
								break
							}
						}
						r.Assessment.Status = "matched"
						r.Assessment.Reason = fmt.Sprintf("Matched %s %s against %s.", r.Service, r.Version, vulnScanner.SourceName())
					} else {
						r.Assessment.Status = "no_match"
						r.Assessment.Reason = fmt.Sprintf("No matching vulnerabilities were found for %s %s.", r.Service, r.Version)
					}

					// One consistent format regardless of which of the three
					// outcomes this is ("N vulnerabilities found ..."),
					// rather than three differently-worded messages
					// ("N CVEs found", "0 CVEs found after strict version
					// filtering", "0 vulnerabilities found") for what a
					// reader experiences as the same kind of result line.
					if len(vulnerabilities) > 0 {
						fmt.Printf("%s[!] %s:%-5d - %d vulnerabilities found for %s %s%s\n", config.Red, r.IP, r.Port, len(vulnerabilities), r.Service, r.Version, config.Reset)
						for idx, v := range vulnerabilities {
							// Console shows the highest-CVSS few (already sorted);
							// the rest stay in the JSON/SARIF report.
							if idx >= maxCVEShown {
								break
							}
							var cvssColor string
							switch {
							case v.CVSS >= 9.0:
								cvssColor = config.Red
							case v.CVSS >= 7.0:
								cvssColor = config.Red
							case v.CVSS >= 4.0:
								cvssColor = config.Gray
							default:
								cvssColor = config.White
							}
							note := ""
							switch {
							case strings.HasPrefix(v.Applicability, "not_applicable_os:"):
								note = fmt.Sprintf(" %s[not applicable: %s-only]%s", config.White, strings.TrimPrefix(v.Applicability, "not_applicable_os:"), config.Reset)
							case strings.HasPrefix(v.Applicability, "client_only:"):
								note = fmt.Sprintf(" %s[client tools only, not the server]%s", config.White, config.Reset)
							case strings.HasPrefix(v.Applicability, "requires_component:"):
								note = fmt.Sprintf(" %s[requires %s]%s", config.White, strings.TrimPrefix(v.Applicability, "requires_component:"), config.Reset)
							}
							// Exploit-intelligence badges: KEV (known exploited in
							// the wild) is the loudest signal, EPSS the predicted
							// probability. Shown only when --exploit-intel ran.
							if v.KnownExploited {
								note += fmt.Sprintf(" %s[KEV: exploited in the wild]%s", config.Red, config.Reset)
							}
							if v.EPSS > 0 {
								note += fmt.Sprintf(" %s[EPSS %.1f%%]%s", config.Gray, v.EPSS*100, config.Reset)
							}
							fmt.Printf("    |_ %s (%sCVSS: %.1f%s) - %s%s\n", v.ID, cvssColor, v.CVSS, config.Reset, truncate(v.Title, 76), note)
						}
						if len(vulnerabilities) > maxCVEShown {
							fmt.Printf("    %s|_ … and %d more (full list in the JSON report: -j report.json)%s\n",
								config.Gray, len(vulnerabilities)-maxCVEShown, config.Reset)
						}
						if filteredCount > 0 {
							fmt.Printf("    %s[~] %d additional vulnerabilities excluded (%s)%s\n", config.Red, filteredCount, vuln.ExclusionReason(r.OS), config.Reset)
						}
					} else if initialCount > 0 {
						fmt.Printf("%s[+] %s:%-5d - 0 vulnerabilities found for %s %s (%d excluded: %s)%s\n",
							config.White, r.IP, r.Port, r.Service, r.Version, filteredCount, vuln.ExclusionReason(r.OS), config.Reset)
					} else {
						fmt.Printf("%s[+] %s:%-5d - 0 vulnerabilities found for %s %s%s\n", config.White, r.IP, r.Port, r.Service, r.Version, config.Reset)
					}
				}
			}
		}
	}

	if len(dualPairs) > 0 {
		reportDualStackGaps(dualPairs, results)
	}

	duration := time.Since(t0)

	openCount := 0
	for _, r := range results {
		if r.State == scan.StateOpen {
			openCount++
		}
	}

	severitySummary := scan.SummarizeSeverity(results)
	if len(severitySummary) > 0 {
		fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
		fmt.Printf("%s[*] Findings summary:%s\n", config.Bold, config.Reset)
		for _, entry := range severitySummary {
			var color string
			switch entry.Severity {
			case "critical":
				color = config.Red
			case "high":
				color = config.Red
			case "medium":
				color = config.Gray
			default:
				color = config.White
			}
			fmt.Printf("    %s%-9s%s %4d  (%s)\n", color, entry.Severity, config.Reset, entry.Count, strings.Join(entry.Hosts, ", "))
		}
	}

	fmt.Println(config.Bold + "────────────────────────────────────────────────────────────────────────────────" + config.Reset)
	fmt.Printf("%s[✓] Scan completed in %v. Found %d open port(s) across %d active target(s).%s\n",
		config.White, duration.Round(time.Millisecond), openCount, len(activeTargets), config.Reset)

	// Load the baseline before any export runs. A monitoring setup typically
	// points -j and --baseline at the same state file (each run compares to the
	// previous one, then becomes the next baseline); exporting first would
	// overwrite the previous run before it could be compared against. A missing
	// file is the expected first run of such a setup, not an error.
	var baseline []scan.TargetResult
	baselineLoaded := false
	if opts.BaselineFile != "" {
		if _, statErr := os.Stat(opts.BaselineFile); os.IsNotExist(statErr) {
			fmt.Printf("%s[*] No baseline at %s yet: nothing to compare on this first run.%s\n", config.Gray, opts.BaselineFile, config.Reset)
		} else if b, err := compare.LoadBaseline(opts.BaselineFile); err != nil {
			fmt.Printf("%s[!] Failed to load baseline: %v%s\n", config.Red, err, config.Reset)
		} else {
			baseline = b
			baselineLoaded = true
		}
	}

	if opts.AI || opts.AIDeep {
		// --open trims the console and the exports to the open ports, but
		// the AI reads the closed and filtered ones too: they tell whether a
		// firewall filters the machine, or whether the scan was blocked.
		aiResults := results
		if hidden := engine.HiddenByOnlyOpen(); len(hidden) > 0 {
			aiResults = append(append([]scan.TargetResult(nil), results...), hidden...)
		}
		printAIAfterScan(aiResults, opts.AILang, opts.AIFrom, opts.AIDeep, opts.AIVint)
	}
	if opts.JsonOutput != "" {
		err := output.ExportJSON(opts.JsonOutput, opts.Target, scan.EngineName(opts), results, duration, reusedCerts, severitySummary)
		if err != nil {
			fmt.Printf("%s[!] Failed to export JSON: %v%s\n", config.Red, err, config.Reset)
		} else {
			fmt.Printf("%s[✓] Results exported to JSON file: %s%s\n", config.White, opts.JsonOutput, config.Reset)
		}
	}
	if opts.AuditLog != "" {
		auditOptions := output.AuditOptions{
			Profile:   opts.Profile,
			ScopeFile: opts.ScopeFile,
			Ports:     opts.Ports,
			TopPorts:  opts.TopPorts,
			Timing:    opts.Timing,
			RateLimit: opts.RateLimit,
		}
		if err := output.ExportAuditJSONL(opts.AuditLog, displayTarget, auditOptions, results, duration); err != nil {
			fmt.Printf("%s[!] Failed to write audit log: %v%s\n", config.Red, err, config.Reset)
		} else {
			fmt.Printf("%s[✓] Audit record appended to: %s%s\n", config.White, opts.AuditLog, config.Reset)
		}
	}
	if opts.SARIFOutput != "" {
		if err := output.ExportSARIF(opts.SARIFOutput, results, severitySummary); err != nil {
			fmt.Printf("%s[!] Failed to export SARIF: %v%s\n", config.Red, err, config.Reset)
		} else {
			fmt.Printf("%s[✓] Results exported to SARIF file: %s%s\n", config.White, opts.SARIFOutput, config.Reset)
		}
	}
	for _, export := range []struct {
		format string
		path   string
		write  func(string, string, []scan.TargetResult, time.Duration) error
	}{
		{"XML", opts.XMLOutput, output.ExportXML},
		{"HTML", opts.HTMLOutput, output.ExportHTML},
		{"grepable", opts.GrepableOutput, output.ExportGrepable},
		{"normal", opts.NormalOutput, output.ExportNormal},
	} {
		if export.path == "" {
			continue
		}
		if err := export.write(export.path, displayTarget, results, duration); err != nil {
			fmt.Printf("%s[!] Failed to export %s: %v%s\n", config.Red, export.format, err, config.Reset)
		} else {
			fmt.Printf("%s[✓] Results exported to %s file: %s%s\n", config.White, export.format, export.path, config.Reset)
		}
	}
	if opts.EvidenceOutput != "" {
		writeEvidence(opts, results)
	}
	if baselineLoaded {
		changes := compare.Compare(results, baseline)
		fmt.Printf("%s[*] Comparison: %d new open port(s), %d service change(s), %d new CVE(s).%s\n", config.Gray, len(changes.NewOpenPorts), len(changes.ServiceChanges), len(changes.NewVulnerabilities), config.Reset)
		if opts.ChangesOutput != "" {
			if err := compare.WriteReport(opts.ChangesOutput, changes); err != nil {
				fmt.Printf("%s[!] Failed to write comparison report: %v%s\n", config.Red, err, config.Reset)
			}
		}
		if opts.NotifyWebhook != "" {
			if !notify.HasChanges(changes) {
				fmt.Printf("%s[*] No changes since the baseline: no alert sent.%s\n", config.Gray, config.Reset)
			} else if err := notify.Send(opts.NotifyWebhook, displayTarget, changes); err != nil {
				fmt.Printf("%s[!] Failed to send webhook alert: %v%s\n", config.Red, err, config.Reset)
			} else {
				fmt.Printf("%s[✓] Change alert sent to webhook.%s\n", config.White, config.Reset)
			}
		}
	}

	// An --ebpf scan that could not send some of its probes is incomplete:
	// say so in the exit status too, not only in the log line, so a CI job
	// does not read the unprobed ports as a clean result. The reports above
	// are written first.
	if scan.XDPNotProbed() > 0 {
		scan.ShutdownXDPEngine() // os.Exit skips the deferred call
		os.Exit(1)
	}
}
