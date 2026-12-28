package ai

import (
	"strings"
	"testing"

	"github.com/NycolazSec/tcpcat/internal/ai/kb"
	"github.com/NycolazSec/tcpcat/internal/policy"
	"github.com/NycolazSec/tcpcat/internal/scan"
	"github.com/NycolazSec/tcpcat/internal/vuln"
)

func analyzer(t *testing.T) *Analyzer {
	t.Helper()
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func open(port int, svc, banner string) scan.TargetResult {
	return scan.TargetResult{IP: "203.0.113.10", Port: port, State: "OPEN", Reason: "SYN-ACK Received", Service: svc, Banner: banner}
}

func find(t *testing.T, rep Report, port int) Finding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Port == port {
			return f
		}
	}
	t.Fatalf("no finding for port %d in %+v", port, rep.Findings)
	return Finding{}
}

func TestSourceEngineServersByPort(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{
		open(27015, "unknown", ""),
	}, Options{Lang: "en"})
	if f := find(t, rep, 27015); f.Service.ID != "source-server" && f.Service.ID != "source-rcon" {
		t.Errorf("port 27015 must be a Source engine service: %+v", f)
	}
}

func TestJudgesExposureFromTheInternet(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{
		open(443, "https", ""),
		open(22, "openssh", "SSH-2.0-OpenSSH_10.0p2 Debian-7"),
		open(6379, "redis", "-NOAUTH Authentication required."),
		open(25565, "unknown", ""),
		{IP: "203.0.113.10", Port: 3306, State: "CLOSED"},
	}, Options{Lang: "en"})

	if len(rep.Findings) != 4 {
		t.Fatalf("closed ports must be ignored: %d findings", len(rep.Findings))
	}
	if f := rep.Findings[0]; f.Port != 6379 || f.Verdict != Fix || f.Severity != "critical" {
		t.Fatalf("Redis must come first, critical: %+v", f)
	}
	if f := find(t, rep, 22); f.Verdict != Review || f.Service.ID != "openssh" {
		t.Errorf("SSH: %+v", f)
	}
	if f := find(t, rep, 443); f.Verdict != OK {
		t.Errorf("HTTPS: %+v", f)
	}
	if f := find(t, rep, 25565); f.Service.ID != "minecraft" || f.Service.Source != "port" || f.Verdict != OK {
		t.Errorf("Minecraft by port: %+v", f)
	}
	if rep.ToFix != 1 || rep.ToReview != 1 || rep.Fine != 2 {
		t.Errorf("counts: %+v", rep)
	}
	for _, f := range rep.Findings {
		if len(f.Evidence) == 0 || f.Title == "" {
			t.Errorf("port %d: every finding needs a title and evidence", f.Port)
		}
	}
}

// A banner no Recog fingerprint covers is the banner model's to read: an
// SSH server built with Go's library only says "Go".
func TestModelReadsWhatRecogDoesNotCover(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(2222, "ethernet-ip", "SSH-2.0-Go")}, Options{})
	f := rep.Findings[0]
	if f.Service.Source != "model" || f.Service.Software != "" {
		t.Fatalf("expected the model's reading, got %+v", f.Service)
	}
	if a.Dict.Get(f.Service.ID) == nil || a.Dict.Get(f.Service.ID).Protocol() != "ssh" {
		t.Errorf("SSH-2.0-Go is SSH: %+v", f.Service)
	}
}

// A probe that spoke the protocol (FTP on 2121, not its usual port, so the
// detector's name is evidence) keeps its answer; the fingerprint makes it
// more precise and adds the version and the system.
func TestRecogRefinesAProbe(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(2121, "ftp", "220 ProFTPD 1.3.5 Server (Debian) [::ffff:192.0.2.10]")}, Options{Lang: "fr"})
	f := rep.Findings[0]
	if f.Service.Source != "probe" || f.Service.ID != "proftpd" || f.Service.Software != "ProFTPD 1.3.5" || f.Service.OS != "Debian Linux" {
		t.Fatalf("got %+v", f.Service)
	}
	want := map[string]bool{
		"les empreintes Recog de Rapid7 l'identifient : ProFTPD 1.3.5": false,
		"la bannière indique le système : Debian Linux (Recog)":        false,
	}
	for _, e := range f.Evidence {
		if _, ok := want[e]; ok {
			want[e] = true
		}
	}
	for e, seen := range want {
		if !seen {
			t.Errorf("missing evidence %q in %q", e, f.Evidence)
		}
	}
}

// The detector names port 2222 after EtherNet/IP; the banner says SSH.
func TestBannerBeatsPortConvention(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(2222, "ethernet-ip", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")}, Options{})
	f := rep.Findings[0]
	if f.Service.ID != "openssh" || f.Service.Source != "recog" || f.Service.Software != "OpenSSH 9.6p1" {
		t.Fatalf("expected OpenSSH 9.6p1 from Recog's fingerprints, got %+v", f.Service)
	}
	if f.Service.Note != "ethernet-ip" {
		t.Errorf("the disagreement with the detector must be shown: %+v", f.Service)
	}
	if f.Verdict != Review {
		t.Errorf("SSH is restricted, not industrial: %+v", f)
	}
}

func TestSharedPortIsHedged(t *testing.T) {
	a := analyzer(t)
	f := a.Analyze([]scan.TargetResult{open(9000, "unknown", "")}, Options{Lang: "fr"}).Findings[0]
	if f.Service.Source != "port" || len(f.Service.Alternatives) == 0 {
		t.Fatalf("port 9000 is shared: %+v", f.Service)
	}
	if f.Severity != "medium" || !strings.HasSuffix(f.Title, "(à confirmer)") {
		t.Errorf("a port-only guess must be hedged: %+v", f)
	}
}

func TestExploitedVulnerabilityWins(t *testing.T) {
	a := analyzer(t)
	r := open(443, "nginx", "nginx/1.18.0")
	r.Vulnerabilities = []vuln.Vulnerability{
		{ID: "CVE-2021-23017", CVSS: 7.7},
		{ID: "CVE-2099-0001", CVSS: 9.8, KnownExploited: true},
		{ID: "CVE-2099-0002", CVSS: 9.8, Applicability: "Windows only"},
	}
	f := a.Analyze([]scan.TargetResult{r}, Options{}).Findings[0]
	if f.Verdict != Fix || f.Severity != "critical" || !strings.Contains(f.Title, "exploited") {
		t.Fatalf("%+v", f)
	}
	joined := strings.Join(f.Evidence, "\n")
	if !strings.Contains(joined, "known vulnerabilities for this version: 2") || !strings.Contains(joined, "CVE-2099-0001") {
		t.Errorf("evidence: %s", joined)
	}
}

func TestInternalVantage(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(5432, "postgresql", ""), open(6379, "redis", ""), open(23, "telnet", "login:")}, Options{Vantage: Internal})
	if f := find(t, rep, 5432); f.Verdict != OK {
		t.Errorf("a database inside the network is expected: %+v", f)
	}
	if f := find(t, rep, 6379); f.Verdict != Review {
		t.Errorf("an unauthenticated-by-default store deserves a check: %+v", f)
	}
	if f := find(t, rep, 23); f.Severity != "medium" {
		t.Errorf("clear-text protocols are flagged anywhere: %+v", f)
	}
}

func TestDraftPolicyIsValid(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{
		open(443, "https", ""), open(22, "openssh", "SSH-2.0-OpenSSH_10.0p2"), open(6379, "redis", ""),
	}, Options{Lang: "fr"})
	y := a.DraftPolicy(rep, "exposition publique")
	p, err := policy.Parse(y)
	if err != nil {
		t.Fatalf("draft does not parse: %v\n%s", err, y)
	}
	r := p.Rules[0]
	if strings.Join(r.Allow, ",") != "22/tcp,443/tcp" || strings.Join(r.Require, ",") != "443" {
		t.Errorf("allow %v require %v", r.Allow, r.Require)
	}
	for _, want := range []string{"6379", "2375", "10250"} {
		if !strings.Contains(","+r.Ports+",", ","+want+",") {
			t.Errorf("the draft must keep checking %s stays closed: %s", want, r.Ports)
		}
	}
	if !strings.Contains(string(y), "à fermer d'abord : 6379 Redis") {
		t.Errorf("draft comments:\n%s", y)
	}
}

// Seen on a real scan from a home connection: the router's FTP helper
// answered port 21 in 7 ms while the server's ports took 80-170 ms.
func TestMiddleboxAnswer(t *testing.T) {
	a := analyzer(t)
	at := func(port int, ms float64, svc string) scan.TargetResult {
		r := open(port, svc, "")
		r.LatencyMs = ms
		return r
	}
	rep := a.Analyze([]scan.TargetResult{at(21, 7.1, "ftp"), at(22, 170, "ssh"), at(80, 80, "http"), at(443, 79, "https"), at(25565, 164, "unknown")}, Options{Lang: "en"})
	f := find(t, rep, 21)
	if f.Severity != "info" || f.Verdict != Review || !strings.Contains(f.Title, "your own network") {
		t.Fatalf("%+v", f)
	}
	if g := find(t, rep, 22); strings.Contains(g.Title, "own network") {
		t.Errorf("normal ports must not be flagged: %+v", g)
	}
}

func TestPortRefinesProtocol(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(2022, "ssh", "SSH-2.0-Go"), open(8080, "http", "")}, Options{Lang: "fr"})
	if f := find(t, rep, 2022); f.Service.ID != "wings-sftp" || f.Service.Refined != "ssh" {
		t.Errorf("SSH on 2022: %+v", f.Service)
	}
	f := find(t, rep, 8080)
	if f.Service.ID != "http-alt" || f.Verdict != Review || f.Service.Name != "Service web sur un port alternatif" {
		t.Errorf("HTTP on 8080: %+v", f)
	}
	if len(f.Service.Alternatives) == 0 || f.Service.Alternatives[0] != "Pterodactyl Wings" {
		t.Errorf("8080 could also be Wings: %+v", f.Service.Alternatives)
	}
}

// OpenSSH's advisories often concern the ssh/scp/sftp clients: they do not
// make a scanned server vulnerable.
func TestClientSideFlawsDoNotCount(t *testing.T) {
	a := analyzer(t)
	r := open(22, "openssh", "SSH-2.0-OpenSSH_10.0p2 Debian-7")
	r.Vulnerabilities = []vuln.Vulnerability{
		{ID: "CVE-A", CVSS: 9.4, Title: "ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its host key"},
		{ID: "CVE-B", CVSS: 5.4, Title: "scp in OpenSSH before 10.4 may place a file in the parent directory"},
		{ID: "CVE-C", CVSS: 7.5, Title: "sshd in OpenSSH before 10.4 allows remote attackers to cause a denial of service"},
		{ID: "CVE-D", CVSS: 7.8, Title: "In ssh in OpenSSH before 10.6, a $ or \\ character can occur in a command-line argument"},
		{ID: "CVE-E", CVSS: 6.5, Title: "In sshd and ssh in OpenSSH before 10.6, there is no check for whether the method is allowed"},
	}
	f := a.Analyze([]scan.TargetResult{r}, Options{Lang: "en"}).Findings[0]
	if f.Severity != "medium" || f.Verdict != Review {
		t.Fatalf("only the sshd flaw (7.5) counts: %+v", f)
	}
	ev := strings.Join(f.Evidence, "\n")
	if !strings.Contains(ev, "3 other known flaws concern only the client") || !strings.Contains(ev, "known vulnerabilities for this version: 2") ||
		strings.Contains(ev, "CVE-A") || strings.Contains(ev, "CVE-D") {
		t.Errorf("evidence:\n%s", ev)
	}
}

// A probe that only says "HTTPS" on 10250 found the kubelet's API, not a
// website: the verdict must be the kubelet's.
func TestHTTPIsATransportForAPIs(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(10250, "https", ""), open(2375, "http", ""), open(443, "https", "")}, Options{Lang: "en"})
	if f := find(t, rep, 10250); f.Service.ID != "kubelet" || f.Verdict != Fix {
		t.Errorf("10250: %+v", f)
	}
	if f := find(t, rep, 2375); f.Service.ID != "docker-api" || f.Severity != "critical" {
		t.Errorf("2375: %+v", f)
	}
	if f := find(t, rep, 443); f.Service.ID != "https" || f.Verdict != OK {
		t.Errorf("443 stays a website: %+v", f)
	}
}

func TestWebsiteOnAlternatePortIsReviewed(t *testing.T) {
	a := analyzer(t)
	f := a.Analyze([]scan.TargetResult{open(8090, "apache", "Apache/2.4.71 (Debian)")}, Options{Lang: "en"}).Findings[0]
	if f.Service.ID != "apache" || f.Verdict != Review {
		t.Fatalf("%+v", f)
	}
}

// An HTTP answer on a port that a public service usually uses does not prove
// that service: the port's number alone must not turn a review into an all
// clear, nor make a draft policy require the port.
func TestPortAloneDoesNotMakeAWebServicePublic(t *testing.T) {
	a := analyzer(t)
	dict, err := kb.Parse([]byte(`version: 1
services:
  - {id: http, name: Web server (HTTP), category: web, ports: [80], http: true, exposure: public, risk: info, what: {en: x, fr: x}, why: {en: x, fr: x}}
  - {id: https, name: Web server (HTTPS), category: web, ports: [443], http: true, exposure: public, risk: info, what: {en: x, fr: x}, why: {en: x, fr: x}}
  - {id: media, name: Media server, category: web, ports: [32999], http: true, exposure: public, risk: info, products: [mediaserver], what: {en: x, fr: x}, why: {en: x, fr: x}}
  - {id: game, name: Game server, category: game, ports: [25999], exposure: public, risk: info, what: {en: x, fr: x}, why: {en: x, fr: x}}
`))
	if err != nil {
		t.Fatal(err)
	}
	a = &Analyzer{Dict: dict, Model: a.Model}
	for _, svc := range []string{"http", "https"} {
		rep := a.Analyze([]scan.TargetResult{open(32999, svc, "")}, Options{Lang: "en"})
		f := find(t, rep, 32999)
		if f.Service.ID != "media" || f.Verdict != Review || f.Severity != "low" || f.Exposure != kb.Restricted ||
			!strings.HasSuffix(f.Title, "(to be confirmed)") || !strings.Contains(f.Fix, "does not prove it is Media server: find what listens on port 32999") {
			t.Errorf("%s on 32999: %+v", svc, f)
		}
		p, err := policy.Parse(a.DraftPolicy(rep, "draft"))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Rules[0].Require) != 0 {
			t.Errorf("%s: a guess must not be required to stay open: %v", svc, p.Rules[0].Require)
		}
	}
	rep := a.Analyze([]scan.TargetResult{open(443, "https", ""), open(80, "http", ""), open(32999, "mediaserver", ""), open(25999, "unknown", "")}, Options{Lang: "en"})
	for _, port := range []int{80, 443, 32999, 25999} {
		if f := find(t, rep, port); f.Verdict != OK || f.Exposure != kb.Public {
			t.Errorf("port %d stays public: %+v", port, f)
		}
	}
	rep = a.Analyze([]scan.TargetResult{open(32999, "http", "")}, Options{Lang: "en", Vantage: Internal})
	if f := find(t, rep, 32999); f.Verdict != OK {
		t.Errorf("nothing to review from the internal network: %+v", f)
	}
}

// A private service reached from the internet may be open for the scanner's
// own address only: the finding says so before telling to close it.
func TestPrivatePortFromTheInternetMentionsAllowLists(t *testing.T) {
	a := analyzer(t)
	rep := a.Analyze([]scan.TargetResult{open(6443, "kubernetes-api", "HTTP/1.1 401 Unauthorized")}, Options{Lang: "en"})
	f := find(t, rep, 6443)
	if !strings.Contains(strings.Join(f.Evidence, " "), "open for you alone") {
		t.Fatalf("evidence: %v", f.Evidence)
	}
	rep = a.Analyze([]scan.TargetResult{open(6443, "kubernetes-api", "HTTP/1.1 401 Unauthorized")}, Options{Lang: "en", Vantage: Internal})
	if f := find(t, rep, 6443); strings.Contains(strings.Join(f.Evidence, " "), "allow list") {
		t.Fatalf("an internal scan has nothing to say about allow lists: %v", f.Evidence)
	}
}

// Inside the network, a service a probe got into without credentials is not
// "as expected": any machine on the network can use it.
func TestInternalVantageFlagsOpenAccess(t *testing.T) {
	a := analyzer(t)
	at := func(ip string, port int, svc string, findings ...string) scan.TargetResult {
		return scan.TargetResult{IP: ip, Port: port, State: "OPEN", Reason: "SYN-ACK Received", Service: svc, Findings: findings}
	}
	rep := a.Analyze([]scan.TargetResult{
		at("10.0.0.5", 11434, "ollama", "no authentication: anyone can use its 2 model(s)"),
		at("10.0.0.6", 8000, "mcp", "no authentication: anyone can call its 4 tool(s)"),
		at("10.0.0.7", 11434, "ollama"),
	}, Options{Vantage: Internal, Lang: "fr"})
	get := func(host string) Finding {
		for _, f := range rep.Findings {
			if f.Host == host {
				return f
			}
		}
		t.Fatalf("no finding for %s", host)
		return Finding{}
	}
	if f := get("10.0.0.5"); f.Verdict != Review || f.Severity != "medium" || !strings.Contains(f.Title, "répond à n'importe qui") || f.Fix == "" {
		t.Errorf("an open Ollama: %+v", f)
	}
	if f := get("10.0.0.6"); f.Verdict != Review || f.Severity != "high" {
		t.Errorf("an open MCP server acts with the server's rights: %+v", f)
	}
	if f := get("10.0.0.7"); f.Verdict != OK {
		t.Errorf("without proof that it is open, Ollama inside the network is expected: %+v", f)
	}
}

func TestScanStoryGroupsHostsThatAnsweredAlike(t *testing.T) {
	var results []scan.TargetResult
	for _, ip := range []string{"10.0.0.12", "10.0.0.100", "10.0.0.11"} {
		results = append(results,
			scan.TargetResult{IP: ip, Port: 22, State: "OPEN"},
			scan.TargetResult{IP: ip, Port: 23, State: "CLOSED"})
	}
	story := scanStory(results, "en")
	if len(story) != 2 || !strings.HasPrefix(story[0], "10.0.0.11, 10.0.0.12, 10.0.0.100: ") || story[1] != tr("en", "story-no-firewall") {
		t.Fatalf("story: %q", story)
	}
	// One host: as before, its line, then what it means.
	story = scanStory(results[:2], "en")
	if len(story) != 2 || !strings.HasPrefix(story[0], "10.0.0.12: ") || story[1] != tr("en", "story-no-firewall") {
		t.Fatalf("one host: %q", story)
	}
}

func TestVulnsWithoutSeriousOnesAreCounted(t *testing.T) {
	a := analyzer(t)
	r := open(80, "nginx", "nginx/1.31.6")
	r.Vulnerabilities = []vuln.Vulnerability{{ID: "CVE-2026-1", CVSS: 5.3}, {ID: "CVE-2026-2", CVSS: 4.8}}
	f := find(t, a.Analyze([]scan.TargetResult{r}, Options{Lang: "fr"}), 80)
	if !contains(f.Evidence, tr("fr", "ev-vulns-count", 2)) {
		t.Fatalf("evidence: %q", f.Evidence)
	}
}

// An address where every connection got "no route to host" has no machine
// behind it; it is not a firewall refusing ports, nor a host ignoring you.
func TestNoRouteMeansNoMachine(t *testing.T) {
	a := analyzer(t)
	noRoute := func(ip string, port int) scan.TargetResult {
		return scan.TargetResult{IP: ip, Port: port, State: "FILTERED", Reason: "dial tcp " + ip + ": connect: no route to host"}
	}
	// The first connections time out while ARP looks for the machine.
	timeout := func(ip string, port int) scan.TargetResult {
		return scan.TargetResult{IP: ip, Port: port, State: "FILTERED", Reason: "Connection Timeout"}
	}
	results := []scan.TargetResult{timeout("10.0.0.22", 21), noRoute("10.0.0.22", 22), noRoute("10.0.0.22", 80), noRoute("10.0.0.23", 80),
		noRoute("10.0.0.23", 443), noRoute("10.0.0.23", 22)}
	rep := a.Analyze(results, Options{Vantage: Internal})
	if len(rep.Alerts) != 1 || !strings.HasPrefix(rep.Alerts[0], "Nothing answers at 10.0.0.22, 10.0.0.23:") {
		t.Fatalf("alerts: %q", rep.Alerts)
	}
	for _, line := range rep.Story {
		if strings.Contains(line, "firewall") {
			t.Fatalf("no machine is not a firewall: %q", rep.Story)
		}
	}
	// The same answer on some ports of a machine that answers on others is
	// a firewall rejecting them.
	mixed := []scan.TargetResult{{IP: "10.0.0.5", Port: 22, State: "OPEN"}, noRoute("10.0.0.5", 80), noRoute("10.0.0.5", 443)}
	rep = a.Analyze(mixed, Options{Vantage: Internal})
	if len(rep.Alerts) != 0 || !contains(rep.Story, tr("en", "story-reject", "80, 443")) {
		t.Fatalf("mixed: alerts %q, story %q", rep.Alerts, rep.Story)
	}
}

// Silent addresses share one alert; inside a network, it says what that
// most often means.
func TestBlindHostsShareOneAlert(t *testing.T) {
	a := analyzer(t)
	var results []scan.TargetResult
	for _, ip := range []string{"10.0.0.23", "10.0.0.22"} {
		for _, p := range []int{21, 22, 80} {
			results = append(results, scan.TargetResult{IP: ip, Port: p, State: "FILTERED", Reason: "Connection Timeout"})
		}
	}
	rep := a.Analyze(results, Options{Vantage: Internal})
	if want := tr("en", "alert-blind-internal", "10.0.0.22, 10.0.0.23", 3); len(rep.Alerts) != 1 || rep.Alerts[0] != want {
		t.Fatalf("internal: %q", rep.Alerts)
	}
	rep = a.Analyze(results, Options{})
	if want := tr("en", "alert-blind", "10.0.0.22, 10.0.0.23", 3); len(rep.Alerts) != 1 || rep.Alerts[0] != want {
		t.Fatalf("internet: %q", rep.Alerts)
	}
}

// ComfyUI's banner is its HTTP server's; the model reading it as a web
// server is no disagreement with a probe that identified ComfyUI.
func TestHTTPBannerOfAnHTTPServiceIsNoDisagreement(t *testing.T) {
	a := analyzer(t)
	r := scan.TargetResult{IP: "203.0.113.10", Port: 8188, State: "OPEN", Reason: "SYN-ACK Received", Service: "comfyui",
		Banner: "Python/3.12 aiohttp/3.14.5", Findings: []string{"no login: anyone can run jobs on it and see its images"}}
	f := find(t, a.Analyze([]scan.TargetResult{r}, Options{}), 8188)
	if f.Service.ID != "comfyui" || f.Service.Note != "" {
		t.Fatalf("identification: %+v", f.Service)
	}
}
