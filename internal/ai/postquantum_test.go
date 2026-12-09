package ai

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/NycolazSec/tcpcat/internal/scan"
	"github.com/NycolazSec/tcpcat/internal/service"
)

func TestCountPostQuantum(t *testing.T) {
	sshPQ := open(22, "ssh", "SSH-2.0-OpenSSH_10.0")
	sshPQ.SSHPosture = &service.SSHPostureInfo{KexAlgorithms: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}
	sshOld := open(2222, "ssh", "SSH-2.0-OpenSSH_8.4p1")
	sshOld.SSHPosture = &service.SSHPostureInfo{KexAlgorithms: []string{"curve25519-sha256"}}
	sshUnread := open(2022, "ssh", "SSH-2.0-Go")
	sshUnread.SSHPosture = &service.SSHPostureInfo{ProtocolVersion: "2.0"}
	tlsPQ := open(443, "https", "")
	tlsPQ.TLS = &service.TLSInfo{Version: "TLS 1.3", PQCReady: true}
	tls12 := open(8443, "https", "")
	tls12.TLS = &service.TLSInfo{Version: "TLS 1.2"}
	filtered := scan.TargetResult{IP: "203.0.113.10", Port: 22222, State: "FILTERED",
		SSHPosture: &service.SSHPostureInfo{KexAlgorithms: []string{"curve25519-sha256"}}}

	results := []scan.TargetResult{sshPQ, sshOld, sshUnread, tlsPQ, tls12, filtered}
	pq := CountPostQuantum(results, "en")
	if pq == nil {
		t.Fatal("nil count for a scan with SSH and TLS")
	}
	if pq.SSHReady != 1 || pq.SSHTotal != 2 || pq.TLSReady != 1 || pq.TLSTotal != 2 {
		t.Errorf("counts %+v; the unread SSH server and the filtered port must not count", pq)
	}
	if want := []string{"203.0.113.10:2222 (SSH)", "203.0.113.10:8443 (TLS)"}; !reflect.DeepEqual(pq.Missing, want) {
		t.Errorf("missing %v, want %v", pq.Missing, want)
	}
	if pq.Summary != "Post-quantum key exchange offered: SSH 1/2, TLS 1/2" || !strings.Contains(pq.Note, "OpenSSH 10.1") {
		t.Errorf("summary %q, note %q", pq.Summary, pq.Note)
	}
	if got := pq.MissingLine("en"); got != "Not yet: 203.0.113.10:2222 (SSH), 203.0.113.10:8443 (TLS)" {
		t.Errorf("missing line %q", got)
	}

	fr := CountPostQuantum(results, "fr")
	if fr.Summary != "Échange de clés post-quantique proposé : SSH 1/2, TLS 1/2" || !strings.HasPrefix(fr.MissingLine("fr"), "Pas encore : ") ||
		!strings.Contains(fr.Note, "avertit à chaque connexion") {
		t.Errorf("French: %q / %q / %q", fr.Summary, fr.MissingLine("fr"), fr.Note)
	}

	// The OpenSSH note is about SSH: a TLS-only gap does not get it.
	if only := CountPostQuantum([]scan.TargetResult{sshPQ, tls12}, "en"); only.Note != "" {
		t.Errorf("note without an SSH gap: %q", only.Note)
	}
	// All ready: nothing missing.
	if all := CountPostQuantum([]scan.TargetResult{sshPQ, tlsPQ}, "en"); all.MissingLine("en") != "" || all.Note != "" {
		t.Errorf("all ready: %+v", all)
	}
	// No service detection: no count at all.
	if none := CountPostQuantum([]scan.TargetResult{open(22, "ssh", "")}, "en"); none != nil {
		t.Errorf("count without SSH or TLS data: %+v", none)
	}
}

// A long list is cut, so a /24 scan does not print a paragraph.
func TestPostQuantumMissingLineIsCapped(t *testing.T) {
	var results []scan.TargetResult
	for i := 1; i <= 9; i++ {
		r := open(22, "ssh", "SSH-2.0-OpenSSH_8.4p1")
		r.IP = fmt.Sprintf("192.0.2.%d", i)
		r.SSHPosture = &service.SSHPostureInfo{KexAlgorithms: []string{"curve25519-sha256"}}
		results = append(results, r)
	}
	line := CountPostQuantum(results, "en").MissingLine("en")
	if strings.Count(line, "(SSH)") != 6 || !strings.HasSuffix(line, "(+3 more)") {
		t.Errorf("line %q", line)
	}
}

// Analyze carries the count, so tcpcat ai and the MCP scan tool report it.
func TestAnalyzeReportsPostQuantum(t *testing.T) {
	a := analyzer(t)
	r := open(22, "ssh", "SSH-2.0-OpenSSH_8.4p1")
	r.SSHPosture = &service.SSHPostureInfo{KexAlgorithms: []string{"curve25519-sha256"}}
	rep := a.Analyze([]scan.TargetResult{r}, Options{Lang: "en", Vantage: Internet})
	if rep.PostQuantum == nil || rep.PostQuantum.SSHTotal != 1 || rep.PostQuantum.SSHReady != 0 {
		t.Errorf("report post-quantum: %+v", rep.PostQuantum)
	}
}
