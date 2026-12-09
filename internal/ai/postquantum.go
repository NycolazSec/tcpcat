package ai

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/NycolazSec/tcpcat/internal/scan"
)

// PostQuantum counts the SSH and TLS services of a scan that offer a
// post-quantum key exchange: the check behind the warning OpenSSH 10.1 and
// later print on every connection to a server that offers none.
type PostQuantum struct {
	SSHReady int `json:"ssh_ready"`
	SSHTotal int `json:"ssh_total"`
	TLSReady int `json:"tls_ready"`
	TLSTotal int `json:"tls_total"`
	// Missing lists the services that offer none, as "host:port (SSH)".
	Missing []string `json:"missing,omitempty"`
	// Summary gives the counts in the report's language. Note, set when an
	// SSH server offers none, says what OpenSSH clients do about it.
	Summary string `json:"summary"`
	Note    string `json:"note,omitempty"`
}

// CountPostQuantum counts the open SSH services whose key exchanges were
// read and the TLS services that completed a handshake. It returns nil when
// there are none (a scan without service detection).
func CountPostQuantum(results []scan.TargetResult, lang string) *PostQuantum {
	pq := &PostQuantum{}
	sshMissing := false
	for _, r := range results {
		if !isOpen(r.State) {
			continue
		}
		addr := net.JoinHostPort(r.IP, strconv.Itoa(r.Port))
		if kex, known := r.SSHPosture.PostQuantum(); known {
			pq.SSHTotal++
			if kex != "" {
				pq.SSHReady++
			} else {
				pq.Missing = append(pq.Missing, addr+" (SSH)")
				sshMissing = true
			}
		}
		if r.TLS != nil {
			pq.TLSTotal++
			if r.TLS.PQCReady {
				pq.TLSReady++
			} else {
				pq.Missing = append(pq.Missing, addr+" (TLS)")
			}
		}
	}
	if pq.SSHTotal+pq.TLSTotal == 0 {
		return nil
	}
	var counts []string
	if pq.SSHTotal > 0 {
		counts = append(counts, fmt.Sprintf("SSH %d/%d", pq.SSHReady, pq.SSHTotal))
	}
	if pq.TLSTotal > 0 {
		counts = append(counts, fmt.Sprintf("TLS %d/%d", pq.TLSReady, pq.TLSTotal))
	}
	pq.Summary = tr(lang, "pq-summary", strings.Join(counts, ", "))
	if sshMissing {
		pq.Note = tr(lang, "pq-ssh-note")
	}
	return pq
}

// MissingLine names the services that offer no post-quantum key exchange,
// at most six, or returns "" when every one offers one.
func (pq *PostQuantum) MissingLine(lang string) string {
	if pq == nil || len(pq.Missing) == 0 {
		return ""
	}
	return tr(lang, "pq-missing", capList(lang, pq.Missing, 6))
}

func init() {
	for k, v := range map[string][2]string{
		"pq-summary": {"Post-quantum key exchange offered: %s", "Échange de clés post-quantique proposé : %s"},
		"pq-missing": {"Not yet: %s", "Pas encore : %s"},
		"pq-ssh-note": {"OpenSSH 10.1 and later warn at every connection to an SSH server that offers none.",
			"OpenSSH 10.1 et plus avertit à chaque connexion à un serveur SSH qui n'en propose pas."},
	} {
		messages[k] = v
	}
}
