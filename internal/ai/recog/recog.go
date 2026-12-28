// Package recog names the software behind a banner with the fingerprints of
// Rapid7 Recog (BSD-2-Clause, see NOTICE): exact patterns, each naming a
// product, often its version and the operating system under it.
//
// tcpcat's banner model was trained on Recog's examples: it names the kind
// of service behind banners no pattern covers, and says how sure it is. The
// patterns are exact where they apply, and say more. fingerprints.json is
// generated, with the model, from the Recog commit pinned in
// internal/ai/aitrain/recog.lock (go run ./internal/ai/aitrain), and CI
// checks that it is exactly what the trainer makes from that commit.
package recog

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

//go:embed fingerprints.json
var embedded []byte

type database struct {
	File         string  `json:"file"`
	Matches      string  `json:"matches"`
	Protocol     string  `json:"protocol"`
	Fingerprints []entry `json:"fingerprints"`
}

type entry struct {
	Pattern     string  `json:"pattern"`
	Description string  `json:"description"`
	Params      []param `json:"params"`
	re          *regexp.Regexp
}

type param struct {
	Name  string `json:"name"`
	Pos   int    `json:"pos"`
	Value string `json:"value"`
}

var (
	once      sync.Once
	source    string
	databases []database
)

func load() {
	var f struct {
		Source    string     `json:"source"`
		Databases []database `json:"databases"`
	}
	if err := json.Unmarshal(embedded, &f); err != nil {
		return // a test catches a broken file; the AI then works without Recog
	}
	source, databases = f.Source, f.Databases
	for i := range databases {
		for j := range databases[i].Fingerprints {
			e := &databases[i].Fingerprints[j]
			e.re, _ = regexp.Compile(e.Pattern) // the trainer only keeps patterns Go compiles
		}
	}
}

// Source names the Recog release the fingerprints come from, such as
// "Rapid7 Recog f1191e2 (2026-11-12)".
func Source() string {
	once.Do(load)
	return source
}

// Count is the number of fingerprints tcpcat carries.
func Count() int {
	once.Do(load)
	n := 0
	for _, db := range databases {
		n += len(db.Fingerprints)
	}
	return n
}

// Match is what a fingerprint says about a banner.
type Match struct {
	Protocol    string // dictionary ID of the kind of service: ssh, ftp, http...
	Description string // the fingerprint's own description
	Vendor      string
	Product     string
	Version     string
	OS          string // the operating system, with its version when the banner gives it
	CPE         string // the software's CPE 2.3 name, when Recog gives one
}

// Software names the product and its version: "OpenSSH 8.9p1". A short
// product name is a poor name on its own ("HTTPD 2.4.58", "IIS 10.0"), so
// it goes with its vendor's: "Apache HTTPD 2.4.58", "Microsoft IIS 10.0".
func (m Match) Software() string {
	name := m.Product
	if len(name) <= 5 && m.Vendor != "" && !strings.EqualFold(m.Vendor, m.Product) {
		name = m.Vendor + " " + name
	}
	return strings.TrimSpace(name + " " + m.Version)
}

// What the scanner stores before the text Recog's patterns read: the
// protocol's greeting.
var greetings = map[string]*regexp.Regexp{
	"ssh.banner":   regexp.MustCompile(`^SSH-\d+(?:\.\d+)?-([^\r\n]*)`),
	"ftp.banner":   regexp.MustCompile(`^220[- ]([^\r\n]*)`),
	"smtp.banner":  regexp.MustCompile(`^220[- ]([^\r\n]*)`),
	"pop3.banner":  regexp.MustCompile(`^\+OK ?([^\r\n]*)`),
	"imap4.banner": regexp.MustCompile(`^\* OK ?([^\r\n]*)`),
}

// Identify matches a banner tcpcat stored against Recog's fingerprints, and
// returns the first that fits, in Recog's order (most specific first).
//
// family is the kind of service the analysis already settled on, as a
// dictionary protocol ("ssh", "http"...), or "" when it does not know. The
// banners that open with their protocol's greeting (SSH-2.0-, 220, +OK,
// * OK) are read whatever the family: the greeting says which databases
// apply. A web server's Server header, a MySQL version or a telnet prompt
// carries no such mark, so those are only read when family says what the
// port speaks: an nginx pattern must not name a banner of some other kind.
func Identify(banner, family string) (Match, bool) {
	once.Do(load)
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return Match{}, false
	}
	for _, db := range databases {
		text, ok := framed(db, banner, family)
		if !ok {
			continue
		}
		for _, e := range db.Fingerprints {
			if e.re == nil {
				continue
			}
			sub := e.re.FindStringSubmatch(text)
			if sub == nil {
				continue
			}
			return e.match(db.Protocol, sub), true
		}
	}
	return Match{}, false
}

// framed returns the part of a stored banner db's patterns read, if db
// applies to it.
func framed(db database, banner, family string) (string, bool) {
	if g := greetings[db.Matches]; g != nil {
		// 220 opens both FTP and SMTP greetings: when the family is known,
		// only its own database reads it.
		if family != "" && db.Protocol != family && (db.Protocol == "ftp" || db.Protocol == "smtp") {
			return "", false
		}
		m := g.FindStringSubmatch(banner)
		if m == nil {
			return "", false
		}
		return strings.TrimSpace(m[1]), true
	}
	if family != db.Protocol {
		return "", false
	}
	return banner, true
}

func (e entry) match(protocol string, sub []string) Match {
	vals := map[string]string{}
	for _, p := range e.Params {
		v := p.Value
		if p.Pos > 0 && p.Pos < len(sub) {
			v = sub[p.Pos]
		}
		if v = strings.TrimSpace(v); v != "" {
			vals[p.Name] = v
		}
	}
	// Values may name others: cpe:/a:openbsd:openssh:{service.version}.
	expand := func(s string) string {
		for k, v := range vals {
			s = strings.ReplaceAll(s, "{"+k+"}", v)
		}
		if strings.Contains(s, "{") {
			return "" // a field the banner did not give
		}
		return s
	}
	m := Match{
		Protocol:    protocol,
		Description: e.Description,
		Vendor:      expand(vals["service.vendor"]),
		Product:     expand(first(vals["service.product"], vals["service.family"])),
		Version:     expand(vals["service.version"]),
		CPE:         expand(vals["service.cpe23"]),
	}
	// The system: its vendor too when the product name does not say it
	// ("Ubuntu" "Linux" "22.04" is Ubuntu Linux 22.04).
	if osName := expand(first(vals["os.product"], vals["os.family"])); osName != "" {
		if v := expand(vals["os.vendor"]); v != "" && !strings.Contains(strings.ToLower(osName), strings.ToLower(v)) {
			osName = v + " " + osName
		}
		m.OS = strings.TrimSpace(osName + " " + expand(vals["os.version"]))
	}
	return m
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
