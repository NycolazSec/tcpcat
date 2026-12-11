package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strings"
)

// The banner model generalizes: it names the kind of service behind a
// banner it never saw. Recog's patterns are exact where they apply, and
// say more: the product, often its version and the operating system. The
// AI uses both (internal/ai/recog), so the trainer also writes the patterns
// Go can run, from the same pinned files, and CI checks that file the same
// way as the weights.

// matchFiles are the Recog databases whose patterns read what tcpcat stores
// as a banner (see internal/ai/recog for how each is framed), with the
// dictionary ID of their kind of service.
var matchFiles = []struct{ file, protocol string }{
	{"ssh_banners.xml", "ssh"},
	{"ftp_banners.xml", "ftp"},
	{"smtp_banners.xml", "smtp"},
	{"pop_banners.xml", "pop3"},
	{"imap_banners.xml", "imap"},
	{"telnet_banners.xml", "telnet"},
	{"http_servers.xml", "http"},
	{"mysql_banners.xml", "mysql"},
}

// The JSON internal/ai/recog embeds. Field order is fixed by these structs,
// so the same Recog files always give the same bytes.
type fpFile struct {
	Source    string       `json:"source"`
	License   string       `json:"license"`
	Databases []fpDatabase `json:"databases"`
}

type fpDatabase struct {
	File         string    `json:"file"`
	Matches      string    `json:"matches"`
	Protocol     string    `json:"protocol"`
	Fingerprints []fpEntry `json:"fingerprints"`
}

type fpEntry struct {
	Pattern     string    `json:"pattern"` // Go syntax, flags included
	Description string    `json:"description"`
	Params      []fpParam `json:"params"`
}

type fpParam struct {
	Name  string `json:"name"`
	Pos   int    `json:"pos,omitempty"`
	Value string `json:"value,omitempty"`
}

// exportFingerprints writes the fingerprints of matchFiles that Go's regexp
// runs the way Recog (Ruby) does, and that name a product or an operating
// system. It returns how many it kept and how many it left out.
func exportFingerprints(recogDir, path string, lock trainingLock) (kept, skipped int, err error) {
	out := fpFile{Source: fmt.Sprintf("Rapid7 Recog %s (%s)", lock.short(), lock.Date), License: "BSD-2-Clause"}
	for _, mf := range matchFiles {
		data, err := os.ReadFile(filepath.Join(recogDir, "xml", mf.file))
		if err != nil {
			return 0, 0, err
		}
		var f recogFile
		if err := xml.Unmarshal(data, &f); err != nil {
			return 0, 0, fmt.Errorf("%s: %w", mf.file, err)
		}
		db := fpDatabase{File: mf.file, Matches: f.Matches, Protocol: mf.protocol}
		for _, fp := range f.Fingerprints {
			e, ok := goFingerprint(fp.Pattern, fp.Flags, fp.Description, fp.Params, fp.Examples)
			if !ok {
				skipped++
				continue
			}
			db.Fingerprints = append(db.Fingerprints, e)
			kept++
		}
		out.Databases = append(out.Databases, db)
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return 0, 0, err
	}
	return kept, skipped, os.WriteFile(path, append(b, '\n'), 0o600)
}

// goFingerprint translates one Recog fingerprint, or reports that it cannot
// be used: Ruby-only syntax, examples Go would not match (the two engines
// disagree on it), a pattern that fixes too little text to mean anything
// (^(.*)$), or one that names neither a product nor a system.
func goFingerprint(pattern, flags, description string, params []recogParam, examples []struct {
	Encoding string `xml:"_encoding,attr"`
	Text     string `xml:",chardata"`
}) (fpEntry, bool) {
	// Ruby's ^ and $ always match at line breaks; its MULTILINE flag is
	// Go's s (dot matches a line break).
	prefix := "(?m)"
	for _, fl := range strings.Split(flags, ",") {
		switch strings.TrimSpace(fl) {
		case "REG_ICASE":
			prefix += "(?i)"
		case "REG_MULTILINE", "REG_DOT_NEWLINE":
			prefix += "(?s)"
		}
	}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || literalLen(parsed) < 4 {
		return fpEntry{}, false
	}
	re, err := regexp.Compile(prefix + pattern)
	if err != nil {
		return fpEntry{}, false
	}
	for _, ex := range examples {
		text := ex.Text
		if ex.Encoding == "base64" {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
			if err != nil {
				return fpEntry{}, false
			}
			text = string(b)
		}
		if !re.MatchString(text) {
			return fpEntry{}, false
		}
	}
	e := fpEntry{Pattern: prefix + pattern, Description: strings.TrimSpace(description)}
	names := false
	for _, p := range params {
		// What the software is, and the system under it. Not host.name and
		// the like: they describe the scanned network, not the software.
		if !strings.HasPrefix(p.Name, "service.") && !strings.HasPrefix(p.Name, "os.") {
			continue
		}
		if p.Pos > re.NumSubexp() || p.Pos == 0 && p.Value == "" {
			return fpEntry{}, false
		}
		e.Params = append(e.Params, fpParam{Name: p.Name, Pos: p.Pos, Value: p.Value})
		switch p.Name {
		case "service.product", "service.family", "os.product", "os.family":
			names = true
		}
	}
	return e, names
}
