package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const osvApiUrl = "https://api.osv.dev/v1/query"

// cveIDPattern extracts a canonical CVE identifier out of an OSV entry.
// OSV re-publishes the same underlying CVE under a different ID per vendor
// feed -- "ALPINE-CVE-2016-10009", "BIT-apache-2020-11985" (whose alias
// list carries "CVE-2020-11985" instead), "DEBIAN-CVE-2000-0992", and so
// on -- so a raw query for one piece of software routinely comes back with
// the same handful of real vulnerabilities restated dozens of times under
// different namespaces. canonicalCVEID below normalizes each entry to its
// underlying CVE ID (falling back to the OSV-native ID when there isn't
// one), which both lets duplicates collapse into a single row and makes
// FilterRelevantCVEs' plain "CVE-" prefix check actually match again.
var cveIDPattern = regexp.MustCompile(`CVE-\d{4}-\d+`)

// canonicalCVEID returns v's underlying CVE identifier: first from a
// pattern match against the OSV-native ID itself (covers vendor feeds like
// Alpine/Debian that fold the CVE straight into their own ID), then from
// v's alias list (covers feeds like OSV's own "BIT-" entries that carry it
// separately), and finally the raw ID unchanged when neither has one (a
// vendor errata with no CVE mapping at all, e.g. an RHSA/MGASA bulletin).
func canonicalCVEID(v osvVulnerability) string {
	if m := cveIDPattern.FindString(v.ID); m != "" {
		return m
	}
	for _, alias := range v.Aliases {
		if m := cveIDPattern.FindString(alias); m != "" {
			return m
		}
	}
	return v.ID
}

// cveIDsOf lists the CVEs an OSV record is about: its canonical CVE ID
// when it has one (see canonicalCVEID), otherwise the CVEs it names as its
// upstream (a CleanStart or Docker Hardened Images record about one CVE, a
// distro bulletin about several), otherwise its own ID.
func cveIDsOf(v osvVulnerability) []string {
	if id := canonicalCVEID(v); id != v.ID || cveIDPattern.MatchString(id) {
		return []string{id}
	}
	var ids []string
	seen := map[string]bool{}
	for _, u := range v.Upstream {
		if m := cveIDPattern.FindString(u); m != "" && !seen[m] {
			seen[m] = true
			ids = append(ids, m)
		}
	}
	if len(ids) == 0 {
		return []string{v.ID}
	}
	return ids
}

type OSVScanner struct {
	client *http.Client
}

func NewOSVScanner() *OSVScanner {
	return &OSVScanner{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (s *OSVScanner) SourceName() string {
	return "OSV API"
}

func (s *OSVScanner) GetForSoftware(software, version string) ([]Vulnerability, error) {
	if software == "" || version == "" {
		return nil, nil
	}
	return s.query(osvPackage{Name: software}, version)
}

// GetForDistroPackage runs an ecosystem-scoped query (e.g. "Debian:12",
// "Ubuntu:24.04" -- see internal/vuln/distro.go's DetectDistroPackage)
// instead of an upstream-only one, so a distro's own backported fix (which
// routinely lands well before, or entirely without, a matching upstream
// version bump) is reflected instead of missed.
func (s *OSVScanner) GetForDistroPackage(pkg DistroPackage) ([]Vulnerability, error) {
	if pkg.Name == "" || pkg.Version == "" || pkg.Ecosystem == "" {
		return nil, nil
	}
	return s.query(osvPackage{Name: pkg.Name, Ecosystem: pkg.Ecosystem}, pkg.Version)
}

// LookupDistroPackage is GetForDistroPackage for callers that want to
// trust the distro's answer: known reports whether OSV has any record of
// the package in that ecosystem at all. When it does, a CVE missing from
// the result is one the distro does not consider open for this version
// (fixed by a backport, or not affecting its build); when it does not,
// the package name or release is probably not one OSV tracks, and the
// caller should keep its upstream result.
//
// The query is sent without the version: a version rebuilt from a banner
// lacks the package epoch, which OSV would read as older than every fix.
// The returned entries are matched locally instead, where the epoch is
// handled (see compareDistroVersions).
func (s *OSVScanner) LookupDistroPackage(pkg DistroPackage) (vulns []Vulnerability, known bool, err error) {
	if pkg.Name == "" || pkg.Version == "" || pkg.Ecosystem == "" {
		return nil, false, nil
	}
	vulns, raw, err := s.lookup(osvPackage{Name: pkg.Name, Ecosystem: pkg.Ecosystem}, "", pkg.Version)
	return vulns, raw > 0, err
}

func (s *OSVScanner) query(pkg osvPackage, version string) ([]Vulnerability, error) {
	vulns, _, err := s.lookup(pkg, version, version)
	return vulns, err
}

// lookup asks OSV about pkg (at sendVersion, or every version when it is
// empty) and keeps the entries affecting matchVersion. raw is how many
// entries OSV returned before that filter.
func (s *OSVScanner) lookup(pkg osvPackage, sendVersion, matchVersion string) (vulns []Vulnerability, raw int, err error) {
	version := matchVersion
	query := osvQuery{
		Version: sendVersion,
		Package: pkg,
	}

	body, err := json.Marshal(query)
	if err != nil {
		return nil, 0, fmt.Errorf("osv: could not marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(context.Background(), "POST", osvApiUrl, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("osv: could not create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("osv: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, 0, fmt.Errorf("osv: api returned non-200 status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var osvResp osvResponse
	if err := json.NewDecoder(resp.Body).Decode(&osvResp); err != nil {
		return nil, 0, fmt.Errorf("osv: could not decode response: %w", err)
	}

	if len(osvResp.Vulns) == 0 {
		return nil, 0, nil
	}

	// One CVE comes back once per feed that tracks it (the CVE's own record,
	// Debian's, Alpine's, CleanStart's, ...), each with its own view of the
	// affected versions, and a distro bulletin (openSUSE-SU, MGASA) covers
	// several CVEs at once. Group the views under each CVE they cover (see
	// cveIDsOf) and judge the CVE on all of them together: one feed may only
	// know the fix on another branch than the version's, while another knows
	// the fix on its branch (see IsUpstreamVersionAffected).
	var order []string
	groups := make(map[string][]osvVulnerability)
	for _, v := range osvResp.Vulns {
		for _, id := range cveIDsOf(v) {
			if _, ok := groups[id]; !ok {
				order = append(order, id)
			}
			groups[id] = append(groups[id], v)
		}
	}

	var vulnerabilities []Vulnerability
	var uncertain []int
	for _, id := range order {
		var affected []osvAffected
		for _, v := range groups[id] {
			affected = append(affected, v.Affected...)
		}
		hit, certain := affectsVerdict(pkg, version, affected)
		if !hit {
			continue
		}
		if !certain && pkg.Ecosystem == "" && cveIDPattern.MatchString(id) {
			uncertain = append(uncertain, len(vulnerabilities))
		}
		row := Vulnerability{ID: id}
		for pass := 0; pass < 2 && row.Title == ""; pass++ {
			for _, v := range groups[id] {
				// A bulletin's score and summary are about all its CVEs at
				// once: use them only when no record is about this one alone.
				if pass == 0 && len(cveIDsOf(v)) > 1 {
					continue
				}
				if cvss := extractCVSSScore(v.Severity, v.DatabaseSpecific, v.Affected); cvss > row.CVSS {
					row.CVSS = cvss
				}
				if row.Title == "" {
					title := v.Summary
					if title == "" {
						title = v.Details
					}
					if len(title) > 100 {
						title = title[:97] + "..."
					}
					row.Title = title
				}
			}
		}
		vulnerabilities = append(vulnerabilities, row)
	}

	if len(uncertain) > 0 {
		vulnerabilities = s.dropRefuted(pkg.Name, version, vulnerabilities, uncertain)
	}
	return vulnerabilities, len(osvResp.Vulns), nil
}

type osvQuery struct {
	Version string     `json:"version,omitempty"`
	Package osvPackage `json:"package"`
}
type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem,omitempty"`
}
type osvResponse struct {
	Vulns []osvVulnerability `json:"vulns"`
}
type osvVulnerability struct {
	ID               string          `json:"id"`
	Aliases          []string        `json:"aliases"`
	Upstream         []string        `json:"upstream"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Severity         []osvSeverity   `json:"severity"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	Affected         []osvAffected   `json:"affected"`
}
type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package           osvPackage      `json:"package"`
	Ranges            []osvRange      `json:"ranges"`
	Versions          []string        `json:"versions,omitempty"`
	Severity          []osvSeverity   `json:"severity"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific,omitempty"`
}

// unimportant reports Debian's "unimportant" urgency: the security team
// judged the issue to have no security impact on Debian's build (it does
// not apply there, or it is not a vulnerability in practice) and will not
// fix it, so it stays "open" in the data forever.
func (a osvAffected) unimportant() bool {
	if len(a.EcosystemSpecific) == 0 {
		return false
	}
	var es struct {
		Urgency string `json:"urgency"`
	}
	return json.Unmarshal(a.EcosystemSpecific, &es) == nil && es.Urgency == "unimportant"
}

type osvRange struct {
	Type   string     `json:"type"`
	Repo   string     `json:"repo"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type osvDatabaseSpecific struct {
	CVSS *struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
}

// extractCVSSScore reads a numeric CVSS score for a vulnerability out of
// whichever of the several places an OSV feed might have put it. The
// top-level severity/database_specific fields cover most feeds (GHSA,
// Alpine, ...), but the Bitnami vulndb import ("BIT-*" IDs -- a large share
// of results for anything installed as a prebuilt package, e.g. Apache)
// carries its CVSS_V3 vector only under affected[].severity instead, so
// that is checked last as a fallback rather than left unread.
func extractCVSSScore(severities []osvSeverity, dbSpecific json.RawMessage, affected []osvAffected) float64 {
	if len(dbSpecific) > 4 {
		var specificData osvDatabaseSpecific
		if err := json.Unmarshal(dbSpecific, &specificData); err == nil {
			if specificData.CVSS != nil && specificData.CVSS.Score > 0 {
				return specificData.CVSS.Score
			}
		}
	}

	if score := maxCVSSV3(severities); score > 0 {
		return score
	}

	for _, a := range affected {
		if score := maxCVSSV3(a.Severity); score > 0 {
			return score
		}
	}

	return 0
}

func maxCVSSV3(severities []osvSeverity) float64 {
	var maxScore = 0.0
	for _, s := range severities {
		if s.Type == "CVSS_V3" && s.Score != "" {
			score := ParseAndCalculateCVSSv3(s.Score)
			if score > maxScore {
				maxScore = score
			}
		}
	}
	return maxScore
}

// affects applies the right version logic for how the lookup was scoped.
// A lookup by name alone gets every ecosystem's entries and is judged on
// upstream fixes (IsUpstreamVersionAffected); an ecosystem-scoped lookup
// is judged only on that ecosystem's own entries, since one record often
// carries several releases (Debian:12 and Debian:13 with different fixes).
//
// Either way only the entries for this package count: one record lists
// every package a CVE touches (Debian's record for Terrapin covers putty,
// erlang, libssh and a dozen more next to openssh).
func affects(pkg osvPackage, version string, affected []osvAffected) bool {
	hit, _ := affectsVerdict(pkg, version, affected)
	return hit
}

// affectsVerdict is affects, and whether the answer is certain (see
// upstreamVerdict). An ecosystem's own ranges are always certain.
func affectsVerdict(pkg osvPackage, version string, affected []osvAffected) (hit, certain bool) {
	if len(affected) == 0 {
		return true, false
	}
	var own []osvAffected
	for _, a := range affected {
		if !samePackage(a.Package.Name, pkg.Name) {
			continue
		}
		if pkg.Ecosystem != "" && a.Package.Ecosystem != "" && (a.Package.Ecosystem != pkg.Ecosystem || a.unimportant()) {
			continue
		}
		own = append(own, a)
	}
	if len(own) == 0 {
		return false, true
	}
	if pkg.Ecosystem == "" {
		return upstreamVerdict(version, own)
	}
	return IsVersionAffected(version, own), true
}

// samePackage matches an OSV entry's package name against the name tcpcat
// queried, allowing for the Debian source package name (apache: apache2).
// An entry without a name (a CVE record's own range) always matches.
func samePackage(entry, queried string) bool {
	if entry == "" || queried == "" || strings.EqualFold(entry, queried) {
		return true
	}
	if mapped, ok := debianSourcePackageNames[strings.ToLower(queried)]; ok && strings.EqualFold(entry, mapped) {
		return true
	}
	return false
}

const osvVulnURL = "https://api.osv.dev/v1/vulns/"

// dropRefuted checks the rows at idx, kept only on inferred evidence (see
// upstreamVerdict), against each CVE's own OSV record (see refutedBy). A row
// stays when that record cannot be fetched.
func (s *OSVScanner) dropRefuted(name, version string, rows []Vulnerability, idx []int) []Vulnerability {
	refuted := make([]bool, len(rows))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, i := range idx {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer func() { <-sem; wg.Done() }()
			rec, err := s.record(rows[i].ID)
			if err != nil {
				return
			}
			refuted[i] = refutedBy(name, version, rec)
		}(i)
	}
	wg.Wait()
	kept := rows[:0]
	for i, r := range rows {
		if !refuted[i] {
			kept = append(kept, r)
		}
	}
	return kept
}

// record fetches one OSV record by ID.
func (s *OSVScanner) record(id string) (osvVulnerability, error) {
	var v osvVulnerability
	req, err := http.NewRequestWithContext(context.Background(), "GET", osvVulnURL+url.PathEscape(id), nil)
	if err != nil {
		return v, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return v, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return v, fmt.Errorf("osv: %s: status %d", id, resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&v)
	return v, err
}

// refutedBy reports whether a CVE's own OSV record shows that version is
// not affected. The record's GIT ranges name the repository the flaw is in
// and, from its commit history, the release tags that carry it (Redis
// 7.4.0 to 7.4.5 for CVE-2025-49844). The version is not affected when:
//
//   - every range is in another project's repository: the flaw is in a
//     module or a fork (RedisBloom, Valkey) that distros package under the
//     same name, not in this product;
//   - the tags include releases of the version's branch, but not the
//     version, and the flaw has a fix: the branch got it before the
//     version. (Without a fix, a release newer than the record's analysis
//     is simply not listed yet.)
//   - every range starts at a given commit (not at the beginning of the
//     history) and ends with a fix, and the tags do not include the
//     version: the code that has the flaw never reached its branch.
//
// Without tags or GIT ranges, the record says nothing either way.
func refutedBy(name, version string, rec osvVulnerability) bool {
	want := normalizeTag(version, name)
	branch := branchOf(want)
	ownRanges, otherRanges := 0, 0
	tags, sameBranch := false, false
	fromStart, open := false, false
	for _, a := range rec.Affected {
		if a.Package.Ecosystem != "" {
			continue
		}
		own := false
		for _, r := range a.Ranges {
			if r.Type != "GIT" {
				continue
			}
			if !isProductRepo(r.Repo, name) {
				otherRanges++
				continue
			}
			own = true
			ownRanges++
			ended := false
			for _, e := range r.Events {
				if e.Introduced == "0" {
					fromStart = true
				}
				if e.Fixed != "" || e.LastAffected != "" || e.Limit != "" {
					ended = true
				}
			}
			if !ended {
				open = true
			}
		}
		if !own {
			continue
		}
		for _, tag := range a.Versions {
			t := normalizeTag(tag, name)
			if t == want {
				return false
			}
			tags = true
			if branchOf(t) == branch {
				sameBranch = true
			}
		}
	}
	switch {
	case ownRanges == 0:
		return otherRanges > 0
	case open:
		return false
	case sameBranch:
		return true
	default:
		return tags && !fromStart
	}
}

// productRepos names the source repository ("owner/name") of the products
// whose repository is not simply named after them.
var productRepos = map[string]string{
	"apache":        "apache/httpd",
	"dovecot":       "dovecot/core",
	"elasticsearch": "elastic/elasticsearch",
	"lighttpd":      "lighttpd/lighttpd1.4",
	"mariadb":       "mariadb/server",
	"mongodb":       "mongodb/mongo",
	"openssh":       "openssh/openssh-portable",
	"postgresql":    "postgres/postgres",
	"rabbitmq":      "rabbitmq/rabbitmq-server",
}

// isProductRepo reports whether a GIT range's repository URL is product's
// own: named after it ("github.com/redis/redis", ".../openssh.git") or the
// one productRepos gives.
func isProductRepo(repoURL, product string) bool {
	u := strings.ToLower(strings.TrimSuffix(strings.TrimRight(repoURL, "/"), ".git"))
	parts := strings.Split(u, "/")
	if len(parts) == 0 {
		return false
	}
	product = strings.ToLower(product)
	if parts[len(parts)-1] == product {
		return true
	}
	if r, ok := productRepos[product]; ok && len(parts) >= 2 {
		return parts[len(parts)-2]+"/"+parts[len(parts)-1] == r
	}
	return false
}

// normalizeTag turns a release tag ("v7.4.5", "release-1.25.3",
// "mariadb-10.11.6", "V_9_3_P2") into the version a banner shows
// ("7.4.5", "1.25.3", "10.11.6", "9.3p2").
func normalizeTag(tag, name string) string {
	t := strings.ToLower(tag)
	for _, p := range []string{strings.ToLower(name) + "-", "release-", "rel-", "v_", "v"} {
		if strings.HasPrefix(t, p) && len(t) > len(p) && t[len(p)] >= '0' && t[len(p)] <= '9' {
			t = t[len(p):]
			break
		}
	}
	t = strings.ReplaceAll(t, "_", ".")
	return dotBeforeLetter.ReplaceAllString(t, "$1")
}

var dotBeforeLetter = regexp.MustCompile(`\.([a-z])`)
