package vuln

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// rewriteTransport redirects every request to target's host, so OSVScanner's
// hardcoded osvApiUrl can be exercised against an httptest.Server.
type rewriteTransport struct {
	target *url.URL
}

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = t.target.Scheme
	req.URL.Host = t.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestOSVScanner(t *testing.T, handler http.HandlerFunc) *OSVScanner {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	return &OSVScanner{
		client: &http.Client{
			Transport: rewriteTransport{target: target},
			Timeout:   5 * time.Second,
		},
	}
}

func TestOSVScannerSourceName(t *testing.T) {
	if got := NewOSVScanner().SourceName(); got != "OSV API" {
		t.Errorf("SourceName() = %q, want %q", got, "OSV API")
	}
}

func TestOSVScannerGetForSoftwareEmptyArgs(t *testing.T) {
	s := NewOSVScanner()
	got, err := s.GetForSoftware("", "1.0.0")
	if err != nil || got != nil {
		t.Errorf("GetForSoftware with empty software = (%v, %v), want (nil, nil)", got, err)
	}
	got, err = s.GetForSoftware("nginx", "")
	if err != nil || got != nil {
		t.Errorf("GetForSoftware with empty version = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestOSVScannerGetForSoftwareNoVulns(t *testing.T) {
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(osvResponse{})
	})

	got, err := s.GetForSoftware("nginx", "1.20.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestOSVScannerGetForSoftwareFiltersUnaffectedVersions(t *testing.T) {
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		resp := osvResponse{Vulns: []osvVulnerability{
			{
				ID:      "GHSA-fixed",
				Summary: "fixed before target version",
				Affected: []osvAffected{{Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{
					{Introduced: "1.0.0"},
					{Fixed: "1.5.0"},
				}}}}},
			},
			{
				ID:      "GHSA-affected",
				Summary: "still affected at target version",
				Severity: []osvSeverity{
					{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				},
				Affected: []osvAffected{{Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{
					{Introduced: "1.5.0"},
				}}}}},
			},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, err := s.GetForSoftware("nginx", "2.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1: %+v", len(got), got)
	}
	if got[0].ID != "GHSA-affected" {
		t.Errorf("ID = %q, want GHSA-affected", got[0].ID)
	}
	if got[0].CVSS != 9.8 {
		t.Errorf("CVSS = %v, want 9.8", got[0].CVSS)
	}
}

func TestOSVScannerGetForSoftwareDedupesSameCVEAcrossVendorFeeds(t *testing.T) {
	// Real OSV traffic for a single piece of software routinely restates
	// the same underlying CVE under several vendor-specific IDs -- one
	// folding the CVE straight into its own ID (Alpine), another carrying
	// it only in its alias list (OSV's own "BIT-" feed) -- which used to
	// come back as duplicate, unlabeled rows instead of one real finding.
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		resp := osvResponse{Vulns: []osvVulnerability{
			{
				ID:      "ALPINE-CVE-2016-10009",
				Summary: "",
				Severity: []osvSeverity{
					{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				},
			},
			{
				ID:      "BIT-openssh-2016-10009",
				Aliases: []string{"CVE-2016-10009"},
				Summary: "OpenSSH ssh-agent search path issue",
			},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, err := s.GetForSoftware("openssh", "6.6.1p1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1 (deduped): %+v", len(got), got)
	}
	if got[0].ID != "CVE-2016-10009" {
		t.Errorf("ID = %q, want CVE-2016-10009", got[0].ID)
	}
	// The first occurrence had no title but the CVSS; the second had the
	// title but no CVSS -- the merged row should carry both.
	if got[0].Title != "OpenSSH ssh-agent search path issue" {
		t.Errorf("Title = %q, want the title from the second (aliased) entry", got[0].Title)
	}
	if got[0].CVSS != 9.8 {
		t.Errorf("CVSS = %v, want 9.8 from the first entry", got[0].CVSS)
	}
}

func TestOSVScannerGetForSoftwareKeepsRawIDWhenNoCVEMapping(t *testing.T) {
	// A vendor errata bulletin with no CVE anywhere (id or aliases) has
	// nothing to normalize to, so it must still surface under its own
	// native ID rather than being dropped.
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		resp := osvResponse{Vulns: []osvVulnerability{
			{ID: "MGASA-2020-0123", Summary: "Mageia security advisory with no CVE mapping"},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, err := s.GetForSoftware("apache", "2.4.7")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].ID != "MGASA-2020-0123" {
		t.Errorf("got %+v, want a single entry with ID MGASA-2020-0123", got)
	}
}

func TestCanonicalCVEID(t *testing.T) {
	tests := []struct {
		name string
		v    osvVulnerability
		want string
	}{
		{"CVE embedded in the id itself", osvVulnerability{ID: "ALPINE-CVE-2016-10009"}, "CVE-2016-10009"},
		{"CVE only in aliases", osvVulnerability{ID: "BIT-apache-2020-11985", Aliases: []string{"CVE-2020-11985"}}, "CVE-2020-11985"},
		{"id wins over a different aliased CVE", osvVulnerability{ID: "DEBIAN-CVE-2000-0992", Aliases: []string{"CVE-1999-9999"}}, "CVE-2000-0992"},
		{"no CVE anywhere falls back to the raw id", osvVulnerability{ID: "MGASA-2020-0123", Aliases: []string{"MGASA-2020-0123"}}, "MGASA-2020-0123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := canonicalCVEID(tt.v); got != tt.want {
				t.Errorf("canonicalCVEID(%+v) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestOSVScannerGetForSoftwareTruncatesLongTitle(t *testing.T) {
	longDetails := strings.Repeat("x", 150)
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		resp := osvResponse{Vulns: []osvVulnerability{
			{ID: "GHSA-long", Details: longDetails},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, err := s.GetForSoftware("nginx", "1.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1", len(got))
	}
	if len(got[0].Title) != 100 || !strings.HasSuffix(got[0].Title, "...") {
		t.Errorf("Title = %q (len %d), want 100 chars ending in ...", got[0].Title, len(got[0].Title))
	}
}

func TestOSVScannerGetForSoftwareNon200(t *testing.T) {
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	})

	_, err := s.GetForSoftware("nginx", "1.0.0")
	if err == nil {
		t.Fatal("expected an error for a non-200 response")
	}
}

func TestOSVScannerGetForSoftwareBadJSON(t *testing.T) {
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	})

	_, err := s.GetForSoftware("nginx", "1.0.0")
	if err == nil {
		t.Fatal("expected a decode error for malformed JSON")
	}
}

func TestExtractCVSSScore(t *testing.T) {
	tests := []struct {
		name       string
		severities []osvSeverity
		dbSpecific json.RawMessage
		affected   []osvAffected
		want       float64
	}{
		{
			name:       "database_specific score takes priority",
			severities: []osvSeverity{{Type: "CVSS_V3", Score: "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}},
			dbSpecific: json.RawMessage(`{"cvss":{"score":7.5}}`),
			want:       7.5,
		},
		{
			name:       "falls back to computing from CVSS_V3 severity vector",
			severities: []osvSeverity{{Type: "CVSS_V3", Score: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			dbSpecific: nil,
			want:       9.8,
		},
		{
			name:       "ignores non-CVSS_V3 severities",
			severities: []osvSeverity{{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:C/I:C/A:C"}},
			dbSpecific: nil,
			want:       0.0,
		},
		{
			name:       "no severity data at all",
			severities: nil,
			dbSpecific: nil,
			want:       0.0,
		},
		{
			// The Bitnami vulndb import ("BIT-*" OSV IDs) is the only CVSS
			// source for a large share of real-world results (see the
			// package-level comment on extractCVSSScore) and keeps its
			// vector under affected[].severity instead of the top level.
			name:       "falls back to affected[].severity when nothing else has it",
			severities: nil,
			dbSpecific: json.RawMessage(`{"cpes":["cpe:2.3:a:apache:http_server:*"],"severity":"High"}`),
			affected: []osvAffected{{
				Severity: []osvSeverity{{Type: "CVSS_V3", Score: "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}},
			}},
			want: 7.5,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractCVSSScore(tt.severities, tt.dbSpecific, tt.affected); got != tt.want {
				t.Errorf("extractCVSSScore() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOSVScannerGetForDistroPackageSendsEcosystem(t *testing.T) {
	var gotQuery osvQuery
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotQuery)
		resp := osvResponse{Vulns: []osvVulnerability{
			{
				ID: "DEBIAN-CVE-2024-21096",
				Affected: []osvAffected{{Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{
					{Introduced: "0"},
					{Fixed: "1:10.11.11-0+deb12u1"},
				}}}}},
			},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, err := s.GetForDistroPackage(DistroPackage{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0+deb12u1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotQuery.Package.Ecosystem != "Debian:12" || gotQuery.Package.Name != "mariadb" {
		t.Errorf("query sent package = %+v, want ecosystem=Debian:12 name=mariadb", gotQuery.Package)
	}
	if len(got) != 1 || got[0].ID != "CVE-2024-21096" {
		t.Errorf("got %+v, want a single CVE-2024-21096 result", got)
	}
}

func TestOSVScannerGetForDistroPackageEmptyArgs(t *testing.T) {
	s := NewOSVScanner()
	for _, pkg := range []DistroPackage{
		{Name: "", Version: "1.0", Ecosystem: "Debian:12"},
		{Name: "x", Version: "", Ecosystem: "Debian:12"},
		{Name: "x", Version: "1.0", Ecosystem: ""},
	} {
		if got, err := s.GetForDistroPackage(pkg); err != nil || got != nil {
			t.Errorf("GetForDistroPackage(%+v) = (%v, %v), want (nil, nil)", pkg, got, err)
		}
	}
}

func TestOSVScannerLookupDistroPackageMatchesLocallyAndReportsKnown(t *testing.T) {
	var gotQuery osvQuery
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotQuery)
		resp := osvResponse{Vulns: []osvVulnerability{
			{ID: "DEBIAN-CVE-2023-38408", Affected: []osvAffected{
				{Package: osvPackage{Name: "openssh", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:9.2p1-2+deb12u1"}}}}},
				{Package: osvPackage{Name: "openssh", Ecosystem: "Debian:13"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:9.3p2-1"}}}}},
			}},
			{ID: "DEBIAN-CVE-2099-0001", Affected: []osvAffected{
				{Package: osvPackage{Name: "openssh", Ecosystem: "Debian:13"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:10.0p2-7+deb13u5"}}}}},
			}},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	})

	got, known, err := s.LookupDistroPackage(DistroPackage{Ecosystem: "Debian:13", Name: "openssh", Version: "10.0p2-7+deb13u4"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotQuery.Version != "" {
		t.Errorf("query sent version %q; an epoch-less banner version must be matched locally", gotQuery.Version)
	}
	if !known {
		t.Error("known = false, want true: OSV returned records for the package")
	}
	if len(got) != 1 || got[0].ID != "CVE-2099-0001" {
		t.Errorf("got %+v, want only CVE-2099-0001 (fixed in a later backport)", got)
	}
}

func TestOSVScannerLookupDistroPackageUnknownPackage(t *testing.T) {
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(osvResponse{})
	})
	got, known, err := s.LookupDistroPackage(DistroPackage{Ecosystem: "Debian:13", Name: "nosuchpkg", Version: "1.0-1"})
	if err != nil || known || got != nil {
		t.Errorf("LookupDistroPackage = (%v, %v, %v), want (nil, false, nil)", got, known, err)
	}
}

func TestAffectsOnlyCountsThisPackagesEntries(t *testing.T) {
	// Debian's record for CVE-2023-48795 (Terrapin) as returned to an
	// openssh lookup: openssh is fixed in 1:9.6p1-1, while another package
	// in the same record has no fix and one is marked unimportant.
	affected := []osvAffected{
		{Package: osvPackage{Name: "openssh", Ecosystem: "Debian:13"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:9.6p1-1"}}}}},
		{Package: osvPackage{Name: "erlang", Ecosystem: "Debian:13"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1:25.3.2.8+dfsg-1"}}}}},
		{Package: osvPackage{Name: "dropbear", Ecosystem: "Debian:13"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}}},
	}
	if affects(osvPackage{Name: "openssh", Ecosystem: "Debian:13"}, "10.0p2-7+deb13u4", affected) {
		t.Error("Debian:13 openssh 10.0p2 matched another package's open entry")
	}
	if affects(osvPackage{Name: "openssh"}, "10.0p2", affected) {
		t.Error("upstream openssh 10.0p2 took another package's fix (erlang 25.3) as its own")
	}
	if !affects(osvPackage{Name: "openssh"}, "9.5p1", affected) {
		t.Error("upstream openssh 9.5p1 is before the 9.6p1 fix and should match")
	}
}

func TestAffectsSkipsDebianUnimportant(t *testing.T) {
	unimportant := osvAffected{
		Package:           osvPackage{Name: "openssh", Ecosystem: "Debian:13"},
		Ranges:            []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
		EcosystemSpecific: json.RawMessage(`{"urgency": "unimportant"}`),
	}
	if affects(osvPackage{Name: "openssh", Ecosystem: "Debian:13"}, "10.0p2-7+deb13u4", []osvAffected{unimportant}) {
		t.Error("an entry Debian marks unimportant (no fix planned, no impact on its build) was reported")
	}
	if affects(osvPackage{Name: "openssh"}, "10.0p2", []osvAffected{unimportant}) {
		t.Error("an unimportant entry with no fix made every upstream version affected")
	}
	if !unimportant.unimportant() {
		t.Error("urgency not parsed")
	}
}

// TestOSVScannerChecksInferredMatchesAgainstTheCVERecord replays a name-only
// Redis lookup, trimmed from real OSV data, for a 7.4 release that no
// distribution ships: most CVEs only have fixes on other branches, so the
// verdict is inferred and each CVE's own record has the last word.
func TestOSVScannerChecksInferredMatchesAgainstTheCVERecord(t *testing.T) {
	distro := func(eco, fixed string) osvAffected {
		events := []osvEvent{{Introduced: "0"}}
		if fixed != "" {
			events = append(events, osvEvent{Fixed: fixed})
		}
		return osvAffected{Package: osvPackage{Name: "redis", Ecosystem: eco},
			Ranges: []osvRange{{Type: "ECOSYSTEM", Events: events}}}
	}
	git := func(repo string, events []osvEvent, tags ...string) osvAffected {
		return osvAffected{Ranges: []osvRange{{Type: "GIT", Repo: repo, Events: events}}, Versions: tags}
	}
	query := osvResponse{Vulns: []osvVulnerability{
		// Fixed on the 7.4 branch itself: decided without the record.
		{ID: "CLEANSTART-2026-NI16079", Aliases: []string{"CVE-2025-49844"},
			Affected: []osvAffected{distro("CleanStart", "7.4.6-r0"), distro("CleanStart", "8.0.4-r0")}},
		// Fixed in 8.0.2 by distros, in 7.4.4 upstream.
		{ID: "BELL-CVE-2025-27151", Aliases: []string{"CVE-2025-27151"},
			Affected: []osvAffected{distro("Alpaquita:stream", "8.0.2-r0"), distro("Debian:12", "5:7.0.15-1~deb12u5")}},
		// A command that only exists from 8.2.
		{ID: "openSUSE-SU-2025:15698-1", Upstream: []string{"CVE-2025-62507"},
			Affected: []osvAffected{distro("openSUSE:Tumbleweed", "8.2.3-1.1")}},
		// One bulletin for flaws in the server and in a bundled module.
		{ID: "openSUSE-SU-2026:10711-1", Upstream: []string{"CVE-2026-23479", "CVE-2026-23631", "CVE-2026-25589"},
			Affected: []osvAffected{distro("openSUSE:Tumbleweed", "8.6.3-1.1")}},
		{ID: "UBUNTU-CVE-2026-25589", Aliases: []string{"CVE-2026-25589"},
			Affected: []osvAffected{distro("Ubuntu:24.04:LTS", "")}},
	}}
	records := map[string]osvVulnerability{
		"CVE-2025-27151": {ID: "CVE-2025-27151", Affected: []osvAffected{git("https://github.com/redis/redis",
			[]osvEvent{{Introduced: "d375595d"}, {Fixed: "080b99d9"}, {Introduced: "c9d29f6a"}, {Fixed: "08961e16"}},
			"8.0.1", "8.0.0", "7.4.3", "7.4.2", "7.4.1", "7.4.0")}},
		"CVE-2025-62507": {ID: "CVE-2025-62507", Affected: []osvAffected{git("https://github.com/redis/redis",
			[]osvEvent{{Introduced: "4fa8bf35"}, {Fixed: "ceb01e15"}}, "8.2.2", "8.2.1", "8.2.0")}},
		"CVE-2026-25589": {ID: "CVE-2026-25589", Affected: []osvAffected{git("https://github.com/redisbloom/redisbloom",
			[]osvEvent{{Introduced: "0"}, {Fixed: "7aa71f3a"}}, "v2.8.17", "v2.8.16")}},
		// "from 7.2.0 until 8.6.3": no tags to say otherwise.
		"CVE-2026-23479": {ID: "CVE-2026-23479", Affected: []osvAffected{git("https://github.com/redis/redis",
			[]osvEvent{{Introduced: "29622276"}, {Fixed: "bd3b38d4"}})}},
		// CVE-2026-23631's record cannot be fetched: the row stays.
	}
	var fetched []string
	var mu sync.Mutex
	s := newTestOSVScanner(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			mu.Lock()
			fetched = append(fetched, id)
			mu.Unlock()
			rec, ok := records[id]
			if !ok {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		_ = json.NewEncoder(w).Encode(query)
	})

	got, err := s.GetForSoftware("redis", "7.4.12")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range got {
		ids = append(ids, v.ID)
	}
	if want := "CVE-2026-23479 CVE-2026-23631"; strings.Join(ids, " ") != want {
		t.Errorf("got %v, want %s", ids, want)
	}
	sort.Strings(fetched)
	if want := "CVE-2025-27151 CVE-2025-62507 CVE-2026-23479 CVE-2026-23631 CVE-2026-25589"; strings.Join(fetched, " ") != want {
		t.Errorf("fetched records %v, want only the inferred matches: %s", fetched, want)
	}
}

func TestRefutedBy(t *testing.T) {
	redis := "https://github.com/redis/redis"
	rec := func(repo string, events []osvEvent, tags ...string) osvVulnerability {
		return osvVulnerability{Affected: []osvAffected{{Ranges: []osvRange{{Type: "GIT", Repo: repo, Events: events}}, Versions: tags}}}
	}
	fixed := []osvEvent{{Introduced: "0"}, {Fixed: "abc"}}
	tests := []struct {
		name, version string
		rec           osvVulnerability
		want          bool
	}{
		{"the version is listed", "7.4.3", rec(redis, fixed, "7.4.3", "7.4.2"), false},
		{"its branch is listed, without it", "7.4.12", rec(redis, fixed, "7.4.3", "7.4.2"), true},
		{"its branch is listed, but nothing is fixed yet", "7.4.12", rec(redis, []osvEvent{{Introduced: "0"}}, "7.4.3"), false},
		{"another branch, from the start of the history", "7.4.12", rec(redis, fixed, "8.6.2", "8.6.1"), false},
		{"another branch, from a later commit", "7.4.12", rec(redis, []osvEvent{{Introduced: "def"}, {LastAffected: "abc"}}, "8.2.2"), true},
		{"another project only", "7.4.12", rec("https://github.com/valkey-io/valkey", fixed, "8.1.5"), true},
		{"no GIT ranges", "7.4.12", osvVulnerability{Affected: []osvAffected{{Ranges: []osvRange{{Type: "SEMVER"}}}}}, false},
		{"tags with a prefix", "1.31.6", rec("https://github.com/nginx/nginx", []osvEvent{{Introduced: "def"}, {Fixed: "abc"}}, "release-1.31.6"), false},
	}
	for _, tt := range tests {
		name := "redis"
		if strings.Contains(tt.name, "prefix") {
			name = "nginx"
		}
		if got := refutedBy(name, tt.version, tt.rec); got != tt.want {
			t.Errorf("%s: refutedBy(%q) = %v, want %v", tt.name, tt.version, got, tt.want)
		}
	}
}

func TestIsProductRepo(t *testing.T) {
	for _, tt := range []struct {
		repo, product string
		want          bool
	}{
		{"https://github.com/redis/redis", "redis", true},
		{"https://github.com/redisbloom/redisbloom", "redis", false},
		{"https://github.com/apache/httpd.git", "apache", true},
		{"https://github.com/apache/tomcat", "apache", false},
		{"https://anongit.mindrot.org/openssh.git", "openssh", true},
		{"https://github.com/openssh/openssh-portable/", "openssh", true},
		{"https://github.com/MariaDB/server", "mariadb", true},
	} {
		if got := isProductRepo(tt.repo, tt.product); got != tt.want {
			t.Errorf("isProductRepo(%q, %q) = %v, want %v", tt.repo, tt.product, got, tt.want)
		}
	}
}

func TestNormalizeTag(t *testing.T) {
	for _, tt := range [][3]string{
		{"7.4.5", "redis", "7.4.5"},
		{"v2.8.17", "redisbloom", "2.8.17"},
		{"release-1.31.6", "nginx", "1.31.6"},
		{"mariadb-10.11.6", "mariadb", "10.11.6"},
		{"V_9_3_P2", "openssh", "9.3p2"},
	} {
		if got := normalizeTag(tt[0], tt[1]); got != tt[2] {
			t.Errorf("normalizeTag(%q) = %q, want %q", tt[0], got, tt[2])
		}
	}
}
