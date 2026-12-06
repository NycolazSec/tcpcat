package vuln

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

func tokenizer(version string) []string {
	var parts []string
	s := version
	for s != "" {

		i := strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsDigit(r) || unicode.IsLetter(r)
		})
		if i == -1 {
			break
		}
		s = s[i:]

		isDigit := unicode.IsDigit(rune(s[0]))
		j := strings.IndexFunc(s, func(r rune) bool {
			return (isDigit && !unicode.IsDigit(r)) || (!isDigit && !unicode.IsLetter(r))
		})

		if j == -1 {
			parts = append(parts, s)
			s = ""
		} else {
			parts = append(parts, s[:j])
			s = s[j:]
		}
	}
	return parts
}

func CompareVersions(v1, v2 string) int {
	parts1 := tokenizer(v1)
	parts2 := tokenizer(v2)

	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}

	for i := 0; i < maxLen; i++ {
		p1 := ""
		if i < len(parts1) {
			p1 = parts1[i]
		}
		p2 := ""
		if i < len(parts2) {
			p2 = parts2[i]
		}

		num1, err1 := strconv.Atoi(p1)
		num2, err2 := strconv.Atoi(p2)

		if err1 == nil && err2 == nil {
			if num1 < num2 {
				return -1
			}
			if num1 > num2 {
				return 1
			}
			continue
		}

		if p1 < p2 {
			return -1
		}
		if p1 > p2 {
			return 1
		}
	}
	return 0
}

func IsVersionAffected(targetVersion string, affected []osvAffected) bool {
	if len(affected) == 0 {
		return true
	}

	for _, a := range affected {
		// A distro ecosystem entry (Debian/Ubuntu/...) commonly lists the
		// exact affected dpkg versions directly, alongside (or instead of)
		// a range -- an exact hit here is authoritative regardless of
		// whether CompareVersions' generic tokenizer would have ordered
		// the range boundaries correctly for dpkg's epoch:upstream-revision
		// scheme (it doesn't handle "~" pre-release ordering).
		for _, v := range a.Versions {
			if v == targetVersion {
				return true
			}
		}

		for _, r := range a.Ranges {
			// SEMVER covers most OSV feeds (GHSA, npm, PyPI, ...). ECOSYSTEM
			// is what Debian/Ubuntu's own OSV export uses for dpkg version
			// strings (e.g. "1:10.11.6-0+deb12u1") instead -- same
			// introduced/fixed event structure, just a different version
			// syntax, so the same walk applies.
			if r.Type == "SEMVER" || r.Type == "ECOSYSTEM" {
				// Events are ordered per the OSV schema (introduced, then an
				// optional later fixed, possibly repeating). A version is
				// affected once it reaches an "introduced" boundary, and
				// stops being affected once it reaches (not merely
				// approaches) the "fixed" boundary that follows it.
				cmp := CompareVersions
				if r.Type == "ECOSYSTEM" {
					cmp = compareDistroVersions
				}
				isIntroduced := false
				for _, event := range r.Events {
					if event.Introduced != "" && cmp(targetVersion, event.Introduced) >= 0 {
						isIntroduced = true
					}
					if event.Fixed != "" && cmp(targetVersion, event.Fixed) >= 0 {
						isIntroduced = false
					}
					// last_affected is inclusive: the version itself is still
					// affected, anything after it is not.
					if event.LastAffected != "" && cmp(targetVersion, event.LastAffected) > 0 {
						isIntroduced = false
					}
				}
				if isIntroduced {
					return true
				}
			}
		}
	}
	return false
}

// compareDistroVersions compares two distro package versions. A version
// rebuilt from a service banner never carries the package's epoch (the
// "1:" of OpenSSH's "1:10.0p2-7+deb13u4"), so when only the boundary has
// one, the target is read as having the same epoch: comparing "10.0p2-..."
// token by token against "1:9.3p2-1" would otherwise start with 10 vs 1.
func compareDistroVersions(target, boundary string) int {
	if i := strings.Index(boundary, ":"); i > 0 && !strings.Contains(target, ":") && isDigits(boundary[:i]) {
		target = boundary[:i+1] + target
	}
	return CompareVersions(target, boundary)
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// distroEcosystemPrefixes are the OSV ecosystems whose versions describe a
// build of the upstream project: a distribution's own package, or a vendor's
// image of it (Bitnami, CleanStart, Docker Hardened Images, ...). Language
// ecosystems (PyPI, npm, ...) are not here: a package there with the same
// name is another product, like the "redis" client libraries.
var distroEcosystemPrefixes = []string{
	"AlmaLinux", "Alpaquita", "Alpine", "Azure Linux", "BellSoft Hardened Containers", "Bitnami", "Chainguard",
	"CleanStart", "Debian", "Docker Hardened Images", "Echo", "Mageia", "MinimOS", "Minimus", "openEuler",
	"openSUSE", "Photon OS", "Red Hat", "Rocky Linux", "Root", "SUSE", "TuxCare", "Ubuntu", "Wolfi",
}

func isDistroEcosystem(ecosystem string) bool {
	for _, p := range distroEcosystemPrefixes {
		if strings.HasPrefix(ecosystem, p) {
			return true
		}
	}
	return false
}

// upstreamPart strips the packaging from a distro version: the epoch
// ("1:"), the package revision ("-7+deb13u4", "-r0", "-19.el9") and
// repack markers ("+dfsg", "~rc1"), leaving the upstream release, e.g.
// "1:9.3p2-1" -> "9.3p2", "9.3_p2-r0" -> "9.3_p2".
func upstreamPart(v string) string {
	if i := strings.Index(v, ":"); i > 0 && isDigits(v[:i]) {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	if i := strings.IndexAny(v, "+~"); i > 0 {
		v = v[:i]
	}
	return v
}

// IsUpstreamVersionAffected decides whether an upstream version (as read
// from a banner with no distro packaging suffix, e.g. OpenSSH "10.0p2" or
// Redis "7.4.12") is affected, given every OSV entry for one CVE fetched by
// package name alone. Such a lookup returns every ecosystem's view of the
// CVE, and most of them describe something else:
//
//   - a distro entry's ranges are in that distro's package versions. Its fix
//     is often a backport ("1:9.6p1-3ubuntu13.5", "5:7.0.15-1~deb12u6"):
//     the old upstream number carries a patch, which says nothing about
//     which upstream release fixed it. Only a fix shipped as a new upstream
//     release (see plainRelease) is.
//   - a project maintains several branches at once (Redis 7.4 and 8.0,
//     MariaDB 10.11 and 11.8), and each gets its own fix: 7.4.6 fixed a flaw
//     that 8.0 fixed in 8.0.4. The highest fix any distro shipped is not the
//     fix of every branch.
//   - a language ecosystem entry (PyPI, npm, ...) is another product that
//     shares the name.
//
// So, from the upstream releases that carried a fix:
//
//   - a fix on the version's own branch (same major.minor) decides: the
//     version is affected below the first one;
//   - fixes only on later branches mean the fix came after this version;
//   - fixes on earlier branches (alone, or with later ones) mean this
//     branch was most likely fixed too: not reported, rather than reporting
//     every flaw ever fixed elsewhere.
//
// With no fix released anywhere, the version is affected only when an entry
// lists a release of its branch as affected. Entries without an ecosystem
// (the CVE's own record) are evaluated as before. The inferred answers (see
// upstreamVerdict) are checked against the CVE's own record by the caller
// (see refutedBy).
func IsUpstreamVersionAffected(target string, affected []osvAffected) bool {
	hit, _ := upstreamVerdict(target, affected)
	return hit
}

// upstreamVerdict is IsUpstreamVersionAffected, and whether the answer is
// certain: it is when a range in upstream versions or a fix on the
// version's own branch decided it, not when it was inferred from fixes on
// other branches or from a release of the branch still listed as open.
func upstreamVerdict(target string, affected []osvAffected) (hit, certain bool) {
	if len(affected) == 0 {
		return true, false
	}
	type fix struct{ introduced, fixed string }
	var fixes []fix
	var openVersions []string
	for _, a := range affected {
		eco := a.Package.Ecosystem
		if eco == "" {
			if IsVersionAffected(target, []osvAffected{a}) {
				return true, true
			}
			continue
		}
		if !isDistroEcosystem(eco) || a.unimportant() {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
				continue
			}
			introduced, fixedAny := "0", false
			for _, e := range r.Events {
				switch {
				case e.Introduced != "":
					introduced = "0"
					if e.Introduced != "0" {
						introduced = upstreamPart(e.Introduced)
					}
				case e.Fixed != "" && e.Fixed != "0":
					fixedAny = true
					if up, ok := plainRelease(e.Fixed); ok {
						fixes = append(fixes, fix{introduced, up})
					}
				}
			}
			if !fixedAny {
				openVersions = append(openVersions, a.Versions...)
			}
		}
	}
	branch := branchOf(target)
	var sameBranch []string
	lower, higher := false, false
	for _, f := range fixes {
		if f.introduced != "0" && CompareVersions(target, f.introduced) < 0 {
			continue // the flaw came after this version
		}
		switch c := CompareVersions(branchOf(f.fixed), branch); {
		case c == 0:
			sameBranch = append(sameBranch, f.fixed)
		case c < 0:
			lower = true
		default:
			higher = true
		}
	}
	if len(sameBranch) > 0 {
		first := sameBranch[0]
		for _, f := range sameBranch[1:] {
			if CompareVersions(f, first) < 0 {
				first = f
			}
		}
		return CompareVersions(target, first) < 0, true
	}
	if lower || higher {
		return higher && !lower, false
	}
	for _, v := range openVersions {
		if CompareVersions(branchOf(upstreamPart(v)), branch) == 0 {
			return true, false
		}
	}
	return false, false
}

// plainRevision matches the package revisions that ship an upstream release
// as it is: Debian's first upload ("-1") or a new upstream release in a
// stable distribution ("-0+deb12u1", "-0ubuntu0.24.04.1"), Alpine-style
// "-r0", openSUSE's "-1.1", Mageia's "-1.mga9", or none at all (Bitnami).
// Any other revision may carry a backported patch.
var plainRevision = regexp.MustCompile(`^(|0|1|r0|e0|1\.1|1\.mga\d+|0\+deb\d+u1|0ubuntu0\.\d+\.\d+\.1)$`)

// plainRelease returns the upstream release a distro version ships when it
// ships it unpatched ("1:9.3p2-1" -> "9.3p2"), and false for a backport
// ("1:8.9p1-3ubuntu0.3", "5:7.0.15-1~deb12u6") or a downgrade ("+really").
func plainRelease(v string) (string, bool) {
	s := v
	if i := strings.Index(s, ":"); i > 0 && isDigits(s[:i]) {
		s = s[i+1:]
	}
	if strings.Contains(s, "really") {
		return "", false
	}
	up, rev := s, ""
	if i := strings.LastIndex(s, "-"); i > 0 {
		up, rev = s[:i], s[i+1:]
	}
	if !plainRevision.MatchString(rev) {
		return "", false
	}
	if i := strings.IndexAny(up, "+~"); i > 0 {
		up = up[:i]
	}
	return up, up != ""
}

// branchOf is a version's release branch: its first two numbers ("7.4.12"
// -> "7.4", "10.0p2" -> "10.0"). A single number is its own branch.
func branchOf(v string) string {
	nums := leadingNumbers.FindAllString(v, 2)
	return strings.Join(nums, ".")
}

var leadingNumbers = regexp.MustCompile(`\d+`)
