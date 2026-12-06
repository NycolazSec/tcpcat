package service

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// knownTLSPorts are ports that speak TLS implicitly (no STARTTLS upgrade),
// so a TLS handshake -- and JARM under --jarm -- is worth attempting there
// even before any banner. Beyond 443/8443 this covers the common alternate
// HTTPS ports and other implicit-TLS services, so the fast (--ebpf) scan's
// findings on non-standard ports still get fingerprinted.
var knownTLSPorts = map[int]bool{
	443: true, 8443: true, 9443: true, 4443: true, 10443: true, // HTTPS + alternates
	465: true, 993: true, 995: true, // SMTPS, IMAPS, POP3S
	563: true, 636: true, 989: true, 990: true, 992: true, 994: true, // NNTPS, LDAPS, FTPS, TelnetS, IRCS
	853:  true, // DNS over TLS
	5061: true, // SIP over TLS
	4911: true, // Niagara Fox over TLS (OT)
}

type ServiceInfo struct {
	Name        string           `json:"name"`
	Version     string           `json:"version,omitempty"`
	Banner      string           `json:"banner,omitempty"`
	OS          string           `json:"os,omitempty"`
	TLS         *TLSInfo         `json:"tls,omitempty"`
	JARM        *JARMInfo        `json:"jarm,omitempty"`
	HTTPPosture *HTTPPostureInfo `json:"http_posture,omitempty"`
	SSHPosture  *SSHPostureInfo  `json:"ssh_posture,omitempty"`
	// Findings is a small, generic slot for a plain-language observation a
	// protocol probe wants surfaced as its own console line (e.g. "SSL not
	// offered", "SMBv1 (insecure) is enabled") -- distinct from Banner
	// (the service's own version string) and from the TLS/HTTPPosture
	// substructures' own typed Warnings, for probes that don't have one.
	Findings []string `json:"findings,omitempty"`
}

var osRegexps = map[string]*regexp.Regexp{
	"ubuntu":  regexp.MustCompile(`(?i)ubuntu|ubuntudeb`),
	"debian":  regexp.MustCompile(`(?i)debian|deb`),
	"alpine":  regexp.MustCompile(`(?i)alpine`),
	"centos":  regexp.MustCompile(`(?i)centos`),
	"amazon":  regexp.MustCompile(`(?i)amazon linux|amzn`),
	"windows": regexp.MustCompile(`(?i)windows|winnt`),
	"freebsd": regexp.MustCompile(`(?i)freebsd`),
}

// DetectService probes one open port. hostname is the name the target was
// originally asked for, or empty when it was given as a bare address; it
// is only used to address name-based virtual hosts correctly (TLS SNI and
// the HTTP Host header), never to choose what to connect to -- every
// probe below dials ip itself.
func DetectService(ip string, port int, timeout time.Duration, insecureSkipVerify bool, hostname string, jarmEnabled bool, otProbe bool) ServiceInfo {
	info := ServiceInfo{
		Name: "unknown",
	}

	// Opt-in OT identification (--ot-probe): a single well-formed, read-only
	// protocol query that pulls an exact vendor/product/version from an
	// industrial device. Runs its own dial to completion, like every other
	// probe here. On success it is authoritative; on failure we fall through
	// to the normal passive flow, which still names the port by number.
	if otProbe {
		if name, version, banner, ok := probeOTService(ip, port, timeout); ok {
			info.Name = name
			info.Version = version
			info.Banner = banner
			return info
		}
	}

	// Run the dedicated TLS probe -- its own independent dial, handshake,
	// and close -- fully to completion before opening the connection the
	// rest of this function reuses below. Doing it any later (e.g. inline
	// inside the isTLS branch further down, while the main `conn` is still
	// open) means two simultaneous connections to the same port: harmless
	// against most servers, but against a target that only services one
	// connection at a time, the main `conn` sits accepted-but-idle
	// (waiting on a ClientHello the passive banner read never sends)
	// and starves probeTLS's own connection out of the accept queue until
	// it times out.
	// Attempt a TLS handshake on well-known TLS ports always, and on ANY
	// open port when the user asked for thorough TLS fingerprinting (--jarm).
	// The latter is what lets JARM cover a TLS service the fast --ebpf scan
	// turned up on a non-standard port (e.g. 9443, an OT TLS port) instead
	// of only 443/8443. probeTLS returns nil when the port isn't really TLS,
	// so a wrong guess just costs one quick failed handshake.
	var tlsInfo *TLSInfo
	if knownTLSPorts[port] || jarmEnabled {
		tlsInfo = probeTLS(ip, port, timeout, hostname)
		if tlsInfo != nil {
			tlsInfo.SupportedVersions = probeSupportedTLSVersions(ip, port, timeout, hostname)
			for _, v := range tlsInfo.SupportedVersions {
				if v == "TLS 1.0" || v == "TLS 1.1" {
					tlsInfo.Weak = true
					tlsInfo.Warnings = append(tlsInfo.Warnings,
						fmt.Sprintf("also accepts a downgrade to %s (legacy protocol still enabled)", v))
				}
			}
		}
	}

	// TLS is treated as present on a known TLS port (as before) or wherever a
	// handshake actually completed -- the authoritative signal for JARM.
	isTLSPort := knownTLSPorts[port] || tlsInfo != nil

	// JARM is opt-in (10 extra connections/handshakes per TLS port, with
	// deliberately non-standard ClientHellos) -- same discipline as the
	// probes above: its own independent connections, run to completion
	// before the main `conn` below ever opens.
	var jarmInfo *JARMInfo
	if isTLSPort && jarmEnabled {
		jarmInfo = ProbeJARM(ip, port, timeout, hostname)
	}

	// Attach TLS/JARM to the result here, for every TLS port -- not only the
	// web-port branch further down, which used to be the sole place these
	// were set and so dropped them on a non-standard TLS port.
	info.TLS = tlsInfo
	info.JARM = jarmInfo

	if tlsInfo != nil && tlsInfo.CertFingerprint != "" {
		jarmHash := ""
		if jarmInfo != nil {
			jarmHash = jarmInfo.Hash
		}
		RecordCertObservation(tlsInfo.CertFingerprint, ip, port, jarmHash)
	}

	// Same reasoning, same discipline: probeHTTPPosture runs its own
	// independent http.Client session (its own dial(s), reused via
	// keep-alive across the header + path checks, then fully closed) to
	// completion before the main `conn` below ever opens.
	isWebPortEarly := port == 80 || port == 443 || port == 8080 || port == 8443 || port == 8000 || port == 8888
	var httpPostureInfo *HTTPPostureInfo
	if isWebPortEarly {
		httpPostureInfo = probeHTTPPosture(ip, port, timeout, isTLSPort, insecureSkipVerify, hostname)
	}

	target := net.JoinHostPort(ip, strconv.Itoa(port))

	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return info
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)

	if n > 0 {
		rawBanner := strings.TrimSpace(string(buf[:n]))
		info.Banner = sanitizeBanner(rawBanner)

		// Audit SSH algorithms up front, while this connection is live and before
		// any name-detection branch returns (the curated signatures below match
		// OpenSSH/dropbear and would otherwise return first). Reuse this socket
		// rather than dialing a second one, which SSH servers throttle per
		// source; the banner read may already hold the start of the KEXINIT.
		if strings.HasPrefix(rawBanner, "SSH-") {
			var ident string
			var leftover []byte
			if idx := bytes.IndexByte(buf[:n], '\n'); idx >= 0 {
				ident = strings.TrimRight(string(buf[:idx+1]), "\r\n")
				leftover = buf[idx+1 : n]
			} else {
				ident = rawBanner
			}
			info.SSHPosture = sshPostureFromConn(conn, ident, leftover)
		}

		// Telnet opens with option negotiation (IAC bytes), all control
		// codes: stored as is, the banner would be empty, as if the service
		// had said nothing. Its text (a login prompt) comes once the options
		// are settled. Checked on the bytes: a regexp reads 0xFF as an
		// invalid UTF-8 rune, not as IAC.
		if n >= 2 && buf[0] == 0xff && buf[1] >= 0xfb && buf[1] <= 0xfe {
			info.Name = "telnet"
			info.Banner = sanitizeBanner(strings.TrimSpace(telnetText(conn, buf[:n])))
			return info
		}

		// Try the curated signature table first: it names the exact
		// product (proftpd, postfix, nginx, ...) and pulls a version out of
		// the banner, which is what CVE correlation keys on -- a bare "ftp"
		// or "smtp" matches no CVEs. A miss falls through to the generic
		// prefix cascade below, so an unrecognised banner is no worse off
		// than before.
		if name, version, matched, binary, ok := matchBannerSignature(rawBanner); ok {
			info.Name = name
			info.Version = version
			info.OS = extractOSFromBanner(rawBanner)
			if binary {
				// The raw banner is a binary protocol packet (see
				// bannerSignature.Binary) -- report the matched substring
				// instead of the surrounding bytes, which are meaningless
				// (and sometimes coincidentally printable) protocol/salt
				// bytes, not something a human would read as a banner.
				info.Banner = sanitizeBanner(matched)
			}
			return info
		}

		if strings.HasPrefix(rawBanner, "SSH-") {
			info.Name = "ssh"
			if strings.Contains(rawBanner, "OpenSSH") {
				info.OS = extractOSFromBanner(rawBanner)
				info.Name = "openssh"
				info.Version = parseSSHVersion(rawBanner)
			}
			return info
		}
		if strings.HasPrefix(rawBanner, "220") {
			info.Name = classify220(conn, rawBanner, port)
			return info
		}
		if strings.HasPrefix(rawBanner, "+OK") {
			info.Name = "pop3"
			return info
		}
		if strings.HasPrefix(rawBanner, "* OK") || strings.HasPrefix(rawBanner, "* PREAUTH") {
			info.Name = "imap"
			return info
		}
		if strings.HasPrefix(rawBanner, "RFB ") {
			info.Name = "vnc"
			info.Version = strings.TrimSpace(strings.TrimPrefix(rawBanner, "RFB "))
			return info
		}
		if version, ok := parseMySQLHandshake(buf[:n]); ok {
			info.Name = "mysql"
			info.Version = version
			// Overrides the raw-packet banner sanitizeBanner(rawBanner) set
			// above: that binary handshake's length header, sequence byte,
			// and protocol-version byte all sit before the version string
			// parseMySQLHandshake actually extracted, so the generic banner
			// is junk even after stripNonPrintable -- this is the one clean
			// human-readable value the wire actually offered.
			info.Banner = sanitizeBanner(version)
			return info
		}
	}

	isWebPort := port == 80 || port == 443 || port == 8080 || port == 8443 || port == 8000 || port == 8888
	if isWebPort {
		info.HTTPPosture = httpPostureInfo

		isTLS := port == 443 || port == 8443
		var probeConn = conn
		var negotiatedALPN string

		if isTLS {
			tlsConfig := &tls.Config{
				InsecureSkipVerify: insecureSkipVerify, // #nosec G402 -- opt-in via caller flag; banner grabbing must complete the handshake against untrusted/self-signed target certs
				NextProtos:         []string{"h2", "http/1.1"},
			}
			if hostname != "" {
				tlsConfig.ServerName = hostname
			}
			tlsClient := tls.Client(conn, tlsConfig)

			if err := tlsClient.SetDeadline(time.Now().Add(timeout)); err != nil {
				info.Name = resolveDefaultPortName(port)
				return info
			}

			if err := tlsClient.Handshake(); err == nil {
				probeConn = tlsClient
				negotiatedALPN = tlsClient.ConnectionState().NegotiatedProtocol
			}
		}

		if (isTLS && probeConn != conn) || !isTLS {
			_ = probeConn.SetDeadline(time.Now().Add(timeout))
			// Host carries the name when there is one: a name-based virtual
			// host asked for by IP answers with its fallback site, so the
			// Server header read back would describe the wrong one.
			hostHeader := hostname
			if hostHeader == "" {
				hostHeader = ip
			}
			probe := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n", hostHeader)
			_, errWrite := probeConn.Write([]byte(probe))
			if errWrite == nil {
				n, errRead := probeConn.Read(buf)
				if errRead == nil && n > 0 {
					resp := string(buf[:n])
					if strings.HasPrefix(resp, "HTTP/") {
						banner, software, version, os := extractServerHeader(resp)
						info.Banner = banner
						info.OS = os
						if software != "" {
							info.Name = software
							info.Version = version
						} else {
							info.Name = "http"
						}
						return withAIStack(info, ip, port, hostname, timeout, isTLS)
					}
				}
			}
		}

		// The plaintext GET above can't parse an HTTP/2 response (its
		// binary preface never starts with "HTTP/"), which used to be the
		// only HTTP identification DetectService attempted on a TLS port
		// -- but probeHTTPPosture already ran its own real net/http
		// request (which negotiates ALPN and speaks HTTP/2 transparently)
		// and read back the same Server header, so prefer that before
		// falling back to a bare ALPN-name label.
		if info.Name == "unknown" && httpPostureInfo != nil {
			switch {
			case httpPostureInfo.Software != "":
				info.Name = httpPostureInfo.Software
				info.Version = httpPostureInfo.Version
				info.OS = httpPostureInfo.OS
				info.Banner = httpPostureInfo.Server
				return withAIStack(info, ip, port, hostname, timeout, isTLSPort)
			case httpPostureInfo.Server != "":
				info.Name = "http"
				info.Banner = httpPostureInfo.Server
				return withAIStack(info, ip, port, hostname, timeout, isTLSPort)
			}
		}

		// The TLS handshake above genuinely succeeded (probeConn is the
		// wrapped tlsClient, not the raw conn) even though nothing above --
		// including probeHTTPPosture's real net/http client, checked just
		// above -- managed to identify an application-layer service on top
		// of it. Reporting "unknown" here would erase the one thing that
		// was actually verified (a working TLS service); nmap's own
		// convention in this situation is "ssl/unknown" rather than a bare
		// "unknown", so an operator reading the output can tell "TLS
		// handshake OK, app layer unidentified" apart from "nothing here
		// answered at all".
		if isTLS && probeConn != conn && info.Name == "unknown" {
			switch negotiatedALPN {
			case "h2":
				info.Name = "ssl/h2"
			case "http/1.1":
				info.Name = "ssl/http"
			default:
				info.Name = "ssl/unknown"
				return info
			}
			return withAIStack(info, ip, port, hostname, timeout, true)
		}
	}

	if info.Name == "unknown" {
		if probed, ok := activeProbe(port, conn, timeout); ok {
			return probed
		}
		// Silent, and no port-specific probe used the connection: try
		// HTTP, then TLS (see fallback.go). Web ports were handled above.
		if _, used := activeProbes[port]; n == 0 && !used && !isWebPort {
			if probed, ok := probeHTTPFallback(conn, ip, port, hostname, timeout, insecureSkipVerify, tlsInfo); ok {
				if probed.TLS == nil {
					probed.TLS = tlsInfo
				}
				probed.JARM = info.JARM
				return probed
			}
		}
		info.Name = resolveDefaultPortName(port)
	}

	return info
}

func sanitizeBanner(b string) string {
	cleaned := strings.ReplaceAll(b, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	cleaned = stripNonPrintable(cleaned)
	if len(cleaned) > 60 {
		return cleaned[:60] + "..."
	}
	return cleaned
}

// stripNonPrintable drops every byte outside the printable ASCII range
// (space through tilde). A text-based banner (SSH, FTP, SMTP, ...) is
// unaffected, but a binary handshake treated as a banner -- MySQL/MariaDB's
// initial packet, for one, leads with a 3-byte length header, a sequence
// byte, and a raw protocol-version byte (0x0a) before any human-readable
// version string -- would otherwise print as illegible control characters
// and mangled multi-byte junk instead of being caught by a signature match.
func stripNonPrintable(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// parseServerHeaderValue extracts a software name/version and any OS
// mention out of a Server header's value (e.g. "nginx/1.24.0" or
// "Apache/2.4.41 (Ubuntu)") -- shared between extractServerHeader's
// hand-parsed raw-text path and probeHTTPPosture's net/http-based one
// (see HTTPPostureInfo.Server).
func parseServerHeaderValue(value string) (software, version, os string) {
	parts := strings.Fields(value)
	if len(parts) > 0 {
		versionParts := strings.Split(parts[0], "/")
		if len(versionParts) > 1 {
			software = strings.ToLower(versionParts[0])
			version = versionParts[1]
		}
	}
	os = extractOSFromBanner(value)
	return
}

func extractServerHeader(httpResp string) (banner string, software string, version string, os string) {
	lines := strings.Split(httpResp, "\r\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.ToLower(line), "server:") {
			banner = strings.TrimSpace(line[7:])
			software, version, os = parseServerHeaderValue(banner)
			return
		}
	}

	bodyLower := strings.ToLower(httpResp)
	if i := strings.Index(bodyLower, "<address>apache/"); i != -1 {
		signature := httpResp[i+len("<address>"):]
		if j := strings.Index(signature, " "); j != -1 {
			banner = signature[:j]
			parts := strings.Split(banner, "/")
			if len(parts) > 1 {
				software = "apache"
				version = strings.TrimSpace(parts[1])
				os = extractOSFromBanner(banner)
				return
			}
		}
	}
	if i := strings.Index(bodyLower, "<center>nginx/"); i != -1 {
		signature := httpResp[i+len("<center>"):]
		if j := strings.Index(signature, "<"); j != -1 {
			banner = signature[:j]
			parts := strings.Split(banner, "/")
			if len(parts) > 1 {
				software = "nginx"
				version = strings.TrimSpace(parts[1])
				os = extractOSFromBanner(banner)
				return
			}
		}
	}

	return "", "", "", "unknown"
}

func extractOSFromBanner(banner string) string {
	lowerBanner := strings.ToLower(banner)
	for osName, re := range osRegexps {
		if re.MatchString(lowerBanner) {
			return osName
		}
	}
	return "unknown"
}

func parseSSHVersion(banner string) string {
	if i := strings.Index(banner, "OpenSSH_"); i != -1 {
		versionPart := banner[i+len("OpenSSH_"):]
		if j := strings.Index(versionPart, " "); j != -1 {
			return versionPart[:j]
		}
		return versionPart
	}
	return ""
}

func resolveDefaultPortName(port int) string {
	switch port {
	case 623:
		return "ipmi"
	case 1883:
		return "mqtt"
	case 5683:
		return "coap"
	case 8883:
		return "mqtt-tls"
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "domain"
	case 80:
		return "http"
	case 110:
		return "pop3"
	case 139:
		return "netbios-ssn"
	case 143:
		return "imap"
	case 443:
		return "https"
	case 445:
		return "microsoft-ds"
	case 3306:
		return "mysql"
	case 3389:
		return "ms-wbt-server"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 8080:
		return "http-proxy"
	case 5900:
		return "vnc"
	case 11211:
		return "memcached"
	case 27017:
		return "mongodb"

	// Industrial / OT control-plane protocols. These are named by port
	// alone (no active protocol probe is sent -- see --profile ot): the
	// device on the other end is often a PLC or field controller, and the
	// safe signal is "an OT service is listening here", not a crafted query.
	case 102:
		return "s7comm" // Siemens S7 / ISO-TSAP
	case 502:
		return "modbus"
	case 789:
		return "crimson" // Red Lion Crimson
	case 1089, 1091:
		return "foundation-fieldbus"
	case 1911, 4911:
		return "niagara-fox" // Tridium Niagara Fox
	case 1962:
		return "pcworx" // Phoenix Contact PCWorx
	case 2222:
		return "ethernet-ip" // EtherNet/IP I/O
	case 2404:
		return "iec-104" // IEC 60870-5-104
	case 2455:
		return "codesys"
	case 4840:
		return "opcua" // OPC UA
	case 9600:
		return "omron-fins" // OMRON FINS
	case 20000:
		return "dnp3"
	case 20547:
		return "proconos"
	case 34962, 34964:
		return "profinet"
	case 44818:
		return "ethernet-ip" // EtherNet/IP explicit messaging
	case 47808:
		return "bacnet"

	default:
		return "unknown"
	}
}

// parseMySQLHandshake extracts the server version string from a MySQL
// protocol-10 initial handshake packet: 3-byte payload length + 1-byte
// sequence number, then a 1-byte protocol version (0x0a) followed by a
// NUL-terminated ASCII version string. Unlike every other service handled
// here, MySQL sends this unsolicited on connect, so no probe write is
// needed -- it rides the same passive read as the SSH/FTP/SMTP banners.
func parseMySQLHandshake(b []byte) (version string, ok bool) {
	if len(b) < 6 || b[3] != 0x00 || b[4] != 0x0a {
		return "", false
	}
	rest := b[5:]
	end := bytes.IndexByte(rest, 0x00)
	if end <= 0 {
		return "", false
	}
	return string(rest[:end]), true
}

// activeProbe sends a protocol-specific probe to services that stay silent
// until spoken to (unlike SSH/FTP/SMTP/MySQL/VNC, which all greet first).
// Each prober fails closed: a wrong or rejected probe just returns false,
// which falls back to resolveDefaultPortName -- never worse than before.
// activeProbes are the protocol queries sent on a port's conventional number
// when the service did not speak first.
var activeProbes = map[int]func(net.Conn, time.Duration) (ServiceInfo, bool){
	6379:  probeRedis,
	11211: probeMemcached,
	5432:  probePostgres,
	445:   probeSMB,
	3389:  probeRDP,
	1883:  probeMQTT,
	25565: probeMinecraft,
	25566: probeMinecraft,
	25567: probeMinecraft,
}

func activeProbe(port int, conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if probe, ok := activeProbes[port]; ok {
		return probe(conn, timeout)
	}
	return ServiceInfo{}, false
}

// probeMQTT sends an MQTT CONNECT and expects a CONNACK (fixed-header byte
// 0x20). MQTT brokers stay silent until a client connects, so without this an
// open 1883 reads back as "unknown". The CONNACK's return/reason code also
// tells whether the broker accepts anonymous clients -- a common, high-impact
// IoT exposure worth surfacing.
func probeMQTT(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	// CONNECT: protocol "MQTT" level 4 (v3.1.1), clean session, client id "tcpcat".
	connect := []byte{
		0x10, 0x12,
		0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3c,
		0x00, 0x06, 't', 'c', 'p', 'c', 'a', 't',
	}
	if _, err := conn.Write(connect); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if err != nil || n < 2 || buf[0] != 0x20 {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "mqtt", Banner: "MQTT (CONNACK)"}
	// Byte 4 is the return code (v3.1.1) / reason code (v5); 0x00 means the
	// broker accepted an unauthenticated client.
	if n >= 4 && buf[3] == 0x00 {
		info.Findings = append(info.Findings, "MQTT broker accepts anonymous connections")
	}
	return info, true
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i != -1 {
		return s[:i]
	}
	return s
}

// probeRedis sends INFO over RESP's inline-command form and looks for a
// bulk-string or error reply (either confirms a RESP-speaking server, even
// one that answers -NOAUTH), pulling redis_version out of the INFO body
// when auth isn't required.
func probeRedis(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	if _, err := conn.Write([]byte("INFO\r\n")); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ServiceInfo{}, false
	}
	resp := string(buf[:n])
	if !strings.HasPrefix(resp, "$") && !strings.HasPrefix(resp, "-") {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "redis", Banner: sanitizeBanner(strings.TrimSpace(firstLine(resp)))}
	if idx := strings.Index(resp, "redis_version:"); idx != -1 {
		rest := resp[idx+len("redis_version:"):]
		if end := strings.IndexAny(rest, "\r\n"); end != -1 {
			info.Version = rest[:end]
			// The first line of an INFO reply is its length ("$5516"):
			// the version line says what answered.
			info.Banner = sanitizeBanner("redis_version:" + info.Version)
		}
	}
	return info, true
}

// probeMemcached sends the plaintext "version" command every memcached
// build has supported since 1.0.
func probeMemcached(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	if _, err := conn.Write([]byte("version\r\n")); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ServiceInfo{}, false
	}
	resp := strings.TrimSpace(string(buf[:n]))
	if !strings.HasPrefix(resp, "VERSION ") {
		return ServiceInfo{}, false
	}
	return ServiceInfo{Name: "memcached", Version: strings.TrimPrefix(resp, "VERSION "), Banner: sanitizeBanner(resp)}, true
}

// probePostgres sends an SSLRequest (the smallest valid Postgres frontend
// message: length=8, request code 80877103) and reads the single-byte
// 'S'/'N' reply every Postgres version sends before authentication, so it
// works without credentials. It only confirms the protocol and whether TLS
// is offered -- the server version itself is only revealed post-auth.
func probePostgres(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	req := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(req); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ServiceInfo{}, false
	}
	switch buf[0] {
	case 'S':
		return ServiceInfo{Name: "postgresql", Banner: "PostgreSQL, SSL supported"}, true
	case 'N':
		return ServiceInfo{
			Name:   "postgresql",
			Banner: "PostgreSQL, SSL not offered",
			// Not just banner text: a Postgres server with no TLS at all
			// means every session -- including authentication -- is
			// plaintext on the wire, worth its own flagged finding rather
			// than something only visible by reading the banner closely.
			Findings: []string{"PostgreSQL does not offer TLS -- authentication and all data travel in plaintext"},
		}, true
	default:
		return ServiceInfo{}, false
	}
}

var smb2DialectNames = map[uint16]string{
	0x0202: "SMB 2.0.2",
	0x0210: "SMB 2.1",
	0x0300: "SMB 3.0",
	0x0302: "SMB 3.0.2",
	0x0311: "SMB 3.1.1",
}

// buildSMB2NegotiateRequest builds a minimal pre-3.1.1-style SMB2 NEGOTIATE
// request (no negotiate contexts needed, since the offered dialect list
// stops at 2.1) wrapped in the 4-byte NetBIOS Session Service header SMB
// direct-TCP (port 445) still expects.
func buildSMB2NegotiateRequest() []byte {
	body := make([]byte, 0, 40)
	body = append(body, 36, 0)               // StructureSize = 36
	body = append(body, 2, 0)                // DialectCount = 2
	body = append(body, 0, 0)                // SecurityMode
	body = append(body, 0, 0)                // Reserved
	body = append(body, 0, 0, 0, 0)          // Capabilities
	body = append(body, make([]byte, 16)...) // ClientGuid
	body = append(body, make([]byte, 8)...)  // ClientStartTime / Reserved2
	body = append(body, 0x02, 0x02)          // dialect 0x0202 (SMB 2.0.2)
	body = append(body, 0x10, 0x02)          // dialect 0x0210 (SMB 2.1)

	header := make([]byte, 0, 64)
	header = append(header, 0xfe, 'S', 'M', 'B') // ProtocolId
	header = append(header, 64, 0)               // StructureSize
	header = append(header, 0, 0)                // CreditCharge
	header = append(header, 0, 0, 0, 0)          // Status
	header = append(header, 0, 0)                // Command = NEGOTIATE
	header = append(header, 1, 0)                // CreditRequest
	header = append(header, 0, 0, 0, 0)          // Flags
	header = append(header, 0, 0, 0, 0)          // NextCommand
	header = append(header, make([]byte, 8)...)  // MessageId
	header = append(header, 0, 0, 0, 0)          // Reserved
	header = append(header, 0, 0, 0, 0)          // TreeId
	header = append(header, make([]byte, 8)...)  // SessionId
	header = append(header, make([]byte, 16)...) // Signature

	msg := append(header, body...)
	nbLen := len(msg)
	packet := []byte{0x00, byte(nbLen >> 16), byte(nbLen >> 8), byte(nbLen)}
	return append(packet, msg...)
}

// buildSMB1NegotiateRequest builds a legacy SMB1 (CIFS) NEGOTIATE request
// offering only the "NT LM 0.12" dialect -- see smbv1Enabled, which sends
// this on its own connection to check whether SMBv1 itself is still
// enabled and usable.
func buildSMB1NegotiateRequest() []byte {
	const dialect = "NT LM 0.12"
	dialectBuf := append([]byte{0x02}, append([]byte(dialect), 0x00)...)

	body := make([]byte, 0, 4+len(dialectBuf))
	body = append(body, 0)                                               // WordCount = 0
	body = append(body, byte(len(dialectBuf)), byte(len(dialectBuf)>>8)) // ByteCount
	body = append(body, dialectBuf...)

	header := make([]byte, 0, 32)
	header = append(header, 0xff, 'S', 'M', 'B') // Protocol
	header = append(header, 0x72)                // Command = NEGOTIATE
	header = append(header, 0, 0, 0, 0)          // Status
	header = append(header, 0x00)                // Flags
	header = append(header, 0x00, 0x00)          // Flags2
	header = append(header, 0, 0)                // PIDHigh
	header = append(header, make([]byte, 8)...)  // SecurityFeatures
	header = append(header, 0, 0)                // Reserved
	header = append(header, 0, 0)                // TID
	header = append(header, 0, 0)                // PIDLow
	header = append(header, 0, 0)                // UID
	header = append(header, 0, 0)                // MID

	msg := append(header, body...)
	nbLen := len(msg)
	packet := []byte{0x00, byte(nbLen >> 16), byte(nbLen >> 8), byte(nbLen)}
	return append(packet, msg...)
}

// probeSMB sends an SMB2 NEGOTIATE request and reads back the server's
// chosen DialectRevision, giving a real SMB protocol version (2.0.2
// through 3.1.1) instead of just guessing "microsoft-ds" from the port.
func probeSMB(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	if _, err := conn.Write(buildSMB2NegotiateRequest()); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 4+64+6 {
		return ServiceInfo{}, false
	}
	if buf[4] != 0xfe || buf[5] != 'S' || buf[6] != 'M' || buf[7] != 'B' {
		return ServiceInfo{}, false
	}
	dialect := uint16(buf[4+64+4]) | uint16(buf[4+64+5])<<8
	dialectName, ok := smb2DialectNames[dialect]
	if !ok {
		return ServiceInfo{}, false
	}

	// SecurityMode sits right next to DialectRevision in the same response
	// (2 bytes, immediately before it) -- bit 0 is SMB2_NEGOTIATE_SIGNING_
	// ENABLED, bit 1 is ...SIGNING_REQUIRED (MS-SMB2 2.2.4).
	securityMode := uint16(buf[4+64+2]) | uint16(buf[4+64+3])<<8
	signingRequired := securityMode&0x02 != 0
	signingEnabled := securityMode&0x01 != 0

	info := ServiceInfo{
		Name: "microsoft-ds",
		// The dialect ("SMB 2.1") is a protocol version, not a software
		// version -- feeding it into Version used to send a nonsensical
		// CVE lookup (GetForSoftware("microsoft-ds", "SMB 2.1")). Left
		// empty deliberately, which makes the existing "no reliable
		// version" skip apply; the dialect is still fully visible via
		// Banner and the finding below.
		Banner: sanitizeBanner(dialectName),
	}
	info.Findings = append(info.Findings, fmt.Sprintf("SMB dialect negotiated: %s", dialectName))
	switch {
	case signingRequired:
		info.Findings = append(info.Findings, "SMB signing is required")
	case signingEnabled:
		info.Findings = append(info.Findings, "SMB signing is enabled but not required (a downgrade/relay attack can still disable it)")
	default:
		info.Findings = append(info.Findings, "SMB signing is not enabled -- sessions are vulnerable to relay/tampering")
	}

	if remoteAddr := conn.RemoteAddr(); remoteAddr != nil && smbv1Enabled(remoteAddr.String(), timeout) {
		info.Findings = append(info.Findings, "SMBv1 (insecure, deprecated since 2014) is enabled")
	}

	return info, true
}

// smbv1Enabled sends a legacy SMB1 (CIFS) NEGOTIATE request offering only
// the "NT LM 0.12" dialect -- deliberately no SMB2 magic dialect string
// ("SMB 2.???") -- over its own independent connection (the SMB2 NEGOTIATE
// above already used the shared one, and a second unrelated NEGOTIATE
// doesn't cleanly reuse an already-negotiated connection). A server that
// actually accepts this in SMB1 response format (rather than rejecting it
// or never answering in SMB1 format at all) is proof SMBv1 itself is still
// enabled and usable, not just present in some historical fallback list.
func smbv1Enabled(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	if _, err := conn.Write(buildSMB1NegotiateRequest()); err != nil {
		return false
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n < 4+32+3 {
		return false
	}
	if buf[4] != 0xff || buf[5] != 'S' || buf[6] != 'M' || buf[7] != 'B' {
		return false // upgraded to SMB2 (0xfe), or not SMB at all
	}
	status := binary.LittleEndian.Uint32(buf[9:13])
	wordCount := buf[4+32]
	// A server with SMB1 turned off still answers in SMB1 format, with one
	// word: DialectIndex 0xFFFF, "none of your dialects" (MS-CIFS 2.2.4.52.2;
	// Samba with "server min protocol = SMB2" does this). Only a real
	// NT LM 0.12 answer (17 words) picking the dialect is SMBv1 in use.
	dialectIndex := binary.LittleEndian.Uint16(buf[4+32+1 : 4+32+3])
	return status == 0 && wordCount > 1 && dialectIndex != 0xffff
}

var rdpProtocolNames = map[uint32]string{
	0: "Standard RDP Security",
	1: "TLS",
	2: "CredSSP (NLA)",
	8: "CredSSP with Early User Auth (NLA extended)",
}

// probeRDP sends an X.224 Connection Request carrying an RDP Negotiation
// Request (advertising SSL + CredSSP/Hybrid support) and reads back the
// server's X.224 Connection Confirm. A well-formed TPKT/X.224 reply alone
// confirms RDP; when the optional RDP Negotiation Response is present too,
// its selected-protocol field says which security layer the server picked.
func probeRDP(conn net.Conn, timeout time.Duration) (ServiceInfo, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ServiceInfo{}, false
	}
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT: version 3, reserved, length=19
		0x0e,       // X.224 length indicator
		0xe0,       // CR (Connection Request), CDT=0
		0x00, 0x00, // dst-ref
		0x00, 0x00, // src-ref
		0x00,                   // class/options
		0x01, 0x00, 0x08, 0x00, // RDP Negotiation Request: type=1, flags=0, length=8
		0x03, 0x00, 0x00, 0x00, // requestedProtocols = PROTOCOL_SSL | PROTOCOL_HYBRID
	}
	if _, err := conn.Write(req); err != nil {
		return ServiceInfo{}, false
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 4 {
		return ServiceInfo{}, false
	}
	if buf[0] != 0x03 || buf[1] != 0x00 {
		return ServiceInfo{}, false
	}
	info := ServiceInfo{Name: "ms-wbt-server", Banner: "RDP (X.224 Connection Confirm)"}
	if n >= 4+7+8 {
		selected := uint32(buf[4+7+4]) | uint32(buf[4+7+5])<<8 | uint32(buf[4+7+6])<<16 | uint32(buf[4+7+7])<<24
		if name, ok := rdpProtocolNames[selected]; ok {
			info.Version = name
		}
	}
	return info, true
}

// ftpPorts are the ports FTP conventionally runs on (21, FTPS 990, and the
// common unprivileged 2121).
var ftpPorts = map[int]bool{21: true, 990: true, 2121: true}

// classify220 names the service behind a "220" greeting, which FTP and SMTP
// both send. The greeting usually says which ("ProFTPD", "ESMTP Postfix");
// a custom one ("220 Floor 2 copier - scans") does not. Then FEAT, which
// FTP servers answer before login ("211-Features", or "530" to ask for one)
// and mail servers refuse (500/502, usually with a 5.x.x code), settles it.
// The port decides when the answer does not.
func classify220(conn net.Conn, banner string, port int) string {
	lower := strings.ToLower(banner)
	switch {
	case strings.Contains(lower, "ftp"):
		return "ftp"
	case strings.Contains(lower, "smtp") || strings.Contains(lower, "mail"):
		return "smtp"
	}
	fallback := "smtp"
	if ftpPorts[port] {
		fallback = "ftp"
	}
	if conn == nil {
		return fallback
	}
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write([]byte("FEAT\r\n")); err != nil {
		return fallback
	}
	reply := make([]byte, 256)
	n, _ := conn.Read(reply)
	switch r := string(reply[:n]); {
	case strings.HasPrefix(r, "211") || strings.HasPrefix(r, "530"):
		return "ftp"
	case smtpRefusal.MatchString(r):
		return "smtp"
	}
	return fallback
}

// smtpRefusal is a mail server refusing an unknown command with an enhanced
// status code ("500 5.5.2 Syntax error", "502 5.5.1 Unrecognized command").
var smtpRefusal = regexp.MustCompile(`^5\d\d[ -][245]\.\d{1,3}\.\d{1,3}`)

// telnetText settles a Telnet server's option negotiation by refusing every
// option (DO -> WONT, WILL -> DONT), the way a dumb client does, and
// returns the text the server sends next: usually its login prompt.
func telnetText(conn net.Conn, first []byte) string {
	text, reply := splitTelnet(first)
	deadline := time.Now().Add(1500 * time.Millisecond)
	buf := make([]byte, 512)
	for round := 0; round < 4 && strings.TrimSpace(string(text)) == "" && time.Now().Before(deadline); round++ {
		if len(reply) > 0 {
			_ = conn.SetWriteDeadline(deadline)
			if _, err := conn.Write(reply); err != nil {
				break
			}
		}
		_ = conn.SetReadDeadline(deadline)
		n, _ := conn.Read(buf)
		if n == 0 {
			break
		}
		var more []byte
		more, reply = splitTelnet(buf[:n])
		text = append(text, more...)
	}
	return string(text)
}

// splitTelnet separates a Telnet stream's text from its IAC commands, and
// returns the refusals to send for the options the server asked about.
func splitTelnet(b []byte) (text, reply []byte) {
	const (
		iac  = 0xff
		will = 0xfb
		wont = 0xfc
		do   = 0xfd
		dont = 0xfe
		sb   = 0xfa
		se   = 0xf0
	)
	for len(b) > 0 {
		if b[0] != iac {
			text = append(text, b[0])
			b = b[1:]
			continue
		}
		if len(b) < 2 {
			break
		}
		switch cmd := b[1]; {
		case cmd == iac: // an escaped 0xff data byte
			text = append(text, iac)
			b = b[2:]
		case cmd >= will && cmd <= dont:
			if len(b) < 3 {
				return text, reply
			}
			answer := byte(wont)
			if cmd == will || cmd == wont {
				answer = dont
			}
			if cmd == do || cmd == will {
				reply = append(reply, iac, answer, b[2])
			}
			b = b[3:]
		case cmd == sb: // subnegotiation: skip past IAC SE
			end := bytes.Index(b[2:], []byte{iac, se})
			if end < 0 {
				return text, reply
			}
			b = b[2+end+2:]
		default:
			b = b[2:]
		}
	}
	return text, reply
}
