package scan

import (
	"net"
	"testing"
)

func TestBehindNAT(t *testing.T) {
	for _, c := range []struct {
		local, target string
		want          bool
	}{
		{"192.168.1.20", "203.0.113.10", true}, // home box to the internet
		{"10.0.0.5", "198.51.100.7", true},
		{"100.72.1.9", "203.0.113.10", true},    // carrier-grade NAT
		{"192.168.1.20", "192.168.1.1", false},  // same network, no translation
		{"203.0.113.5", "198.51.100.7", false},  // public source: a server
		{"192.168.1.20", "127.0.0.1", false},    // loopback
		{"192.168.1.20", "100.64.0.1", false},   // carrier space is not the internet
		{"fd00::5", "2001:db8::1", true},        // IPv6 unique-local behind NPTv6
		{"2001:db8::5", "2001:db8:1::1", false}, // global IPv6, no translation
	} {
		if got := behindNAT(net.ParseIP(c.local), net.ParseIP(c.target)); got != c.want {
			t.Errorf("behindNAT(%s, %s) = %v, want %v", c.local, c.target, got, c.want)
		}
	}
}

func TestSourceBehindNATSkipsPrivateTargets(t *testing.T) {
	if _, ok := SourceBehindNAT([]string{"127.0.0.1", "192.168.1.1", "not-an-ip"}); ok {
		t.Error("no public target: there is no router to cross")
	}
}

func TestIsTunnel(t *testing.T) {
	private, public := net.ParseIP("10.2.0.2"), net.ParseIP("203.0.113.5")
	for _, c := range []struct {
		name  string
		flags net.Flags
		local net.IP
		want  bool
	}{
		{"utun6", net.FlagUp | net.FlagPointToPoint, private, true}, // macOS VPN (WireGuard, IKEv2)
		{"wg0", net.FlagUp | net.FlagPointToPoint, private, true},
		{"tun0", net.FlagUp | net.FlagPointToPoint, private, true}, // OpenVPN
		{"proton0", net.FlagUp, private, true},                     // named, not marked point-to-point
		{"tailscale0", net.FlagUp, net.ParseIP("100.101.1.2"), true},
		{"en0", net.FlagUp | net.FlagBroadcast, private, false},    // Wi-Fi behind a box
		{"eth0", net.FlagUp | net.FlagBroadcast, public, false},    // a server
		{"ppp0", net.FlagUp | net.FlagPointToPoint, public, false}, // a DSL line with a public address
		{"ppp0", net.FlagUp | net.FlagPointToPoint, private, true}, // a PPTP/L2TP VPN
	} {
		if got := isTunnel(c.name, c.flags, c.local); got != c.want {
			t.Errorf("isTunnel(%s, %v, %s) = %v, want %v", c.name, c.flags, c.local, got, c.want)
		}
	}
}

func TestSourceVPNSkipsPrivateTargets(t *testing.T) {
	if _, ok := SourceVPN([]string{"127.0.0.1", "192.168.1.1", "not-an-ip"}); ok {
		t.Error("no public target: no route to look at")
	}
}
