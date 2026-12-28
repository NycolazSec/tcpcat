package scan

import (
	"net"
	"strings"
)

// natConnectWorkers caps the connections a connect scan keeps open at once
// when it leaves through a router that translates addresses (a home box).
// Such a router keeps an entry for every connection until it times out, and
// a filtered port never answers: past a few dozen at a time, the entries
// pile up, the router drops or refuses new connections, the scan's own
// included, and every port of the target looks filtered. Measured on a home
// box: 64 at a time filled it within seconds, 32 did not.
const natConnectWorkers = 32

// cgnat is the shared address space carriers use behind their own NAT.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// behindNAT reports whether traffic from local to target goes through
// address translation: a private source reaching a public destination.
func behindNAT(local, target net.IP) bool {
	if local == nil || target == nil {
		return false
	}
	public := !target.IsPrivate() && !target.IsLoopback() && !target.IsLinkLocalUnicast() && !cgnat.Contains(target)
	private := local.IsPrivate() || cgnat.Contains(local)
	return public && private
}

// SourceBehindNAT returns the local address this machine would use to reach
// the first public target, when that address is private: the scan then goes
// through a router that translates addresses. It sends nothing (a UDP
// "connection" only picks a route).
func SourceBehindNAT(targets []string) (net.IP, bool) {
	local, target := routeToPublic(targets)
	return local, behindNAT(local, target)
}

// routeToPublic returns the local address this machine would use to reach
// the first public target, and that target. It sends nothing (a UDP
// "connection" only picks a route).
func routeToPublic(targets []string) (local, target net.IP) {
	for _, t := range targets {
		ip := net.ParseIP(t)
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip) {
			continue
		}
		c, err := net.Dial("udp", net.JoinHostPort(ip.String(), "9"))
		if err != nil {
			return nil, nil
		}
		local = c.LocalAddr().(*net.UDPAddr).IP
		_ = c.Close() // nothing was sent: there is nothing to flush
		return local, ip
	}
	return nil, nil
}

// SourceVPN returns the interface this machine would use to reach the first
// public target, when it is a VPN tunnel. A VPN service may drop a scan's
// connections (many limit how many a client opens, some forbid scanning),
// and every port then looks filtered: measured through a WireGuard VPN, 15 %
// of a 1,000-port connect scan reached the target, and none of its open
// ports. It sends nothing.
func SourceVPN(targets []string) (string, bool) {
	local, _ := routeToPublic(targets)
	if local == nil {
		return "", false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return ifc.Name, isTunnel(ifc.Name, ifc.Flags, local)
			}
		}
	}
	return "", false
}

// tunnelPrefixes name VPN interfaces, including those not marked
// point-to-point (OpenVPN in TAP mode, Tailscale, ZeroTier).
var tunnelPrefixes = []string{"utun", "tun", "tap", "wg", "ppp", "ipsec", "proton", "nordlynx", "mullvad", "tailscale", "zt"}

// isTunnel reports whether an interface carrying local looks like a VPN
// tunnel: marked point-to-point (macOS utun, WireGuard, OpenVPN tun) or
// named like one. A PPP link with a public address is a DSL line, not a VPN.
func isTunnel(name string, flags net.Flags, local net.IP) bool {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "ppp") && !local.IsPrivate() && !cgnat.Contains(local) {
		return false
	}
	if flags&net.FlagPointToPoint != 0 {
		return true
	}
	for _, p := range tunnelPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}
