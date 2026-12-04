package target

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// Scope is a set of authorized addresses and networks: CIDRs, IP addresses,
// and host names, resolved when the scope is built.
type Scope struct {
	ips  map[string]struct{}
	nets []*net.IPNet
}

// ParseScope builds a scope from entries, as a scope file holds them one
// per line ("#" starts a comment).
func ParseScope(entries []string) (*Scope, error) {
	s := &Scope{ips: make(map[string]struct{})}
	for _, entry := range entries {
		entry = strings.TrimSpace(strings.SplitN(entry, "#", 2)[0])
		if entry == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			s.nets = append(s.nets, network)
			continue
		}
		ips, err := ParseTarget(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid scope entry %q: %w", entry, err)
		}
		for _, ip := range ips {
			s.ips[ip] = struct{}{}
		}
	}
	if len(s.ips) == 0 && len(s.nets) == 0 {
		return nil, fmt.Errorf("scope contains no valid entries")
	}
	return s, nil
}

// LoadScope reads a scope file.
func LoadScope(scopeFile string) (*Scope, error) {
	file, err := os.Open(scopeFile)
	if err != nil {
		return nil, fmt.Errorf("failed to open scope file %q: %w", scopeFile, err)
	}
	defer func() { _ = file.Close() }()
	var entries []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		entries = append(entries, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read scope file: %w", err)
	}
	s, err := ParseScope(entries)
	if err != nil {
		return nil, fmt.Errorf("scope file %q: %w", scopeFile, err)
	}
	return s, nil
}

// Allows reports whether the scope authorizes ip.
func (s *Scope) Allows(ip string) bool {
	if _, ok := s.ips[ip]; ok {
		return true
	}
	parsed := net.ParseIP(ip)
	for _, network := range s.nets {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// Filter keeps the addresses the scope authorizes, in order.
func (s *Scope) Filter(targetIPs []string) []string {
	var scoped []string
	for _, ip := range targetIPs {
		if s.Allows(ip) {
			scoped = append(scoped, ip)
		}
	}
	return scoped
}

// FilterByScope keeps the addresses a scope file authorizes.
func FilterByScope(targetIPs []string, scopeFile string) ([]string, error) {
	s, err := LoadScope(scopeFile)
	if err != nil {
		return nil, err
	}
	return s.Filter(targetIPs), nil
}
