package web

import (
	"fmt"
	"net/netip"
	"strings"
)

// Zones classifies a client address into the network_zone attribute used by ABAC policies.
// Only the TCP peer address is used: forwarding headers are never trusted, because any client can forge them.
type Zones struct {
	Corp []netip.Prefix
	VPN  []netip.Prefix
}

// ParseCIDRs parses a comma separated CIDR list. An empty string gives an empty list.
func ParseCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", part, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Zone returns "corp", "vpn" or "external" for a RemoteAddr ("ip:port"). Anything unparsable is external.
func (z Zones) Zone(remoteAddr string) string {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return "external"
	}
	ip := ap.Addr().Unmap().WithZone("")
	for _, p := range z.Corp {
		if p.Contains(ip) {
			return "corp"
		}
	}
	for _, p := range z.VPN {
		if p.Contains(ip) {
			return "vpn"
		}
	}
	return "external"
}

// clientIP returns the peer IP used as a throttle key.
func clientIP(remoteAddr string) string {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return "unknown"
	}
	return ap.Addr().Unmap().WithZone("").String()
}
