package model

import (
	"fmt"
	"net"
	"strings"
)

// IPFilter restricts the dataset to requests from a single client IP or a CIDR
// range. The zero value is inactive and matches everything.
type IPFilter struct {
	raw  string
	ip   net.IP     // set for a single-address filter
	cidr *net.IPNet // set for a CIDR filter
}

// ParseIPFilter parses a single IP (e.g. "172.18.0.1") or CIDR (e.g.
// "172.18.0.0/16"). An empty string yields an inactive filter and no error.
func ParseIPFilter(s string) (IPFilter, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return IPFilter{}, nil
	}
	if strings.Contains(s, "/") {
		_, cidr, err := net.ParseCIDR(s)
		if err != nil {
			return IPFilter{}, fmt.Errorf("invalid CIDR %q", s)
		}
		return IPFilter{raw: s, cidr: cidr}, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return IPFilter{}, fmt.Errorf("invalid IP address %q", s)
	}
	return IPFilter{raw: s, ip: ip}, nil
}

// Active reports whether the filter restricts anything.
func (f IPFilter) Active() bool { return f.ip != nil || f.cidr != nil }

// String returns the raw filter text.
func (f IPFilter) String() string { return f.raw }

// Matches reports whether a client-IP field matches the filter. The field may
// be an X-Forwarded-For list ("ip1, ip2"); any matching token qualifies. An
// inactive filter matches everything.
func (f IPFilter) Matches(clientIP string) bool {
	if !f.Active() {
		return true
	}
	for _, tok := range strings.Split(clientIP, ",") {
		ip := net.ParseIP(strings.TrimSpace(tok))
		if ip == nil {
			continue
		}
		switch {
		case f.cidr != nil && f.cidr.Contains(ip):
			return true
		case f.ip != nil && f.ip.Equal(ip):
			return true
		}
	}
	return false
}

// FilterRequests returns only the requests whose client IP matches the filter.
// An inactive filter returns the input slice unchanged.
func FilterRequests(reqs []*Request, f IPFilter) []*Request {
	if !f.Active() {
		return reqs
	}
	out := make([]*Request, 0, len(reqs))
	for _, r := range reqs {
		if f.Matches(r.ClientIP) {
			out = append(out, r)
		}
	}
	return out
}
