// Package model holds the in-memory domain types for the WAF log analyzer:
// requests correlated with their Coraza rule violations, grouped by vhost.
package model

import (
	"sort"
	"strings"
)

// SkipRulePrefixes are CRS aggregation/scoring rules that must never be shown
// as individual violations (and never get an exception). They still feed the
// anomaly score. Mirrors waf-analyze2.py's SKIP_RULE_PREFIXES.
var SkipRulePrefixes = []string{"949", "959", "980"}

// UnknownVhost buckets requests seen only via Coraza lines (no access log, so
// no requested_server_name) so they remain inspectable.
const UnknownVhost = "(unknown vhost)"

// IsSkipRule reports whether a rule id is a CRS aggregation rule.
func IsSkipRule(ruleID string) bool {
	for _, p := range SkipRulePrefixes {
		if strings.HasPrefix(ruleID, p) {
			return true
		}
	}
	return false
}

// Match is the matched target of a violation. Name is the collection
// (e.g. ARGS_POST, REQUEST_HEADERS); Key is the specific parameter (may be "").
type Match struct {
	Name  string
	Key   string
	Value string
}

// Violation is a single non-aggregation CRS rule that fired on a request.
type Violation struct {
	RuleID   string
	Category string
	Message  string
	Severity string
	Paranoia int
	Match    Match
	Detail   string // CRS "data" field, e.g. "Matched Data: ... found within ..."
}

// Request is one HTTP request correlated from the access log and any Coraza
// rule-trigger lines that share its request id.
type Request struct {
	ID            string
	Vhost         string
	Method        string
	URI           string // query string stripped
	ClientIP      string
	ResponseCode  int
	Blocked       bool
	InboundScore  int
	OutboundScore int
	Violations    []Violation // excludes aggregation rules (949/959/980)
}

// HasViolations reports whether the request triggered any non-aggregation rule.
func (r *Request) HasViolations() bool { return len(r.Violations) > 0 }

// Listed reports whether the request should appear in the lists/charts: it
// either triggered a rule or carries a non-zero anomaly score (inbound or
// outbound). A request with an outbound score but no individual rule still
// matters, so it is not treated as "clean".
func (r *Request) Listed() bool {
	return len(r.Violations) > 0 || r.InboundScore > 0 || r.OutboundScore > 0
}

// TopScore is the higher of the request's inbound and outbound anomaly scores.
func (r *Request) TopScore() int {
	if r.OutboundScore > r.InboundScore {
		return r.OutboundScore
	}
	return r.InboundScore
}

// Vhost groups all requests for one requested_server_name.
type Vhost struct {
	Name     string
	Requests []*Request
}

// Total is the number of requests seen for this vhost (flagged + clean).
func (v *Vhost) Total() int { return len(v.Requests) }

// Flagged is the number of requests that triggered a rule or carry an anomaly
// score (i.e. the requests shown in the lists; see Request.Listed).
func (v *Vhost) Flagged() int {
	n := 0
	for _, r := range v.Requests {
		if r.Listed() {
			n++
		}
	}
	return n
}

// Clean is the number of requests with no violations and no anomaly score.
func (v *Vhost) Clean() int { return v.Total() - v.Flagged() }

// FlaggedRequests returns the listed requests sorted by anomaly score
// (the higher of inbound/outbound) descending, ties broken by violation count.
func (v *Vhost) FlaggedRequests() []*Request {
	var out []*Request
	for _, r := range v.Requests {
		if r.Listed() {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TopScore() != out[j].TopScore() {
			return out[i].TopScore() > out[j].TopScore()
		}
		return len(out[i].Violations) > len(out[j].Violations)
	})
	return out
}

// PathGroup aggregates flagged requests that share a URI path.
type PathGroup struct {
	Path     string
	Requests []*Request
}

// TopScore is the highest inbound anomaly score among the group's requests.
func (g *PathGroup) TopScore() int {
	max := 0
	for _, r := range g.Requests {
		if r.InboundScore > max {
			max = r.InboundScore
		}
	}
	return max
}

// TopOutboundScore is the highest outbound anomaly score among the group's
// requests.
func (g *PathGroup) TopOutboundScore() int {
	max := 0
	for _, r := range g.Requests {
		if r.OutboundScore > max {
			max = r.OutboundScore
		}
	}
	return max
}

// Hits is the total number of rule violations across the group's requests.
func (g *PathGroup) Hits() int {
	n := 0
	for _, r := range g.Requests {
		n += len(r.Violations)
	}
	return n
}

// PathGroups groups the vhost's flagged requests by URI path, sorted by number
// of flagged requests descending (ties broken by total hits).
func (v *Vhost) PathGroups() []*PathGroup {
	byPath := map[string]*PathGroup{}
	var order []string
	for _, r := range v.Requests {
		if !r.Listed() {
			continue
		}
		g, ok := byPath[r.URI]
		if !ok {
			g = &PathGroup{Path: r.URI}
			byPath[r.URI] = g
			order = append(order, r.URI)
		}
		g.Requests = append(g.Requests, r)
	}
	groups := make([]*PathGroup, 0, len(order))
	for _, p := range order {
		groups = append(groups, byPath[p])
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if len(groups[i].Requests) != len(groups[j].Requests) {
			return len(groups[i].Requests) > len(groups[j].Requests)
		}
		return groups[i].Hits() > groups[j].Hits()
	})
	return groups
}

// GroupForPath returns a PathGroup of this vhost's flagged requests on the
// given URI path (used for "mark all on path" from the by-score view).
func (v *Vhost) GroupForPath(path string) *PathGroup {
	g := &PathGroup{Path: path}
	for _, r := range v.Requests {
		if r.Listed() && r.URI == path {
			g.Requests = append(g.Requests, r)
		}
	}
	return g
}

// Dataset is the full parsed result: all requests plus vhost groupings.
type Dataset struct {
	Requests []*Request
	Vhosts   []*Vhost
}

// TotalRequests is the count of all requests across all vhosts.
func (d *Dataset) TotalRequests() int { return len(d.Requests) }

// Build groups requests into vhosts, sorting vhosts by flagged-request count
// descending.
func Build(requests []*Request) *Dataset {
	byVhost := map[string]*Vhost{}
	var order []string
	for _, r := range requests {
		name := r.Vhost
		if name == "" {
			name = UnknownVhost
		}
		v, ok := byVhost[name]
		if !ok {
			v = &Vhost{Name: name}
			byVhost[name] = v
			order = append(order, name)
		}
		v.Requests = append(v.Requests, r)
	}
	vhosts := make([]*Vhost, 0, len(order))
	for _, n := range order {
		vhosts = append(vhosts, byVhost[n])
	}
	sort.SliceStable(vhosts, func(i, j int) bool {
		return vhosts[i].Flagged() > vhosts[j].Flagged()
	})
	return &Dataset{Requests: requests, Vhosts: vhosts}
}
