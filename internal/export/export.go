// Package export turns false-positive marks into seclang rule exceptions,
// grouped per vhost and URI path. The directive de-duplication mirrors the
// corrected logic in k8s-demo-cluster/waf-analyze2.py (_secrule_directives).
package export

import (
	"fmt"
	"sort"
	"strings"

	"eg-coraza-analyzer/internal/model"
)

// methodEnforcementRule (CRS 911100) blocks HTTP methods that are not in
// tx.allowed_methods. The correct exception is not to disable the rule but to
// widen the allowed-methods list, so the offending method(s) are appended to
// the defaults via setvar.
const methodEnforcementRule = "911100"

// defaultAllowedMethods is the CRS default tx.allowed_methods value.
var defaultAllowedMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}

// directives builds the ordered seclang directives for one path's marked
// violations.
//
//   - Rule 911100 (method enforcement) is handled specially: the offending
//     methods (from match.value) are added to the defaults in a single
//     setvar:'tx.allowed_methods=...' directive.
//   - Every other (ruleID, collection, key) becomes a ctl:ruleRemoveTargetById
//     directive, emitted at most once. If a (ruleID, collection) appears with an
//     empty key (a broad target removal), the key-specific variants for that
//     same rule+collection are dropped, since the broad form already covers them.
func directives(viols []model.Violation) []string {
	var out []string

	// 911100: collect offending methods, emit one setvar with defaults + extras.
	extra := map[string]bool{}
	for _, v := range viols {
		if v.RuleID != methodEnforcementRule {
			continue
		}
		if mth := strings.ToUpper(strings.TrimSpace(v.Match.Value)); mth != "" {
			extra[mth] = true
		}
	}
	if len(extra) > 0 {
		methods := append([]string{}, defaultAllowedMethods...)
		for _, d := range defaultAllowedMethods {
			delete(extra, d)
		}
		var rest []string
		for m := range extra {
			rest = append(rest, m)
		}
		sort.Strings(rest)
		methods = append(methods, rest...)
		out = append(out, "setvar:'tx.allowed_methods="+strings.Join(methods, " ")+"'")
	}

	broad := map[[2]string]bool{}
	for _, v := range viols {
		if v.RuleID == methodEnforcementRule {
			continue
		}
		if v.Match.Name != "" && v.Match.Key == "" {
			broad[[2]string{v.RuleID, v.Match.Name}] = true
		}
	}

	seen := map[[3]string]bool{}
	for _, v := range viols {
		if v.RuleID == methodEnforcementRule {
			continue
		}
		rid := v.RuleID
		name := v.Match.Name
		k := v.Match.Key

		if name == "" {
			key := [3]string{rid, "", ""}
			if !seen[key] {
				seen[key] = true
				out = append(out, "ctl:ruleRemoveTargetById="+rid)
			}
			continue
		}
		if k != "" && broad[[2]string{rid, name}] {
			continue
		}
		key := [3]string{rid, name, k}
		if seen[key] {
			continue
		}
		seen[key] = true
		target := name
		if k != "" {
			target += ":" + k
		}
		out = append(out, "ctl:ruleRemoveTargetById="+rid+";"+target)
	}
	return out
}

// Generate renders the seclang exceptions for all marked false positives.
// SecRule ids auto-increment from startID. Returns a friendly message if
// nothing is marked.
func Generate(ds *model.Dataset, fp *model.FPSet, startID int) string {
	var b strings.Builder
	id := startID
	any := false

	for _, vh := range ds.Vhosts {
		byPath := map[string][]model.Violation{}
		var paths []string
		for _, r := range vh.Requests {
			for _, v := range r.Violations {
				if !fp.IsMarked(r, v) {
					continue
				}
				if _, ok := byPath[r.URI]; !ok {
					paths = append(paths, r.URI)
				}
				byPath[r.URI] = append(byPath[r.URI], v)
			}
		}
		if len(paths) == 0 {
			continue
		}
		sort.Strings(paths)
		any = true

		fmt.Fprintf(&b, "# vhost: %s\n", vh.Name)
		for _, p := range paths {
			line := fmt.Sprintf("phase:1,nolog,pass,id:%d", id)
			id++
			if dirs := directives(byPath[p]); len(dirs) > 0 {
				line += "," + strings.Join(dirs, ",")
			}
			fmt.Fprintf(&b, "SecRule REQUEST_URI \"@beginsWith %s\"\n    \"%s\"\n", p, line)
		}
		b.WriteString("\n")
	}

	if !any {
		return "No false positives marked. Mark violations with f / F / A, then press g.\n"
	}
	return b.String()
}
