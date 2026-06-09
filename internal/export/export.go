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

// directives builds the ordered, de-duplicated ctl:ruleRemoveTargetById list
// for one path's marked violations.
//
// Every (ruleID, collection, key) is emitted at most once. If a (ruleID,
// collection) appears with an empty key (a broad target removal), the
// key-specific variants for that same rule+collection are dropped, since the
// broad form already covers them.
func directives(viols []model.Violation) []string {
	broad := map[[2]string]bool{}
	for _, v := range viols {
		if v.Match.Name != "" && v.Match.Key == "" {
			broad[[2]string{v.RuleID, v.Match.Name}] = true
		}
	}

	var out []string
	seen := map[[3]string]bool{}
	for _, v := range viols {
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
