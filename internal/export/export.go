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

// targetCollection returns the collection a target removal can name, or "" when
// the violation has none. Coraza logs "UNKNOWN" when it cannot attribute the
// match to a variable, which is no more usable than an empty name.
func targetCollection(v model.Violation) string {
	name := strings.TrimSpace(v.Match.Name)
	if strings.EqualFold(name, "UNKNOWN") {
		return ""
	}
	return name
}

// directives builds the ordered seclang directives for one path's marked
// violations.
//
//   - Rule 911100 (method enforcement) is handled specially: the offending
//     methods (from match.value) are added to the defaults in a single
//     setvar:'tx.allowed_methods=...' directive.
//   - A violation without a usable match target (Coraza logged no variable, or
//     "UNKNOWN") has no target to remove, so the rule itself is removed with
//     ctl:ruleRemoveById. That covers the whole rule, so the target-specific
//     directives for the same rule id are dropped.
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

	// Rules with no usable target: the whole rule goes, so its target-specific
	// directives are redundant.
	whole := map[string]bool{}
	broad := map[[2]string]bool{}
	for _, v := range viols {
		if v.RuleID == methodEnforcementRule {
			continue
		}
		name := targetCollection(v)
		if name == "" {
			whole[v.RuleID] = true
			continue
		}
		if v.Match.Key == "" {
			broad[[2]string{v.RuleID, name}] = true
		}
	}

	seen := map[[3]string]bool{}
	for _, v := range viols {
		if v.RuleID == methodEnforcementRule {
			continue
		}
		rid := v.RuleID
		name := targetCollection(v)
		k := v.Match.Key

		if whole[rid] {
			key := [3]string{rid, "", ""}
			if !seen[key] {
				seen[key] = true
				out = append(out, "ctl:ruleRemoveById="+rid)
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

// contentTypeBase returns the media type without parameters, e.g.
// "text/plain;charset=UTF-8" -> "text/plain".
func contentTypeBase(value string) string {
	return strings.TrimSpace(strings.SplitN(value, ";", 2)[0])
}

// restrictedHeaderName returns the offending header of a 920450/920451
// violation. Coraza reports it as the match key of REQUEST_HEADERS_NAMES; the
// matched value carries the same name, so it serves as fallback.
func restrictedHeaderName(v model.Violation) string {
	if h := strings.TrimSpace(v.Match.Key); h != "" {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.TrimSpace(v.Match.Value))
}

// Generate renders the seclang exceptions for all marked false positives.
// SecRule ids auto-increment from startID. Returns a friendly message if
// nothing is marked. Rules 920420 and 920450/920451 get their own chained
// rules; everything else goes through directives().
func Generate(ds *model.Dataset, fp *model.FPSet, rem *model.RemediationSet, startID int) string {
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
			// Separate the rules that need their own chained rule (920420 by
			// content-type, 920450/920451 by header name) from the ordinary
			// target-removal rules.
			var rest []model.Violation
			cts := map[string]bool{}
			hdrRules := map[string]map[string]bool{} // header -> rule ids
			for _, v := range byPath[p] {
				switch {
				case v.RuleID == model.ContentTypeRule:
					cts[contentTypeBase(v.Match.Value)] = true
				case model.IsRestrictedHeaderRule(v.RuleID):
					h := restrictedHeaderName(v)
					if h == "" {
						rest = append(rest, v) // nothing to chain on
						continue
					}
					if hdrRules[h] == nil {
						hdrRules[h] = map[string]bool{}
					}
					hdrRules[h][v.RuleID] = true
				default:
					rest = append(rest, v)
				}
			}

			if dirs := directives(rest); len(dirs) > 0 {
				line := fmt.Sprintf("phase:1,nolog,pass,id:%d,%s", id, strings.Join(dirs, ","))
				id++
				fmt.Fprintf(&b, "SecRule REQUEST_URI \"@beginsWith %s\" \"%s\"\n", p, line)
			}

			// One chained rule per distinct offending content-type.
			if len(cts) > 0 {
				ctl := rem.Get(vh.Name, p).Ctl()
				if ctl == "" {
					ctl = model.RemJSON.Ctl() // defensive default; picker normally sets it
				}
				var ctList []string
				for ct := range cts {
					ctList = append(ctList, ct)
				}
				sort.Strings(ctList)
				for _, ct := range ctList {
					fmt.Fprintf(&b,
						"SecRule REQUEST_HEADERS:Content-Type \"@beginsWith %s\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n"+
							"    SecRule REQUEST_URI \"@beginsWith %s\" \"t:none,ctl:ruleRemoveById=%s,%s\"\n",
						ct, id, p, model.ContentTypeRule, ctl)
					id++
				}
			}

			// One chained rule per offending restricted header, removing only
			// the rule(s) that fired for it.
			if len(hdrRules) > 0 {
				var hdrs []string
				for h := range hdrRules {
					hdrs = append(hdrs, h)
				}
				sort.Strings(hdrs)
				for _, h := range hdrs {
					var rids []string
					for rid := range hdrRules[h] {
						rids = append(rids, "ctl:ruleRemoveById="+rid)
					}
					sort.Strings(rids)
					fmt.Fprintf(&b,
						"SecRule &REQUEST_HEADERS:%s \"@ge 1\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n"+
							"    SecRule REQUEST_URI \"@beginsWith %s\" \"t:none,%s\"\n",
						h, id, p, strings.Join(rids, ","))
					id++
				}
			}
		}
		b.WriteString("\n")
	}

	if !any {
		return "No false positives marked. Mark violations with f / F / A, then press g.\n"
	}
	return b.String()
}
