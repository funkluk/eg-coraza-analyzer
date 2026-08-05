package export

import (
	"strings"
	"testing"

	"eg-coraza-analyzer/internal/model"
)

func v(rule, name, key string) model.Violation {
	return model.Violation{RuleID: rule, Match: model.Match{Name: name, Key: key}}
}

// req builds a request on a path with the given violations, all marked FP.
func markedReq(fp *model.FPSet, vhost, path string, viols ...model.Violation) *model.Request {
	r := &model.Request{ID: path + "-" + vhost, Vhost: vhost, URI: path, Violations: viols}
	fp.MarkRequest(r)
	return r
}

func TestGenerateDedupAndBroadTarget(t *testing.T) {
	fp := model.NewFPSet()
	// Same (rule,collection) twice -> one directive.
	// 942440 appears with key "comment" AND without a key -> broad wins.
	reqs := []*model.Request{
		markedReq(fp, "h1", "/api/Feedbacks",
			v("942380", "ARGS_POST", ""),
			v("942380", "ARGS_POST", ""),
			v("942440", "ARGS_POST", "comment"),
			v("942440", "ARGS_POST", ""),
		),
	}
	ds := model.Build(reqs)
	out := Generate(ds, fp, model.NewRemediationSet(), 1000)

	if !strings.Contains(out, "# vhost: h1") {
		t.Errorf("missing vhost header:\n%s", out)
	}
	if !strings.Contains(out, `@beginsWith /api/Feedbacks`) {
		t.Errorf("missing SecRule line:\n%s", out)
	}
	if !strings.Contains(out, "id:1000") {
		t.Errorf("missing rule id:\n%s", out)
	}
	if n := strings.Count(out, "ruleRemoveTargetById=942380;ARGS_POST"); n != 1 {
		t.Errorf("942380;ARGS_POST appears %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "ruleRemoveTargetById=942440;ARGS_POST") ||
		strings.Contains(out, "942440;ARGS_POST:comment") {
		t.Errorf("broad form should win for 942440, dropping :comment:\n%s", out)
	}
}

func TestGenerateKeepsDistinctParams(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/api/x",
			v("931130", "ARGS_POST", "url"),
			v("931130", "ARGS_POST", "url"),
			v("931130", "ARGS_POST", "redirect"),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 1000)
	if n := strings.Count(out, "931130;ARGS_POST:url"); n != 1 {
		t.Errorf("ARGS_POST:url appears %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "931130;ARGS_POST:redirect") {
		t.Errorf("ARGS_POST:redirect should be kept:\n%s", out)
	}
}

func TestGenerateNoTargetRemovesWholeRule(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/x",
			v("920100", "", ""),        // Coraza logged no variable
			v("920210", "UNKNOWN", ""), // ... or could not attribute one
			v("942100", "ARGS_POST", "q"),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 1000)

	if !strings.Contains(out, "ctl:ruleRemoveById=920100") ||
		!strings.Contains(out, "ctl:ruleRemoveById=920210") {
		t.Errorf("targetless violations should use ruleRemoveById:\n%s", out)
	}
	if strings.Contains(out, "ruleRemoveTargetById=920100") ||
		strings.Contains(out, "UNKNOWN") {
		t.Errorf("no target means no ruleRemoveTargetById:\n%s", out)
	}
	// Rules with a real target are unaffected.
	if !strings.Contains(out, "ctl:ruleRemoveTargetById=942100;ARGS_POST:q") {
		t.Errorf("targeted rule should be untouched:\n%s", out)
	}
}

func TestGenerateWholeRuleWinsOverTargets(t *testing.T) {
	fp := model.NewFPSet()
	// Same rule seen once without a target and once with one: removing the rule
	// covers both, so the target directive must be dropped.
	reqs := []*model.Request{
		markedReq(fp, "h1", "/x",
			v("920270", "ARGS", "q"),
			v("920270", "", ""),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 1000)

	if n := strings.Count(out, "ctl:ruleRemoveById=920270"); n != 1 {
		t.Errorf("want one ruleRemoveById=920270, got %d:\n%s", n, out)
	}
	if strings.Contains(out, "ruleRemoveTargetById=920270") {
		t.Errorf("target directive is redundant once the rule is removed:\n%s", out)
	}
}

func TestGenerateNoMarks(t *testing.T) {
	ds := model.Build(nil)
	out := Generate(ds, model.NewFPSet(), model.NewRemediationSet(), 1000)
	if !strings.Contains(out, "No false positives marked") {
		t.Errorf("expected empty-marks message, got:\n%s", out)
	}
}

// vMethod builds a 911100 method-enforcement violation for the given method.
func vMethod(method string) model.Violation {
	return model.Violation{RuleID: "911100", Match: model.Match{Name: "REQUEST_METHOD", Value: method}}
}

func TestGenerateMethodEnforcement(t *testing.T) {
	fp := model.NewFPSet()
	// Two requests on the same path triggering 911100 with PUT and DELETE.
	reqs := []*model.Request{
		markedReq(fp, "h1", "/rest/x", vMethod("PUT")),
		markedReq(fp, "h1", "/rest/x", vMethod("DELETE")),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 1000)

	if !strings.Contains(out, "setvar:'tx.allowed_methods=GET HEAD POST OPTIONS DELETE PUT'") {
		t.Errorf("expected setvar with defaults + DELETE PUT, got:\n%s", out)
	}
	if strings.Contains(out, "ruleRemoveTargetById=911100") {
		t.Errorf("911100 should NOT use ruleRemoveTargetById:\n%s", out)
	}
}

// vCT builds a 920420 content-type violation with the given Content-Type value.
func vCT(value string) model.Violation {
	return model.Violation{RuleID: "920420", Match: model.Match{Name: "REQUEST_HEADERS", Key: "content-type", Value: value}}
}

func TestGenerateContentTypeChained(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/api/x", vCT("text/plain;charset=UTF-8")),
	}
	rem := model.NewRemediationSet()
	rem.Set("h1", "/api/x", model.RemJSON)

	out := Generate(model.Build(reqs), fp, rem, 1000)
	if !strings.Contains(out, `SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/plain" "id:1000,phase:1,pass,t:none,nolog,chain"`) {
		t.Errorf("missing chained content-type rule:\n%s", out)
	}
	if !strings.Contains(out, `SecRule REQUEST_URI "@beginsWith /api/x" "t:none,ctl:ruleRemoveById=920420,ctl:requestBodyProcessor=JSON"`) {
		t.Errorf("missing chained child with ruleRemoveById + processor:\n%s", out)
	}
	if strings.Contains(out, "ruleRemoveTargetById=920420") {
		t.Errorf("920420 must not use ruleRemoveTargetById:\n%s", out)
	}
}

func TestGenerateContentTypeBodyAccessOff(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{markedReq(fp, "h1", "/api/x", vCT("text/plain"))}
	rem := model.NewRemediationSet()
	rem.Set("h1", "/api/x", model.RemBodyAccessOff)

	out := Generate(model.Build(reqs), fp, rem, 1000)
	if !strings.Contains(out, "ctl:ruleRemoveById=920420,ctl:requestBodyAccess=off") {
		t.Errorf("expected requestBodyAccess=off:\n%s", out)
	}
}

func TestGenerateContentTypePlusOtherRule(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/api/x",
			vCT("text/plain;charset=UTF-8"),
			v("942100", "ARGS_POST", "q"),
		),
	}
	rem := model.NewRemediationSet()
	rem.Set("h1", "/api/x", model.RemXML)

	out := Generate(model.Build(reqs), fp, rem, 1000)
	// Ordinary rule still uses the main @beginsWith REQUEST_URI rule.
	if !strings.Contains(out, "ctl:ruleRemoveTargetById=942100;ARGS_POST:q") {
		t.Errorf("missing main rule for 942100:\n%s", out)
	}
	// 920420 uses its own chained rule with XML.
	if !strings.Contains(out, `@beginsWith text/plain`) || !strings.Contains(out, "ctl:requestBodyProcessor=XML") {
		t.Errorf("missing chained XML rule:\n%s", out)
	}
}

// vHdr builds a 920450/920451 restricted-header violation for the given header.
func vHdr(rule, header string) model.Violation {
	return model.Violation{RuleID: rule, Match: model.Match{Name: "REQUEST_HEADERS_NAMES", Key: header, Value: header}}
}

func TestGenerateRestrictedHeaderChained(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/bar", vHdr("920450", "x-http-method-override")),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 200)

	if !strings.Contains(out, `SecRule &REQUEST_HEADERS:x-http-method-override "@ge 1" "id:200,phase:1,pass,t:none,nolog,chain"`) {
		t.Errorf("missing chained restricted-header rule:\n%s", out)
	}
	if !strings.Contains(out, `    SecRule REQUEST_URI "@beginsWith /bar" "t:none,ctl:ruleRemoveById=920450"`) {
		t.Errorf("missing chained child with ruleRemoveById:\n%s", out)
	}
	if strings.Contains(out, "ruleRemoveTargetById=920450") {
		t.Errorf("920450 must not use ruleRemoveTargetById:\n%s", out)
	}
}

func TestGenerateRestrictedHeaderGroupsRulesPerHeader(t *testing.T) {
	fp := model.NewFPSet()
	// Same header hit at PL1 and PL2, plus a second header -> two chained rules.
	reqs := []*model.Request{
		markedReq(fp, "h1", "/bar",
			vHdr("920450", "x-http-method-override"),
			vHdr("920451", "x-http-method-override"),
			vHdr("920450", "x-forwarded-host"),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 200)

	if n := strings.Count(out, "&REQUEST_HEADERS:"); n != 2 {
		t.Errorf("want 2 chained header rules, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "t:none,ctl:ruleRemoveById=920450,ctl:ruleRemoveById=920451") {
		t.Errorf("both rule ids should be removed in one chain:\n%s", out)
	}
	if !strings.Contains(out, `&REQUEST_HEADERS:x-forwarded-host "@ge 1" "id:200,`) ||
		!strings.Contains(out, `&REQUEST_HEADERS:x-http-method-override "@ge 1" "id:201,`) {
		t.Errorf("headers should be sorted with increasing ids:\n%s", out)
	}
}

func TestGenerateRestrictedHeaderPlusOtherRule(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/bar",
			vHdr("920450", "x-http-method-override"),
			v("942100", "ARGS_POST", "q"),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 200)

	if !strings.Contains(out, `SecRule REQUEST_URI "@beginsWith /bar" "phase:1,nolog,pass,id:200,ctl:ruleRemoveTargetById=942100;ARGS_POST:q"`) {
		t.Errorf("ordinary rule should keep the main REQUEST_URI form:\n%s", out)
	}
	if !strings.Contains(out, `&REQUEST_HEADERS:x-http-method-override "@ge 1" "id:201,`) {
		t.Errorf("missing chained header rule with next id:\n%s", out)
	}
}

func TestGenerateMethodPlusOtherRule(t *testing.T) {
	fp := model.NewFPSet()
	reqs := []*model.Request{
		markedReq(fp, "h1", "/rest/x",
			vMethod("PUT"),
			v("942100", "ARGS_POST", "q"),
		),
	}
	out := Generate(model.Build(reqs), fp, model.NewRemediationSet(), 1000)

	if !strings.Contains(out, "setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT'") {
		t.Errorf("missing method setvar:\n%s", out)
	}
	if !strings.Contains(out, "ctl:ruleRemoveTargetById=942100;ARGS_POST:q") {
		t.Errorf("missing ctl directive for other rule:\n%s", out)
	}
}
