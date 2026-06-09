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
	out := Generate(ds, fp, 1000)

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
	out := Generate(model.Build(reqs), fp, 1000)
	if n := strings.Count(out, "931130;ARGS_POST:url"); n != 1 {
		t.Errorf("ARGS_POST:url appears %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "931130;ARGS_POST:redirect") {
		t.Errorf("ARGS_POST:redirect should be kept:\n%s", out)
	}
}

func TestGenerateNoMarks(t *testing.T) {
	ds := model.Build(nil)
	out := Generate(ds, model.NewFPSet(), 1000)
	if !strings.Contains(out, "No false positives marked") {
		t.Errorf("expected empty-marks message, got:\n%s", out)
	}
}
