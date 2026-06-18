package parse

import (
	"strings"
	"testing"
)

// The three example lines from the task: one access log (added) plus the two
// rule triggers and one interruption, deliberately shuffled so the access log
// arrives last to exercise order-independent correlation.
const sample = `[2026-06-08 19:01:30.030][65][error][golang] [contrib/golang/common/log/cgo.cc:24] {"msg":"WAF rule triggered: Possible Remote File Inclusion (RFI) Attack: Off-Domain Reference/Link","tx":"432c726a-882a-4d71-9498-25daf7338f25","hostname":"10.244.0.8","uri":"/api/Complaints","client":"172.18.0.1","request_id":"432c726a-882a-4d71-9498-25daf7338f25","crs":{"version":"OWASP_CRS/4.25.0","violated_rule":{"id":"931130","revision":"","version":"OWASP_CRS/4.25.0","file":"@owasp_crs/REQUEST-931-APPLICATION-ATTACK-RFI.conf","line":"5040","message":"Possible Remote File Inclusion (RFI) Attack: Off-Domain Reference/Link","data":"Matched Data: https://example.com found within ARGS_POST:message: .example.com","severity":"critical","maturity":"0","accuracy":"0","category":"REQUEST-931-APPLICATION-ATTACK-RFI","tags":["application-multi","language-multi","platform-multi","attack-rfi","paranoia-level/2","OWASP_CRS","OWASP_CRS/ATTACK-RFI","capec/1000/152/175/253"],"match":{"name":"ARGS_POST","key":"message","op":"","value":"Saw correct info at https://example.com"}}}}
[2026-06-08 19:01:30.032][65][error][golang] [contrib/golang/common/log/cgo.cc:24] {"msg":"WAF rule triggered: Inbound Anomaly Score Exceeded (Total Score: 5)","tx":"432c726a-882a-4d71-9498-25daf7338f25","hostname":"10.244.0.8","uri":"/api/Complaints","client":"172.18.0.1","request_id":"432c726a-882a-4d71-9498-25daf7338f25","crs":{"version":"OWASP_CRS/4.25.0","violated_rule":{"id":"949110","revision":"","version":"OWASP_CRS/4.25.0","file":"@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf","line":"12812","message":"Inbound Anomaly Score Exceeded (Total Score: 5)","data":"","severity":"unknown","maturity":"0","accuracy":"0","category":"REQUEST-949-BLOCKING-EVALUATION","tags":["anomaly-evaluation","OWASP_CRS"],"match":{"name":"TX","key":"blocking_inbound_anomaly_score","op":"","value":"5"}}}}
[2026-06-08 19:01:30.032][65][error][golang] [contrib/golang/common/log/cgo.cc:24] {"msg":"request validation failed","action":"DecodeData","request-id":"432c726a-882a-4d71-9498-25daf7338f25","error":"found interruption"}
{":authority":"juice-shop-gw.127-0-0-1.nip.io:8445","method":"POST","requested_server_name":"juice-shop-gw.127-0-0-1.nip.io","response_code":403,"start_time":"2026-06-08T19:01:29.995Z","user-agent":"python-requests/2.32.3","x-envoy-origin-path":"/api/Complaints?foo=bar","x-forwarded-for":"172.18.0.1","x-request-id":"432c726a-882a-4d71-9498-25daf7338f25"}`

func TestParseCorrelatesAndSkipsAggregation(t *testing.T) {
	reqs, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(reqs) != 1 {
		t.Fatalf("got %d requests, want 1", len(reqs))
	}
	r := reqs[0]

	if r.Vhost != "juice-shop-gw.127-0-0-1.nip.io" {
		t.Errorf("vhost = %q", r.Vhost)
	}
	if r.Method != "POST" {
		t.Errorf("method = %q", r.Method)
	}
	if r.URI != "/api/Complaints" {
		t.Errorf("uri = %q, want query stripped", r.URI)
	}
	if r.ClientIP != "172.18.0.1" {
		t.Errorf("client = %q", r.ClientIP)
	}
	if r.ResponseCode != 403 || !r.Blocked {
		t.Errorf("response_code=%d blocked=%v", r.ResponseCode, r.Blocked)
	}
	if r.InboundScore != 5 {
		t.Errorf("inbound score = %d, want 5 (from 949110)", r.InboundScore)
	}

	// 949110 is an aggregation rule and must NOT appear as a violation.
	if len(r.Violations) != 1 {
		t.Fatalf("got %d violations, want 1 (931130 only)", len(r.Violations))
	}
	v := r.Violations[0]
	if v.RuleID != "931130" {
		t.Errorf("violation rule = %q", v.RuleID)
	}
	if v.Paranoia != 2 {
		t.Errorf("paranoia = %d, want 2", v.Paranoia)
	}
	if v.Match.Name != "ARGS_POST" || v.Match.Key != "message" {
		t.Errorf("match = %+v, want ARGS_POST:message", v.Match)
	}
}

// Two rule-980170 reporting lines (verbatim from the task) plus an access-log
// line per request. Request 1 has inbound detection 5 / outbound 0; request 2
// has inbound 0 / outbound detection 4.
const reportingSample = `[2026-06-18 11:38:47.558][42][error][golang] [contrib/golang/common/log/cgo.cc:24] {"msg":"WAF rule triggered: Anomaly Scores","tx":"req1","hostname":"10.244.0.8","uri":"/a","client":"172.18.0.1","request_id":"req1","crs":{"version":"OWASP_CRS/4.25.0","violated_rule":{"id":"980170","message":"Anomaly Scores: (Inbound Scores: blocking=5, detection=5, per_pl=5-0-0-0, threshold=5) - (Outbound Scores: blocking=0, detection=0, per_pl=0-0-0-0, threshold=4) - (SQLI=0, XSS=0, RFI=0, LFI=0, RCE=0, PHPI=0, HTTP=0, SESS=0, COMBINED_SCORE=5)","data":"","severity":"unknown","category":"RESPONSE-980-CORRELATION","tags":["reporting","OWASP_CRS"],"match":{"name":"UNKNOWN","key":"","op":"","value":""}}}}
{"requested_server_name":"h1","method":"POST","response_code":403,"x-envoy-origin-path":"/a","x-forwarded-for":"172.18.0.1","x-request-id":"req1"}
[2026-06-18 11:39:02.474][42][error][golang] [contrib/golang/common/log/cgo.cc:24] {"msg":"WAF rule triggered: Anomaly Scores","tx":"req2","hostname":"10.244.0.8","uri":"/b","client":"172.18.0.1","request_id":"req2","crs":{"version":"OWASP_CRS/4.25.0","violated_rule":{"id":"980170","message":"Anomaly Scores: (Inbound Scores: blocking=0, detection=0, per_pl=0-0-0-0, threshold=5) - (Outbound Scores: blocking=4, detection=4, per_pl=0-4-0-0, threshold=4) - (SQLI=0, XSS=0, RFI=0, LFI=0, RCE=0, PHPI=0, HTTP=0, SESS=0, COMBINED_SCORE=4)","data":"","severity":"unknown","category":"RESPONSE-980-CORRELATION","tags":["reporting","OWASP_CRS"],"match":{"name":"UNKNOWN","key":"","op":"","value":""}}}}
{"requested_server_name":"h1","method":"GET","response_code":200,"x-envoy-origin-path":"/b","x-forwarded-for":"172.18.0.1","x-request-id":"req2"}`

func TestParseReportingScores(t *testing.T) {
	reqs, err := Parse(strings.NewReader(reportingSample))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	byID := map[string]int{}
	for i, r := range reqs {
		byID[r.ID] = i
		// 980170 is a reporting rule and must not appear as a violation.
		if len(r.Violations) != 0 {
			t.Errorf("%s: got %d violations, want 0", r.ID, len(r.Violations))
		}
	}
	r1 := reqs[byID["req1"]]
	if r1.InboundScore != 5 || r1.OutboundScore != 0 {
		t.Errorf("req1 scores = in %d / out %d, want 5 / 0", r1.InboundScore, r1.OutboundScore)
	}
	r2 := reqs[byID["req2"]]
	if r2.InboundScore != 0 || r2.OutboundScore != 4 {
		t.Errorf("req2 scores = in %d / out %d, want 0 / 4", r2.InboundScore, r2.OutboundScore)
	}
}

// parseCorrelationScores extracts the inbound/outbound detection values.
func TestParseCorrelationScores(t *testing.T) {
	msg := "Anomaly Scores: (Inbound Scores: blocking=5, detection=8, per_pl=8-0-0-0, threshold=5) - (Outbound Scores: blocking=4, detection=6, per_pl=0-6-0-0, threshold=4)"
	in, out, ok := parseCorrelationScores(msg)
	if !ok || in != 8 || out != 6 {
		t.Errorf("got in=%d out=%d ok=%v, want 8/6/true (detection, not blocking)", in, out, ok)
	}
	if _, _, ok := parseCorrelationScores("no scores here"); ok {
		t.Error("expected ok=false for a message without scores")
	}
}
