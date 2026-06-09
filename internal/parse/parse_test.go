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
