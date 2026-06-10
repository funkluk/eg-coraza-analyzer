package model

import "testing"

func TestParseIPFilter(t *testing.T) {
	if f, err := ParseIPFilter(""); err != nil || f.Active() {
		t.Errorf("empty: active=%v err=%v, want inactive/nil", f.Active(), err)
	}
	if _, err := ParseIPFilter("999.1.2.3"); err == nil {
		t.Errorf("invalid IP should error")
	}
	if _, err := ParseIPFilter("10.0.0.0/99"); err == nil {
		t.Errorf("invalid CIDR should error")
	}
}

func TestIPFilterMatches(t *testing.T) {
	single, _ := ParseIPFilter("172.18.0.1")
	if !single.Matches("172.18.0.1") {
		t.Error("single IP should match itself")
	}
	if single.Matches("172.18.0.2") {
		t.Error("single IP should not match a different IP")
	}

	cidr, _ := ParseIPFilter("172.18.0.0/16")
	if !cidr.Matches("172.18.99.42") {
		t.Error("CIDR should contain in-range IP")
	}
	if cidr.Matches("10.0.0.1") {
		t.Error("CIDR should not contain out-of-range IP")
	}

	// X-Forwarded-For list: any token matching qualifies.
	if !cidr.Matches("10.0.0.5, 172.18.0.1") {
		t.Error("XFF list should match on any in-range token")
	}

	inactive, _ := ParseIPFilter("")
	if !inactive.Matches("anything") {
		t.Error("inactive filter should match everything")
	}
}

func TestFilterRequests(t *testing.T) {
	reqs := []*Request{
		{ID: "a", ClientIP: "172.18.0.1"},
		{ID: "b", ClientIP: "10.0.0.7"},
		{ID: "c", ClientIP: "172.18.5.9"},
	}
	f, _ := ParseIPFilter("172.18.0.0/16")
	got := FilterRequests(reqs, f)
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "c" {
		t.Fatalf("filtered = %v, want [a c]", ids(got))
	}

	inactive, _ := ParseIPFilter("")
	if len(FilterRequests(reqs, inactive)) != 3 {
		t.Error("inactive filter should keep all requests")
	}
}

func ids(reqs []*Request) []string {
	out := make([]string, len(reqs))
	for i, r := range reqs {
		out[i] = r.ID
	}
	return out
}
