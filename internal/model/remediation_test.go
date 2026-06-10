package model

import "testing"

func TestRemediationCtl(t *testing.T) {
	cases := map[Remediation]string{
		RemNone:          "",
		RemJSON:          "ctl:requestBodyProcessor=JSON",
		RemXML:           "ctl:requestBodyProcessor=XML",
		RemURLENCODED:    "ctl:requestBodyProcessor=URLENCODED",
		RemMULTIPART:     "ctl:requestBodyProcessor=MULTIPART",
		RemBodyAccessOff: "ctl:requestBodyAccess=off",
	}
	for r, want := range cases {
		if got := r.Ctl(); got != want {
			t.Errorf("Remediation(%d).Ctl() = %q, want %q", r, got, want)
		}
	}
}

func TestRemediationSet(t *testing.T) {
	s := NewRemediationSet()
	if s.Get("h1", "/p") != RemNone {
		t.Error("unset should be RemNone")
	}
	s.Set("h1", "/p", RemJSON)
	if s.Get("h1", "/p") != RemJSON {
		t.Error("expected JSON after Set")
	}
	if s.Get("h2", "/p") != RemNone || s.Get("h1", "/q") != RemNone {
		t.Error("remediation must be keyed by both vhost and path")
	}
	if s.Count() != 1 {
		t.Errorf("count = %d, want 1", s.Count())
	}
	// Setting RemNone clears.
	s.Set("h1", "/p", RemNone)
	if s.Get("h1", "/p") != RemNone || s.Count() != 0 {
		t.Error("setting RemNone should clear the entry")
	}
}
