package model

import "testing"

func TestReviewSetRollup(t *testing.T) {
	r1 := &Request{ID: "a"}
	r2 := &Request{ID: "b"}
	r3 := &Request{ID: "c"}
	g := &PathGroup{Path: "/p", Requests: []*Request{r1, r2, r3}}
	rs := NewReviewSet()

	if rs.PathAnalyzed(g) {
		t.Error("empty review set should not report path analyzed")
	}
	done, total := rs.PathProgress(g)
	if done != 0 || total != 3 {
		t.Fatalf("progress = %d/%d, want 0/3", done, total)
	}

	rs.Toggle(r1)
	rs.Toggle(r2)
	if done, total = rs.PathProgress(g); done != 2 || total != 3 {
		t.Fatalf("progress = %d/%d, want 2/3", done, total)
	}
	if rs.PathAnalyzed(g) {
		t.Error("path should not be fully analyzed at 2/3")
	}

	rs.Toggle(r3)
	if !rs.PathAnalyzed(g) {
		t.Error("path should be analyzed at 3/3")
	}
	if rs.Count() != 3 {
		t.Errorf("count = %d, want 3", rs.Count())
	}

	// TogglePath on a fully-analyzed group clears it.
	if rs.TogglePath(g) {
		t.Error("TogglePath on full group should clear and return false")
	}
	if rs.Count() != 0 {
		t.Errorf("count after clear = %d, want 0", rs.Count())
	}

	// TogglePath on an empty group marks all.
	if !rs.TogglePath(g) {
		t.Error("TogglePath on empty group should mark and return true")
	}
	if !rs.PathAnalyzed(g) {
		t.Error("path should be analyzed after TogglePath")
	}
}
