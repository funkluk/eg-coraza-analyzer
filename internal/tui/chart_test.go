package tui

import (
	"testing"

	"eg-coraza-analyzer/internal/model"
)

func TestScoreHistogram(t *testing.T) {
	reqs := []*model.Request{
		{InboundScore: 5, OutboundScore: 0},
		{InboundScore: 5, OutboundScore: 4},
		{InboundScore: 0, OutboundScore: 4}, // inbound 0 skipped
		{InboundScore: 10, OutboundScore: 0},
	}
	scores, counts := scoreHistogram(reqs, false)
	if len(scores) != 2 || scores[0] != 5 || scores[1] != 10 {
		t.Fatalf("inbound scores = %v, want [5 10]", scores)
	}
	if counts[5] != 2 || counts[10] != 1 {
		t.Errorf("inbound counts = %v, want 5:2 10:1", counts)
	}

	oScores, oCounts := scoreHistogram(reqs, true)
	if len(oScores) != 1 || oScores[0] != 4 || oCounts[4] != 2 {
		t.Errorf("outbound = %v / %v, want [4] 4:2", oScores, oCounts)
	}
}

func TestCappedMax(t *testing.T) {
	if got := cappedMax([]int{634, 13, 12, 11}); got != 13 {
		t.Errorf("cappedMax outlier = %v, want 13 (ignore the 634 spike)", got)
	}
	if got := cappedMax([]int{8, 6, 5}); got != 8 {
		t.Errorf("cappedMax non-outlier = %v, want 8", got)
	}
	if got := cappedMax([]int{100, 90}); got != 100 {
		t.Errorf("cappedMax with <3 bars = %v, want 100 (true max)", got)
	}
	if got := cappedMax(nil); got != 1 {
		t.Errorf("cappedMax empty = %v, want 1", got)
	}
}
