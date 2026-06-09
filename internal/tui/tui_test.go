package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/model"
)

func sampleDataset() (*model.Dataset, *model.FPSet, *model.ReviewSet) {
	r1 := &model.Request{
		ID: "r1", Vhost: "h1", Method: "POST", URI: "/api/x", ResponseCode: 403, Blocked: true,
		InboundScore: 5,
		Violations: []model.Violation{
			{RuleID: "942100", Category: "sqli", Message: "SQLi", Paranoia: 1,
				Match: model.Match{Name: "ARGS_POST", Key: "q"}},
		},
	}
	r2 := &model.Request{
		ID: "r2", Vhost: "h1", Method: "GET", URI: "/api/x", ResponseCode: 200,
		InboundScore: 3,
		Violations: []model.Violation{
			{RuleID: "931130", Category: "rfi", Message: "RFI", Paranoia: 2,
				Match: model.Match{Name: "ARGS_POST", Key: "url"}},
		},
	}
	clean := &model.Request{ID: "r3", Vhost: "h1", Method: "GET", URI: "/ok", ResponseCode: 200}
	return model.Build([]*model.Request{r1, r2, clean}), model.NewFPSet(), model.NewReviewSet()
}

func send(t *testing.T, m Model, s string) Model {
	t.Helper()
	var msg tea.KeyMsg
	switch s {
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	case "space":
		msg = tea.KeyMsg{Type: tea.KeySpace}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
	next, _ := m.Update(msg)
	return next.(Model)
}

func newModel(t *testing.T) (Model, *model.FPSet, *model.ReviewSet) {
	ds, fp, rv := sampleDataset()
	m := New(ds, fp, rv, 1000)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	return next.(Model), fp, rv
}

func TestNavigatePathDrilldown(t *testing.T) {
	m, fp, rv := newModel(t)

	if m.screen != screenVhost {
		t.Fatalf("start screen = %v, want vhost", m.screen)
	}
	if !strings.Contains(m.View(), "VIOLATED") || !strings.Contains(m.View(), "TOTAL") {
		t.Errorf("vhost view missing column headers")
	}

	m = send(t, m, "enter") // -> section (by path)
	if m.screen != screenSection || m.mode != byPath {
		t.Fatalf("after enter: screen=%v mode=%v", m.screen, m.mode)
	}
	m = send(t, m, "s")
	if m.mode != byScore {
		t.Fatalf("s did not toggle to byScore")
	}
	m = send(t, m, "s") // back to byPath

	m = send(t, m, "enter") // -> request list for /api/x
	if m.screen != screenRequests {
		t.Fatalf("after enter on path: screen=%v, want requests", m.screen)
	}
	if len(m.reqList) != 2 {
		t.Fatalf("request list has %d, want 2", len(m.reqList))
	}

	// Analyze both requests; path roll-up should report fully analyzed.
	m = send(t, m, "space") // analyze r1
	m = send(t, m, "down")
	m = send(t, m, "space") // analyze r2
	if rv.Count() != 2 {
		t.Fatalf("analyzed count = %d, want 2", rv.Count())
	}
	if !rv.PathAnalyzed(m.reqGroup) {
		t.Errorf("path should be fully analyzed (2/2)")
	}

	m = send(t, m, "enter") // -> request detail for r2 (cursor moved to r2)
	if m.screen != screenRequestDetail || m.detailReq.ID != "r2" {
		t.Fatalf("after enter: screen=%v req=%v", m.screen, m.detailReq.ID)
	}

	m = send(t, m, "f") // mark r2's violation FP
	if fp.Count() != 1 {
		t.Fatalf("after f: fp=%d, want 1", fp.Count())
	}
	m = send(t, m, "A") // mark all on path FP -> r1 + r2
	if fp.Count() != 2 {
		t.Fatalf("after A: fp=%d, want 2", fp.Count())
	}

	m = send(t, m, "g")
	exp := m.FinalExport()
	if !strings.Contains(exp, "@beginsWith /api/x") ||
		!strings.Contains(exp, "942100;ARGS_POST:q") ||
		!strings.Contains(exp, "931130;ARGS_POST:url") {
		t.Errorf("export missing expected content:\n%s", exp)
	}

	m = send(t, m, "q") // export -> back to detail
	if m.screen != screenRequestDetail {
		t.Fatalf("q from export: screen=%v, want request detail", m.screen)
	}
	m = send(t, m, "esc") // detail -> requests
	if m.screen != screenRequests {
		t.Fatalf("esc from detail: screen=%v, want requests", m.screen)
	}
	m = send(t, m, "esc") // requests -> section
	m = send(t, m, "esc") // section -> vhost
	if m.screen != screenVhost {
		t.Fatalf("esc chain: screen=%v, want vhost", m.screen)
	}
}

func TestByScoreEntersDetailDirectly(t *testing.T) {
	m, _, _ := newModel(t)
	m = send(t, m, "enter") // section
	m = send(t, m, "s")     // by score
	m = send(t, m, "enter") // -> request detail directly (highest score = r1)
	if m.screen != screenRequestDetail {
		t.Fatalf("by-score enter: screen=%v, want request detail", m.screen)
	}
	if m.detailReq.ID != "r1" {
		t.Errorf("by-score top request = %v, want r1 (score 5)", m.detailReq.ID)
	}
	// esc returns to the section (no request-list level in score mode).
	m = send(t, m, "esc")
	if m.screen != screenSection {
		t.Fatalf("esc from by-score detail: screen=%v, want section", m.screen)
	}
}

func TestViewsRenderWithoutPanic(t *testing.T) {
	m, _, _ := newModel(t)
	for _, s := range []string{"enter", "enter", "enter", "g"} {
		if m.View() == "" {
			t.Fatalf("empty view before %q", s)
		}
		m = send(t, m, s)
	}
	if m.View() == "" {
		t.Fatal("empty export view")
	}
}
