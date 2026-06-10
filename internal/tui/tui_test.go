package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/model"
)

func sampleDataset() (*model.Dataset, *model.FPSet, *model.ReviewSet) {
	r1 := &model.Request{
		ID: "r1", Vhost: "h1", Method: "POST", URI: "/api/x", ClientIP: "10.0.0.1", ResponseCode: 403, Blocked: true,
		InboundScore: 5,
		Violations: []model.Violation{
			{RuleID: "942100", Category: "sqli", Message: "SQLi", Paranoia: 1,
				Match: model.Match{Name: "ARGS_POST", Key: "q"}},
		},
	}
	r2 := &model.Request{
		ID: "r2", Vhost: "h1", Method: "GET", URI: "/api/x", ClientIP: "10.0.0.2", ResponseCode: 200,
		InboundScore: 3,
		Violations: []model.Violation{
			{RuleID: "931130", Category: "rfi", Message: "RFI", Paranoia: 2,
				Match: model.Match{Name: "ARGS_POST", Key: "url"}},
		},
	}
	clean := &model.Request{ID: "r3", Vhost: "h1", Method: "GET", URI: "/ok", ClientIP: "192.168.0.5", ResponseCode: 200}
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
	case "backspace":
		msg = tea.KeyMsg{Type: tea.KeyBackspace}
	case "ctrl+u":
		msg = tea.KeyMsg{Type: tea.KeyCtrlU}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
	next, _ := m.Update(msg)
	return next.(Model)
}

func newModel(t *testing.T) (Model, *model.FPSet, *model.ReviewSet) {
	ds, fp, rv := sampleDataset()
	m := New(ds, fp, rv, model.NewRemediationSet(), 1000)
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

	m = send(t, m, "esc") // export -> back to detail
	if m.screen != screenRequestDetail {
		t.Fatalf("esc from export: screen=%v, want request detail", m.screen)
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

func TestClientIPFilter(t *testing.T) {
	m, _, _ := newModel(t)
	if m.ds.TotalRequests() != 3 {
		t.Fatalf("baseline total = %d, want 3", m.ds.TotalRequests())
	}

	// Open filter, type a CIDR that matches only r1+r2, apply.
	m = send(t, m, "/")
	if !m.filterEditing {
		t.Fatal("'/' did not open the filter editor")
	}
	m = send(t, m, "10.0.0.0/8")
	m = send(t, m, "enter")
	if m.filterEditing {
		t.Fatal("valid filter should close the editor")
	}
	if !m.filter.Active() || m.ds.TotalRequests() != 2 {
		t.Fatalf("after filter: active=%v total=%d, want active/2", m.filter.Active(), m.ds.TotalRequests())
	}
	if !strings.Contains(m.View(), "Filter: client 10.0.0.0/8") {
		t.Errorf("view missing filter banner:\n%s", m.View())
	}

	// Invalid input keeps the editor open with an error and no dataset change.
	m = send(t, m, "/")
	m = send(t, m, "999.9")
	m = send(t, m, "enter")
	if !m.filterEditing || m.filterErr == "" {
		t.Fatalf("invalid input should keep editor open with error (editing=%v err=%q)", m.filterEditing, m.filterErr)
	}
	if m.ds.TotalRequests() != 2 {
		t.Errorf("invalid input must not change dataset, got %d", m.ds.TotalRequests())
	}

	// ctrl+u clears the line; empty + enter removes the filter entirely.
	m = send(t, m, "ctrl+u")
	if m.filterBuf != "" {
		t.Errorf("ctrl+u should clear the buffer, got %q", m.filterBuf)
	}
	m = send(t, m, "enter")
	if m.filter.Active() || m.ds.TotalRequests() != 3 {
		t.Fatalf("cleared filter: active=%v total=%d, want inactive/3", m.filter.Active(), m.ds.TotalRequests())
	}

	// The editor opens empty even when a filter is active, so a fresh '/' then
	// enter clears immediately.
	m = send(t, m, "/")
	m = send(t, m, "172.16.0.0/12")
	m = send(t, m, "enter")
	if !m.filter.Active() {
		t.Fatal("expected filter active again")
	}
	m = send(t, m, "/")
	if m.filterBuf != "" {
		t.Errorf("editor should open empty, got %q", m.filterBuf)
	}
	m = send(t, m, "enter")
	if m.filter.Active() {
		t.Error("empty + enter should clear the active filter")
	}
}

func TestContentTypePickerAtMarkTime(t *testing.T) {
	r := &model.Request{
		ID: "c1", Vhost: "h1", Method: "POST", URI: "/api/ct", ClientIP: "10.0.0.1", InboundScore: 5,
		Violations: []model.Violation{
			{RuleID: "920420", Category: "protocol", Message: "content-type",
				Match: model.Match{Name: "REQUEST_HEADERS", Key: "content-type", Value: "text/plain;charset=UTF-8"}},
		},
	}
	ds := model.Build([]*model.Request{r})
	fp, rv, rem := model.NewFPSet(), model.NewReviewSet(), model.NewRemediationSet()
	m := New(ds, fp, rv, rem, 1000)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = next.(Model)

	m = send(t, m, "enter") // section (by path)
	m = send(t, m, "enter") // request list
	m = send(t, m, "enter") // request detail
	if m.screen != screenRequestDetail {
		t.Fatalf("screen = %v, want request detail", m.screen)
	}

	// f on the 920420 violation must open the picker and defer the mark.
	m = send(t, m, "f")
	if !m.picking {
		t.Fatal("f on a 920420 violation should open the body-handling picker")
	}
	if fp.Count() != 0 {
		t.Fatalf("mark should be deferred until picker resolves, fp=%d", fp.Count())
	}

	// Selecting JSON sets the path remediation and applies the mark.
	m = send(t, m, "j")
	if m.picking {
		t.Fatal("picker should close after a selection")
	}
	if rem.Get("h1", "/api/ct") != model.RemJSON {
		t.Errorf("remediation not stored, got %v", rem.Get("h1", "/api/ct"))
	}
	if fp.Count() != 1 {
		t.Errorf("fp should be marked after picker, got %d", fp.Count())
	}

	// Remediation already set: re-marking does not reopen the picker.
	m = send(t, m, "f")
	if m.picking {
		t.Error("picker should not reopen when remediation is already set")
	}
}

func TestQuitFromExport(t *testing.T) {
	m, _, _ := newModel(t)
	m = send(t, m, "g") // export screen
	if m.screen != screenExport {
		t.Fatalf("screen = %v, want export", m.screen)
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Fatal("q on export should return a quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("q on export should quit, got %T", cmd())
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
