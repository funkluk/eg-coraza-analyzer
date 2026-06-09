package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/model"
)

func sampleDataset() (*model.Dataset, *model.FPSet) {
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
	return model.Build([]*model.Request{r1, r2, clean}), model.NewFPSet()
}

func send(t *testing.T, m Model, s string) Model {
	t.Helper()
	var msg tea.KeyMsg
	switch s {
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
	next, _ := m.Update(msg)
	return next.(Model)
}

func TestNavigateMarkAndExport(t *testing.T) {
	ds, fp := sampleDataset()
	m := New(ds, fp, 1000)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(Model)

	if m.screen != screenVhost {
		t.Fatalf("start screen = %v, want vhost", m.screen)
	}
	// vhost list shows clean count.
	if !strings.Contains(m.View(), "clean") {
		t.Errorf("vhost view missing clean counter")
	}

	m = send(t, m, "enter") // -> section (by path)
	if m.screen != screenSection || m.mode != byPath {
		t.Fatalf("after enter: screen=%v mode=%v", m.screen, m.mode)
	}
	m = send(t, m, "s") // toggle to by-score
	if m.mode != byScore {
		t.Fatalf("after s: mode=%v, want byScore", m.mode)
	}
	m = send(t, m, "s") // back to by-path

	m = send(t, m, "enter") // -> details
	if m.screen != screenDetails {
		t.Fatalf("after enter: screen=%v, want details", m.screen)
	}

	// First row is a request header; move to its violation and mark it.
	m = send(t, m, "down") // header -> violation
	m = send(t, m, "f")
	if fp.Count() != 1 {
		t.Fatalf("after f: fp count=%d, want 1", fp.Count())
	}

	// Mark all on path -> both requests' violations marked.
	m = send(t, m, "A")
	if fp.Count() != 2 {
		t.Fatalf("after A: fp count=%d, want 2", fp.Count())
	}

	m = send(t, m, "g") // export
	if m.screen != screenExport {
		t.Fatalf("after g: screen=%v, want export", m.screen)
	}
	exp := m.FinalExport()
	if !strings.Contains(exp, "# vhost: h1") || !strings.Contains(exp, "@beginsWith /api/x") {
		t.Errorf("export missing expected content:\n%s", exp)
	}
	if !strings.Contains(exp, "942100;ARGS_POST:q") || !strings.Contains(exp, "931130;ARGS_POST:url") {
		t.Errorf("export missing rule directives:\n%s", exp)
	}

	m = send(t, m, "q") // export -> back to details
	if m.screen != screenDetails {
		t.Fatalf("q from export: screen=%v, want details (prev)", m.screen)
	}

	// esc pops back to section, then vhost.
	m = send(t, m, "esc")
	if m.screen != screenSection {
		t.Fatalf("esc: screen=%v, want section", m.screen)
	}
	m = send(t, m, "esc")
	if m.screen != screenVhost {
		t.Fatalf("esc: screen=%v, want vhost", m.screen)
	}
}

func TestViewsRenderWithoutPanic(t *testing.T) {
	ds, fp := sampleDataset()
	m := New(ds, fp, 1000)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = next.(Model)
	for _, s := range []string{"enter", "enter", "g"} {
		if got := m.View(); got == "" {
			t.Fatalf("empty view before %q", s)
		}
		m = send(t, m, s)
	}
	if m.View() == "" {
		t.Fatal("empty export view")
	}
}
