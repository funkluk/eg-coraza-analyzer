// Package tui implements the interactive Bubble Tea front-end: a drill-down
// (vhosts -> sections -> requests -> request detail) with false-positive
// marking, an "analyzed" review tracker, and on-demand seclang export.
package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/export"
	"eg-coraza-analyzer/internal/model"
)

type screen int

const (
	screenVhost screen = iota
	screenSection
	screenRequests
	screenRequestDetail
	screenExport
)

type sectionMode int

const (
	byPath sectionMode = iota
	byScore
)

// Model is the root Bubble Tea model.
type Model struct {
	ds      *model.Dataset
	fp      *model.FPSet
	review  *model.ReviewSet
	startID int

	screen    screen
	prev      screen // screen to return to from the export view
	width     int
	height    int
	statusMsg string

	// client-IP filter (global; rebuilds ds from full when changed)
	full          []*model.Request
	filter        model.IPFilter
	filterEditing bool
	filterBuf     string
	filterErr     string

	// vhost screen
	vhostCur int

	// section screen
	vhost      *model.Vhost
	mode       sectionMode
	pathGroups []*model.PathGroup
	scoreReqs  []*model.Request
	sectionCur int

	// request-list screen
	reqGroup *model.PathGroup
	reqList  []*model.Request
	reqCur   int

	// request-detail screen (cursor is over the request's violations)
	detailReq   *model.Request
	detailGroup *model.PathGroup
	detailBack  screen // where esc returns to (section or requests)
	detailCur   int

	// export screen
	exportText   string
	exportScroll int
	lastExport   string // echoed to stdout on quit
}

// New builds the initial model.
func New(ds *model.Dataset, fp *model.FPSet, review *model.ReviewSet, startID int) Model {
	return Model{ds: ds, full: ds.Requests, fp: fp, review: review, startID: startID, screen: screenVhost}
}

// FinalExport returns the most recently generated export, for printing to
// stdout after the program exits.
func (m Model) FinalExport() string { return m.lastExport }

func (m Model) Init() tea.Cmd { return nil }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// The filter editor captures all keys while open.
	if m.filterEditing {
		return m.updateFilterInput(msg)
	}

	m.statusMsg = ""
	switch msg.String() {
	case "ctrl+c", "Q":
		return m, tea.Quit
	case "q":
		if m.screen == screenExport {
			m.screen = m.prev
			return m, nil
		}
		return m, tea.Quit
	case "/":
		if m.screen != screenExport {
			m.filterEditing = true
			m.filterBuf = "" // start empty: empty+enter clears, typing replaces
			m.filterErr = ""
			return m, nil
		}
	case "g":
		m.exportText = export.Generate(m.ds, m.fp, m.startID)
		m.lastExport = m.exportText
		m.exportScroll = 0
		if m.screen != screenExport {
			m.prev = m.screen
		}
		m.screen = screenExport
		return m, nil
	}

	switch m.screen {
	case screenVhost:
		return m.updateVhost(msg)
	case screenSection:
		return m.updateSection(msg)
	case screenRequests:
		return m.updateRequests(msg)
	case screenRequestDetail:
		return m.updateRequestDetail(msg)
	case screenExport:
		return m.updateExport(msg)
	}
	return m, nil
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func max0(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

// fpState renders the status line after a toggle.
func fpState(what string, on bool) string {
	if on {
		return "Marked " + what + " as false positive"
	}
	return "Unmarked " + what
}

func analyzedState(what string, on bool) string {
	if on {
		return "Marked " + what + " analyzed"
	}
	return "Unmarked " + what + " (not analyzed)"
}

// ── Vhost screen ──────────────────────────────────────────────────────────

func (m Model) updateVhost(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.ds.Vhosts)
	switch msg.String() {
	case "up", "k":
		m.vhostCur = clamp(m.vhostCur-1, 0, max0(n-1))
	case "down", "j":
		m.vhostCur = clamp(m.vhostCur+1, 0, max0(n-1))
	case "home":
		m.vhostCur = 0
	case "end":
		m.vhostCur = max0(n - 1)
	case "enter", "l", "right":
		if n > 0 {
			m.openSection(m.ds.Vhosts[m.vhostCur])
		}
	}
	return m, nil
}

func (m *Model) openSection(v *model.Vhost) {
	m.vhost = v
	m.mode = byPath
	m.pathGroups = v.PathGroups()
	m.scoreReqs = v.ViolatedRequests()
	m.sectionCur = 0
	m.screen = screenSection
}

// ── Section screen (paths or score-sorted requests) ─────────────────────────

func (m Model) sectionLen() int {
	if m.mode == byPath {
		return len(m.pathGroups)
	}
	return len(m.scoreReqs)
}

func (m Model) updateSection(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := m.sectionLen()
	switch msg.String() {
	case "esc", "backspace", "h", "left":
		m.screen = screenVhost
	case "up", "k":
		m.sectionCur = clamp(m.sectionCur-1, 0, max0(n-1))
	case "down", "j":
		m.sectionCur = clamp(m.sectionCur+1, 0, max0(n-1))
	case "home":
		m.sectionCur = 0
	case "end":
		m.sectionCur = max0(n - 1)
	case "s":
		m.mode = 1 - m.mode
		m.sectionCur = 0
	case "enter", "l", "right":
		if n == 0 {
			return m, nil
		}
		if m.mode == byPath {
			g := m.pathGroups[m.sectionCur]
			m.reqGroup = g
			m.reqList = g.Requests
			m.reqCur = 0
			m.screen = screenRequests
		} else {
			r := m.scoreReqs[m.sectionCur]
			m.openRequestDetail(r, m.vhost.GroupForPath(r.URI), screenSection)
		}
	case "f", "F", "A":
		if n == 0 {
			return m, nil
		}
		if m.mode == byPath {
			g := m.pathGroups[m.sectionCur]
			m.fp.MarkPath(g)
			m.statusMsg = "Marked all violations on path " + g.Path + " as false positive"
		} else {
			r := m.scoreReqs[m.sectionCur]
			if msg.String() == "A" {
				g := m.vhost.GroupForPath(r.URI)
				m.fp.MarkPath(g)
				m.statusMsg = "Marked all violations on path " + g.Path + " as false positive"
			} else {
				m.fp.MarkRequest(r)
				m.statusMsg = "Marked request as false positive"
			}
		}
	case " ", "m":
		if n == 0 {
			return m, nil
		}
		if m.mode == byPath {
			g := m.pathGroups[m.sectionCur]
			on := m.review.TogglePath(g)
			m.statusMsg = analyzedState("path "+g.Path, on)
		} else {
			r := m.scoreReqs[m.sectionCur]
			on := m.review.Toggle(r)
			m.statusMsg = analyzedState("request", on)
		}
	}
	return m, nil
}

// ── Request-list screen (requests on a path) ────────────────────────────────

func (m Model) updateRequests(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.reqList)
	switch msg.String() {
	case "esc", "backspace", "h", "left":
		m.screen = screenSection
	case "up", "k":
		m.reqCur = clamp(m.reqCur-1, 0, max0(n-1))
	case "down", "j":
		m.reqCur = clamp(m.reqCur+1, 0, max0(n-1))
	case "home":
		m.reqCur = 0
	case "end":
		m.reqCur = max0(n - 1)
	case "enter", "l", "right":
		if n > 0 {
			m.openRequestDetail(m.reqList[m.reqCur], m.reqGroup, screenRequests)
		}
	case "f", "F":
		if n > 0 {
			m.fp.MarkRequest(m.reqList[m.reqCur])
			m.statusMsg = "Marked request as false positive"
		}
	case "A":
		if m.reqGroup != nil {
			m.fp.MarkPath(m.reqGroup)
			m.statusMsg = "Marked all violations on path " + m.reqGroup.Path + " as false positive"
		}
	case " ", "m":
		if n > 0 {
			on := m.review.Toggle(m.reqList[m.reqCur])
			m.statusMsg = analyzedState("request", on)
		}
	}
	return m, nil
}

// ── Request-detail screen (one request's violations) ────────────────────────

func (m *Model) openRequestDetail(r *model.Request, g *model.PathGroup, back screen) {
	m.detailReq = r
	m.detailGroup = g
	m.detailBack = back
	m.detailCur = 0
	m.screen = screenRequestDetail
}

func (m Model) updateRequestDetail(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.detailReq.Violations)
	switch msg.String() {
	case "esc", "backspace", "h", "left":
		m.screen = m.detailBack
	case "up", "k":
		m.detailCur = clamp(m.detailCur-1, 0, max0(n-1))
	case "down", "j":
		m.detailCur = clamp(m.detailCur+1, 0, max0(n-1))
	case "home":
		m.detailCur = 0
	case "end":
		m.detailCur = max0(n - 1)
	case "f":
		if n > 0 {
			v := m.detailReq.Violations[m.detailCur]
			on := m.fp.Toggle(m.detailReq, v)
			m.statusMsg = fpState("violation "+v.RuleID, on)
		}
	case "F":
		m.fp.MarkRequest(m.detailReq)
		m.statusMsg = "Marked whole request as false positive"
	case "A":
		if m.detailGroup != nil {
			m.fp.MarkPath(m.detailGroup)
			m.statusMsg = "Marked all violations on path " + m.detailGroup.Path + " as false positive"
		}
	case " ", "m":
		on := m.review.Toggle(m.detailReq)
		m.statusMsg = analyzedState("request", on)
	}
	return m, nil
}

// ── Export screen ───────────────────────────────────────────────────────────

func (m Model) updateExport(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "backspace", "h", "left":
		m.screen = m.prev
	case "up", "k":
		m.exportScroll = max0(m.exportScroll - 1)
	case "down", "j":
		m.exportScroll++
	}
	return m, nil
}

// ── Client-IP filter editor ─────────────────────────────────────────────────

func (m Model) updateFilterInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.filterEditing = false
		m.filterErr = ""
	case tea.KeyEnter:
		return m.applyFilter()
	case tea.KeyBackspace, tea.KeyDelete:
		if r := []rune(m.filterBuf); len(r) > 0 {
			m.filterBuf = string(r[:len(r)-1])
		}
	case tea.KeyCtrlU:
		m.filterBuf = ""
	case tea.KeyRunes, tea.KeySpace:
		m.filterBuf += string(msg.Runes)
	}
	return m, nil
}

// applyFilter parses the buffer and, on success, rebuilds the dataset from the
// full request set and resets navigation to the vhost screen.
func (m Model) applyFilter() (tea.Model, tea.Cmd) {
	f, err := model.ParseIPFilter(m.filterBuf)
	if err != nil {
		m.filterErr = err.Error()
		return m, nil
	}
	m.filter = f
	m.ds = model.Build(model.FilterRequests(m.full, f))
	m.filterEditing = false
	m.filterErr = ""
	m.screen = screenVhost
	m.vhostCur, m.sectionCur, m.reqCur, m.detailCur = 0, 0, 0, 0
	if f.Active() {
		m.statusMsg = "Filter applied: " + f.String()
	} else {
		m.statusMsg = "Filter cleared"
	}
	return m, nil
}
