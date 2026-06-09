// Package tui implements the interactive Bubble Tea front-end: a three-screen
// drill-down (vhosts -> sections -> details) with false-positive marking and
// on-demand seclang export.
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
	screenDetails
	screenExport
)

type sectionMode int

const (
	byPath sectionMode = iota
	byScore
)

// detailRow is one selectable line on the details screen: a request header
// (vidx == -1) or one of its violations (vidx >= 0).
type detailRow struct {
	req  *model.Request
	vidx int
}

// Model is the root Bubble Tea model.
type Model struct {
	ds      *model.Dataset
	fp      *model.FPSet
	startID int

	screen    screen
	prev      screen // screen to return to from the export view
	width     int
	height    int
	statusMsg string

	// vhost screen
	vhostCur int

	// section screen
	vhost      *model.Vhost
	mode       sectionMode
	pathGroups []*model.PathGroup
	scoreReqs  []*model.Request
	sectionCur int

	// details screen
	detailReqs  []*model.Request
	detailGroup *model.PathGroup
	detailRows  []detailRow
	detailCur   int

	// export screen
	exportText   string
	exportScroll int
	lastExport   string // echoed to stdout on quit
}

// New builds the initial model.
func New(ds *model.Dataset, fp *model.FPSet, startID int) Model {
	return Model{ds: ds, fp: fp, startID: startID, screen: screenVhost}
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
	case screenDetails:
		return m.updateDetails(msg)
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

func (m Model) updateVhost(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.ds.Vhosts)
	switch msg.String() {
	case "up", "k":
		m.vhostCur = clamp(m.vhostCur-1, 0, max0(n-1))
	case "down", "j":
		m.vhostCur = clamp(m.vhostCur+1, 0, max0(n-1))
	case "home", "g g":
		m.vhostCur = 0
	case "end":
		m.vhostCur = max0(n - 1)
	case "enter", "l", "right":
		if n == 0 {
			return m, nil
		}
		m.openSection(m.ds.Vhosts[m.vhostCur])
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
		m.openDetails()
	}
	return m, nil
}

func (m *Model) openDetails() {
	if m.mode == byPath {
		g := m.pathGroups[m.sectionCur]
		m.detailGroup = g
		m.detailReqs = g.Requests
	} else {
		r := m.scoreReqs[m.sectionCur]
		m.detailReqs = []*model.Request{r}
		m.detailGroup = m.vhost.GroupForPath(r.URI)
	}
	m.rebuildDetailRows()
	m.detailCur = 0
	m.screen = screenDetails
}

func (m *Model) rebuildDetailRows() {
	rows := make([]detailRow, 0)
	for _, r := range m.detailReqs {
		rows = append(rows, detailRow{req: r, vidx: -1})
		for i := range r.Violations {
			rows = append(rows, detailRow{req: r, vidx: i})
		}
	}
	m.detailRows = rows
}

func (m Model) updateDetails(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.detailRows)
	switch msg.String() {
	case "esc", "backspace", "h", "left":
		m.screen = screenSection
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
			row := m.detailRows[m.detailCur]
			if row.vidx >= 0 {
				on := m.fp.Toggle(row.req, row.req.Violations[row.vidx])
				m.statusMsg = stateMsg("violation", on)
			} else {
				m.statusMsg = "Move to a violation row to mark it (use F to mark the whole request)"
			}
		}
	case "F":
		if n > 0 {
			row := m.detailRows[m.detailCur]
			m.fp.MarkRequest(row.req)
			m.statusMsg = "Marked all violations on this request"
		}
	case "A":
		if m.detailGroup != nil {
			m.fp.MarkPath(m.detailGroup)
			m.statusMsg = "Marked all violations on path " + m.detailGroup.Path
		}
	}
	return m, nil
}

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

func stateMsg(what string, on bool) string {
	if on {
		return "Marked " + what + " as false positive"
	}
	return "Unmarked " + what
}

func max0(v int) int {
	if v < 0 {
		return 0
	}
	return v
}
