package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"eg-coraza-analyzer/internal/model"
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("213"))
	headerStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("45"))
	cursorStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("57"))
	markStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("46"))
	dimStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	footerStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	hiScore     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("203"))
	blockStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
)

func (m Model) View() string {
	if m.width == 0 {
		return "loading..."
	}
	switch m.screen {
	case screenVhost:
		return m.viewVhost()
	case screenSection:
		return m.viewSection()
	case screenDetails:
		return m.viewDetails()
	case screenExport:
		return m.viewExport()
	}
	return ""
}

// frame stitches a title, a body (already windowed to bodyHeight lines), and a
// footer into a full screen.
func (m Model) frame(title string, bodyLines []string, footer string) string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(title))
	b.WriteString("\n\n")
	body := m.bodyHeight()
	for i := 0; i < body; i++ {
		if i < len(bodyLines) {
			b.WriteString(bodyLines[i])
		}
		b.WriteString("\n")
	}
	status := footer
	if m.statusMsg != "" {
		status = markStyle.Render(m.statusMsg) + "  ·  " + footer
	}
	b.WriteString(footerStyle.Render(status))
	return b.String()
}

// bodyHeight is the number of body rows: total height minus title(2) and footer(1).
func (m Model) bodyHeight() int {
	h := m.height - 3
	if h < 1 {
		return 1
	}
	return h
}

// window returns the [start,end) slice of indices to display so that cursor is
// visible within viewH rows.
func window(total, cursor, viewH int) (int, int) {
	if total <= viewH {
		return 0, total
	}
	start := cursor - viewH/2
	if start < 0 {
		start = 0
	}
	if start+viewH > total {
		start = total - viewH
	}
	return start, start + viewH
}

func cur(s string, selected bool) string {
	if selected {
		return cursorStyle.Render("▸ " + s)
	}
	return "  " + s
}

// ── Vhost screen ──────────────────────────────────────────────────────────

func (m Model) viewVhost() string {
	title := fmt.Sprintf("WAF Analyzer — vhosts   (%d requests total)", m.ds.TotalRequests())
	var lines []string
	if len(m.ds.Vhosts) == 0 {
		lines = append(lines, dimStyle.Render("  no requests parsed"))
	}
	start, end := window(len(m.ds.Vhosts), m.vhostCur, m.bodyHeight())
	for i := start; i < end; i++ {
		v := m.ds.Vhosts[i]
		row := fmt.Sprintf("%-45s  violated %5d   clean %5d   total %5d",
			truncate(v.Name, 45), v.Violated(), v.Clean(), v.Total())
		lines = append(lines, cur(row, i == m.vhostCur))
	}
	footer := fmt.Sprintf("↑/↓ move · enter open · g export · q quit   |   FP marked: %d", m.fp.Count())
	return m.frame(title, lines, footer)
}

// ── Section screen ──────────────────────────────────────────────────────────

func (m Model) viewSection() string {
	modeName := "by path"
	if m.mode == byScore {
		modeName = "by anomaly score"
	}
	title := fmt.Sprintf("%s — %s   (total %d · violated %d · clean %d)",
		truncate(m.vhost.Name, 40), modeName, m.vhost.Total(), m.vhost.Violated(), m.vhost.Clean())

	var lines []string
	n := m.sectionLen()
	start, end := window(n, m.sectionCur, m.bodyHeight())
	if m.mode == byPath {
		for i := start; i < end; i++ {
			g := m.pathGroups[i]
			row := fmt.Sprintf("%-50s  reqs %4d   score %s   hits %4d",
				truncate(g.Path, 50), len(g.Requests), scoreCell(g.TopScore()), g.Hits())
			lines = append(lines, cur(row, i == m.sectionCur))
		}
	} else {
		for i := start; i < end; i++ {
			r := m.scoreReqs[i]
			row := fmt.Sprintf("score %s  %-6s %-45s  %s",
				scoreCell(r.InboundScore), r.Method, truncate(r.URI, 45), respCell(r))
			lines = append(lines, cur(row, i == m.sectionCur))
		}
	}
	footer := fmt.Sprintf("↑/↓ move · enter details · s toggle path/score · esc back · g export   |   FP: %d", m.fp.Count())
	return m.frame(title, lines, footer)
}

func scoreCell(s int) string {
	txt := fmt.Sprintf("%3d", s)
	if s >= 5 {
		return hiScore.Render(txt)
	}
	return txt
}

func respCell(r *model.Request) string {
	txt := fmt.Sprintf("%d", r.ResponseCode)
	if r.Blocked {
		return blockStyle.Render(txt + " blocked")
	}
	return txt
}

// ── Details screen ──────────────────────────────────────────────────────────

func (m Model) viewDetails() string {
	pathLabel := ""
	if m.detailGroup != nil {
		pathLabel = m.detailGroup.Path
	}
	title := fmt.Sprintf("%s — %s   (%d request(s))",
		truncate(m.vhost.Name, 30), truncate(pathLabel, 40), len(m.detailReqs))

	var lines []string
	start, end := window(len(m.detailRows), m.detailCur, m.bodyHeight())
	for i := start; i < end; i++ {
		row := m.detailRows[i]
		selected := i == m.detailCur
		if row.vidx < 0 {
			r := row.req
			head := fmt.Sprintf("● %-6s %-40s  score %s  %s  %s",
				r.Method, truncate(r.URI, 40), scoreCell(r.InboundScore), respCell(r), dimStyle.Render(r.ClientIP))
			if selected {
				lines = append(lines, cursorStyle.Render("▸ "+head))
			} else {
				lines = append(lines, "  "+headerStyle.Render(head))
			}
			lines = append(lines, dimStyle.Render("    request-id "+row.req.ID))
		} else {
			v := row.req.Violations[row.vidx]
			marked := m.fp.IsMarked(row.req, v)
			box := "[ ]"
			if marked {
				box = markStyle.Render("[✓]")
			}
			target := v.Match.Name
			if v.Match.Key != "" {
				target += ":" + v.Match.Key
			}
			line := fmt.Sprintf("%s rule %s  PL%d  %s", box, v.RuleID, v.Paranoia, truncate(v.Message, 50))
			sub := fmt.Sprintf("        cat %s  ·  match %s = %s",
				truncate(v.Category, 28), target, truncate(v.Match.Value, 30))
			lines = append(lines, cur("  "+line, selected))
			lines = append(lines, dimStyle.Render(sub))
		}
	}
	footer := fmt.Sprintf("↑/↓ move · f mark violation · F mark request · A mark all on path · esc back · g export   |   FP: %d", m.fp.Count())
	return m.frame(title, lines, footer)
}

// ── Export screen ──────────────────────────────────────────────────────────

func (m Model) viewExport() string {
	title := "Generated seclang exceptions  (copied on quit)"
	allLines := strings.Split(strings.TrimRight(m.exportText, "\n"), "\n")
	bh := m.bodyHeight()
	maxScroll := max0(len(allLines) - bh)
	scroll := clamp(m.exportScroll, 0, maxScroll)
	var lines []string
	for i := scroll; i < scroll+bh && i < len(allLines); i++ {
		lines = append(lines, allLines[i])
	}
	footer := "↑/↓ scroll · esc back · q quit (exceptions print to terminal)"
	return m.frame(title, lines, footer)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}
