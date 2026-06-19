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
	labelStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("110"))
	filterStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	warnStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("203"))
)

func (m Model) View() string {
	if m.width == 0 {
		return "loading..."
	}
	// Reserve space for the chart pane on a wide terminal so the detail view can
	// use the remaining width (and only truncate the message when it must).
	chartReserve := 0
	if m.width >= 120 && m.height >= 12 {
		chartReserve = m.width * 2 / 5
		if chartReserve < 40 {
			chartReserve = 40
		}
		if chartReserve > 72 {
			chartReserve = 72
		}
	}
	avail := m.width
	if chartReserve > 0 {
		avail = m.width - chartReserve - 2
	}

	left := m.leftView(avail)
	// Attach the score charts on the right when there's room; otherwise show the
	// left view full-width (auto-hide).
	chartW := m.width - lipgloss.Width(left) - 2
	if chartW >= 28 && m.height >= 12 {
		right := renderChartPane(m.chartRequests(), chartW, m.height)
		return lipgloss.JoinHorizontal(lipgloss.Top, left, "  ", right)
	}
	return left
}

func (m Model) leftView(avail int) string {
	switch m.screen {
	case screenVhost:
		return m.viewVhost()
	case screenSection:
		return m.viewSection()
	case screenRequests:
		return m.viewRequests()
	case screenRequestDetail:
		return m.viewRequestDetail(avail)
	case screenExport:
		return m.viewExport()
	}
	return ""
}

// frame stitches a title, an optional column-header row, a body (windowed to
// contentRows lines), and a footer into a full screen.
func (m Model) frame(title, header string, body []string, footer string) string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(title))
	b.WriteString("\n")
	if m.filter.Active() {
		b.WriteString(filterStyle.Render(fmt.Sprintf("Filter: client %s  (%d/%d requests)",
			m.filter.String(), m.ds.TotalRequests(), len(m.full))))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	if header != "" {
		b.WriteString(headerStyle.Render(header))
		b.WriteString("\n")
	}
	rows := m.contentRows(header != "")
	for i := 0; i < rows; i++ {
		if i < len(body) {
			b.WriteString(body[i])
		}
		b.WriteString("\n")
	}
	if m.picking {
		b.WriteString(filterStyle.Render(fmt.Sprintf("Body handling for %s (920420):", truncate(m.pickPath, 40))) +
			"  j JSON · x XML · u URLENCODED · m MULTIPART · o body-access-off · esc cancel")
	} else if m.filterEditing {
		hint := "Filter client IP/CIDR (enter apply · empty+enter clears · esc cancel)"
		if m.filter.Active() {
			hint += " [current: " + m.filter.String() + "]"
		}
		prompt := fmt.Sprintf("%s: %s▏", hint, m.filterBuf)
		if m.filterErr != "" {
			prompt += "   " + warnStyle.Render("⚠ "+m.filterErr)
		}
		b.WriteString(prompt)
	} else {
		status := footer
		if m.statusMsg != "" {
			status = markStyle.Render(m.statusMsg) + "  ·  " + footer
		}
		b.WriteString(footerStyle.Render(status))
	}
	return b.String()
}

// contentRows is the number of body rows: total height minus title(2),
// footer(1), the column header(1) when present, and the filter banner(1) when
// a filter is active.
func (m Model) contentRows(hasHeader bool) int {
	h := m.height - 3
	if hasHeader {
		h--
	}
	if m.filter.Active() {
		h--
	}
	if h < 1 {
		return 1
	}
	return h
}

// window returns the [start,end) slice of indices to display so that cursor is
// visible within viewH rows.
func window(total, cursor, viewH int) (int, int) {
	if viewH < 1 {
		viewH = 1
	}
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

// listLine renders one list row with a selection arrow / dim styling. statusPre
// is the per-row status column (analyzed/FP marks); cols is the plain,
// width-aligned column text.
func listLine(selected, dim bool, statusPre, cols string) string {
	arrow := "  "
	if selected {
		arrow = "▸ "
	}
	text := arrow + statusPre + cols
	switch {
	case selected:
		return cursorStyle.Render(text)
	case dim:
		return dimStyle.Render(text)
	default:
		return text
	}
}

const footerCounts = "FP: %d · Analyzed: %d   (✓ analyzed · * FP-marked)"

func (m Model) counts() string {
	return fmt.Sprintf(footerCounts, m.fp.Count(), m.review.Count())
}

// reqMarks returns the 3-char status prefix (analyzed, FP, space) for a request.
func (m Model) reqMarks(r *model.Request) string {
	a := " "
	if m.review.IsAnalyzed(r) {
		a = "✓"
	}
	f := " "
	if n := m.fpCount(r); n > 0 {
		if n == len(r.Violations) {
			f = "*"
		} else {
			f = "·"
		}
	}
	return a + f + " "
}

func (m Model) fpCount(r *model.Request) int {
	n := 0
	for _, v := range r.Violations {
		if m.fp.IsMarked(r, v) {
			n++
		}
	}
	return n
}

func respText(r *model.Request) string {
	if r.Blocked {
		return fmt.Sprintf("%d BLOCKED", r.ResponseCode)
	}
	return fmt.Sprintf("%d", r.ResponseCode)
}

// ── Vhost screen ──────────────────────────────────────────────────────────

func (m Model) viewVhost() string {
	title := fmt.Sprintf("WAF Analyzer — vhosts   (%d requests total)", m.ds.TotalRequests())
	header := "  " + fmt.Sprintf("%-45s %9s %9s %9s", "VHOST", "FLAGGED", "CLEAN", "TOTAL")

	var lines []string
	if len(m.ds.Vhosts) == 0 {
		lines = append(lines, dimStyle.Render("  no requests parsed"))
	}
	start, end := window(len(m.ds.Vhosts), m.vhostCur, m.contentRows(true))
	for i := start; i < end; i++ {
		v := m.ds.Vhosts[i]
		cols := fmt.Sprintf("%-45s %9d %9d %9d", truncate(v.Name, 45), v.Flagged(), v.Clean(), v.Total())
		lines = append(lines, listLine(i == m.vhostCur, false, "", cols))
	}
	footer := "↑/↓ move · enter open · / filter · g export · q quit   |   " + m.counts()
	return m.frame(title, header, lines, footer)
}

// ── Section screen (paths or score-sorted requests) ─────────────────────────

func (m Model) viewSection() string {
	modeName := "by path"
	if m.mode == byScore {
		modeName = "by anomaly score"
	}
	title := fmt.Sprintf("%s — %s   (total %d · flagged %d · clean %d)",
		truncate(m.vhost.Name, 40), modeName, m.vhost.Total(), m.vhost.Flagged(), m.vhost.Clean())

	var header string
	var lines []string
	n := m.sectionLen()
	start, end := window(n, m.sectionCur, m.contentRows(true))

	if m.mode == byPath {
		header = "     " + fmt.Sprintf("%-50s %10s %5s %5s %6s  %s", "PATH", "VIOLATIONS", "IN", "OUT", "REQS", "ANALYZED")
		for i := start; i < end; i++ {
			g := m.pathGroups[i]
			done, total := m.review.PathProgress(g)
			pre := m.pathMarks(g, done, total)
			cols := fmt.Sprintf("%-50s %10d %5d %5d %6d  %d/%d",
				truncate(g.Path, 50), g.Hits(), g.TopScore(), g.TopOutboundScore(), len(g.Requests), done, total)
			lines = append(lines, listLine(i == m.sectionCur, done == total && total > 0, pre, cols))
		}
	} else {
		header = "     " + fmt.Sprintf("%4s %4s %-7s %-44s %4s  %s", "IN", "OUT", "METHOD", "URI", "VIOL", "RESP")
		for i := start; i < end; i++ {
			r := m.scoreReqs[i]
			cols := fmt.Sprintf("%4d %4d %-7s %-44s %4d  %s",
				r.InboundScore, r.OutboundScore, r.Method, truncate(r.URI, 44), len(r.Violations), respText(r))
			lines = append(lines, listLine(i == m.sectionCur, m.review.IsAnalyzed(r), m.reqMarks(r), cols))
		}
	}
	footer := "↑/↓ · enter open · s path/score · f/F/A FP · space analyzed · / filter · esc back · g export | " + m.counts()
	return m.frame(title, header, lines, footer)
}

// pathMarks returns the 3-char status prefix for a path row.
func (m Model) pathMarks(g *model.PathGroup, done, total int) string {
	a := " "
	if total > 0 && done == total {
		a = "✓"
	} else if done > 0 {
		a = "·"
	}
	f := " "
	full, any := 0, 0
	for _, r := range g.Requests {
		c := m.fpCount(r)
		if c > 0 {
			any++
		}
		if c == len(r.Violations) && len(r.Violations) > 0 {
			full++
		}
	}
	if full == len(g.Requests) && len(g.Requests) > 0 {
		f = "*"
	} else if any > 0 {
		f = "·"
	}
	return a + f + " "
}

// ── Request-list screen (requests on a path) ────────────────────────────────

func (m Model) viewRequests() string {
	title := fmt.Sprintf("%s — %s   (%d request(s))",
		truncate(m.vhost.Name, 30), truncate(m.reqGroup.Path, 45), len(m.reqList))
	header := "     " + fmt.Sprintf("%4s %4s %-7s %-44s %4s  %s", "IN", "OUT", "METHOD", "URI", "VIOL", "RESP")

	var lines []string
	start, end := window(len(m.reqList), m.reqCur, m.contentRows(true))
	for i := start; i < end; i++ {
		r := m.reqList[i]
		cols := fmt.Sprintf("%4d %4d %-7s %-44s %4d  %s",
			r.InboundScore, r.OutboundScore, r.Method, truncate(r.URI, 44), len(r.Violations), respText(r))
		lines = append(lines, listLine(i == m.reqCur, m.review.IsAnalyzed(r), m.reqMarks(r), cols))
	}
	footer := "↑/↓ · enter detail · f/F FP · A path FP · space analyzed · / filter · esc back · g export | " + m.counts()
	return m.frame(title, header, lines, footer)
}

// ── Request-detail screen (one request's violations) ────────────────────────

func (m Model) viewRequestDetail(width int) string {
	r := m.detailReq
	// Column layout: cursor(2) + box(4) + rule(9) + PL(4) + category(catW), then
	// the message fills the remaining width; everything truncates only to fit.
	const catW = 24
	msgW := width - (2 + 4 + 9 + 4 + catW)
	if msgW < 20 {
		msgW = 20
	}
	valW := width - 15 // label prefix is "  <11-wide key>: "
	if valW < 20 {
		valW = 20
	}

	title := fmt.Sprintf("%s — %s", truncate(r.Method+" "+r.URI, max0(width-8)), respText(r))

	analyzed := "no"
	if m.review.IsAnalyzed(r) {
		analyzed = markStyle.Render("yes")
	}
	info := []string{
		label("Vhost", truncate(r.Vhost, valW)),
		label("URI", truncate(r.URI, valW)),
		label("Client", r.ClientIP),
		label("Request-ID", truncate(r.ID, valW)),
		label("Score", fmt.Sprintf("inbound %d · outbound %d", r.InboundScore, r.OutboundScore)),
		label("Analyzed", analyzed),
		label("Violations", fmt.Sprintf("%d", len(r.Violations))),
	}
	// Show the 920420 body-handling choice when this request triggered it.
	if reqHasRule(r, model.ContentTypeRule) {
		rem := m.rem.Get(m.vhost.Name, r.URI)
		val := dimStyle.Render("unset (press b)")
		if rem != model.RemNone {
			val = markStyle.Render(rem.Label())
		}
		info = append(info, label("Body handling", val))
	}

	body := append([]string{}, info...)
	body = append(body, "")
	body = append(body, headerStyle.Render("  "+fmt.Sprintf("%-4s%-9s%-4s%-*s%s", "FP", "RULE", "PL", catW, "CATEGORY", "MESSAGE")))

	rows := m.contentRows(false) - len(body)
	pairs := rows / 2
	start, end := window(len(r.Violations), m.detailCur, pairs)
	for i := start; i < end; i++ {
		v := r.Violations[i]
		box := "[ ]"
		if m.fp.IsMarked(r, v) {
			box = "[✓]"
		}
		plstr := fmt.Sprintf("PL%d", v.Paranoia)
		main := fmt.Sprintf("%-4s%-9s%-4s%-*s%s", box, v.RuleID, plstr, catW, truncate(v.Category, catW-1), truncate(v.Message, msgW))
		if i == m.detailCur {
			main = cursorStyle.Render("▸ " + main)
		} else {
			main = "  " + main
		}
		target := v.Match.Name
		if v.Match.Key != "" {
			target += ":" + v.Match.Key
		}
		detail := v.Detail
		if detail == "" {
			detail = fmt.Sprintf("match %s = %s", target, v.Match.Value)
		} else {
			detail = fmt.Sprintf("match %s · %s", target, detail)
		}
		body = append(body, main, dimStyle.Render("      "+truncate(detail, max0(width-6))))
	}
	footer := "↑/↓ · f viol FP · F req FP · A path FP · b body-handling · space analyzed · esc back · g export | " + m.counts()
	return m.frame(title, "", body, footer)
}

func label(k, v string) string {
	return "  " + labelStyle.Render(fmt.Sprintf("%-11s", k)) + ": " + v
}

// ── Export screen ───────────────────────────────────────────────────────────

func (m Model) viewExport() string {
	title := "Generated seclang exceptions  (printed to terminal on quit)"
	allLines := strings.Split(strings.TrimRight(m.exportText, "\n"), "\n")
	bh := m.contentRows(false)
	maxScroll := max0(len(allLines) - bh)
	scroll := clamp(m.exportScroll, 0, maxScroll)
	var lines []string
	for i := scroll; i < scroll+bh && i < len(allLines); i++ {
		lines = append(lines, allLines[i])
	}
	footer := "↑/↓ scroll · esc back · q quit (exceptions print to terminal)"
	return m.frame(title, "", lines, footer)
}

func truncate(s string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}
