package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/NimbleMarkets/ntcharts/barchart"
	"github.com/charmbracelet/lipgloss"

	"eg-coraza-analyzer/internal/model"
)

var (
	inboundBarStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	outboundBarStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("45"))
	chartTitleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("213"))
	axisStyle        = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

// over100 is the sentinel score label for the aggregate "100+" bucket.
const over100 = -1

// scoreHistogram buckets requests by anomaly score (inbound, or outbound when
// outbound is true), skipping score 0. Returned scores are sorted ascending.
func scoreHistogram(reqs []*model.Request, outbound bool) (scores []int, counts map[int]int) {
	counts = map[int]int{}
	for _, r := range reqs {
		s := r.InboundScore
		if outbound {
			s = r.OutboundScore
		}
		if s <= 0 {
			continue
		}
		counts[s]++
	}
	for s := range counts {
		scores = append(scores, s)
	}
	sort.Ints(scores)
	return scores, counts
}

// cappedMax returns a y-axis maximum that ignores a single large outlier so the
// smaller bars stay visible; bars above it clamp to full height. With fewer than
// three bars it returns the true maximum.
func cappedMax(counts []int) float64 {
	if len(counts) == 0 {
		return 1
	}
	sorted := append([]int(nil), counts...)
	sort.Ints(sorted)
	max := sorted[len(sorted)-1]
	if len(sorted) >= 3 {
		if second := sorted[len(sorted)-2]; second > 0 && max > 3*second {
			max = second
		}
	}
	if max < 1 {
		max = 1
	}
	return float64(max)
}

// scoreStats collects the per-score counts (≤100), the count of scores >100, and
// the min/max observed score (≤100).
func scoreStats(reqs []*model.Request, outbound bool) (exact map[int]int, over, minS, maxS int, any bool) {
	exact = map[int]int{}
	for _, r := range reqs {
		s := r.InboundScore
		if outbound {
			s = r.OutboundScore
		}
		if s <= 0 {
			continue
		}
		any = true
		if s > 100 {
			over++
			continue
		}
		exact[s]++
		if minS == 0 || s < minS {
			minS = s
		}
		if s > maxS {
			maxS = s
		}
	}
	return exact, over, minS, maxS, any
}

// buildBars produces gap-filled bars from the minimum observed score up to 50
// (or 100 if higher scores exist), at the given step (1 = every score, 5 =
// 5-point bins), plus a trailing "100+" bar when scores above 100 exist.
func buildBars(exact map[int]int, over, minS, maxS, step int) (labels, counts []int) {
	upper := 50
	if maxS > 50 || over > 0 {
		upper = 100
	}
	start := minS
	if start <= 0 {
		start = 1
	}
	if step == 5 {
		start = (start / 5) * 5
		if start < 5 {
			start = 5
		}
	}
	for v := start; v <= upper; v += step {
		labels = append(labels, v)
		if step == 1 {
			counts = append(counts, exact[v])
		} else {
			sum := 0
			for k := v; k < v+step; k++ {
				sum += exact[k]
			}
			counts = append(counts, sum)
		}
	}
	if over > 0 {
		labels = append(labels, over100)
		counts = append(counts, over)
	}
	return labels, counts
}

func nonzero(counts []int) []int {
	var out []int
	for _, c := range counts {
		if c > 0 {
			out = append(out, c)
		}
	}
	return out
}

// xAxisLabels renders the x-axis: a number under each bar whose score is a
// multiple of 5 (plus "100+"), positioned by the bar width.
func xAxisLabels(labels []int, barW int) string {
	width := len(labels) * barW
	row := make([]rune, width)
	for i := range row {
		row[i] = ' '
	}
	place := func(pos int, s string) {
		// Keep the whole label inside the row: shift a trailing label left so it
		// ends at the last column instead of being clipped.
		if pos+len(s) > len(row) {
			pos = len(row) - len(s)
		}
		if pos < 0 {
			pos = 0
		}
		for k, c := range s {
			if pos+k < len(row) {
				row[pos+k] = c
			}
		}
	}
	for i, sc := range labels {
		switch {
		case sc == over100:
			place(i*barW, "100+")
		case sc%5 == 0:
			place(i*barW, strconv.Itoa(sc))
		}
	}
	return string(row)
}

func renderChart(title string, reqs []*model.Request, outbound bool, style lipgloss.Style, width, height int) string {
	head := chartTitleStyle.Render(title)
	exact, over, minS, maxS, any := scoreStats(reqs, outbound)
	if !any {
		return head + "\n" + dimStyle.Render("  (no scored requests)")
	}

	bodyH := height - 2 // title + x-axis row
	if bodyH < 2 {
		bodyH = 2
	}

	// Prefer one bar per integer score; if that doesn't fit the pane, fall back
	// to 5-point bins (with wider bars so the labels still fit).
	labels, counts := buildBars(exact, over, minS, maxS, 1)
	yMax := cappedMax(nonzero(counts))
	gutterW := len(strconv.Itoa(int(yMax)))
	barsW := width - gutterW - 1
	if barsW < 4 {
		barsW = 4
	}
	barW := 1
	if len(labels) > barsW {
		labels, counts = buildBars(exact, over, minS, maxS, 5)
		yMax = cappedMax(nonzero(counts))
		gutterW = len(strconv.Itoa(int(yMax)))
		barsW = width - gutterW - 1
		if barsW < 4 {
			barsW = 4
		}
		if barW = barsW / len(labels); barW < 1 {
			barW = 1
		} else if barW > 4 {
			barW = 4
		}
	}
	canvasW := len(labels) * barW
	if canvasW > barsW {
		canvasW = barsW
	}

	bars := make([]barchart.BarData, 0, len(labels))
	for i, sc := range labels {
		name := strconv.Itoa(sc)
		if sc == over100 {
			name = "100+"
		}
		bars = append(bars, barchart.BarData{
			Label:  name,
			Values: []barchart.BarValue{{Name: name, Value: float64(counts[i]), Style: style}},
		})
	}

	bc := barchart.New(canvasW, bodyH,
		barchart.WithDataSet(bars),
		barchart.WithMaxValue(yMax),
		barchart.WithNoAutoMaxValue(),
		barchart.WithBarWidth(barW),
		barchart.WithBarGap(0),
		barchart.WithNoAutoBarWidth(),
		barchart.WithNoAxis(),
	)
	bc.Draw()
	bodyLines := strings.Split(bc.View(), "\n")

	capStr := strconv.Itoa(int(yMax))
	var b strings.Builder
	b.WriteString(head + "\n")
	for i := 0; i < bodyH; i++ {
		label := ""
		switch i {
		case 0:
			label = capStr
		case bodyH - 1:
			label = "0"
		case bodyH / 2:
			label = strconv.Itoa(int(yMax) / 2)
		}
		sep := "│"
		if label != "" {
			sep = "┤"
		}
		line := ""
		if i < len(bodyLines) {
			line = bodyLines[i]
		}
		b.WriteString(axisStyle.Render(fmt.Sprintf("%*s%s", gutterW, label, sep)) + line + "\n")
	}
	b.WriteString(axisStyle.Render(strings.Repeat(" ", gutterW+1) + xAxisLabels(labels, barW)))
	return b.String()
}

// renderChartPane stacks the inbound and outbound score charts for the given
// scope of requests.
func renderChartPane(reqs []*model.Request, width, height int) string {
	each := (height - 1) / 2
	if each < 5 {
		each = 5
	}
	in := renderChart("Inbound anomaly score", reqs, false, inboundBarStyle, width, each)
	out := renderChart("Outbound anomaly score", reqs, true, outboundBarStyle, width, each)
	return lipgloss.JoinVertical(lipgloss.Left, in, "", out)
}
