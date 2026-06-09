// Command eg-coraza-analyzer is an interactive analyzer for Envoy/Coraza WAF logs. It
// correlates each request with its CRS rule violations, lets you browse them by
// vhost / path / anomaly score, mark false positives, and generate seclang rule
// exceptions to copy into the WAF configuration.
package main

import (
	"flag"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/model"
	"eg-coraza-analyzer/internal/parse"
	"eg-coraza-analyzer/internal/tui"
)

func main() {
	startID := flag.Int("start-id", 1000, "starting SecRule id for generated exceptions")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: eg-coraza-analyzer [--start-id N] [logfile]\n\n")
		fmt.Fprintf(os.Stderr, "  logfile   Envoy/Coraza log to analyze (default: eg-coraza.log)\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	logfile := "eg-coraza.log"
	if flag.NArg() > 0 {
		logfile = flag.Arg(0)
	}

	f, err := os.Open(logfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	requests, err := parse.Parse(f)
	f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing %s: %v\n", logfile, err)
		os.Exit(1)
	}

	ds := model.Build(requests)
	if ds.TotalRequests() == 0 {
		fmt.Fprintln(os.Stderr, "No requests found in input.")
		os.Exit(0)
	}

	fp := model.NewFPSet()
	review := model.NewReviewSet()
	prog := tea.NewProgram(tui.New(ds, fp, review, *startID), tea.WithAltScreen())
	final, err := prog.Run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// After the alt-screen is released, echo the last generated export to
	// stdout so it lands in scrollback for copy-paste.
	if m, ok := final.(tui.Model); ok {
		if out := m.FinalExport(); out != "" {
			fmt.Print(out)
		}
	}
}
