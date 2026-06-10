// Command eg-coraza-analyzer is an interactive analyzer for Envoy/Coraza WAF logs. It
// correlates each request with its CRS rule violations, lets you browse them by
// vhost / path / anomaly score, mark false positives, and generate seclang rule
// exceptions to copy into the WAF configuration.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"eg-coraza-analyzer/internal/model"
	"eg-coraza-analyzer/internal/parse"
	"eg-coraza-analyzer/internal/tui"
)

// resolveSource decides where to read the log from. A "-" argument or, with no
// argument, a piped (non-terminal) stdin selects stdin; an explicit argument
// names a file; otherwise the default file is used.
func resolveSource(arg string, stdinPiped bool) (fromStdin bool, file string) {
	switch {
	case arg == "-":
		return true, ""
	case arg != "":
		return false, arg
	case stdinPiped:
		return true, ""
	default:
		return false, "eg-coraza.log"
	}
}

func stdinPiped() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice == 0
}

func main() {
	startID := flag.Int("start-id", 1000, "starting SecRule id for generated exceptions")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: eg-coraza-analyzer [--start-id N] [logfile|-]\n\n")
		fmt.Fprintf(os.Stderr, "  logfile   Envoy/Coraza log to analyze (default: eg-coraza.log).\n")
		fmt.Fprintf(os.Stderr, "            Use \"-\", or pipe into the tool, to read from stdin\n")
		fmt.Fprintf(os.Stderr, "            (e.g. kubectl logs <pod> | eg-coraza-analyzer).\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	arg := ""
	if flag.NArg() > 0 {
		arg = flag.Arg(0)
	}
	fromStdin, logfile := resolveSource(arg, stdinPiped())

	var src io.Reader
	srcName := logfile
	if fromStdin {
		src = os.Stdin
		srcName = "stdin"
	} else {
		f, err := os.Open(logfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		src = f
	}

	requests, err := parse.Parse(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing %s: %v\n", srcName, err)
		os.Exit(1)
	}

	ds := model.Build(requests)
	if ds.TotalRequests() == 0 {
		fmt.Fprintln(os.Stderr, "No requests found in input.")
		os.Exit(0)
	}

	opts := []tea.ProgramOption{tea.WithAltScreen()}
	if fromStdin {
		// The log consumed stdin, so take keyboard input from the terminal.
		tty, err := os.Open("/dev/tty")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading the log from stdin needs a terminal for the UI: %v\n", err)
			os.Exit(1)
		}
		defer tty.Close()
		opts = append(opts, tea.WithInput(tty))
	}

	fp := model.NewFPSet()
	review := model.NewReviewSet()
	rem := model.NewRemediationSet()
	prog := tea.NewProgram(tui.New(ds, fp, review, rem, *startID), opts...)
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
