package main

import "testing"

func TestResolveSource(t *testing.T) {
	tests := []struct {
		name       string
		arg        string
		stdinPiped bool
		wantStdin  bool
		wantFile   string
	}{
		{"dash reads stdin", "-", false, true, ""},
		{"dash beats tty", "-", false, true, ""},
		{"named file", "mylog.log", false, false, "mylog.log"},
		{"named file beats piped stdin", "mylog.log", true, false, "mylog.log"},
		{"piped stdin, no arg", "", true, true, ""},
		{"no arg, terminal stdin -> default file", "", false, false, "eg-coraza.log"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotStdin, gotFile := resolveSource(tc.arg, tc.stdinPiped)
			if gotStdin != tc.wantStdin || gotFile != tc.wantFile {
				t.Errorf("resolveSource(%q, %v) = (%v, %q), want (%v, %q)",
					tc.arg, tc.stdinPiped, gotStdin, gotFile, tc.wantStdin, tc.wantFile)
			}
		})
	}
}
