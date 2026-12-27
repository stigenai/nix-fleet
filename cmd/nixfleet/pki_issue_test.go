package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPKIIssueFailureExitsNonZero checks a failed issue and a failed save.
func TestPKIIssueFailureExitsNonZero(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		block bool // a file at hosts/h1 makes the save fail
	}{
		{name: "issue", args: []string{"--san", "h\u00e9.example.com"}},
		{name: "save", block: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if tc.block {
				if err := os.MkdirAll(filepath.Join(dir, "hosts"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "hosts", "h1"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"}
			out, err := runCLI(t, append(args, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), "1 of 1") {
				t.Errorf("error = %v, want 1 of 1 failed", err)
			}
			if !strings.Contains(out, "h1: FAILED") || strings.Contains(out, "Certificates issued") {
				t.Errorf("unexpected output:\n%s", out)
			}
		})
	}
}
