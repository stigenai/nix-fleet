package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageOnlyForCommandLineErrors(t *testing.T) {
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	inventory, _ := fakeHost(t, "boom")

	for _, tc := range []struct {
		args  []string
		usage bool
	}{
		// The fake host fails this command.
		{args: []string{"-i", inventory, "run", "boom"}},
		{args: []string{"--dry-run", "run", "true"}},
		{args: []string{"run", "--no-such-flag"}, usage: true},
		{args: []string{"run"}, usage: true},
		// cobra checks required flags after PersistentPreRunE.
		{args: []string{"pull-mode", "install"}, usage: true},
		{args: []string{"pull-mode", "install", "--repo", "x", "--webhook-secret", "a", "--webhook-secret-file", "b"}, usage: true},
	} {
		out, err := runCLI(t, tc.args...)
		if err == nil {
			t.Fatalf("%v: no error", tc.args)
		}
		if got := strings.Contains(out, "Usage:"); got != tc.usage {
			t.Errorf("%v: usage printed = %v, want %v: %v", tc.args, got, tc.usage, err)
		}

		// main() prints the error, so cobra must not print it too.
		cmd := rootCmd()
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs(tc.args)
		if err := cmd.Execute(); err == nil || stderr.Len() != 0 {
			t.Errorf("%v: error = %v, cobra stderr = %q", tc.args, err, stderr.String())
		}
	}
}
