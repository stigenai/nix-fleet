package main

import (
	"strings"
	"testing"
)

func TestReleaseUpgradeReturnsErrorWhenHostFails(t *testing.T) {
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	for _, tt := range []struct {
		name, fail string
		args       []string
		want       string
	}{
		{"prepare", "full-upgrade", nil, "prepare failed"},
		{"launch", "systemd-run", nil, "launch failed"},
		{"boot too small", "no-such-command", []string{"--min-free-boot", "200000"}, "SKIP: only"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inventory, _ := fakeHost(t, tt.fail)
			out, err := runCLI(t, append([]string{"-i", inventory, "-f", t.TempDir(), "os-update", "release-upgrade", "--yes", "--poll", "1ms"}, tt.args...)...)
			if !strings.Contains(out, tt.want) {
				t.Fatalf("output has no %q:\n%s", tt.want, out)
			}
			if err == nil || !strings.Contains(err.Error(), "release-upgrade failed on 1 host(s)") {
				t.Fatalf("err = %v\n%s", err, out)
			}
		})
	}
}
