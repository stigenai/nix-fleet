package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRebootNowFailsWhenAHostFails(t *testing.T) {
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	inventory, commands := fakeHost(t, "shutdown")

	// Nothing listens on port 1, so the reboot check of h2 cannot connect.
	down := filepath.Join(t.TempDir(), "down.yaml")
	data := "hosts:\n  h2:\n    addr: 127.0.0.1\n    base: ubuntu\n    ssh_user: root\n    ssh_port: 1\n"
	if err := os.WriteFile(down, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}

	// h1 answers and h2 does not, so --dry-run has a host to list and a failed one.
	up, err := os.ReadFile(inventory)
	if err != nil {
		t.Fatal(err)
	}
	mixed := filepath.Join(t.TempDir(), "mixed.yaml")
	up = append(up, strings.TrimPrefix(data, "hosts:\n")...)
	if err := os.WriteFile(mixed, up, 0600); err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, args ...string) {
		t.Helper()
		out, err := runCLI(t, args...)
		if err == nil || err.Error() != "reboot now failed on 1 host(s)" {
			t.Fatalf("error %v:\n%s", err, out)
		}
	}
	t.Run("reboot", func(t *testing.T) { check(t, "-i", inventory, "reboot", "now", "--force") })
	t.Run("check", func(t *testing.T) { check(t, "-i", down, "reboot", "now") })
	t.Run("dry run", func(t *testing.T) {
		commands() // drop the record of the "reboot" case
		check(t, "-i", mixed, "reboot", "now", "--force", "--dry-run")
		if got := commands(); slices.ContainsFunc(got, func(c string) bool { return strings.Contains(c, "shutdown") }) {
			t.Fatalf("--dry-run sent a shutdown: %q", got)
		}
	})
}
