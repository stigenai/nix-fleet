package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRebootNowFailsWhenAHostFails(t *testing.T) {
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	inventory, _ := fakeHost(t, "shutdown")

	// Nothing listens on port 1, so the reboot check of h2 cannot connect.
	down := filepath.Join(t.TempDir(), "down.yaml")
	data := "hosts:\n  h2:\n    addr: 127.0.0.1\n    base: ubuntu\n    ssh_user: root\n    ssh_port: 1\n"
	if err := os.WriteFile(down, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"reboot":        {"-i", inventory, "reboot", "now", "--force"},
		"check":         {"-i", down, "reboot", "now"},
		"check dry run": {"-i", down, "reboot", "now", "--dry-run"},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := runCLI(t, args...); err == nil {
				t.Fatalf("no error:\n%s", out)
			}
		})
	}
}
