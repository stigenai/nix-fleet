package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestPullIntervalIsCheckedBeforeSSH(t *testing.T) {
	t.Cleanup(func() { rootCmd() })

	for _, command := range []struct {
		name string
		args []string
	}{
		{"install", []string{"pull-mode", "install"}},
		{"onboard", []string{"host", "onboard", "--skip-rekey"}},
	} {
		t.Run(command.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				args []string
			}{
				{"invalid", []string{"--interval", "5m\n"}},
				{"invalid-dry-run", []string{"--interval", "5m\n", "--dry-run"}},
				{"default", nil},
				{"empty", []string{"--interval", ""}},
				{"compound", []string{"--interval", "1h 30min"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					inventory, commands := fakeHost(t)
					home := os.Getenv("HOME")
					for name, script := range map[string]string{
						"ssh":        "#!/bin/sh\nprintf 'called\\n' >> \"$HOME/ssh.log\"\nprintf 'key\\n'\n",
						"ssh-to-age": "#!/bin/sh\nprintf 'age1test\\n'\n",
					} {
						if err := os.WriteFile(filepath.Join(home, name), []byte(script), 0700); err != nil {
							t.Fatal(err)
						}
					}

					args := []string{"-i", inventory, "-f", t.TempDir(), "-H", "h1"}
					args = append(args, command.args...)
					args = append(args, "--repo", "git@example.com:acme/fleet.git")
					_, err := runCLI(t, append(args, tc.args...)...)
					got := commands()
					if strings.HasPrefix(tc.name, "invalid") {
						if err == nil || !strings.Contains(err.Error(), "--interval") ||
							!strings.Contains(err.Error(), strconv.Quote(tc.args[1])) {
							t.Errorf("expected quoted --interval error, got %v", err)
						}
						if len(got) != 0 {
							t.Errorf("got %d remote commands, want zero", len(got))
						}
						if _, err := os.Stat(filepath.Join(home, "ssh.log")); !os.IsNotExist(err) {
							t.Errorf("expected no ssh call, stat returned %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if !slices.ContainsFunc(got, func(cmd string) bool {
						return strings.Contains(cmd, "nixfleet-pull.timer")
					}) {
						t.Fatal("expected a command for nixfleet-pull.timer")
					}
				})
			}
		})
	}
}
