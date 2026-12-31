package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestK0sErrorsShowExitCodeAndStderr(t *testing.T) {
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	t.Cleanup(func() { fakeReplies = nil })
	inventory, _ := fakeHost(t)
	home := os.Getenv("HOME")
	for _, tool := range []string{"age", "ssh-to-age"} {
		if err := os.WriteFile(filepath.Join(home, tool), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	initArgs := []string{"k0s", "init", "-H", "h1", "-r", "age1x"}

	for _, tc := range []struct {
		name, command, prefix string
		args                  []string
	}{
		{"install", "get.k0s.sh", "installing k0s", initArgs},
		{"host IP", "ip -4 addr", "failed to get host IP address", initArgs},
		{"SSH key", "ssh_host_ed25519_key", "getting SSH key", []string{"k0s", "rekey", "--add-host", "h1"}},
		{"token", "k0s token create", "generating token", []string{"k0s", "token", "-H", "h1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeReplies = [][2]string{{tc.command, failReply + "boom\n"}}
			if tc.name == "install" {
				fakeReplies = append(fakeReplies, [2]string{"which k0s", failReply})
			}
			_, err := runCLI(t, append([]string{"-i", inventory, "-f", t.TempDir()}, tc.args...)...)
			if want := tc.prefix + ": exit status 1: boom"; err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %v, want %q", err, want)
			}
		})
	}
}
