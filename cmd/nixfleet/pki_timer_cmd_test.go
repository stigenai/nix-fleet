package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPKITimerRefusesUnsafeInput(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho \"$@\" >> \"$SYSTEMCTL_CALLS\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSTEMCTL_CALLS", calls)
	t.Setenv("PATH", bin)

	// This name leaves /etc/systemd/system for a directory of the test, so a
	// regression that runs as root changes no real unit. Rows with other names
	// that can change a unit run only without root.
	target := t.TempDir()
	traversal := "../../.." + target + "/unit"
	files := []string{target + "/unit.service", target + "/unit.timer"}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(flag, value string, args ...string) {
		t.Helper()
		if args[0] == "install-timer" {
			args = append(args, "--recipient", "age1x")
		}
		out, err := runCLI(t, append(append([]string{"pki"}, args...), flag+"="+value)...)
		if err == nil || !strings.Contains(err.Error(), "unsupported "+flag) || strings.Contains(out, "=== DRY RUN") || strings.Contains(out, "[Timer]") {
			t.Errorf("%v %s=%q: want refusal and no output, got %v, %q", args, flag, value, err, out)
		}
		if got, err := os.ReadFile(calls); !os.IsNotExist(err) {
			t.Errorf("%v %s=%q: systemctl ran: %q, %v", args, flag, value, got, err)
		}
		for _, f := range files {
			if got, err := os.ReadFile(f); string(got) != "keep" {
				t.Errorf("%v %s=%q: %s = %q, %v", args, flag, value, f, got, err)
			}
		}
	}
	for _, name := range []string{traversal, "", "..", "/x", "a/b", "-x", "a b", "a\n", "a*"} {
		refuse("--unit-name", name, "install-timer", "--dry-run")
		if name == traversal || os.Geteuid() != 0 {
			refuse("--unit-name", name, "uninstall-timer")
		}
	}
	refuse("--unit-name", traversal, "install-timer")
	for _, schedule := range []string{"daily\nUnit=evil.service", "daily\r", "daily\x00", "daily\\"} {
		refuse("--schedule", schedule, "install-timer", "--dry-run")
	}
	if os.Geteuid() != 0 { // As root, a regression writes the real unit.
		refuse("--schedule", "daily\nUnit=evil.service", "install-timer")
	}

	out, err := runCLI(t, "pki", "install-timer", "--dry-run", "--recipient", "age1x")
	if err != nil || !strings.Contains(out, "\nOnCalendar=daily\n") ||
		!strings.Contains(out, "=== /etc/systemd/system/nixfleet-pki-renew.service ===") || !strings.Contains(out, "=== /etc/systemd/system/nixfleet-pki-renew.timer ===") {
		t.Errorf("defaults: %v, %q", err, out)
	}
	out, err = runCLI(t, "pki", "install-timer", "--dry-run", "--recipient", "age1x", "--unit-name", "custom-name", "--schedule", "Mon *-*-* 02:00:00")
	if err != nil || !strings.Contains(out, "\nOnCalendar=Mon *-*-* 02:00:00\n") || !strings.Contains(out, "enable --now custom-name.timer") {
		t.Errorf("custom: %v, %q", err, out)
	}
	if os.Geteuid() != 0 {
		if _, err := runCLI(t, "pki", "uninstall-timer"); err == nil || !strings.Contains(err.Error(), "must be run as root") {
			t.Errorf("uninstall default name: %v", err)
		}
	}
}
