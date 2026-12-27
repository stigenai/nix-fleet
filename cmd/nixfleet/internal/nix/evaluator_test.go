package nix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A read or dry-run command must not change flake.lock.
func TestEvalDoesNotWriteLockFile(t *testing.T) {
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	bin := filepath.Join(dir, "nix")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\" >'"+args+"'\necho '{}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := &Evaluator{flakePath: dir, nixBin: bin}
	ctx := context.Background()

	cases := map[string]func() error{
		"EvalHost":         func() error { _, err := e.EvalHost(ctx, "h", "ubuntu"); return err },
		"EvalAttrJSON":     func() error { _, err := e.EvalAttrJSON(ctx, "a"); return err },
		"EvalManagedFiles": func() error { _, err := e.EvalManagedFiles(ctx, "h"); return err },
	}

	for name, eval := range cases {
		if err := eval(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := os.ReadFile(args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(string(got), "--no-write-lock-file") {
			t.Errorf("%s: nix args %q have no --no-write-lock-file", name, got)
		}
	}
}

// Both renderings are in the fleet: object-keyed on recent Nix, array on older.
func TestParseNarHash(t *testing.T) {
	const path = "/nix/store/abc-nixfleet-ubuntu-system-gtr-150"
	const want = "sha256-4vkFxB32zAiIAPNWE52di2L2/S9xiJokWCaewSH7YWw="

	cases := map[string]struct {
		json string
		want string
	}{
		"object": {`{"` + path + `":{"narHash":"` + want + `"}}`, want},
		"array":  {`[{"path":"` + path + `","narHash":"` + want + `"}]`, want},
		"empty":  {`{}`, ""},
		"junk":   {`not json`, ""},
	}

	for name, tc := range cases {
		if got := parseNarHash([]byte(tc.json), path); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
