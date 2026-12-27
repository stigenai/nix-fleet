package nix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BuildHost serves read commands such as plan, so it must not write flake.lock.
func TestBuildHostDoesNotWriteLockFile(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "args")
	nix := filepath.Join(dir, "nix")
	script := "#!/bin/sh\necho \"$@\" >> " + log + "\necho '{}'\n"
	if err := os.WriteFile(nix, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	e := &Evaluator{nixBin: nix, flakePath: dir}
	if _, err := e.BuildHost(context.Background(), "host", "ubuntu"); err != nil {
		t.Fatal(err)
	}

	args, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	build, _, _ := strings.Cut(string(args), "\n")
	if !strings.HasPrefix(build, "build ") || !strings.Contains(build, " --no-write-lock-file ") {
		t.Errorf("nix args %q: want build with --no-write-lock-file", build)
	}
}
