package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// -i is the global --inventory, so the rekey texts must say --identity.
func TestSecretsRekeyTextNamesIdentityFlag(t *testing.T) {
	cmd := secretsRekeyCmd()
	cmd.SetArgs([]string{"--identity", filepath.Join(t.TempDir(), "missing")})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	err := cmd.Execute()
	if err == nil {
		t.Fatal("want an error for a missing identity file")
	}
	for _, text := range []string{err.Error(), cmd.Long} {
		if !strings.Contains(text, "--identity") || strings.Contains(text, " -i ") {
			t.Errorf("text must name --identity, not -i:\n%s", text)
		}
	}
}
