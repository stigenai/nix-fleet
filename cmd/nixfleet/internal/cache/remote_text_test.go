package cache

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// The cache server controls part of the stderr of the local nix copy.
func TestPushToCacheCleansStderr(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\nprintf 'a\\033[2K\\r\\302\\233\\177\\233boom' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "nix"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)

	// The secret key only has to exist.
	m := NewManager(nil, &SigningConfig{SecretKey: filepath.Join(bin, "nix")})
	err := m.PushToCache(context.Background(), "/nix/store/x", "s3://cache")
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	bad := strings.IndexFunc(msg, func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' })
	if bad >= 0 || !strings.Contains(msg, "boom") {
		t.Errorf("unclean error: %q", msg)
	}
}
