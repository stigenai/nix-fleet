package nix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/inventory"
)

func TestCopyToHostCleansStderr(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "nix")
	script := "#!/bin/sh\nprintf 'a\\033\\r\\302\\233\\177\\233boom' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	err := (&Deployer{nixBin: bin}).CopyToHost(t.Context(), &HostClosure{StorePath: "/nix/store/x"}, &inventory.Host{SSHPort: 22})
	// The newline before "stderr:" belongs to the message.
	if err == nil || !strings.HasSuffix(err.Error(), "\nstderr: a\ufffdboom") {
		t.Errorf("want clean stderr, got %q", err)
	}
}
