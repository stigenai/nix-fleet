package apply

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/pki"
)

func TestAutoRenewCertsWarnsAboutUnreadableCert(t *testing.T) {
	dir := t.TempDir()
	h1 := filepath.Join(dir, "hosts", "h1")
	if err := os.MkdirAll(h1, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h1, "host.crt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	const hostname = `one "two"`
	keyOnly := filepath.Join(dir, "hosts", hostname)
	if err := os.Mkdir(keyOnly, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyOnly, "host.key.age"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	writer := log.Writer()
	t.Cleanup(func() { log.SetOutput(writer) })
	log.SetOutput(&warnings)

	p := &Pipeline{pkiDeployer: pki.NewDeployer(&pki.DeployConfig{PKIDir: dir})}
	if err := p.autoRenewCerts(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), `Warning: cannot read certificate of "h1": `) {
		t.Errorf("warnings = %q, want one that names h1", warnings.String())
	}
	if !strings.Contains(warnings.String(), `Warning: cannot read certificate of "one \"two\"": `) || strings.Contains(warnings.String(), hostname) {
		t.Errorf("warnings = %q, want only the quoted host name", warnings.String())
	}
}
