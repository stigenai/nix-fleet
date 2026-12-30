package main

import (
	"os"
	"slices"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

// quoteValue breaks a shell command that does not quote it.
const quoteValue = "a b'c$(touch quote-marker)"

// sudoSh is the command that ExecSudo sends.
func sudoSh(command string) string { return "sudo sh -c " + ssh.ShellQuote(command) }

func TestJuiceFSPrepareHostQuotesCacheDir(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	dir := "/" + quoteValue
	if out, err := runCLI(t, "-i", inventory, "juicefs", "prepare-host", "--jfs-node", "h1", "--jfs-cache-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	q := ssh.ShellQuote(dir)
	want := []string{sudoSh("mkdir -p " + q + " && chmod 0755 " + q)}
	if got := record(); !slices.Equal(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

func TestPKIDeployQuotesDestDir(t *testing.T) {
	path := os.Getenv("PATH")
	inventory, record := fakeHost(t)
	t.Setenv("PATH", path) // the fake age of pkiDir needs cat
	dir := pkiDir(t)
	dest := "/" + quoteValue
	record()
	if out, err := runCLI(t, "-i", inventory, "pki", "deploy", "--pki-dir", dir, "--trust-system", "--dest-dir", dest); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := record()
	q := ssh.ShellQuote(dest)
	for _, want := range []string{
		"sudo mkdir -p " + q + " && sudo chmod 755 " + q,
		"sudo cp " + ssh.ShellQuote(dest+"/ca.crt") + " /usr/local/share/ca-certificates/nixfleet-ca.crt && sudo update-ca-certificates",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("commands = %q, want %q", got, want)
		}
	}
}
