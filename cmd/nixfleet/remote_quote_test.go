package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	want := []string{sudoSh("mkdir -p -- " + q + " && chmod -- 0755 " + q)}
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
		"sudo mkdir -p -- " + q + " && sudo chmod -- 755 " + q,
		"sudo cp -- " + ssh.ShellQuote(dest+"/ca.crt") + " /usr/local/share/ca-certificates/nixfleet-ca.crt && sudo update-ca-certificates",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("commands = %q, want %q", got, want)
		}
	}
}

func TestK0sTokenQuotesOperands(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	if out, err := runCLI(t, "-i", inventory, "-H", "h1", "k0s", "token", "--role", quoteValue, "--expiry", quoteValue); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	q := ssh.ShellQuote(quoteValue)
	want := []string{"sudo k0s token create --role=" + q + " --expiry=" + q}
	if got := record(); !slices.Equal(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

func TestK0sInitQuotesExpiry(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	bin := t.TempDir()
	for name, script := range map[string]string{"age": "exit 0", "ssh-to-age": "echo age1fixturefixturefixture"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	if out, err := runCLI(t, "-i", inventory, "-f", t.TempDir(), "-H", "h1", "k0s", "init", "--commit=false", "--token-expiry", quoteValue); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := record()
	for _, role := range []string{"worker", "controller"} {
		want := "sudo k0s token create --role=" + role + " --expiry=" + ssh.ShellQuote(quoteValue)
		if !slices.Contains(got, want) {
			t.Errorf("commands = %q, want %q", got, want)
		}
	}
}

func TestK0sCertManagerSendsSecretOverStdin(t *testing.T) {
	got := certManager(t, "--namespace", quoteValue)
	if !slices.Contains(got, "sudo k0s kubectl apply -f -") {
		t.Errorf("commands = %q, want the apply command with no arguments from the secret", got)
	}
	for _, command := range got {
		if strings.Contains(command, "tls.key") {
			t.Errorf("a command holds the CA key: %q", command)
		}
	}
}

func TestPullModeInstallRefusesBadSSHKey(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	out, _ := runCLI(t, "-i", inventory, "-H", "h1", "pull-mode", "install", "--repo", "git@example.invalid:acme/fleet.git", "--ssh-key", "/a b")
	if !strings.Contains(out, "--ssh-key") {
		t.Errorf("want a --ssh-key error, got:\n%s", out)
	}
	if got := record(); len(got) != 0 {
		t.Errorf("commands = %q, want none", got)
	}
}

// certManager runs k0s certmanager --verify with a new intermediate CA and
// returns the commands that the host got.
func certManager(t *testing.T, args ...string) []string {
	t.Helper()
	got, out, err := runCertManager(t, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return got
}

// runCertManager is certManager for a run that can fail.
func runCertManager(t *testing.T, args ...string) ([]string, string, error) {
	t.Helper()
	path := os.Getenv("PATH")
	inventory, record := fakeHost(t)
	t.Setenv("PATH", path) // the fake age of pkiDir needs cat
	dir := pkiDir(t)
	key := filepath.Join(t.TempDir(), "key.txt")
	if out, err := runCLI(t, "pki", "init-intermediate", "--pki-dir", dir, "--recipient", "age1x", "--identity", key); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	record()
	args = append([]string{"-i", inventory, "-H", "h1", "k0s", "certmanager", "--pki-dir", dir, "--identity", key, "--verify"}, args...)
	out, err := runCLI(t, args...)
	return record(), out, err
}

func TestK0sCertManagerQuotesIssuerName(t *testing.T) {
	got := certManager(t, "--issuer-name", quoteValue)
	want := getIssuer + ssh.ShellQuote(quoteValue)
	if !slices.Contains(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

const getIssuer = `sudo k0s kubectl get clusterissuer -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' -- `

// A name that starts with "-" must come after "--", or kubectl reads it as an
// option. The describe command runs only after the 30 s wait, so this is slow.
func TestK0sCertManagerIssuerNameIsNotAnOption(t *testing.T) {
	const name = "--server=http://issuer.invalid"
	got, out, err := runCertManager(t, "--issuer-name="+name)
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("err = %v, want not ready\n%s", err, out)
	}
	for _, want := range []string{
		getIssuer + ssh.ShellQuote(name),
		"sudo k0s kubectl describe clusterissuer -- " + ssh.ShellQuote(name),
	} {
		if !slices.Contains(got, want) {
			t.Errorf("commands = %q, want %q", got, want)
		}
	}
}

func TestReleaseUpgradeQuotesStopUnits(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	// The command fails: the fake host writes no exit sentinel.
	out, _ := runCLI(t, "-i", inventory, "-f", t.TempDir(), "os-update", "release-upgrade", "--yes", "--poll", "1ms",
		"--stop-units", "a'b.service c.service,d.service", "--pre-hook", "x; y")
	q := ssh.ShellQuote
	stop := "systemctl stop -- " + q("a'b.service") + " " + q("c.service") + " " + q("d.service") + " || true; x; y"
	want := sudoSh("bash -c " + q(stop))
	if got := record(); !slices.Contains(got, want) {
		t.Errorf("commands = %q, want %q\n%s", got, want, out)
	}
}

func TestReleaseUpgradeChecksNextCodename(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	inventory, record := fakeHost(t)
	run := func(args ...string) (string, error) {
		rootCmd() // reset the flags
		return runCLI(t, append([]string{"-i", inventory, "-f", t.TempDir(), "os-update", "release-upgrade", "--check"}, args...)...)
	}
	for _, name := range []string{"a'b", "a/b", "a b", "a&", "a\\b", "Noble", "noble1", "noble\n", "-e"} {
		_, err := run("--next-codename=" + name)
		if err == nil || !strings.Contains(err.Error(), "--next-codename") {
			t.Errorf("%q: err = %v, want a --next-codename error", name, err)
		}
		if got := record(); len(got) != 0 {
			t.Errorf("%q: commands = %q, want none", name, got)
		}
	}
	for _, args := range [][]string{{"--next-codename=noble"}, nil} {
		if out, err := run(args...); err != nil {
			t.Errorf("%q: %v\n%s", args, err, out)
		}
		record()
	}
}
