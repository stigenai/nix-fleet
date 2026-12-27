package main

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nixfleet/nixfleet/internal/pki"
)

// The exported Secret manifest embeds tls.key, so the file must never be
// group- or world-readable, including when it overwrites a looser file.
func TestWriteK8sSecretFileIsOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca-secret.yaml")

	if err := os.WriteFile(path, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeK8sSecretFile(path, []byte(`{"kind":"Secret"}`)); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0600 {
		t.Errorf("mode = %04o, want 0600", got)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"kind":"Secret"}` {
		t.Errorf("content = %q, want the new manifest", data)
	}
}

// pkiDir makes a CA in a new directory. A fake age copies the data, so the
// test does not need the real program.
func pkiDir(t *testing.T) string {
	t.Helper()
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	bin := t.TempDir()
	script := `#!/bin/sh
if [ -n "$AGE_TEST_LOG" ]; then printf '%s\n' "$@" >> "$AGE_TEST_LOG"; fi
for last; do :; done
if [ "$1" = --encrypt ]; then
  if [ -n "$AGE_TEST_FAIL" ]; then
    printf partial > "$last" || exit 2
    touch "$AGE_TEST_FAIL"
    exit 1
  fi
  cat > "$last"
else
  cat "$last"
fi
`
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	if out, err := runCLI(t, "pki", "init", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return dir
}

func TestPKIRenewFailure(t *testing.T) {
	dir := pkiDir(t)
	for _, args := range [][]string{
		nil,
		{"--identity", "identity"},
		{"--recipient", "age1x", "-r", " "},
	} {
		if _, err := runCLI(t, append([]string{"pki", "renew", "--pki-dir", dir}, args...)...); err == nil || !strings.Contains(err.Error(), "--recipient") || strings.Contains(err.Error(), "unknown flag") {
			t.Errorf("expected recipient error, got %v", err)
		}
	}
}

func TestPKIRenewSuccess(t *testing.T) {
	dir := pkiDir(t)
	config := filepath.Join(t.TempDir(), "pki.yaml")
	yaml := "recipients: [age1x]\nhosts:\n  h-1.example:\n    sans: [service.example]\n"
	if err := os.WriteFile(config, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "issue", "h-1.example", "--config", config, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	readHostFile := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "hosts", "h-1.example", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	oldKey := readHostFile("host.key.age")
	oldCert := readHostFile("host.crt")
	log := filepath.Join(t.TempDir(), "age-args")
	t.Setenv("AGE_TEST_LOG", log)
	if out, err := runCLI(t, "pki", "renew", "--force", "--pki-dir", dir, "--recipient", "age1x", "-r", "age1y", "--identity", "identity", "h-1.example"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cert := readHostFile("host.crt")
	if string(cert) == string(oldCert) {
		t.Fatal("renew did not replace the certificate")
	}
	ageArgs, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(ageArgs), "--decrypt\n-i\nidentity\n") ||
		!strings.Contains(string(ageArgs), "--encrypt\n--armor\n-r\nage1x\n-r\nage1y\n-o\n") ||
		strings.Count(string(ageArgs), "\n-i\n") != 1 {
		t.Fatalf("unexpected age arguments: %s", ageArgs)
	}
	if _, err := tls.X509KeyPair(cert, readHostFile("host.key.age")); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(cert, oldKey); err == nil {
		t.Fatal("renewed certificate matches old key")
	}
	info, err := pki.ParseCertInfo(cert)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(info.SANs, "service.example") {
		t.Errorf("SANs = %v, want service.example", info.SANs)
	}
}

func TestPKIRenewHostPath(t *testing.T) {
	dir := pkiDir(t)
	for _, host := range []string{"", ".", "..", "/absolute", "a/b", "../outside", `a\b`} {
		if _, err := runCLI(t, "pki", "renew", "--pki-dir", dir, "-r", "age1x", "--force", "--", host); err == nil || !strings.Contains(err.Error(), "invalid host name") {
			t.Errorf("host %q: expected invalid host name, got %v", host, err)
		}
	}
}

func TestPKIRenewBatch(t *testing.T) {
	dir := pkiDir(t)
	config := filepath.Join(t.TempDir(), "pki.yaml")
	if err := os.WriteFile(config, []byte("recipients: [age1x]\nhosts:\n  h1: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "issue", "h1", "--config", config, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	certPath := filepath.Join(dir, "hosts", "h1", "host.crt")
	readCert := func() string {
		t.Helper()
		data, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	old := readCert()
	args := []string{"pki", "renew", "--pki-dir", dir, "-r", "age1x"}
	if _, err := runCLI(t, append(slices.Clone(args), "missing", "h1")...); err == nil || !strings.Contains(err.Error(), "1 host(s)") {
		t.Fatalf("expected one host failure, got %v", err)
	}
	if readCert() != old {
		t.Fatal("renew changed a host outside the renewal window")
	}
	if _, err := runCLI(t, append(slices.Clone(args), "--days", "400", "missing", "h1")...); err == nil || !strings.Contains(err.Error(), "1 host(s)") {
		t.Fatalf("expected one host failure, got %v", err)
	}
	if readCert() == old {
		t.Fatal("renew did not continue to the next host")
	}
	old = readCert()
	if out, err := runCLI(t, append(slices.Clone(args), "--days", "400")...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if readCert() == old {
		t.Fatal("renew did not select the due host")
	}
	hostDir := filepath.Dir(certPath)
	snapshot := func() string {
		t.Helper()
		entries, err := os.ReadDir(hostDir)
		if err != nil {
			t.Fatal(err)
		}
		var files strings.Builder
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(hostDir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files.WriteString(entry.Name() + "\x00" + string(data) + "\x00")
		}
		return files.String()
	}
	before := snapshot()
	marker := filepath.Join(t.TempDir(), "partial-write")
	t.Setenv("AGE_TEST_FAIL", marker)
	for _, args := range [][]string{
		{"--force", "h1"},
		{"--force", "-r", "age1x", "h1"},
	} {
		if _, err := runCLI(t, append([]string{"pki", "renew", "--pki-dir", dir}, args...)...); err == nil {
			t.Fatal("expected renewal error")
		}
		if snapshot() != before {
			t.Fatal("failed renewal changed host files")
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("fake age did not write partial output:", err)
	}
}

func TestPKIInstallTimerRecipients(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	base := []string{"pki", "install-timer", "--dry-run"}
	for _, args := range [][]string{
		nil, {"-r", ""}, {"-r", "age1x\nUser=root"}, {"-r", "age1%h"},
		{"-r", "age1$x"}, {"-r", "age1x age1y"}, {"-r", "AGE-SECRET-KEY-1EXAMPLE"},
	} {
		out, err := runCLI(t, append(slices.Clone(base), args...)...)
		if err == nil || !strings.Contains(err.Error(), "--recipient") || strings.Contains(out, "ExecStart=") {
			t.Errorf("expected recipient error before output for %q, got %v", args, err)
		}
	}
	for _, flag := range []string{"--config", "-c"} {
		if out, err := runCLI(t, append(slices.Clone(base), "-r", "age1x", flag, "pki.yaml")...); err == nil || strings.Contains(out, "ExecStart=") {
			t.Errorf("expected %s to fail before unit generation", flag)
		}
	}
	out, err := runCLI(t, append(slices.Clone(base), "-r", "age1x", "--recipient", "age1y",
		"--pki-dir", "pki", "--identity", "first", "--identity", "second", "--schedule", "weekly")...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "OnCalendar=weekly\n") {
		t.Fatal("timer did not use the requested schedule")
	}
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "ExecStart="))
		if len(fields) < 3 || !filepath.IsAbs(fields[0]) || !slices.Equal(fields[1:3], []string{"pki", "renew"}) {
			t.Fatalf("invalid ExecStart: %s", line)
		}
		renew := pkiRenewCmd()
		if err := renew.ParseFlags(fields[3:]); err != nil {
			t.Fatal(err)
		}
		flags := renew.Flags()
		dir, _ := flags.GetString("pki-dir")
		recipients, _ := flags.GetStringArray("recipient")
		identities, _ := flags.GetStringSlice("identity")
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if dir != filepath.Join(wd, "pki") || flags.NArg() != 0 ||
			!slices.Equal(recipients, []string{"age1x", "age1y"}) ||
			!slices.Equal(identities, []string{filepath.Join(wd, "first"), filepath.Join(wd, "second")}) {
			t.Fatalf("unexpected renew arguments: %s", line)
		}
		return
	}
	t.Fatal("no ExecStart in service")
}

func TestPKIIssueRefusesBadConfigValidity(t *testing.T) {
	issue := func(t *testing.T, validity string) (string, error) {
		t.Helper()
		dir := pkiDir(t)
		config := filepath.Join(t.TempDir(), "pki.yaml")
		yaml := "recipients: [age1x]\nhosts:\n  h1:\n    sans: [h1.example.com]\n    certificates:\n      web:\n        validity: " + validity + "\n"
		if err := os.WriteFile(config, []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runCLI(t, "pki", "issue", "h1", "--name", "web", "--config", config, "--pki-dir", dir)
		t.Log(out)
		return filepath.Join(dir, "hosts", "h1", "web.crt"), err
	}

	t.Run("bad", func(t *testing.T) {
		crt, err := issue(t, "12abcd")
		if err == nil || !strings.Contains(err.Error(), "h1") || !strings.Contains(err.Error(), "12abcd") {
			t.Errorf("error = %v, want one that names h1 and 12abcd", err)
		}
		if _, err := os.Stat(crt); !os.IsNotExist(err) {
			t.Errorf("stat %s = %v, want no certificate", crt, err)
		}
	})

	t.Run("good", func(t *testing.T) {
		crt, err := issue(t, "30d")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(crt)
		if err != nil {
			t.Fatal(err)
		}
		info, err := pki.ParseCertInfo(data)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.NotAfter.Sub(info.NotBefore); got != 30*24*time.Hour {
			t.Errorf("lifetime = %v, want 30 days", got)
		}
		if !slices.Contains(info.SANs, "h1.example.com") {
			t.Errorf("SANs = %v, want h1.example.com", info.SANs)
		}
	})
}

// Without --allow-dns the command cannot listen, so this test cannot hang.
func TestPKIServeRefusesZeroMaxValidity(t *testing.T) {
	_, err := runCLI(t, "pki", "certmanager", "serve", "--pki-dir", pkiDir(t), "--max-validity", "0d")
	if err == nil || !strings.Contains(err.Error(), "invalid --max-validity") {
		t.Errorf("error = %v, want invalid --max-validity", err)
	}
}
