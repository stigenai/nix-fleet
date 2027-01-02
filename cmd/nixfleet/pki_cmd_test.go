package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/base64"
	"github.com/nixfleet/nixfleet/internal/pki"
	"io"
	"net"
	"net/http"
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

func TestPKIIssueValidatesConfigFirst(t *testing.T) {
	inv := filepath.Join(t.TempDir(), "inventory.yaml")
	data := "hosts:\n  h1: {addr: 127.0.0.1, base: ubuntu}\n  h2: {addr: 127.0.0.1, base: ubuntu}\ngroups:\n  g: {hosts: [h1, h2]}\n"
	if err := os.WriteFile(inv, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	entry := func(host, cert, validity string) string {
		return "hosts: {" + host + ": {certificates: {" + cert + ": {validity: " + validity + "}}}}\n"
	}
	const age = "recipients: [age1x]\n"
	for _, tc := range []struct {
		name, yaml string
		args       []string
		want       string // the text in the error; empty means success
	}{
		{"bad value", age + entry("h2", "web", "12abcd"), nil, "h2/web"},
		{"bad value of a certificate that is not issued", age + entry("h2", "db", "12abcd"), nil, "h2/db"},
		{"bad value of a host that is not in the inventory", age + entry("h9", "web", "12abcd"), nil, "h9/web"},
		{"good value", age + entry("h2", "web", "30d"), nil, ""},
		{"recipient from the flag", entry("h2", "web", "30d"), []string{"--recipient", "age1x"}, ""},
		{"recipient from the flag and bad value", entry("h2", "web", "12abcd"), []string{"--recipient", "age1x"}, "h2/web"},
		{"no recipient", entry("h2", "web", "30d"), nil, "recipient"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			config := filepath.Join(t.TempDir(), "pki.yaml")
			if err := os.WriteFile(config, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-i", inv, "-g", "g", "pki", "issue", "--all", "--name", "web", "--config", config, "--pki-dir", dir}
			out, err := runCLI(t, append(args, tc.args...)...)
			t.Log(out)
			crts, globErr := filepath.Glob(filepath.Join(dir, "hosts", "*", "*.crt"))
			if globErr != nil {
				t.Fatal(globErr)
			}
			if tc.want == "" {
				if err != nil || len(crts) != 2 {
					t.Errorf("error = %v, certificates = %v, want 2 certificates", err, crts)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one that names %s", err, tc.want)
			}
			if len(crts) != 0 {
				t.Errorf("certificates = %v, want none", crts)
			}
		})
	}
}

// An explicit flag wins over the config, also when it is the flag default.
func TestPKIFlagsWinOverConfig(t *testing.T) {
	const root, intermediate, issue = "init", "init-intermediate", "issue"
	const defaultDir, cfg, other = "secrets/pki", "config", "other"
	for _, tc := range []struct {
		name, command, flag, value string
	}{
		{"root config", root, "", ""},
		{"root default dir", root, "pki-dir", defaultDir},
		{"root other dir", root, "pki-dir", other},
		{"root default cn", root, "cn", "NixFleet Root CA"},
		{"root other cn", root, "cn", other},
		{"root default org", root, "org", "NixFleet"},
		{"root other org", root, "org", other},
		{"intermediate config", intermediate, "", ""},
		{"intermediate default dir", intermediate, "pki-dir", defaultDir},
		{"intermediate other dir", intermediate, "pki-dir", other},
		{"intermediate default cn", intermediate, "cn", "NixFleet Intermediate CA"},
		{"intermediate other cn", intermediate, "cn", other},
		{"intermediate default org", intermediate, "org", "NixFleet"},
		{"intermediate other org", intermediate, "org", other},
		{"issue config", issue, "", ""},
		{"issue default dir", issue, "pki-dir", defaultDir},
		{"issue other dir", issue, "pki-dir", other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkiDir(t) // puts the fake age on PATH
			t.Chdir(t.TempDir())
			crt := map[string]string{root: "ca/root.crt", intermediate: "ca/intermediate.crt", issue: "hosts/h1/host.crt"}[tc.command]
			dirs := []string{defaultDir, cfg, other}
			before := map[string]string{}
			for _, dir := range dirs {
				if out, err := runCLI(t, "pki", "init", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				data, _ := os.ReadFile(filepath.Join(dir, crt))
				before[dir] = string(data)
			}
			ca := "CA: {commonName: config, organization: config}\n"
			yaml := "directory: config\nrecipients: [age1x]\nroot" + ca + "intermediate" + ca
			if err := os.WriteFile("pki.yaml", []byte(yaml), 0600); err != nil {
				t.Fatal(err)
			}

			args := []string{"pki", tc.command, "--config", "pki.yaml"}
			if tc.command == issue {
				args = append(args, "h1")
			} else {
				args = append(args, "--force")
			}
			want := map[string]string{"pki-dir": cfg, "cn": cfg, "org": cfg}
			if tc.flag != "" {
				args = append(args, "--"+tc.flag, tc.value)
				want[tc.flag] = tc.value
			}
			if out, err := runCLI(t, args...); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}

			for _, dir := range dirs {
				data, _ := os.ReadFile(filepath.Join(dir, crt))
				if got := string(data) != before[dir]; got != (dir == want["pki-dir"]) {
					t.Errorf("%s written = %v, want the certificate in %s only", dir, got, want["pki-dir"])
				}
			}
			if tc.command == issue {
				return
			}
			data, err := os.ReadFile(filepath.Join(want["pki-dir"], crt))
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(data)
			if block == nil {
				t.Fatal("no PEM block")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if got := cert.Subject.CommonName; got != want["cn"] {
				t.Errorf("CN = %q, want %q", got, want["cn"])
			}
			if got := cert.Subject.Organization; !slices.Equal(got, []string{want["org"]}) {
				t.Errorf("O = %q, want %q", got, want["org"])
			}
		})
	}
}

func TestPKIRenewUnreadableCert(t *testing.T) {
	badDER := "-----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		bad   bool
	}{
		{"garbage", map[string]string{"host.crt": "x", "host.key.age": "x"}, true},
		{"empty certificate", map[string]string{"host.crt": ""}, true},
		{"bad DER", map[string]string{"host.crt": badDER}, true},
		{"garbage and named", map[string]string{"host.crt": "x", "web.crt": "x"}, true},
		{"key only", map[string]string{"host.key.age": "x"}, true},
		{"key and named", map[string]string{"host.key.age": "x", "web.crt": "x"}, true},
		{"revoked", nil, false},
		{"named only", map[string]string{"web.crt": "x", "web.key.age": "x"}, false},
		{"old chain only", map[string]string{"host.chain.crt": "x"}, false},
	} {
		for _, days := range []string{"30", "400"} {
			t.Run(tc.name+" days "+days, func(t *testing.T) {
				dir := pkiDir(t)
				if out, err := runCLI(t, "pki", "issue", "h2", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				const hostname = `h1 "extra"`
				h1 := filepath.Join(dir, "hosts", hostname)
				if err := os.Mkdir(h1, 0700); err != nil {
					t.Fatal(err)
				}
				for name, data := range tc.files {
					if err := os.WriteFile(filepath.Join(h1, name), []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				before := fileTree(t, h1)
				args := []string{"pki", "renew", "--days", days, "--pki-dir", dir}
				if pkiRenewCmd().Flags().Lookup("recipient") != nil {
					args = append(args, "--recipient", "age1x")
				}

				out, err := runCLI(t, args...)

				if tc.bad {
					if err == nil || !strings.Contains(err.Error(), `"h1 \"extra\"": `) || strings.Contains(err.Error(), hostname) {
						t.Errorf("error = %q, want only the quoted host name", err)
					}
				} else if err != nil {
					t.Errorf("error = %v, want nil", err)
				}
				due := days == "400"
				if got := strings.Contains("\n"+out, "\nh2: "); got != due {
					t.Errorf("h2 renewal = %v, want %v:\n%s", got, due, out)
				}
				if got, want := strings.Contains(out, "No certificates need renewal"), !due && !tc.bad; got != want {
					t.Errorf("no-renewal line = %v, want %v:\n%s", got, want, out)
				}
				if !maps.Equal(before, fileTree(t, h1)) {
					t.Error("the files of h1 changed")
				}
			})
		}
	}
}

func TestPKIRenewUnreadableCertDanglingLinks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links []string
	}{
		{"certificate", []string{"host.crt"}},
		{"key", []string{"host.key.age"}},
		{"both", []string{"host.crt", "host.key.age"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			hostDir := filepath.Join(dir, "hosts", "h1")
			if err := os.MkdirAll(hostDir, 0700); err != nil {
				t.Fatal(err)
			}
			for _, link := range tc.links {
				if err := os.Symlink("absent", filepath.Join(hostDir, link)); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"pki", "renew", "--pki-dir", dir}
			if pkiRenewCmd().Flags().Lookup("recipient") != nil {
				args = append(args, "--recipient", "age1x")
			}
			out, err := runCLI(t, args...)
			if err == nil || !strings.Contains(err.Error(), `"h1": `) {
				t.Errorf("error = %v, want unreadable h1; output = %q", err, out)
			}
		})
	}
}

func TestPKIRenewUnreadableCertMultipleHosts(t *testing.T) {
	dir := pkiDir(t)
	for _, host := range []string{"h1", "h3"} {
		hostDir := filepath.Join(dir, "hosts", host)
		if err := os.MkdirAll(hostDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hostDir, "host.crt"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"pki", "renew", "--pki-dir", dir}
	if pkiRenewCmd().Flags().Lookup("recipient") != nil {
		args = append(args, "--recipient", "age1x")
	}
	_, err := runCLI(t, args...)
	if err == nil || !strings.Contains(err.Error(), `"h1": `) || !strings.Contains(err.Error(), `"h3": `) {
		t.Fatalf("error = %q, want both quoted host names", err)
	}
	if !strings.HasPrefix(err.Error(), "cannot read the certificate of 2 host(s):\n") {
		t.Fatalf("error = %q, want a count of two unreadable hosts", err)
	}
}

// A failed renewal must not hide an unreadable certificate, or the reverse.
func TestPKIRenewUnreadableCertAndFailedRenewal(t *testing.T) {
	dir := pkiDir(t)
	if out, err := runCLI(t, "pki", "issue", "h2", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	hostDir := filepath.Join(dir, "hosts", "h1")
	if err := os.MkdirAll(hostDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "host.crt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGE_TEST_FAIL", filepath.Join(t.TempDir(), "failed"))
	_, err := runCLI(t, "pki", "renew", "--days", "400", "--pki-dir", dir, "--recipient", "age1x")
	if err == nil || !strings.Contains(err.Error(), "renewal failed for 1 host(s)") || !strings.Contains(err.Error(), `"h1": `) {
		t.Fatalf("error = %v, want the failed renewal and unreadable h1", err)
	}
}

func TestPKIInstallTimerPathPolicy(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	cwd := t.TempDir()
	t.Chdir(cwd)
	fakeBin := t.TempDir()
	marker := filepath.Join(fakeBin, "called")
	if err := os.WriteFile(filepath.Join(fakeBin, "systemctl"), []byte("#!/bin/sh\ntouch \"$SYSTEMCTL_MARKER\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSTEMCTL_MARKER", marker)
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("systemctl marker must be absent: %v", err)
		}
	})
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		return runCLI(t, append([]string{"pki", "install-timer", "--dry-run", "-r", "age1x"}, args...)...)
	}
	reject := func(t *testing.T, field string, args ...string) {
		t.Helper()
		out, err := run(t, args...)
		if err == nil || !strings.Contains(err.Error(), field) ||
			strings.Contains(out, "=== DRY RUN") || strings.Contains(out, "[Unit]") || strings.Contains(out, "[Timer]") {
			t.Errorf("want %s error and no preview, got %v, %q", field, err, out)
		}
	}
	for _, field := range []string{"pki-dir", "identity", "config"} {
		t.Run(field, func(t *testing.T) {
			for _, path := range []string{"/p ki", "/a'", "/a\"", "/a\\b", "/a%n", "/a$B", "/a,b", "/a\tb", "/a\rb", "/a\nUser=nobody", "/a\x00", "/é"} {
				reject(t, field, "--"+field, path)
			}
		})
	}
	t.Run("empty required paths", func(t *testing.T) {
		reject(t, "pki-dir", "--pki-dir=")
		reject(t, "identity", "--identity=")
	})
	t.Run("repeated identities", func(t *testing.T) {
		reject(t, "identity", "--identity", "/first", "--identity", "/bad path")
		reject(t, "identity", "--identity", `"/a,b"`)
	})
	t.Run("current directory", func(t *testing.T) {
		dir := filepath.Join(cwd, "bad cwd")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		reject(t, "pki-dir")
	})
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir        string
		args, identities []string
	}{
		{name: "default", dir: filepath.Join(cwd, "secrets/pki")},
		{name: "relative", dir: filepath.Join(cwd, "pki"), args: []string{"--pki-dir", "./pki", "--identity", "first", "--identity", "/second"}, identities: []string{filepath.Join(cwd, "first"), "/second"}},
		{name: "punctuation", dir: "/srv/pki-1.0+test@a=b:c", args: []string{"--pki-dir", "/srv/pki-1.0+test@a=b:c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := run(t, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			wantExec := executable + " pki renew --pki-dir " + tc.dir
			for _, id := range tc.identities {
				wantExec += " --identity " + id
			}
			wantExec += " --recipient age1x"
			var execLines, writeLines []string
			for _, line := range strings.Split(out, "\n") {
				if value, ok := strings.CutPrefix(line, "ExecStart="); ok {
					execLines = append(execLines, value)
				}
				if value, ok := strings.CutPrefix(line, "ReadWritePaths="); ok {
					writeLines = append(writeLines, value)
				}
			}
			if !slices.Equal(execLines, []string{wantExec}) || !slices.Equal(writeLines, []string{tc.dir}) {
				t.Fatalf("ExecStart %q, want %q; ReadWritePaths %q, want %q", execLines, wantExec, writeLines, tc.dir)
			}
			words := strings.Split(execLines[0], " ")
			if words[0] != executable || words[1] != "pki" || words[2] != "renew" {
				t.Fatalf("unexpected command: %q", words)
			}
			renew := pkiRenewCmd()
			if err := renew.ParseFlags(words[3:]); err != nil {
				t.Fatal(err)
			}
			dir, err := renew.Flags().GetString("pki-dir")
			if err != nil || dir != tc.dir {
				t.Errorf("renew pki-dir = %q, %v; want %q", dir, err, tc.dir)
			}
			ids, err := renew.Flags().GetStringSlice("identity")
			if err != nil || !slices.Equal(ids, tc.identities) || renew.Flags().NArg() != 0 {
				t.Errorf("renew identity = %q, %v; want %q and no hosts, got %q", ids, err, tc.identities, renew.Flags().Args())
			}
		})
	}
}

func TestPKIChainCollision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup [][]string
		write []string
	}{
		{"renew", [][]string{{"issue", "h1"}, {"issue", "h1", "--name", "host.chain"}, {"issue", "h1", "--name", "host.chain"}}, []string{"renew", "h1", "--force", "--recipient", "age1x"}},
		{"default issue", [][]string{{"issue", "h1", "--name", "host.chain"}, {"init-intermediate", "--recipient", "age1x"}}, []string{"issue", "h1"}},
		{"named issue without chain", [][]string{{"issue", "h1", "--name", "web.chain"}}, []string{"issue", "h1", "--name", "web"}},
		{"replace chain", [][]string{{"issue", "h1", "--name", "web.chain"}, {"init-intermediate", "--recipient", "age1x"}}, []string{"issue", "h1", "--name", "web"}},
		{"replace with named leaf", [][]string{{"init-intermediate", "--recipient", "age1x"}, {"issue", "h1"}}, []string{"issue", "h1", "--name", "host.chain"}},
		{"replace with mixed-case named leaf", [][]string{{"init-intermediate", "--recipient", "age1x"}, {"issue", "h1"}}, []string{"issue", "h1", "--name", "host.CHAIN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			config := pkiConfig(t, "")
			run := func(args []string) (string, error) {
				if args[0] == "issue" {
					args = append(args, "--config", config)
				}
				return runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...)
			}
			for _, args := range tc.setup {
				if out, err := run(args); err != nil {
					t.Fatalf("setup: %v\n%s", err, out)
				}
			}
			if tc.name == "replace with mixed-case named leaf" {
				hostDir := filepath.Join(dir, "hosts", "h1")
				if err := os.Rename(filepath.Join(hostDir, "host.chain.crt"), filepath.Join(hostDir, "host.CHAIN.crt")); err != nil {
					t.Fatal(err)
				}
			}
			before := fileTree(t, dir)
			out, err := run(tc.write)
			if err == nil || !strings.Contains(out+err.Error(), "certificate chain conflict") {
				t.Errorf("expected chain conflict: %v\n%s", err, out)
			}
			if !maps.Equal(fileTree(t, dir), before) {
				t.Error("PKI files changed after conflict")
			}
		})
	}
}

func TestPKIStatusSANs(t *testing.T) {
	for _, tc := range []struct {
		name string
		sans []string
		want string
	}{
		{"newline", []string{"x\nh2 forged"}, `h1, "x\nh2 forged"`},
		{"escape", []string{"x\x1b[2Kb"}, `h1, "x\x1b[2Kb"`},
		{"delete", []string{"x\x7fy"}, `h1, "x\x7fy"`},
		{"escaped limit", []string{"x\n12345678901234567"}, `h1, "x\n12345678901234...`},
		{"printable", []string{"web.test", "192.0.2.1"}, "h1, web.test, 192.0.2.1"},
		{"exact limit", []string{"123456789012345678901"}, "h1, 123456789012345678901"},
		{"over limit", []string{"1234567890123456789012"}, "h1, 123456789012345678..."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			store := pki.NewStore(dir, []string{"age1x"}, nil)
			ca, err := store.LoadCA(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			cert, err := ca.IssueCert(&pki.CertRequest{
				Hostname: "h1",
				SANs:     tc.sans,
				Validity: 24 * time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SaveHostCert(cert); err != nil {
				t.Fatal(err)
			}
			out, err := runCLI(t, "pki", "status", "--pki-dir", dir)
			if err != nil {
				t.Fatal(err)
			}
			_, rows, _ := strings.Cut(out, "\n"+strings.Repeat("-", 90)+"\n")
			if strings.Count(rows, "\n") != 1 || !strings.HasPrefix(rows, "h1 ") || strings.Contains(out, "ERROR") ||
				strings.Contains(out, "\nh2 forged") || strings.ContainsAny(out, "\x1b\x7f") ||
				!strings.HasSuffix(rows, " "+tc.want+"\n") {
				t.Errorf("status = %q, want one h1 row with SAN column %q", out, tc.want)
			}
		})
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
  if [ -n "$AGE_TEST_FAIL" ] && [ ! -e "$AGE_TEST_FAIL" ]; then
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

func TestPKIPublicCAOutputs(t *testing.T) {
	dir := pkiDir(t)
	run := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	run(t, "issue", "h1", "--config", pkiConfig(t, ""))
	path := filepath.Join(dir, "ca", "root.crt")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	extra := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")})
	if err := os.WriteFile(path, append(bytes.Clone(want), extra...), 0644); err != nil {
		t.Fatal(err)
	}
	t.Run("export", func(t *testing.T) {
		if run(t, "export") != string(want) {
			t.Fatal("CA export differs from the expected certificate")
		}
	})
	t.Run("trust", func(t *testing.T) {
		if runtime.GOOS == "linux" {
			_, debianErr := os.Stat("/usr/local/share/ca-certificates")
			_, rhelErr := os.Stat("/etc/pki/ca-trust/source/anchors")
			if debianErr != nil && rhelErr != nil {
				t.Skip("No supported Linux trust store")
			}
		} else if runtime.GOOS != "darwin" {
			t.Skip("No supported trust store")
		}
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(`#!/bin/sh
case "$1" in
  cp) cp "$2" "$CA_CAPTURE" ;;
  security) for last; do :; done; cp "$last" "$CA_CAPTURE" ;;
  update-ca-certificates|update-ca-trust) exit 0 ;;
  *) exit 1 ;;
esac
`), 0700); err != nil {
			t.Fatal(err)
		}
		capture := filepath.Join(bin, "ca.crt")
		t.Setenv("CA_CAPTURE", capture)
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		run(t, "trust")
		got, err := os.ReadFile(capture)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("Trust command received a different CA certificate bundle")
		}
	})
	t.Run("secret", func(t *testing.T) {
		out := run(t, "certmanager", "export", "--hostname", "h1")
		var secret struct {
			Data map[string][]byte `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &secret); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(secret.Data["ca.crt"], want) {
			t.Fatal("Secret CA data differs from the expected certificate")
		}
	})
}

func TestPKIIssueRefusesUnsignedIntermediate(t *testing.T) {
	dir := pkiDir(t)
	other := pkiDir(t)
	if out, err := runCLI(t, "pki", "init-intermediate", "--recipient", "age1x", "--pki-dir", other); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range []string{"intermediate.crt", "intermediate.key.age"} {
		data, err := os.ReadFile(filepath.Join(other, "ca", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca", name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := fileTree(t, dir)
	out, err := runCLI(t, "pki", "issue", "h1", "--config", pkiConfig(t, ""), "--pki-dir", dir)
	if err == nil || !strings.Contains(err.Error(), "the root CA did not sign the intermediate CA") {
		t.Fatalf("expected an issuer error, got %v\n%s", err, out)
	}
	if !reflect.DeepEqual(before, fileTree(t, dir)) {
		t.Fatal("PKI files changed")
	}
}

func TestPKIRenewOldChain(t *testing.T) {
	testPKIRenewChain(t, false)
}

func TestPKIDeploySendsChain(t *testing.T) {
	var mu sync.Mutex
	var uploads [][]byte
	var caUploads [][]byte
	path := os.Getenv("PATH")
	inventory, _ := fakeHostWithInput(t, func(command string, data []byte) {
		if strings.Contains(command, "/etc/nixfleet/pki/ca.crt") {
			mu.Lock()
			caUploads = append(caUploads, data)
			mu.Unlock()
		}
		if strings.Contains(command, "/etc/nixfleet/pki/host.crt") {
			mu.Lock()
			uploads = append(uploads, data)
			mu.Unlock()
		}
	}, nil)
	t.Setenv("PATH", path)
	dir := pkiDir(t)
	config := pkiConfig(t, "")
	for _, args := range [][]string{
		{"init-intermediate", "--recipient", "age1x"},
		{"issue", "h1", "--config", config},
	} {
		if out, err := runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	hostDir := filepath.Join(dir, "hosts", "h1")
	caPath := filepath.Join(dir, "ca", "root.crt")
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := os.ReadFile(filepath.Join(dir, "ca", "root.key.age"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	block.Headers = map[string]string{"X-Test": "omit this header"}
	if err := os.WriteFile(caPath, append(pem.EncodeToMemory(block), caKey...), 0600); err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(hostDir, "host.chain.crt")
	want, err := os.ReadFile(chainPath)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "deploy", "-i", inventory, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	key, err := os.ReadFile(filepath.Join(hostDir, "host.key.age"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chainPath, append(bytes.Clone(want), key...), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "deploy", "-i", inventory, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	leafPath := filepath.Join(hostDir, "host.crt")
	leaf, err := os.ReadFile(leafPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf = bytes.ReplaceAll(leaf, []byte("CERTIFICATE"), []byte("OTHER"))
	if err := os.WriteFile(leafPath, leaf, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "deploy", "-i", inventory, "--pki-dir", dir); err == nil || !strings.Contains(out, "CERTIFICATE") {
		t.Fatal("deployment must reject the host certificate label")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(caUploads) != 3 {
		t.Fatalf("got %d ca.crt uploads, want three", len(caUploads))
	}
	for _, got := range caUploads {
		if !bytes.Equal(got, caPEM) {
			t.Fatal("ca.crt upload must contain only the CA certificate")
		}
	}
	if len(uploads) != 2 {
		t.Fatalf("got %d host.crt uploads, want two", len(uploads))
	}
	for i, got := range uploads {
		if !bytes.Equal(got, want) {
			t.Fatalf("host.crt upload %d has %d bytes, want the %d-byte chain", i+1, len(got), len(want))
		}
	}
}

func TestPKIRenewOfflineRoot(t *testing.T) {
	testPKIRenewChain(t, true)
}

func testPKIRenewChain(t *testing.T, offline bool) {
	t.Helper()
	dir := pkiDir(t)
	config := pkiConfig(t, "")
	host := filepath.Join(dir, "hosts", "h1")
	var old []byte
	for _, args := range [][]string{
		{"init-intermediate", "--recipient", "age1x"},
		{"issue", "h1", "--config", config},
		{"renew", "h1", "--force", "--recipient", "age1x"},
	} {
		if out, err := runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if args[0] == "issue" {
			var err error
			old, err = os.ReadFile(filepath.Join(host, "host.crt"))
			if err != nil {
				t.Fatal(err)
			}
			if offline {
				if err := os.Remove(filepath.Join(dir, "ca", "root.key.age")); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	leaf, err := os.ReadFile(filepath.Join(host, "host.crt"))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := os.ReadFile(filepath.Join(host, "host.chain.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(leaf, old) || !bytes.HasPrefix(chain, leaf) {
		t.Fatal("chain must start with the new certificate")
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(host, "host.crt"), filepath.Join(host, "host.key.age")); err != nil {
		t.Fatal(err)
	}
}

// startServe runs pki certmanager serve on a free loopback port. The channel
// gets the command error. A cleanup stops and joins the server.
func startServe(t *testing.T, dir string) (string, <-chan error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := rootCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"pki", "certmanager", "serve", "--pki-dir", dir, "--listen", addr,
		"--allow-dns", "*.example.com", "--allow-ip", "10.1.0.0/16"})
	ctx, cancel := context.WithCancel(context.Background())
	done, exited := make(chan error, 1), make(chan struct{})
	go func() {
		done <- cmd.ExecuteContext(ctx)
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			t.Error("the server did not stop")
		}
	})
	return "http://" + addr, done
}

// signOnServe waits for /health, then sends one CSR for name to /sign.
func signOnServe(t *testing.T, url string, done <-chan error, name string) (int, []byte, *x509.CertificateRequest) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("serve stopped: %v", err)
		default:
		}
		resp, err := client.Get(url + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("health status = %d", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: name},
		DNSNames:    []string{name},
		IPAddresses: []net.IP{net.ParseIP("10.1.2.3")},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	var req pki.CertManagerSignRequest
	req.Spec.SignerName = pki.DefaultSignerName
	req.Spec.Request = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post(url+"/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got pki.CertManagerSignResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	chain, err := base64.StdEncoding.DecodeString(got.Status.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, chain, csr
}

func TestPKIServeIssuer(t *testing.T) {
	ca := func(dir, name string) string { return filepath.Join(dir, "ca", name) }
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		must(t, err)
		return data
	}
	addIntermediate := func(t *testing.T, dir string) {
		t.Helper()
		out, err := runCLI(t, "pki", "init-intermediate", "--recipient", "age1x", "--pki-dir", dir)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	parse := func(t *testing.T, data []byte) []*x509.Certificate {
		t.Helper()
		var certs []*x509.Certificate
		for len(data) > 0 {
			block, rest := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" {
				t.Fatalf("response holds data that is not a certificate: %q", data)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			must(t, err)
			certs, data = append(certs, cert), rest
		}
		return certs
	}

	for _, tc := range []struct {
		name                         string
		intermediate, offline, extra bool
	}{
		{name: "root only"},
		{name: "intermediate", intermediate: true},
		{name: "offline root", intermediate: true, offline: true},
		{name: "extra data in intermediate.crt", intermediate: true, offline: true, extra: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if tc.intermediate {
				addIntermediate(t, dir)
			}
			if tc.offline {
				must(t, os.Remove(ca(dir, "root.key.age")))
			}
			var want []*x509.Certificate
			if tc.intermediate {
				want = parse(t, read(t, ca(dir, "intermediate.crt")))
			}
			if tc.extra {
				path := ca(dir, "intermediate.crt")
				data := append(read(t, path), "-----BEGIN OTHER-----\nenp6\n-----END OTHER-----\ntrailing\n"...)
				must(t, os.WriteFile(path, data, 0600))
			}
			url, done := startServe(t, dir)
			code, chain, csr := signOnServe(t, url, done, "host.example.com")
			if code != http.StatusOK {
				t.Fatalf("status = %d", code)
			}
			certs := parse(t, chain)
			if len(certs) != 1+len(want) {
				t.Fatalf("got %d certificates, want %d", len(certs), 1+len(want))
			}
			leaf := certs[0]
			roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(parse(t, read(t, ca(dir, "root.crt")))[0])
			if tc.intermediate {
				if !certs[1].Equal(want[0]) {
					t.Error("the second certificate is not the intermediate")
				}
				intermediates.AddCert(certs[1])
				if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots}); err == nil {
					t.Error("the leaf verifies without the intermediate")
				}
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "host.example.com", Roots: roots, Intermediates: intermediates}); err != nil {
				t.Error(err)
			}
			if !reflect.DeepEqual(leaf.PublicKey, csr.PublicKey) || leaf.Subject.CommonName != "host.example.com" ||
				!slices.Equal(leaf.DNSNames, []string{"host.example.com"}) ||
				len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("10.1.2.3")) {
				t.Errorf("the leaf does not match the CSR: %v %v %v", leaf.Subject, leaf.DNSNames, leaf.IPAddresses)
			}
			if leaf.IsCA || !leaf.BasicConstraintsValid ||
				leaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment ||
				!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) {
				t.Errorf("leaf constraints: CA %v, usage %v %v", leaf.IsCA, leaf.KeyUsage, leaf.ExtKeyUsage)
			}
			code, chain, _ = signOnServe(t, url, done, "evil.invalid")
			if code != http.StatusForbidden || len(chain) != 0 {
				t.Errorf("unauthorized name: status = %d, %d bytes", code, len(chain))
			}
		})
	}

	garbage := func(name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { must(t, os.WriteFile(ca(dir, name), []byte("garbage"), 0600)) }
	}
	remove := func(name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { must(t, os.Remove(ca(dir, name))) }
	}
	for _, tc := range []struct {
		name, want   string
		intermediate bool
		damage       func(*testing.T, string)
	}{
		{"no issuer key", "loading CA", false, remove("root.key.age")},
		{"no intermediate key", "loading intermediate CA", true, remove("intermediate.key.age")},
		{"no intermediate certificate", "loading intermediate CA", true, remove("intermediate.crt")},
		{"bad intermediate key", "loading intermediate CA", true, garbage("intermediate.key.age")},
		{"bad intermediate certificate", "loading intermediate CA", true, garbage("intermediate.crt")},
		{"intermediate of another root", "did not sign", true, func(t *testing.T, dir string) {
			other := pkiDir(t)
			addIntermediate(t, other)
			for _, name := range []string{"intermediate.crt", "intermediate.key.age"} {
				must(t, os.WriteFile(ca(dir, name), read(t, ca(other, name)), 0600))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if tc.intermediate {
				addIntermediate(t, dir)
			}
			tc.damage(t, dir)
			_, done := startServe(t, dir)
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error = %v, want one that has %q", err, tc.want)
				}
			case <-time.After(3 * time.Second):
				t.Error("the server started")
			}
		})
	}
}

// issueWithConfig runs pki issue h1 with a config and a new CA.
func issueWithConfig(t *testing.T, yaml string, args ...string) (string, error) {
	t.Helper()
	dir := pkiDir(t)
	config := pkiConfig(t, yaml)
	out, err := runCLI(t, append([]string{"pki", "issue", "h1", "--config", config, "--pki-dir", dir}, args...)...)
	t.Log(out)
	return filepath.Join(dir, "hosts", "h1"), err
}

func pkiConfig(t *testing.T, yaml string) string {
	t.Helper()
	config := filepath.Join(t.TempDir(), "pki.yaml")
	if err := os.WriteFile(config, []byte("recipients: [age1x]\n"+yaml), 0600); err != nil {
		t.Fatal(err)
	}
	return config
}

// checkCert checks the lifetime of a certificate and returns its SANs.
func checkCert(t *testing.T, crt string, days int) []string {
	t.Helper()
	data, err := os.ReadFile(crt)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pki.ParseCertInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.NotAfter.Sub(info.NotBefore), time.Duration(days)*24*time.Hour; got != want {
		t.Errorf("lifetime = %v, want %d days", got, days)
	}
	return info.SANs
}

func TestPKIIssueRefusesBadConfigValidity(t *testing.T) {
	const web = "hosts:\n  h1:\n    sans: [h1.example.com]\n    certificates:\n      web:\n        validity: "
	const host = "hosts:\n  h1:\n    certificates:\n      host:\n        validity: "
	const defaults = "hosts:\n  h1: {}\ndefaults:\n  validity: "

	for _, tc := range []struct {
		name, yaml, crt, field string
		args                   []string
	}{
		{"web", web + "12abcd\n", "web.crt", "h1/web", []string{"--name", "web"}},
		{"host", host + "12abcd\n", "host.crt", "h1/host", nil},
		{"host with flag", host + "12abcd\n", "host.crt", "h1/host", []string{"--validity", "30d"}},
		{"defaults", defaults + "12abcd\n", "host.crt", "default certificate validity", nil},
		{"defaults with flag", defaults + "12abcd\n", "host.crt", "default certificate validity", []string{"--validity", "30d"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := issueWithConfig(t, tc.yaml, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "12abcd") {
				t.Errorf("error = %v, want one that names %s and 12abcd", err, tc.field)
			}
			crt := filepath.Join(dir, tc.crt)
			if _, err := os.Stat(crt); !os.IsNotExist(err) {
				t.Errorf("stat %s = %v, want no certificate", crt, err)
			}
		})
	}

	t.Run("good", func(t *testing.T) {
		dir, err := issueWithConfig(t, web+"30d\n", "--name", "web")
		if err != nil {
			t.Fatal(err)
		}
		if sans := checkCert(t, filepath.Join(dir, "web.crt"), 30); !slices.Contains(sans, "h1.example.com") {
			t.Errorf("SANs = %v, want h1.example.com", sans)
		}
	})
}

func TestPKIIssueValidityFlagOverridesConfig(t *testing.T) {
	const defaults = "defaults:\n  validity: 90d\n"
	const web = "hosts:\n  h1:\n    certificates:\n      web:\n        validity: 60d\n"
	const host = "hosts:\n  h1:\n    certificates:\n      host:\n        validity: 45d\n"
	for _, tc := range []struct {
		name, yaml, crt string
		args            []string
		days            int
	}{
		{"defaults", defaults, "host.crt", []string{"--validity", "30d"}, 30},
		{"flag default", defaults, "host.crt", []string{"--validity", "365d"}, 365},
		{"web block", web, "web.crt", []string{"--name", "web", "--validity", "30d"}, 30},
		{"host block", host, "host.crt", []string{"--validity", "30d"}, 30},
		{"empty flag", defaults, "host.crt", []string{"--validity", ""}, 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := issueWithConfig(t, tc.yaml, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			checkCert(t, filepath.Join(dir, tc.crt), tc.days)
		})
	}

	t.Run("bad flag", func(t *testing.T) {
		dir, err := issueWithConfig(t, defaults, "--validity", "12abcd")
		if err == nil || !strings.Contains(err.Error(), "12abcd") {
			t.Errorf("error = %v, want one that names 12abcd", err)
		}
		crt := filepath.Join(dir, "host.crt")
		if _, err := os.Stat(crt); !os.IsNotExist(err) {
			t.Errorf("stat %s = %v, want no certificate", crt, err)
		}
	})
}

func TestPKIIssueReadsHostBlock(t *testing.T) {
	const yaml = `hosts:
  h1:
    sans: [h1.example.com]
    certificates:
      host:
        validity: 45d
        sans: [a.example.com, 192.0.2.1]
`
	for _, tc := range []struct {
		name, crt string
		args      []string
		days      int
		block     bool
	}{
		{"no name", "host.crt", nil, 45, true},
		{"name host", "host.crt", []string{"--name", "host"}, 45, true},
		{"name web", "web.crt", []string{"--name", "web"}, 90, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := issueWithConfig(t, yaml, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			sans := checkCert(t, filepath.Join(dir, tc.crt), tc.days)
			if !slices.Contains(sans, "h1.example.com") {
				t.Errorf("SANs = %v, want h1.example.com", sans)
			}
			for _, san := range []string{"a.example.com", "192.0.2.1"} {
				if slices.Contains(sans, san) != tc.block {
					t.Errorf("SANs = %v, want %s present = %v", sans, san, tc.block)
				}
			}
		})
	}
}

func TestPKIIssueConfigPrecedence(t *testing.T) {
	const web = "hosts:\n  h1:\n    certificates:\n      web:\n        validity: 60d\n"
	for _, tc := range []struct {
		name, yaml, crt string
		args            []string
		days            int
	}{
		{"block", "defaults:\n  validity: 120d\n" + web, "web.crt", []string{"--name", "web"}, 60},
		{"defaults", "defaults:\n  validity: 120d\n", "host.crt", nil, 120},
		{"built in", "", "host.crt", nil, 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := issueWithConfig(t, tc.yaml, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			checkCert(t, filepath.Join(dir, tc.crt), tc.days)
		})
	}

	t.Run("no config", func(t *testing.T) {
		dir := pkiDir(t)
		if out, err := runCLI(t, "pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		checkCert(t, filepath.Join(dir, "hosts", "h1", "host.crt"), 365)
	})
}

func TestPKIIssueAllBadConfigIssuesNothing(t *testing.T) {
	inv := filepath.Join(t.TempDir(), "inventory.yaml")
	data := "hosts:\n  h1: {addr: 127.0.0.1, base: ubuntu}\n  h2: {addr: 127.0.0.1, base: ubuntu}\ngroups:\n  g: {hosts: [h1, h2]}\n"
	if err := os.WriteFile(inv, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	issueAll := func(t *testing.T, validity string) (string, error) {
		t.Helper()
		dir := pkiDir(t)
		config := pkiConfig(t, "hosts:\n  h2:\n    certificates:\n      host:\n        validity: "+validity+"\n")
		out, err := runCLI(t, "-i", inv, "-g", "g", "pki", "issue", "--all", "--config", config, "--pki-dir", dir)
		t.Log(out)
		return filepath.Join(dir, "hosts"), err
	}

	t.Run("bad", func(t *testing.T) {
		hosts, err := issueAll(t, "12abcd")
		if err == nil || !strings.Contains(err.Error(), "h2") {
			t.Errorf("error = %v, want one that names h2", err)
		}
		crts, globErr := filepath.Glob(filepath.Join(hosts, "*", "*.crt"))
		if globErr != nil || len(crts) != 0 {
			t.Errorf("certificates = %v, %v, want none", crts, globErr)
		}
	})

	t.Run("good", func(t *testing.T) {
		hosts, err := issueAll(t, "45d")
		if err != nil {
			t.Fatal(err)
		}
		checkCert(t, filepath.Join(hosts, "h1", "host.crt"), 90)
		checkCert(t, filepath.Join(hosts, "h2", "host.crt"), 45)
	})
}

func TestPKIIssueNullConfigBlocks(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, crt string
		args            []string
	}{
		{"host block", "hosts:\n  h1:\n    certificates: {host: }\n", "host.crt", nil},
		{"web block", "hosts:\n  h1:\n    certificates: {web: }\n", "web.crt", []string{"--name", "web"}},
		{"host entry", "hosts: {h1: }\n", "host.crt", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := issueWithConfig(t, tc.yaml, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			checkCert(t, filepath.Join(dir, tc.crt), 90)
		})
	}
}

// Without --allow-dns the command cannot listen, so this test cannot hang.
func TestPKIServeRefusesZeroMaxValidity(t *testing.T) {
	_, err := runCLI(t, "pki", "certmanager", "serve", "--pki-dir", pkiDir(t), "--max-validity", "0d")
	if err == nil || !strings.Contains(err.Error(), "invalid --max-validity") {
		t.Errorf("error = %v, want invalid --max-validity", err)
	}
}

// An explicit --validity wins over the config, also when it is the flag default.
func TestPKIInitValidityFlagWinsOverConfig(t *testing.T) {
	const year = 365 * 24 * time.Hour
	const root, intermediate = "init", "init-intermediate"
	for _, tc := range []struct {
		name, command, config string
		args                  []string
		want                  time.Duration
	}{
		{"root default flag", root, "2y", []string{"--validity", "10y"}, 10 * year},
		{"root other flag", root, "2y", []string{"--validity", "3y"}, 3 * year},
		{"root config", root, "2y", nil, 2 * year},
		{"root no config value", root, "", nil, 10 * year},
		{"intermediate default flag", intermediate, "2y", []string{"--validity", "5y"}, 5 * year},
		{"intermediate other flag", intermediate, "2y", []string{"--validity", "3y"}, 3 * year},
		{"intermediate config", intermediate, "2y", nil, 2 * year},
		{"intermediate no config value", intermediate, "", nil, 5 * year},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The root here lasts 10 years, so it does not shorten the intermediate.
			dir := pkiDir(t)
			key, crt := "rootCA", "root.crt"
			if tc.command == intermediate {
				key, crt = "intermediateCA", "intermediate.crt"
			}
			config := filepath.Join(t.TempDir(), "pki.yaml")
			yaml := "recipients: [age1x]\n" + key + ":\n  validity: \"" + tc.config + "\"\n"
			if err := os.WriteFile(config, []byte(yaml), 0600); err != nil {
				t.Fatal(err)
			}
			args := append([]string{"pki", tc.command, "--force", "--config", config, "--pki-dir", dir}, tc.args...)
			if out, err := runCLI(t, args...); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			data, err := os.ReadFile(filepath.Join(dir, "ca", crt))
			if err != nil {
				t.Fatal(err)
			}
			info, err := pki.ParseCertInfo(data)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.NotAfter.Sub(info.NotBefore); got != tc.want {
				t.Errorf("lifetime = %v, want %v", got, tc.want)
			}
		})
	}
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

func TestPKIRenewValidityFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want time.Duration
	}{
		{nil, 0},
		{[]string{"--validity", "240h"}, 240 * time.Hour},
		{[]string{"--validity", "8760h"}, 8760 * time.Hour},
	} {
		cmd := pkiRenewCmd()
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatal(err)
		}
		if got, err := cmd.Flags().GetDuration("validity"); err != nil || got != tc.want {
			t.Errorf("%v: validity = %v, %v, want %v", tc.args, got, err, tc.want)
		}
	}
}

func TestPKIRenewLifetime(t *testing.T) {
	dir := pkiDir(t)
	config := pkiConfig(t, "hosts:\n  h1: {}\n  h2: {}\n")
	for _, args := range [][]string{
		{"h1", "--validity", "45d"},
		{"h2", "--validity", "90d"},
	} {
		if out, err := runCLI(t, append([]string{"pki", "issue", "--pki-dir", dir, "--config", config}, args...)...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}

	h1 := filepath.Join(dir, "hosts", "h1", "host.crt")
	h2 := filepath.Join(dir, "hosts", "h2", "host.crt")
	args := []string{"pki", "renew", "--pki-dir", dir, "--force", "h1", "h2", "--recipient", "age1x"}
	out, err := runCLI(t, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, host := range []string{"h1", "h2"} {
		if !strings.Contains(out, host+": renewed (") {
			t.Errorf("expected renewal for %s:\n%s", host, out)
		}
	}
	checkCert(t, h1, 45)
	checkCert(t, h2, 90)

	if out, err := runCLI(t, append(args, "--validity", "240h")...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	checkCert(t, h1, 10)
	checkCert(t, h2, 10)
}

func TestPKIRenewBatch(t *testing.T) {
	dir := pkiDir(t)
	config := filepath.Join(t.TempDir(), "pki.yaml")
	if err := os.WriteFile(config, []byte("recipients: [age1x]\nhosts:\n  h1: {}\n  h2: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "pki", "issue", "h1", "--config", config, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	certPath := filepath.Join(dir, "hosts", "h1", "host.crt")
	readCert := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	old := readCert(certPath)
	args := []string{"pki", "renew", "--pki-dir", dir, "-r", "age1x"}
	if _, err := runCLI(t, append(slices.Clone(args), "missing", "h1")...); err == nil || !strings.Contains(err.Error(), "1 host(s)") {
		t.Fatalf("expected one host failure, got %v", err)
	}
	if readCert(certPath) != old {
		t.Fatal("renew changed a host outside the renewal window")
	}
	if _, err := runCLI(t, append(slices.Clone(args), "--days", "400", "missing", "h1")...); err == nil || !strings.Contains(err.Error(), "1 host(s)") {
		t.Fatalf("expected one host failure, got %v", err)
	}
	if readCert(certPath) == old {
		t.Fatal("renew did not continue to the next host")
	}
	old = readCert(certPath)
	if out, err := runCLI(t, append(slices.Clone(args), "--days", "400")...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if readCert(certPath) == old {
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
	if out, err := runCLI(t, "pki", "issue", "h2", "--config", config, "--pki-dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	secondCert := filepath.Join(dir, "hosts", "h2", "host.crt")
	secondBefore := readCert(secondCert)
	before := snapshot()
	marker := filepath.Join(t.TempDir(), "partial-write")
	t.Setenv("AGE_TEST_FAIL", marker)
	for _, args := range [][]string{
		{"--force", "h1"},
		{"--force", "-r", "age1x", "h1", "h2"},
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
	if readCert(secondCert) == secondBefore {
		t.Fatal("renew did not continue after the first host failed to encrypt its key")
	}
}

func TestPKIInstallTimerRecipients(t *testing.T) {
	t.Cleanup(func() { rootCmd() })
	base := []string{"pki", "install-timer", "--dry-run"}
	for _, args := range [][]string{
		nil, {"-r", ""}, {"-r", "age1x\nUser=root"}, {"-r", "age1%h"},
		{"-r", "age1$x"}, {"-r", "age1x age1y"}, {"-r", "AGE-SECRET-KEY-1EXAMPLE"},
		{"-r", "age1"}, {"-r", "age1X"}, {"-r", "age1x", "-r", "age1%h"},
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

// The command passes --validity to the renewal. A negative value shows that,
// because the renewal refuses it before it saves a file.
func TestPKIRenewPassesValidity(t *testing.T) {
	args := []string{"pki", "renew", "h1", "--force", "--validity=-1h", "--pki-dir", pkiDir(t)}
	// A --recipient flag is mandatory where it exists.
	if pkiRenewCmd().Flags().Lookup("recipient") != nil {
		args = append(args, "--recipient", "age1x")
	}
	// The error of the command is not checked: the output names the cause.
	out, _ := runCLI(t, args...)
	if want := "certificate lifetime -1h0m0s is not positive"; !strings.Contains(out, want) {
		t.Errorf("output = %q, want %q", out, want)
	}
}

// nestedPKI makes a CA three levels below a new root, so that a path escape
// stays in the root.
func nestedPKI(t *testing.T) (root, dir string) {
	t.Helper()
	pkiDir(t) // Puts the fake age on PATH.
	root = t.TempDir()
	dir = filepath.Join(root, "a", "b", "pki")
	if out, err := runCLI(t, "pki", "init", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return root, dir
}

func fileTree(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			got[path] = ""
			return err
		}
		data, err := os.ReadFile(path)
		got[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPKIIssuePathNames(t *testing.T) {
	issue := func(dir string, args ...string) []string {
		return append([]string{"pki", "issue", "--pki-dir", dir, "--recipient", "age1x"}, args...)
	}
	inventory := func(t *testing.T, names ...string) string {
		t.Helper()
		yaml := "hosts:\n"
		for _, name := range names {
			yaml += "  '" + name + "':\n    addr: 127.0.0.1\n    base: ubuntu\n"
		}
		yaml += "groups:\n  g:\n    hosts: ['" + strings.Join(names, "', '") + "']\n"
		path := filepath.Join(t.TempDir(), "inventory.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	for _, tc := range []struct {
		field string
		args  []string
		all   []string
	}{
		{field: "certificate name", args: []string{"h1", "--name", "../x"}},
		{field: "certificate name", args: []string{"h1", "--name", ".."}},
		{field: "host name", args: []string{""}},
		{field: "host name", args: []string{".."}},
		{field: "host name", args: []string{"../x"}},
		{field: "host name", args: []string{"--all"}, all: []string{"h1", "../x"}},
		{field: "certificate name", args: []string{"--all", "--name", "a/b"}, all: []string{"h1"}},
	} {
		t.Run(strings.Join(append(tc.args, tc.all...), " "), func(t *testing.T) {
			root, dir := nestedPKI(t)
			args := issue(dir, tc.args...)
			if tc.all != nil {
				args = append(args, "-i", inventory(t, tc.all...), "-g", "g")
			}
			before := fileTree(t, root)
			out, err := runCLI(t, args...)
			if err == nil || !strings.Contains(err.Error(), "invalid "+tc.field) {
				t.Errorf("error = %v, want invalid %s\n%s", err, tc.field, out)
			}
			if after := fileTree(t, root); !maps.Equal(before, after) {
				t.Errorf("files changed: %v", slices.Sorted(maps.Keys(after)))
			}
		})
	}

	t.Run("good", func(t *testing.T) {
		_, dir := nestedPKI(t)
		for _, args := range [][]string{
			{"h1"},
			{"h2", "--name="},
			{"h3", "--name", "web"},
			{"--all", "-i", inventory(t, "h4", "h5"), "-g", "g"},
		} {
			if out, err := runCLI(t, issue(dir, args...)...); err != nil {
				t.Fatalf("%v: %v\n%s", args, err, out)
			}
		}
		for _, file := range []string{"h1/host", "h2/host", "h3/web", "h4/host", "h5/host"} {
			for _, suffix := range []string{".crt", ".key.age"} {
				if _, err := os.Stat(filepath.Join(dir, "hosts", file+suffix)); err != nil {
					t.Error(err)
				}
			}
		}
	})
}

func TestPKIRenewWarnsAboutInvalidDirectory(t *testing.T) {
	dir := pkiDir(t)
	if out, err := runCLI(t, "pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	legacy := filepath.Join(dir, "hosts", `a\b`)
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "hosts", "h1", "host.crt"))
	if err != nil {
		t.Fatal(err)
	}
	legacyCert := filepath.Join(legacy, "host.crt")
	if err := os.WriteFile(legacyCert, cert, 0600); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	writer := log.Writer()
	t.Cleanup(func() { log.SetOutput(writer) })
	log.SetOutput(&warnings)
	out, err := runCLI(t, "pki", "renew", "--force", "--days", "0", "--pki-dir", dir, "-r", "age1x")
	if err != nil || !strings.Contains(out, "No certificates need renewal") {
		t.Fatalf("renew = %q, %v", out, err)
	}
	if !strings.Contains(warnings.String(), `invalid host name "a\\b"`) {
		t.Errorf("warning = %q, want the invalid host name", warnings.String())
	}
	if got, err := os.ReadFile(legacyCert); err != nil || !bytes.Equal(got, cert) {
		t.Fatalf("legacy certificate changed: %v", err)
	}
}

func TestPKIOutputQuotesDirectoryNames(t *testing.T) {
	const raw, quoted = "h1\nextra", "h1\\nextra"
	for _, tc := range []struct{ name, from, to string }{
		{"renew", "h1", raw},
		{"renew_argument", "h1", raw},
		{"status_host", "h1", raw},
		{"status_certificate", "h1/host.crt", "h1/" + raw + ".crt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if out, err := runCLI(t, "pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if err := os.Rename(filepath.Join(dir, "hosts", tc.from), filepath.Join(dir, "hosts", tc.to)); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "renew":
				var warnings bytes.Buffer
				writer := log.Writer()
				t.Cleanup(func() { log.SetOutput(writer) })
				log.SetOutput(&warnings)
				before := fileTree(t, dir)
				out, err := runCLI(t, "pki", "renew", "--days", "400", "--pki-dir", dir, "--recipient", "age1x")
				if err != nil || !strings.Contains(out, "No certificates need renewal") || strings.Contains(out+warnings.String(), raw) {
					t.Errorf("renew = %q, %v, warning = %q", out, err, &warnings)
				}
				if !strings.Contains(warnings.String(), "invalid host name \""+quoted+"\"") {
					t.Errorf("warning = %q, want the quoted name", &warnings)
				}
				if !maps.Equal(before, fileTree(t, dir)) {
					t.Error("PKI files changed")
				}
			case "renew_argument":
				out, err := runCLI(t, "pki", "renew", "--force", "--pki-dir", dir, "--recipient", "age1x", raw)
				if err == nil || !strings.Contains(err.Error(), "invalid host name \""+quoted+"\"") || strings.Contains(out+err.Error(), raw) {
					t.Errorf("renew = %q, %v", out, err)
				}
			default:
				out, err := runCLI(t, "pki", "status", "--pki-dir", dir)
				if err != nil || strings.Contains(out, raw) || !strings.Contains(out, quoted+"\"") || !strings.Contains(out, "ERROR") {
					t.Errorf("status = %q, %v", out, err)
				}
			}
		})
	}
}

func TestPKIRenewRevokePathNames(t *testing.T) {
	// fixture has a certificate for h1, and copies of it where the unchecked
	// joins of "" and ".." go.
	fixture := func(t *testing.T) (root, dir string) {
		t.Helper()
		root, dir = nestedPKI(t)
		if out, err := runCLI(t, "pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, suffix := range []string{".crt", ".key.age"} {
			data, err := os.ReadFile(filepath.Join(dir, "hosts", "h1", "host"+suffix))
			if err != nil {
				t.Fatal(err)
			}
			for _, to := range []string{dir, filepath.Join(dir, "hosts")} {
				if err := os.WriteFile(filepath.Join(to, "host"+suffix), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return root, dir
	}

	for _, args := range [][]string{
		{"renew", "h1", ".."},
		{"renew", "--force", "h1", ".."},
		{"renew", ""},
		{"renew", "--force", "../x"},
		{"revoke", ".."},
		{"revoke", "--force", ".."},
		{"revoke", ""},
		{"revoke", "--force", ""},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root, dir := fixture(t)
			before := fileTree(t, root)
			cliArgs := append(append([]string{"pki"}, args...), "--pki-dir", dir)
			if args[0] == "renew" {
				cliArgs = append(cliArgs, "-r", "age1x")
			}
			out, err := runCLI(t, cliArgs...)
			if err == nil || !strings.Contains(err.Error(), "invalid host name") {
				t.Errorf("error = %v, want invalid host name", err)
			}
			if strings.Contains(out, "Renewing") || strings.Contains(out, "Type 'yes'") {
				t.Errorf("output = %q, want no renewal and no prompt", out)
			}
			if after := fileTree(t, root); !maps.Equal(before, after) {
				t.Errorf("files changed: %v", slices.Sorted(maps.Keys(after)))
			}
		})
	}

	t.Run("good", func(t *testing.T) {
		_, dir := fixture(t)
		out, err := runCLI(t, "pki", "renew", "h1", "--pki-dir", dir, "-r", "age1x")
		if err != nil || !strings.Contains(out, "h1: skipping") {
			t.Errorf("renew = %q, %v, want a skip", out, err)
		}
		if out, err := runCLI(t, "pki", "revoke", "--force", "h1", "--pki-dir", dir); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, suffix := range []string{".crt", ".key.age"} {
			if _, err := os.Stat(filepath.Join(dir, "hosts", "h1", "host"+suffix)); !os.IsNotExist(err) {
				t.Errorf("stat h1/host%s = %v, want not exist", suffix, err)
			}
		}
	})
}

// An empty --validity (for example an unset shell variable) makes no CA.
func TestPKIInitRefusesEmptyValidity(t *testing.T) {
	const yaml = "rootCA:\n  validity: ''\nintermediateCA:\n  validity: ''\n"
	const root, intermediate = "init", "init-intermediate"
	for _, tc := range []struct {
		command string
		files   []string
		days    int // lifetime from a config with an empty validity
	}{
		{root, []string{"root.crt", "root.key.age"}, 3650},
		{intermediate, []string{"intermediate.crt", "intermediate.key.age", "chain.crt"}, 1825},
	} {
		run := func(t *testing.T, dir string, args ...string) error {
			t.Helper()
			_, err := runCLI(t, append([]string{"pki", tc.command, "--pki-dir", dir, "--recipient", "age1x"}, args...)...)
			return err
		}
		read := func(dir string) (data []string) {
			for _, name := range tc.files {
				b, _ := os.ReadFile(filepath.Join(dir, "ca", name))
				data = append(data, string(b))
			}
			return data
		}
		refused := func(t *testing.T, dir, value string, args ...string) {
			t.Helper()
			before := read(dir)
			err := run(t, dir, append(args, "--validity", value)...)
			if err == nil || !strings.Contains(err.Error(), "validity") || value == "" && !strings.Contains(err.Error(), "--validity") {
				t.Errorf("--validity %q: error = %v, want one that names it", value, err)
			}
			if !slices.Equal(read(dir), before) {
				t.Errorf("--validity %q changed %v", value, tc.files)
			}
		}

		for _, config := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s empty config=%v", tc.command, config), func(t *testing.T) {
				dir := pkiDir(t)
				var args []string
				if config {
					args = []string{"--config", pkiConfig(t, yaml)}
				}
				if tc.command == root {
					refused(t, t.TempDir(), "", args...)
				} else {
					refused(t, dir, "", args...) // a root CA only
					if err := run(t, dir); err != nil {
						t.Fatal(err)
					}
				}
				refused(t, dir, "", append(args, "--force")...)
			})
		}

		t.Run(tc.command+" other values", func(t *testing.T) {
			dir := pkiDir(t)
			crt := filepath.Join(dir, "ca", tc.files[0])
			refused(t, dir, " ", "--force")
			refused(t, dir, "0d", "--force")
			if err := run(t, dir, "--force", "--validity", "2y"); err != nil {
				t.Fatal(err)
			}
			checkCert(t, crt, 730)
			if err := run(t, dir, "--force", "--config", pkiConfig(t, yaml)); err != nil {
				t.Fatal(err)
			}
			checkCert(t, crt, tc.days)
		})
	}
}

// A file of the root CA, in any state, stops `pki init` without --force.
func TestPKIInitKeepsCA(t *testing.T) {
	names := []string{"root.crt", "root.key.age", "intermediate.crt", "intermediate.key.age"}
	const advice = "CA not initialized. Run 'nixfleet pki init' first"
	initCA := func(t *testing.T, dir string) error {
		t.Helper()
		_, err := runCLI(t, "pki", "init", "--recipient", "age1x", "--pki-dir", dir)
		return err
	}
	serve := func(t *testing.T, dir string) error {
		t.Helper()
		_, err := runCLI(t, "pki", "certmanager", "serve", "--pki-dir", dir)
		if err == nil {
			t.Fatal("certmanager serve passed without --allow-dns")
		}
		return err
	}
	// fixture keeps the CA files whose bit is set in mask.
	fixture := func(t *testing.T, mask int) string {
		t.Helper()
		dir := pkiDir(t)
		if out, err := runCLI(t, "pki", "init-intermediate", "--recipient", "age1x", "--pki-dir", dir); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for i, name := range names {
			if mask&(1<<i) == 0 {
				if err := os.Remove(filepath.Join(dir, "ca", name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		return dir
	}
	denied := func(t *testing.T, dir string) {
		t.Helper()
		if err := initCA(t, dir); err == nil || !strings.Contains(err.Error(), "CA already exists") {
			t.Errorf("init error = %v, want CA already exists", err)
		}
		if err := serve(t, dir); strings.Contains(err.Error(), "pki init") {
			t.Errorf("serve error = %v, want no advice to run pki init", err)
		}
	}

	for mask := range 1 << len(names) {
		var kept []string
		for i, name := range names {
			if mask&(1<<i) != 0 {
				kept = append(kept, name)
			}
		}
		t.Run("files="+strings.Join(kept, ","), func(t *testing.T) {
			if mask&3 != 0 { // a root file
				dir := fixture(t, mask)
				before := fileTree(t, dir)
				denied(t, dir)
				if got := fileTree(t, dir); !maps.Equal(got, before) {
					t.Errorf("the PKI directory changed: %v", slices.Sorted(maps.Keys(got)))
				}
				return
			}
			var dir string
			if mask == 0 {
				pkiDir(t) // puts the fake age on PATH
				dir = t.TempDir()
				if err := serve(t, dir); err.Error() != advice {
					t.Errorf("serve error = %v, want %q", err, advice)
				}
			} else {
				dir = fixture(t, mask)
			}
			read := func(name string) string {
				data, err := os.ReadFile(filepath.Join(dir, "ca", name))
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				return string(data)
			}
			crt, key := read(names[2]), read(names[3])
			if err := initCA(t, dir); err != nil {
				t.Fatal(err)
			}
			if read(names[0]) == "" || read(names[1]) == "" {
				t.Error("init did not write both root files")
			}
			if read(names[2]) != crt || read(names[3]) != key {
				t.Error("init changed the intermediate CA")
			}
		})
	}

	t.Run("root.crt is a dangling symlink", func(t *testing.T) {
		pkiDir(t)
		dir := t.TempDir()
		link := filepath.Join(dir, "ca", "root.crt")
		target := filepath.Join(t.TempDir(), "offline")
		if err := os.Mkdir(filepath.Dir(link), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		denied(t, dir)
		if got, err := os.Readlink(link); err != nil || got != target {
			t.Errorf("link = %q, error = %v", got, err)
		}
		if entries, err := os.ReadDir(filepath.Dir(link)); err != nil || len(entries) != 1 {
			t.Errorf("ca entries = %v, error = %v", entries, err)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Errorf("link target error = %v, want not exist", err)
		}
	})

	t.Run("ca is a file", func(t *testing.T) {
		pkiDir(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ca"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		before := fileTree(t, dir)
		denied(t, dir)
		if got := fileTree(t, dir); !maps.Equal(got, before) {
			t.Errorf("the PKI directory changed: %v", slices.Sorted(maps.Keys(got)))
		}
	})

	// The other commands must not lead the operator to an overwrite.
	t.Run("root key offline and one intermediate file missing", func(t *testing.T) {
		dir := fixture(t, 1|4)
		if err := serve(t, dir); !strings.Contains(err.Error(), "loading") {
			t.Errorf("serve error = %v, want a load error", err)
		}
		for _, args := range [][]string{
			{"status"},
			{"export"},
			{"issue", "h1", "--recipient", "age1x"},
			{"renew", "h1", "--recipient", "age1x"},
			{"init-intermediate", "--recipient", "age1x"},
			{"certmanager", "export", "--ca"},
		} {
			_, err := runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...)
			if err != nil && strings.Contains(err.Error(), "pki init") {
				t.Errorf("%v error = %v, want no advice to run pki init", args, err)
			}
		}
	})
}

// A failed key encryption must not leave a CA file behind or change one.
func TestPKIInitFailedEncryption(t *testing.T) {
	for _, tc := range []struct {
		name  string
		force bool
	}{
		{name: "new directory"},
		{name: "existing CA with --force", force: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			args := []string{"pki", "init", "--recipient", "age1x"}
			var before map[string]string
			if tc.force {
				args = append(args, "--force")
				before = fileTree(t, dir)
			} else {
				dir = t.TempDir()
				before = map[string]string{dir: "", filepath.Join(dir, "ca"): ""}
			}
			args = append(args, "--pki-dir", dir)
			t.Setenv("AGE_TEST_FAIL", filepath.Join(t.TempDir(), "partial-write"))
			if out, err := runCLI(t, args...); err == nil {
				t.Fatalf("init passed with a failed encryption\n%s", out)
			}
			if got := fileTree(t, dir); !maps.Equal(got, before) {
				t.Fatalf("failed init changed the PKI directory: %v", slices.Sorted(maps.Keys(got)))
			}
			if out, err := runCLI(t, args...); err != nil {
				t.Fatalf("second init: %v\n%s", err, out)
			}
		})
	}
}

func TestPKIInitFailedSave(t *testing.T) {
	for _, tc := range []struct {
		name     string
		age      string // body of a fake age that replaces the pkiDir one
		readOnly bool   // ca/ refuses new entries
		want     string
	}{
		{name: "no staging directory", readOnly: true, want: "create CA staging directory"},
		{name: "no staged key", age: "exit 0", want: "set CA key permissions"},
		{
			name: "no staged certificate",
			age:  `for last; do :; done; cat > "$last" && mkdir "${last%/*}/root.crt"`,
			want: "writing CA certificate",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			before := fileTree(t, dir)
			// An unchecked staging error makes the paths relative.
			t.Chdir(t.TempDir())
			if tc.age != "" {
				bin := t.TempDir()
				if err := os.WriteFile(filepath.Join(bin, "age"), []byte("#!/bin/sh\n"+tc.age+"\n"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			if tc.readOnly {
				if os.Geteuid() == 0 {
					t.Skip("root ignores directory permissions")
				}
				ca := filepath.Join(dir, "ca")
				if err := os.Chmod(ca, 0555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(ca, 0755) })
			}
			out, err := runCLI(t, "pki", "init", "--force", "--recipient", "age1x", "--pki-dir", dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q\n%s", err, tc.want, out)
			}
			if got := fileTree(t, dir); !maps.Equal(got, before) {
				t.Errorf("failed init changed the PKI directory: %v", slices.Sorted(maps.Keys(got)))
			}
		})
	}
}

func TestPKIInitForce(t *testing.T) {
	force := func(t *testing.T, dir string) error {
		t.Helper()
		_, err := runCLI(t, "pki", "init", "--force", "--recipient", "age1x", "--pki-dir", dir)
		return err
	}
	read := func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	for _, tc := range []struct {
		name   string
		remove string
	}{
		{name: "full root CA"},
		{name: "only root.crt", remove: "root.key.age"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			crt := filepath.Join(dir, "ca", "root.crt")
			key := filepath.Join(dir, "ca", "root.key.age")
			if tc.remove != "" {
				if err := os.Remove(filepath.Join(dir, "ca", tc.remove)); err != nil {
					t.Fatal(err)
				}
			}
			before := read(t, crt)
			if err := force(t, dir); err != nil {
				t.Fatal(err)
			}
			if read(t, crt) == before {
				t.Error("root.crt did not change")
			}
			if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
				t.Error(err)
			}
			fi, err := os.Stat(key)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0600 {
				t.Errorf("root.key.age mode = %04o, want 0600", got)
			}
			if left, err := filepath.Glob(filepath.Join(dir, "ca", ".pki-*")); err != nil || len(left) != 0 {
				t.Errorf("staging entries = %v, error = %v", left, err)
			}
		})
	}

	// The certificate goes first, so a failed publish keeps the only key.
	t.Run("root.crt is a directory", func(t *testing.T) {
		dir := pkiDir(t)
		crt := filepath.Join(dir, "ca", "root.crt")
		key := filepath.Join(dir, "ca", "root.key.age")
		before := read(t, key)
		if err := os.Remove(crt); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(crt, 0755); err != nil {
			t.Fatal(err)
		}
		if err := force(t, dir); err == nil || !strings.Contains(err.Error(), "root.crt") {
			t.Errorf("error = %v, want one that names root.crt", err)
		}
		if read(t, key) != before {
			t.Error("root.key.age changed")
		}
	})
}
