package main

import (
	"crypto/x509"
	"encoding/pem"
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

// pkiDir makes a CA in a new directory. A fake age copies the data, so the
// test does not need the real program.
func pkiDir(t *testing.T) string {
	t.Helper()
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })
	bin := t.TempDir()
	script := "#!/bin/sh\nfor last; do :; done\nif [ \"$1\" = --encrypt ]; then cat > \"$last\"; else cat \"$last\"; fi\n"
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
