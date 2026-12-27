package main

import (
	"io/fs"
	"maps"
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
			out, err := runCLI(t, append(append([]string{"pki"}, args...), "--pki-dir", dir)...)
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
		out, err := runCLI(t, "pki", "renew", "h1", "--pki-dir", dir)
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

// Without --allow-dns the command cannot listen, so this test cannot hang.
func TestPKIServeRefusesZeroMaxValidity(t *testing.T) {
	_, err := runCLI(t, "pki", "certmanager", "serve", "--pki-dir", pkiDir(t), "--max-validity", "0d")
	if err == nil || !strings.Contains(err.Error(), "invalid --max-validity") {
		t.Errorf("error = %v, want invalid --max-validity", err)
	}
}
