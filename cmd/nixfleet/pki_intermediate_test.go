package main

import (
	"crypto/tls"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/pki"
)

// A file of the intermediate CA, in any state, stops `pki init-intermediate`
// without --force.
func TestPKIInitIntermediateKeepsCA(t *testing.T) {
	names := []string{"intermediate.crt", "intermediate.key.age"}
	run := func(t *testing.T, dir string, args ...string) error {
		t.Helper()
		_, err := runCLI(t, append([]string{"pki", "init-intermediate", "--recipient", "age1x", "--pki-dir", dir}, args...)...)
		return err
	}
	// fixture keeps the intermediate files whose bit is set in mask.
	fixture := func(t *testing.T, mask int) string {
		t.Helper()
		dir := pkiDir(t)
		if err := run(t, dir); err != nil {
			t.Fatal(err)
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
		want := "intermediate CA already exists at " + dir + ". Restore any missing CA file from a backup. Use --force only to replace the intermediate CA"
		if err := run(t, dir); err == nil || err.Error() != want {
			t.Errorf("error = %v, want %s", err, want)
		}
	}

	for mask := range 1 << len(names) {
		t.Run(fmt.Sprintf("files=%02b", mask), func(t *testing.T) {
			dir := fixture(t, mask)
			before := fileTree(t, dir)
			var args []string
			if mask != 0 {
				denied(t, dir)
				if got := fileTree(t, dir); !maps.Equal(got, before) {
					t.Errorf("the PKI directory changed: %v", slices.Sorted(maps.Keys(got)))
				}
				args = []string{"--force"}
			}
			if err := run(t, dir, args...); err != nil {
				t.Fatal(err)
			}
			after := fileTree(t, dir)
			crt, key := filepath.Join(dir, "ca", names[0]), filepath.Join(dir, "ca", names[1])
			if after[crt] == before[crt] || after[key] == before[key] {
				t.Error("init-intermediate did not write both files")
			}
			if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
				t.Error(err)
			}
			if root := after[filepath.Join(dir, "ca", "root.crt")]; after[filepath.Join(dir, "ca", "chain.crt")] != after[crt]+root {
				t.Error("chain.crt is not the intermediate and the root")
			}
			for path, want := range map[string]os.FileMode{crt: 0644, filepath.Join(dir, "ca", "chain.crt"): 0644, key: 0600} {
				fi, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := fi.Mode().Perm(); got != want {
					t.Errorf("%s mode = %04o, want %04o", path, got, want)
				}
			}
			if left, err := filepath.Glob(filepath.Join(dir, "ca", ".pki-*")); err != nil || len(left) != 0 {
				t.Errorf("staging entries = %v, error = %v", left, err)
			}
		})
	}

	for _, name := range names {
		t.Run(name+" is a dangling symlink", func(t *testing.T) {
			dir := pkiDir(t)
			link := filepath.Join(dir, "ca", name)
			target := filepath.Join(t.TempDir(), "offline")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			denied(t, dir)
			if got, err := os.Readlink(link); err != nil || got != target {
				t.Errorf("link = %q, error = %v", got, err)
			}
			if entries, err := os.ReadDir(filepath.Dir(link)); err != nil || len(entries) != 3 {
				t.Errorf("ca entries = %v, error = %v, want the root pair and the link", entries, err)
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				t.Errorf("link target error = %v, want not exist", err)
			}
		})
	}

	// A path below a file gives a stat error that is not "not exist".
	t.Run("stat error", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ca"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if !pki.NewStore(dir, nil, nil).IntermediateCAExists() {
			t.Error("a stat error reports no intermediate CA")
		}
	})

	for mask, want := range []string{"intermediate CA not initialized", "loading intermediate CA", "loading intermediate CA"} {
		t.Run(fmt.Sprintf("certmanager export files=%02b", mask), func(t *testing.T) {
			out, err := runCLI(t, "pki", "certmanager", "export", "--intermediate", "--pki-dir", fixture(t, mask))
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(out, "tls.key") {
				t.Errorf("error = %v, want %q and no secret", err, want)
			}
		})
	}

	// `pki init` must not replace root.crt when the root key is offline.
	for i, name := range names {
		t.Run("pki init with root.crt and "+name, func(t *testing.T) {
			dir := fixture(t, 1<<i)
			if err := os.Remove(filepath.Join(dir, "ca", "root.key.age")); err != nil {
				t.Fatal(err)
			}
			before := fileTree(t, dir)
			if _, err := runCLI(t, "pki", "init", "--recipient", "age1x", "--pki-dir", dir); err == nil || !strings.Contains(err.Error(), "CA already exists") {
				t.Errorf("error = %v, want CA already exists", err)
			}
			if !maps.Equal(fileTree(t, dir), before) {
				t.Error("the PKI directory changed")
			}
		})
	}
}

// A failed save must not leave a partial intermediate CA or lose the key.
func TestPKIInitIntermediateFailedSave(t *testing.T) {
	args := func(dir string, more ...string) []string {
		return append([]string{"pki", "init-intermediate", "--recipient", "age1x", "--pki-dir", dir}, more...)
	}
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("encryption fails with force=%t", force), func(t *testing.T) {
			dir := pkiDir(t)
			cmd := args(dir)
			if force {
				if out, err := runCLI(t, cmd...); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				cmd = args(dir, "--force")
			}
			before := fileTree(t, dir)
			t.Setenv("AGE_TEST_FAIL", filepath.Join(t.TempDir(), "failed"))
			if _, err := runCLI(t, cmd...); err == nil {
				t.Fatal("init-intermediate passed with a failed encryption")
			}
			if got := fileTree(t, dir); !maps.Equal(got, before) {
				t.Errorf("the PKI directory changed: %v", slices.Sorted(maps.Keys(got)))
			}
			if out, err := runCLI(t, cmd...); err != nil {
				t.Errorf("second run: %v\n%s", err, out)
			}
		})
	}

	// The key goes last, so a failed publish keeps the old key.
	for _, name := range []string{"intermediate.crt", "chain.crt"} {
		t.Run(name+" is a directory", func(t *testing.T) {
			dir := pkiDir(t)
			if out, err := runCLI(t, args(dir)...); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			key := filepath.Join(dir, "ca", "intermediate.key.age")
			before := fileTree(t, dir)[key]
			path := filepath.Join(dir, "ca", name)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0755); err != nil {
				t.Fatal(err)
			}
			if _, err := runCLI(t, args(dir, "--force")...); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("error = %v, want one that names %s", err, name)
			}
			if fileTree(t, dir)[key] != before {
				t.Error("intermediate.key.age changed")
			}
		})
	}
}
