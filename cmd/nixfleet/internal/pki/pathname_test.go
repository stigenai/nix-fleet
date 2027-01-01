package pki

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var badPathNames = []string{"", ".", "..", "../x", "/x", "a/b", `a\b`, "x/", "a/../b", "a\x00b",
	"a\nb", "a\rb", "a\tb", "a\x1b(2Kb", "a\x7fb", "a\u0085b", "a\u00a0b", "a\u200bb", "a\u2028b", "a\u202eb", "a\x9bb"}

func TestCheckPathNameAllowsPrintable(t *testing.T) {
	for _, name := range []string{"h1", "h-1.example", "api_v2", "a..b", "*.example", "h 1", "h\"1", "hôte", "a\ufffdb"} {
		if err := CheckPathName("host name", name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// pathStore makes a store three levels below a temporary root, so that a path
// escape stays in the root. A fake age copies the data and records each call.
func pathStore(t *testing.T) (s *Store, root, calls string) {
	t.Helper()
	bin := t.TempDir()
	calls = filepath.Join(bin, "calls")
	script := "#!/bin/sh\necho \"$1\" >> '" + calls + "'\nfor last; do :; done\nif [ \"$1\" = --encrypt ]; then cat > \"$last\"; else cat \"$last\"; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root = t.TempDir()
	return NewStore(filepath.Join(root, "a", "b", "pki"), []string{"age1x"}, nil), root, calls
}

func tree(t *testing.T, root string) map[string]string {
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

// plant puts a certificate and a key where an unchecked join of the names goes.
func plant(s *Store, host, name string, cert []byte) {
	if name == "" {
		name = "host"
	}
	dir := filepath.Join(s.baseDir, "hosts", host)
	// A NUL byte cannot be in a path, so these writes can fail.
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, name+".crt"), cert, 0644)
	_ = os.WriteFile(filepath.Join(dir, name+".key.age"), []byte("key"), 0600)
}

func wantNameError(t *testing.T, what, field string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "invalid "+field) {
		t.Errorf("%s error = %v, want invalid %s", what, err, field)
	}
}

type badPair struct{ field, host, name string }

func badPairs() []badPair {
	var pairs []badPair
	for _, bad := range badPathNames {
		pairs = append(pairs, badPair{"host name", bad, "web"})
		if bad != "" { // An empty certificate name means "host".
			pairs = append(pairs, badPair{"certificate name", "h1", bad})
		}
	}
	return pairs
}

func TestPKIStorePathNames(t *testing.T) {
	ctx := context.Background()
	for _, p := range badPairs() {
		t.Run(p.field+" "+p.host+" "+p.name, func(t *testing.T) {
			s, root, calls := pathStore(t)
			before := tree(t, root)
			err := s.SaveHostCert(&IssuedCert{Hostname: p.host, Name: p.name, CertPEM: []byte("c"), ChainPEM: []byte("ch"), KeyPEM: []byte("k")})
			wantNameError(t, "SaveHostCert", p.field, err)
			if after := tree(t, root); !maps.Equal(before, after) {
				t.Errorf("SaveHostCert changed files: %v", after)
			}

			ica := testCA(t)
			plant(s, p.host, p.name, ica.CertPEM)
			_, err = s.LoadNamedCert(ctx, p.host, p.name)
			wantNameError(t, "LoadNamedCert", p.field, err)
			_, err = s.GetNamedCertInfo(p.host, p.name)
			wantNameError(t, "GetNamedCertInfo", p.field, err)
			if s.NamedCertExists(p.host, p.name) {
				t.Error("NamedCertExists = true")
			}
			if got := s.GetNamedCertPath(p.host, p.name); got != "" {
				t.Errorf("GetNamedCertPath = %q", got)
			}
			if got := s.GetNamedKeyPath(p.host, p.name); got != "" {
				t.Errorf("GetNamedKeyPath = %q", got)
			}
			if p.field == "host name" {
				_, err = s.ListHostNamedCerts(p.host)
				wantNameError(t, "ListHostNamedCerts", p.field, err)
			}
			if data, err := os.ReadFile(calls); err == nil {
				t.Errorf("age calls = %q, want none", data)
			}
		})
	}

	for _, name := range []string{"", "h-1.example", "api_v2", "a..b"} {
		t.Run("good "+name, func(t *testing.T) {
			s, _, _ := pathStore(t)
			host, file := name, name
			if name == "" {
				host, file = "h1", "host"
			}
			ca := testCA(t)
			cert, err := ca.IssueCert(&CertRequest{Hostname: host, Name: name, Validity: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			cert.ChainPEM = ca.CertPEM
			if err := s.SaveHostCert(cert); err != nil {
				t.Fatal(err)
			}
			for suffix, mode := range map[string]fs.FileMode{".crt": 0644, ".chain.crt": 0644, ".key.age": 0} {
				info, err := os.Stat(filepath.Join(s.baseDir, "hosts", host, file+suffix))
				if err != nil {
					t.Fatal(err)
				}
				// age sets the mode of the key file, so only the certificates have a fixed one.
				if mode != 0 && info.Mode().Perm()&^mode != 0 {
					t.Errorf("%s mode = %v, want at most %v", suffix, info.Mode().Perm(), mode)
				}
			}
			loaded, err := s.LoadNamedCert(ctx, host, name)
			if err != nil || loaded.Name != file {
				t.Fatalf("LoadNamedCert = %v, %v", loaded, err)
			}
			if info, err := s.GetNamedCertInfo(host, name); err != nil || info.Name != file {
				t.Errorf("GetNamedCertInfo = %v, %v", info, err)
			}
			if !s.NamedCertExists(host, name) {
				t.Error("NamedCertExists = false")
			}
			if got, err := s.ListHostNamedCerts(host); err != nil || len(got) == 0 {
				t.Errorf("ListHostNamedCerts = %v, %v", got, err)
			}
			if s.GetNamedCertPath(host, name) == "" || s.GetNamedKeyPath(host, name) == "" {
				t.Error("empty path")
			}
		})
	}
}

func TestPKIDeployerPathNames(t *testing.T) {
	ctx := context.Background()
	for _, host := range badPathNames {
		t.Run(host, func(t *testing.T) {
			s, root, calls := pathStore(t)
			d := &Deployer{store: s}
			plant(s, host, "", testCA(t).CertPEM)
			before := tree(t, root)
			// The store has no CA, so a name error shows that the check is first.
			_, err := d.RenewCert(ctx, host, nil, time.Hour)
			wantNameError(t, "RenewCert", "host name", err)
			wantNameError(t, "RevokeCert", "host name", d.RevokeCert(ctx, host))
			if after := tree(t, root); !maps.Equal(before, after) {
				t.Errorf("files changed: %v", after)
			}
			if data, err := os.ReadFile(calls); err == nil {
				t.Errorf("age calls = %q, want none", data)
			}
		})
	}

	t.Run("good revoke", func(t *testing.T) {
		s, _, _ := pathStore(t)
		plant(s, "h1", "", []byte("c"))
		plant(s, "h1", "web", []byte("c"))
		if err := (&Deployer{store: s}).RevokeCert(ctx, "h1"); err != nil {
			t.Fatal(err)
		}
		if s.HostCertExists("h1") {
			t.Error("default certificate remains")
		}
		if _, err := os.Stat(s.GetHostKeyPath("h1")); !os.IsNotExist(err) {
			t.Errorf("default key: %v, want not exist", err)
		}
		if !s.NamedCertExists("h1", "web") {
			t.Error("web certificate removed")
		}
	})
}
