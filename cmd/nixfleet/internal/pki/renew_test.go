package pki

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nixfleet/nixfleet/internal/inventory"
	"github.com/nixfleet/nixfleet/internal/ssh"
)

type certUploads map[string][]byte

func (u certUploads) Exec(context.Context, string) (*ssh.ExecResult, error) {
	return &ssh.ExecResult{}, nil
}

func (u certUploads) ExecSudoStdin(_ context.Context, command string, data []byte) (*ssh.ExecResult, error) {
	u[command] = data
	return &ssh.ExecResult{}, nil
}

func TestDeployRejectsMissingCAFile(t *testing.T) {
	store := NewStore(t.TempDir(), nil, nil)
	if _, err := store.LoadPublicCACert(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadPublicCACert error = %v, want a missing file error", err)
	}
	d := &Deployer{store: store, config: DefaultDeployConfig()}
	uploads := certUploads{}
	result := d.Deploy(t.Context(), uploads, &inventory.Host{Name: "h1"})
	if result.Success || result.CADeployed || len(uploads) != 0 {
		t.Fatal("deployment must fail without uploads when the CA file is absent")
	}
}

func TestDeploySendsChain(t *testing.T) {
	d, ca := renewFixture(t)
	d.config = DefaultDeployConfig()
	block, _ := pem.Decode(ca.CertPEM)
	block.Headers = map[string]string{"X-Test": "omit this header"}
	if err := os.WriteFile(d.store.GetCACertPath(), append(pem.EncodeToMemory(block), ca.KeyPEM...), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"matching", "mixed", "missing", "stale", "wrong-label"} {
		t.Run(name, func(t *testing.T) {
			cert, err := ca.IssueCert(&CertRequest{Hostname: name})
			if err != nil {
				t.Fatal(err)
			}
			want := cert.CertPEM
			switch name {
			case "wrong-label":
				block, _ := pem.Decode(cert.CertPEM)
				block.Type = "OTHER"
				cert.CertPEM = pem.EncodeToMemory(block)
				cert.ChainPEM = append(bytes.Clone(cert.CertPEM), ca.CertPEM...)
			case "matching", "mixed":
				cert.ChainPEM = append(bytes.Clone(cert.CertPEM), ca.CertPEM...)
				want = cert.ChainPEM
				if name == "mixed" {
					block, _ := pem.Decode(ca.CertPEM)
					block.Headers = map[string]string{"X-Test": "omit this header"}
					cert.ChainPEM = append(bytes.Clone(cert.CertPEM), pem.EncodeToMemory(block)...)
					cert.ChainPEM = append(cert.ChainPEM, cert.KeyPEM...)
					cert.ChainPEM = append(cert.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid DER")})...)
					block.Headers = nil
					block.Type = "OTHER"
					cert.ChainPEM = append(cert.ChainPEM, pem.EncodeToMemory(block)...)
				}
			case "stale":
				cert.ChainPEM = ca.CertPEM
			}
			if err := d.store.SaveHostCert(cert); err != nil {
				t.Fatal(err)
			}
			uploads := certUploads{}
			result := d.Deploy(t.Context(), uploads, &inventory.Host{Name: name})
			if name == "wrong-label" {
				if result.Success || !strings.Contains(result.Error, "CERTIFICATE") {
					t.Fatal("deployment must reject the host certificate label")
				}
				for command := range uploads {
					if strings.Contains(command, "/host.crt'") || strings.Contains(command, "/host.key'") {
						t.Fatal("deployment must preserve the host certificate and key")
					}
				}
				return
			}
			if !result.Success {
				t.Fatal(result.Error)
			}
			var caUploaded bool
			for command, data := range uploads {
				if strings.Contains(command, "/ca.crt'") {
					caUploaded = bytes.Equal(data, ca.CertPEM)
				}
			}
			if !caUploaded {
				t.Fatal("ca.crt upload must contain only the CA certificate")
			}
			for command, data := range uploads {
				if strings.Contains(command, "/host.crt'") {
					if !bytes.Equal(data, want) {
						t.Fatal("host.crt upload differs from expected PEM")
					}
					return
				}
			}
			t.Fatal("no host.crt upload")
		})
	}
	if err := os.WriteFile(d.store.GetCACertPath(), ca.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	uploads := certUploads{}
	result := d.Deploy(t.Context(), uploads, &inventory.Host{Name: "matching"})
	if result.Success || !strings.Contains(result.Error, "no valid CERTIFICATE") || len(uploads) != 0 {
		t.Fatal("deployment must reject a CA file without a certificate before upload")
	}
}

// renewFixture makes a deployer with a CA. A fake age copies the data, so the
// test does not need the real program.
func renewFixture(t *testing.T) (*Deployer, *CA) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\nfor last; do :; done\nif [ \"$1\" = --encrypt ]; then cat > \"$last\"; else cat \"$last\"; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ca, err := InitCA(&CAConfig{CommonName: "test CA", Validity: 10 * 365 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	d := &Deployer{store: NewStore(t.TempDir(), []string{"age1x"}, nil)}
	if err := d.store.SaveCA(ca); err != nil {
		t.Fatal(err)
	}
	return d, ca
}

func TestRenewCertLifetime(t *testing.T) {
	const day = 24 * time.Hour
	d, ca := renewFixture(t)
	for _, tc := range []struct {
		host                string
		old, validity, want time.Duration
	}{
		{"keep45", 45 * day, 0, 45 * day},
		{"keep90", 90 * day, 0, 90 * day},
		{"keep730", 730 * day, 0, 730 * day},
		{"192.0.2.1", 45 * day, 0, 45 * day}, // The host name is also an IP SAN.
		{"short", 45 * day, 240 * time.Hour, 10 * day},
		{"year", 45 * day, 8760 * time.Hour, 365 * day},
	} {
		t.Run(tc.host, func(t *testing.T) {
			old, err := ca.IssueCert(&CertRequest{Hostname: tc.host, SANs: []string{"a.example.com", "192.0.2.1"}, Validity: tc.old})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.store.SaveHostCert(old); err != nil {
				t.Fatal(err)
			}
			if _, err := d.RenewCert(context.Background(), tc.host, nil, tc.validity); err != nil {
				t.Fatal(err)
			}
			info, err := d.store.GetCertInfo(tc.host)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.NotAfter.Sub(info.NotBefore); got != tc.want {
				t.Errorf("lifetime = %v, want %v", got, tc.want)
			}
			if info.Serial == old.Serial || !slices.Equal(info.SANs, old.SANs) {
				t.Errorf("serial = %s, SANs = %v, want a new certificate with %v", info.Serial, info.SANs, old.SANs)
			}
		})
	}
}

func TestRenewCertRefusesBadIntermediate(t *testing.T) {
	t.Run("dangling-cert", func(t *testing.T) {
		d, ca := renewFixture(t)
		old, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.store.SaveHostCert(old); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(d.store.baseDir, "ca", "intermediate.crt")
		if err := os.Symlink("missing.crt", link); err != nil {
			t.Fatal(err)
		}
		hosts := filepath.Join(d.store.baseDir, "hosts")
		before := tree(t, hosts)
		_, err = d.RenewCert(t.Context(), "h1", []string{"a.example.com"}, 48*time.Hour)
		if err == nil || !strings.Contains(err.Error(), "loading intermediate CA") {
			t.Errorf("want intermediate CA load error, got %v", err)
		}
		if !reflect.DeepEqual(before, tree(t, hosts)) {
			t.Error("host files changed")
		}
	})

	for _, tc := range []struct{ name, want string }{
		{"cert", "loading intermediate CA"},
		{"key", "loading intermediate CA"},
		{"missing-cert", "loading intermediate CA"},
		{"missing-key", "loading intermediate CA"},
		{"inspect-error", "loading intermediate CA"},
		{"root", "the root CA did not sign the intermediate CA"},
		{"mismatch", "doesn't match parent's PublicKey"},
		{"expiry", "expires too soon"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, ca := renewFixture(t)
			cfg := DefaultIntermediateCAConfig()
			parent := ca
			if tc.name == "root" {
				var err error
				parent, err = InitCA(&CAConfig{CommonName: ca.Certificate.Subject.CommonName, Validity: 10 * 365 * 24 * time.Hour})
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "expiry" {
				cfg.Validity = time.Hour
				old, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
				if err != nil {
					t.Fatal(err)
				}
				if err := d.store.SaveHostCert(old); err != nil {
					t.Fatal(err)
				}
			}
			ica, err := parent.InitIntermediateCA(cfg)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "cert":
				ica.CertPEM = []byte("invalid")
			case "key":
				ica.KeyPEM = []byte("invalid")
			case "mismatch":
				ica.KeyPEM = ca.KeyPEM
			}
			if err := d.store.SaveIntermediateCA(ica); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "missing-cert", "missing-key":
				name := "intermediate.crt"
				if tc.name == "missing-key" {
					name = "intermediate.key.age"
				}
				if err := os.Remove(filepath.Join(d.store.baseDir, "ca", name)); err != nil {
					t.Fatal(err)
				}
			}
			before := tree(t, d.store.baseDir)
			if tc.name == "inspect-error" {
				dir := filepath.Join(d.store.baseDir, "ca")
				if err := os.Rename(dir, dir+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("ca", dir); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Remove(dir); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(dir+"-saved", dir); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(before, tree(t, d.store.baseDir)) {
						t.Fatal("PKI files changed")
					}
				})
			}
			_, err = d.RenewCert(t.Context(), "h1", []string{"a.example.com"}, 48*time.Hour)
			if tc.name == "missing-cert" && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("want missing intermediate certificate cause, got %v", err)
			}
			if tc.name == "expiry" {
				err = errors.Unwrap(err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if tc.name != "inspect-error" && !reflect.DeepEqual(before, tree(t, d.store.baseDir)) {
				t.Fatal("PKI files changed")
			}
		})
	}
}

func TestRenewCertRefusesBadRoot(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		intermediate, oldCert, malformed bool
		want                             string
	}{
		{"root-issuer", false, false, false, "loading CA: reading CA certificate"},
		{"intermediate-issuer", true, false, true, "loading intermediate CA:"},
		{"old-cert-missing-root", false, true, false, "loading CA: reading CA certificate"},
		{"old-cert-invalid-root", false, true, true, "loading CA:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, ca := renewFixture(t)
			if tc.intermediate {
				ica, err := ca.InitIntermediateCA(DefaultIntermediateCAConfig())
				if err != nil {
					t.Fatal(err)
				}
				if err := d.store.SaveIntermediateCA(ica); err != nil {
					t.Fatal(err)
				}
			}
			if tc.oldCert {
				old, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
				if err != nil {
					t.Fatal(err)
				}
				if err := d.store.SaveHostCert(old); err != nil {
					t.Fatal(err)
				}
			}
			path := d.store.GetCACertPath()
			if tc.malformed {
				if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			before := tree(t, d.store.baseDir)
			_, err := d.RenewCert(t.Context(), "h1", nil, 0)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if !reflect.DeepEqual(before, tree(t, d.store.baseDir)) {
				t.Fatal("PKI files changed")
			}
		})
	}
}

func TestRenewCertUsesSelectedRoot(t *testing.T) {
	d, _ := renewFixture(t)
	foreign, err := InitCA(&CAConfig{CommonName: "foreign CA", Validity: 365 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	old, err := foreign.IssueCert(&CertRequest{Hostname: "h1", SANs: []string{"foreign.example.com"}, Validity: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveHostCert(old); err != nil {
		t.Fatal(err)
	}
	replaceCertOnDecrypt(t, d.store.GetCACertPath(), foreign.CertPEM)
	if _, err := d.RenewCert(t.Context(), "h1", nil, 0); err == nil || !strings.Contains(err.Error(), "the root CA did not sign it") {
		t.Fatalf("want old certificate trust error, got %v", err)
	}
	got, err := os.ReadFile(d.store.GetHostCertPath("h1"))
	if err != nil || !bytes.Equal(got, old.CertPEM) {
		t.Fatalf("old host certificate changed: %v", err)
	}
}

func TestRenewCertRefusesReplacedIntermediate(t *testing.T) {
	d, ca := renewFixture(t)
	selected, err := ca.InitIntermediateCA(DefaultIntermediateCAConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveIntermediateCA(selected); err != nil {
		t.Fatal(err)
	}
	foreignRoot, err := InitCA(&CAConfig{CommonName: ca.Certificate.Subject.CommonName, Validity: 10 * 365 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := foreignRoot.InitIntermediateCA(DefaultIntermediateCAConfig())
	if err != nil {
		t.Fatal(err)
	}
	old, err := foreign.IssueCert(&CertRequest{Hostname: "h1", SANs: []string{"foreign.example.com"}, Validity: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveHostCert(old); err != nil {
		t.Fatal(err)
	}
	replaceCertOnDecrypt(t, d.store.GetIntermediateCertPath(), foreign.CertPEM)
	hosts := filepath.Join(d.store.baseDir, "hosts")
	before := tree(t, hosts)
	_, err = d.RenewCert(t.Context(), "h1", nil, 0)
	if err == nil || !strings.Contains(err.Error(), "the root CA did not sign the intermediate CA") {
		t.Fatalf("want intermediate CA trust error, got %v", err)
	}
	if !reflect.DeepEqual(before, tree(t, hosts)) {
		t.Fatal("host files changed")
	}
}

func replaceCertOnDecrypt(t *testing.T, path string, certPEM []byte) {
	t.Helper()
	replacement := filepath.Join(t.TempDir(), "replacement.crt")
	if err := os.WriteFile(replacement, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_CERT_REPLACEMENT", replacement)
	t.Setenv("TEST_CERT_PATH", path)
	bin := t.TempDir()
	script := "#!/bin/sh\nfor last; do :; done\nif [ \"$1\" = --encrypt ]; then cat > \"$last\"; else cp \"$TEST_CERT_REPLACEMENT\" \"$TEST_CERT_PATH\" && cat \"$last\"; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestRenewCertRootOnly(t *testing.T) {
	d, ca := renewFixture(t)
	old, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	old.ChainPEM = old.CertPEM
	if err := d.store.SaveHostCert(old); err != nil {
		t.Fatal(err)
	}
	cert, err := d.RenewCert(t.Context(), "h1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Verify(cert.CertPEM); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d.store.baseDir, "hosts", "h1", "host.chain.crt")); !os.IsNotExist(err) {
		t.Fatalf("expected no chain file, got %v", err)
	}
}

func TestRenewCertIntermediate(t *testing.T) {
	const day = 24 * time.Hour
	for _, name := range []string{"keep", "explicit", "root-signed", "untrusted"} {
		t.Run(name, func(t *testing.T) {
			d, ca := renewFixture(t)
			ica, err := ca.InitIntermediateCA(DefaultIntermediateCAConfig())
			if err != nil {
				t.Fatal(err)
			}
			if err := d.store.SaveIntermediateCA(ica); err != nil {
				t.Fatal(err)
			}
			var signer interface {
				IssueCert(*CertRequest) (*IssuedCert, error)
			} = ica
			switch name {
			case "root-signed":
				signer = ca
			case "untrusted":
				other, err := InitCA(&CAConfig{CommonName: "test CA", Validity: 365 * day})
				if err != nil {
					t.Fatal(err)
				}
				signer = other
			}
			old, err := signer.IssueCert(&CertRequest{Hostname: "h1", SANs: []string{"old.example.com"}, Validity: 30 * day})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.store.SaveHostCert(old); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(filepath.Dir(d.store.GetCACertPath()))
			if err := os.Remove(filepath.Join(dir, "ca", "root.key.age")); err != nil {
				t.Fatal(err)
			}
			wantSANs, wantLife := old.SANs, 30*day
			var sans []string
			var validity time.Duration
			if name == "explicit" {
				sans, validity = []string{"new.example.com"}, 10*day
				wantSANs, wantLife = []string{"h1", "new.example.com"}, validity
			}
			before := tree(t, dir)
			_, err = d.RenewCert(t.Context(), "h1", sans, validity)
			if name == "untrusted" {
				if err == nil || !strings.Contains(err.Error(), "the fleet CA did not sign it") {
					t.Fatalf("expected an untrusted certificate error, got %v", err)
				}
				if !reflect.DeepEqual(before, tree(t, dir)) {
					t.Fatal("PKI files changed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cert, err := d.store.LoadHostCert(t.Context(), "h1")
			if err != nil {
				t.Fatal(err)
			}
			if err := ica.Verify(cert.CertPEM); err != nil {
				t.Fatal(err)
			}
			wantChain := append(bytes.Clone(cert.CertPEM), ica.CertPEM...)
			wantChain = append(wantChain, ca.CertPEM...)
			if !bytes.Equal(cert.ChainPEM, wantChain) {
				t.Fatal("chain differs from leaf, intermediate, and root")
			}
			if _, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM); err != nil {
				t.Fatal(err)
			}
			if cert.Serial == old.Serial || !slices.Equal(cert.SANs, wantSANs) || cert.NotAfter.Sub(cert.NotBefore) != wantLife {
				t.Fatalf("unexpected renewal serial, SANs, or lifetime: %s %v %v", cert.Serial, cert.SANs, cert.NotAfter.Sub(cert.NotBefore))
			}
		})
	}
}

// SANs from the caller replace the old SANs.
func TestRenewCertCallerSANs(t *testing.T) {
	d, ca := renewFixture(t)
	old, err := ca.IssueCert(&CertRequest{Hostname: "h1", SANs: []string{"a.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveHostCert(old); err != nil {
		t.Fatal(err)
	}
	cert, err := d.RenewCert(context.Background(), "h1", []string{"b.example.com"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"h1", "b.example.com"}; !slices.Equal(cert.SANs, want) {
		t.Errorf("SANs = %v, want %v", cert.SANs, want)
	}
}

// With an explicit lifetime, the old certificate is not necessary.
func TestRenewCertWithoutOldCert(t *testing.T) {
	d, _ := renewFixture(t)
	cert, err := d.RenewCert(context.Background(), "h1", nil, 240*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got != 240*time.Hour {
		t.Errorf("lifetime = %v, want 240h", got)
	}
}

func TestRenewCertRefusesUnknownLifetime(t *testing.T) {
	d, ca := renewFixture(t)
	good, err := ca.IssueCert(&CertRequest{Hostname: "h1", Validity: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	zero, err := ca.IssueCert(&CertRequest{Hostname: "h1", Validity: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	// A time on a second boundary keeps this certificate at zero seconds.
	for zero.NotBefore.Unix() != zero.NotAfter.Unix() {
		if zero, err = ca.IssueCert(&CertRequest{Hostname: "h1", Validity: time.Nanosecond}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		old      []byte
		sans     []string
		validity time.Duration
	}{
		{"missing", nil, nil, 0},
		{"missing with SANs", nil, []string{"a.example.com"}, 0},
		{"not PEM", []byte("x"), nil, 0},
		{"zero lifetime", zero.CertPEM, nil, 0},
		{"negative validity", good.CertPEM, nil, -time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Dir(d.store.GetHostCertPath("h1"))
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if tc.old != nil {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(d.store.GetHostCertPath("h1"), tc.old, 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := d.RenewCert(context.Background(), "h1", tc.sans, tc.validity)
			if err == nil {
				t.Error("no error")
			}
			// The message must name the file problem, not a zero lifetime.
			if tc.old == nil && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("error = %v, want a missing file", err)
			}
			got, _ := os.ReadFile(d.store.GetHostCertPath("h1"))
			if !bytes.Equal(got, tc.old) {
				t.Error("the stored certificate changed")
			}
			if _, err := os.Stat(d.store.GetHostKeyPath("h1")); !os.IsNotExist(err) {
				t.Errorf("stat key = %v, want no key", err)
			}
		})
	}
}

// The CA signs no value from an old certificate that it did not sign.
func TestRenewCertRefusesUntrustedOldCert(t *testing.T) {
	d, ca := renewFixture(t)
	const long = 50 * 365 * 24 * time.Hour
	rogue, err := InitCA(&CAConfig{CommonName: "test CA", Validity: long})
	if err != nil {
		t.Fatal(err)
	}
	rogueInter, err := rogue.InitIntermediateCA(&IntermediateCAConfig{CommonName: "rogue intermediate", Validity: long / 2})
	if err != nil {
		t.Fatal(err)
	}
	req := &CertRequest{Hostname: "h1", SANs: []string{"admin.example.com"}, Validity: long}
	forged, err := rogue.IssueCert(req)
	if err != nil {
		t.Fatal(err)
	}
	chained, err := rogueInter.IssueCert(req)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ca.IssueCert(&CertRequest{Hostname: "h2", SANs: []string{"admin.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	// A real intermediate, and a CA certificate that has the name of the host.
	ica, err := ca.InitIntermediateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	named, err := ca.InitIntermediateCA(&IntermediateCAConfig{CommonName: "h1", Validity: long})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		old, inter []byte
		sans       []string
		validity   time.Duration
	}{
		{"other CA", forged.CertPEM, nil, nil, 0},
		{"other CA, explicit validity", forged.CertPEM, nil, nil, 240 * time.Hour},
		{"other CA, caller SANs", forged.CertPEM, nil, []string{"a.example.com"}, 0},
		{"other intermediate", chained.CertPEM, rogueInter.CertPEM, nil, 0},
		{"other CA, fleet intermediate", forged.CertPEM, ica.CertPEM, nil, 0},
		{"intermediate not PEM", forged.CertPEM, []byte("x"), nil, 0},
		{"CA certificate", named.CertPEM, nil, nil, 0},
		{"certificate of another host", other.CertPEM, nil, nil, 0},
		{"not PEM, explicit validity", []byte("x"), nil, nil, 240 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeOldCert(t, d, tc.old)
			keyPath := filepath.Join(d.store.baseDir, "ca", "intermediate.key.age")
			if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.RemoveAll(d.store.GetIntermediateCertPath()); err != nil {
				t.Fatal(err)
			}
			if tc.inter != nil {
				key := ica.KeyPEM
				if tc.name == "other intermediate" {
					key = rogueInter.KeyPEM
				}
				if err := os.WriteFile(keyPath, key, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(d.store.GetIntermediateCertPath(), tc.inter, 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := d.RenewCert(context.Background(), "h1", tc.sans, tc.validity)
			if err == nil {
				t.Error("no error")
			}
			// The message must not name an intermediate file that does not exist.
			if tc.name == "other CA" && !strings.Contains(fmt.Sprint(err), "no intermediate CA is readable") {
				t.Errorf("error = %v, want no readable intermediate CA", err)
			}
			got, err := os.ReadFile(d.store.GetHostCertPath("h1"))
			if err != nil || !bytes.Equal(got, tc.old) {
				t.Errorf("the stored certificate changed (read error: %v)", err)
			}
			if _, err := os.Stat(d.store.GetHostKeyPath("h1")); !os.IsNotExist(err) {
				t.Errorf("stat key = %v, want no key", err)
			}
		})
	}

	// The caller gives each value, so the code does not use the old certificate.
	t.Run("no old value needed", func(t *testing.T) {
		writeOldCert(t, d, forged.CertPEM)
		cert, err := d.RenewCert(context.Background(), "h1", []string{"b.example.com"}, 240*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"h1", "b.example.com"}; !slices.Equal(cert.SANs, want) {
			t.Errorf("SANs = %v, want %v", cert.SANs, want)
		}
	})
}

func TestRenewCertTrustedOldCert(t *testing.T) {
	const lifetime = 45 * 24 * time.Hour
	d, ca := renewFixture(t)
	ica, err := ca.InitIntermediateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveIntermediateCA(ica); err != nil {
		t.Fatal(err)
	}
	fromInter, err := ica.IssueCert(&CertRequest{Hostname: "h1", SANs: []string{"a.example.com"}, Validity: lifetime})
	if err != nil {
		t.Fatal(err)
	}
	// IssueCert cannot make a certificate in the past.
	notBefore := time.Now().Add(-100 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "h1"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(lifetime),
		DNSNames:     []string{"h1", "a.example.com"},
	}, ca.Certificate, &ca.PrivateKey.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	expired := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	for name, old := range map[string][]byte{"expired": expired, "intermediate CA": fromInter.CertPEM} {
		t.Run(name, func(t *testing.T) {
			writeOldCert(t, d, old)
			cert, err := d.RenewCert(context.Background(), "h1", nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := cert.NotAfter.Sub(cert.NotBefore); got != lifetime {
				t.Errorf("lifetime = %v, want %v", got, lifetime)
			}
			if want := []string{"h1", "a.example.com"}; !slices.Equal(cert.SANs, want) {
				t.Errorf("SANs = %v, want %v", cert.SANs, want)
			}
		})
	}
}

// writeOldCert replaces the files of h1 with only this certificate.
func writeOldCert(t *testing.T, d *Deployer, certPEM []byte) {
	t.Helper()
	dir := filepath.Dir(d.store.GetHostCertPath("h1"))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.store.GetHostCertPath("h1"), certPEM, 0644); err != nil {
		t.Fatal(err)
	}
}
