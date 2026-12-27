package pki

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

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
			if _, err := d.RenewCert(context.Background(), "h1", tc.sans, tc.validity); err == nil {
				t.Error("no error")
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
