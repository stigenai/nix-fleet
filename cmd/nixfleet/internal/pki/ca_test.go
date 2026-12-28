package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math"
	"strings"
	"testing"
	"time"
)

func TestInitCA(t *testing.T) {
	cfg := &CAConfig{
		CommonName:   "Test CA",
		Organization: "Test Org",
		Validity:     24 * time.Hour,
	}

	ca, err := InitCA(cfg)
	if err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}

	if ca.Certificate == nil {
		t.Error("Certificate is nil")
	}
	if ca.PrivateKey == nil {
		t.Error("PrivateKey is nil")
	}
	if len(ca.CertPEM) == 0 {
		t.Error("CertPEM is empty")
	}
	if len(ca.KeyPEM) == 0 {
		t.Error("KeyPEM is empty")
	}

	// Verify certificate properties
	if ca.Certificate.Subject.CommonName != "Test CA" {
		t.Errorf("Expected CN 'Test CA', got '%s'", ca.Certificate.Subject.CommonName)
	}
	if !ca.Certificate.IsCA {
		t.Error("Certificate should be a CA")
	}
}

func TestIssueCert(t *testing.T) {
	// Create CA
	caCfg := &CAConfig{
		CommonName:   "Test CA",
		Organization: "Test Org",
		Validity:     365 * 24 * time.Hour,
	}

	ca, err := InitCA(caCfg)
	if err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}

	// Issue host cert
	req := &CertRequest{
		Hostname: "test-host",
		SANs:     []string{"test-host.local", "192.168.1.100"},
		Validity: 30 * 24 * time.Hour,
	}

	cert, err := ca.IssueCert(req)
	if err != nil {
		t.Fatalf("IssueCert failed: %v", err)
	}

	if cert.Hostname != "test-host" {
		t.Errorf("Expected hostname 'test-host', got '%s'", cert.Hostname)
	}
	if len(cert.CertPEM) == 0 {
		t.Error("CertPEM is empty")
	}
	if len(cert.KeyPEM) == 0 {
		t.Error("KeyPEM is empty")
	}

	// Verify SANs include hostname and additional SANs
	expectedSANs := map[string]bool{
		"test-host":       true,
		"test-host.local": true,
		"192.168.1.100":   true,
	}
	for _, san := range cert.SANs {
		if !expectedSANs[san] {
			t.Errorf("Unexpected SAN: %s", san)
		}
		delete(expectedSANs, san)
	}
	for san := range expectedSANs {
		t.Errorf("Missing SAN: %s", san)
	}
}

func TestVerifyCert(t *testing.T) {
	// Create CA
	caCfg := &CAConfig{
		CommonName:   "Test CA",
		Organization: "Test Org",
		Validity:     365 * 24 * time.Hour,
	}

	ca, err := InitCA(caCfg)
	if err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}

	// Issue cert
	req := &CertRequest{
		Hostname: "test-host",
		Validity: 30 * 24 * time.Hour,
	}

	cert, err := ca.IssueCert(req)
	if err != nil {
		t.Fatalf("IssueCert failed: %v", err)
	}

	// Verify should pass
	if err := ca.Verify(cert.CertPEM); err != nil {
		t.Errorf("Verify failed: %v", err)
	}
}

func TestLoadCA(t *testing.T) {
	// Create CA
	caCfg := &CAConfig{
		CommonName:   "Test CA",
		Organization: "Test Org",
		Validity:     365 * 24 * time.Hour,
	}

	ca, err := InitCA(caCfg)
	if err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}

	// Load from PEM
	loaded, err := LoadCA(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatalf("LoadCA failed: %v", err)
	}

	if loaded.Certificate.Subject.CommonName != ca.Certificate.Subject.CommonName {
		t.Error("Loaded CA has different CN")
	}
}

func TestParseCertInfo(t *testing.T) {
	// Create CA
	caCfg := DefaultCAConfig()
	ca, err := InitCA(caCfg)
	if err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}

	// Issue cert
	req := &CertRequest{
		Hostname: "info-test",
		SANs:     []string{"192.168.1.1"},
		Validity: 365 * 24 * time.Hour,
	}

	cert, err := ca.IssueCert(req)
	if err != nil {
		t.Fatalf("IssueCert failed: %v", err)
	}

	// Parse info
	info, err := ParseCertInfo(cert.CertPEM)
	if err != nil {
		t.Fatalf("ParseCertInfo failed: %v", err)
	}

	if info.Hostname != "info-test" {
		t.Errorf("Expected hostname 'info-test', got '%s'", info.Hostname)
	}
	if info.Status != "valid" {
		t.Errorf("Expected status 'valid', got '%s'", info.Status)
	}
	if info.DaysLeft < 364 || info.DaysLeft > 366 {
		t.Errorf("Expected ~365 days left, got %d", info.DaysLeft)
	}
}

func parseCertPEM(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func shortCA(t *testing.T, life time.Duration) *CA {
	t.Helper()
	ca, err := InitCA(&CAConfig{CommonName: "Short CA", Organization: "Test", Validity: life})
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestLeafEndsBeforeCA(t *testing.T) {
	const day = 24 * time.Hour
	// Each signer returns the signer CA certificate and a function that signs
	// one leaf. The function also checks IssuedCert.NotAfter.
	issued := func(t *testing.T, issue func(*CertRequest) (*IssuedCert, error)) func(time.Duration) ([]byte, error) {
		return func(validity time.Duration) ([]byte, error) {
			cert, err := issue(&CertRequest{Hostname: "h1", Validity: validity})
			if err != nil {
				if cert != nil {
					t.Error("certificate returned with an error")
				}
				return nil, err
			}
			got := parseCertPEM(t, cert.CertPEM).NotAfter
			if d := cert.NotAfter.Sub(got); d < 0 || d >= time.Second {
				t.Errorf("IssuedCert.NotAfter = %v, certificate ends %v", cert.NotAfter, got)
			}
			return cert.CertPEM, nil
		}
	}
	signers := map[string]func(*testing.T, time.Duration) (*x509.Certificate, func(time.Duration) ([]byte, error)){
		"root": func(t *testing.T, life time.Duration) (*x509.Certificate, func(time.Duration) ([]byte, error)) {
			ca := shortCA(t, life)
			return ca.Certificate, issued(t, ca.IssueCert)
		},
		"intermediate": func(t *testing.T, life time.Duration) (*x509.Certificate, func(time.Duration) ([]byte, error)) {
			ica, err := shortCA(t, 3650*day).InitIntermediateCA(&IntermediateCAConfig{CommonName: "Short ICA", Validity: life})
			if err != nil {
				t.Fatal(err)
			}
			return ica.Certificate, issued(t, ica.IssueCert)
		},
		"csr": func(t *testing.T, life time.Duration) (*x509.Certificate, func(time.Duration) ([]byte, error)) {
			cfg := DefaultCertManagerConfig()
			cfg.AllowedDNS = []string{"host.example.com"}
			cfg.MaxValidity = 36500 * day
			ca := shortCA(t, life)
			w := NewCertManagerWebhook(ca, cfg)
			csrPEM, _ := makeCSR(t, csrOpts{cn: "host.example.com", dns: []string{"host.example.com"}})
			return ca.Certificate, func(validity time.Duration) ([]byte, error) { return w.SignCSR(csrPEM, validity) }
		},
	}

	for name, signer := range signers {
		t.Run(name, func(t *testing.T) {
			ca, sign := signer(t, 365*day)
			certPEM, err := sign(730 * day)
			if err != nil {
				t.Fatal(err)
			}
			if got := parseCertPEM(t, certPEM).NotAfter; !got.Before(ca.NotAfter) {
				t.Errorf("certificate ends %v, not before the CA end %v", got, ca.NotAfter)
			}

			certPEM, err = sign(30 * day)
			if err != nil {
				t.Fatal(err)
			}
			cert := parseCertPEM(t, certPEM)
			if got := cert.NotAfter.Sub(cert.NotBefore); got != 30*day {
				t.Errorf("lifetime = %v, want 30 days", got)
			}

			_, sign = signer(t, 12*time.Hour)
			certPEM, err = sign(730 * day)
			if err == nil || certPEM != nil {
				t.Errorf("12h CA: certificate = %d bytes, error = %v, want a refusal", len(certPEM), err)
			}
		})
	}

	t.Run("default validity", func(t *testing.T) {
		cert, err := shortCA(t, 3650*day).IssueCert(&CertRequest{Hostname: "h1"})
		if err != nil {
			t.Fatal(err)
		}
		if got := cert.NotAfter.Sub(cert.NotBefore); got != 365*day {
			t.Errorf("lifetime = %v, want 365 days", got)
		}
	})
}

func TestIntermediateEndsBeforeRoot(t *testing.T) {
	const day = 24 * time.Hour
	cfg := &IntermediateCAConfig{CommonName: "ICA", Validity: 5 * 365 * day}

	root := shortCA(t, 365*day)
	ica, err := root.InitIntermediateCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := ica.Certificate.NotAfter; !got.Before(root.Certificate.NotAfter) {
		t.Errorf("intermediate ends %v, not before the root end %v", got, root.Certificate.NotAfter)
	}

	if ica, err := shortCA(t, 12*time.Hour).InitIntermediateCA(cfg); err == nil || ica != nil {
		t.Errorf("12h root: intermediate = %v, error = %v, want a refusal", ica, err)
	}
}

func TestCapValidity(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		left, request, want time.Duration // want 0 = refused
	}{
		{30 * day, 10 * day, 10 * day},
		{30 * day, 30 * day, 30 * day},
		{30 * day, 30*day + 1, 29 * day},
		{30 * day, 36500 * day, 29 * day},
		{30 * day, math.MaxInt64, 29 * day},
		{20 * time.Hour, 10 * time.Hour, 10 * time.Hour},
		{day, 25 * time.Hour, 0},
		{20 * time.Hour, 21 * time.Hour, 0},
		{-time.Hour, time.Hour, 0},
	} {
		signer := &x509.Certificate{Subject: pkix.Name{CommonName: "Edge CA"}, NotAfter: now.Add(tc.left)}
		got, err := capValidity(signer, now, tc.request)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("left %v, request %v: got %v, %v, want %v", tc.left, tc.request, got, err, tc.want)
		}
		if err != nil && (!strings.Contains(err.Error(), "Edge CA") || !strings.Contains(err.Error(), "expires too soon")) {
			t.Errorf("error = %v", err)
		}
	}
}
