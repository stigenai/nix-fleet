package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Store manages PKI files in the secrets directory
type Store struct {
	baseDir    string   // Base directory (usually "secrets/pki")
	recipients []string // Age recipients for encryption
	identities []string // Age identity files for decryption
}

// NewStore creates a new PKI store
func NewStore(baseDir string, recipients, identities []string) *Store {
	return &Store{
		baseDir:    baseDir,
		recipients: recipients,
		identities: identities,
	}
}

// CAExists reports if a root CA exists: ca/root.crt or ca/root.key.age is
// present. It fails closed: a dangling link or a stat error also counts.
func (s *Store) CAExists() bool {
	for _, name := range []string{"root.crt", "root.key.age"} {
		if _, err := os.Lstat(filepath.Join(s.baseDir, "ca", name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// SaveCA saves the CA certificate and encrypted private key. A failed
// encryption changes no CA file.
func (s *Store) SaveCA(ca *CA) error {
	caDir := filepath.Join(s.baseDir, "ca")
	if err := os.MkdirAll(caDir, 0755); err != nil {
		return fmt.Errorf("creating CA directory: %w", err)
	}

	stage, err := os.MkdirTemp(caDir, ".pki-")
	if err != nil {
		return fmt.Errorf("create CA staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	keyPath := filepath.Join(stage, "root.key.age")
	if err := s.encryptAndSave(ca.KeyPEM, keyPath); err != nil {
		return fmt.Errorf("encrypting CA private key: %w", err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return fmt.Errorf("set CA key permissions: %w", err)
	}
	// The certificate is public, so it is not encrypted.
	if err := os.WriteFile(filepath.Join(stage, "root.crt"), ca.CertPEM, 0644); err != nil {
		return fmt.Errorf("writing CA certificate: %w", err)
	}

	// ponytail: Each rename is atomic. Use a generation directory for a group commit.
	// The certificate goes first, so a failed publish keeps the old key.
	for _, name := range []string{"root.crt", "root.key.age"} {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(caDir, name)); err != nil {
			return fmt.Errorf("publish CA file %s: %w", name, err)
		}
	}
	return nil
}

// LoadCA loads the CA from disk
func (s *Store) LoadCA(ctx context.Context) (*CA, error) {
	caDir := filepath.Join(s.baseDir, "ca")

	// Read certificate
	certPath := filepath.Join(caDir, "root.crt")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("reading CA certificate: %w", err)
	}

	// Decrypt and read private key
	keyPath := filepath.Join(caDir, "root.key.age")
	keyPEM, err := s.decryptFile(ctx, keyPath)
	if err != nil {
		return nil, fmt.Errorf("decrypting CA private key: %w", err)
	}

	return LoadCA(certPEM, keyPEM)
}

// IntermediateCAExists reports if an intermediate CA exists: ca/intermediate.crt
// or ca/intermediate.key.age is present. It fails closed: a dangling link or a
// stat error also counts.
func (s *Store) IntermediateCAExists() bool {
	for _, name := range []string{"intermediate.crt", "intermediate.key.age"} {
		if _, err := os.Lstat(filepath.Join(s.baseDir, "ca", name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// SaveIntermediateCA saves the intermediate CA certificate and encrypted private key
func (s *Store) SaveIntermediateCA(ica *IntermediateCA) error {
	caDir := filepath.Join(s.baseDir, "ca")
	if err := os.MkdirAll(caDir, 0755); err != nil {
		return fmt.Errorf("creating CA directory: %w", err)
	}

	stage, err := os.MkdirTemp(caDir, ".pki-")
	if err != nil {
		return fmt.Errorf("create CA staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	// The key goes first, so a failed encryption changes no file.
	keyPath := filepath.Join(stage, "intermediate.key.age")
	if err := s.encryptAndSave(ica.KeyPEM, keyPath); err != nil {
		return fmt.Errorf("encrypting intermediate CA private key: %w", err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return fmt.Errorf("set intermediate CA key permissions: %w", err)
	}

	// The certificate and the chain (intermediate + root) are public.
	if err := os.WriteFile(filepath.Join(stage, "intermediate.crt"), ica.CertPEM, 0644); err != nil {
		return fmt.Errorf("writing intermediate CA certificate: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stage, "chain.crt"), ica.ChainPEM, 0644); err != nil {
		return fmt.Errorf("writing CA chain: %w", err)
	}

	// ponytail: Each rename is atomic. Use a generation directory for a group commit.
	for _, name := range []string{"intermediate.crt", "chain.crt", "intermediate.key.age"} {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(caDir, name)); err != nil {
			return fmt.Errorf("publish intermediate CA file %s: %w", name, err)
		}
	}

	return nil
}

// LoadIntermediateCA loads the intermediate CA from disk
func (s *Store) LoadIntermediateCA(ctx context.Context) (*IntermediateCA, error) {
	caDir := filepath.Join(s.baseDir, "ca")

	// Read intermediate certificate
	certPath := filepath.Join(caDir, "intermediate.crt")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("reading intermediate CA certificate: %w", err)
	}

	// Read root certificate
	rootCertPath := filepath.Join(caDir, "root.crt")
	rootCertPEM, err := os.ReadFile(rootCertPath)
	if err != nil {
		return nil, fmt.Errorf("reading root CA certificate: %w", err)
	}

	// Decrypt and read private key
	keyPath := filepath.Join(caDir, "intermediate.key.age")
	keyPEM, err := s.decryptFile(ctx, keyPath)
	if err != nil {
		return nil, fmt.Errorf("decrypting intermediate CA private key: %w", err)
	}

	return LoadIntermediateCA(certPEM, keyPEM, rootCertPEM)
}

type Issuer interface {
	IssueCert(*CertRequest) (*IssuedCert, error)
	// signCSRCert signs a CSR and returns the leaf, then any intermediate.
	signCSRCert(*x509.CertificateRequest, time.Duration) ([]byte, error)
}

// LoadIssuer returns the issuer, its name, and its root certificate.
func (s *Store) LoadIssuer(ctx context.Context) (Issuer, string, *x509.Certificate, error) {
	hasIntermediate := false
	for _, name := range []string{"intermediate.crt", "intermediate.key.age"} {
		_, err := os.Lstat(filepath.Join(s.baseDir, "ca", name))
		switch {
		case err == nil:
			hasIntermediate = true
		case !os.IsNotExist(err):
			return nil, "", nil, fmt.Errorf("loading intermediate CA: %w", err)
		}
	}
	if hasIntermediate {
		ica, err := s.LoadIntermediateCA(ctx)
		if err != nil {
			return nil, "", nil, fmt.Errorf("loading intermediate CA: %w", err)
		}
		root, err := ica.GetRootCertificate()
		if err != nil {
			return nil, "", nil, fmt.Errorf("loading intermediate CA: %w", err)
		}
		if err := ica.Certificate.CheckSignatureFrom(root); err != nil {
			return nil, "", nil, fmt.Errorf("the root CA did not sign the intermediate CA: %w", err)
		}
		return ica, "intermediate CA", root, nil
	}
	ca, err := s.LoadCA(ctx)
	if err != nil {
		return nil, "", nil, fmt.Errorf("loading CA: %w", err)
	}
	return ca, "root CA", ca.Certificate, nil
}

// GetIntermediateCertPath returns the path to the intermediate CA certificate
func (s *Store) GetIntermediateCertPath() string {
	return filepath.Join(s.baseDir, "ca", "intermediate.crt")
}

// GetChainCertPath returns the path to the full certificate chain
func (s *Store) GetChainCertPath() string {
	return filepath.Join(s.baseDir, "ca", "chain.crt")
}

// CheckPathName requires one path element with printable UTF-8 characters.
// field names the value in the error.
func CheckPathName(field, name string) error {
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, "/\\") ||
		!utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return fmt.Errorf("invalid %s %q: it must be one path element of printable characters", field, name)
	}
	return nil
}

// certFileName checks both names and returns the certificate name, which is
// "host" when empty.
func certFileName(hostname, certName string) (string, error) {
	if certName == "" {
		certName = "host"
	}
	if err := CheckPathName("host name", hostname); err != nil {
		return "", err
	}
	return certName, CheckPathName("certificate name", certName)
}

// SaveHostCert saves a host certificate and encrypted private key
// Supports named certificates: secrets/pki/hosts/{hostname}/{name}.crt
// If the certificate includes a chain (from intermediate CA), saves it as {name}.chain.crt
// A chain path must not overlap a separate named certificate.
func (s *Store) SaveHostCert(cert *IssuedCert) error {
	certName, err := certFileName(cert.Hostname, cert.Name)
	if err != nil {
		return err
	}

	hostDir := filepath.Join(s.baseDir, "hosts", cert.Hostname)
	if err := os.MkdirAll(hostDir, 0755); err != nil {
		return fmt.Errorf("creating host directory: %w", err)
	}

	chainName := certName + ".chain.crt"
	if _, err := os.Lstat(filepath.Join(hostDir, certName+".chain.key.age")); !os.IsNotExist(err) {
		return fmt.Errorf("certificate chain conflict: %q may belong to a named certificate", chainName)
	}
	keyName := certName + ".key.age"
	if strings.HasSuffix(strings.ToLower(certName), ".chain") {
		_, keyErr := os.Lstat(filepath.Join(hostDir, keyName))
		if _, certErr := os.Lstat(filepath.Join(hostDir, certName+".crt")); keyErr != nil && !os.IsNotExist(certErr) {
			return fmt.Errorf("certificate chain conflict: %q may be a chain file", certName+".crt")
		}
	}

	stage, err := os.MkdirTemp(hostDir, ".pki-")
	if err != nil {
		return fmt.Errorf("create host staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	keyPath := filepath.Join(stage, keyName)
	if err := s.encryptAndSave(cert.KeyPEM, keyPath); err != nil {
		return fmt.Errorf("encrypting host private key: %w", err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return fmt.Errorf("set host key permissions: %w", err)
	}

	files := []string{keyName, certName + ".crt"}
	if err := os.WriteFile(filepath.Join(stage, files[1]), cert.CertPEM, 0644); err != nil {
		return fmt.Errorf("write staged host certificate: %w", err)
	}
	if len(cert.ChainPEM) > 0 {
		if err := os.WriteFile(filepath.Join(stage, chainName), cert.ChainPEM, 0644); err != nil {
			return fmt.Errorf("write staged certificate chain: %w", err)
		}
		files = append(files, chainName)
	}

	// ponytail: Each rename is atomic. Use a generation directory for a group commit.
	for _, name := range files {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(hostDir, name)); err != nil {
			return fmt.Errorf("publish host file %s: %w", name, err)
		}
	}
	if len(cert.ChainPEM) == 0 {
		if err := os.Remove(filepath.Join(hostDir, chainName)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove old certificate chain: %w", err)
		}
	}

	return nil
}

// LoadHostCert loads a host certificate from disk (default "host" name)
func (s *Store) LoadHostCert(ctx context.Context, hostname string) (*IssuedCert, error) {
	return s.LoadNamedCert(ctx, hostname, "host")
}

// LoadNamedCert loads a named certificate for a host
func (s *Store) LoadNamedCert(ctx context.Context, hostname, certName string) (*IssuedCert, error) {
	certName, err := certFileName(hostname, certName)
	if err != nil {
		return nil, err
	}

	hostDir := filepath.Join(s.baseDir, "hosts", hostname)

	// Read certificate
	certPath := filepath.Join(hostDir, certName+".crt")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("certificate %s/%s not found", hostname, certName)
		}
		return nil, fmt.Errorf("reading host certificate: %w", err)
	}

	// Read chain if it exists (optional)
	var chainPEM []byte
	chainPath := filepath.Join(hostDir, certName+".chain.crt")
	if chainData, err := os.ReadFile(chainPath); err == nil {
		chainPEM = chainData
	}

	// Decrypt private key
	keyPath := filepath.Join(hostDir, certName+".key.age")
	keyPEM, err := s.decryptFile(ctx, keyPath)
	if err != nil {
		return nil, fmt.Errorf("decrypting host private key: %w", err)
	}

	// Parse certificate to extract metadata
	info, err := ParseCertInfo(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parsing certificate info: %w", err)
	}

	return &IssuedCert{
		CertPEM:    certPEM,
		KeyPEM:     keyPEM,
		ChainPEM:   chainPEM,
		Hostname:   hostname,
		Name:       certName,
		Serial:     info.Serial,
		NotBefore:  info.NotBefore,
		NotAfter:   info.NotAfter,
		SANs:       info.SANs,
		Thumbprint: info.Thumbprint,
	}, nil
}

// HostCertExists checks if a host certificate exists (default "host" name)
func (s *Store) HostCertExists(hostname string) bool {
	return s.NamedCertExists(hostname, "host")
}

// NamedCertExists checks if a named certificate exists for a host
func (s *Store) NamedCertExists(hostname, certName string) bool {
	certPath := s.GetNamedCertPath(hostname, certName)
	_, err := os.Stat(certPath)
	return err == nil
}

// ListHostCerts returns a list of all hostnames with certificates
func (s *Store) ListHostCerts() ([]string, error) {
	hostDir := filepath.Join(s.baseDir, "hosts")

	entries, err := os.ReadDir(hostDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var hosts []string
	for _, entry := range entries {
		if entry.IsDir() {
			hosts = append(hosts, entry.Name())
		}
	}

	return hosts, nil
}

// ListHostNamedCerts returns all certificate names for a host
func (s *Store) ListHostNamedCerts(hostname string) ([]string, error) {
	if err := CheckPathName("host name", hostname); err != nil {
		return nil, err
	}

	hostDir := filepath.Join(s.baseDir, "hosts", hostname)

	entries, err := os.ReadDir(hostDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var certs []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".crt") {
			certName := strings.TrimSuffix(entry.Name(), ".crt")
			certs = append(certs, certName)
		}
	}

	return certs, nil
}

// LoadPublicCACert reads only valid certificate blocks from the root CA file.
func (s *Store) LoadPublicCACert() ([]byte, error) {
	data, err := os.ReadFile(s.GetCACertPath())
	if err != nil {
		return nil, err
	}
	certs := certificatePEM(data)
	if len(certs) == 0 {
		return nil, fmt.Errorf("CA file has no valid CERTIFICATE PEM block")
	}
	return certs, nil
}

// GetCACertPath returns the path to the CA certificate
func (s *Store) GetCACertPath() string {
	return filepath.Join(s.baseDir, "ca", "root.crt")
}

// GetHostCertPath returns the path to a host's default certificate
func (s *Store) GetHostCertPath(hostname string) string {
	return s.GetNamedCertPath(hostname, "host")
}

// GetNamedCertPath returns the path to a named certificate, or "" for an
// invalid name
func (s *Store) GetNamedCertPath(hostname, certName string) string {
	certName, err := certFileName(hostname, certName)
	if err != nil {
		return ""
	}
	return filepath.Join(s.baseDir, "hosts", hostname, certName+".crt")
}

// GetHostKeyPath returns the path to a host's default encrypted private key
func (s *Store) GetHostKeyPath(hostname string) string {
	return s.GetNamedKeyPath(hostname, "host")
}

// GetNamedKeyPath returns the path to a named certificate's encrypted key, or ""
// for an invalid name
func (s *Store) GetNamedKeyPath(hostname, certName string) string {
	certName, err := certFileName(hostname, certName)
	if err != nil {
		return ""
	}
	return filepath.Join(s.baseDir, "hosts", hostname, certName+".key.age")
}

// CertInfo contains parsed certificate information
type CertInfo struct {
	Hostname   string
	Name       string // Certificate name (e.g., "host", "web", "api")
	Serial     string
	NotBefore  time.Time
	NotAfter   time.Time
	SANs       []string
	Thumbprint string
	DaysLeft   int
	Status     string // "valid", "expiring", "expired"
}

// ParseCertInfo parses a PEM-encoded certificate and returns its metadata
func ParseCertInfo(certPEM []byte) (*CertInfo, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("expected a CERTIFICATE PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}

	// Collect SANs
	var sans []string
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}

	// Calculate days left and status
	now := time.Now()
	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)

	var status string
	switch {
	case now.After(cert.NotAfter):
		status = "expired"
	case daysLeft <= 30:
		status = "expiring"
	default:
		status = "valid"
	}

	return &CertInfo{
		Hostname:   cert.Subject.CommonName,
		Serial:     cert.SerialNumber.String(),
		NotBefore:  cert.NotBefore,
		NotAfter:   cert.NotAfter,
		SANs:       sans,
		Thumbprint: computeThumbprint(block.Bytes),
		DaysLeft:   daysLeft,
		Status:     status,
	}, nil
}

// GetCertInfo reads and parses a host's default certificate from disk
func (s *Store) GetCertInfo(hostname string) (*CertInfo, error) {
	return s.GetNamedCertInfo(hostname, "host")
}

// GetNamedCertInfo reads and parses a named certificate from disk
func (s *Store) GetNamedCertInfo(hostname, certName string) (*CertInfo, error) {
	certName, err := certFileName(hostname, certName)
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(s.baseDir, "hosts", hostname, certName+".crt")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	info, err := ParseCertInfo(certPEM)
	if err != nil {
		return nil, err
	}
	info.Name = certName
	return info, nil
}

// encryption helpers

func (s *Store) encryptAndSave(data []byte, path string) error {
	if len(s.recipients) == 0 {
		return fmt.Errorf("no age recipients configured")
	}

	args := []string{"--encrypt", "--armor"}
	for _, r := range s.recipients {
		args = append(args, "-r", r)
	}
	args = append(args, "-o", path)

	cmd := exec.Command("age", args...)
	cmd.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("age encrypt failed: %s", stderr.String())
	}

	return nil
}

func (s *Store) decryptFile(ctx context.Context, path string) ([]byte, error) {
	args := []string{"--decrypt"}
	for _, id := range s.identities {
		args = append(args, "-i", id)
	}
	args = append(args, path)

	cmd := exec.CommandContext(ctx, "age", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("age decrypt failed: %s", stderr.String())
	}

	return stdout.Bytes(), nil
}
