package pki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"time"

	"github.com/nixfleet/nixfleet/internal/inventory"
	"github.com/nixfleet/nixfleet/internal/ssh"
)

// DeployConfig configures PKI deployment
type DeployConfig struct {
	PKIDir      string   // Directory containing PKI files (default: secrets/pki)
	DestDir     string   // Destination directory on hosts (default: /etc/nixfleet/pki)
	Identities  []string // Age identity files for decryption
	Recipients  []string // Age public recipients for encryption
	TrustSystem bool     // Add CA to system trust store
	CAOnly      bool     // Only deploy CA certificate
}

// DefaultDeployConfig returns default PKI deployment config
func DefaultDeployConfig() *DeployConfig {
	return &DeployConfig{
		PKIDir:      "secrets/pki",
		DestDir:     "/etc/nixfleet/pki",
		TrustSystem: false,
		CAOnly:      false,
	}
}

// Deployer handles PKI deployment to hosts
type Deployer struct {
	store  *Store
	config *DeployConfig
}

// NewDeployer creates a new PKI deployer
func NewDeployer(config *DeployConfig) *Deployer {
	store := NewStore(config.PKIDir, config.Recipients, config.Identities)
	return &Deployer{
		store:  store,
		config: config,
	}
}

// DeployResult contains the result of deploying PKI to a host
type DeployResult struct {
	Host         string
	Success      bool
	CADeployed   bool
	CertDeployed bool
	KeyDeployed  bool
	TrustUpdated bool
	CertRenewed  bool
	Error        string
	CertInfo     *CertInfo
}

// IsEnabled checks if PKI is configured and ready for deployment
func (d *Deployer) IsEnabled() bool {
	return d.store.CAExists()
}

type deployExecer interface {
	fileExecer
	trustExecer
}

// Deploy deploys PKI to a single host
func (d *Deployer) Deploy(ctx context.Context, client deployExecer, host *inventory.Host) *DeployResult {
	result := &DeployResult{
		Host: host.Name,
	}
	if err := CheckPathName("host name", host.Name); err != nil {
		result.Error = err.Error()
		return result
	}

	// Read CA certificate
	caCertPEM, err := os.ReadFile(d.store.GetCACertPath())
	if err != nil {
		result.Error = fmt.Sprintf("reading CA certificate: %v", err)
		return result
	}

	// Create PKI directory
	dir := ssh.ShellQuote(d.config.DestDir)
	mkdirCmd := fmt.Sprintf("sudo mkdir -p -- %s && sudo chmod -- 755 %s", dir, dir)
	setupResult, err := client.Exec(ctx, mkdirCmd)
	if err != nil {
		result.Error = fmt.Sprintf("creating directory: %v", err)
		return result
	}
	if setupResult.ExitCode != 0 {
		result.Error = fmt.Sprintf("creating directory: remote exit status %d", setupResult.ExitCode)
		return result
	}

	// Deploy CA certificate
	caCertDest := d.config.DestDir + "/ca.crt"
	if err := DeployFileContent(ctx, client, caCertPEM, caCertDest, "0644"); err != nil {
		result.Error = fmt.Sprintf("deploying CA cert: %v", err)
		return result
	}
	result.CADeployed = true

	// Update system trust store if requested
	if d.config.TrustSystem {
		if err := d.updateSystemTrust(ctx, client, host.Base, caCertDest); err != nil {
			// Non-fatal, just log
			result.Error = fmt.Sprintf("warning: trust update failed: %v", err)
		} else {
			result.TrustUpdated = true
		}
	}

	// Deploy host certificate and key (unless CA-only mode)
	if !d.config.CAOnly && d.store.HostCertExists(host.Name) {
		hostCert, err := d.store.LoadHostCert(ctx, host.Name)
		if err != nil {
			result.Error = fmt.Sprintf("loading host cert: %v", err)
			return result
		}

		result.CertInfo = &CertInfo{
			Hostname:  hostCert.Hostname,
			Serial:    hostCert.Serial,
			NotBefore: hostCert.NotBefore,
			NotAfter:  hostCert.NotAfter,
			SANs:      hostCert.SANs,
		}

		// Calculate days left and status
		now := time.Now()
		result.CertInfo.DaysLeft = int(hostCert.NotAfter.Sub(now).Hours() / 24)
		switch {
		case now.After(hostCert.NotAfter):
			result.CertInfo.Status = "expired"
		case result.CertInfo.DaysLeft <= 30:
			result.CertInfo.Status = "expiring"
		default:
			result.CertInfo.Status = "valid"
		}

		// Deploy host certificate
		hostCertDest := d.config.DestDir + "/host.crt"
		if err := DeployFileContent(ctx, client, hostCert.DeployPEM(), hostCertDest, "0644"); err != nil {
			result.Error = fmt.Sprintf("deploying host cert: %v", err)
			return result
		}
		result.CertDeployed = true

		// Deploy host key (restricted permissions)
		hostKeyDest := d.config.DestDir + "/host.key"
		if err := DeployFileContent(ctx, client, hostCert.KeyPEM, hostKeyDest, "0600"); err != nil {
			result.Error = fmt.Sprintf("deploying host key: %v", err)
			return result
		}
		result.KeyDeployed = true
	}

	result.Success = true
	return result
}

// CheckRenewalNeeded returns the host certificates that need renewal. It also
// returns one error for each host whose host.crt it cannot read. A host with
// neither a host.crt entry nor a host.key.age entry has no default certificate.
// The scan skips such directories after pki revoke or pki issue --name. It also
// logs a warning and skips a directory that CheckPathName refuses.
func (d *Deployer) CheckRenewalNeeded(ctx context.Context, daysThreshold int) (needsRenewal []*RenewalInfo, unreadable []error, err error) {
	hosts, err := d.store.ListHostCerts()
	if err != nil {
		return nil, nil, err
	}

	for _, hostname := range hosts {
		if err := CheckPathName("host name", hostname); err != nil {
			log.Printf("Warning: skip PKI renewal: %v", err)
			continue
		}
		info, err := d.store.GetCertInfo(hostname)
		if errors.Is(err, fs.ErrNotExist) {
			_, certErr := os.Lstat(d.store.GetHostCertPath(hostname))
			_, keyErr := os.Lstat(d.store.GetHostKeyPath(hostname))
			if errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
				continue
			}
		}
		if err != nil {
			if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
				err = pathErr.Err
			}
			unreadable = append(unreadable, fmt.Errorf("%q: %w", hostname, err))
			continue
		}

		if info.DaysLeft <= daysThreshold {
			needsRenewal = append(needsRenewal, &RenewalInfo{
				Hostname: hostname,
				CertInfo: info,
				Reason:   fmt.Sprintf("expires in %d days", info.DaysLeft),
			})
		}
	}

	return needsRenewal, unreadable, nil
}

// RenewCert renews a host certificate. Empty sans or a zero validity keep the
// value of the old certificate, which the fleet CA must have signed.
func (d *Deployer) RenewCert(ctx context.Context, hostname string, sans []string, validity time.Duration) (*IssuedCert, error) {
	if err := CheckPathName("host name", hostname); err != nil {
		return nil, err
	}

	issuer, _, err := d.store.LoadIssuer(ctx)
	if err != nil {
		return nil, err
	}

	if len(sans) == 0 || validity == 0 {
		old, err := d.trustedCertInfo(hostname)
		switch {
		// With an explicit lifetime, a new host has no value to keep.
		case errors.Is(err, fs.ErrNotExist) && validity != 0:
		case err != nil:
			return nil, fmt.Errorf("reading the old certificate (if it is not correct, use pki issue): %w", err)
		default:
			if len(sans) == 0 {
				sans = old.SANs
				// IssueCert adds the host name as the first DNS name. Remove only
				// that entry, because an equal IP address can follow it.
				if i := slices.Index(sans, hostname); i >= 0 {
					sans = slices.Delete(sans, i, i+1)
				}
			}
			if validity == 0 {
				validity = old.NotAfter.Sub(old.NotBefore)
			}
		}
	}
	// IssueCert changes 0 to 365 days, so refuse it here.
	if validity <= 0 {
		return nil, fmt.Errorf("certificate lifetime %v is not positive", validity)
	}

	// Issue new certificate
	req := &CertRequest{
		Hostname: hostname,
		SANs:     sans,
		Validity: validity,
	}

	cert, err := issuer.IssueCert(req)
	if err != nil {
		return nil, fmt.Errorf("issuing certificate: %w", err)
	}

	// Save new certificate
	if err := d.store.SaveHostCert(cert); err != nil {
		return nil, fmt.Errorf("saving certificate: %w", err)
	}

	return cert, nil
}

// trustedCertInfo reads the old certificate of a host. A writer of the PKI
// directory can change that file, so the root CA or its intermediate must have
// signed it. It can be expired.
func (d *Deployer) trustedCertInfo(hostname string) (*CertInfo, error) {
	certPEM, err := os.ReadFile(d.store.GetHostCertPath(hostname))
	if err != nil {
		return nil, err
	}
	cert, err := decodeCertificatePEM(certPEM)
	if err != nil {
		return nil, err
	}
	// A CA certificate or the certificate of a different host is also signed.
	if cert.IsCA || cert.Subject.CommonName != hostname {
		return nil, fmt.Errorf("not a host certificate of %s", hostname)
	}
	rootPEM, err := os.ReadFile(d.store.GetCACertPath())
	if err != nil {
		return nil, fmt.Errorf("reading root CA certificate: %v", err)
	}
	root, err := decodeCertificatePEM(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("root CA certificate: %w", err)
	}
	if cert.CheckSignatureFrom(root) != nil {
		interPEM, err := os.ReadFile(d.store.GetIntermediateCertPath())
		if err != nil {
			// Use %v: with %w, RenewCert reads this as a missing old certificate.
			return nil, fmt.Errorf("the root CA did not sign it, and no intermediate CA is readable: %v", err)
		}
		inter, err := decodeCertificatePEM(interPEM)
		if err != nil {
			return nil, fmt.Errorf("intermediate CA: %w", err)
		}
		if err := inter.CheckSignatureFrom(root); err != nil {
			return nil, fmt.Errorf("the root CA did not sign the intermediate CA: %w", err)
		}
		if err := cert.CheckSignatureFrom(inter); err != nil {
			return nil, fmt.Errorf("the fleet CA did not sign it: %w", err)
		}
	}
	return ParseCertInfo(certPEM)
}

func decodeCertificatePEM(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("failed to decode PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// RenewalInfo contains information about a certificate needing renewal
type RenewalInfo struct {
	Hostname string
	CertInfo *CertInfo
	Reason   string
}

// RevokeCert marks a certificate as revoked (adds to CRL)
func (d *Deployer) RevokeCert(ctx context.Context, hostname string) error {
	if err := CheckPathName("host name", hostname); err != nil {
		return err
	}

	// For now, we implement revocation by removing the certificate
	// A full implementation would maintain a CRL
	certPath := d.store.GetHostCertPath(hostname)
	keyPath := d.store.GetHostKeyPath(hostname)

	if err := os.Remove(certPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing certificate: %w", err)
	}
	if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing key: %w", err)
	}

	// TODO: Add to CRL file for proper revocation checking
	return nil
}

// helper functions

type fileExecer interface {
	ExecSudoStdin(context.Context, string, []byte) (*ssh.ExecResult, error)
}

// DeployFileContent streams certificate material into a private temporary file.
// Both CLI and pipeline deployment use this path so private keys never enter argv.
func DeployFileContent(ctx context.Context, client fileExecer, content []byte, destPath, mode string) error {
	command := fmt.Sprintf(`set -eu
umask 077
dest=%s
[ ! -d "$dest" ]
tmp=$(mktemp -- "${dest}.tmp.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
cat > "$tmp"
chmod -- %s "$tmp"
mv -f -- "$tmp" "$dest"`, ssh.ShellQuote(destPath), ssh.ShellQuote(mode))
	result, err := client.ExecSudoStdin(ctx, command, content)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("writing %s: remote exit status %d", destPath, result.ExitCode)
	}
	return nil
}

type trustExecer interface {
	Exec(context.Context, string) (*ssh.ExecResult, error)
}

func (d *Deployer) updateSystemTrust(ctx context.Context, client trustExecer, base, caCertPath string) error {
	var updateCmd string
	switch inventory.NormalizeBase(base) {
	case inventory.BaseUbuntu:
		updateCmd = fmt.Sprintf("sudo cp -- %s /usr/local/share/ca-certificates/nixfleet-ca.crt && sudo update-ca-certificates", ssh.ShellQuote(caCertPath))
	case inventory.BaseNixOS, inventory.BaseDarwin:
		// NixOS/darwin handle this via configuration, not runtime commands
		return nil
	default:
		return fmt.Errorf("unsupported base: %s", base)
	}

	result, err := client.Exec(ctx, updateCmd)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("updating system trust: remote exit status %d", result.ExitCode)
	}
	return nil
}
