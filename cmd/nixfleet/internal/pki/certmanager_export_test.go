package pki

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// secretPEM returns the decoded value of one key of the secret.
func secretPEM(t *testing.T, secret *KubernetesSecret, key string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(secret.Data[key])
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestExportToK8sSecretChain(t *testing.T) {
	d, ca := renewFixture(t)
	old, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	matching := append(bytes.Clone(cert.CertPEM), ca.CertPEM...)
	leaf := bytes.TrimSuffix(cert.CertPEM, []byte("\n"))
	badBoundary := append(bytes.Clone(leaf), 'x', '\n')
	for _, tt := range []struct {
		name        string
		chain, want []byte
		hasChain    string
	}{
		{"missing", nil, cert.CertPEM, "false"},
		{"stale", append(bytes.Clone(old.CertPEM), ca.CertPEM...), cert.CertPEM, "false"},
		{"matching", matching, matching, "true"},
		{"different PEM bytes", append([]byte("\n"), matching...), cert.CertPEM, "false"},
		{"leaf only", cert.CertPEM, cert.CertPEM, "false"},
		{"leaf and key", append(bytes.Clone(cert.CertPEM), cert.KeyPEM...), cert.CertPEM, "false"},
		{"chain and key", append(bytes.Clone(matching), cert.KeyPEM...), matching, "true"},
		{"bad boundary with issuer", append(bytes.Clone(badBoundary), ca.CertPEM...), cert.CertPEM, "false"},
		{"bad boundary without issuer", badBoundary, cert.CertPEM, "false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			saved := *cert
			saved.CertPEM = leaf
			saved.ChainPEM = tt.chain
			if err := d.store.SaveHostCert(&saved); err != nil {
				t.Fatal(err)
			}
			loaded, err := d.store.LoadHostCert(t.Context(), "h1")
			if err != nil {
				t.Fatal(err)
			}
			secret, err := ExportToK8sSecret(loaded, ca.CertPEM, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(secretPEM(t, secret, "tls.crt"), tt.want) {
				t.Error("tls.crt differs from the expected PEM")
			}
			if !bytes.Equal(secretPEM(t, secret, "tls.key"), cert.KeyPEM) {
				t.Error("tls.key differs from the host key")
			}
			if got := secret.Metadata["annotations"].(map[string]string)["nixfleet.io/has-chain"]; got != tt.hasChain {
				t.Errorf("has-chain = %q, want %q", got, tt.hasChain)
			}
		})
	}
}

func TestDeployPEMWithoutLeaf(t *testing.T) {
	_, ca := renewFixture(t)
	cert := IssuedCert{ChainPEM: ca.CertPEM}
	if len(cert.DeployPEM()) != 0 {
		t.Fatal("DeployPEM returned a chain without a host leaf")
	}
}

func TestExportToK8sSecretRefusesBadLeaf(t *testing.T) {
	_, ca := renewFixture(t)
	cert, err := ca.IssueCert(&CertRequest{Hostname: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert.CertPEM)
	for name, leaf := range map[string][]byte{
		"empty":       nil,
		"wrong label": pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: block.Bytes}),
		"invalid DER": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
		"key first":   append(bytes.Clone(cert.KeyPEM), cert.CertPEM...),
	} {
		t.Run(name, func(t *testing.T) {
			bad := *cert
			bad.CertPEM = leaf
			bad.ChainPEM = append(bytes.Clone(leaf), ca.CertPEM...)
			if secret, err := ExportToK8sSecret(&bad, ca.CertPEM, "", ""); err == nil || secret != nil {
				t.Errorf("secret = %v, error = %v, want no secret and an error", secret != nil, err)
			}
		})
	}
}

func TestExportCASecretsHoldOnlyCertificates(t *testing.T) {
	d, ca := renewFixture(t)
	ica, err := ca.InitIntermediateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SaveIntermediateCA(ica); err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d.store.baseDir, "ca", name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	withKey := func(cert, key []byte) []byte { return append(bytes.Clone(cert), key...) }
	check := func(t *testing.T, secret *KubernetesSecret, key string, want []byte) {
		t.Helper()
		if !bytes.Equal(secretPEM(t, secret, key), want) {
			t.Errorf("%s differs from the expected PEM", key)
		}
	}

	for name, file := range map[string][]byte{
		"root clean":     ca.CertPEM,
		"root key block": withKey(ca.CertPEM, ca.KeyPEM),
	} {
		t.Run(name, func(t *testing.T) {
			write(t, "root.crt", file)
			loaded, err := d.store.LoadCA(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			secret, err := ExportCAToK8sSecret(loaded, "", "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, secret, "tls.crt", ca.CertPEM)
			check(t, secret, "tls.key", ca.KeyPEM)
		})
	}

	chain := append(bytes.Clone(ica.CertPEM), ca.CertPEM...)
	for name, files := range map[string]struct{ intermediate, root []byte }{
		"clean":                  {ica.CertPEM, ca.CertPEM},
		"intermediate key block": {withKey(ica.CertPEM, ica.KeyPEM), ca.CertPEM},
		"root key block":         {ica.CertPEM, withKey(ca.CertPEM, ca.KeyPEM)},
		"both key blocks":        {withKey(ica.CertPEM, ica.KeyPEM), withKey(ca.CertPEM, ca.KeyPEM)},
		"no final newline":       {bytes.TrimSuffix(ica.CertPEM, []byte("\n")), ca.CertPEM},
	} {
		t.Run("intermediate export "+name, func(t *testing.T) {
			write(t, "intermediate.crt", files.intermediate)
			write(t, "root.crt", files.root)
			loaded, err := d.store.LoadIntermediateCA(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			secret, err := ExportIntermediateCAToK8sSecret(loaded, "", "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, secret, "tls.crt", ica.CertPEM)
			check(t, secret, "ca.crt", chain)
			check(t, secret, "tls.key", ica.KeyPEM)
		})
	}
}

func TestExportCASecretsRefuseBadCertificate(t *testing.T) {
	_, ca := renewFixture(t)
	ica, err := ca.InitIntermediateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	// LoadCA refuses some of these files, so each row changes the loaded struct.
	for input, good := range map[string][]byte{
		"root":                ca.CertPEM,
		"intermediate":        ica.CertPEM,
		"intermediate's root": ica.RootCertPEM,
	} {
		block, _ := pem.Decode(good)
		wrongLabel := pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: block.Bytes})
		for name, bad := range map[string][]byte{
			"empty":                   nil,
			"wrong label":             wrongLabel,
			"wrong label then a cert": append(bytes.Clone(wrongLabel), good...),
			"invalid DER":             pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
			"key first":               append(bytes.Clone(ca.KeyPEM), good...),
		} {
			t.Run(input+" "+name, func(t *testing.T) {
				var secret *KubernetesSecret
				var err error
				switch input {
				case "root":
					changed := *ca
					changed.CertPEM = bad
					secret, err = ExportCAToK8sSecret(&changed, "", "")
				case "intermediate":
					changed := *ica
					changed.CertPEM = bad
					secret, err = ExportIntermediateCAToK8sSecret(&changed, "", "")
				default:
					changed := *ica
					changed.RootCertPEM = bad
					secret, err = ExportIntermediateCAToK8sSecret(&changed, "", "")
				}
				if err == nil || secret != nil {
					t.Errorf("secret = %v, error = %v, want no secret and an error", secret != nil, err)
				}
			})
		}
	}
}
