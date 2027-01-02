package pki

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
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
