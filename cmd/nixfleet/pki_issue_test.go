package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPKIIssueFailureExitsNonZero checks a failed issue and a failed save.
func TestPKIIssueFailureExitsNonZero(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		block bool // a file at hosts/h1 makes the save fail
	}{
		{name: "issue", args: []string{"--san", "h\u00e9.example.com"}},
		{name: "save", block: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if tc.block {
				if err := os.MkdirAll(filepath.Join(dir, "hosts"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "hosts", "h1"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"}
			out, err := runCLI(t, append(args, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), "1 of 1") {
				t.Errorf("error = %v, want 1 of 1 failed", err)
			}
			if !strings.Contains(out, "h1: FAILED") || strings.Contains(out, "Certificates issued") {
				t.Errorf("unexpected output:\n%s", out)
			}
		})
	}
}

func TestPKIIssueEndsBeforeRootCA(t *testing.T) {
	notAfter := func(t *testing.T, crt string) time.Time {
		t.Helper()
		data, err := os.ReadFile(crt)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("no PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert.NotAfter
	}

	for _, tc := range []struct {
		name, root, yaml string
		args             []string
		refused          bool
	}{
		{name: "flag", root: "1y", args: []string{"--validity", "2y"}},
		{name: "config default", root: "1y", yaml: "defaults:\n  validity: 100y\n"},
		{name: "CA near its end", root: "12h", args: []string{"--validity", "2y"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pkiDir(t)
			if out, err := runCLI(t, "pki", "init", "--force", "--validity", tc.root, "--pki-dir", dir, "--recipient", "age1x"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			args := []string{"pki", "issue", "h1", "--pki-dir", dir, "--config", pkiConfig(t, tc.yaml)}
			out, err := runCLI(t, append(args, tc.args...)...)
			crt := filepath.Join(dir, "hosts", "h1", "host.crt")
			if tc.refused {
				if err == nil || !strings.Contains(out, "expires too soon") {
					t.Errorf("error = %v, want a refusal\n%s", err, out)
				}
				if _, err := os.Stat(crt); !os.IsNotExist(err) {
					t.Errorf("host.crt exists: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			got, root := notAfter(t, crt), notAfter(t, filepath.Join(dir, "ca", "root.crt"))
			if !got.Before(root) {
				t.Errorf("host.crt ends %v, not before root.crt %v", got, root)
			}
		})
	}
}
