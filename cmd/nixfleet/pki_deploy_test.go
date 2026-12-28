package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPKIDeployHostFailure checks that a host failure makes the command fail,
// and that the summary counts each failed host one time.
func TestPKIDeployHostFailure(t *testing.T) {
	const badHost = "  h2:\n    addr: 127.0.0.1\n    base: ubuntu\n    ssh_user: root\n    ssh_port: 1\n"
	for _, tc := range []struct {
		name    string
		fail    []string // the host refuses a command that contains one of these
		noCert  bool
		badKey  bool
		hosts   string // more inventory hosts
		args    []string
		want    string // a part of the output
		summary string
		sent    string // the last file that the host must get
		notSent string
	}{
		{name: "ok", want: "Host key:", summary: "1 succeeded, 0 failed", sent: "/host.key"},
		{name: "no host certificate", noCert: true, want: "No host certificate found", summary: "1 succeeded, 0 failed", sent: "/ca.crt", notSent: "/host.crt"},
		{name: "ca only", args: []string{"--ca-only"}, badKey: true, want: "CA cert:", summary: "1 succeeded, 0 failed", sent: "/ca.crt", notSent: "/host.crt"},
		{name: "trust warning", args: []string{"--trust-system"}, fail: []string{"update-ca-certificates"}, want: "Warning: failed to update system trust", summary: "1 succeeded, 0 failed", sent: "/host.key"},
		{name: "directory", fail: []string{"mkdir -p"}, want: "Failed to create directory", summary: "0 succeeded, 1 failed", notSent: "/ca.crt"},
		{name: "ca certificate", fail: []string{"/ca.crt"}, want: "Failed to deploy CA cert", summary: "0 succeeded, 1 failed", notSent: "/host.crt"},
		{name: "load", badKey: true, want: "Failed to load host cert", summary: "0 succeeded, 1 failed", sent: "/ca.crt", notSent: "/host.crt"},
		{name: "host certificate", fail: []string{"/host.crt"}, want: "Failed to deploy host cert", summary: "0 succeeded, 1 failed", notSent: "/host.key"},
		{name: "host key", fail: []string{"/host.key"}, want: "Failed to deploy host key", summary: "0 succeeded, 1 failed", sent: "/host.crt"},
		{name: "one of two hosts", hosts: badHost, want: "Connection failed", summary: "1 succeeded, 1 failed", sent: "/host.key"},
		{name: "invalid host name", hosts: strings.Replace(badHost, "h2", `a\b`, 1), want: `invalid host name "a\\b"`, summary: "1 succeeded, 1 failed", sent: "/host.key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := os.Getenv("PATH")
			inventory, record := fakeHost(t, tc.fail...)
			t.Setenv("PATH", path) // the fake age of pkiDir needs cat
			dir := pkiDir(t)
			if !tc.noCert {
				if out, err := runCLI(t, "pki", "issue", "h1", "--pki-dir", dir, "--recipient", "age1x"); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
			}
			if tc.badKey {
				if err := os.Remove(filepath.Join(dir, "hosts", "h1", "host.key.age")); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hosts != "" {
				data, err := os.ReadFile(inventory)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(inventory, append(data, tc.hosts...), 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"-i", inventory, "pki", "deploy", "--pki-dir", dir, "--identity", "key.txt"}
			out, err := runCLI(t, append(args, tc.args...)...)
			if strings.HasSuffix(tc.summary, " 0 failed") {
				if err != nil {
					t.Errorf("error = %v, want none", err)
				}
			} else if err == nil || err.Error() != "1 host(s) failed" {
				t.Errorf("error = %v, want 1 host(s) failed", err)
			}
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "Summary: "+tc.summary+"\n") {
				t.Errorf("output has no %q or %q:\n%s", tc.want, tc.summary, out)
			}
			if tc.name == "trust warning" && strings.Contains(out, "System trust updated") {
				t.Errorf("false trust success:\n%s", out)
			}
			sent := strings.Join(record(), "\n")
			if !strings.Contains(sent, tc.sent) || tc.notSent != "" && strings.Contains(sent, tc.notSent) {
				t.Errorf("want %q and not %q in the commands:\n%s", tc.sent, tc.notSent, sent)
			}
		})
	}
}
