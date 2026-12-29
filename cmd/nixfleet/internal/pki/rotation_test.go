package pki

import (
	"strings"
	"testing"
)

func TestSystemdServicePaths(t *testing.T) {
	const executable = "/nix/store/abc-nixfleet-1.0/bin/nixfleet"
	const dir = "/srv/pki-1.0+test@a=b:c"
	const identity = "/root/key"
	for _, field := range []string{"executable", "pki-dir", "identity"} {
		t.Run(field, func(t *testing.T) {
			for _, path := range []string{"relative", "", "/p ki", "/a'", "/a\"", "/a\\b", "/%n", "/a$B", "/a,b", "/a\tb", "/a\rb", "/a\nb", "/a\x00", "/é"} {
				bin, pkiDir, id := executable, dir, identity
				switch field {
				case "executable":
					bin = path
				case "pki-dir":
					pkiDir = path
				case "identity":
					id = path
				}
				got, err := SystemdService(bin, pkiDir, []string{identity, id}, []string{"age1x"})
				if got != "" || err == nil || !strings.Contains(err.Error(), field) {
					t.Errorf("path %q: want %s error and no unit, got %v and %q", path, field, err, got)
				}
			}
		})
	}

	for _, tc := range []struct {
		identities []string
		args       string
	}{
		{},
		{identities: []string{dir}, args: " --identity " + dir},
	} {
		got, err := SystemdService(executable, dir, tc.identities, []string{"age1x"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, "\nExecStart="+executable+" pki renew --pki-dir "+dir+tc.args+" --recipient age1x\n") ||
			!strings.Contains(got, "\nReadWritePaths="+dir+"\n") {
			t.Errorf("unexpected service unit: %q", got)
		}
	}
}
