package pki

import (
	"strings"
	"testing"
)

func TestSystemdServicePaths(t *testing.T) {
	const executable = "/nix/store/abc-nixfleet-1.0/bin/nixfleet"
	const dir = "/srv/pki-1.0+test@a=b:c"
	const config = "/etc/pki/config.yaml"
	const identity = "/root/key"
	for _, field := range []string{"executable", "pki-dir", "identity", "config"} {
		t.Run(field, func(t *testing.T) {
			for _, path := range []string{"relative", "", "/p ki", "/a'", "/a\"", "/a\\b", "/%n", "/a$B", "/a,b", "/a\tb", "/a\rb", "/a\nb", "/a\x00", "/é"} {
				bin, pkiDir, cfg, id := executable, dir, config, identity
				switch field {
				case "executable":
					bin = path
				case "pki-dir":
					pkiDir = path
				case "identity":
					id = path
				case "config":
					if path == "" {
						continue
					}
					cfg = path
				}
				got, err := SystemdService(bin, cfg, pkiDir, []string{identity, id})
				if got != "" || err == nil || !strings.Contains(err.Error(), field) {
					t.Errorf("path %q: want %s error and no unit, got %v and %q", path, field, err, got)
				}
			}
		})
	}

	for _, tc := range []struct {
		config     string
		identities []string
		args       string
	}{
		{},
		{config: dir, identities: []string{dir}, args: " --identity " + dir + " --config " + dir},
	} {
		got, err := SystemdService(executable, tc.config, dir, tc.identities)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, "\nExecStart="+executable+" pki renew --pki-dir "+dir+tc.args+"\n") ||
			!strings.Contains(got, "\nReadWritePaths="+dir+"\n") {
			t.Errorf("unexpected service unit: %q", got)
		}
	}
}
