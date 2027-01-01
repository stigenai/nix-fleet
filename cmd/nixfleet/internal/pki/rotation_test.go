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

func TestSystemdUnitPaths(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../x", "/x", "a/b", "a/../b", "-x", "--now", ".x", "@x", ":x", "a b", " a", "a\t", "a\n", "a\r", "a\x00", "a\x7f", "a\u0085", "a\\b", "a*", "a?", "[a]", "a%n", "a$b", "é", "a\xff"} {
		service, timer, err := SystemdUnitPaths(name)
		if service != "" || timer != "" || err == nil || !strings.Contains(err.Error(), "unsupported --unit-name") {
			t.Errorf("name %q: want refusal, got %q, %q, %v", name, service, timer, err)
		}
	}
	for _, name := range []string{"nixfleet-pki-renew", "custom-name", "_x", "9", "A.b_c:d@e", "a..b"} {
		service, timer, err := SystemdUnitPaths(name)
		if err != nil || service != "/etc/systemd/system/"+name+".service" || timer != "/etc/systemd/system/"+name+".timer" {
			t.Errorf("name %q: got %q, %q, %v", name, service, timer, err)
		}
	}
}

func TestSystemdTimerSchedule(t *testing.T) {
	for _, schedule := range []string{" ", " daily", "daily\n", "daily\nUnit=evil.service", "daily\r", "daily\t", "daily\x00", "daily\x1b", "daily\x7f", "daily\u0085", "daily\u2028", "daily\xff", "daily\\", "%n", "#x", ";x", "daily;"} {
		got, err := SystemdTimer(schedule)
		if got != "" || err == nil || !strings.Contains(err.Error(), "unsupported --schedule") {
			t.Errorf("schedule %q: want refusal, got %q, %v", schedule, got, err)
		}
	}
	for _, schedule := range []string{"", "daily", "weekly", "*-*-* 03:00:00", "Mon *-*-* 02:00:00", "Mon..Fri,Sun *-*~01/2 00:00:00.5 America/New_York", "02:00 Etc/GMT+5", "@1395716396"} {
		want := schedule
		if want == "" {
			want = "daily"
		}
		got, err := SystemdTimer(schedule)
		if err != nil || strings.Count(got, "OnCalendar=") != 1 || !strings.Contains(got, "\nOnCalendar="+want+"\n") {
			t.Errorf("schedule %q: got %q, %v", schedule, got, err)
		}
	}
}
