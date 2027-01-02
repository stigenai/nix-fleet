package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/inventory"
	"github.com/nixfleet/nixfleet/internal/state"
	"gopkg.in/yaml.v3"
)

// testHash and otherHash have the length of a sha256sum digest.
var testHash, otherHash = strings.Repeat("0123456789abcdef", 4), strings.Repeat("f", 64)

const testImage = "ghcr.io/stigenai/k0s-kairos/base:v4.9.2@sha256:0000000000000000000000000000000000000000000000000000000000000000"

// failureInventory writes the named hosts, all of one base. "bad" refuses the
// connection. Each other name reaches the fakeHost server. The server gives
// sickReplies to "sick".
func failureInventory(t *testing.T, fake, base string, names ...string) string {
	t.Helper()
	data, err := os.ReadFile(fake)
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Hosts map[string]map[string]any `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	port := inv.Hosts["h1"]["ssh_port"]
	inv.Hosts = map[string]map[string]any{}
	for _, name := range names {
		h := map[string]any{"addr": "127.0.0.1", "base": base, "ssh_user": "root", "ssh_port": port}
		if name == "bad" {
			h["ssh_port"] = closed
		}
		if name == "sick" {
			h["ssh_user"] = "sick"
		}
		inv.Hosts[name] = h
	}
	if data, err = yaml.Marshal(inv); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hosts.yaml")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func count(commands []string, part string) int {
	n := 0
	for _, c := range commands {
		if strings.Contains(c, part) {
			n++
		}
	}
	return n
}

// writtenState returns the state document that the last state write sent.
func writtenState(t *testing.T, commands []string) state.HostState {
	t.Helper()
	for _, c := range slices.Backward(commands) {
		parts := strings.Split(c, "NIXFLEET_STATE")
		if len(parts) != 3 {
			continue
		}
		var hs state.HostState
		if err := json.NewDecoder(strings.NewReader(parts[1][strings.Index(parts[1], "{"):])).Decode(&hs); err != nil {
			t.Fatal(err)
		}
		return hs
	}
	t.Fatalf("no state write in %q", commands)
	return state.HostState{}
}

// permissionDrift makes the host report each path with mode 600, not 644.
func permissionDrift(t *testing.T, paths ...string) [][2]string {
	t.Helper()
	files := map[string]state.FileState{}
	replies := [][2]string{}
	for _, p := range paths {
		files[p] = state.FileState{Path: p, Hash: testHash, Mode: "644", Owner: "root", Group: "root"}
	}
	doc, err := json.Marshal(map[string]any{"managed_files": files})
	if err != nil {
		t.Fatal(err)
	}
	return append(replies,
		[2]string{"then cat ", string(doc)},
		[2]string{"sha256sum ", testHash + "  f\n"},
		[2]string{"stat ", "600 root root\n"})
}

func TestHostFailures(t *testing.T) {
	t.Cleanup(func() { rootCmd(); fakeReplies = nil })

	rebootRequired := [][2]string{{"/var/run/reboot-required &&", "yes\n"}}
	apply := []string{"os-update", "apply", "--reboot"}
	osRollback := []string{"os-update", "rollback", "--yes", "--reboot", "--to", testImage}
	cacheArgs := []string{"cache", "configure", "--cache-url", "http://cache.invalid"}
	hold := []string{"os-update", "hold", "curl"}
	unhold := []string{"os-update", "unhold", "curl"}
	policy := []string{"os-update", "policy"}
	check := []string{"os-update", "check"}

	run := func(t *testing.T, fail []string, base string, hosts []string, replies [][2]string, args []string) (string, []string, error) {
		t.Helper()
		fakeReplies = replies
		fake, record := fakeHost(t, fail...)
		out, err := runCLI(t, append([]string{"-i", failureInventory(t, fake, base, hosts...), "-f", t.TempDir()}, args...)...)
		return out, record(), err
	}
	wantFailed := func(t *testing.T, out string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v\n%s", want, err, out)
		}
	}

	for _, tt := range []struct {
		name    string
		base    string
		args    []string
		fail    string
		replies [][2]string
		summary string // printed when both hosts fail
		success string // printed when one host succeeds
	}{
		{"Rollback", "ubuntu", []string{"rollback", "--fail-on-error"}, "--rollback", nil, "", ""},
		{"Apply", "ubuntu", apply, "shutdown -r +5", rebootRequired, "0 updated, 2 failed", "1 updated, 0 failed"},
		{"Apply/no-delay", "ubuntu", append(slices.Clone(apply), "--reboot-delay", "0s"), "shutdown -r +1", rebootRequired, "0 updated, 2 failed", "1 updated, 0 failed"},
		{"Apply/upgrade", "ubuntu", apply, "apt-get upgrade", nil, "0 updated, 2 failed", "1 updated, 0 failed"},
		{"OSRollback", "kairos", osRollback, "shutdown -r +5", nil, "0 rolled back, 0 skipped, 2 failed", "1 rolled back, 0 skipped, 0 failed"},
		{"OSRollback/no-delay", "kairos", append(slices.Clone(osRollback), "--reboot-delay", "0s"), "shutdown -r +1", nil, "0 rolled back, 0 skipped, 2 failed", "1 rolled back, 0 skipped, 0 failed"},
		{"Check", "ubuntu", check, "apt-get update", nil, "", ""},
		{"Check/kairos", "kairos", check, "kairos-agent state", nil, "", ""},
		{"Policy", "ubuntu", policy, "20auto-upgrades", nil, "", ""},
		{"Hold", "ubuntu", hold, "apt-mark hold", nil, "", ""},
		{"Unhold", "ubuntu", unhold, "apt-mark unhold", nil, "", ""},
		{"Cache", "ubuntu", cacheArgs, "nixfleet-cache.conf", nil, "", ""},
		{"Cache/darwin restart", "darwin", cacheArgs, "launchctl kickstart", nil, "", ""},
		{"SecretsDeploy", "ubuntu", []string{"secrets", "deploy"}, "echo ok", [][2]string{{"echo ok", "ok\n"}}, "", ""},
		{"DriftCheck", "ubuntu", []string{"drift", "check"}, "then cat ", nil, "", ""},
		{"DriftFix", "ubuntu", []string{"drift", "fix"}, "then cat ", nil, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, commands, err := run(t, []string{tt.fail}, tt.base, []string{"bad", "h1"}, tt.replies, tt.args)
			wantFailed(t, out, err, "2 host(s) failed")
			if count(commands, tt.fail) == 0 || !strings.Contains(out, "bad") || !strings.Contains(out, "h1") || !strings.Contains(out, tt.summary) {
				t.Fatalf("sent %q\n%s", commands, out)
			}

			if strings.Contains(out, "No drift detected across all hosts") {
				t.Fatalf("clean result after a failure:\n%s", out)
			}

			// A connection failure alone, and later work on the good host.
			out, commands, err = run(t, nil, tt.base, []string{"bad", "h1"}, tt.replies, tt.args)
			wantFailed(t, out, err, "1 host(s) failed")
			if count(commands, tt.fail) == 0 {
				t.Fatalf("the good host got no %q: %q\n%s", tt.fail, commands, out)
			}

			_, commands, _ = run(t, []string{tt.fail}, tt.base, []string{"h1"}, tt.replies, tt.args)
			one := count(commands, tt.fail)

			// The failed operation on one host does not stop the next host.
			out, commands, err = run(t, []string{tt.fail}, tt.base, []string{"h1", "h2"}, tt.replies, tt.args)
			wantFailed(t, out, err, "2 host(s) failed")
			if count(commands, tt.fail) != 2*one {
				t.Fatalf("want %q %d times: %q\n%s", tt.fail, 2*one, commands, out)
			}

			if out, _, err := run(t, nil, tt.base, []string{"h1"}, tt.replies, tt.args); err != nil || !strings.Contains(out, tt.success) {
				t.Fatalf("success: want %q: %v\n%s", tt.success, err, out)
			}
		})
	}

	t.Run("Rollback/legacy and state warning", func(t *testing.T) {
		if out, _, err := run(t, []string{"--rollback"}, "ubuntu", []string{"bad", "h1"}, nil, []string{"rollback"}); err != nil {
			t.Fatalf("legacy exit: %v\n%s", err, out)
		}
		out, _, err := run(t, []string{"then cat "}, "ubuntu", []string{"h1"}, nil, []string{"rollback", "--fail-on-error"})
		if err != nil || !strings.Contains(out, "Warning") {
			t.Fatalf("state warning: %v\n%s", err, out)
		}
	})

	t.Run("no reboot request", func(t *testing.T) {
		for _, tt := range []struct {
			args    []string
			replies [][2]string
		}{
			{[]string{"os-update", "apply"}, rebootRequired},
			{apply, nil},
			// A Kairos rollback always needs a reboot, so only the flag can be absent.
			{[]string{"os-update", "rollback", "--yes", "--to", testImage}, nil},
		} {
			base := "ubuntu"
			if tt.args[1] == "rollback" {
				base = "kairos"
			}
			out, commands, err := run(t, []string{"shutdown -r"}, base, []string{"h1"}, tt.replies, tt.args)
			if err != nil || count(commands, "shutdown -r") != 0 {
				t.Fatalf("%q: %v %q\n%s", tt.args, err, commands, out)
			}
		}
	})

	t.Run("canary", func(t *testing.T) {
		for _, fail := range []string{"apt-get upgrade", "shutdown -r"} {
			args := append(slices.Clone(apply), "--strategy", "canary", "--canary-percent", "50")
			out, commands, err := run(t, []string{fail}, "ubuntu", []string{"h1", "h2"}, rebootRequired, args)
			wantFailed(t, out, err, "canary batch had 1 failure(s)")
			if n := count(commands, "apt-get upgrade"); n != 1 {
				t.Fatalf("%q: %d upgrades\n%s", fail, n, out)
			}
		}
	})

	t.Run("skips", func(t *testing.T) {
		for _, tt := range []struct {
			base string
			args []string
		}{
			{inventory.BaseNixOS, check},
			{inventory.BaseNixOS, apply},
			{inventory.BaseNixOS, policy},
			{inventory.BaseNixOS, hold},
			{inventory.BaseNixOS, unhold},
			{"darwin", check},
			{"ubuntu", osRollback},
		} {
			if out, _, err := run(t, nil, tt.base, []string{"bad"}, nil, tt.args); err != nil {
				t.Fatalf("%s %q: %v\n%s", tt.base, tt.args, err, out)
			}
		}
	})

	t.Run("invalid policy", func(t *testing.T) {
		out, _, err := run(t, nil, "ubuntu", []string{"h1"}, nil, []string{"os-update", "policy", "--set", "nope"})
		if err == nil {
			t.Fatalf("no error\n%s", out)
		}
	})

	t.Run("lost connection", func(t *testing.T) {
		for _, tt := range []struct {
			base string
			args []string
			part string
		}{
			{"darwin", cacheArgs, "launchctl kickstart"},
			{"ubuntu", []string{"secrets", "deploy"}, "echo ok"},
		} {
			out, _, err := run(t, nil, tt.base, []string{"h1"}, [][2]string{{tt.part, dropReply}}, tt.args)
			wantFailed(t, out, err, "1 host(s) failed")
		}
	})

	t.Run("SecretsDeploy/unexpected output", func(t *testing.T) {
		out, _, err := run(t, nil, "ubuntu", []string{"h1"}, [][2]string{{"echo ok", "no\n"}}, []string{"secrets", "deploy"})
		wantFailed(t, out, err, "1 host(s) failed")
	})

	t.Run("Apply/cleanup", func(t *testing.T) {
		out, commands, err := run(t, []string{"shutdown -r"}, "ubuntu", []string{"h1"}, rebootRequired, apply)
		wantFailed(t, out, err, "1 host(s) failed")
		if count(commands, "apt-get autoremove") != 1 {
			t.Fatalf("no cleanup after a failed reboot request: %q", commands)
		}
		out, _, err = run(t, []string{"apt-get autoremove"}, "ubuntu", []string{"h1"}, nil, append(slices.Clone(apply), "--verbose"))
		if err != nil || !strings.Contains(out, "Cleanup warning") {
			t.Fatalf("cleanup warning: %v\n%s", err, out)
		}
	})

	t.Run("drift probe", func(t *testing.T) {
		for _, tt := range []struct {
			name  string
			fail  []string
			reply [2]string
		}{
			{"stat exit status", []string{"stat "}, [2]string{}},
			{"stat lost", nil, [2]string{"stat ", dropReply}},
			{"stat output", nil, [2]string{"stat ", "\n"}},
			{"stat one field", nil, [2]string{"stat ", "600\n"}},
			{"stat two fields", nil, [2]string{"stat ", "600 root\n"}},
			{"hash lost", nil, [2]string{"sha256sum ", dropReply}},
		} {
			for _, verb := range []string{"check", "fix"} {
				t.Run(tt.name+"/"+verb, func(t *testing.T) {
					replies := permissionDrift(t, "/etc/x")
					if tt.reply[0] != "" {
						replies = append([][2]string{tt.reply}, replies...)
					}
					out, commands, err := run(t, tt.fail, "ubuntu", []string{"h1"}, replies, []string{"drift", verb})
					wantFailed(t, out, err, "1 host(s) failed")
					if strings.HasSuffix(tt.name, "lost") && strings.Contains(out, "no mode and owner") {
						t.Fatalf("the cause is lost:\n%s", out)
					}
					if count(commands, "chmod") != 0 || count(commands, "NIXFLEET_STATE") != 0 ||
						strings.Contains(out, "DRIFT DETECTED") || strings.Contains(out, "No drift") {
						t.Fatalf("sent %q\n%s", commands, out)
					}
				})
			}
		}
		out, _, err := run(t, []string{"sha256sum "}, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x"), []string{"drift", "check"})
		if err != nil || !strings.Contains(out, "/etc/x: missing") {
			t.Fatalf("absent file: %v\n%s", err, out)
		}
	})

	// macOS stat has no -c. Only a command with the BSD form gets a mode.
	t.Run("drift on macOS stat", func(t *testing.T) {
		for _, verb := range []string{"check", "fix"} {
			replies := append([][2]string{{"stat -f ", "600 root root\n"}, {"stat ", "\n"}}, permissionDrift(t, "/etc/x")...)
			out, commands, err := run(t, nil, "darwin", []string{"h1"}, replies, []string{"drift", verb})
			if err != nil || !strings.Contains(out, "/etc/x") || count(commands, "stat -L") != 0 {
				t.Fatalf("%s: %v %q\n%s", verb, err, commands, out)
			}
			if verb == "fix" && count(commands, `chmod -- '\''644'\'' '\''/etc/x'\''`) != 1 {
				t.Fatalf("no repair: %q\n%s", commands, out)
			}
		}
	})

	t.Run("DriftCheck/drift alone", func(t *testing.T) {
		for _, fail := range [][]string{nil, {"NIXFLEET_STATE"}} {
			out, _, err := run(t, fail, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x"), []string{"drift", "check"})
			if err != nil || !strings.Contains(out, "DRIFT DETECTED") || !strings.Contains(out, "Total: 1 file(s) with drift") {
				t.Fatalf("%q: %v\n%s", fail, err, out)
			}
		}
	})

	fix := []string{"drift", "fix"}
	t.Run("drift summaries", func(t *testing.T) {
		clean := append([][2]string{{"stat ", "644 root root\n"}}, permissionDrift(t, "/etc/x")...)
		changed := append([][2]string{{"sha256sum ", otherHash + "  f\n"}}, clean...)
		two := permissionDrift(t, "/etc/x", "/etc/y")
		twoChanged := append([][2]string{{"sha256sum ", otherHash + "  f\n"}}, two...)
		for _, tt := range []struct {
			args    []string
			replies [][2]string
			want    string
			drifted []string // paths in the saved state
		}{
			{[]string{"drift", "check"}, clean, "No drift detected across all hosts", nil},
			{fix, clean, "h1: no drift to fix", nil},
			{fix, changed, "h1: 0 fixed, 1 require re-apply", []string{"/etc/x"}},
			{fix, permissionDrift(t, "/etc/x"), "h1: 1 fixed, 0 require re-apply", nil},
			{fix, two, "h1: 2 fixed, 0 require re-apply", nil},
			{fix, twoChanged, "h1: 0 fixed, 2 require re-apply", []string{"/etc/x", "/etc/y"}},
			{fix, append([][2]string{{"sha256sum ", "\n"}}, two...), "h1: 0 fixed, 2 require re-apply", []string{"/etc/x", "/etc/y"}},
			{fix, append([][2]string{{"sha256sum ", "\n"}}, clean...), "h1: 0 fixed, 1 require re-apply", []string{"/etc/x"}},
		} {
			out, commands, err := run(t, nil, "ubuntu", []string{"h1"}, tt.replies, tt.args)
			if err != nil || !strings.Contains(out, tt.want) {
				t.Fatalf("want %q: %v\n%s", tt.want, err, out)
			}
			hs := writtenState(t, commands)
			slices.Sort(hs.DriftFiles)
			if hs.DriftDetected != (tt.drifted != nil) || !slices.Equal(hs.DriftFiles, tt.drifted) {
				t.Fatalf("%q: state: %v %q", tt.want, hs.DriftDetected, hs.DriftFiles)
			}
		}
	})

	for _, step := range []string{`chmod -- '\''644'\'' '\''/etc/x'\''`, `chown -- '\''root:root'\'' '\''/etc/x'\''`} {
		t.Run("DriftFix/"+step, func(t *testing.T) {
			replies := permissionDrift(t, "/etc/x", "/etc/y")
			out, commands, err := run(t, []string{step}, "ubuntu", []string{"h1"}, replies, fix)
			wantFailed(t, out, err, "1 host(s) failed")
			if strings.Contains(out, "fixed permissions on /etc/x") || strings.Contains(out, "no drift") ||
				!strings.Contains(out, "failed to fix /etc/x") || !strings.Contains(out, "fixed permissions on /etc/y") {
				t.Fatalf("output:\n%s", out)
			}
			if strings.HasPrefix(step, "chmod") && count(commands, `chown -- '\''root:root'\'' '\''/etc/x'\''`) != 0 {
				t.Fatalf("chown after a failed chmod: %q", commands)
			}
			if hs := writtenState(t, commands); !hs.DriftDetected || !slices.Equal(hs.DriftFiles, []string{"/etc/x"}) {
				t.Fatalf("state: %v %q", hs.DriftDetected, hs.DriftFiles)
			}
		})
	}

	t.Run("DriftFix/two files, one host", func(t *testing.T) {
		out, commands, err := run(t, []string{`chmod -- '\''644'\'' `}, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x", "/etc/y"), fix)
		wantFailed(t, out, err, "1 host(s) failed")
		if count(commands, `chmod -- '\''644'\'' '\''/etc/`) != 2 || !strings.Contains(out, "h1: 0 fixed, 0 require re-apply, 2 failed") {
			t.Fatalf("sent %q\n%s", commands, out)
		}
		if hs := writtenState(t, commands); !hs.DriftDetected || len(hs.DriftFiles) != 2 {
			t.Fatalf("state: %v %q", hs.DriftDetected, hs.DriftFiles)
		}
	})

	t.Run("DriftFix/filtered keeps other drift", func(t *testing.T) {
		for _, tt := range []struct {
			file     string
			fail     []string
			repaired int // chmod commands for /etc/x
			drifted  []string
		}{
			{"/etc/x", nil, 1, []string{"/etc/y"}},
			{"/etc/none", nil, 0, []string{"/etc/x", "/etc/y"}},
			{"/etc/x", []string{`chmod -- '\''644'\'' `}, 1, []string{"/etc/x", "/etc/y"}},
		} {
			args := append(slices.Clone(fix), "--files", tt.file)
			out, commands, err := run(t, tt.fail, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x", "/etc/y"), args)
			if (err != nil) != (tt.fail != nil) {
				t.Fatalf("%s %q: %v\n%s", tt.file, tt.fail, err, out)
			}
			if count(commands, `chmod -- '\''644'\'' '\''/etc/x'\''`) != tt.repaired || count(commands, `chmod -- '\''644'\'' '\''/etc/y'\''`) != 0 {
				t.Fatalf("%s: sent %q", tt.file, commands)
			}
			hs := writtenState(t, commands)
			slices.Sort(hs.DriftFiles)
			if !hs.DriftDetected || !slices.Equal(hs.DriftFiles, tt.drifted) {
				t.Fatalf("%s %q: state: %v %q", tt.file, tt.fail, hs.DriftDetected, hs.DriftFiles)
			}
		}
		args := append(slices.Clone(fix), "--files", "/etc/x", "--dry-run")
		out, commands, err := run(t, nil, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x", "/etc/y"), args)
		if err != nil || strings.Contains(out, "would fix /etc/y") || !strings.Contains(out, "would fix /etc/x") ||
			count(commands, `chmod -- '\''644'\''`) != 0 || count(commands, "NIXFLEET_STATE") != 0 {
			t.Fatalf("dry run: %v %q\n%s", err, commands, out)
		}
	})

	t.Run("DriftFix/success", func(t *testing.T) {
		out, commands, err := run(t, nil, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x"), fix)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if hs := writtenState(t, commands); hs.DriftDetected || len(hs.DriftFiles) != 0 {
			t.Fatalf("state: %v %q", hs.DriftDetected, hs.DriftFiles)
		}
		filtered := append(slices.Clone(fix), "--files", "/etc/none")
		if out, commands, err = run(t, []string{`chmod -- '\''644'\''`}, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x"), filtered); err != nil || count(commands, `chmod -- '\''644'\''`) != 0 {
			t.Fatalf("filtered: %v %q\n%s", err, commands, out)
		}
		if out, _, err = run(t, []string{"NIXFLEET_STATE"}, "ubuntu", []string{"h1"}, permissionDrift(t, "/etc/x"), fix); err != nil {
			t.Fatalf("state save warning: %v\n%s", err, out)
		}
	})
}

func TestReportHostFailures(t *testing.T) {
	t.Cleanup(func() { rootCmd(); fakeReplies, sickReplies = nil, nil })

	// nix fails the build of each host whose name starts with "broken".
	const nixStub = `#!/bin/sh
case "$*" in
*path-info*) echo '[{"closureSize":1048576}]' ;;
*Configurations.broken*) echo boom >&2; exit 1 ;;
build*) echo /nix/store/good-system ;;
*) exit 1 ;;
esac
`
	run := func(t *testing.T, hosts []string, good, sick [][2]string, args ...string) (string, error) {
		t.Helper()
		fakeReplies, sickReplies = good, sick
		fake, _ := fakeHost(t)
		if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), "nix"), []byte(nixStub), 0700); err != nil {
			t.Fatal(err)
		}
		return runCLI(t, append([]string{"-i", failureInventory(t, fake, "ubuntu", hosts...), "-f", t.TempDir()}, args...)...)
	}

	const (
		state = "then cat "
		probe = "/var/run/reboot-required &&"
		pull  = "test -f /usr/local/bin/nixfleet-pull"
		k0s   = "sudo k0s status"
	)
	k0sUp := [][2]string{{k0s, "cluster-up\n"}}

	// Each pattern matches the output of one host, so the order of hosts is free.
	for _, tt := range []struct {
		name string
		args []string
		good [][2]string // replies to h1, and to "sick" if sick has no match
		sick [][2]string
		bad  string // the failed host
		diag string // its diagnostic
		ok   string // the result of h1
	}{
		{"Plan", []string{"plan"}, nil, nil, "broken", `Host: broken .*\n  ERROR: nix build failed`, `Host: h1 .*\n  Status: NEW DEPLOYMENT`},
		{"Plan/unreachable", []string{"plan"}, nil, nil, "bad", `Host: bad .*\n  ERROR: bad: .*refused`, `Host: h1 .*\n  Status: NEW DEPLOYMENT`},
		{"Plan/read", []string{"plan"}, nil, [][2]string{{state, failReply}}, "sick", `Host: sick .*\n  ERROR: .*reading state`, `Host: h1 .*\n  Status: NEW DEPLOYMENT`},
		{"Status", []string{"status"}, nil, nil, "bad", `(?m)^bad .*connection failed$`, `(?m)^h1 +ubuntu +127\.0\.0\.1 +no `},
		{"Status/all", []string{"status", "--all"}, nil, nil, "bad", `(?m)^bad .*connection failed$`, `(?m)^h1 +ubuntu +127\.0\.0\.1 +no +- `},
		{"Status/read", []string{"status"}, nil, [][2]string{{state, failReply}}, "sick", `(?m)^sick +ubuntu .*\n  sick: .*reading state`, `(?m)^h1 +ubuntu +127\.0\.0\.1 +no `},
		{"Status/all/read", []string{"status", "--all"}, nil, [][2]string{{state, failReply}}, "sick", `(?m)^sick +ubuntu .*\n  sick: .*reading state`, `(?m)^h1 +ubuntu +127\.0\.0\.1 +no +- `},
		{"Drift", []string{"drift", "status"}, nil, nil, "bad", `(?m)^bad +error .*refused`, `(?m)^h1 +no `},
		{"Drift/read", []string{"drift", "status"}, nil, [][2]string{{state, dropReply}}, "sick", `(?m)^sick +error .*reading state`, `(?m)^h1 +no `},
		{"Drift/invalid", []string{"drift", "status"}, nil, [][2]string{{state, "nope"}}, "sick", `(?m)^sick +error .*parsing state`, `(?m)^h1 +no `},
		{"Reboot", []string{"reboot", "status"}, nil, nil, "bad", `(?m)^bad +ubuntu +error .*refused`, `(?m)^h1 +ubuntu +no `},
		{"Reboot/probe", []string{"reboot", "status"}, nil, [][2]string{{probe, dropReply}}, "sick", `(?m)^sick +ubuntu +error .*reboot-required`, `(?m)^h1 +ubuntu +no `},
		{"Pull", []string{"pull-mode", "status"}, nil, nil, "bad", `bad:\n  Connection failed: `, `h1:\n  Pull mode: not installed`},
		{"Pull/probe", []string{"pull-mode", "status"}, nil, [][2]string{{pull, dropReply}}, "sick", `sick:\n  Status check failed: `, `h1:\n  Pull mode: not installed`},
		{"K0s", []string{"k0s", "status"}, k0sUp, nil, "bad", `bad: Connection failed: `, `h1:\ncluster-up`},
		{"K0s/transport", []string{"k0s", "status"}, k0sUp, [][2]string{{k0s, dropReply}}, "sick", `sick: k0s status failed: `, `h1:\ncluster-up`},
		{"K0s/exit status", []string{"k0s", "status"}, k0sUp, [][2]string{{k0s, failReply}}, "sick", `sick: k0s status failed: exit status 1`, `h1:\ncluster-up`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := run(t, []string{tt.bad, "h1"}, tt.good, tt.sick, tt.args...)
			for _, want := range []string{tt.diag, tt.ok} {
				if !regexp.MustCompile(want).MatchString(out) {
					t.Errorf("no match for %q:\n%s", want, out)
				}
			}
			if err == nil || !strings.Contains(err.Error(), "1 host(s) failed") {
				t.Errorf("want 1 failed host, got %v\n%s", err, out)
			}
			if out, err := run(t, []string{"h1"}, tt.good, tt.sick, tt.args...); err != nil || !regexp.MustCompile(tt.ok).MatchString(out) {
				t.Errorf("success: %v\n%s", err, out)
			}
		})
	}

	t.Run("Plan/summary", func(t *testing.T) {
		out, _ := run(t, []string{"bad", "sick", "h1"}, nil, [][2]string{{state, failReply}}, "plan")
		if strings.Count(out, "Status: NEW DEPLOYMENT") != 1 || !strings.Contains(out, "Summary: 1 with changes, 0 up-to-date\nRun 'nixfleet apply'") {
			t.Fatalf("summary:\n%s", out)
		}
	})

	t.Run("two failures", func(t *testing.T) {
		for _, tt := range []struct {
			args  []string
			hosts []string
			sick  [][2]string
		}{
			{[]string{"plan"}, []string{"broken", "broken2"}, nil},
			{[]string{"plan"}, []string{"bad", "sick"}, [][2]string{{state, failReply}}},
			{[]string{"status"}, []string{"bad", "sick"}, [][2]string{{state, failReply}}},
			{[]string{"drift", "status"}, []string{"bad", "sick"}, [][2]string{{state, dropReply}}},
			{[]string{"reboot", "status"}, []string{"bad", "sick"}, [][2]string{{probe, dropReply}}},
			{[]string{"pull-mode", "status"}, []string{"bad", "sick"}, [][2]string{{pull, dropReply}}},
			{[]string{"k0s", "status"}, []string{"bad", "sick"}, [][2]string{{k0s, dropReply}}},
		} {
			want := "2 host(s) failed"
			out, err := run(t, tt.hosts, nil, tt.sick, tt.args...)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%q: want %q, got %v\n%s", tt.args, want, err, out)
			}
		}
	})

	// Advisory states and best-effort lookups do not fail a report.
	t.Run("advisory", func(t *testing.T) {
		for _, tt := range []struct {
			name    string
			args    []string
			host    string
			replies [][2]string
			want    string
		}{
			{"plan absent state", []string{"plan"}, "h1", nil, "NEW DEPLOYMENT"},
			{"status generation", []string{"status"}, "h1", [][2]string{{"readlink", dropReply}}, "unknown"},
			{"drift empty", []string{"drift", "status"}, "h1", [][2]string{{state, "{}"}}, "h1"},
			{"drift found", []string{"drift", "status"}, "h1", [][2]string{{state, `{"drift_detected":true}`}}, "YES"},
			{"reboot required", []string{"reboot", "status"}, "h1", [][2]string{{probe, "yes\n"}}, "YES"},
			{"timer inactive", []string{"pull-mode", "status"}, "h1", [][2]string{{pull, "installed\n"}}, "Timer: inactive"},
			{"k0s not running", []string{"k0s", "status"}, "h1", [][2]string{{k0s, "not running\n"}}, "h1: k0s not running"},
			{"k0s details", []string{"k0s", "status", "--state"}, "h1", [][2]string{{state, failReply}, {k0s, "cluster-up\n"}, {"k0s", failReply}}, "cluster-up"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				out, err := run(t, []string{tt.host}, tt.replies, nil, tt.args...)
				if err != nil || !strings.Contains(out, tt.want) {
					t.Fatalf("want %q: %v\n%s", tt.want, err, out)
				}
			})
		}
	})
}
