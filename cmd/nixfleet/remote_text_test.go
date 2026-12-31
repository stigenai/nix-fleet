package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/nixfleet/nixfleet/internal/nix"
	"github.com/nixfleet/nixfleet/internal/osupdate"
	"github.com/nixfleet/nixfleet/internal/ssh"
	"github.com/nixfleet/nixfleet/internal/state"
)

// hostileText has ESC, CR, C1 CSI, DEL and a raw 0x9B byte.
const hostileText = "a\x1b\r\u009b\x7f\x9bboom"

// checkClean fails if text has a control character or does not contain want.
func checkClean(t *testing.T, what, text, want string) {
	t.Helper()
	bad := func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' }
	if !utf8.ValidString(text) || strings.IndexFunc(text, bad) >= 0 {
		t.Errorf("%s has control characters: %q", what, text)
	}
	if !strings.Contains(text, want) {
		t.Errorf("%s does not contain %q: %q", what, want, text)
	}
}

// remoteText runs one command against a fake host that gives the replies.
func remoteText(t *testing.T, replies [][2]string, fail []string, args ...string) (string, string) {
	t.Helper()
	t.Cleanup(func() { fakeReplies = nil; rootCmd() })
	inventory, _ := fakeHost(t, fail...)
	// k0s init looks for these tools. The host fails before a run of them.
	for _, tool := range []string{"age", "ssh-to-age"} {
		if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), tool), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fakeReplies = replies
	out, err := runCLI(t, append([]string{"-i", inventory}, args...)...)
	if err != nil {
		return out, err.Error()
	}
	return out, ""
}

func TestRemoteTextIsClean(t *testing.T) {
	permissions := [][2]string{
		{"sha256sum", "0123456789abcdef0123  /etc/x"},
		{"stat -c", "600 root root"},
	}
	for _, tt := range []struct {
		name    string
		replies [][2]string
		args    []string
		want    string // in the printed text or the error
		fail    []string
	}{
		{"cache configure", [][2]string{{"nix.conf.d", failReply + hostileText}},
			[]string{"cache", "configure", "--cache-url", "https://cache.invalid"}, "boom", nil},
		{"drift fix chmod", append([][2]string{{"chmod", failReply + hostileText}}, permissions...),
			[]string{"drift", "fix"}, "boom", nil},
		{"run stderr", [][2]string{{"true", failReply + hostileText}},
			[]string{"run", "true"}, "stderr: a\ufffdboom", nil},
		{"reboot not scheduled", [][2]string{{"shutdown -r", hostileText}},
			[]string{"reboot", "now", "--force"}, "reboot not scheduled: a\ufffdboom", []string{"shutdown -r"}},
		{"kubeconfig", [][2]string{{"kubeconfig admin", hostileText}},
			[]string{"-H", "h1", "k0s", "kubeconfig"}, "fetching kubeconfig: a\ufffdboom", []string{"kubeconfig admin"}},
		{"k0s init", [][2]string{{"k0s install controller", hostileText}},
			[]string{"-H", "h1", "k0s", "init", "--recipient", "age1test"}, "bootstrapping k0s: a\ufffdboom", []string{"test -f", "k0s install controller"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, errText := remoteText(t, tt.replies, tt.fail, tt.args...)
			checkClean(t, "output", out, "")
			checkClean(t, "error", errText, "")
			if !strings.Contains(out+errText, tt.want) {
				t.Errorf("no %q in %q and %q", tt.want, out, errText)
			}
			if errText == "" {
				t.Error("want an error")
			}
		})
	}
	// The stdout of the operator's command is data.
	t.Run("run stdout", func(t *testing.T) {
		out, _ := remoteText(t, [][2]string{{"true", hostileText}}, nil, "run", "true")
		if !strings.Contains(out, hostileText) {
			t.Errorf("stdout changed: %q", out)
		}
	})
	t.Run("kubeconfig stdout", func(t *testing.T) {
		out, errText := remoteText(t, [][2]string{{"kubeconfig admin", hostileText}}, nil, "-H", "h1", "k0s", "kubeconfig")
		if errText != "" || !strings.Contains(out, hostileText) {
			t.Errorf("stdout changed: %q %q", out, errText)
		}
	})
}

// hostilePath is a key of managed_files in the host's own state file.
const hostilePath = "/etc/a\x1b(2K\r"

func TestRemotePathIsClean(t *testing.T) {
	stateJSON := [2]string{"state.json", `{"managed_files":{"/etc/a\u001b(2K\r":{"mode":"644","hash":"h"}}}`}
	hashed := [2]string{"sha256sum", "h  /etc/a"}
	for _, tt := range []struct {
		name    string
		replies [][2]string
		want    string
	}{
		{"hash", [][2]string{{"sha256sum", dropReply}}, "hashing /etc/a(2K"},
		{"stat", [][2]string{hashed, {"stat -c", dropReply}}, "stat /etc/a(2K"},
		{"no mode", [][2]string{hashed}, "stat /etc/a(2K: no mode and owner"},
		{"chmod", [][2]string{hashed, {"stat -c", "600 root root"}, {"chmod", failReply + "denied"}}, "failed to fix /etc/a(2K"},
	} {
		for _, verb := range []string{"check", "fix"} {
			if tt.name == "chmod" && verb == "check" {
				continue
			}
			t.Run(tt.name+" "+verb, func(t *testing.T) {
				out, errText := remoteText(t, append([][2]string{stateJSON}, tt.replies...), nil, "drift", verb)
				// The success lines of drift print the path as data.
				for _, line := range strings.Split(out+"\n"+errText, "\n") {
					if strings.Contains(line, "hashing ") || strings.Contains(line, "stat ") || strings.Contains(line, "failed to fix") {
						checkClean(t, "line", line, "")
					}
				}
				if !strings.Contains(out+errText, tt.want) {
					t.Errorf("no %q in %q and %q", tt.want, out, errText)
				}
			})
		}
	}
}

// The commands must get the path as it is. Only the message changes.
func TestRemotePathIsSentUnchanged(t *testing.T) {
	t.Cleanup(func() { fakeReplies = nil; rootCmd() })
	inventory, record := fakeHost(t)
	fakeReplies = [][2]string{{"state.json", `{"managed_files":{"/etc/a\u001b(2K\r":{"hash":"h"}}}`}, {"sha256sum", "h  /etc/a"}}
	_, _ = runCLI(t, "-i", inventory, "drift", "check")
	commands := record()
	for _, word := range []string{"sha256sum", "stat -c"} {
		if !slices.ContainsFunc(commands, func(c string) bool { return strings.Contains(c, word) && strings.Contains(c, hostilePath) }) {
			t.Errorf("no %q with the original path in %q", word, commands)
		}
	}
}

// These callers take a client, so they need no command line.
func TestRemoteTextIsCleanInErrors(t *testing.T) {
	t.Cleanup(func() { fakeReplies = nil; rootCmd() })
	ctx := t.Context()
	// yaml.v3 prints a decoded escape as it is.
	badYAML := `kairos: "\e\rboom"`
	for _, tt := range []struct {
		name    string
		replies [][2]string
		fail    []string
		call    func(*ssh.Client) error
		want    string
	}{
		{"deployer reboot", [][2]string{{"shutdown", hostileText}}, []string{"shutdown"},
			func(c *ssh.Client) error { return (&nix.Deployer{}).RebootHost(ctx, c) }, "boom"},
		{"updater reboot", [][2]string{{"shutdown", hostileText}}, []string{"shutdown"},
			func(c *ssh.Client) error { return osupdate.NewUpdater().ScheduleReboot(ctx, c, 0) }, "boom"},
		{"nixos reboot", [][2]string{{"shutdown", hostileText}}, []string{"shutdown"},
			func(c *ssh.Client) error { return (&osupdate.NixOSDriver{}).ScheduleReboot(ctx, c, 0) }, "boom"},
		{"kairos reboot", [][2]string{{"shutdown", hostileText}}, []string{"shutdown"},
			func(c *ssh.Client) error { return (&osupdate.KairosDriver{}).ScheduleReboot(ctx, c, 0) }, "boom"},
		{"kairos state", [][2]string{{"kairos-agent state", badYAML}}, nil,
			func(c *ssh.Client) error { _, err := (&osupdate.KairosDriver{}).GetState(ctx, c); return err }, "boom"},
		{"rollback store path", [][2]string{{"path-info", "{}"}, {"readlink", "/nix/store/" + hostileText}}, nil,
			func(c *ssh.Client) error { return (&nix.Deployer{}).RefreshStateAfterRollback(ctx, c, "ubuntu") }, "no narHash for /nix/store/a\ufffdboom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inventoryFile, _ := fakeHost(t, tt.fail...)
			fakeReplies = tt.replies
			data, err := os.ReadFile(inventoryFile)
			if err != nil {
				t.Fatal(err)
			}
			_, after, _ := strings.Cut(string(data), "ssh_port: ")
			port, err := strconv.Atoi(strings.TrimSpace(after))
			if err != nil {
				t.Fatal(err)
			}
			pool := ssh.NewPool(nil)
			defer pool.Close()
			client, err := pool.GetWithUser(ctx, "127.0.0.1", port, "root")
			if err != nil {
				t.Fatal(err)
			}
			err = tt.call(client)
			if err == nil {
				t.Fatal("want an error")
			}
			checkClean(t, "error", err.Error(), tt.want)
		})
	}
}

// previous_digest comes from the host's own state file.
func TestRollbackTargetErrorIsClean(t *testing.T) {
	_, err := resolveKairosRollbackTarget(&state.KairosState{PreviousDigest: hostileText}, false)
	if err == nil {
		t.Fatal("want an error")
	}
	checkClean(t, "error", err.Error(), "digest a\ufffdboom")
}
