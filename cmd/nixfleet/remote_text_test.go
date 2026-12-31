package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nixfleet/nixfleet/internal/agenttui"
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
		{"k0s init host IP", [][2]string{{"ip -4 addr show", hostileText}},
			[]string{"-H", "h1", "k0s", "init", "--recipient", "age1test"}, "host IP address is not valid", nil},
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

// yamlText is hostileText as the escapes of a YAML string. yaml.v3 decodes them.
const yamlText = `a\e\r\x9b\x7fboom`

// Each row runs one command that prints text from the host.
func TestRemoteStdoutIsClean(t *testing.T) {
	const nixStub = `#!/bin/sh
case "$*" in
*path-info*) echo '[{"closureSize":1048576}]' ;;
build*) echo /nix/store/good-system ;;
copy*|*" copy "*) ;;
*) exit 1 ;;
esac
`
	hostState := func(s state.HostState) [2]string {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return [2]string{"state.json", string(data)}
	}
	// noSpace is for fields that a parser splits at white space.
	const noSpace = "a\x1b\u009b\x7fboom"
	managed := func(hash, mode string) [2]string {
		return hostState(state.HostState{ManagedFiles: map[string]state.FileState{
			hostileText: {Hash: hash, Mode: mode, Owner: "root", Group: "root"},
		}})
	}
	kairosState := [2]string{"kairos-agent state", "boot: \"" + yamlText + "\"\nkairos:\n  image: \"" + yamlText +
		"\"\n  version: \"" + yamlText + "\"\n  flavor: \"" + yamlText + "\"\n"}
	drifts := map[string][][2]string{
		"content": {managed("h", "644"), {"sha256sum", noSpace + "  /etc/a"}, {"stat -c", "644 root root"}},
		"mode":    {managed("h", hostileText), {"sha256sum", "h  /etc/a"}, {"stat -c", noSpace + " root root"}},
		"missing": {managed("h", "644"), {"sha256sum", failReply}},
	}
	type row struct {
		name    string
		kairos  bool
		replies [][2]string
		args    []string
		want    []string
	}
	rows := []row{
		{"plan", false, [][2]string{hostState(state.HostState{StorePath: hostileText, ManifestHash: hostileText})},
			[]string{"plan", "--diff"}, []string{"Current path: a", "- a"}},
		{"apply", false, [][2]string{{"is-system-running", hostileText}},
			[]string{"apply"}, []string{"System status: a"}},
		{"status", false, [][2]string{hostState(state.HostState{ApplyDuration: hostileText, Kairos: &state.KairosState{
			Version: hostileText, BootMode: hostileText, BootedImage: hostileText, StagedImage: hostileText, PreviousImage: hostileText,
		}}), {"readlink", hostileText}},
			[]string{"-v", "status"}, []string{"Apply Duration: a", "Kairos: a", "Booted: a", "Staged: a", "Previous: a"}},
		{"status all", false, [][2]string{{"readlink", hostileText}},
			[]string{"status", "--all"}, []string{"boom"}},
		{"os-update check", false, [][2]string{{"apt list", "s" + noSpace + "/noble-security 2" + noSpace + " amd64 [upgradable from: 1" + noSpace + "]\n" +
			"r" + noSpace + "/noble 2 amd64 [upgradable from: 1" + noSpace + "]\n"}},
			[]string{"-v", "os-update", "check"}, []string{"[SECURITY] sa", "    ra"}},
		{"os-update check kairos", true, [][2]string{kairosState},
			[]string{"-v", "os-update", "check"}, []string{"Boot mode:        a", "Kairos version:   a", "Target image:     a"}},
		{"os-update apply", false, [][2]string{{"apt list", "s" + noSpace + "/noble-security 2 amd64 [upgradable from: 1" + noSpace + "]\n"}},
			[]string{"-v", "os-update", "apply"}, []string{"    sa"}},
		{"os-update apply security", false, [][2]string{{"unattended-upgrade", "Packages that will be upgraded: " + noSpace + "\n"}},
			[]string{"-v", "os-update", "apply", "--security-only"}, []string{"    a"}},
		{"release-upgrade", false, [][2]string{
			{"$VERSION_CODENAME", "24.04|" + hostileText},
			{"do-release-upgrade -c", "New release '" + hostileText + "' available.\n"},
			{"tail -n 5", "first\n" + hostileText},
		}, []string{"os-update", "release-upgrade", "--yes", "--poll", "1ms", "--no-reboot"}, []string{"(a", "… a"}},
		{"release-upgrade prompt", false, [][2]string{{"do-release-upgrade -c", "New release '" + hostileText + "' available.\n"}},
			[]string{"os-update", "release-upgrade"}, []string{"→ a"}},
		{"release-upgrade kairos", true, [][2]string{kairosState},
			[]string{"os-update", "release-upgrade", "--check"}, []string{"current: a"}},
		{"os-update rollback prompt", true, nil,
			[]string{"os-update", "rollback", "--to", hostileText}, []string{"Roll back h1 to a"}},
		{"reboot status", false, [][2]string{{"echo 'yes'", "yes\n"}, {"reboot-required.pkgs", hostileText + "\n"}},
			[]string{"reboot", "status"}, []string{"(a"}},
		{"drift check content", false, drifts["content"],
			[]string{"-v", "drift", "check"}, []string{"  - a", "expected hash: h...", "actual hash:   a"}},
		{"drift check expected hash", false, [][2]string{managed(hostileText, "644"), {"sha256sum", "h  /etc/a"}, {"stat -c", "644 root root"}},
			[]string{"-v", "drift", "check"}, []string{"expected hash: a"}},
		{"drift check mode", false, drifts["mode"],
			[]string{"-v", "drift", "check"}, []string{"expected: a", "actual:   a"}},
		{"drift fix dry run", false, drifts["content"],
			[]string{"--dry-run", "drift", "fix"}, []string{"would fix a"}},
		{"drift fix content", false, drifts["content"],
			[]string{"drift", "fix"}, []string{"content changed"}},
		{"drift fix missing", false, drifts["missing"],
			[]string{"drift", "fix"}, []string{"file missing"}},
		{"drift fix mode", false, [][2]string{managed("h", "644"), {"sha256sum", "h  /etc/a"}, {"stat -c", "600 root root"}},
			[]string{"drift", "fix"}, []string{"fixed permissions on a"}},
		{"drift status", false, [][2]string{hostState(state.HostState{DriftDetected: true, DriftFiles: []string{hostileText}})},
			[]string{"-v", "drift", "status"}, []string{"boom"}},
		{"pull-mode status", false, [][2]string{
			{"echo not-installed", "installed\n"},
			{"ExecMainExitTimestamp", "run " + hostileText + "\n"},
			{"ExecMainStatus", "result " + hostileText + "\n"},
			{"NextElapseUSecRealtime", "next " + hostileText + "\n"},
			{"rev-parse", "commit " + hostileText + "\n"},
		}, []string{"pull-mode", "status"}, []string{"Last run: run a", "Last result: result a", "Next run: next a", "Current commit: commit a"}},
		{"k0s init", false, [][2]string{{"ip -4 addr show", "10.0.0.1\n"}},
			[]string{"-H", "h1", "k0s", "init", "--recipient", "age1test"}, []string{"Host IP: 10.0.0.1"}},
		{"k0s status", false, [][2]string{
			{"sudo k0s status", "status " + hostileText},
			{"is-active k0s", "active\n"},
			{"get nodes -o json", `{"items":[{"metadata":{"name":"a\u001b\r\u009bboom"}}]}`},
			{"get chart", "c n" + noSpace + " v" + noSpace + "\n"},
			{"ciliumloadbalancerippool", "p" + noSpace + " r" + noSpace + "\n"},
			hostState(state.HostState{K0s: &state.K0sState{
				Enabled: true, ConfigHash: hostileText + "0123456789abcdef",
				HelmCharts: []state.K0sHelmChartState{{Name: "t" + hostileText, Namespace: hostileText}},
				Manifests:  []state.K0sManifestState{{Kind: "k" + hostileText, Name: hostileText, LogicalName: hostileText}},
			}}),
		}, []string{"k0s", "status", "--state"}, []string{"status a", "- a", "- na", "- pa", "Config Hash: a", "- ta", "- ka"}},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() { fakeReplies = nil; rootCmd() })
			inventory, _ := fakeHost(t)
			if tt.kairos {
				data, err := os.ReadFile(inventory)
				if err != nil {
					t.Fatal(err)
				}
				kairos := strings.Replace(string(data), "base: ubuntu", "base: kairos\n    os_updates:\n      kairos_image: example.invalid/os:2", 1)
				if err := os.WriteFile(inventory, []byte(kairos), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// k0s init looks for age and ssh-to-age.
			for tool, script := range map[string]string{"nix": nixStub, "age": "#!/bin/sh\nexit 1\n", "ssh-to-age": "#!/bin/sh\nexit 1\n"} {
				if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), tool), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			fakeReplies = tt.replies
			// Some rows end with an error. Only the printed text matters here.
			out, err := runCLI(t, append([]string{"-i", inventory, "-f", t.TempDir()}, tt.args...)...)
			for _, want := range tt.want {
				checkClean(t, "output", out, want)
			}
			if t.Failed() {
				t.Logf("error: %v", err)
			}
		})
	}
}

// agentClient connects to a fake host that gives the replies.
func agentClient(t *testing.T, replies ...[2]string) *ssh.Client {
	t.Helper()
	t.Cleanup(func() { fakeReplies = nil; rootCmd() })
	inventoryFile, _ := fakeHost(t)
	fakeReplies = replies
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
	t.Cleanup(func() { pool.Close() })
	client, err := pool.GetWithUser(t.Context(), "127.0.0.1", port, "root")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The terminal UI shows these values. JSON can hold an escaped ESC.
func TestAgentTextIsClean(t *testing.T) {
	const escaped = `a\u001b\r\u009bboom`
	client := agentClient(t,
		[2]string{"get pods", `{"items":[{"metadata":{"name":"` + escaped + `","namespace":"agent-coder"},"status":{"phase":"` + escaped + `"}}]}`},
		[2]string{"-n agent-sre pod -- openclaw health", hostileText + ` C:\r`},
		[2]string{"openclaw health", `{"channels":{"` + escaped + `":{"status":"ok"}},"model":"` + escaped + `","other":"` + escaped + `"}`},
		[2]string{"openclaw status", hostileText},
		[2]string{"kubectl logs", hostileText},
	)
	ctx := t.Context()

	pods, err := agenttui.GetPods(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	checkClean(t, "pod name", pods[0].Name, "boom")
	checkClean(t, "pod status", pods[0].Status, "boom")

	health, err := agenttui.GetGatewayHealth(ctx, client, "agent-coder", "pod")
	if err != nil {
		t.Fatal(err)
	}
	if len(health.Channels) != 1 {
		t.Fatalf("channels: %+v", health)
	}
	checkClean(t, "channel", health.Channels[0].Name, "boom")
	checkClean(t, "model", health.Model, "boom")
	other, _ := health.Raw["other"].(string)
	checkClean(t, "raw field", other, "boom")

	health, err = agenttui.GetGatewayHealth(ctx, client, "agent-sre", "pod")
	if err != nil {
		t.Fatal(err)
	}
	text, _ := health.Raw["raw"].(string)
	checkClean(t, "non-JSON reply", text, "boom")
	// This text is not JSON, so a backslash is not an escape.
	if !strings.HasSuffix(text, `C:\r`) {
		t.Errorf("non-JSON reply changed: %q", text)
	}

	status, err := agenttui.GetGatewayStatus(ctx, client, "agent-coder", "pod")
	if err != nil {
		t.Fatal(err)
	}
	checkClean(t, "status", status, "boom")
	logs, err := agenttui.GetLogs(ctx, client, "agent-coder", "pod", 5)
	if err != nil {
		t.Fatal(err)
	}
	checkClean(t, "logs", logs, "boom")
}

func TestGetPodsStopsOnBadJSON(t *testing.T) {
	client := agentClient(t, [2]string{"get pods", "{not JSON"})
	done := make(chan error, 1)
	go func() {
		_, err := agenttui.GetPods(t.Context(), client)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GetPods did not return")
	}
}
