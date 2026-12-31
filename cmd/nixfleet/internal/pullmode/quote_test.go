package pullmode

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

// hostile breaks a shell command that does not quote it. It has no slash, so it
// can be the last part of a path.
const hostile = "a b'c$(touch quote-marker)"

// repoExec records each command and answers the repository check with exit.
type repoExec struct {
	commands []string
	exit     int
}

func (e *repoExec) Exec(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	e.commands = append(e.commands, cmd)
	if len(e.commands) == 1 {
		return &ssh.ExecResult{ExitCode: e.exit}, nil
	}
	return &ssh.ExecResult{}, nil
}

func (e *repoExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return e.Exec(ctx, cmd)
}

func TestSetupRepositoryQuotesOperands(t *testing.T) {
	q := ssh.ShellQuote
	config := Config{RepoPath: "/" + hostile, Branch: hostile, RepoURL: hostile}
	check := "test -d " + q(config.RepoPath+"/.git")
	for _, tt := range []struct {
		name string
		exit int
		want string
	}{
		{"clone", 1, "git clone -b " + q(hostile) + " -- " + q(hostile) + " " + q(config.RepoPath)},
		{"update", 0, "git -C " + q(config.RepoPath) + " fetch origin && git -C " + q(config.RepoPath) + " reset --hard " + q("origin/"+hostile)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &repoExec{exit: tt.exit}
			if err := NewInstaller().setupRepository(context.Background(), client, config); err != nil {
				t.Fatal(err)
			}
			if want := []string{check, tt.want}; !slices.Equal(client.commands, want) {
				t.Errorf("commands = %q, want %q", client.commands, want)
			}
		})
	}
}

func TestInstallRefusesBadSSHKeyPath(t *testing.T) {
	for _, path := range []string{
		"/k\nProxyCommand x", "/a b", "/a\tb", `/a"b`, "/a'b", "/a#b", "/%h", "/${X}", "/$(x)", `/a\b`, "/a\x00",
		"", "/", "key", "./key", "~", "~user/key", "/a//b", "/a/",
	} {
		// A remote call on a nil client panics, so an error means no call.
		err := NewInstaller().Install(context.Background(), nil, Config{SSHKeyPath: path})
		if err == nil || !strings.Contains(err.Error(), "--ssh-key") || !strings.Contains(err.Error(), fmt.Sprintf("%q", path)) {
			t.Errorf("Install(%q) = %v, want a --ssh-key error", path, err)
		}
	}
	for _, path := range []string{DefaultConfig().SSHKeyPath, "~/.ssh/id_ed25519", "/a/b-c_d.e+f@g"} {
		if err := validateSSHKeyPath(path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
}

// shellExec runs each command with a local shell in dir.
type shellExec struct{ dir string }

func (e shellExec) Exec(_ context.Context, command string) (*ssh.ExecResult, error) {
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = e.dir
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		return nil, err
	}
	return &ssh.ExecResult{ExitCode: cmd.ProcessState.ExitCode(), Stderr: string(out)}, nil
}

func (e shellExec) ExecSudo(ctx context.Context, command string) (*ssh.ExecResult, error) {
	return e.Exec(ctx, command)
}

func noMarker(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if _, err := os.Stat(filepath.Join(dir, "quote-marker")); !os.IsNotExist(err) {
			t.Errorf("a value ran as a command: quote-marker in %s (%v)", dir, err)
		}
	}
}

func TestSetupRepositoryRunsWithGit(t *testing.T) {
	dir := t.TempDir()
	config := Config{Branch: "main", RepoURL: filepath.Join(dir, "source "+hostile), RepoPath: filepath.Join(dir, "clone "+hostile)}
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-C", config.RepoURL, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
	}
	if err := os.Mkdir(config.RepoURL, 0700); err != nil {
		t.Fatal(err)
	}
	git("init", "-q", "-b", "main")
	git("commit", "-q", "--allow-empty", "-m", "one")

	client := shellExec{dir}
	for _, step := range []string{"clone", "update"} {
		if err := NewInstaller().setupRepository(context.Background(), client, config); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	// git reads a value that starts with "-" as an option if nothing stops it.
	config.Branch = "--upload-pack=touch quote-marker;git-upload-pack"
	if err := NewInstaller().setupRepository(context.Background(), client, config); err == nil {
		t.Error("update with an option as the branch: want an error")
	}
	noMarker(t, dir, config.RepoURL, config.RepoPath)
}

// record writes each argument of a fake command on its own line.
const record = "#!/bin/sh\nprintf '<%s>\\n' \"$@\" >>\"$REC/${0##*/}\"\n"

var pullFakes = map[string]string{
	"git":     record + `case "$*" in *fetch*) if [ -n "${GIT_SSH_COMMAND:-}" ]; then eval "set -- $GIT_SSH_COMMAND"; printf '<%s>\n' "$@" >>"$REC/ssh"; fi;; *"rev-parse HEAD") echo old;; *rev-parse*) echo new;; esac`,
	"nix":     record + `case "$1" in path-info) echo "$SYSTEM";; run) printf '%s\n' "$PWD" "$HOME" >>"$REC/pwd";; esac`,
	"curl":    record,
	"openssl": record + "cat >/dev/null; echo x signature",
	"sudo":    "#!/bin/sh\nshift 2\nexec \"$@\"",
	"nix-env": "#!/bin/sh",
	"flock":   "#!/bin/sh",
	"chown":   "#!/bin/sh",
}

// testScript moves the fixed paths of the script into dir and keeps the fakes
// first on PATH.
func testScript(script, dir string) string {
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "export PATH=") {
			lines = append(lines, line)
		}
	}
	return strings.NewReplacer(
		"/var/log/nixfleet", dir,
		"/var/run/nixfleet-pull.lock", filepath.Join(dir, "lock"),
		`"/home/$`, `"`+dir+"/home/$",
	).Replace(strings.Join(lines, "\n"))
}

// runPullScript runs the rendered script with fake commands. With keyExists,
// the script fetches the dotfiles with the key, without it through sudo. It
// returns what the fakes received.
func runPullScript(t *testing.T, config Config, keyExists bool) (dir string, got map[string]string) {
	t.Helper()
	dir = t.TempDir()
	config.RepoPath = filepath.Join(dir, "repo "+hostile)
	config.HomeManager.DotfilesPath = filepath.Join(dir, "dot "+hostile)
	config.HomeManager.SSHKeyPath = filepath.Join(dir, "key "+hostile)
	bin, rec, system := filepath.Join(dir, "bin"), filepath.Join(dir, "rec"), filepath.Join(dir, "system")
	home := filepath.Join(dir, "myhome")
	hmFiles := filepath.Join(dir, "home", config.HomeManager.User, ".local/state/nix/profiles/home-manager/home-files")
	for _, d := range []string{bin, rec, system, home, hmFiles, filepath.Join(config.RepoPath, ".git"), filepath.Join(config.HomeManager.DotfilesPath, ".git")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{filepath.Join(system, "activate"): "#!/bin/sh", filepath.Join(hmFiles, "hmfile"): ""}
	for name, script := range pullFakes {
		files[filepath.Join(bin, name)] = script
	}
	if keyExists {
		files[config.HomeManager.SSHKeyPath] = ""
	}
	for path, data := range files {
		if err := os.WriteFile(path, []byte(data+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := renderPullScript(config)
	if err != nil {
		t.Fatal(err)
	}
	script = testScript(script, dir)

	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "HOME="+home, "REC="+rec, "SYSTEM="+system)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pull script: %v\n%s", err, out)
	}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "quote-marker" {
			t.Errorf("a value ran as a command: %s", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(home, "hmfile")); err != nil {
		t.Errorf("no home-manager symlink: %v", err)
	}
	got = map[string]string{"dot": config.HomeManager.DotfilesPath, "key": config.HomeManager.SSHKeyPath}
	for _, name := range []string{"git", "nix", "curl", "openssl", "pwd", "ssh"} {
		data, err := os.ReadFile(filepath.Join(rec, name))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		got["rec "+name] = string(data)
	}
	return dir, got
}

// args is the record of consecutive arguments.
func args(values ...string) string { return "<" + strings.Join(values, ">\n<") + ">\n" }

func TestPullScriptPassesValuesLiterally(t *testing.T) {
	// The user name has a double quote and no slash: it is part of a path.
	const user = "a \"b'c$(touch quote-marker)"
	for _, tt := range []struct {
		name, branch string
		keyExists    bool
		secret       string // empty selects the unsigned curl call
	}{
		{"with key", hostile, true, hostile},
		{"without key", hostile, false, ""},
		{"option branch with key", "--upload-pack=touch quote-marker;git-upload-pack", true, ""},
		{"option branch without key", "--upload-pack=touch quote-marker;git-upload-pack", false, hostile},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, got := runPullScript(t, Config{
				HostName: hostile, Branch: tt.branch, WebhookURL: "-" + hostile, WebhookSecret: tt.secret,
				HomeManager: &HomeManagerConfig{User: user, Branch: tt.branch, ConfigName: hostile},
			}, tt.keyExists)
			for _, want := range []struct{ fake, record string }{
				{"git", args("-C", got["dot"], "fetch", "--", "origin", tt.branch)},
				{"curl", args("--url", "-"+hostile)},
				{"nix", args("--flake", ".#"+hostile)},
				{"pwd", got["dot"] + "\n" + dir + "/home/" + user + "\n"},
			} {
				if !strings.Contains(got["rec "+want.fake], want.record) {
					t.Errorf("%s got %q, want %q", want.fake, got["rec "+want.fake], want.record)
				}
			}
			// The repository fetch and the dotfiles fetch.
			fetch := "<fetch>\n" + args("--", "origin", tt.branch)
			if n := strings.Count(got["rec git"], fetch); n != 2 {
				t.Errorf("git got %d fetch calls with %q, want 2: %q", n, fetch, got["rec git"])
			}
			if openssl := got["rec openssl"]; tt.secret != "" && (!strings.Contains(openssl, args("dgst", "-sha256")) || strings.Contains(openssl, tt.secret)) {
				t.Errorf("openssl got %q", openssl)
			}
			if tt.secret == "" && strings.Contains(got["rec curl"], "X-NixFleet-Signature") {
				t.Errorf("curl got a signature without a secret: %q", got["rec curl"])
			}
			wantSSH := ""
			if tt.keyExists {
				wantSSH = args("ssh", "-i", got["key"], "-o")
			}
			if ssh := got["rec ssh"]; !strings.HasPrefix(ssh, wantSSH) || (ssh == "") == tt.keyExists {
				t.Errorf("GIT_SSH_COMMAND words = %q, want the prefix %q", ssh, wantSSH)
			}
		})
	}
}
