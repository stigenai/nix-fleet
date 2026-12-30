package pullmode

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
