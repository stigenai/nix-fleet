package pullmode

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type uninstallExec struct {
	failingExec
	fail string
}

func (f *uninstallExec) ExecSudo(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	f.calls = append(f.calls, cmd)
	if f.fail != "" && strings.Contains(cmd, f.fail) {
		return &ssh.ExecResult{ExitCode: 1, Stderr: "denied"}, nil
	}
	return &ssh.ExecResult{}, nil
}

func TestUninstallReportsFailedCommands(t *testing.T) {
	for _, tc := range []struct {
		fail  string
		count int
	}{
		{"rm -f /etc/systemd/system/nixfleet-pull.service", 3},
		{"rm -f /etc/systemd/system/nixfleet-pull.timer", 4},
		{"rm -f /usr/local/bin/nixfleet-pull", 5},
		{"systemctl daemon-reload", 6},
		{"", 6},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			f := &uninstallExec{fail: tc.fail}
			err := (&Installer{}).Uninstall(context.Background(), f)
			if tc.fail == "" {
				if err != nil {
					t.Fatalf("Uninstall: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.fail+": exit 1: denied") {
				t.Errorf("Uninstall error = %v, want exit 1 and stderr for %s", err, tc.fail)
			}
			if len(f.calls) != tc.count {
				t.Fatalf("calls = %v, want %d", f.calls, tc.count)
			}
			for _, cmd := range f.calls[:2] {
				if !strings.HasSuffix(cmd, " || true") {
					t.Errorf("command must be best effort: %s", cmd)
				}
			}
		})
	}
}

// failingExec returns Exec's real failure shape: a nil result alongside the
// error.
type failingExec struct{ calls []string }

func (f *failingExec) Exec(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	f.calls = append(f.calls, cmd)
	return nil, errors.New("ssh: connection lost")
}

func (f *failingExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return f.Exec(ctx, "sudo "+cmd)
}

// The repo check used to be `result, _ := client.ExecSudo(...)` followed by
// result.ExitCode, which panics when the connection drops.
func TestSetupRepositoryReportsAFailedCheck(t *testing.T) {
	f := &failingExec{}
	err := (&Installer{}).setupRepository(context.Background(), f, Config{RepoPath: "/etc/nixfleet/repo"})
	if err == nil {
		t.Fatal("expected an error when the repo check fails")
	}
	if !strings.Contains(err.Error(), "existing repository") {
		t.Errorf("unexpected error: %v", err)
	}
	// It must not have gone on to clone or reset anything.
	for _, c := range f.calls[1:] {
		t.Errorf("ran %q after the check failed", c)
	}
}
