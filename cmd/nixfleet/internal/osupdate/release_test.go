package osupdate

import (
	"context"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type releasePrepExec struct {
	calls    []string
	exitCode int
}

func (f *releasePrepExec) Exec(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	f.calls = append(f.calls, cmd)
	if strings.HasPrefix(cmd, "sed ") {
		return &ssh.ExecResult{ExitCode: f.exitCode, Stderr: "denied"}, nil
	}
	return &ssh.ExecResult{}, nil
}

func (f *releasePrepExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return f.Exec(ctx, cmd)
}

func TestPrepareReleaseStopsWhenPromptFails(t *testing.T) {
	f := &releasePrepExec{exitCode: 1}
	err := (&Updater{}).PrepareRelease(context.Background(), f)
	if err == nil || !strings.Contains(err.Error(), "setting release-upgrade prompt: exit 1: denied") {
		t.Errorf("PrepareRelease error = %v, want prompt error with exit 1 and stderr", err)
	}
	if len(f.calls) != 1 {
		t.Errorf("calls = %v, want only sed", f.calls)
	}

	f = &releasePrepExec{}
	if err := (&Updater{}).PrepareRelease(context.Background(), f); err != nil {
		t.Fatalf("PrepareRelease: %v", err)
	}
	if len(f.calls) != 3 {
		t.Errorf("calls = %v, want sed and two apt-get commands", f.calls)
	}
}

func TestDefaultReleaseUpgradeConfig(t *testing.T) {
	c := DefaultReleaseUpgradeConfig()
	if c.MinFreeRootMB <= 0 {
		t.Errorf("expected positive MinFreeRootMB, got %d", c.MinFreeRootMB)
	}
	if c.LogPath == "" || c.Unit == "" {
		t.Errorf("expected non-empty LogPath and Unit, got %q / %q", c.LogPath, c.Unit)
	}
}
