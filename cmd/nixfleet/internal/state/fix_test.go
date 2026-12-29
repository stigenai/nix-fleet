package state

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type fixExec struct {
	part   string
	result *ssh.ExecResult
	err    error
	sent   []string
}

func (f *fixExec) Exec(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return f.ExecSudo(ctx, cmd)
}

func (f *fixExec) ExecSudo(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	f.sent = append(f.sent, cmd)
	if strings.HasPrefix(cmd, f.part) {
		return f.result, f.err
	}
	return &ssh.ExecResult{}, nil
}

func TestFixDriftReportsFailedCommands(t *testing.T) {
	drift := DriftResult{Path: "/etc/x", Status: DriftStatusPermissionsChanged, Expected: FileState{Mode: "644", Owner: "root", Group: "root"}}
	lost := errors.New("lost")
	for _, part := range []string{"chmod", "chown"} {
		for name, f := range map[string]*fixExec{
			"exit status": {part: part, result: &ssh.ExecResult{ExitCode: 1}},
			"transport":   {part: part, err: lost},
			"no result":   {part: part},
		} {
			t.Run(part+"/"+name, func(t *testing.T) {
				if err := NewManager().FixDrift(context.Background(), f, drift, nil); err == nil || (f.err != nil && !errors.Is(err, f.err)) {
					t.Fatalf("got %v", err)
				}
				want := 1
				if part == "chown" {
					want = 2
				}
				if len(f.sent) != want {
					t.Fatalf("sent %q", f.sent)
				}
			})
		}
	}
}
