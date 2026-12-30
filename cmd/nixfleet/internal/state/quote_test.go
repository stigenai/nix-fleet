package state

import (
	"context"
	"slices"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type quoteExec struct{ commands []string }

func (e *quoteExec) Exec(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	e.commands = append(e.commands, cmd)
	return &ssh.ExecResult{Stdout: "644 root root"}, nil
}

func (e *quoteExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return e.Exec(ctx, cmd)
}

func TestFixDriftQuotesOperands(t *testing.T) {
	const v = "a b'c$(touch quote-marker)"
	q := ssh.ShellQuote
	for _, tt := range []struct {
		name, path, mode, owner, group string
		want                           []string
	}{
		{"normal", "/etc/x", "644", "root", "root", []string{"chmod -- '644' '/etc/x'", "chown -- 'root:root' '/etc/x'"}},
		{"hostile", "/" + v, v, v, v, []string{"chmod -- " + q(v) + " " + q("/"+v), "chown -- " + q(v+":"+v) + " " + q("/"+v)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &quoteExec{}
			drift := DriftResult{Path: tt.path, Status: DriftStatusPermissionsChanged, Expected: FileState{Mode: tt.mode, Owner: tt.owner, Group: tt.group}}
			if err := NewManager().FixDrift(context.Background(), client, drift, nil); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(client.commands, tt.want) {
				t.Errorf("commands = %q, want %q", client.commands, tt.want)
			}
		})
	}
}

func TestCheckDriftQuotesPath(t *testing.T) {
	path := "/a b'c$(touch quote-marker)"
	client := &quoteExec{}
	if _, err := NewManager().CheckDrift(context.Background(), client, map[string]FileState{path: {Path: path}}); err != nil {
		t.Fatal(err)
	}
	q := ssh.ShellQuote(path)
	want := []string{"sha256sum -- " + q + " 2>/dev/null", "stat -c '%a %U %G' -- " + q + " 2>/dev/null || stat -f '%Lp %Su %Sg' -- " + q + " 2>/dev/null"}
	if !slices.Equal(client.commands, want) {
		t.Errorf("commands = %q, want %q", client.commands, want)
	}

	client = &quoteExec{}
	if _, err := NewManager().CheckDrift(context.Background(), client, map[string]FileState{path: {Path: path, FollowSymlink: true}}); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"if command -v sha256sum >/dev/null; then sha256sum -- " + q + "; else shasum -a 256 -- " + q + "; fi",
		"stat -L -c '%a %U %G' -- " + q + " 2>/dev/null || stat -L -f '%Lp %Su %Sg' -- " + q + " 2>/dev/null",
	}
	if !slices.Equal(client.commands, want) {
		t.Errorf("commands = %q, want %q", client.commands, want)
	}
}
