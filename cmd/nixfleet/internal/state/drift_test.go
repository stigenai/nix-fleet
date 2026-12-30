package state

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

// A missing file must report DriftStatusMissing. It used to report
// content drift, because the hash command was piped through `cut` and the
// pipeline's exit status came from cut (always 0) instead of sha256sum.
func TestCheckDriftMissingFile(t *testing.T) {
	client := ssh.NewMockClient()
	client.RegisterCommandOutput("sha256sum -- '/etc/gone.conf'", "", 1)

	results, err := NewManager().CheckDrift(context.Background(), client, map[string]FileState{
		"/etc/gone.conf": {Path: "/etc/gone.conf", Hash: "abc", Mode: "0644", Owner: "root", Group: "root"},
	})
	if err != nil {
		t.Fatalf("CheckDrift: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != DriftStatusMissing {
		t.Errorf("expected %q, got %q", DriftStatusMissing, results[0].Status)
	}

	// The hash must not be gathered through a pipeline, or the exit status is
	// masked again.
	for _, cmd := range client.ExecLog {
		if strings.HasPrefix(cmd, "sha256sum") && strings.Contains(cmd, "|") {
			t.Errorf("hash command must not be a pipeline: %q", cmd)
		}
	}
}

// sha256sum exiting 0 with no output (seen when the path is a directory on
// some coreutils builds) is missing, not an empty-hash content change.
func TestCheckDriftEmptyHashOutput(t *testing.T) {
	client := ssh.NewMockClient()
	client.RegisterCommandOutput("sha256sum -- '/etc/empty.conf'", "\n", 0)

	results, err := NewManager().CheckDrift(context.Background(), client, map[string]FileState{
		"/etc/empty.conf": {Path: "/etc/empty.conf", Hash: "abc"},
	})
	if err != nil {
		t.Fatalf("CheckDrift: %v", err)
	}
	if results[0].Status != DriftStatusMissing {
		t.Errorf("expected %q, got %q", DriftStatusMissing, results[0].Status)
	}
}

// The hash is the first field of "<hash>  <path>" output, and a file that
// matches is not drift.
func TestCheckDriftParsesHashAndPermissions(t *testing.T) {
	client := ssh.NewMockClient()
	client.RegisterCommandOutput("sha256sum -- '/etc/ok.conf'", "deadbeef  /etc/ok.conf\n", 0)
	client.RegisterCommandOutput("stat -c '%a %U %G' -- '/etc/ok.conf'", "644 root root\n", 0)

	results, err := NewManager().CheckDrift(context.Background(), client, map[string]FileState{
		"/etc/ok.conf": {Path: "/etc/ok.conf", Hash: "deadbeef", Mode: "644", Owner: "root", Group: "root"},
	})
	if err != nil {
		t.Fatalf("CheckDrift: %v", err)
	}
	if results[0].Actual.Hash != "deadbeef" {
		t.Errorf("hash = %q, want deadbeef", results[0].Actual.Hash)
	}
	if results[0].Status != DriftStatusOK {
		t.Errorf("expected %q, got %q", DriftStatusOK, results[0].Status)
	}
}

// probeExec answers the hash probe and the stat probe of CheckDrift.
type probeExec struct {
	hash, stat       *ssh.ExecResult
	hashErr, statErr error
	sent             []string
}

func (p *probeExec) Exec(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	p.sent = append(p.sent, cmd)
	if strings.Contains(cmd, "sha256sum") {
		return p.hash, p.hashErr
	}
	return p.stat, p.statErr
}

func (p *probeExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return p.Exec(ctx, cmd)
}

func TestCheckDriftProbeReplies(t *testing.T) {
	lost := errors.New("lost")
	reply := func(out string, exit int) *ssh.ExecResult { return &ssh.ExecResult{Stdout: out, ExitCode: exit} }
	hash, stat := reply("abc  f\n", 0), reply("644 root root\n", 0)
	// Each form has a GNU command and a BSD command.
	forms := []struct {
		follow bool
		sent   []string
	}{
		{false, []string{
			"sha256sum -- '/etc/x' 2>/dev/null",
			"stat -c '%a %U %G' -- '/etc/x' 2>/dev/null || stat -f '%Lp %Su %Sg' -- '/etc/x' 2>/dev/null",
		}},
		{true, []string{
			"if command -v sha256sum >/dev/null; then sha256sum -- '/etc/x'; else shasum -a 256 -- '/etc/x'; fi",
			"stat -L -c '%a %U %G' -- '/etc/x' 2>/dev/null || stat -L -f '%Lp %Su %Sg' -- '/etc/x' 2>/dev/null",
		}},
	}
	for name, tt := range map[string]struct {
		probe probeExec
		want  DriftStatus // empty: CheckDrift must return an error
		cause error
	}{
		"good":             {probe: probeExec{hash: hash, stat: stat}, want: DriftStatusOK},
		"hash lost":        {probe: probeExec{hashErr: lost, stat: stat}, cause: lost},
		"hash no result":   {probe: probeExec{stat: stat}, want: DriftStatusMissing},
		"hash exit status": {probe: probeExec{hash: reply("abc  f\n", 1), stat: stat}, want: DriftStatusMissing},
		"hash empty":       {probe: probeExec{hash: reply("\n", 0), stat: stat}, want: DriftStatusMissing},
		"stat lost":        {probe: probeExec{hash: hash, statErr: lost}, cause: lost},
		"stat no result":   {probe: probeExec{hash: hash}},
		"stat exit status": {probe: probeExec{hash: hash, stat: reply("644 root root\n", 1)}},
		"stat empty":       {probe: probeExec{hash: hash, stat: reply("\n", 0)}},
		"stat one field":   {probe: probeExec{hash: hash, stat: reply("644\n", 0)}},
		"stat two fields":  {probe: probeExec{hash: hash, stat: reply("644 root\n", 0)}},
	} {
		for _, form := range forms {
			probe := tt.probe
			got, err := NewManager().CheckDrift(context.Background(), &probe, map[string]FileState{
				"/etc/x": {Hash: "abc", Mode: "644", Owner: "root", Group: "root", FollowSymlink: form.follow},
			})
			if tt.want == "" {
				if err == nil || got != nil || (tt.cause != nil && !errors.Is(err, tt.cause)) {
					t.Errorf("%s, follow %v: got %+v, %v", name, form.follow, got, err)
				}
			} else if err != nil || len(got) != 1 || got[0].Status != tt.want {
				t.Errorf("%s, follow %v: want %q, got %+v, %v", name, form.follow, tt.want, got, err)
			}
			if !slices.Equal(probe.sent, form.sent[:len(probe.sent)]) || (tt.want == DriftStatusOK && len(probe.sent) != 2) {
				t.Errorf("%s, follow %v: sent %q", name, form.follow, probe.sent)
			}
		}
	}
}

// Each remote path must be one literal shell word.
func TestDriftPathArguments(t *testing.T) {
	const path, word = "/etc/my app/it's.conf", `'/etc/my app/it'\''s.conf'`
	for _, tt := range []struct {
		follow     bool
		hash, stat string
	}{
		{false,
			"sha256sum -- " + word + " 2>/dev/null",
			"stat -c '%a %U %G' -- " + word + " 2>/dev/null || stat -f '%Lp %Su %Sg' -- " + word + " 2>/dev/null"},
		{true,
			"if command -v sha256sum >/dev/null; then sha256sum -- " + word + "; else shasum -a 256 -- " + word + "; fi",
			"stat -L -c '%a %U %G' -- " + word + " 2>/dev/null || stat -L -f '%Lp %Su %Sg' -- " + word + " 2>/dev/null"},
	} {
		probe := &probeExec{hash: &ssh.ExecResult{Stdout: "abc  f\n"}, stat: &ssh.ExecResult{Stdout: "600 root root\n"}}
		m := NewManager()
		results, err := m.CheckDrift(context.Background(), probe, map[string]FileState{
			path: {Hash: "abc", Mode: "644", Owner: "root", Group: "root", FollowSymlink: tt.follow},
		})
		if err != nil || len(results) != 1 {
			t.Fatalf("follow %v: got %+v, %v", tt.follow, results, err)
		}
		if err := m.FixDrift(context.Background(), probe, results[0], nil); err != nil {
			t.Fatalf("follow %v: FixDrift: %v", tt.follow, err)
		}
		want := []string{tt.hash, tt.stat, "chmod -- '644' " + word, "chown -- 'root:root' " + word}
		if !slices.Equal(probe.sent, want) {
			t.Errorf("follow %v: sent %q, want %q", tt.follow, probe.sent, want)
		}
	}
}
