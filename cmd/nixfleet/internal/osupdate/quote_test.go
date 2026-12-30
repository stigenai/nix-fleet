package osupdate

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type quoteExec struct{ commands []string }

func (e *quoteExec) Exec(_ context.Context, cmd string) (*ssh.ExecResult, error) {
	e.commands = append(e.commands, cmd)
	return &ssh.ExecResult{}, nil
}

func (e *quoteExec) ExecSudo(ctx context.Context, cmd string) (*ssh.ExecResult, error) {
	return e.Exec(ctx, cmd)
}

func TestHoldQuotesPackages(t *testing.T) {
	client := &quoteExec{}
	packages := []string{"a b'c", "d"}
	if err := NewUpdater().HoldPackages(context.Background(), client, packages); err != nil {
		t.Fatal(err)
	}
	if err := NewUpdater().UnholdPackages(context.Background(), client, packages); err != nil {
		t.Fatal(err)
	}
	operands := ssh.ShellQuote("a b'c") + " " + ssh.ShellQuote("d")
	want := []string{"apt-mark hold -- " + operands, "apt-mark unhold -- " + operands}
	if !slices.Equal(client.commands, want) {
		t.Errorf("commands = %q, want %q", client.commands, want)
	}
}

func TestEOLUpgradeChecksCodenames(t *testing.T) {
	for _, tt := range []struct {
		name, from, to string
		ok             bool
	}{
		{"valid", "plucky", "noble", true},
		{"bad host codename", "a'b", "noble", false},
		{"bad next codename", "plucky", "a/b", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &quoteExec{}
			cfg := DefaultReleaseUpgradeConfig()
			cfg.AllowEOL, cfg.NextCodename = true, tt.to
			err := NewUpdater().StartReleaseUpgrade(context.Background(), client, &ReleaseInfo{RunningEOL: true, Codename: tt.from}, cfg)
			sent := strings.Join(client.commands, "\n")
			if tt.ok && (err != nil || !strings.Contains(sent, "s/plucky/noble/g")) {
				t.Errorf("err = %v, commands = %q", err, sent)
			}
			if !tt.ok && (err == nil || strings.Contains(sent, "sed")) {
				t.Errorf("err = %v, commands = %q, want an error and no sed", err, sent)
			}
		})
	}
}
