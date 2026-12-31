package pullmode

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/ssh"
)

type stdinExecFunc func(context.Context, string, []byte) (*ssh.ExecResult, error)

func (f stdinExecFunc) ExecSudoStdin(ctx context.Context, command string, data []byte) (*ssh.ExecResult, error) {
	return f(ctx, command, data)
}

func TestInstallPullScriptPrivate(t *testing.T) {
	for _, tc := range []struct {
		name, url, secret, file string
	}{
		{"inline", "https://example.invalid/hook", "test-marker", ""},
		{"inline-without-url", "", "test-marker", ""},
		{"secret-file", "https://example.invalid/hook", "", "/run/private/webhook-key"},
		{"no-webhook", "", "", ""},
	} {
		for _, state := range []string{"new", "existing"} {
			t.Run(tc.name+"/"+state, func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.WebhookURL, cfg.WebhookSecret, cfg.WebhookSecretFile = tc.url, tc.secret, tc.file
				dest := filepath.Join(t.TempDir(), "nixfleet-pull")
				const old = "old script"
				var reader *os.File
				if state == "existing" {
					if err := os.WriteFile(dest, []byte(old), 0755); err != nil {
						t.Fatal(err)
					}
					var err error
					reader, err = os.Open(dest)
					if err != nil {
						t.Fatal(err)
					}
					defer reader.Close()
				}
				client := stdinExecFunc(func(ctx context.Context, command string, data []byte) (*ssh.ExecResult, error) {
					command = strings.ReplaceAll(command, "/usr/local/bin/nixfleet-pull", dest)
					cmd := exec.CommandContext(ctx, "sh", "-c", command)
					cmd.Stdin = strings.NewReader(string(data))
					return &ssh.ExecResult{}, cmd.Run()
				})
				if err := (&Installer{}).installPullScript(context.Background(), client, cfg); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(dest)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != 0700 {
					t.Errorf("mode = %04o, want 0700", got)
				}
				if reader != nil {
					data, err := io.ReadAll(reader)
					if err != nil {
						t.Fatal(err)
					}
					if string(data) != old {
						t.Error("open descriptor sees new script content")
					}
				}
			})
		}
	}
}

func TestInstallPullScriptError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result *ssh.ExecResult
		err    error
	}{
		{"transport", nil, errors.New("transport failed")},
		{"exit", &ssh.ExecResult{ExitCode: 1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := stdinExecFunc(func(context.Context, string, []byte) (*ssh.ExecResult, error) {
				return tc.result, tc.err
			})
			err := (&Installer{}).installPullScript(context.Background(), client, DefaultConfig())
			if err == nil || !strings.HasPrefix(err.Error(), "failed to install script") {
				t.Fatalf("want install error, got %v", err)
			}
		})
	}
}

// The pull script embeds WEBHOOK_SECRET. It is streamed over stdin, so neither
// the script nor the secret may appear in the remote command (argv is readable
// by every user on the host via /proc).
func TestWriteRemoteFileCommandCarriesNoPayload(t *testing.T) {
	const marker = "s3cr3t-webhook-value"

	cfg := DefaultConfig()
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.WebhookSecret = marker

	script, err := renderPullScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, marker) {
		t.Fatalf("test is vacuous: rendered script does not contain the secret")
	}

	var cmd string
	var stdin []byte
	client := stdinExecFunc(func(_ context.Context, command string, data []byte) (*ssh.ExecResult, error) {
		cmd, stdin = command, data
		return &ssh.ExecResult{}, nil
	})
	if err := (&Installer{}).installPullScript(context.Background(), client, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cmd, marker) {
		t.Errorf("remote command leaks the webhook secret: %s", cmd)
	}
	if strings.Contains(cmd, "WEBHOOK_SECRET") {
		t.Errorf("remote command embeds the script: %s", cmd)
	}
	if !strings.Contains(cmd, "cat > ") || !strings.Contains(cmd, "'/usr/local/bin/nixfleet-pull'") || string(stdin) != script {
		t.Errorf("remote command should read the payload from stdin, got: %s", cmd)
	}
}

// A dest or mode containing a quote must not break out of its shell word.
func TestWriteRemoteFileCommandQuotesArgs(t *testing.T) {
	cmd := writeRemoteFileCommand("/tmp/x'; id; '", "0644")
	if strings.Contains(cmd, "; id; ") && !strings.Contains(cmd, `'\''; id; '\''`) {
		t.Errorf("dest not escaped: %s", cmd)
	}
	if !strings.HasPrefix(cmd, "umask 077 && ") {
		t.Errorf("want a restrictive umask before the write, got: %s", cmd)
	}
}
