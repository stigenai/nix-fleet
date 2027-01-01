package pki

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/inventory"
	"github.com/nixfleet/nixfleet/internal/ssh"
)

func TestSaveHostCertEncryptionFailure(t *testing.T) {
	dir := t.TempDir()
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	age := filepath.Join(bin, "age")
	writeAge := func(script string) {
		t.Helper()
		if err := os.WriteFile(age, []byte("#!/bin/sh\nfor last; do :; done\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeAge("printf encrypted > \"$last\"")
	store := NewStore(dir, []string{"age1test"}, nil)
	cert := &IssuedCert{Hostname: "h1", Name: "service", CertPEM: []byte("cert"), ChainPEM: []byte("chain"), KeyPEM: []byte("key")}
	if err := store.SaveHostCert(cert); err != nil {
		t.Fatal(err)
	}
	writeAge("printf partial > \"$last\" && exit 1")
	cert.CertPEM, cert.ChainPEM, cert.KeyPEM = []byte("new cert"), nil, []byte("new key")
	if err := store.SaveHostCert(cert); err == nil {
		t.Fatal("expected encryption error")
	}
	hostDir := filepath.Join(dir, "hosts", "h1")
	files, err := os.ReadDir(hostDir)
	if err != nil || len(files) != 3 {
		t.Fatalf("expected three files: %v, %v", files, err)
	}
	for name, want := range map[string]string{"service.crt": "cert", "service.chain.crt": "chain", "service.key.age": "encrypted"} {
		got, err := os.ReadFile(filepath.Join(hostDir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s changed after encryption failed: %v", name, err)
		}
	}
	key, err := os.Stat(filepath.Join(hostDir, "service.key.age"))
	if err != nil {
		t.Fatal(err)
	}
	if key.Mode().Perm() != 0600 {
		t.Errorf("key mode = %o, want 0600", key.Mode().Perm())
	}
	cert.Hostname = "new-host"
	if err := store.SaveHostCert(cert); err == nil {
		t.Fatal("expected encryption error on first issue")
	}
	files, err = os.ReadDir(filepath.Join(dir, "hosts", cert.Hostname))
	if err != nil || len(files) != 0 {
		t.Fatalf("expected no host files: %v, %v", files, err)
	}
}

func TestSaveHostCertChain(t *testing.T) {
	dir := t.TempDir()
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte("#!/bin/sh\nfor last; do :; done\nprintf encrypted > \"$last\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	store := NewStore(dir, []string{"age1test"}, nil)
	cert := &IssuedCert{Hostname: "h1", Name: "service", CertPEM: []byte("cert"), ChainPEM: []byte("chain"), KeyPEM: []byte("key")}
	chain := filepath.Join(dir, "hosts", "h1", "service.chain.crt")
	if err := store.SaveHostCert(cert); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(chain); err != nil || string(got) != "chain" {
		t.Fatalf("expected saved chain: %q, %v", got, err)
	}
	cert.ChainPEM = nil
	if err := store.SaveHostCert(cert); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(chain); !os.IsNotExist(err) {
		t.Fatalf("expected old chain to be absent: %v", err)
	}
	if err := store.SaveHostCert(cert); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(chain, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveHostCert(cert); err == nil || !strings.Contains(err.Error(), "remove old certificate chain") {
		t.Fatalf("expected chain removal error: %v", err)
	}
}

func TestSaveHostCertFileErrors(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	for _, tc := range []struct {
		name, ageScript, wantError string
	}{
		{"stage directory", "exit 1", "create host staging directory:"},
		{"key permissions", "exit 0", "set host key permissions:"},
		{"certificate write", `printf encrypted > "$last" && mkdir "${last%/*}/service.crt"`, "write staged host certificate:"},
		{"chain write", `printf encrypted > "$last" && mkdir "${last%/*}/service.chain.crt"`, "write staged certificate chain:"},
		{"publish", `printf encrypted > "$last"`, "publish host file service.key.age:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hostDir := filepath.Join(dir, "hosts", "h1")
			if err := os.MkdirAll(hostDir, 0700); err != nil {
				t.Fatal(err)
			}
			wantFiles := 0
			switch tc.name {
			case "stage directory":
				if os.Geteuid() == 0 {
					t.Skip("root can write to the read-only host directory")
				}
				t.Cleanup(func() {
					if err := os.Chmod(hostDir, 0700); err != nil {
						t.Error(err)
					}
				})
				if err := os.Chmod(hostDir, 0500); err != nil {
					t.Fatal(err)
				}
			case "publish":
				if err := os.Mkdir(filepath.Join(hostDir, "service.key.age"), 0700); err != nil {
					t.Fatal(err)
				}
				wantFiles = 1
			}
			script := "#!/bin/sh\nfor last; do :; done\n" + tc.ageScript + "\n"
			if err := os.WriteFile(filepath.Join(bin, "age"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			store := NewStore(dir, []string{"age1test"}, nil)
			cert := &IssuedCert{Hostname: "h1", Name: "service", CertPEM: []byte("cert"), ChainPEM: []byte("chain"), KeyPEM: []byte("key")}
			if err := store.SaveHostCert(cert); err == nil || !strings.HasPrefix(err.Error(), tc.wantError) {
				t.Fatalf("SaveHostCert error = %v, want prefix %q", err, tc.wantError)
			}
			files, err := os.ReadDir(hostDir)
			if err != nil || len(files) != wantFiles {
				t.Fatalf("host files = %v, %v, want %d entries", files, err, wantFiles)
			}
		})
	}
}

type fileExecutor struct {
	command string
	input   []byte
	result  ssh.ExecResult
	err     error
}

func (e *fileExecutor) Exec(_ context.Context, command string) (*ssh.ExecResult, error) {
	e.command = command
	return &e.result, e.err
}
func (e *fileExecutor) ExecSudoStdin(_ context.Context, command string, input []byte) (*ssh.ExecResult, error) {
	e.command, e.input = command, input
	return &e.result, e.err
}

func TestDeployRejectsInvalidHostName(t *testing.T) {
	d := NewDeployer(&DeployConfig{PKIDir: t.TempDir()})
	result := d.Deploy(context.Background(), nil, &inventory.Host{Name: `a\b`})
	if result.Success || !strings.Contains(result.Error, `invalid host name "a\\b"`) {
		t.Fatalf("deploy = %+v, want an invalid host name error", result)
	}
}

type directorySetupExecutor struct {
	setupResult *ssh.ExecResult
	setupErr    error
	commands    []string
	upload      fileExecutor
}

func (e *directorySetupExecutor) Exec(_ context.Context, command string) (*ssh.ExecResult, error) {
	e.commands = append(e.commands, command)
	if len(e.commands) == 1 {
		return e.setupResult, e.setupErr
	}
	return &ssh.ExecResult{}, nil
}

func (e *directorySetupExecutor) ExecSudoStdin(ctx context.Context, command string, input []byte) (*ssh.ExecResult, error) {
	e.commands = append(e.commands, "upload")
	return e.upload.ExecSudoStdin(ctx, command, input)
}

func TestDeployDirectorySetup(t *testing.T) {
	const setup = "sudo mkdir -p -- '/etc/nixfleet/pki' && sudo chmod -- 755 '/etc/nixfleet/pki'"
	ca, err := InitCA(&CAConfig{CommonName: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	certificate := string(ca.CertPEM)
	config := DefaultDeployConfig()
	config.PKIDir = t.TempDir()
	config.CAOnly = true
	caDir := filepath.Join(config.PKIDir, "ca")
	if err := os.Mkdir(caDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), []byte(certificate), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		result  *ssh.ExecResult
		err     error
		wantErr string
	}{
		{"exit1", &ssh.ExecResult{ExitCode: 1}, nil, "creating directory: remote exit status 1"},
		{"exit42", &ssh.ExecResult{ExitCode: 42}, nil, "creating directory: remote exit status 42"},
		{"transport", nil, errors.New("transport failed"), "creating directory: transport failed"},
		{"success", &ssh.ExecResult{}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.TrustSystem = tc.wantErr != ""
			client := &directorySetupExecutor{setupResult: tc.result, setupErr: tc.err}
			result := NewDeployer(config).Deploy(context.Background(), client, &inventory.Host{Name: "h1", Base: "ubuntu"})
			wantSuccess := tc.wantErr == ""
			if result.Error != tc.wantErr || result.Success != wantSuccess || result.CADeployed != wantSuccess ||
				result.CertDeployed || result.KeyDeployed || result.TrustUpdated {
				t.Errorf("deploy = %+v, want success and CA deployed = %t, error = %q", result, wantSuccess, tc.wantErr)
			}
			wantCommands := []string{setup}
			if wantSuccess {
				wantCommands = append(wantCommands, "upload")
				if string(client.upload.input) != certificate || !strings.Contains(client.upload.command, "'/etc/nixfleet/pki/ca.crt'") {
					t.Errorf("want the CA fixture uploaded to ca.crt")
				}
			}
			if !slices.Equal(client.commands, wantCommands) {
				t.Errorf("SSH calls = %q, want %q", client.commands, wantCommands)
			}
		})
	}
}

func TestDeployQuotesDestDir(t *testing.T) {
	config := DefaultDeployConfig()
	config.PKIDir = t.TempDir()
	config.DestDir = "/a b'c$(touch quote-marker)"
	if err := os.Mkdir(filepath.Join(config.PKIDir, "ca"), 0700); err != nil {
		t.Fatal(err)
	}
	ca, err := InitCA(&CAConfig{CommonName: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config.PKIDir, "ca", "root.crt"), ca.CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	client := &directorySetupExecutor{setupResult: &ssh.ExecResult{ExitCode: 1}}
	NewDeployer(config).Deploy(context.Background(), client, &inventory.Host{Name: "h1", Base: "ubuntu"})
	q := ssh.ShellQuote(config.DestDir)
	want := []string{"sudo mkdir -p -- " + q + " && sudo chmod -- 755 " + q}
	if !slices.Equal(client.commands, want) {
		t.Errorf("SSH calls = %q, want %q", client.commands, want)
	}
}

func TestDeployFileContentPrivateStdin(t *testing.T) {
	key := []byte("synthetic-private-key\nwith special characters '$;\n")
	dest := filepath.Join(t.TempDir(), "host '$(touch injected).key")
	client := &fileExecutor{}
	if err := DeployFileContent(context.Background(), client, key, dest, "0600"); err != nil {
		t.Fatal(err)
	}
	if string(client.input) != string(key) {
		t.Fatal("private key was not transported over stdin")
	}
	if strings.Contains(client.command, string(key)) || strings.Contains(client.command, base64.StdEncoding.EncodeToString(key)) {
		t.Fatal("command contains private key material")
	}
	// Execute only the generated file-writing shell locally with synthetic content;
	// no SSH, sudo, or real private material is involved.
	run := func() {
		t.Helper()
		cmd := exec.Command("sh", "-c", client.command)
		cmd.Stdin = strings.NewReader(string(client.input))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write failed: %v: %s", err, out)
		}
		got, err := os.ReadFile(dest)
		if err != nil || string(got) != string(key) {
			t.Fatalf("wrong content: %v", err)
		}
		info, err := os.Stat(dest)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("key mode is not private: %v", err)
		}
	}
	run()
	// Replacing an existing permissive key must not retain its mode.
	if err := os.Chmod(dest, 0644); err != nil {
		t.Fatal(err)
	}
	run()
	// A final-component symlink must be replaced, not followed.
	victim := filepath.Join(filepath.Dir(dest), "victim")
	if err := os.WriteFile(victim, []byte("unchanged"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, dest); err != nil {
		t.Fatal(err)
	}
	run()
	got, _ := os.ReadFile(victim)
	if string(got) != "unchanged" {
		t.Fatal("followed destination symlink")
	}
	entries, _ := os.ReadDir(filepath.Dir(dest))
	if len(entries) != 2 {
		t.Fatal("temporary file leaked")
	}
}

// A destination that starts with "-" must stay an operand of each command.
func TestDeployFileContentDashDestination(t *testing.T) {
	client := &fileExecutor{}
	if err := DeployFileContent(context.Background(), client, []byte("synthetic"), "-host.crt", "0644"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", client.command)
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(string(client.input))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write failed: %v: %s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(cmd.Dir, "-host.crt"))
	if err != nil || string(got) != "synthetic" {
		t.Fatalf("content = %q, %v", got, err)
	}
}

func TestDeployFileContentDashDestinationCleanup(t *testing.T) {
	client := &fileExecutor{}
	if err := DeployFileContent(context.Background(), client, []byte("synthetic"), "-host.crt", "invalid-mode"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", client.command)
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(string(client.input))
	if err := cmd.Run(); err == nil {
		t.Fatal("an invalid mode did not fail")
	}
	if entries, _ := os.ReadDir(cmd.Dir); len(entries) != 0 {
		t.Fatalf("temporary file leaked: %v", entries)
	}
}

func TestDeployFileContentErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client fileExecutor
	}{
		{"remote exit", fileExecutor{result: ssh.ExecResult{ExitCode: 1}}},
		{"transport", fileExecutor{err: errors.New("transport failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := DeployFileContent(context.Background(), &tc.client, []byte("synthetic"), "/not/executed", "0600"); err == nil {
				t.Fatal("failure reported as success")
			}
		})
	}
}

func TestDeployFileContentCertificateAndFailedWrite(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "ca.crt")
	for _, mode := range []string{"0644", "invalid-mode"} {
		client := &fileExecutor{}
		if err := DeployFileContent(context.Background(), client, []byte("synthetic certificate"), dest, mode); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", client.command)
		cmd.Stdin = strings.NewReader(string(client.input))
		err := cmd.Run()
		if (err != nil) != (mode == "invalid-mode") {
			t.Fatalf("mode %s: %v", mode, err)
		}
		info, err := os.Stat(dest)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("certificate mode changed: %v", err)
		}
		entries, _ := os.ReadDir(filepath.Dir(dest))
		if len(entries) != 1 {
			t.Fatal("failed write leaked temporary file")
		}
	}
}

func TestUpdateSystemTrust(t *testing.T) {
	d := NewDeployer(DefaultDeployConfig())
	caPath := "/etc/nixfleet/pki/ca 'test'.crt"
	wantCmd := "sudo cp -- " + ssh.ShellQuote(caPath) + " /usr/local/share/ca-certificates/nixfleet-ca.crt && sudo update-ca-certificates"

	t.Run("supported bases", func(t *testing.T) {
		for _, tc := range []struct {
			base    string
			wantCmd string
		}{
			{"ubuntu", wantCmd},
			{"dgx", wantCmd},
			{"kairos", wantCmd},
			{"nixos", ""},
			{"darwin", ""},
		} {
			t.Run(tc.base, func(t *testing.T) {
				client := &fileExecutor{}
				if err := d.updateSystemTrust(context.Background(), client, tc.base, caPath); err != nil {
					t.Fatalf("updateSystemTrust(%q) unexpected error: %v", tc.base, err)
				}
				if client.command != tc.wantCmd {
					t.Fatalf("command = %q, want %q", client.command, tc.wantCmd)
				}
			})
		}
	})

	t.Run("error cases", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			base   string
			client fileExecutor
		}{
			{
				name:   "unknown base",
				base:   "plan9",
				client: fileExecutor{},
			},
			{
				name:   "non-zero exit code",
				base:   "kairos",
				client: fileExecutor{result: ssh.ExecResult{ExitCode: 1}},
			},
			{
				name:   "transport error",
				base:   "ubuntu",
				client: fileExecutor{err: errors.New("transport failed")},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := d.updateSystemTrust(context.Background(), &tc.client, tc.base, caPath); err == nil {
					t.Fatalf("%s: expected error, got nil", tc.name)
				}
			})
		}
	})
}
