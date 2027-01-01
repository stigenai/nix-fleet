package pullmode

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWebhookSignatureRuntimeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "webhook")
	key := []byte("fixture-key'$(no-command)\n")
	if err := os.WriteFile(path, key, 0600); err != nil {
		t.Fatal(err)
	}
	payload := "{\"status\":\"ok\"}"
	got, err := WebhookSignature(path, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	if got != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("wrong HMAC")
	}
	if _, err := WebhookSignature(path+"-missing", strings.NewReader(payload)); err == nil {
		t.Fatal("missing key accepted")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WebhookSignature(path, strings.NewReader(payload)); err == nil {
		t.Fatal("empty key accepted")
	}
}

func TestPullScriptRuntimeSecret(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.WebhookSecretFile = "/run/private/webhook'$(no-command)"
	script, err := renderPullScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "WEBHOOK_SECRET=") || strings.Contains(script, "webhook_signature") || strings.Contains(script, "-hmac") {
		t.Fatal("runtime secret must not be embedded or expanded into argv")
	}
	if !strings.Contains(script, "webhook-signature --secret-file '/run/private/webhook'\\''$(no-command)'") {
		t.Fatal("runtime path was not shell-quoted")
	}
	cfg.WebhookSecret = "legacy-secret"
	if _, err := renderPullScript(cfg); err == nil {
		t.Fatal("ambiguous inline and file secrets accepted")
	}
	cfg.WebhookSecret = ""
	cfg.WebhookSecretFile = "relative/path"
	if _, err := renderPullScript(cfg); err == nil {
		t.Fatal("relative runtime path accepted")
	}
}

func TestRuntimeWebhookNotifyFailsClosed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.WebhookSecretFile = "/run/private/webhook"
	script, err := renderPullScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(script, "log() {")
	notify := strings.Index(script, "notify() {")
	end := strings.Index(script[notify:], "\n}\n") + notify + len("\n}\n")
	// Run log and notify with test commands.
	snippet := "set -euo pipefail\nLOG_FILE=/dev/null\nHOST_NAME=test\nWEBHOOK_URL=https://example.invalid/hook\n" +
		"nixfleet() { return 7; }\ncurl() { echo unexpected-curl >&2; }\n" + script[start:end] + "\nnotify apply fixture\necho continued\n"
	out, err := exec.Command("bash", "-c", snippet).CombinedOutput()
	if err != nil {
		t.Fatalf("signer failure stopped the script: %v\n%s", err, out)
	}
	if want := "WARNING: webhook signer failed, notification not sent\ncontinued\n"; !strings.HasSuffix(string(out), want) {
		t.Errorf("output = %q, want suffix %q", out, want)
	}
	if strings.Contains(string(out), "unexpected-curl") {
		t.Fatal("unsigned webhook sent after signer failure")
	}
}

// A signer failure must not change what the pull does to the host.
func TestPullScriptContinuesWhenFileSignerFails(t *testing.T) {
	const warning = "WARNING: webhook signer failed, notification not sent"
	for _, tt := range []struct {
		name, failSigner, nixBuild string
		curls, warnings            int
		wantErr                    bool
		wantOut, wantGit           string
	}{
		{"signer works", "none", "", 2, 0, false, "Pull operation completed successfully", args("reset", "--hard", "origin/main")},
		{"each signature fails", "*", "", 0, 2, false, "Pull operation completed successfully", args("reset", "--hard", "origin/main")},
		{"build failure signature fails", "*Build failed*", "build) exit 1;;", 1, 1, true, "ERROR: Build failed", args("reset", "--hard", "old")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, rec, system, repo := filepath.Join(dir, "bin"), filepath.Join(dir, "rec"), filepath.Join(dir, "system"), filepath.Join(dir, "repo")
			for _, d := range []string{bin, rec, system, repo} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			files := map[string]string{filepath.Join(system, "activate"): "#!/bin/sh\n: >\"$REC/activated\""}
			for name, script := range pullFakes {
				files[filepath.Join(bin, name)] = script
			}
			files[filepath.Join(bin, "nix")] = "#!/bin/sh\ncase \"$1\" in path-info) echo \"$SYSTEM\";; " + tt.nixBuild + " esac"
			files[filepath.Join(bin, "nixfleet")] = "#!/bin/sh\ncase \"$(cat)\" in $FAIL_SIGNER) exit 7;; esac\necho fixture-signature"
			for path, data := range files {
				if err := os.WriteFile(path, []byte(data+"\n"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			script, err := renderPullScript(Config{RepoPath: repo, HostName: "h", Branch: "main",
				WebhookURL: "https://example.invalid/hook", WebhookSecretFile: "/run/private/webhook"})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", testScript(script, dir))
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "REC="+rec, "SYSTEM="+system, "FAIL_SIGNER="+tt.failSigner)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tt.wantErr || !strings.Contains(string(out), tt.wantOut) {
				t.Errorf("pull script: %v\n%s", err, out)
			}
			if n := strings.Count(string(out), warning); n != tt.warnings {
				t.Errorf("%d warnings, want %d:\n%s", n, tt.warnings, out)
			}
			if activated := exists(filepath.Join(rec, "activated")); activated == tt.wantErr {
				t.Errorf("activated = %v, want %v", activated, !tt.wantErr)
			}
			read := func(name string) string {
				data, err := os.ReadFile(filepath.Join(rec, name))
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				return string(data)
			}
			if git := read("git"); !strings.HasSuffix(git, tt.wantGit) {
				t.Errorf("git got %q, want suffix %q", git, tt.wantGit)
			}
			curl := read("curl")
			if sent, signed := strings.Count(curl, "<-X>"), strings.Count(curl, "<X-NixFleet-Signature: sha256=fixture-signature>"); sent != tt.curls || signed != tt.curls {
				t.Errorf("curl sent %d webhooks, %d signed; want %d: %q", sent, signed, tt.curls, curl)
			}
		})
	}
}

// inlineNotify renders an inline secret and returns a snippet that runs only
// the text from the assignment to the end of notify, with log.
func inlineNotify(t *testing.T, secret, run string) string {
	t.Helper()
	cfg := DefaultConfig()
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.WebhookSecret = secret
	script, err := renderPullScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(script, "\nWEBHOOK_SECRET=")
	notify := strings.Index(script, "notify() {")
	if start < 0 || notify < start {
		t.Fatal("no assignment before notify")
	}
	end := notify + strings.Index(script[notify:], "\n}\n") + len("\n}\n")
	return "set -uo pipefail\nHOST_NAME=test\nWEBHOOK_URL=https://example.invalid/hook\n" + script[start:end] + run
}

// signerTools puts a recorder before each program that the signer and notify
// can start. Each recorder writes one line, with \x1f between the arguments.
// curl only records. A program fails one time if its line is fail.
func signerTools(t *testing.T, snippet, fail string) (stdout []byte, calls []string, curl string, err error) {
	t.Helper()
	dir := t.TempDir()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	real := map[string]string{}
	for _, name := range []string{"openssl", "od", "tr", "awk", "cat"} {
		if real[name], err = exec.LookPath(name); err != nil {
			t.Fatal(err)
		}
	}
	real["curl"] = ""
	for name, path := range real {
		body := "#!" + bash + "\nIFS=$'\\037'\n"
		if name == "curl" {
			body += "printf '%s\\n' \"$*\" >>\"$REC/curl-args\"\n"
		} else {
			body += "line=" + name + "\n(( $# )) && line+=\"$IFS$*\"\nprintf '%s\\n' \"$line\" >>\"$REC/calls\"\n" +
				"if [[ $line == \"$FAIL\" && ! -e $REC/failed ]]; then : >\"$REC/failed\"; exit 1; fi\n" +
				"exec " + path + " \"$@\"\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bash, "-c", snippet)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "REC="+dir,
		"FAIL="+strings.ReplaceAll(fail, "|", "\x1f"))
	stdout, err = cmd.Output()
	read := func(name string) string {
		data, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			t.Fatal(readErr)
		}
		return strings.TrimSuffix(string(data), "\n")
	}
	return stdout, strings.Split(read("calls"), "\n"), read("curl-args"), err
}

// curlSignature returns the signature header value and the payload of curl.
func curlSignature(t *testing.T, curl string) (signature, payload string) {
	t.Helper()
	args := strings.Split(curl, "\x1f")
	found := false
	for i, arg := range args {
		if value, ok := strings.CutPrefix(arg, "X-NixFleet-Signature: sha256="); ok {
			signature, found = value, true
		}
		if arg == "-d" && i+1 < len(args) {
			payload = args[i+1]
		}
	}
	if !found || payload == "" {
		t.Fatalf("curl got no signature header or payload: %q", args)
	}
	return signature, payload
}

func TestInlineWebhookSignature(t *testing.T) {
	// A call that is not in this list can hold the key, a pad or a hashed key.
	permitted := []string{
		"openssl|dgst|-sha256", "openssl|dgst|-sha256|-binary",
		"od|-An|-v|-tx1", "tr|-d| \\n", "awk|{print $2}", "cat",
	}
	for i := range permitted {
		permitted[i] = strings.ReplaceAll(permitted[i], "|", "\x1f")
	}
	for name, secret := range map[string]string{
		"NUL in the inner pad": "a6b",
		"hostile":              hostile,
		"leading dash":         "-n leading dash",
		"format text":          `%s\x41\c text`,
		"final newline":        "fixture-key\n",
		"63 bytes":             strings.Repeat("k", 63),
		"64 bytes":             strings.Repeat("k", 64),
		"65 bytes":             strings.Repeat("k", 65),
		"200 bytes":            strings.Repeat("k", 200),
		"66 bytes of 33 runes": strings.Repeat("é", 33),
	} {
		t.Run(name, func(t *testing.T) {
			_, calls, curl, err := signerTools(t, inlineNotify(t, secret, "\nnotify apply fixture\n"), "")
			if err != nil {
				t.Fatal(err)
			}
			for _, call := range calls {
				if !slices.Contains(permitted, call) {
					t.Errorf("call is not permitted: %q", call)
				}
			}
			if len(secret) >= 8 && strings.Contains(curl, secret) {
				t.Errorf("curl got the secret: %q", curl)
			}
			signature, payload := curlSignature(t, curl)
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(payload))
			if want := hex.EncodeToString(mac.Sum(nil)); signature != want {
				t.Errorf("signature = %q, want %q", signature, want)
			}
		})
	}
	for name, tt := range map[string]struct{ secret, fail string }{
		"od fails":                         {"short", "od|-An|-v|-tx1"},
		"inner openssl fails":              {"short", "openssl|dgst|-sha256|-binary"},
		"outer openssl fails":              {"short", "openssl|dgst|-sha256"},
		"openssl fails to hash a long key": {strings.Repeat("k", 65), "openssl|dgst|-sha256|-binary"},
	} {
		t.Run(name, func(t *testing.T) {
			out, _, _, err := signerTools(t, inlineNotify(t, tt.secret, "\nprintf x | webhook_signature\n"), tt.fail)
			if err == nil || len(out) != 0 {
				t.Errorf("webhook_signature = %q, %v; want no output and an error", out, err)
			}
			// set -e as in the pull script: notify must not stop the pull.
			out, _, curl, err := signerTools(t, inlineNotify(t, tt.secret,
				"\nLOG_FILE=/dev/null\nset -e\nnotify apply fixture\necho continued\n"), tt.fail)
			if err != nil {
				t.Fatal(err)
			}
			if curl != "" {
				t.Errorf("curl was called: %q", curl)
			}
			if want := "WARNING: webhook signer failed, notification not sent\ncontinued\n"; !strings.HasSuffix(string(out), want) {
				t.Errorf("output = %q, want suffix %q", out, want)
			}
		})
	}
}

func TestInlineWebhookSecretUse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WebhookURL = "https://example.invalid/hook"
	cfg.WebhookSecret = "one-line-secret"
	script, err := renderPullScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(line, "WEBHOOK_SECRET") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(line, "WEBHOOK_SECRET=") {
			continue
		}
		// printf is a shell builtin, so it has no process arguments.
		if strings.Count(line, "WEBHOOK_SECRET") != 1 || !strings.Contains(line, `printf '%s' "$WEBHOOK_SECRET" |`) {
			t.Errorf("unexpected use of the secret: %q", line)
		}
	}
	for _, bad := range []string{"-hmac", "-macopt", "export WEBHOOK_SECRET"} {
		if strings.Contains(script, bad) {
			t.Errorf("script contains %q", bad)
		}
	}
}
