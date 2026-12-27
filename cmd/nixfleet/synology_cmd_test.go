package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/synology"
)

func TestSynologyConnectTLSConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":true,"data":{"sid":"test-session"}}`)
	}))
	defer srv.Close()
	host, portText, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	// The CLI evaluates only this fixture; no Nix or fleet endpoint is invoked.
	if err := os.WriteFile(filepath.Join(dir, "nix"), []byte("#!/bin/sh\nprintf '%s\\n' \"$DSM_TEST_CONFIG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SYNOLOGY_PASSWORD", "test-password")
	previousFlake := flakePath
	flakePath = dir
	t.Cleanup(func() { flakePath = previousFlake })
	for _, tt := range []struct {
		name    string
		verify  bool
		ca      string
		wantErr bool
	}{
		{"legacy", false, "", false},
		{"untrusted", true, "", true},
		{"trusted CA", true, caFile, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := synology.Config{Enable: true, Host: host, Port: port, HTTPS: true, VerifyTLS: tt.verify, CAFile: tt.ca}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("DSM_TEST_CONFIG", string(raw))
			cl, _, err := synologyConnect(context.Background(), synologyCmd(), "fixture")
			if (err != nil) != tt.wantErr {
				t.Fatalf("connect error = %v, want error %v", err, tt.wantErr)
			}
			if cl != nil {
				cl.Logout(context.Background())
			}
		})
	}
}

func TestSynologyReconcileDryRun(t *testing.T) {
	var writes []string
	var luns string
	nfs := `[]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := `{}`
		switch call := r.FormValue("api") + " " + r.FormValue("method"); call {
		case "SYNO.API.Auth login":
			data = `{"sid":"test-session"}`
		case "SYNO.API.Auth logout":
		case "SYNO.Core.ISCSI.LUN list":
			data = `{"luns":` + luns + `}`
		case "SYNO.Core.Share list":
			data = `{"shares":[{"name":"data"}]}`
		case "SYNO.Core.FileServ.NFS.SharePrivilege load":
			data = `{"rule":` + nfs + `}`
		default:
			writes = append(writes, call)
		}
		_, _ = io.WriteString(w, `{"success":true,"data":`+data+`}`)
	}))
	defer srv.Close()
	host, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	dir := t.TempDir()
	// The CLI evaluates only this fixture and calls no Nix or fleet endpoint.
	if err := os.WriteFile(filepath.Join(dir, "nix"), []byte("#!/bin/sh\nprintf '%s\\n' \"$DSM_TEST_CONFIG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SYNOLOGY_PASSWORD", "test-password")
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })

	full := synology.Config{
		Enable: true, Host: host, Port: port,
		ISCSILUNs:  []synology.LUN{{Name: "new", Size: "1G"}, {Name: "grow", Size: "2G"}},
		NFSExports: []synology.NFSExport{{Name: "data", Rules: []synology.NFSRule{{Client: "127.0.0.1"}}}},
		Settings:   []synology.Setting{{API: "SYNO.Test.Setting", Method: "set"}},
	}
	extraOnly := synology.Config{Enable: true, Host: host, Port: port}
	const (
		fullLUNs  = `[{"name":"grow","uuid":"u1","size":1073741824},{"name":"extra","uuid":"u2","size":1}]`
		extraLUNs = `[{"name":"extra","uuid":"u2","size":1}]`
		hint      = "run again with --apply and without --dry-run"
	)
	for _, tt := range []struct {
		name   string
		cfg    synology.Config
		luns   string
		args   []string
		hint   bool
		writes []string
	}{
		{"no flag", full, fullLUNs, nil, true, nil},
		{"dry run", full, fullLUNs, []string{"--dry-run"}, true, nil},
		{"dry run wins over apply", full, fullLUNs, []string{"--apply", "--dry-run"}, true, nil},
		{"dry run wins over every flag", full, fullLUNs, []string{"--apply", "--prune", "--allow-resize", "--dry-run"}, true, nil},
		{"dry run wins over prune alone", extraOnly, extraLUNs, []string{"--apply", "--prune", "--dry-run"}, true, nil},
		{"no change", extraOnly, `[]`, []string{"--dry-run"}, false, nil},
		{"undeclared LUN without prune", extraOnly, extraLUNs, []string{"--dry-run"}, false, nil},
		{"apply", full, fullLUNs, []string{"--apply"}, false, []string{
			"SYNO.Core.ISCSI.LUN create", "SYNO.Core.FileServ.NFS.SharePrivilege save", "SYNO.Test.Setting set",
		}},
		{"apply every flag", full, fullLUNs, []string{"--apply", "--prune", "--allow-resize"}, false, []string{
			"SYNO.Core.ISCSI.LUN create", "SYNO.Core.ISCSI.LUN set", "SYNO.Core.FileServ.NFS.SharePrivilege save",
			"SYNO.Test.Setting set", "SYNO.Core.ISCSI.LUN safe_delete",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("DSM_TEST_CONFIG", string(raw))
			writes, luns = nil, tt.luns
			var out bytes.Buffer
			cmd := rootCmd()
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"-f", dir, "synology", "reconcile", "nas"}, tt.args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(writes, tt.writes) {
				t.Fatalf("writes = %q, want %q", writes, tt.writes)
			}
			if got := strings.Contains(out.String(), hint); got != tt.hint {
				t.Fatalf("hint = %v, want %v:\n%s", got, tt.hint, out.String())
			}
		})
	}
}

func TestSynologyGetReadOnly(t *testing.T) {
	// Each entry is the list of "method" values of one request. FormValue would hide a second value.
	var requests [][]string
	var query url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		requests = append(requests, q["method"])
		if q.Get("api") == "SYNO.T" {
			query = q
		}
		_, _ = io.WriteString(w, `{"success":true,"data":{"sid":"test-session"}}`)
	}))
	defer srv.Close()
	host, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	raw, err := json.Marshal(synology.Config{Enable: true, Host: host, Port: port})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	marker := filepath.Join(dir, "started")
	// The CLI evaluates only this fixture and calls no Nix or fleet endpoint.
	script := "#!/bin/sh\necho nix >>\"$DSM_TEST_MARKER\"\nprintf '%s\\n' \"$DSM_TEST_CONFIG\"\n"
	if err := os.WriteFile(filepath.Join(dir, "nix"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DSM_TEST_CONFIG", string(raw))
	t.Setenv("DSM_TEST_MARKER", marker)
	// rootCmd() resets the global flags that a run leaves set.
	t.Cleanup(func() { rootCmd() })

	run := func(args ...string) error {
		requests, query = nil, nil
		if err := os.WriteFile(marker, nil, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := runCLI(t, append([]string{"-f", dir, "synology", "get", "nas", "SYNO.T",
			"--password-command", `echo password >>"$DSM_TEST_MARKER"; echo test-password`}, args...)...)
		return err
	}
	denied := func(t *testing.T, want string, args ...string) {
		t.Helper()
		err := run(args...)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to contain %q", err, want)
		}
		if err != nil && strings.Contains(err.Error(), "zqsecret") {
			t.Errorf("error contains a --param value: %v", err)
		}
		started, readErr := os.ReadFile(marker)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(started) != 0 || len(requests) != 0 {
			t.Errorf("downstream calls: started %q, requests %q", started, requests)
		}
	}

	for _, method := range []string{"set", "delete", "GET", "", "getset", "get&method=set"} {
		t.Run("method "+method, func(t *testing.T) {
			denied(t, "allowed: get, list, load", method)
		})
	}

	for _, params := range [][]string{
		{"method=set"}, {"METHOD=set"}, {"api=X"}, {"version=2"}, {"_sid=x"},
		{"method[]=set"}, {" method=set"}, {"method\n=set"}, {"=x"},
		{"limit=5", "method=set"}, {"method=zqsecret"}, {"a b=zqsecret"},
	} {
		t.Run("param "+strings.Join(params, " "), func(t *testing.T) {
			var args []string
			for _, p := range params {
				args = append(args, "--param", p)
			}
			key, _, _ := strings.Cut(params[len(params)-1], "=")
			denied(t, "--param key "+strconv.Quote(key), args...)
		})
	}

	extra := []string{"list", "--param", `additional=["vol_path"]`, "--param", "methodology=x", "--param", "limit=5"}
	for _, tt := range []struct {
		name    string
		args    []string
		method  string
		version string
		params  map[string]string
	}{
		{"default", nil, "get", "1", nil},
		{"get", []string{"get"}, "get", "1", nil},
		{"list", extra, "list", "1", map[string]string{"additional": `["vol_path"]`, "methodology": "x", "limit": "5"}},
		{"load", []string{"load"}, "load", "1", nil},
		{"version flag", []string{"get", "--version", "2"}, "get", "2", nil},
	} {
		t.Run("read "+tt.name, func(t *testing.T) {
			if err := run(tt.args...); err != nil {
				t.Fatal(err)
			}
			want := [][]string{{"login"}, {tt.method}, {"logout"}}
			if !slices.EqualFunc(requests, want, slices.Equal[[]string]) {
				t.Fatalf("requests = %q, want %q", requests, want)
			}
			if got := query["version"]; !slices.Equal(got, []string{tt.version}) {
				t.Fatalf("version = %q, want %q", got, tt.version)
			}
			for k, v := range tt.params {
				if got := query[k]; !slices.Equal(got, []string{v}) {
					t.Fatalf("param %s = %q, want %q", k, got, v)
				}
			}
		})
	}
}
