package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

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

func TestSynologyTextIsPrintable(t *testing.T) {
	const (
		bad  = "z\x1b(2J\r\x7f\u009b\nforged"
		want = `z\x1b(2J\r\x7f\u009b\nforged`
	)
	var mu sync.Mutex
	var getData string
	var failWrites bool
	var sent []string
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		data := "{}"
		switch r.FormValue("api") + " " + r.FormValue("method") {
		case "SYNO.API.Auth login":
			data = `{"sid":"s"}`
		case "SYNO.Core.ISCSI.LUN list":
			data = js(map[string]any{"luns": []any{
				map[string]any{"name": "grow", "uuid": bad, "size": 1},
				map[string]any{"name": bad, "uuid": bad, "size": 1, "type": bad, "location": bad},
			}})
		case "SYNO.Core.Share list":
			data = js(map[string]any{"shares": []any{map[string]any{"name": bad, "vol_path": bad}}})
		case "SYNO.Core.FileServ.NFS.SharePrivilege load":
			sent = append(sent, r.FormValue("share_name"))
			data = js(map[string]any{"rule": []any{map[string]any{"client": bad, "privilege": bad}}})
		case "SYNO.Core.ISCSI.LUN set", "SYNO.Core.ISCSI.LUN safe_delete":
			sent = append(sent, r.FormValue("uuid"))
			if failWrites {
				_, _ = io.WriteString(w, `{"success":false,"error":{"code":105}}`)
				return
			}
		case "SYNO.T get":
			data = getData
		}
		_, _ = io.WriteString(w, `{"success":true,"data":`+data+"}")
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nix"), []byte("#!/bin/sh\nprintf '%s\\n' \"$DSM_TEST_CONFIG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SYNOLOGY_PASSWORD", "test-password")
	t.Cleanup(func() { rootCmd() })
	run := func(t *testing.T, cfg synology.Config, addr string, args ...string) (string, string, error) {
		t.Helper()
		host, port, _ := net.SplitHostPort(addr)
		cfg.Enable, cfg.Host = true, host
		cfg.Port, _ = strconv.Atoi(port)
		t.Setenv("DSM_TEST_CONFIG", js(cfg))
		stderr := os.Stderr
		f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		os.Stderr = f
		defer func() { os.Stderr = stderr }()
		mu.Lock()
		sent = nil
		mu.Unlock()
		out, runErr := runCLI(t, append([]string{"-f", dir, "synology"}, args...)...)
		errOut, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		all := out + string(errOut)
		if runErr != nil {
			all += runErr.Error()
		}
		if i := strings.IndexFunc(all, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }); i >= 0 {
			t.Errorf("control character at %d in %q", i, all)
		}
		if strings.Contains(all, "\nforged") {
			t.Errorf("a device newline starts a row: %q", all)
		}
		return out, string(errOut), runErr
	}
	count := func(t *testing.T, s string, n int) {
		t.Helper()
		if got := strings.Count(s, want); got != n {
			t.Errorf("escaped text %d times, want %d in %q", got, n, s)
		}
	}
	lun := synology.Config{ISCSILUNs: []synology.LUN{{Name: "grow", Size: "1G"}}}

	t.Run("status", func(t *testing.T) {
		out, _, err := run(t, lun, srv.Listener.Addr().String(), "status", "nas")
		if err != nil {
			t.Fatal(err)
		}
		count(t, out, 7)
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(sent, []string{bad}) {
			t.Errorf("sent = %q", sent)
		}
	})
	for _, fail := range []bool{false, true} {
		t.Run("reconcile fail="+strconv.FormatBool(fail), func(t *testing.T) {
			mu.Lock()
			failWrites = fail
			mu.Unlock()
			out, errOut, err := run(t, lun, srv.Listener.Addr().String(), "reconcile", "nas", "--apply", "--prune", "--allow-resize")
			if (err != nil) != fail {
				t.Fatal(err)
			}
			if fail {
				count(t, out, 1)
				count(t, errOut, 3)
			} else {
				count(t, out, 2)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sent, []string{bad, bad}) {
				t.Errorf("sent = %q", sent)
			}
		})
	}
	for name, data := range map[string]string{
		"get":          js(map[string]string{"n": bad}),
		"get fallback": "{\"n\":\"z\x7f\u009b\",\r\"big\":1e999}",
	} {
		t.Run(name, func(t *testing.T) {
			mu.Lock()
			getData = data
			mu.Unlock()
			out, _, err := run(t, lun, srv.Listener.Addr().String(), "get", "nas", "SYNO.T")
			if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, "z") {
				t.Errorf("out = %q, %v", out, err)
			}
		})
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var caPEM []byte
	newCert := func(name string) tls.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{name}, IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	good, hostile := newCert("localhost"), newCert("z\x1b\r\x7f")
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		good int32 // connections with the good certificate
		args []string
	}{
		{"login", 0, []string{"status", "nas"}},
		{"LUN list", 1, []string{"status", "nas"}},
		{"share list", 2, []string{"status", "nas"}},
		{"plan", 1, []string{"reconcile", "nas"}},
		{"get call", 1, []string{"get", "nas", "SYNO.T"}},
	} {
		t.Run("error in "+tt.name, func(t *testing.T) {
			var conns atomic.Int32
			tlsSrv := httptest.NewUnstartedServer(srv.Config.Handler)
			tlsSrv.Config.SetKeepAlivesEnabled(false) // one connection for each request
			tlsSrv.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if conns.Add(1) <= tt.good {
					return &good, nil
				}
				return &hostile, nil
			}}
			tlsSrv.StartTLS()
			defer tlsSrv.Close()
			_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
			_, _, err := run(t, synology.Config{HTTPS: true, CAFile: ca}, net.JoinHostPort("localhost", port), tt.args...)
			if err == nil || !strings.Contains(err.Error(), `valid for z\x1b\r\x7f,`) || strings.ContainsFunc(err.Error(), unicode.IsControl) {
				t.Errorf("error = %q", err)
			}
		})
	}
}
