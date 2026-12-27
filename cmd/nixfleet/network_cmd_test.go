package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/network"
)

// networkCLI starts a fake switch with handler h and a fake nix. It returns the
// declared state that addresses the switch, and a function that runs
// 'nixfleet network <args>' with a declared state.
func networkCLI(t *testing.T, h http.Handler) (network.Config, func(*testing.T, network.Config, ...string) (string, error)) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	host, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	dir := t.TempDir()
	// The CLI evaluates only this fixture; it calls no Nix or fleet endpoint.
	if err := os.WriteFile(filepath.Join(dir, "nix"), []byte("#!/bin/sh\nprintf '%s\\n' \"$NET_TEST_CONFIG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("NETWORK_PASSWORD", "test-password")
	previousFlake := flakePath
	flakePath = dir
	t.Cleanup(func() { flakePath = previousFlake })

	cfg := network.Config{Enable: true, Vendor: "routeros", Host: host, Port: port, ManagementPort: "ether1"}
	return cfg, func(t *testing.T, cfg network.Config, args ...string) (string, error) {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NET_TEST_CONFIG", string(raw))
		var out bytes.Buffer
		cmd := networkCmd()
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err = cmd.Execute()
		return out.String(), err
	}
}

func TestNetworkReconcile(t *testing.T) {
	flags := networkReconcileCmd().Flags()
	if f := flags.Lookup("apply"); f == nil || f.DefValue != "false" {
		t.Fatalf("--apply must exist with default false, got %+v", f)
	}
	if flags.Lookup("prune") != nil {
		t.Fatal("--prune must not exist")
	}

	var requests []string
	pvid := "1"
	failWrite := false
	sw, execute := networkCLI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPatch && failWrite {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPatch {
			body := map[string]string{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			pvid = body["pvid"]
			return
		}
		tables := map[string]string{
			"/rest/interface":             `[{"name":"ether1","type":"ether"},{"name":"sfp1","type":"ether"}]`,
			"/rest/interface/ethernet":    `[]`,
			"/rest/interface/bridge":      `[{"name":"bridge","vlan-filtering":"true"}]`,
			"/rest/interface/bridge/port": `[{".id":"*1","interface":"sfp1","pvid":"` + pvid + `"}]`,
			"/rest/interface/bridge/vlan": `[{"vlan-ids":"8","tagged":""}]`,
			"/rest/interface/bonding":     `[]`,
		}
		_, _ = io.WriteString(w, tables[r.URL.Path])
	}))

	run := func(t *testing.T, edit func(*network.Config), args ...string) (string, error) {
		t.Helper()
		cfg := sw
		cfg.VLANs = []network.VLAN{{ID: 8}}
		cfg.Ports = []network.PortSpec{{Name: "sfp1", PVID: 8}}
		if edit != nil {
			edit(&cfg)
		}
		requests = nil
		return execute(t, cfg, append([]string{"reconcile", "sw"}, args...)...)
	}
	has := func(t *testing.T, out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Fatalf("output has no %q:\n%s", w, out)
			}
		}
	}
	noWrite := func(t *testing.T) {
		t.Helper()
		for _, r := range requests {
			if !strings.HasPrefix(r, "GET ") {
				t.Fatalf("wrote: %q", requests)
			}
		}
	}

	t.Run("no host", func(t *testing.T) {
		cmd := networkCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"reconcile"})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "specify a host") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("two hosts", func(t *testing.T) {
		if _, err := run(t, nil, "sw2", "--apply"); err == nil || len(requests) != 0 {
			t.Fatalf("err %v, requests %q", err, requests)
		}
	})
	t.Run("a config error is an error", func(t *testing.T) {
		_, err := run(t, func(c *network.Config) { c.Host = "" }, "--apply")
		if err == nil || len(requests) != 0 {
			t.Fatalf("err %v, requests %q", err, requests)
		}
	})
	t.Run("no password", func(t *testing.T) {
		t.Setenv("NETWORK_PASSWORD", "")
		_, err := run(t, nil, "--apply")
		if err == nil || !strings.Contains(err.Error(), "password") || len(requests) != 0 {
			t.Fatalf("err %v, requests %q", err, requests)
		}
	})
	t.Run("notes are in the output", func(t *testing.T) {
		out, err := run(t, func(c *network.Config) { c.Ports[0].Host = "hs-2" })
		if err != nil {
			t.Fatal(err)
		}
		has(t, out, "Notes (1)", "port sfp1: link down")
	})
	t.Run("unifi", func(t *testing.T) {
		_, err := run(t, func(c *network.Config) { c.Vendor, c.Device = "unifi", "aa:bb:cc:00:00:01" }, "--apply")
		if err == nil || !strings.Contains(err.Error(), "unifi") || strings.Contains(err.Error(), "nixfleet-") || len(requests) != 0 {
			t.Fatalf("err %v, requests %q", err, requests)
		}
	})
	t.Run("a plan error is an error", func(t *testing.T) {
		out, err := run(t, func(c *network.Config) { c.ManagementPort = "" })
		if err == nil || !strings.Contains(err.Error(), "managementPort is empty") {
			t.Fatalf("err %v, output:\n%s", err, out)
		}
	})
	t.Run("refused dry run", func(t *testing.T) {
		out, err := run(t, func(c *network.Config) { c.Ports = append(c.Ports, network.PortSpec{Name: "sfp9"}) })
		if err == nil {
			t.Fatal("want an error")
		}
		has(t, out, "port sfp1: pvid 1 -> 8", "Refused (1)", "port sfp9: not found", "port ether1: not declared")
		if strings.Contains(out, "--apply") {
			t.Fatalf("a refused plan offers --apply:\n%s", out)
		}
		noWrite(t)
	})
	t.Run("refused apply", func(t *testing.T) {
		_, err := run(t, func(c *network.Config) { c.Ports = append(c.Ports, network.PortSpec{Name: "sfp9"}) }, "--apply")
		if err == nil {
			t.Fatal("want an error")
		}
		noWrite(t)
	})
	t.Run("dry run", func(t *testing.T) {
		out, err := run(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		has(t, out, `Reconcile plan for "sw"`, "Changes (1)", "port sfp1: pvid 1 -> 8", "Kept", "--apply")
		if strings.Contains(out, "(0)") || strings.Contains(out, "No changes.") {
			t.Fatalf("output has an empty section:\n%s", out)
		}
		noWrite(t)
	})
	t.Run("a failed write is an error", func(t *testing.T) {
		failWrite = true
		defer func() { failWrite = false }()
		out, err := run(t, nil, "--apply")
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(out, "applied:") {
			t.Fatalf("err %v, output:\n%s", err, out)
		}
	})
	t.Run("apply", func(t *testing.T) {
		out, err := run(t, nil, "--apply")
		if err != nil {
			t.Fatal(err)
		}
		has(t, out, "applied: port sfp1: pvid 1 -> 8")
		if pvid != "8" {
			t.Fatalf("pvid %q", pvid)
		}
	})
	t.Run("--dry-run wins over --apply", func(t *testing.T) {
		dryRun, pvid = true, "1"
		defer func() { dryRun, pvid = false, "8" }()
		out, err := run(t, nil, "--apply")
		if err != nil {
			t.Fatal(err)
		}
		has(t, out, "Changes (1)", "dry run")
		noWrite(t)
	})
	t.Run("no change", func(t *testing.T) {
		out, err := run(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		has(t, out, "No changes.")
		if strings.Contains(out, "--apply") {
			t.Fatalf("an empty plan offers --apply:\n%s", out)
		}
	})
}

// Text from a switch must not control the terminal.
func TestNetworkRenderControl(t *testing.T) {
	render := func(text string) (string, string) {
		sw := &network.Switch{
			Model:    text,
			Firmware: text,
			VLANs:    []network.VLAN{{ID: 8, Name: text}},
			Ports:    []network.Port{{Name: text}},
			Bonds:    []network.Bond{{Name: text, Members: []string{text}}},
		}
		plan := network.Plan{
			Changes: []network.Change{{Desc: text}},
			Refused: []string{text},
			Kept:    []string{text},
			Notes:   []string{text},
		}
		return renderSwitch("sw", &network.Config{}, sw, []string{text}), renderPlan("sw", plan)
	}
	cleanSwitch, cleanPlan := render("ab")
	gotSwitch, gotPlan := render("a\x1b(2J\nb")
	for _, tt := range []struct {
		name, got, clean string
		fields           int
	}{
		{"status", gotSwitch, cleanSwitch, 7},
		{"plan", gotPlan, cleanPlan, 4},
	} {
		if strings.Contains(tt.got, "\x1b") || strings.Count(tt.got, `a\x1b(2J\nb`) != tt.fields ||
			strings.Count(tt.got, "\n") != strings.Count(tt.clean, "\n") {
			t.Errorf("%s: %q", tt.name, tt.got)
		}
	}
}

func TestNetworkControlText(t *testing.T) {
	const name = "sfp\x1b[2J"
	quoted, _ := json.Marshal(name)
	for _, tt := range []struct {
		name       string
		args       []string
		failMethod string
	}{
		{"status read fails", []string{"status", "sw"}, http.MethodGet},
		{"reconcile read fails", []string{"reconcile", "sw"}, http.MethodGet},
		{"reconcile write fails", []string{"reconcile", "sw", "--apply"}, http.MethodPatch},
		{"applied line", []string{"reconcile", "sw", "--apply"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pvid := "1"
			cfg, execute := networkCLI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == tt.failMethod {
					http.Error(w, "bad \x1b[2J", http.StatusInternalServerError)
					return
				}
				if r.Method == http.MethodPatch {
					pvid = "8"
					return
				}
				tables := map[string]string{
					"/rest/interface":             `[{"name":"ether1","type":"ether"},{"name":` + string(quoted) + `,"type":"ether"}]`,
					"/rest/interface/ethernet":    `[]`,
					"/rest/interface/bridge":      `[{"name":"bridge","vlan-filtering":"true"}]`,
					"/rest/interface/bridge/port": `[{".id":"*1","interface":` + string(quoted) + `,"pvid":"` + pvid + `"}]`,
					"/rest/interface/bridge/vlan": `[{"vlan-ids":"8","tagged":""}]`,
					"/rest/interface/bonding":     `[]`,
				}
				_, _ = io.WriteString(w, tables[r.URL.Path])
			}))
			cfg.VLANs = []network.VLAN{{ID: 8}}
			cfg.Ports = []network.PortSpec{{Name: name, PVID: 8}}
			out, err := execute(t, cfg, tt.args...)
			if tt.failMethod == "" {
				if err != nil || !strings.Contains(out, `applied: port sfp\x1b[2J: pvid 1 -> 8`) || strings.Contains(out, "\x1b") {
					t.Fatalf("err %v, output: %q", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "\x1b") {
				t.Fatalf("err %q", fmt.Sprint(err))
			}
		})
	}
}
