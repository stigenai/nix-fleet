package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/nix"
	"github.com/nixfleet/nixfleet/internal/state"
)

const managedState = `{"managed_files":{"/etc/a":{"hash":"h","mode":"644","owner":"root","group":"root"}}}`

func TestGETStateRead(t *testing.T) {
	const readError = "failed to read state: reading state failed"
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "nix"), []byte(`#!/bin/sh
case "$1" in
build) printf '%s\n' /nix/store/test ;;
path-info) printf '%s\n' '[{"narHash":"match","closureSize":42}]' ;;
*) exit 1 ;;
esac
`), 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	evaluator, err := nix.NewEvaluator(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, doc, status string
	}{
		{"read", "", ""},
		{"empty", "{}", "new_deployment"},
		{"valid/match", `{"manifest_hash":"match","drift_detected":true}`, "up_to_date"},
		{"valid/change", `{"manifest_hash":"old","store_path":"/nix/store/old","drift_detected":true}`, "changes_pending"},
		{"offline", "", "unreachable"},
	} {
		for _, route := range []struct {
			path, operation, identity string
			stateKeys                 []string
		}{
			{"hosts", "list hosts", "name", []string{"drift_detected", "healthy", "last_apply", "last_drift_check", "generation"}},
			{"hosts/web1", "host detail", "name", []string{"state"}},
			{"drift", "drift status", "host", []string{"drift_detected", "drift_files", "last_check"}},
			{"plan", "plan", "host", []string{"status", "current_hash", "current_path"}},
			{"plan/web1", "host plan", "host", []string{"status", "current_hash", "current_path"}},
		} {
			t.Run(tc.name+"/"+route.path, func(t *testing.T) {
				ts := newTestServer(t)
				ts.evaluator = evaluator
				if tc.name == "offline" {
					ts.pool = &offlinePool{}
				} else {
					stateHost(t, ts, tc.doc, tc.name)
				}
				buf := captureLog(t)
				rec := httptest.NewRecorder()
				ts.mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/"+route.path, nil))
				var reply any
				if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || rec.Code != http.StatusOK {
					t.Fatalf("status %d, err %v: %s", rec.Code, err, rec.Body)
				}
				if route.path == "hosts" {
					reply = reply.(map[string]any)["hosts"]
				}
				if entries, ok := reply.([]any); ok {
					reply = nil
					for _, item := range entries {
						if item.(map[string]any)[route.identity] == "web1" {
							reply = item
							break
						}
					}
				}
				got, ok := reply.(map[string]any)
				if !ok || got[route.identity] != "web1" {
					t.Fatalf("no web1 entry: %s", rec.Body)
				}
				want := map[string]any{}
				absent := []string{"state_error"}
				plan := strings.HasPrefix(route.path, "plan")
				if plan {
					want["store_path"], want["manifest_hash"] = "/nix/store/test", "match"
					if route.path == "plan/web1" {
						want["closure_size"] = float64(42)
					}
				} else {
					want["online"] = tc.name != "offline"
				}
				switch tc.name {
				case "read":
					want["state_error"] = readError
					absent = route.stateKeys
					line := "API: " + route.operation + " web1 - " + readError + "\n"
					if strings.Count(buf.String(), line) != 1 || strings.Count(buf.String(), readError) != 1 ||
						strings.Contains(buf.String(), "denied") || strings.Contains(rec.Body.String(), "denied") {
						t.Errorf("want one clean state failure, log: %s", buf.String())
					}
					if route.path == "hosts/web1" {
						for _, key := range []string{"generation", "store_path", "reboot", "pull_mode"} {
							if _, ok := got[key]; !ok {
								t.Errorf("missing %s", key)
							}
						}
					}
				case "offline":
					if !plan {
						want["error"] = "offline test pool"
					} else if route.path == "plan" {
						want["connection_error"] = "offline test pool"
					}
				default:
					valid := tc.name != "empty"
					switch route.path {
					case "hosts", "drift":
						want["drift_detected"] = valid
						if route.path == "hosts" {
							want["healthy"] = !valid
						}
					case "hosts/web1":
						if valid {
							if nested, ok := got["state"].(map[string]any); !ok || nested["drift_detected"] != true {
								t.Errorf("missing nested drift: %v", got)
							}
						} else {
							absent = append(absent, "state")
						}
					}
				}
				if plan && tc.status != "" {
					want["status"] = tc.status
				}
				if plan && tc.status == "changes_pending" {
					want["current_hash"] = "old"
					if route.path == "plan/web1" {
						want["current_path"] = "/nix/store/old"
					}
				}
				if tc.name != "read" && strings.Contains(buf.String(), readError) {
					t.Errorf("unexpected state failure: %s", buf.String())
				}
				for key, value := range want {
					if got[key] != value {
						t.Errorf("%s = %v, want %v", key, got[key], value)
					}
				}
				for _, key := range absent {
					if _, ok := got[key]; ok {
						t.Errorf("unexpected %s: %v", key, got[key])
					}
				}
			})
		}
	}
}

// stateHost fakes web1 with the state doc. fail is "save", "read" or "".
func stateHost(t *testing.T, ts *TestServer, doc, fail string) func() []string {
	delete(ts.inventory.Hosts, "db1")
	return rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, "NIXFLEET_STATE"):
			if fail == "save" {
				return "", "disk full\n", 1
			}
		case strings.Contains(cmd, state.StatePath):
			if fail == "read" {
				return "", "denied\n", 1
			}
			return doc, "", 0
		case strings.Contains(cmd, "sha256sum"):
			return "h  /etc/a", "", 0
		case strings.HasPrefix(cmd, "stat "):
			return "644 root root", "", 0
		case strings.Contains(cmd, "reboot-required"):
			return "yes\n", "", 0
		}
		return "", "", 0
	})
}

func captureLog(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func stateWrites(sent []string) int {
	return len(slices.DeleteFunc(sent, func(cmd string) bool { return !strings.Contains(cmd, "NIXFLEET_STATE") }))
}

func driftJobEntry(t *testing.T, ts *TestServer) map[string]any {
	job := &Job{ID: "j"}
	ts.jobs["j"] = job
	ts.runDriftCheckJob(t.Context(), job, ts.inventory.AllHosts())
	if job.Status != "completed" {
		t.Fatalf("job %+v", job)
	}
	return job.Result.(map[string]any)["results"].([]map[string]any)[0]
}

func TestStateFailureIsReported(t *testing.T) {
	const (
		saveError = "failed to save state: writing state failed (conflict, lock timeout, or remote write failure)"
		readError = "failed to read state: reading state failed"
	)
	get := func(method, url string) func(*testing.T, *TestServer) map[string]any {
		return func(t *testing.T, ts *TestServer) map[string]any {
			rec := httptest.NewRecorder()
			ts.mux.ServeHTTP(rec, httptest.NewRequest(method, url, nil))
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("status %d, err %v: %s", rec.Code, err, rec.Body)
			}
			return got
		}
	}

	scheduled := func(run func(*Scheduler, *testing.T)) func(*testing.T, *TestServer) map[string]any {
		return func(t *testing.T, ts *TestServer) map[string]any {
			run(NewScheduler(ts.Server), t)
			return nil
		}
	}

	for _, path := range []struct {
		name, log string
		data      string // a reply key that must stay
		readKey   string // the reply key of a read failure
		run       func(*testing.T, *TestServer) map[string]any
	}{
		{"drift job", "API: drift check web1", "drift_count", "error", driftJobEntry},
		{"apt updates", "API: update check web1", "pending_updates", "state_error", get("GET", "/api/hosts/web1/apt/updates")},
		{"apt upgrade", "API: apt upgrade web1", "success", "state_error", get("POST", "/api/hosts/web1/apt/upgrade")},
		{"os info", "API: OS info web1", "kernel", "state_error", get("GET", "/api/hosts/web1/os-info")},
		{"scheduled drift check", "Scheduler: drift check web1", "", "", scheduled(func(s *Scheduler, t *testing.T) { s.runDriftCheck(t.Context()) })},
		{"scheduled update check", "Scheduler: update check web1", "", "", scheduled(func(s *Scheduler, t *testing.T) { s.runUpdateCheck(t.Context()) })},
		{"scheduled health check", "Scheduler: health check web1", "", "", scheduled(func(s *Scheduler, t *testing.T) { s.runHealthCheck(t.Context()) })},
	} {
		for _, fail := range []string{"", "save", "read"} {
			t.Run(path.name+"/"+fail, func(t *testing.T) {
				ts := newTestServer(t)
				commands := stateHost(t, ts, managedState, fail)
				buf := captureLog(t)

				got := path.run(t, ts)
				want := map[string]string{"save": saveError, "read": readError}[fail]
				key := "state_error"
				if fail == "read" {
					key = path.readKey
				}
				if got != nil {
					if text, _ := got[key].(string); text != want {
						t.Errorf("%s = %q, want %q: %v", key, text, want, got)
					}
					if _, ok := got["state_error"]; ok && want == "" {
						t.Errorf("state_error without a failure: %v", got)
					}
					if fail == "read" && key == "error" {
						if len(got) != 2 {
							t.Errorf("want only host and error: %v", got)
						}
					} else if _, ok := got[path.data]; !ok {
						t.Errorf("no %s: %v", path.data, got)
					}
				}
				if want == "" {
					if strings.Contains(buf.String(), "failed to") {
						t.Errorf("log: %s", buf.String())
					}
				} else if line := path.log + " - " + want + "\n"; strings.Count(buf.String(), line) != 1 {
					t.Errorf("want one %q in log: %s", line, buf.String())
				}
				wantWrites := map[string]int{"": 1, "save": 1, "read": 0}[fail]
				if n := stateWrites(commands()); n != wantWrites {
					t.Errorf("state writes = %d, want %d", n, wantWrites)
				}
			})
		}
	}

	t.Run("control characters are removed", func(t *testing.T) {
		buf := captureLog(t)
		const want = "failed to read state: a[2Jb"
		if got := logStateError("x", "failed to read state: a\x1b[2J\rb"); got != want || !strings.Contains(buf.String(), "x - "+want+"\n") {
			t.Errorf("text %q, log %q", got, buf.String())
		}
	})

	t.Run("drift job without managed files", func(t *testing.T) {
		ts := newTestServer(t)
		stateHost(t, ts, "{}", "")
		buf := captureLog(t)

		got := driftJobEntry(t, ts)
		if _, ok := got["error"]; ok || got["status"] != "no managed files" {
			t.Errorf("entry: %v", got)
		}
		if strings.Contains(buf.String(), "failed to") {
			t.Errorf("log: %s", buf.String())
		}
	})
}
