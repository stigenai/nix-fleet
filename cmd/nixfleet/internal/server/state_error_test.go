package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/state"
)

const managedState = `{"managed_files":{"/etc/a":{"hash":"h","mode":"644","owner":"root","group":"root"}}}`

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
