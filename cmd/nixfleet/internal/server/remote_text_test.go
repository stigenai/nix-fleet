package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/nixfleet/nixfleet/internal/state"
)

// hostileText has ESC, CR, C1 CSI, DEL and a raw 0x9B byte.
const hostileText = "a\x1b\r\u009b\x7f\x9bboom"

// checkClean fails if text has a control character or does not contain want.
func checkClean(t *testing.T, text, want string) {
	t.Helper()
	bad := func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' }
	if strings.IndexFunc(text, bad) >= 0 || !strings.Contains(text, want) {
		t.Errorf("want clean text with %q, got %q", want, text)
	}
}

func TestDriftFixCleansRemoteStderr(t *testing.T) {
	stateJSON, err := json.Marshal(state.HostState{ManagedFiles: map[string]state.FileState{
		"/etc/a": {Hash: "h", Mode: "644", Owner: "root", Group: "root"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t)
	rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, state.StatePath):
			return string(stateJSON), "", 0
		case strings.Contains(cmd, "chmod"):
			return "", hostileText, 1
		case strings.Contains(cmd, "sha256sum"):
			return "h  /etc/a", "", 0
		}
		return "600 root root", "", 0
	})

	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/drift/fix?host=web1", nil))
	// Decode first: the encoder escapes ESC.
	var got struct {
		Failures []struct {
			Error string `json:"error"`
		} `json:"failures"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Failures) != 1 {
		t.Fatalf("status %d, err %v: %s", rec.Code, err, rec.Body)
	}
	checkClean(t, got.Failures[0].Error, "boom")
}

func TestDriftAPICleansRemotePath(t *testing.T) {
	stateJSON, err := json.Marshal(state.HostState{ManagedFiles: map[string]state.FileState{
		"/etc/a\x1b(2K\r": {Hash: "h"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t)
	rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, state.StatePath):
			return string(stateJSON), "", 0
		case strings.Contains(cmd, "sha256sum"):
			return "h  /etc/a", "", 0
		}
		return "", "", 0 // stat gives no mode
	})

	do := func(method, url string) any {
		rec := httptest.NewRecorder()
		ts.mux.ServeHTTP(rec, httptest.NewRequest(method, url, nil))
		// Decode first: the encoder escapes ESC.
		var got any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: status %d, err %v: %s", url, rec.Code, err, rec.Body)
		}
		return got
	}
	const want = "stat /etc/a(2K: no mode and owner"
	checkClean(t, errorTexts(do("POST", "/api/drift/fix?host=web1")), want)

	// The check runs as a job.
	id, _ := do("POST", "/api/drift/check?host=web1").(map[string]any)["id"].(string)
	var job map[string]any
	for deadline := time.Now().Add(5 * time.Second); job["status"] != "completed"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("job did not complete: %v", job)
		}
		job = do("GET", "/api/jobs/"+id).(map[string]any)
	}
	checkClean(t, errorTexts(job), want)
}

// errorTexts joins the values of all "error" keys in a decoded JSON reply.
func errorTexts(v any) string {
	var text string
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if s, ok := value.(string); ok && key == "error" {
				text += s
			}
			text += errorTexts(value)
		}
	case []any:
		for _, value := range v {
			text += errorTexts(value)
		}
	}
	return text
}

func TestAPIReplyIsClean(t *testing.T) {
	stateJSON, err := json.Marshal(state.HostState{
		ManagedFiles: map[string]state.FileState{hostileText: {Hash: "h", Mode: "644", Owner: "root", Group: "root"}},
		DriftFiles:   []string{hostileText},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t)
	rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, state.StatePath):
			return string(stateJSON), "", 0
		case strings.Contains(cmd, "apt-get upgrade"):
			return hostileText, "", 0
		case strings.Contains(cmd, "chmod"):
			return "", "denied", 1
		case strings.Contains(cmd, "sha256sum"):
			return "h  /etc/a", "", 0
		}
		return "600 root root", "", 0
	})

	for _, tt := range []struct{ name, method, url string }{
		{"drift fix path", "POST", "/api/drift/fix?host=web1"},
		{"apt upgrade output", "POST", "/api/hosts/web1/apt/upgrade"},
		{"state drift files", "GET", "/api/hosts/web1/state"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ts.mux.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.url, nil))
			body := rec.Body.String()
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || !strings.HasSuffix(body, "}\n") {
				t.Fatalf("status %d, type %q: %q", rec.Code, rec.Header().Get("Content-Type"), body)
			}
			// Decode first: the encoder escapes ESC.
			var got any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("%v: %q", err, body)
			}
			checkClean(t, allStrings(got), "boom")
		})
	}
}

// allStrings joins the keys and the string values of a decoded JSON reply.
func allStrings(v any) string {
	var text string
	switch v := v.(type) {
	case string:
		return v
	case map[string]any:
		for key, value := range v {
			text += key + allStrings(value)
		}
	case []any:
		for _, value := range v {
			text += allStrings(value)
		}
	}
	return text
}

func TestSchedulerStatusLogIsClean(t *testing.T) {
	for _, tt := range []struct {
		name, status string
		unhealthy    bool
	}{
		{"hostile", hostileText, true},
		{"running", "running\n", false},
		{"degraded", "degraded\n", false},
		// The comparison uses the raw text.
		{"running with ESC", "running\x1b\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := newTestServer(t)
			delete(ts.inventory.Hosts, "db1")
			rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
				if strings.Contains(cmd, "is-system-running") {
					return tt.status, "", 0
				}
				return "", "", 0
			})
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)
			NewScheduler(ts.Server).runHealthCheck(t.Context())

			_, line, found := strings.Cut(buf.String(), "health check web1 - status: ")
			if found != tt.unhealthy {
				t.Fatalf("status line: %v, want %v: %q", found, tt.unhealthy, buf.String())
			}
			if found {
				checkClean(t, line, "")
			}
		})
	}
}
