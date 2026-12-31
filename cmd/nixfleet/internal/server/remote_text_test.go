package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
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
