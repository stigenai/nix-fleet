package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nixfleet/nixfleet/internal/state"
)

func TestHandleDriftFixReportsFailures(t *testing.T) {
	// The file's state on the host. chmod or chown names the repair that fails.
	const clean, perms, chmod, chown, content, missing = "clean", "perms", "chmod", "chown", "content", "missing"

	for _, tt := range []struct {
		name    string
		files   map[string]string
		repairs []string // paths that must get a chmod
		want    string
		drift   []string // paths that the saved state keeps
	}{
		{"clean", map[string]string{"/etc/a": clean}, nil,
			`{"checked":1,"failures":[],"fixed":0}`, nil},
		{"chmod fails", map[string]string{"/etc/a": clean, "/etc/b": chmod}, []string{"/etc/b"},
			`{"checked":2,"failures":[{"error":"fixing mode: exit status 1: denied","path":"/etc/b"}],"fixed":0}`, []string{"/etc/b"}},
		{"chown fails", map[string]string{"/etc/a": clean, "/etc/b": chown}, []string{"/etc/b"},
			`{"checked":2,"failures":[{"error":"fixing ownership: exit status 1: denied","path":"/etc/b"}],"fixed":0}`, []string{"/etc/b"}},
		{"partial success", map[string]string{"/etc/a": chmod, "/etc/b": perms, "/etc/c": chown}, []string{"/etc/a", "/etc/b", "/etc/c"},
			`{"checked":3,"failures":[{"error":"fixing mode: exit status 1: denied","path":"/etc/a"},{"error":"fixing ownership: exit status 1: denied","path":"/etc/c"}],"fixed":1}`, []string{"/etc/a", "/etc/c"}},
		{"content changed and missing", map[string]string{"/etc/a": content, "/etc/b": missing}, nil,
			`{"checked":2,"failures":[],"fixed":0}`, []string{"/etc/a", "/etc/b"}},
		{"success", map[string]string{"/etc/a": perms}, []string{"/etc/a"},
			`{"checked":1,"failures":[],"fixed":1}`, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The saved state holds old drift, which the repair must replace.
			hostState := state.HostState{DriftDetected: true, DriftFiles: []string{"/etc/old"}, ManagedFiles: map[string]state.FileState{}}
			for path := range tt.files {
				hostState.ManagedFiles[path] = state.FileState{Hash: "h", Mode: "644", Owner: "root", Group: "root"}
			}
			stateJSON, err := json.Marshal(hostState)
			if err != nil {
				t.Fatal(err)
			}

			ts := newTestServer(t)
			commands := rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
				if strings.Contains(cmd, state.StatePath) {
					return string(stateJSON), "", 0
				}
				for path, kind := range tt.files {
					if !strings.Contains(cmd, path) {
						continue
					}
					// Test chmod and chown first: all commands name the path.
					switch {
					case strings.Contains(cmd, "chmod"):
						if kind == chmod {
							return "", "denied\n", 1
						}
					case strings.Contains(cmd, "chown"):
						if kind == chown {
							return "", "denied\n", 1
						}
					case strings.Contains(cmd, "sha256sum"):
						if kind == missing {
							return "", "", 1
						}
						if kind == content {
							return "other  " + path, "", 0
						}
						return "h  " + path, "", 0
					case kind == clean || kind == content:
						return "644 root root", "", 0
					default:
						return "600 root root", "", 0
					}
				}
				return "", "", 0
			})

			// CheckDrift reads a map, so repeat to catch an unsorted list.
			for range 20 {
				rec := httptest.NewRecorder()
				ts.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/drift/fix?host=web1", nil))
				if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != tt.want {
					t.Fatalf("status %d\n got %s\nwant %s", rec.Code, got, tt.want)
				}

				sent := commands()
				saved := savedState(t, sent)
				if saved.DriftDetected != (len(tt.drift) > 0) || !slices.Equal(saved.DriftFiles, tt.drift) || saved.LastDriftCheck.IsZero() {
					t.Fatalf("saved drift %v %q at %v, want %q", saved.DriftDetected, saved.DriftFiles, saved.LastDriftCheck, tt.drift)
				}
				for path := range tt.files {
					for _, word := range []string{"chmod", "chown"} {
						got := slices.ContainsFunc(sent, func(c string) bool {
							return !strings.Contains(c, "NIXFLEET_STATE") && strings.Contains(c, word) && strings.Contains(c, path)
						})
						// A failed chmod stops the chown of that file.
						want := slices.Contains(tt.repairs, path) && (word != "chown" || tt.files[path] != chmod)
						if got != want {
							t.Fatalf("%s %s: sent %v, want %v: %q", word, path, got, want, sent)
						}
					}
				}
			}
		})
	}
}

// savedState gives the state that the last state write sent to the host.
func savedState(t *testing.T, sent []string) state.HostState {
	t.Helper()
	for _, cmd := range slices.Backward(sent) {
		// The sudo wrapper quotes the heredoc marker, so cut at its line end.
		if _, rest, ok := strings.Cut(cmd, "NIXFLEET_STATE"); ok {
			_, doc, _ := strings.Cut(rest, "\n")
			doc, _, _ = strings.Cut(doc, "\nNIXFLEET_STATE\n")
			var saved state.HostState
			if err := json.Unmarshal([]byte(doc), &saved); err != nil {
				t.Fatalf("parsing state write: %v\n%s", err, cmd)
			}
			return saved
		}
	}
	t.Fatalf("no state write: %q", sent)
	return state.HostState{}
}

func TestHandleDriftFixReportsStateWriteFailure(t *testing.T) {
	ts := newTestServer(t)
	rollbackHost(t, ts, func(cmd string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, "NIXFLEET_STATE"):
			return "", "disk full\n", 1
		case strings.Contains(cmd, state.StatePath):
			return `{"managed_files":{"/etc/a":{"hash":"h","mode":"644","owner":"root","group":"root"}}}`, "", 0
		case strings.Contains(cmd, "sha256sum"):
			return "h  /etc/a", "", 0
		case strings.HasPrefix(cmd, "stat "):
			return "644 root root", "", 0
		}
		return "", "", 0
	})

	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/drift/fix?host=web1", nil))
	want := `{"checked":1,"failures":[{"error":"failed to save state: writing state failed (conflict, lock timeout, or remote write failure)","path":"` + state.StatePath + `"}],"fixed":0}`
	if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != want {
		t.Fatalf("status %d\n got %s\nwant %s", rec.Code, got, want)
	}
}
