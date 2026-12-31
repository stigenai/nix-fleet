package main

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// hostileText has ESC, CR, C1 CSI, DEL and a raw 0x9B byte.
const hostileText = "a\x1b\r\u009b\x7f\x9bboom"

// checkClean fails if text has a control character or does not contain want.
func checkClean(t *testing.T, what, text, want string) {
	t.Helper()
	bad := func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' }
	if !utf8.ValidString(text) || strings.IndexFunc(text, bad) >= 0 {
		t.Errorf("%s has control characters: %q", what, text)
	}
	if !strings.Contains(text, want) {
		t.Errorf("%s does not contain %q: %q", what, want, text)
	}
}

// remoteText runs one command against a fake host that gives the replies.
func remoteText(t *testing.T, replies [][2]string, args ...string) (string, string) {
	t.Helper()
	t.Cleanup(func() { fakeReplies = nil; rootCmd() })
	inventory, _ := fakeHost(t)
	fakeReplies = replies
	out, err := runCLI(t, append([]string{"-i", inventory}, args...)...)
	if err != nil {
		return out, err.Error()
	}
	return out, ""
}

func TestRemoteTextIsClean(t *testing.T) {
	permissions := [][2]string{
		{"sha256sum", "0123456789abcdef0123  /etc/x"},
		{"stat -c", "600 root root"},
	}
	for _, tt := range []struct {
		name    string
		replies [][2]string
		args    []string
		want    string // in the printed text
	}{
		{"cache configure", [][2]string{{"nix.conf.d", errReply + hostileText}},
			[]string{"cache", "configure", "--cache-url", "https://cache.invalid"}, "boom"},
		{"drift fix chmod", append([][2]string{{"chmod", errReply + hostileText}}, permissions...),
			[]string{"drift", "fix"}, "boom"},
		{"run stderr", [][2]string{{"true", errReply + hostileText}},
			[]string{"run", "true"}, "stderr: a\ufffdboom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, errText := remoteText(t, tt.replies, tt.args...)
			checkClean(t, "output", out, tt.want)
			checkClean(t, "error", errText, "")
			if errText == "" {
				t.Error("want an error")
			}
		})
	}
	// The stdout of the operator's command is data.
	t.Run("run stdout", func(t *testing.T) {
		out, _ := remoteText(t, [][2]string{{"true", hostileText}}, "run", "true")
		if !strings.Contains(out, hostileText) {
			t.Errorf("stdout changed: %q", out)
		}
	})
}
