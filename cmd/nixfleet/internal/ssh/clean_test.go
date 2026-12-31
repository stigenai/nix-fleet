package ssh

import (
	"encoding/json"
	"testing"
)

func TestCleanText(t *testing.T) {
	for r := rune(0); r <= 0x9f; r++ {
		want := ""
		if r == '\t' || r == '\n' || (r >= 0x20 && r <= 0x7e) {
			want = string(r)
		}
		if got := CleanText(string(r)); got != want {
			t.Errorf("CleanText(%U) = %q, want %q", r, got, want)
		}
	}
	for in, want := range map[string]string{
		"":                        "",
		"\"é → 日本\t\n\"":          "\"é → 日本\t\n\"",
		"\xc2\x1b\x9b":            "\ufffd\ufffd", // the bytes must not join into U+009B
		"a\x1b[31m\r\u009b\x7f b": "a[31m b",
	} {
		if got := CleanText(in); got != want {
			t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanJSON(t *testing.T) {
	decode := func(text string) string {
		var s string
		if err := json.Unmarshal([]byte(text), &s); err != nil {
			t.Fatalf("decode %q: %v", text, err)
		}
		return s
	}
	for r := rune(0); r <= 0x2fff; r++ {
		for _, prefix := range []string{"", `\`, `\\`, `\u`, `\r`} {
			in := prefix + string(r)
			data, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := decode(CleanJSON(string(data))), CleanText(in); got != want {
				t.Fatalf("%U after %q: got %q, want %q", r, prefix, got, want)
			}
		}
	}
	for in, want := range map[string]string{
		`{"k\u001b":"v\u001B"}`:                     `{"k":"v"}`,
		`{"k\u009b\r":"v"}`:                          `{"k":"v"}`,
		`"a\u009b\u007f\r\b\fz"`:                    `"az"`,
		`"\n\t\u0009\"\/\u003c\ud83d\ude00\\u001b"`: `"\n\t\u0009\"\/\u003c\ud83d\ude00\\u001b"`,
		"\"\\\x7fu001b\"":                           `""`, // the removal of DEL makes a new escape
	} {
		if got := CleanJSON(in); got != want {
			t.Errorf("CleanJSON(%q) = %q, want %q", in, got, want)
		}
	}
}
