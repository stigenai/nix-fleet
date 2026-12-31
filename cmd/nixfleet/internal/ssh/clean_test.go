package ssh

import "testing"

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
