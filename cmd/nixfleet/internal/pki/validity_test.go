package pki

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseValidityDuration(t *testing.T) {
	const day = 24 * time.Hour
	keep := map[string]time.Duration{
		"":        365 * day,
		"90d":     90 * day,
		"1y":      365 * day,
		"24h":     day,
		"365d":    365 * day,
		"5y":      5 * 365 * day,
		"10y":     10 * 365 * day,
		"8760h":   365 * day,
		" 90D ":   90 * day,
		"+90d":    90 * day,
		"106751d": 106751 * day,
		"292y":    292 * 365 * day,
	}
	for in, want := range keep {
		got, err := ParseValidityDuration(in)
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", in, got, err, want)
		}
	}

	refuse := []string{
		// Trailing or mixed text.
		"12abcd", "1x5y", "1.5d", "90 d", "12h30d", "1y30d", "1_0d", "0x10d", "d", "y", "90", "   ",
		// Zero or negative.
		"0d", "-1d", "0y", "-1y", "0", "0h", "-24h",
		// Overflow.
		"106752d", "293y", "1000000y", "99999999999999999999d", "9999999999h",
	}
	for _, in := range refuse {
		if got, err := ParseValidityDuration(in); err == nil || got != 0 {
			t.Errorf("%q = %v, %v; want 0 and an error", in, got, err)
		}
	}
}

func TestPKIConfigValidateRefusesBadValidity(t *testing.T) {
	load := func(t *testing.T, block string) *PKIConfig {
		t.Helper()
		path := filepath.Join(t.TempDir(), "pki.yaml")
		if err := os.WriteFile(path, []byte("recipients: [age1x]\n"+block+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadPKIConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	// The defaults 10y, 5y and 90d stay valid.
	if err := load(t, "intermediateCA: {}").Validate(); err != nil {
		t.Errorf("default validities: %v", err)
	}
	for _, key := range []string{"rootCA", "intermediateCA", "defaults"} {
		if err := load(t, key+": {validity: 12abcd}").Validate(); err == nil {
			t.Errorf("%s.validity 12abcd: no error", key)
		}
	}

	host := func(cert, validity string) string {
		return "hosts:\n  h1:\n    certificates:\n      " + cert + ":\n        validity: " + validity
	}
	for _, block := range []string{
		"hosts:", "hosts: {h1: }", "hosts: {h1: {certificates: }}", "hosts: {h1: {certificates: {host: }}}",
		host("web", ""), host("web", "30d"), host("host", "1y"),
	} {
		if err := load(t, block).Validate(); err != nil {
			t.Errorf("%q: %v", block, err)
		}
	}
	for _, cert := range []string{"host", "web"} {
		for _, validity := range []string{"12abcd", "0d", "-1d", "90", "293y", "'   '"} {
			err := load(t, host(cert, validity)).Validate()
			if err == nil || !strings.Contains(err.Error(), "h1/"+cert) {
				t.Errorf("%s validity %s: error = %v, want one that names h1/%s", cert, validity, err, cert)
			}
		}
	}

	// A null entry does not hide a bad entry after it.
	for block, want := range map[string]string{
		"hosts: {h1: , h2: {certificates: {web: {validity: x}}}}": "h2/web",
		"hosts: {h1: {certificates: {a: , web: {validity: x}}}}":  "h1/web",
	} {
		if err := load(t, block).Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error = %v, want one that names %s", block, err, want)
		}
	}

	// The error names the first bad entry in sorted order.
	cfg := load(t, "hosts: {h2: {certificates: {a: {validity: x}}}, h1: {certificates: {web: {validity: x}, db: {validity: x}}}}")
	for range 20 {
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "h1/db") {
			t.Fatalf("error = %v, want one that names h1/db", err)
		}
	}
}
