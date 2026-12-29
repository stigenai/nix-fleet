package pullmode

import (
	"context"
	"strings"
	"testing"
)

func TestValidateInterval(t *testing.T) {
	for _, interval := range []string{
		"5m\n", "\n5m", "5m\r", "5m\x00", "5\tm", "5m\\",
		"%", "5m%", "5m=", "5m;", "5m#", "5m 1h\u2028", "\u0665m",
		"", " ", " 5m", "5m ", "1h  30min", "-5m", "+5m", "5x", "5minz",
		"m", "5M", "5MIN", "90 5m", "5m 90", "1234567s", "0", "0s",
		"1h 0min", "1M", "1month", "1y", "1.5h", "infinity", "500ms", "5us",
	} {
		t.Run(interval, func(t *testing.T) {
			config := DefaultConfig()
			config.Interval = interval
			err := NewInstaller().Install(context.Background(), nil, config)
			if err == nil || !strings.Contains(err.Error(), "--interval") {
				t.Fatalf("expected --interval error, got %v", err)
			}
		})
	}
}
