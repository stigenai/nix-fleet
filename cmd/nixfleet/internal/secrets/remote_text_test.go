package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGetHostAgeKeyCleansStderr(t *testing.T) {
	const hostile = "#!/bin/sh\nprintf 'a\\033\\r\\302\\233\\177\\233boom' >&2\nexit 1\n"
	for _, tt := range []struct{ name, ssh, sshToAge, want string }{
		{"ssh", hostile, "", "SSH failed: a\ufffdboom"},
		{"ssh-to-age", "#!/bin/sh\n", hostile, "ssh-to-age failed: a\ufffdboom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, script := range map[string]string{"ssh": tt.ssh, "ssh-to-age": tt.sshToAge} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir)
			_, err := GetHostAgeKeyFromRemote(t.Context(), "h1", "root", 22)
			if err == nil || err.Error() != tt.want {
				t.Errorf("err %q, want %q", err, tt.want)
			}
		})
	}
}
