package pullmode

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// failCD is the BASH_ENV file of a child shell. cd fails for the directory that
// $FAIL_CD matches, as it does when the user cannot enter it.
const failCD = `cd() { case "${!#}" in $FAIL_CD) return 1;; esac; builtin cd "$@"; }`

// runInDirs runs the rendered script in dir with fake commands. Relative
// repository and dotfiles paths stay relative. A child shell of sudo cannot
// enter the directory that matches fail.
func runInDirs(t *testing.T, repo, dot, fail string) (dir, out string, err error) {
	t.Helper()
	dir = t.TempDir()
	config := Config{HostName: "h", Branch: "main", RepoPath: repo, HomeManager: &HomeManagerConfig{User: "u", DotfilesPath: dot, Branch: "main", ConfigName: "c"}}
	bin, rec, system, home := filepath.Join(dir, "bin"), filepath.Join(dir, "rec"), filepath.Join(dir, "system"), filepath.Join(dir, "myhome")
	hmFiles := filepath.Join(dir, "home/u/.local/state/nix/profiles/home-manager/home-files")
	repoDir := filepath.Join(dir, repo)
	for _, d := range []string{bin, rec, system, filepath.Join(home, ".config"), filepath.Join(hmFiles, ".config"), filepath.Join(repoDir, ".git"), filepath.Join(repoDir, dot, ".git")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(system, "activate"):      "#!/bin/sh",
		filepath.Join(hmFiles, "hmfile"):       "",
		filepath.Join(hmFiles, ".config/conf"): "",
		filepath.Join(dir, "failcd"):           failCD,
	}
	for name, script := range pullFakes {
		files[filepath.Join(bin, name)] = script
	}
	files[filepath.Join(bin, "sudo")] = "#!/bin/sh\nshift 2\nBASH_ENV=\"$FAILCD_FILE\" exec \"$@\""
	for path, data := range files {
		if err := os.WriteFile(path, []byte(data+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := renderPullScript(config)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", testScript(script, dir))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "HOME="+home, "REC="+rec, "SYSTEM="+system,
		"FAILCD_FILE="+filepath.Join(dir, "failcd"), "FAIL_CD="+fail)
	output, err := cmd.CombinedOutput()
	return dir, string(output), err
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestPullScriptStopsChildWhenCDFails(t *testing.T) {
	t.Run("switch", func(t *testing.T) {
		dir, out, err := runInDirs(t, "repo", "dot", "*dot")
		if err != nil {
			t.Fatalf("pull script: %v\n%s", err, out)
		}
		if exists(filepath.Join(dir, "rec/pwd")) || !strings.Contains(out, "home-manager switch failed") {
			t.Errorf("the switch ran after cd failed:\n%s", out)
		}
	})
	for _, tt := range []struct{ name, fail, link string }{
		{"links", "*/home-files", "myhome/hmfile"},
		// Without the check, the loop links the parent directory into .config.
		{".config links", ".config", "myhome/.config/hmfile"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, out, err := runInDirs(t, "repo", "dot", tt.fail)
			if err == nil || exists(filepath.Join(dir, tt.link)) {
				t.Errorf("err = %v, the link loop ran after cd failed:\n%s", err, out)
			}
		})
	}
}

// An empty path must stay empty: "./" is the repository itself.
func TestLiteralDir(t *testing.T) {
	for in, want := range map[string]string{"": "", "/a": "/a", "a": "./a", "-": "./-"} {
		if got := literalDir(in); got != want {
			t.Errorf("literalDir(%q) = %q, want %q", in, got, want)
		}
	}
}

// cd reads "-x" as an option and "-" as the previous directory.
func TestPullScriptEntersDashDirectories(t *testing.T) {
	for _, tt := range []struct{ repo, dot string }{{"-repo", "-dot"}, {"-", "-"}} {
		t.Run(tt.repo, func(t *testing.T) {
			dir, out, err := runInDirs(t, tt.repo, tt.dot, "")
			if err != nil {
				t.Fatalf("pull script: %v\n%s", err, out)
			}
			pwd, err := os.ReadFile(filepath.Join(dir, "rec/pwd"))
			want := filepath.Join(dir, tt.repo, tt.dot) + "\n"
			if err != nil || !strings.HasPrefix(string(pwd), want) {
				t.Errorf("switch directory = %q (%v), want %q\n%s", pwd, err, want, out)
			}
		})
	}
}
