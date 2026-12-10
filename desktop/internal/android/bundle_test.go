package android

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBundledBinaryMissing(t *testing.T) {
	if _, err := bundledBinary("eptracer-nothing"); !errors.Is(err, errNotBundled) {
		t.Fatalf("want errNotBundled, got %v", err)
	}
}

// The README is always embedded: it stands in for a binary.
func TestBundledBinaryExtracts(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	p, err := bundledBinary("README.md")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := bundled.ReadFile("bundled/README.md")
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(want) {
		t.Fatalf("extracted %q (%v), want the embedded content", got, err)
	}
	again, err := bundledBinary("README.md")
	if err != nil || again != p {
		t.Fatalf("second call: %q %v, want %q", again, err, p)
	}
}

func TestAdbCandidates(t *testing.T) {
	env := map[string]string{`LOCALAPPDATA`: `C:\Users\u\AppData\Local`}
	get := func(k string) string { return env[k] }
	cases := map[string]string{
		"windows": `C:\Users\u\AppData\Local/Android/Sdk/platform-tools/adb.exe`,
		"darwin":  "/Users/u/Library/Android/sdk/platform-tools/adb",
		"linux":   "/home/u/Android/Sdk/platform-tools/adb",
	}
	homes := map[string]string{"windows": `C:\Users\u`, "darwin": "/Users/u", "linux": "/home/u"}
	for goos, want := range cases {
		got := adbCandidates(goos, get, homes[goos])
		if len(got) == 0 || filepath.ToSlash(got[0]) != filepath.ToSlash(want) {
			t.Errorf("%s: first candidate %v, want %s", goos, got, want)
		}
	}
	if got := adbCandidates("darwin", get, "/Users/u"); got[len(got)-2] != "/opt/homebrew/bin/adb" {
		t.Errorf("darwin: no Homebrew path in %v", got)
	}
}
