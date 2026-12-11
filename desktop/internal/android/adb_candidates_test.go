package android

import (
	"path/filepath"
	"testing"
)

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
