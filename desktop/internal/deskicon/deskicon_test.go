package deskicon

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExecProgram(t *testing.T) {
	cases := map[string]string{
		"/usr/bin/google-chrome-stable %U":                           "/usr/bin/google-chrome-stable",
		"env BAMF_DESKTOP_FILE_HINT=/x.desktop /snap/bin/firefox %u": "/snap/bin/firefox",
		"flatpak run --branch=stable org.example.App":                "org.example.App",
		"snap run example-app":                                       "example-app",
		`sh -c "exec /opt/app/app"`:                                  "/opt/app/app",
		"python3 /usr/share/example/main.py":                         "/usr/share/example/main.py",
	}
	for in, want := range cases {
		if got := execProgram(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestUnitIDs(t *testing.T) {
	cases := map[string][]string{
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-4242.scope":             {"firefox", "gnome-firefox"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-com.example.Browser-397389.scope":     {"com.example.Browser"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.example.App-12.scope":     {"org.example.App", "flatpak-org.example.App"},
		`0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-my\x2dapp@abc.service`:          {"my-app", "gnome-my-app"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.example.example-cd57ef39-ae66.scope": {"example_example", "example"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/tmux-spawn-868aa0eb.scope":                nil,
	}
	for in, want := range cases {
		if got := unitIDs(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

// The theme lookup prefers a scalable icon, then the largest bitmap, and
// never a symbolic one.
func TestLookup(t *testing.T) {
	base := t.TempDir()
	write := func(rel string) string {
		p := filepath.Join(base, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
		return p
	}
	write("hicolor/48x48/apps/example.png")
	big := write("hicolor/256x256/apps/example.png")
	write("hicolor/symbolic/apps/other-symbolic.svg")
	svg := write("custom/apps/scalable/other.svg")
	ix := &index{bases: []string{base}, themes: []string{"custom", "hicolor"}, found: map[string]string{}}
	if got := ix.lookup("example"); got != big {
		t.Errorf("example: %q, want %q", got, big)
	}
	if got := ix.lookup("other"); got != svg {
		t.Errorf("other: %q, want %q", got, svg)
	}
	if got := ix.lookup("other-symbolic"); got != "" {
		t.Errorf("a symbolic icon was picked: %q", got)
	}
}
