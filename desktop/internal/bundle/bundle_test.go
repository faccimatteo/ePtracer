package bundle

import (
	"errors"
	"os"
	"testing"
)

func TestBinaryMissing(t *testing.T) {
	for _, name := range []string{"eptracer-nothing", ""} {
		if _, err := Binary(name); !errors.Is(err, ErrNotBundled) {
			t.Fatalf("%q: want ErrNotBundled, got %v", name, err)
		}
	}
}

// The README is always embedded: it stands in for a binary.
func TestBinaryExtracts(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	p, err := Binary("README.md")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := bundled.ReadFile("bundled/README.md")
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(want) {
		t.Fatalf("extracted %q (%v), want the embedded content", got, err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v (%v), want 0700", st.Mode().Perm(), err)
	}
	again, err := Binary("README.md")
	if err != nil || again != p {
		t.Fatalf("second call: %q %v, want %q", again, err, p)
	}
	// a changed copy is written again
	if err := os.WriteFile(p, []byte("changed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Binary("README.md"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != string(want) {
		t.Fatalf("a changed copy was kept: %q", got)
	}
}
