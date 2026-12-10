package android

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// bundled holds the static builds for the device, put there by
// scripts/bundle-android.sh before a release build. A development build has
// only the README and finds the binaries in dist/ instead.
//
//go:embed bundled
var bundled embed.FS

// errNotBundled: this build of the app carries no binary for the ABI.
var errNotBundled = errors.New("not bundled")

// bundledBinary writes the embedded build named name to the user's cache
// directory, once per content, and returns its path for adb push.
func bundledBinary(name string) (string, error) {
	b, err := fs.ReadFile(bundled, "bundled/"+name)
	if err != nil {
		return "", errNotBundled
	}
	sum := sha256.Sum256(b)
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "eptracer", hex.EncodeToString(sum[:8]))
	p := filepath.Join(dir, name)
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(b)) {
		if s, err := fileSHA256(p); err == nil && s == hex.EncodeToString(sum[:]) {
			return p, nil
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	// written aside and renamed: two app windows must not push half a file
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return p, nil
}
