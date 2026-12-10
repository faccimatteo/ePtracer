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
// directory, once per content, and returns its path for adb push. The file
// runs as root on the device: it is checked against the embedded copy each
// time, and never kept in a directory other users can write to.
func bundledBinary(name string) (string, error) {
	b, err := fs.ReadFile(bundled, "bundled/"+name)
	if err != nil {
		return "", errNotBundled
	}
	sum := sha256.Sum256(b)
	var dir string
	if cache, err := os.UserCacheDir(); err == nil {
		dir = filepath.Join(cache, "eptracer", hex.EncodeToString(sum[:8]))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	} else {
		// no per-user cache: a private directory of its own, not a
		// predictable path under the shared temporary directory
		if dir, err = os.MkdirTemp("", "eptracer-"); err != nil {
			return "", err
		}
	}
	p := filepath.Join(dir, name)
	if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() == int64(len(b)) {
		if s, err := fileSHA256(p); err == nil && s == hex.EncodeToString(sum[:]) {
			return p, nil
		}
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
