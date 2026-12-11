// Package bundle holds the static ePtracer builds embedded in the app, so that
// a release build of the app is one file that runs from anywhere: the same
// musl binaries trace this computer and, pushed with adb, an Android device.
package bundle

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// bundled holds the static builds, put there by scripts/bundle-android.sh
// before a release build. A development build has only the README and finds
// the binaries in the repository instead.
//
//go:embed bundled
var bundled embed.FS

// ErrNotBundled: this build of the app carries no binary of that name.
var ErrNotBundled = errors.New("not bundled")

// HostName is the name of the static build for the machine the app runs on,
// or "" for an architecture ePtracer has no build for.
func HostName() string {
	switch runtime.GOARCH {
	case "amd64":
		return "eptracer-x86_64"
	case "arm64":
		return "eptracer-aarch64"
	}
	return ""
}

// Binary writes the embedded build named name to the user's cache directory,
// once per content, and returns its absolute path. The file runs as root
// (through pkexec here, through su on a device): it is checked against the
// embedded copy on each call, and never kept in a directory other users can
// write to.
func Binary(name string) (string, error) {
	if name == "" {
		return "", ErrNotBundled
	}
	b, err := fs.ReadFile(bundled, "bundled/"+name)
	if err != nil {
		return "", ErrNotBundled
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
	if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() == int64(len(b)) &&
		st.Mode().Perm()&0o100 != 0 {
		if s, err := FileSHA256(p); err == nil && s == hex.EncodeToString(sum[:]) {
			return filepath.Abs(p)
		}
	}
	// written aside and renamed: two app windows must not run half a file
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	// executable by the owner only: pkexec runs it from here
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return filepath.Abs(p)
}

// FileSHA256 is the hex SHA-256 of a file's content.
func FileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
