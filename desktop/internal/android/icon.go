package android

// App icons, read from the APK on the device without pulling it: an APK is a
// zip, so only its central directory, AndroidManifest.xml, resources.arsc and
// the icon itself are read, in blocks, with dd over adb exec-out.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // icons are often WebP

	_ "image/jpeg"
)

// IconSize is the side of the icons handed to the UI, in pixels.
const IconSize = 96

// An APK is untrusted input: whatever it claims, these bound what reading its
// icon may cost.
const (
	maxZipEntry   = 32 << 20 // one file read from the APK (resources.arsc is the big one)
	maxRemoteRead = 64 << 20 // all that is read from the device for one icon
	maxIconPixels = 1024     // a bitmap layer's side: launcher icons are 432 at most
	maxIconURI    = 512 << 10
)

var (
	rePkgPath = regexp.MustCompile(`^package:(/[A-Za-z0-9._~=+/-]+\.apk)$`)
	iconMu    sync.Mutex
	iconMem   = map[string]string{} // apk path -> data URI ("" = none)
)

// Icon returns the app's launcher icon as a PNG data URI, "" when it has
// none that can be drawn (a vector-only adaptive icon). Cached in memory and
// on disk by APK path, which changes with every update of the app.
func Icon(ctx context.Context, serial, pkg string) (string, error) {
	if !rePackage.MatchString(pkg) {
		return "", fmt.Errorf("%q is not a package name", pkg)
	}
	out, err := shell(ctx, serial, "pm path "+pkg)
	if err != nil {
		return "", err
	}
	// the base APK, and the density splits: an app installed as split APKs
	// keeps its density-specific icons there
	var path string
	var splits []string
	for _, l := range strings.Split(out, "\n") {
		m := rePkgPath.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		switch {
		case strings.HasSuffix(m[1], "/base.apk"):
			path = m[1]
		case strings.Contains(filepath.Base(m[1]), "dpi"):
			splits = append(splits, m[1])
		}
	}
	if path == "" {
		return "", fmt.Errorf("no APK for %s", pkg)
	}

	key := serial + "|" + path
	iconMu.Lock()
	uri, ok := iconMem[key]
	iconMu.Unlock()
	if ok {
		return uri, nil
	}
	disk := iconCachePath(key)
	if b, err := os.ReadFile(disk); err == nil {
		uri = string(b)
	} else {
		uri, err = apkIcon(ctx, serial, append([]string{path}, splits...))
		if err != nil && !errors.Is(err, errNoBitmap) {
			return "", err
		}
		if disk != "" {
			os.MkdirAll(filepath.Dir(disk), 0o700)
			os.WriteFile(disk, []byte(uri), 0o600)
		}
	}
	iconMu.Lock()
	iconMem[key] = uri
	iconMu.Unlock()
	return uri, nil
}

func iconCachePath(key string) string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, "eptracer", "icons", hex.EncodeToString(sum[:12])+".txt")
}

var errNoBitmap = errors.New("no bitmap icon")

// apkIcon reads the icon of an app on the device: its base APK, then the
// density splits it was installed with.
func apkIcon(ctx context.Context, serial string, paths []string) (string, error) {
	var zrs []*zip.Reader
	for i, p := range paths {
		r, err := newRemoteFile(ctx, serial, p)
		if err == nil {
			var zr *zip.Reader
			if zr, err = zip.NewReader(r, r.size); err == nil {
				zrs = append(zrs, zr)
				continue
			}
		}
		if i == 0 {
			return "", err
		}
	}
	return iconFromZip(zrs...)
}

// iconFromZip finds the launcher icon of an APK, as a data URI: a bitmap for
// the densest screen (PNG), else the adaptive or vector icon drawn as SVG, else
// errNoBitmap.
func iconFromZip(zrs ...*zip.Reader) (string, error) {
	var files []*zip.File
	for _, zr := range zrs {
		files = append(files, zr.File...)
	}
	read := func(name string) ([]byte, error) {
		for _, f := range files {
			if f.Name == name {
				return readEntry(f)
			}
		}
		return nil, fmt.Errorf("%s: not in the APK", name)
	}
	res := &resources{}
	for _, zr := range zrs {
		for _, f := range zr.File {
			if f.Name != "resources.arsc" {
				continue
			}
			b, err := readEntry(f)
			if err != nil {
				break
			}
			if t, err := parseTable(b); err == nil {
				res.tables = append(res.tables, t)
			}
			break
		}
	}
	if len(res.tables) == 0 {
		return "", errors.New("no resources.arsc")
	}
	mx, err := read("AndroidManifest.xml")
	if err != nil {
		return "", err
	}
	man, err := parseXML(mx)
	if err != nil {
		return "", err
	}
	var app *xnode
	for _, k := range man.Kids {
		if k.Name == "application" {
			app = k
		}
	}
	if app == nil {
		return "", errNoBitmap
	}

	// the densest bitmap first: before API 26 icons are bitmaps, and many
	// apps still ship them next to the adaptive one; then the adaptive icon
	for _, sdk := range []uint16{25, 34} {
		c := &drawableCtx{res: res, sdk: sdk, read: read}
		v, ok := c.value(app, "icon")
		if !ok {
			v, ok = c.value(app, "roundIcon")
		}
		if !ok || v.Type != typeString || v.Str == "" {
			continue
		}
		b, err := read(v.Str)
		if err != nil {
			continue
		}
		if !strings.HasSuffix(v.Str, ".xml") {
			if !bitmapOK(b) {
				continue
			}
			if img, _, err := image.Decode(bytes.NewReader(b)); err == nil {
				var buf bytes.Buffer
				if err := png.Encode(&buf, fit(img)); err == nil {
					return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
				}
			}
			continue
		}
		if d, err := parseXML(b); err == nil {
			// base64 makes it a third bigger
			if svg := iconSVG(d, c); svg != "" && len(svg) <= maxIconURI*3/4 {
				return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
			}
		}
	}
	return "", errNoBitmap
}

// readEntry reads a file of the APK, refusing one bigger than maxZipEntry
// whatever its header says (the decompressor checks the size it declares).
func readEntry(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > maxZipEntry {
		return nil, fmt.Errorf("%s: too big", f.Name)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxZipEntry+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxZipEntry {
		return nil, fmt.Errorf("%s: too big", f.Name)
	}
	return b, nil
}

// bitmapOK tells, from its header alone, that an image is one that may be
// decoded: a known format, at most maxIconPixels a side. Decoding allocates
// what the header declares.
func bitmapOK(b []byte) bool {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(b))
	return err == nil && cfg.Width > 0 && cfg.Height > 0 &&
		cfg.Width <= maxIconPixels && cfg.Height <= maxIconPixels
}

// fit scales an icon to IconSize.
func fit(img image.Image) image.Image {
	dst := image.NewNRGBA(image.Rect(0, 0, IconSize, IconSize))
	xdraw.CatmullRom.Scale(dst, dst.Bounds(), img, img.Bounds(), draw.Over, nil)
	return dst
}

// remoteFile reads a file on the device in blocks, with dd: an io.ReaderAt
// for archive/zip, which only touches the few parts it needs.
type remoteFile struct {
	ctx    context.Context
	serial string
	path   string
	size   int64
	root   bool
	blocks map[int64][]byte
	read   int64 // bytes fetched so far, at most maxRemoteRead
}

const remoteBlock = 256 << 10

func newRemoteFile(ctx context.Context, serial, path string) (*remoteFile, error) {
	f := &remoteFile{ctx: ctx, serial: serial, path: path, blocks: map[int64][]byte{}}
	out, err := shell(ctx, serial, "stat -c %s "+path)
	if err != nil || strings.TrimSpace(out) == "" {
		// app directories the shell user cannot read
		out, err = rootShell(ctx, serial, "stat -c %s "+path)
		f.root = true
	}
	if err != nil {
		return nil, err
	}
	f.size, err = strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || f.size <= 0 {
		return nil, fmt.Errorf("size of %s: %q", path, out)
	}
	return f, nil
}

func (f *remoteFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.size {
		return 0, io.EOF
	}
	end := off + int64(len(p))
	if end > f.size {
		end = f.size
	}
	first, last := off/remoteBlock, (end-1)/remoteBlock
	// the missing blocks, in one dd each run of them
	for b := first; b <= last; {
		if _, ok := f.blocks[b]; ok {
			b++
			continue
		}
		e := b
		for e+1 <= last {
			if _, ok := f.blocks[e+1]; ok {
				break
			}
			e++
		}
		if err := f.fetch(b, e-b+1); err != nil {
			return 0, err
		}
		b = e + 1
	}
	n := 0
	for pos := off; pos < end; {
		blk := f.blocks[pos/remoteBlock]
		in := pos % remoteBlock
		if in >= int64(len(blk)) {
			return n, io.ErrUnexpectedEOF
		}
		c := copy(p[n:], blk[in:])
		n += c
		pos += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *remoteFile) fetch(first, count int64) error {
	if f.read+count*remoteBlock > maxRemoteRead {
		return fmt.Errorf("%s: more than %d bytes to read for an icon", f.path, maxRemoteRead)
	}
	f.read += count * remoteBlock
	cmd := fmt.Sprintf("dd if=%s bs=%d skip=%d count=%d 2>/dev/null", f.path, remoteBlock, first, count)
	if f.root {
		cmd = "su -c '" + cmd + "'"
	}
	out, err := run(f.ctx, f.serial, "exec-out", cmd)
	if err != nil {
		return err
	}
	want := count * remoteBlock
	if rest := f.size - first*remoteBlock; rest < want {
		want = rest
	}
	if int64(len(out)) != want {
		return fmt.Errorf("read %d bytes of %s at block %d, want %d", len(out), f.path, first, want)
	}
	for i := int64(0); i < count; i++ {
		lo := i * remoteBlock
		if lo >= int64(len(out)) {
			break
		}
		hi := lo + remoteBlock
		if hi > int64(len(out)) {
			hi = int64(len(out))
		}
		f.blocks[first+i] = out[lo:hi]
	}
	return nil
}
