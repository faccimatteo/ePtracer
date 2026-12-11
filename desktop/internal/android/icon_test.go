package android

import (
	"archive/zip"
	"encoding/base64"
	"strings"
	"testing"
)

// testdata/*.apk are built with aapt2 (--enable-sparse-encoding for the
// first) from a manifest and three resources:
// an adaptive icon (a colour behind a vector, sparse resource table) and a
// plain bitmap icon.
func openAPK(t *testing.T, name string) *zip.Reader {
	t.Helper()
	zr, err := zip.OpenReader("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { zr.Close() })
	return &zr.Reader
}

func TestIconAdaptiveVector(t *testing.T) {
	uri, err := iconFromZip(openAPK(t, "adaptive.apk"))
	if err != nil {
		t.Fatal(err)
	}
	const pre = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(uri, pre) {
		t.Fatalf("not an SVG: %.40s", uri)
	}
	b, _ := base64.StdEncoding.DecodeString(uri[len(pre):])
	svg := string(b)
	for _, want := range []string{
		`viewBox="18 18 72 72"`,                   // the launcher's view of the 108 units
		`fill="#1e88e5"`,                          // the background colour, through @color/bg
		`fill="#ffffff"`,                          // the path's colour, through @color/mark
		`fill-rule="evenodd"`,                     // fillType
		`d="M34,34h40v40h-40z M44,44h20v20h-20z"`, // pathData
		`translate(2 0)`,                          // the group's translateX
		`viewBox="0 0 108 108"`,                   // the vector's viewport, a float
	} {
		if !strings.Contains(svg, want) {
			t.Errorf("no %s in\n%s", want, svg)
		}
	}
}

func TestIconBitmap(t *testing.T) {
	uri, err := iconFromZip(openAPK(t, "bitmap.apk"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "data:image/png;base64,") {
		t.Fatalf("not a PNG: %.40s", uri)
	}
}
