package android

// An APK is untrusted input: these feed the icon reader files built to make it
// loop, recurse or allocate without end.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"
	"time"
)

// axml builds binary XML: elements with attributes, each a reference, a
// colour or a string.
type axml struct {
	strs  []string
	index map[string]uint32
	body  bytes.Buffer
}

type xa struct {
	name string
	typ  uint8
	data uint32
	str  string
}

func (x *axml) s(v string) uint32 {
	if x.index == nil {
		x.index = map[string]uint32{}
	}
	if i, ok := x.index[v]; ok {
		return i
	}
	x.index[v] = uint32(len(x.strs))
	x.strs = append(x.strs, v)
	return x.index[v]
}

func le(b *bytes.Buffer, vs ...interface{}) {
	for _, v := range vs {
		binary.Write(b, binary.LittleEndian, v)
	}
}

func (x *axml) start(name string, attrs ...xa) {
	le(&x.body, uint16(chunkXMLStart), uint16(16), uint32(16+20+20*len(attrs)), uint32(1), uint32(0xffffffff))
	le(&x.body, uint32(0xffffffff), x.s(name), uint16(20), uint16(20), uint16(len(attrs)), uint16(0), uint16(0), uint16(0))
	for _, a := range attrs {
		raw := uint32(0xffffffff)
		if a.typ == typeString {
			raw = x.s(a.str)
		}
		le(&x.body, uint32(0xffffffff), x.s(a.name), raw, uint16(8), uint8(0), a.typ, a.data)
	}
}

func (x *axml) end(name string) {
	le(&x.body, uint16(chunkXMLEnd), uint16(16), uint32(24), uint32(1), uint32(0xffffffff), uint32(0xffffffff), x.s(name))
}

func (x *axml) bytes() []byte {
	var pool bytes.Buffer
	var data bytes.Buffer
	offs := make([]uint32, len(x.strs))
	for i, s := range x.strs {
		offs[i] = uint32(data.Len())
		data.WriteByte(byte(len(s)))
		data.WriteByte(byte(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}
	hdr := 28
	le(&pool, uint16(chunkStringPool), uint16(hdr), uint32(hdr+4*len(offs)+data.Len()),
		uint32(len(offs)), uint32(0), uint32(0x100), uint32(hdr+4*len(offs)), uint32(0))
	le(&pool, offs)
	pool.Write(data.Bytes())
	var out bytes.Buffer
	le(&out, uint16(chunkXML), uint16(8), uint32(8+pool.Len()+x.body.Len()))
	out.Write(pool.Bytes())
	out.Write(x.body.Bytes())
	return out.Bytes()
}

// within fails the test if f does not return in time: a loop without end.
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("did not return")
	}
}

// A colour file whose item names the colour file itself.
func TestHostileColourLoop(t *testing.T) {
	const id = 0x7f010000
	var x axml
	x.start("selector")
	x.start("item", xa{name: "color", typ: typeReference, data: id})
	x.end("item")
	x.end("selector")
	loop := x.bytes()

	res := &resources{tables: []*resTable{{entries: map[uint32][]resEntry{
		id: {{plain: true, val: resValue{Type: typeString, Str: "res/color/loop.xml"}}},
	}}}}
	c := &drawableCtx{res: res, sdk: 34, read: func(string) ([]byte, error) { return loop, nil }}
	n := &xnode{Name: "path", Attrs: []xattr{{Name: "fillColor", Val: resValue{Type: typeReference, Data: id}}}}
	within(t, 5*time.Second, func() {
		var defs strings.Builder
		if col, _ := c.paint(n, "fillColor", &defs); col != "" {
			t.Errorf("a colour out of a loop: %q", col)
		}
	})
}

// Groups nested far deeper than any drawable.
func TestHostileDeepGroups(t *testing.T) {
	var x axml
	x.start("vector", xa{name: "viewportWidth", typ: typeFloat, data: 0x42d80000}, xa{name: "viewportHeight", typ: typeFloat, data: 0x42d80000})
	const depth = 20000
	for i := 0; i < depth; i++ {
		x.start("group")
	}
	x.start("path", xa{name: "pathData", typ: typeString, str: "M0,0h1v1z"}, xa{name: "fillColor", typ: typeFirstCol, data: 0xff000000})
	x.end("path")
	for i := 0; i < depth; i++ {
		x.end("group")
	}
	x.end("vector")
	within(t, 5*time.Second, func() {
		n, err := parseXML(x.bytes())
		if err != nil {
			t.Fatal(err)
		}
		c := &drawableCtx{res: &resources{}, sdk: 34, read: func(string) ([]byte, error) { return nil, fmt.Errorf("none") }}
		if svg := iconSVG(n, c); len(svg) > 64<<10 {
			t.Errorf("%d bytes of SVG out of nesting", len(svg))
		}
	})
}

// A type chunk that claims four billion entries.
func TestHostileEntryCount(t *testing.T) {
	b := make([]byte, 20+32+16)
	binary.LittleEndian.PutUint16(b[0:], chunkType)
	binary.LittleEndian.PutUint16(b[2:], 20+32)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	b[8] = 1
	binary.LittleEndian.PutUint32(b[12:], 0xffffffff) // entry count
	binary.LittleEndian.PutUint32(b[16:], 20+32)      // entries start
	binary.LittleEndian.PutUint32(b[20:], 32)         // config size
	t2 := &resTable{entries: map[uint32][]resEntry{}}
	within(t, 5*time.Second, func() { t2.parseType(b, 20+32, 0x7f, nil) })
	if n := len(t2.entries); n > 4 {
		t.Errorf("%d entries out of a 68-byte chunk", n)
	}
}

// A PNG that declares 100000 × 100000 pixels: never decoded.
func TestHostileBitmapSize(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], 100000)
	binary.BigEndian.PutUint32(ihdr[4:], 100000)
	ihdr[8], ihdr[9] = 8, 6
	binary.Write(&b, binary.BigEndian, uint32(13))
	b.WriteString("IHDR")
	b.Write(ihdr)
	binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte("IHDR"), ihdr...)))
	if bitmapOK(b.Bytes()) {
		t.Fatal("a 100000 × 100000 bitmap would be decoded")
	}
}
