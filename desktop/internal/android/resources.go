package android

// Just enough of Android's compiled resources to find and draw an app icon:
// the resource table (resources.arsc), with the sparse, 16-bit offset and
// compact entries recent aapt2 writes, and binary XML (the manifest and the
// drawables), with each attribute's typed value.

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf16"
)

var errFormat = errors.New("not a compiled Android resource")

const (
	chunkStringPool = 0x0001
	chunkTable      = 0x0002
	chunkXML        = 0x0003
	chunkXMLStart   = 0x0102
	chunkXMLEnd     = 0x0103
	chunkPackage    = 0x0200
	chunkType       = 0x0201

	typeNull      = 0x00
	typeReference = 0x01
	typeString    = 0x03
	typeFloat     = 0x04
	typeFirstCol  = 0x1c
	typeLastCol   = 0x1f
)

// resValue is a Res_value: a type and 32 bits, or the string it names.
type resValue struct {
	Type uint8
	Data uint32
	Str  string
}

func (v resValue) isColor() bool { return v.Type >= typeFirstCol && v.Type <= typeLastCol }

func (v resValue) float() (float64, bool) {
	switch {
	case v.Type == typeFloat:
		return float64(math.Float32frombits(v.Data)), true
	case v.Type >= 0x10 && v.Type <= 0x11:
		return float64(int32(v.Data)), true
	}
	return 0, false
}

func u16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func u32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

// stringPool decodes a ResStringPool chunk starting at b[0].
func stringPool(b []byte) []string {
	if len(b) < 28 || u16(b, 0) != chunkStringPool {
		return nil
	}
	hdr := int(u16(b, 2))
	size := int(u32(b, 4))
	if size > len(b) {
		size = len(b)
	}
	b = b[:size]
	count := int(u32(b, 8))
	utf8 := u32(b, 16)&0x100 != 0
	start := int(u32(b, 20))
	if count < 0 || count > 1<<20 || hdr+4*count > len(b) {
		return nil
	}
	out := make([]string, count)
	for i := range out {
		p := start + int(u32(b, hdr+4*i))
		if p < 0 || p >= len(b) {
			continue
		}
		if utf8 {
			// UTF-16 length, then UTF-8 length, each 1 or 2 bytes
			if b[p]&0x80 != 0 {
				p++
			}
			p++
			if p >= len(b) {
				continue
			}
			n := int(b[p])
			if n&0x80 != 0 && p+1 < len(b) {
				n = (n&0x7f)<<8 | int(b[p+1])
				p++
			}
			p++
			if p+n <= len(b) {
				out[i] = string(b[p : p+n])
			}
		} else {
			n := int(u16(b, p))
			if n&0x8000 != 0 {
				n = (n&0x7fff)<<16 | int(u16(b, p+2))
				p += 2
			}
			p += 2
			if p+2*n > len(b) {
				continue
			}
			u := make([]uint16, n)
			for j := range u {
				u[j] = u16(b, p+2*j)
			}
			out[i] = string(utf16.Decode(u))
		}
	}
	return out
}

// resEntry is one value of a resource, in one configuration.
type resEntry struct {
	density uint16 // 0 default, 0xfffe anydpi, 0xffff nodpi
	sdk     uint16
	plain   bool // no locale, carrier, night mode or other qualifier that excludes
	val     resValue
}

// resTable maps resource ids to their values across configurations.
type resTable struct {
	entries map[uint32][]resEntry
}

func parseTable(b []byte) (*resTable, error) {
	if len(b) < 12 || u16(b, 0) != chunkTable {
		return nil, errFormat
	}
	t := &resTable{entries: map[uint32][]resEntry{}}
	var globals []string
	off := int(u16(b, 2))
	for off+8 <= len(b) {
		typ, size := u16(b, off), int(u32(b, off+4))
		if size < 8 || off+size > len(b) {
			break
		}
		switch typ {
		case chunkStringPool:
			globals = stringPool(b[off : off+size])
		case chunkPackage:
			t.parsePackage(b[off:off+size], globals)
		}
		off += size
	}
	return t, nil
}

func (t *resTable) parsePackage(b []byte, globals []string) {
	pkg := u32(b, 8)
	off := int(u16(b, 2))
	for off+8 <= len(b) {
		typ, hsize, size := u16(b, off), int(u16(b, off+2)), int(u32(b, off+4))
		if size < 8 || off+size > len(b) {
			break
		}
		if typ == chunkType {
			t.parseType(b[off:off+size], hsize, pkg, globals)
		}
		off += size
	}
}

func (t *resTable) parseType(b []byte, hsize int, pkg uint32, globals []string) {
	if len(b) < 20 {
		return
	}
	id := uint32(b[8])
	flags := b[9]
	count := int(u32(b, 12))
	entriesStart := int(u32(b, 16))
	// ResTable_config, from offset 20
	c := 20
	csize := int(u32(b, c))
	if csize < 28 || c+csize > len(b) {
		return
	}
	mccmnc := u32(b, c+4)
	locale := u32(b, c+8)
	density := u16(b, c+14)
	sdk := u16(b, c+24)
	var uiMode uint8
	if csize >= 32 {
		uiMode = b[c+29]
	}
	plain := mccmnc == 0 && locale == 0 && uiMode&0x30 != 0x20

	add := func(idx int, eoff int) {
		e := entriesStart + eoff
		if e < 0 || e+8 > len(b) {
			return
		}
		eflags := u16(b, e+2)
		var v resValue
		switch {
		case eflags&0x8 != 0: // compact: key, flags with the type in the high byte, data
			v = resValue{Type: uint8(eflags >> 8), Data: u32(b, e+4)}
		case eflags&0x1 != 0: // a bag (style, array): not a value
			return
		default:
			esize := int(u16(b, e))
			vo := e + esize
			if vo+8 > len(b) {
				return
			}
			v = resValue{Type: b[vo+3], Data: u32(b, vo+4)}
		}
		if v.Type == typeString && int(v.Data) < len(globals) {
			v.Str = globals[v.Data]
		}
		rid := pkg<<24 | id<<16 | uint32(idx)
		t.entries[rid] = append(t.entries[rid], resEntry{density: density, sdk: sdk, plain: plain, val: v})
	}
	idx := hsize
	// the count is the file's word: never more entries than the offsets
	// that fit in the chunk
	stride := 4
	if flags&0x3 == 0x2 {
		stride = 2
	}
	if room := (len(b) - idx) / stride; count > room || count < 0 {
		count = max(room, 0)
	}
	switch {
	case flags&0x1 != 0: // sparse: (entry index, offset/4) pairs
		for i := 0; i < count; i++ {
			add(int(u16(b, idx+4*i)), int(u16(b, idx+4*i+2))*4)
		}
	case flags&0x2 != 0: // 16-bit offsets / 4, 0xffff for none
		for i := 0; i < count; i++ {
			if o := u16(b, idx+2*i); o != 0xffff {
				add(i, int(o)*4)
			}
		}
	default:
		for i := 0; i < count; i++ {
			if o := u32(b, idx+4*i); o != 0xffffffff {
				add(i, int(o))
			}
		}
	}
}

// resources are the tables of an APK and of its splits: a density split
// holds the bitmaps the base only names.
type resources struct {
	tables []*resTable
}

// get is the value of id for a device at API level sdk with the densest
// screen, among all the tables: the most specific API level that applies,
// then anydpi, then the highest density. References are followed.
func (r *resources) get(id uint32, sdk uint16) (resValue, bool) {
	score := func(e *resEntry) int {
		d := int(e.density)
		switch e.density {
		case 0xfffe:
			d = 1 << 16
		case 0xffff:
			d = 1
		case 0:
			d = 160
		}
		return int(e.sdk)<<20 | d
	}
	for hop := 0; hop < 8; hop++ {
		var best *resEntry
		for _, t := range r.tables {
			es := t.entries[id]
			for i := range es {
				e := &es[i]
				if !e.plain || e.sdk > sdk {
					continue
				}
				if best == nil || score(e) > score(best) {
					best = e
				}
			}
		}
		if best == nil {
			return resValue{}, false
		}
		if best.val.Type != typeReference {
			return best.val, true
		}
		id = best.val.Data
	}
	return resValue{}, false
}

// xattr is an attribute of a binary XML element.
type xattr struct {
	Name string
	Val  resValue // a raw string has typeString and Str
}

// xnode is an element of a binary XML document.
type xnode struct {
	Name  string
	Attrs []xattr
	Kids  []*xnode
}

func (n *xnode) attr(name string) (resValue, bool) {
	for _, a := range n.Attrs {
		if a.Name == name {
			return a.Val, true
		}
	}
	return resValue{}, false
}

// parseXML decodes binary XML into its element tree.
func parseXML(b []byte) (*xnode, error) {
	if len(b) < 8 || u16(b, 0) != chunkXML {
		return nil, errFormat
	}
	var pool []string
	str := func(i uint32) string {
		if int(i) < len(pool) {
			return pool[i]
		}
		return ""
	}
	root := &xnode{}
	stack := []*xnode{root}
	off := int(u16(b, 2))
	for off+8 <= len(b) {
		typ, hsize, size := u16(b, off), int(u16(b, off+2)), int(u32(b, off+4))
		if size < 8 || off+size > len(b) {
			break
		}
		c := b[off : off+size]
		switch typ {
		case chunkStringPool:
			pool = stringPool(c)
		case chunkXMLStart:
			ext := hsize
			n := &xnode{Name: str(u32(c, ext+4))}
			astart, asize, acount := int(u16(c, ext+8)), int(u16(c, ext+10)), int(u16(c, ext+12))
			if asize < 20 {
				acount = 0 // an attribute is 20 bytes: a smaller stride is no XML
			}
			for i := 0; i < acount; i++ {
				a := ext + astart + i*asize
				if a+20 > len(c) {
					break
				}
				raw := u32(c, a+8)
				v := resValue{Type: c[a+15], Data: u32(c, a+16)}
				if raw != 0xffffffff {
					v = resValue{Type: typeString, Str: str(raw)}
				} else if v.Type == typeString {
					v.Str = str(v.Data)
				}
				n.Attrs = append(n.Attrs, xattr{Name: str(u32(c, a+4)), Val: v})
			}
			parent := stack[len(stack)-1]
			parent.Kids = append(parent.Kids, n)
			stack = append(stack, n)
		case chunkXMLEnd:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
		off += size
	}
	if len(root.Kids) == 0 {
		return nil, errFormat
	}
	return root.Kids[0], nil
}
