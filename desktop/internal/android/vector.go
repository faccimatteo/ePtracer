package android

// Android drawables as SVG, for the launcher icons that are vectors: a
// <vector> (paths, groups, clip paths, gradients) becomes the same picture in
// SVG, which the UI draws as it is. Adaptive icons are composed from their
// layers the way launchers show them.

import (
	"encoding/base64"
	"fmt"
	"html"
	"strings"
)

// maxDepth bounds every nesting followed in a drawable (files naming files,
// groups in groups): an APK is untrusted, and may nest without end.
const maxDepth = 16

type drawableCtx struct {
	res   *resources
	sdk   uint16
	read  func(string) ([]byte, error)
	ids   int // unique ids for gradients and clip paths
	depth int
}

func (c *drawableCtx) id(prefix string) string {
	c.ids++
	return fmt.Sprintf("%s%d", prefix, c.ids)
}

// value is an attribute with references followed.
func (c *drawableCtx) value(n *xnode, name string) (resValue, bool) {
	v, ok := n.attr(name)
	if !ok {
		return v, false
	}
	if v.Type == typeReference {
		return c.res.get(v.Data, c.sdk)
	}
	return v, true
}

func (c *drawableCtx) float(n *xnode, name string, def float64) float64 {
	if v, ok := c.value(n, name); ok {
		if f, ok := v.float(); ok {
			return f
		}
	}
	return def
}

func (c *drawableCtx) enum(n *xnode, name string) int {
	if v, ok := c.value(n, name); ok && v.Type >= 0x10 && v.Type <= 0x11 {
		return int(v.Data)
	}
	return -1
}

func argbCSS(v uint32) (string, float64) {
	return fmt.Sprintf("#%02x%02x%02x", uint8(v>>16), uint8(v>>8), uint8(v)), float64(v>>24) / 255
}

// paint is an SVG fill or stroke for a colour attribute: a colour, or a
// gradient file (its element goes to defs). "" when it cannot be drawn.
func (c *drawableCtx) paint(n *xnode, name string, defs *strings.Builder) (string, float64) {
	v, ok := c.value(n, name)
	if !ok {
		return "", 0
	}
	switch {
	case v.isColor():
		return argbCSS(v.Data)
	case v.Type == typeString && strings.HasSuffix(v.Str, ".xml") && c.depth < maxDepth:
		// a colour file may name others, or itself
		c.depth++
		defer func() { c.depth-- }()
		b, err := c.read(v.Str)
		if err != nil {
			return "", 0
		}
		g, err := parseXML(b)
		if err != nil {
			return "", 0
		}
		switch g.Name {
		case "gradient":
			return c.gradient(g, defs)
		case "selector": // a colour state list: its last item is the default
			for i := len(g.Kids) - 1; i >= 0; i-- {
				if col, op := c.paint(g.Kids[i], "color", defs); col != "" {
					return col, op * c.float(g.Kids[i], "alpha", 1)
				}
			}
		}
	}
	return "", 0
}

// gradient turns a <gradient> into an SVG gradient in defs.
func (c *drawableCtx) gradient(g *xnode, defs *strings.Builder) (string, float64) {
	type stop struct {
		off float64
		col string
		op  float64
	}
	var stops []stop
	for _, k := range g.Kids {
		if k.Name != "item" {
			continue
		}
		if col, op := c.paint(k, "color", defs); col != "" && !strings.HasPrefix(col, "url(") {
			stops = append(stops, stop{c.float(k, "offset", 0), col, op})
		}
	}
	if len(stops) == 0 {
		for i, a := range []string{"startColor", "centerColor", "endColor"} {
			if col, op := c.paint(g, a, defs); col != "" && !strings.HasPrefix(col, "url(") {
				stops = append(stops, stop{float64(i) / 2, col, op})
			}
		}
		if len(stops) == 2 {
			stops[1].off = 1
		}
	}
	if len(stops) == 0 {
		return "", 0
	}
	id := c.id("g")
	var s strings.Builder
	kind := c.enum(g, "type")
	switch kind {
	case 1: // radial
		fmt.Fprintf(&s, `<radialGradient id="%s" gradientUnits="userSpaceOnUse" cx="%g" cy="%g" r="%g">`,
			id, c.float(g, "centerX", 0), c.float(g, "centerY", 0), c.float(g, "gradientRadius", 1))
	case 2: // sweep: SVG has none, its first colour stands for it
		return stops[0].col, stops[0].op
	default:
		fmt.Fprintf(&s, `<linearGradient id="%s" gradientUnits="userSpaceOnUse" x1="%g" y1="%g" x2="%g" y2="%g">`,
			id, c.float(g, "startX", 0), c.float(g, "startY", 0), c.float(g, "endX", 0), c.float(g, "endY", 0))
	}
	for _, st := range stops {
		fmt.Fprintf(&s, `<stop offset="%g" stop-color="%s" stop-opacity="%.3g"/>`, st.off, st.col, st.op)
	}
	if kind == 1 {
		s.WriteString(`</radialGradient>`)
	} else {
		s.WriteString(`</linearGradient>`)
	}
	defs.WriteString(s.String())
	return "url(#" + id + ")", 1
}

func (c *drawableCtx) str(n *xnode, name string) string {
	if v, ok := c.value(n, name); ok && v.Type == typeString {
		return v.Str
	}
	return ""
}

// vector converts a <vector> to an <svg> element of the given size.
func (c *drawableCtx) vector(n *xnode, size float64) string {
	vw := c.float(n, "viewportWidth", 24)
	vh := c.float(n, "viewportHeight", 24)
	if vw <= 0 || vh <= 0 {
		return ""
	}
	var defs, body strings.Builder
	c.vectorKids(n.Kids, &defs, &body)
	return fmt.Sprintf(`<svg x="0" y="0" width="%g" height="%g" viewBox="0 0 %g %g" preserveAspectRatio="none"><defs>%s</defs><g opacity="%g">%s</g></svg>`,
		size, size, vw, vh, defs.String(), c.float(n, "alpha", 1), body.String())
}

func (c *drawableCtx) vectorKids(kids []*xnode, defs, body *strings.Builder) {
	if c.depth >= maxDepth {
		return
	}
	c.depth++
	defer func() { c.depth-- }()
	clip := ""
	for _, k := range kids {
		switch k.Name {
		case "clip-path":
			if d := c.str(k, "pathData"); d != "" {
				id := c.id("c")
				fmt.Fprintf(defs, `<clipPath id="%s"><path d="%s"/></clipPath>`, id, html.EscapeString(d))
				clip = id
			}
		case "path":
			d := c.str(k, "pathData")
			if d == "" {
				continue
			}
			fill, fop := c.paint(k, "fillColor", defs)
			stroke, sop := c.paint(k, "strokeColor", defs)
			if fill == "" && stroke == "" {
				continue
			}
			fmt.Fprintf(body, `<path d="%s"`, html.EscapeString(d))
			if fill != "" {
				fmt.Fprintf(body, ` fill="%s" fill-opacity="%.3g"`, fill, fop*c.float(k, "fillAlpha", 1))
				if c.enum(k, "fillType") == 1 {
					body.WriteString(` fill-rule="evenodd"`)
				}
			} else {
				body.WriteString(` fill="none"`)
			}
			if stroke != "" {
				fmt.Fprintf(body, ` stroke="%s" stroke-opacity="%.3g" stroke-width="%g"`,
					stroke, sop*c.float(k, "strokeAlpha", 1), c.float(k, "strokeWidth", 0))
				switch c.enum(k, "strokeLineCap") {
				case 1:
					body.WriteString(` stroke-linecap="round"`)
				case 2:
					body.WriteString(` stroke-linecap="square"`)
				}
				switch c.enum(k, "strokeLineJoin") {
				case 1:
					body.WriteString(` stroke-linejoin="round"`)
				case 2:
					body.WriteString(` stroke-linejoin="bevel"`)
				}
			}
			if clip != "" {
				fmt.Fprintf(body, ` clip-path="url(#%s)"`, clip)
			}
			body.WriteString(`/>`)
		case "group":
			px, py := c.float(k, "pivotX", 0), c.float(k, "pivotY", 0)
			// Android: scale and rotate about the pivot, then translate
			fmt.Fprintf(body, `<g transform="translate(%g %g) translate(%g %g) rotate(%g) scale(%g %g) translate(%g %g)"`,
				c.float(k, "translateX", 0), c.float(k, "translateY", 0), px, py,
				c.float(k, "rotation", 0), c.float(k, "scaleX", 1), c.float(k, "scaleY", 1), -px, -py)
			if clip != "" {
				fmt.Fprintf(body, ` clip-path="url(#%s)"`, clip)
			}
			body.WriteString(`>`)
			c.vectorKids(k.Kids, defs, body)
			body.WriteString(`</g>`)
		}
	}
}

func rect(size float64, col string, op float64) string {
	return fmt.Sprintf(`<rect width="%g" height="%g" fill="%s" fill-opacity="%.3g"/>`, size, size, col, op)
}

// layer draws the drawable attribute name of n (a bitmap, a colour, a
// vector, or a bitmap, inset, layer-list or shape wrapping one) as SVG filling
// size × size; "" when it cannot.
func (c *drawableCtx) layer(n *xnode, name string, size float64) string {
	if c.depth >= maxDepth {
		return ""
	}
	c.depth++
	defer func() { c.depth-- }()
	v, ok := c.value(n, name)
	if !ok {
		return ""
	}
	if v.isColor() {
		col, op := argbCSS(v.Data)
		return rect(size, col, op)
	}
	if v.Type != typeString || v.Str == "" {
		return ""
	}
	b, err := c.read(v.Str)
	if err != nil {
		return ""
	}
	if !strings.HasSuffix(v.Str, ".xml") {
		// the UI decodes it: the same bound as a bitmap icon decoded here
		if !bitmapOK(b) {
			return ""
		}
		mime := "image/png"
		switch {
		case strings.HasSuffix(v.Str, ".webp"):
			mime = "image/webp"
		case strings.HasSuffix(v.Str, ".jpg"), strings.HasSuffix(v.Str, ".jpeg"):
			mime = "image/jpeg"
		}
		return fmt.Sprintf(`<image width="%g" height="%g" preserveAspectRatio="none" href="data:%s;base64,%s"/>`,
			size, size, mime, base64.StdEncoding.EncodeToString(b))
	}
	d, err := parseXML(b)
	if err != nil {
		return ""
	}
	switch d.Name {
	case "vector":
		return c.vector(d, size)
	case "bitmap":
		return c.layer(d, "src", size)
	case "inset":
		// drawn whole: the inset is a dimension or a fraction of a size
		// this drawing does not have
		return c.layer(d, "drawable", size)
	case "layer-list":
		var s strings.Builder
		for _, it := range d.Kids {
			if it.Name == "item" {
				s.WriteString(c.layer(it, "drawable", size))
			}
		}
		return s.String()
	case "shape":
		for _, k := range d.Kids {
			if k.Name == "solid" {
				var defs strings.Builder
				if col, op := c.paint(k, "color", &defs); col != "" && !strings.HasPrefix(col, "url(") {
					return rect(size, col, op)
				}
			}
		}
	}
	return ""
}

// iconSVG draws an icon drawable as an SVG document: an <adaptive-icon> from
// its layers (108 units, the middle 72 shown in a rounded square, as
// launchers do), or a plain <vector>. "" when it cannot.
func iconSVG(d *xnode, c *drawableCtx) string {
	switch d.Name {
	case "adaptive-icon":
		var bg, fg string
		for _, k := range d.Kids {
			switch k.Name {
			case "background":
				bg = c.layer(k, "drawable", 108)
			case "foreground":
				fg = c.layer(k, "drawable", 108)
			}
		}
		if fg == "" {
			return ""
		}
		if bg == "" {
			bg = rect(108, "#ffffff", 1)
		}
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="18 18 72 72">`+
			`<defs><clipPath id="icon"><rect x="18" y="18" width="72" height="72" rx="16"/></clipPath></defs>`+
			`<g clip-path="url(#icon)">%s%s</g></svg>`, IconSize, IconSize, bg, fg)
	case "vector":
		if inner := c.vector(d, float64(IconSize)); inner != "" {
			return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d">%s</svg>`, IconSize, IconSize, inner)
		}
	}
	return ""
}
