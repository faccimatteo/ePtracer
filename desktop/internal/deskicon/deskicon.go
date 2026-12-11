// Package deskicon finds the icon of a running Linux process: the desktop
// entry (.desktop file) of the application it belongs to, then that entry's
// icon in the user's icon theme.
//
// A process is matched to its application by, in order: the systemd scope it
// runs in (desktops and Flatpak/Snap start each application in a scope named
// after its desktop entry), then its executable (the entry's Exec, TryExec or
// StartupWMClass, or the directory of an application installed in one).
package deskicon

import (
	"bufio"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type entry struct {
	icon string // the Icon key: a theme name or an absolute path
}

type index struct {
	built  time.Time
	byID   map[string]*entry // desktop file id, lower case, without .desktop
	byExec map[string]*entry // executable base name, Exec/TryExec/StartupWMClass, lower case
	byDir  map[string]*entry // install directory of an application outside the system bin dirs
	themes []string          // the icon theme, what it inherits, hicolor
	bases  []string          // icon base directories
	found  map[string]string // icon name -> file ("" = none)
}

var (
	mu      sync.Mutex
	idx     *index
	allowed = map[string]bool{} // files handed out as icons, the only ones Data reads
)

const rebuildAfter = time.Minute

func dataDirs() []string {
	home, _ := os.UserHomeDir()
	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" && home != "" {
		dataHome = filepath.Join(home, ".local", "share")
	}
	dirs := []string{dataHome}
	xdg := os.Getenv("XDG_DATA_DIRS")
	if xdg == "" {
		xdg = "/usr/local/share:/usr/share"
	}
	dirs = append(dirs, strings.Split(xdg, ":")...)
	dirs = append(dirs, "/var/lib/flatpak/exports/share", "/var/lib/snapd/desktop")
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local/share/flatpak/exports/share"))
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range dirs {
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// wrappers start the real program, which their next argument names.
var wrappers = map[string]bool{
	"env": true, "sh": true, "bash": true, "dash": true, "zsh": true, "exec": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "java": true, "node": true,
	"gjs": true, "mono": true, "wine": true, "nohup": true, "pkexec": true, "sudo": true,
	"snap": true, "flatpak": true,
}

var systemBins = map[string]bool{
	"/usr/bin": true, "/bin": true, "/usr/local/bin": true, "/usr/sbin": true, "/sbin": true,
	"/usr/games": true, "/snap/bin": true, "/usr/lib": true, "/usr/libexec": true, "/opt": true,
}

var reEnvVar = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// execProgram is the program an Exec line runs, past env, wrappers and
// interpreters.
func execProgram(line string) string {
	f := strings.Fields(line)
	for i := 0; i < len(f); i++ {
		t := strings.Trim(f[i], `"'`)
		switch {
		case strings.HasPrefix(t, "%"), reEnvVar.MatchString(t):
			continue // a field code, or VAR=value for env
		case strings.HasPrefix(t, "-"):
			continue // a wrapper's option
		case wrappers[filepath.Base(t)]:
			continue
		case t == "run" && i > 0 && (filepath.Base(f[i-1]) == "snap" || filepath.Base(f[i-1]) == "flatpak"):
			continue
		}
		return t
	}
	return ""
}

func build() *index {
	ix := &index{
		built:  time.Now(),
		byID:   map[string]*entry{},
		byExec: map[string]*entry{},
		byDir:  map[string]*entry{},
		found:  map[string]string{},
	}
	dirs := dataDirs()
	for _, d := range dirs {
		ix.scan(filepath.Join(d, "applications"))
	}
	for _, d := range dirs {
		ix.bases = append(ix.bases, filepath.Join(d, "icons"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		ix.bases = append([]string{filepath.Join(home, ".icons")}, ix.bases...)
	}
	ix.themes = themeChain(ix.bases)
	return ix
}

// scan reads the desktop entries of a directory, the first of an id winning
// (XDG_DATA_HOME before the system's).
func (ix *index) scan(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".desktop") {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		id := strings.ToLower(strings.TrimSuffix(strings.ReplaceAll(rel, "/", "-"), ".desktop"))
		if _, dup := ix.byID[id]; dup {
			return nil
		}
		keys, ok := readEntry(p)
		if !ok || keys["Icon"] == "" {
			return nil
		}
		e := &entry{icon: keys["Icon"]}
		ix.byID[id] = e
		// a web app installed by a browser runs the browser itself: only its
		// scope says it is the web app
		if strings.Contains(keys["Exec"], "--app-id") || strings.Contains(keys["Exec"], "--app=") {
			return nil
		}
		add := func(k string) {
			k = strings.ToLower(filepath.Base(k))
			if k != "" && k != "." && !wrappers[k] {
				if _, dup := ix.byExec[k]; !dup {
					ix.byExec[k] = e
				}
			}
		}
		add(keys["StartupWMClass"])
		for _, ex := range []string{execProgram(keys["Exec"]), keys["TryExec"]} {
			if ex == "" {
				continue
			}
			add(ex)
			if !filepath.IsAbs(ex) {
				if lp, err := exec.LookPath(ex); err == nil {
					ex = lp
				} else {
					continue
				}
			}
			// the link's target is not added by name: /snap/bin/app leads to
			// snapd, which is no application
			if real, err := filepath.EvalSymlinks(ex); err == nil {
				dir := filepath.Dir(real)
				home, _ := os.UserHomeDir()
				// an application in a directory of its own (/opt/app, ~/apps/app):
				// whatever runs from there is that application
				if !systemBins[dir] && dir != home && strings.Count(dir, "/") >= 2 &&
					!strings.HasPrefix(dir, "/usr/") && !strings.HasPrefix(dir, "/snap/") {
					if _, dup := ix.byDir[dir]; !dup {
						ix.byDir[dir] = e
					}
				}
			}
		}
		return nil
	})
}

// readEntry reads the [Desktop Entry] group of a .desktop file.
func readEntry(p string) (map[string]string, bool) {
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	keys := map[string]string{}
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			in = l == "[Desktop Entry]"
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		switch k {
		case "Icon", "Exec", "TryExec", "StartupWMClass", "Type", "Hidden":
			keys[k] = strings.TrimSpace(v)
		}
	}
	if keys["Hidden"] == "true" || (keys["Type"] != "" && keys["Type"] != "Application") {
		return nil, false
	}
	return keys, true
}

// themeChain is the user's icon theme, the themes it inherits, then hicolor.
func themeChain(bases []string) []string {
	theme := ""
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "gsettings", "get", "org.gnome.desktop.interface", "icon-theme").Output(); err == nil {
		theme = strings.Trim(strings.TrimSpace(string(out)), `'"`)
	}
	if home, err := os.UserHomeDir(); err == nil {
		if theme == "" || theme == "Adwaita" {
			// KDE keeps its own
			if v := iniValue(filepath.Join(home, ".config", "kdeglobals"), "Icons", "Theme"); v != "" {
				theme = v
			}
		}
		if theme == "" {
			theme = iniValue(filepath.Join(home, ".config", "gtk-3.0", "settings.ini"), "Settings", "gtk-icon-theme-name")
		}
	}
	var chain []string
	seen := map[string]bool{}
	var walk func(string, int)
	walk = func(t string, depth int) {
		if t == "" || seen[t] || depth > 6 {
			return
		}
		seen[t] = true
		chain = append(chain, t)
		for _, b := range bases {
			if inh := iniValue(filepath.Join(b, t, "index.theme"), "Icon Theme", "Inherits"); inh != "" {
				for _, i := range strings.Split(inh, ",") {
					walk(strings.TrimSpace(i), depth+1)
				}
				break
			}
		}
	}
	walk(theme, 0)
	walk("hicolor", 0)
	walk("Adwaita", 0)
	walk("breeze", 0)
	return chain
}

func iniValue(path, group, key string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			in = l == "["+group+"]"
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// lookup finds the file of a theme icon: an SVG first, else the largest
// bitmap, in the first theme of the chain that has one.
func (ix *index) lookup(name string) string {
	if f, ok := ix.found[name]; ok {
		return f
	}
	file := ""
	if filepath.IsAbs(name) {
		if st, err := os.Stat(name); err == nil && st.Mode().IsRegular() {
			file = name
		}
	} else {
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".png"), ".svg")
	themes:
		for _, t := range ix.themes {
			var cands []string
			for _, b := range ix.bases {
				for _, pat := range []string{"*/apps/", "apps/*/"} {
					for _, ext := range []string{".svg", ".png"} {
						m, _ := filepath.Glob(filepath.Join(b, t, pat+name+ext))
						cands = append(cands, m...)
					}
				}
			}
			// symbolic icons are monochrome glyphs, not the application's icon
			n := 0
			for _, c := range cands {
				if !strings.Contains(c, "symbolic") {
					cands[n] = c
					n++
				}
			}
			cands = cands[:n]
			if len(cands) > 0 {
				sort.SliceStable(cands, func(i, j int) bool { return rank(cands[i]) > rank(cands[j]) })
				file = cands[0]
				break themes
			}
		}
		if file == "" {
			for _, ext := range []string{".svg", ".png"} {
				if p := "/usr/share/pixmaps/" + name + ext; fileExists(p) {
					file = p
					break
				}
			}
		}
	}
	ix.found[name] = file
	return file
}

// rank orders an icon's files: scalable SVG, then bitmaps by size (from the
// directory name, 48x48 or 48), the symbolic ones last.
func rank(p string) int {
	if strings.Contains(p, "symbolic") {
		return -1
	}
	if strings.HasSuffix(p, ".svg") {
		return 10000
	}
	best := 0
	for _, part := range strings.Split(p, "/") {
		s, _, _ := strings.Cut(part, "x")
		s, _, _ = strings.Cut(s, "@")
		if n, err := strconv.Atoi(s); err == nil && n > best && n <= 512 {
			best = n
		}
	}
	return best
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// scopeID is the desktop entry id in a process's systemd scope, "" if none:
// app[-launcher]-ID-RANDOM.scope, app[-launcher]-ID@RANDOM.service,
// snap.NAME.APP-UUID.scope (Snap's entries are NAME_APP).
func scopeID(pid int) []string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return nil
	}
	return unitIDs(string(b))
}

// unitIDs is scopeID for the content of /proc/PID/cgroup.
func unitIDs(cgroup string) []string {
	var unit string
	for _, l := range strings.Split(cgroup, "\n") {
		if i := strings.LastIndex(l, "/"); i >= 0 {
			if u := l[i+1:]; strings.HasSuffix(u, ".scope") || strings.HasSuffix(u, ".service") {
				unit = u
			}
		}
	}
	unit = strings.TrimSuffix(strings.TrimSuffix(unit, ".scope"), ".service")
	unescape := func(s string) string { return strings.ReplaceAll(s, `\x2d`, "-") }
	switch {
	case strings.HasPrefix(unit, "snap."):
		f := strings.SplitN(strings.TrimPrefix(unit, "snap."), ".", 2)
		if len(f) == 2 {
			app, _, _ := strings.Cut(f[1], "-")
			return []string{f[0] + "_" + app, f[0]}
		}
	case strings.HasPrefix(unit, "app-"):
		u := strings.TrimPrefix(unit, "app-")
		if at := strings.Index(u, "@"); at >= 0 {
			u = u[:at]
		} else if dash := strings.LastIndex(u, "-"); dash >= 0 {
			u = u[:dash] // the random part of a scope
		}
		parts := strings.Split(u, "-")
		var ids []string
		// with or without a launcher before the id
		if len(parts) >= 2 {
			ids = append(ids, unescape(strings.Join(parts[1:], "-")))
		}
		ids = append(ids, unescape(u))
		return ids
	}
	return nil
}

// For returns the icon file for a process, "" when none is known.
func For(pid int, exe, comm, cmdline string) string {
	mu.Lock()
	defer mu.Unlock()
	if idx == nil || time.Since(idx.built) > rebuildAfter {
		idx = build()
	}
	var e *entry
	// the scope says which application started the process; a system
	// program it runs (a shell in an editor's terminal) is not that
	// application, unless its executable says so too
	byExe := idx.byExec[strings.ToLower(filepath.Base(exe))]
	if exe == "" || !systemBins[filepath.Dir(exe)] {
		for _, id := range scopeID(pid) {
			if e = idx.byID[strings.ToLower(id)]; e != nil {
				break
			}
		}
	} else if byExe != nil {
		e = byExe
	}
	if e == nil && exe != "" {
		for d := filepath.Dir(exe); e == nil && d != "/" && d != "."; d = filepath.Dir(d) {
			e = idx.byDir[d]
		}
	}
	if e == nil {
		argv0, _, _ := strings.Cut(cmdline, " ")
		for _, k := range []string{exe, comm, argv0} {
			k = strings.ToLower(filepath.Base(k))
			if k == "" || k == "." || wrappers[k] {
				continue
			}
			if e = idx.byExec[k]; e != nil {
				break
			}
			if e = idx.byID[k]; e != nil {
				break
			}
		}
	}
	if e == nil {
		return ""
	}
	f := idx.lookup(e.icon)
	if f != "" {
		allowed[f] = true
	}
	return f
}

// Data is an icon file handed out by For, as a data URI ("" for any other
// file, or one too big to be an icon).
func Data(file string) string {
	mu.Lock()
	ok := allowed[file]
	mu.Unlock()
	if !ok {
		return ""
	}
	st, err := os.Stat(file)
	if err != nil || st.Size() > 512<<10 {
		return ""
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	mime := "image/png"
	switch {
	case strings.HasSuffix(file, ".svg"):
		mime = "image/svg+xml"
	case strings.HasSuffix(file, ".jpg"), strings.HasSuffix(file, ".jpeg"):
		mime = "image/jpeg"
	case strings.HasSuffix(file, ".xpm"):
		return ""
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)
}
