package detect

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// A key inside a JSON or serialized value shows in a path as it is stored,
// unless its shape says it may be data (normKey). This file adds the other
// case: keys that read as records about people by their siblings, such as
// a map keyed by logins, {"jsmith": {"email": …}, "adoe": {"email": …}}.
// Their findings show them as HiddenKey, (key hidden).email, and nothing
// that prints a finding names them.
//
// Only what the scan shows changes. Walk and Flatten give raw paths and
// never hide, so the presets and the copy keep reading real names.

// hideK is how many keys must each hold a finding at the same field for
// their level to read as records about people.
const hideK = 2

// sectionWords name the parts of a record, such as a sender and a
// recipient, or a home and a work address. With the field words they make
// a key a label.
var sectionWords = words("ship delivery invoice payment sender recipient from to cc bcc reply home work " +
	"office business personal primary secondary main default old new before after previous current " +
	"original desktop mobile tablet owner contact customer admin buyer seller vendor pickup dropoff " +
	"source target origin destination")

// Label reports whether a key reads as a label rather than a login: every
// word of it is a field word, a section word or a number, and at least one
// is a word, as in billing_address_1, replyTo or ship_to. A label counts
// toward a level of records but keeps its name there. So a login made only
// of such words, such as admin, user2 or new_user, still shows.
func Label(key string) bool {
	listed := false
	for _, t := range Tokens(key) {
		switch {
		case fieldWords[t] || sectionWords[t]:
			listed = true
		case !isDigits(t):
			return false
		}
	}
	return listed
}

// HiddenLevel is a level of a column's paths at which hideK or more keys
// each hold a finding at the same field.
type HiddenLevel struct {
	Prefix string   // the shown path above the level's keys; "" at the top
	Hidden int      // the keys that show as HiddenKey
	Kept   []string // the labels that keep their names, sorted
}

// HiddenPaths decides which keys of a column's JSON or serialized values
// read as records about people. p is the column's profile, pooled across
// its sampled rows, and found holds the names of its paths that hold a
// finding above low confidence. It returns the shown path of each found
// path, by name, and the levels that fired.
//
// From the top, a level is a shown path with every raw path that shows as
// it. Its candidates are the keys below it that hold a finding strictly
// below themselves, and a candidate's fields are the last named parts of
// those findings' paths. A key shaped like data, shown as * or as a template
// such as user_*, is one too: it hides itself already, and tells that its
// neighbours name people. A key that is a number isn't, since a list's
// elements read the same. When hideK candidates share a field, every
// plain-named key below the level that isn't a Label shows as HiddenKey,
// whether a candidate, whatever its fields, or a key that holds a finding
// itself. The levels below pool across every key that shows the same.
func HiddenPaths(p *Profile, found map[string]bool) (map[string]string, []HiddenLevel) {
	var names []string
	var paths [][]string
	for name, ok := range found {
		if keys, in := p.pathKeys[name]; ok && in {
			names = append(names, name)
			paths = append(paths, keys)
		}
	}
	shown, levels := hiddenPaths(paths)
	out := make(map[string]string, len(names))
	for i, name := range names {
		out[name] = name
		if shown != nil && shown[i] != nil {
			out[name] = shown[i].path
		}
	}
	return out, levels
}

// shownPath is a path as the findings show it, shared by the raw paths
// that show the same.
type shownPath struct {
	parts []string
	path  string // JoinPath(parts)
}

// hiddenPaths applies the rule to raw paths, each holding a finding. A path
// may repeat. It returns the shown path of each raw path that shows a
// HiddenKey, nil for the others, or nil for all when no key hides.
func hiddenPaths(paths [][]string) ([]*shownPath, []HiddenLevel) {
	h := &hider{paths: paths, shown: make([]*shownPath, len(paths))}
	top := make([]int, 0, len(paths))
	for i, path := range paths {
		if len(path) > 0 {
			top = append(top, i)
		}
	}
	h.level(nil, false, top, 0)
	if !h.hid {
		return nil, h.levels
	}
	return h.shown, h.levels
}

// showHidden gives each path finding its shown path. Where keys hide, it
// keeps one finding per shown path and kind of data, the strongest of them
// whole, and says how many keys it stands for at the outermost level that
// hides them, since its counts are one raw path's. A reason in the words of
// a hidden key, which a name match on the key itself writes, is reworded as
// for a hidden meta key.
func showHidden(fs []model.Finding, p *Profile) []model.Finding {
	paths := make([][]string, len(fs))
	for i, f := range fs {
		paths[i] = p.pathKeys[f.Path]
	}
	shown, _ := hiddenPaths(paths)
	if shown == nil {
		return fs
	}
	type group struct {
		path string
		cat  model.Category
	}
	type merged struct {
		f    model.Finding
		sp   *shownPath
		keys map[string]bool // the raw keys at the outermost hidden level
	}
	var out []model.Finding
	groups := map[group]*merged{}
	var order []*merged
	for i, f := range fs {
		sp := shown[i]
		if sp == nil {
			out = append(out, f)
			continue
		}
		k := group{sp.path, f.Category}
		g := groups[k]
		switch {
		case g == nil:
			g = &merged{f: f, sp: sp, keys: map[string]bool{}}
			groups[k] = g
			order = append(order, g)
		case stronger(f, g.f):
			g.f, g.sp = f, sp
		}
		// A shown path has a part for each raw one, so a raw path's key at
		// the first HiddenKey is its record at that level.
		g.keys[paths[i][slices.Index(sp.parts, HiddenKey)]] = true
	}
	for _, g := range order {
		f, parts := g.f, g.sp.parts
		f.Path = g.sp.path
		f.Reasons = slices.Clone(f.Reasons)
		if j := lastName(parts); j >= 0 && parts[j] == HiddenKey {
			for i, r := range f.Reasons {
				if strings.HasPrefix(r, "name contains ") {
					f.Reasons[i] = "the key's name matches a naming rule"
				}
			}
		}
		reason := fmt.Sprintf("found under %d keys that read as records about people", len(g.keys))
		if len(g.keys) == 1 {
			reason = "found under a key that reads as a record about a person"
		}
		f.Reasons = append(f.Reasons, reason)
		out = append(out, f)
	}
	return out
}

// stronger reports whether finding a should stand for its merged paths
// over b: the more severe, then the surer, then the one matching more
// values, then the first raw path in sorted order.
func stronger(a, b model.Finding) bool {
	switch {
	case better(a, b):
		return true
	case better(b, a):
		return false
	case a.Matched != b.Matched:
		return a.Matched > b.Matched
	}
	return a.Path < b.Path
}

type hider struct {
	paths  [][]string
	shown  []*shownPath
	hid    bool // some key hides
	levels []HiddenLevel
}

// child is one key below a level, across the level's raw paths.
type child struct {
	key   string
	hide  bool  // the key shows as HiddenKey
	ends  []int // the paths that end at it
	below []int // the paths that go on below it
}

// level decides the keys at depth d of the paths in members, which all
// show as prefix above d, then the levels below. underHidden says whether
// prefix holds a HiddenKey. It sorts members.
func (h *hider) level(prefix []string, underHidden bool, members []int, d int) {
	// Sorted by their key at d, each key's paths make a run, those ending
	// at it first.
	slices.SortFunc(members, func(a, b int) int {
		pa, pb := h.paths[a], h.paths[b]
		return cmp.Or(strings.Compare(pa[d], pb[d]), cmp.Compare(len(pa), len(pb)))
	})
	var kids []child
	for rest := members; len(rest) > 0; {
		key := h.paths[rest[0]][d]
		n, e := 1, 0
		for n < len(rest) && h.paths[rest[n]][d] == key {
			n++
		}
		for e < n && len(h.paths[rest[e]]) == d+1 {
			e++
		}
		kids = append(kids, child{key: key, ends: rest[:e:e], below: rest[e:n:n]})
		rest = rest[n:]
	}

	// A candidate is a key but a number's holding a finding strictly below
	// it, and its fields are the last named parts of those findings' paths.
	// The level fires when hideK candidates hold one field.
	type holders struct{ n, last int } // the candidates holding a field, and the last counted
	byField := map[string]*holders{}
	fires := false
count:
	for ci, c := range kids {
		if c.key == "[]" || c.key == keysPath {
			continue
		}
		for _, i := range c.below {
			path := h.paths[i]
			j := lastName(path[d+1:])
			if j < 0 {
				continue
			}
			hs := byField[path[d+1+j]]
			if hs == nil {
				hs = &holders{last: -1}
				byField[path[d+1+j]] = hs
			}
			if hs.last != ci {
				hs.n, hs.last = hs.n+1, ci
				if hs.n >= hideK {
					fires = true
					break count
				}
			}
		}
	}

	if fires {
		lv := HiddenLevel{Prefix: JoinPath(prefix)}
		for ci := range kids {
			c := &kids[ci]
			switch {
			case !plainKey(c.key):
			case Label(c.key):
				lv.Kept = append(lv.Kept, c.key)
			default:
				c.hide = true
				lv.Hidden++
			}
		}
		if lv.Hidden > 0 || len(lv.Kept) > 0 {
			h.levels = append(h.levels, lv)
		}
	}

	// A path ending here gets its shown path, one for every path that shows
	// the same, if a key on it hides. The paths below the hidden keys pool,
	// and those below each other key go on alone.
	type next struct {
		shown   string
		members []int
	}
	var hiddenEnd *shownPath
	var below []next
	pool := -1
	for _, c := range kids {
		shown := c.key
		if c.hide {
			shown = HiddenKey
		}
		if len(c.ends) > 0 && (underHidden || c.hide) {
			sp := hiddenEnd
			if sp == nil || !c.hide {
				parts := slices.Concat(prefix, []string{shown})
				sp = &shownPath{parts: parts, path: JoinPath(parts)}
			}
			if c.hide {
				hiddenEnd = sp
			}
			for _, i := range c.ends {
				h.shown[i] = sp
			}
			h.hid = true
		}
		switch {
		case len(c.below) == 0:
		case !c.hide:
			below = append(below, next{shown, c.below})
		case pool < 0:
			pool = len(below)
			below = append(below, next{shown, c.below})
		default:
			// c.below's capacity ends with it, so this copies.
			below[pool].members = append(below[pool].members, c.below...)
		}
	}
	for _, n := range below {
		h.level(slices.Concat(prefix, []string{n.shown}), underHidden || n.shown == HiddenKey, n.members, d+1)
	}
}

// plainKey reports whether a path part is a key as stored: not "*", "[]"
// or "{}", and holding no * as a template does.
func plainKey(part string) bool {
	return part != "[]" && part != keysPath && !strings.Contains(part, "*")
}

// HiddenPrefixes returns the levels where a shown path hides keys: the
// shown path before each HiddenKey part, "" for one at the top. A raw key
// never holds a parenthesis (normKey), so every HiddenKey in a shown path is
// such a part.
func HiddenPrefixes(shown string) []string {
	var out []string
	for from := 0; ; {
		i := strings.Index(shown[from:], HiddenKey)
		if i < 0 {
			return out
		}
		at := from + i
		out = append(out, strings.TrimSuffix(shown[:at], "."))
		from = at + len(HiddenKey)
	}
}

// HiddenInRows reports whether a key shows as a token in a row where its
// level hides keys, by the segment it adds to paths (Leaf.Segment): every
// key but one whose segment is "[]", a PHP integer key or a key of digits
// only, and a label, which keeps its name as in the findings. A key whose
// segment is "*" or a template is no label, and a row would print it whole,
// so it gets a token too.
func HiddenInRows(segment string) bool {
	return segment != "[]" && !(plainKey(segment) && Label(segment))
}

// MatchShown reports whether a shown path, as a finding holds it, stands
// for a raw path, in parts as Walk gives them. HiddenKey stands for any one
// plain raw key that isn't a Label, as the keys a fired level hides: a
// label keeps its name there, so its findings name it, and nothing under it
// is matched through HiddenKey. Any other part matches only its equal. The
// shown path is read part by part, as JoinPath writes it, never split on
// dots, since a raw key may hold one.
func MatchShown(shown string, raw []string) bool {
	rest := shown
	for i, part := range raw {
		if i > 0 && part != "[]" && part != keysPath {
			if !strings.HasPrefix(rest, ".") {
				return false
			}
			rest = rest[1:]
		}
		switch {
		case plainKey(part) && !Label(part) && strings.HasPrefix(rest, HiddenKey):
			rest = rest[len(HiddenKey):]
		case strings.HasPrefix(rest, part):
			rest = rest[len(part):]
		default:
			return false
		}
	}
	return rest == ""
}
