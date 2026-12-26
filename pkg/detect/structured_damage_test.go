package detect

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// phpMaker writes made-up values as PHP's serialize() does, and keeps the
// leaves that are in them. Every text it stores starts with Qz and no key does,
// so a path with a Qz in it shows a stored value as a field's name. url is in
// many of the texts and in some keys: what a search and replace changes.
type phpMaker struct {
	r      *rand.Rand
	url    string
	quotes bool // some texts quote a piece of a serialized value
	leaves []string
}

func (m *phpMaker) keep(path []string, text string) {
	m.leaves = append(m.leaves, JoinPath(path)+" = "+text)
}

func (m *phpMaker) word() string {
	return fmt.Sprintf("Qz%c%c%c", 'a'+m.r.Intn(26), 'a'+m.r.Intn(26), 'a'+m.r.Intn(26))
}

// array writes an array with keys of every kind and values of every kind.
func (m *phpMaker) array(path []string, depth, inText int) string {
	keys := []string{"id", "name", "city", "email", "note", "css", "a", "description", "\x00*\x00secret"}
	n := 1 + m.r.Intn(5)
	var b strings.Builder
	for i := range n {
		key := keys[m.r.Intn(len(keys))]
		switch m.r.Intn(9) {
		case 0:
			fmt.Fprintf(&b, "i:%d;", i)
			b.WriteString(m.value(extend(path, "[]"), depth+1, inText))
			continue
		case 1:
			key = m.url + "/" + m.word() // a map by address
		case 2:
			key = fmt.Sprintf("nora%d@shop.gr", m.r.Intn(90)) // or by a person's
			m.keep(extend(path, keysPath), key)
		}
		b.WriteString(phpStr(key))
		b.WriteString(m.value(extend(path, normKey(key)), depth+1, inText))
	}
	return fmt.Sprintf("a:%d:{%s}", n, b.String())
}

func (m *phpMaker) value(path []string, depth, inText int) string {
	switch k := m.r.Intn(22); {
	case k == 0:
		return []string{"N;", "r:1;", "R:2;", "a:0:{}", `O:8:"stdClass":0:{}`}[m.r.Intn(5)]
	case k == 1:
		v := []string{"i:5", "i:-7", "b:1", "b:0", "d:0.5", "d:-1.0E+25", "d:INF", "d:-INF"}[m.r.Intn(8)]
		m.keep(path, v[2:])
		return v + ";"
	case k == 2:
		m.keep(path, "Suit:Hearts")
		return `E:11:"Suit:Hearts";`
	case k == 3: // an object that writes its own text
		n := len(m.leaves)
		in := "x:i:0;" + m.array(path, depth, inText) + ";m:a:0:{}"
		m.leaves = m.leaves[:n]
		m.keep(path, in)
		return fmt.Sprintf(`C:11:"ArrayObject":%d:{%s}`, len(in), in)
	case k < 7 && depth < 7:
		return m.array(path, depth, inText)
	case k == 7 && depth < 7:
		return `O:8:"stdClass"` + m.array(path, depth, inText)[1:]
	}
	return phpStr(m.text(path, depth, inText))
}

// text returns a text as apps keep them, with nothing in it made for the test
// but for the pieces that quotes asks for.
func (m *phpMaker) text(path []string, depth, inText int) string {
	s := m.word()
	switch k := m.r.Intn(18); {
	case k < 3:
		s = m.url + "/" + s
	case k == 3:
		s += ` .a:before{content:"";} .b{background:url("` + m.url + `/x.png");}`
	case k == 4 || k == 13:
		s = `a{content:"";}`
	case k == 5:
		s = ""
	case k == 6:
		s += " καλημέρα από το " + m.url + " και τα υπόλοιπα"
	case k == 7:
		s += " \U0001F600 " + m.url
	case k == 8:
		m.keep(extend(path, "url"), m.url)
		m.keep(extend(path, "name"), s)
		return `{"url":"` + m.url + `","name":"` + s + `"}`
	case k < 11 && depth < 7 && inText < 3:
		return m.array(path, depth, inText+1)
	case k < 13 && m.quotes:
		s += []string{`";s:5:"Qzabc";s:5:"Qzdef`, `";}s:5:"Qzabc";s:5:"Qzdef`, `";i:3;s:5:"Qzabc";a:1:{i:0;s:5:"Qzdef`}[m.r.Intn(3)]
	}
	m.keep(path, s)
	return s
}

// damage changes a value without its lengths, as a search and replace in a dump
// does, by up to 150 bytes more or less. So a length ends by chance at a later
// string's end, in every way it can. The letters may be doubled or lost too.
func (m *phpMaker) damage(v string) string {
	other := m.url[:len(m.url)-1-m.r.Intn(150)]
	if m.r.Intn(3) == 0 {
		other = m.url + strings.Repeat("q", 1+m.r.Intn(150))
	}
	v = strings.ReplaceAll(v, m.url, other)
	switch m.r.Intn(4) {
	case 0:
		v = eachByteAChar(v)
	case 1:
		v = strings.ReplaceAll(v, "\U0001F600", "?")
	}
	return v
}

func newPHPMaker(seed int64) *phpMaker {
	return &phpMaker{r: rand.New(rand.NewSource(seed)), url: "http://" + strings.Repeat("p", 160), quotes: seed%4 == 3}
}

func phpLeaves(v string) (out []string) {
	walkStructured(v, func(path []string, leaf string) { out = append(out, JoinPath(path)+" = "+leaf) })
	return out
}

// each byte becomes a character, as when UTF-8 kept in a latin1 column is
// handed out
func eachByteAChar(s string) string {
	r := make([]rune, len(s))
	for i := range r {
		r[i] = rune(s[i])
	}
	return string(r)
}

// TestNoValueAsAName: in damaged values, whole and cut, no stored text shows as
// a field's name. A value that nothing happened to gives what was written.
func TestNoValueAsAName(t *testing.T) {
	read := 0
	for seed := range int64(200) {
		m := newPHPMaker(seed)
		v := m.array(nil, 0, 0)
		if len(v) > 20000 {
			continue
		}
		if got := phpLeaves(v); !m.quotes && !slices.Equal(got, m.leaves) {
			t.Fatalf("an undamaged value gives other leaves:\n%s\ngot  %q\nwant %q", v, got, m.leaves)
		}
		for range 60 {
			s := m.damage(v)
			for _, s := range []string{s, s[:1+m.r.Intn(len(s))]} {
				for _, l := range phpLeaves(s) {
					read++
					if path, _, _ := strings.Cut(l, " = "); strings.Contains(strings.ToLower(path), "qz") {
						t.Fatalf("a stored value shows as a name in %q:\n%s", l, s)
					}
				}
			}
		}
	}
	t.Logf("%d leaves read", read)
}

// TestFindingsNeverHoldDamagedValues: nor does a finding show one. The url here
// was made shorter by as many bytes as end its length at the next field's name.
func TestFindingsNeverHoldDamagedValues(t *testing.T) {
	v := `a:3:{s:3:"url";s:23:"http://a.gr/";s:4:"note";s:5:"Qzabc";s:12:"nora@shop.gr";i:1;}`
	fs := Analyze(subject("customers", "profile", "longtext"), profileOf(v, v, v))
	if find(fs, model.CatFreeText, "") == nil {
		t.Errorf("the address isn't found: %+v", fs)
	}
	if raw, _ := json.Marshal(fs); strings.Contains(strings.ToLower(string(raw)), "qzabc") {
		t.Errorf("a finding holds a stored value: %s", raw)
	}
}

// TestWalkPHPDamaged: a value is read up to a string that may be more than one,
// or less.
func TestWalkPHPDamaged(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"a text with something like a start in it", `a:2:{s:4:"note";s:12:"tabs:3:"wide";s:4:"name";s:5:"Maria";}`, `note = tabs:3:"wide|name = Maria`},
		{"a length that fits a later key by chance", `a:4:{s:2:"id";i:7;s:3:"url";s:23:"http://a.gr/";s:4:"name";s:5:"Maria";s:4:"city";s:5:"Volos";}`, "id = 7"},
		{"a key's length that fits a later text by chance", `a:3:{s:2:"id";i:7;s:16:"/new";s:5:"Volos";s:3:"abc";s:5:"Maria";}`, "id = 7"},
		{"a changed key at a later text's end by chance, one with marks", `a:3:{s:2:"id";i:7;s:26:"/new";s:14:"a{content:"";}";s:3:"abc";s:5:"Maria";}`, "id = 7"},
		{"a changed key at a case's end by chance", `a:3:{s:2:"id";i:7;s:20:"/new";E:9:"Suit:Club";s:4:"name";s:5:"Maria";}`, "id = 7"},
		{"a text that quotes a piece of a value", `a:3:{s:2:"id";i:7;s:4:"note";s:15:"x";s:3:"abc";i:";s:4:"name";s:5:"Maria";}`, "id = 7"},
		{"a changed text that holds a value", `a:3:{s:2:"id";i:7;s:4:"data";s:40:"a:1:{s:4:"city";s:5:"Volos";}";s:4:"name";s:5:"Maria";}`, "id = 7"},
	} {
		if got := strings.Join(phpLeaves(c.value), "|"); got != c.want {
			t.Errorf("%s:\n%s\ngot  %s\nwant %s", c.name, c.value, got, c.want)
		}
	}
}
