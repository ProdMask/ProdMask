package detect

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// TestLabel pins which keys read as labels: every word a field word, a
// section word or a number, with at least one word. A login with a listed
// word in front isn't one; a login made only of listed words and numbers
// is, so such a login, such as user2, keeps its name: the price of telling
// labels by word lists.
func TestLabel(t *testing.T) {
	for key, want := range map[string]bool{
		// Field and section words, numbers and case splits.
		"email":             true,
		"billing":           true,
		"shipping":          true,
		"sender":            true,
		"recipient":         true,
		"from":              true,
		"to":                true,
		"home":              true,
		"work":              true,
		"contact":           true,
		"customer":          true,
		"replyTo":           true,
		"ship_to":           true,
		"billing_address_1": true,
		"shippingAddress":   true,
		"ADDRESS_2":         true,
		"BillingAddress":    true,
		"username":          true,
		// Logins made only of listed words and numbers print.
		"admin":       true,
		"user1":       true,
		"admin2":      true,
		"customer_12": true,
		"new_user":    true,
		"main_admin":  true,
		"home_office": true,
		// Logins, prefixed logins and labels the lists don't name.
		"jsmith":        false,
		"adoe":          false,
		"user_jsmith":   false,
		"admin_jsmith":  false,
		"adminJane":     false,
		"customer_adoe": false,
		"vendor_acme":   false,
		"john_work":     false,
		"left":          false,
		"store":         false,
		"rechnung":      false,
		"j.smith":       false,
		// No listed word.
		"_":   false,
		"_42": false,
		"42":  false,
		"":    false,
	} {
		if got := Label(key); got != want {
			t.Errorf("Label(%q) = %v, want %v", key, got, want)
		}
	}
}

// TestMatchShown pins how a finding's shown path matches a leaf's raw
// path: HiddenKey stands for one plain key that isn't a label, everything
// else for its equal, and the shown path is read as JoinPath writes it,
// never split on dots.
func TestMatchShown(t *testing.T) {
	for _, c := range []struct {
		shown string
		raw   []string
		want  bool
	}{
		{"users.jsmith.email", []string{"users", "jsmith", "email"}, true},
		{"users.(key hidden).email", []string{"users", "jsmith", "email"}, true},
		{"(key hidden).email", []string{"adoe", "email"}, true},
		{"users.adoe.email", []string{"users", "jsmith", "email"}, false},
		{"users.(key hidden).phone", []string{"users", "jsmith", "email"}, false},
		// HiddenKey stands for no key hidden by its shape.
		{"users.(key hidden).email", []string{"users", "*", "email"}, false},
		{"(key hidden).email", []string{"[]", "email"}, false},
		{"users.(key hidden)", []string{"users", "[]"}, false},
		{"(key hidden)", []string{"{}"}, false},
		{"(key hidden).email", []string{"um_email_as_username_*", "email"}, false},
		// Nor for a label, which keeps its name at a fired level, nor for
		// what a label holds; a prefixed login is no label.
		{"(key hidden).email", []string{"billing", "email"}, false},
		{"(key hidden).(key hidden).email", []string{"billing", "acme", "email"}, false},
		{"(key hidden).email", []string{"user2", "email"}, false},
		{"(key hidden).email", []string{"user_jsmith", "email"}, true},
		// A * matches only a *.
		{"users.*.email", []string{"users", "*", "email"}, true},
		{"users.*.email", []string{"users", "jsmith", "email"}, false},
		// Different lengths.
		{"(key hidden).email", []string{"jsmith"}, false},
		{"(key hidden)", []string{"jsmith", "email"}, false},
		{"(key hidden).email.x", []string{"jsmith", "email"}, false},
		{"", nil, true},
		{"email", nil, false},
		// A raw key holding a dot, under, beside and as a hidden key.
		{"(key hidden).j.smith", []string{"jsmith", "j.smith"}, true},
		{"(key hidden).j.smith.email", []string{"jsmith", "j.smith", "email"}, true},
		{"users.j.smith.email", []string{"users", "j.smith", "email"}, true},
		{"(key hidden).email", []string{"j.smith", "email"}, true},
		// JoinPath writes [] and {} with no dot before them.
		{"users.(key hidden)[]", []string{"users", "jsmith", "[]"}, true},
		{"users.(key hidden).[]", []string{"users", "jsmith", "[]"}, false},
		{"[].(key hidden).email", []string{"[]", "jsmith", "email"}, true},
		{"(key hidden).email[]", []string{"jsmith", "email", "[]"}, true},
		{"lockouts{}", []string{"lockouts", "{}"}, true},
	} {
		if got := MatchShown(c.shown, c.raw); got != c.want {
			t.Errorf("MatchShown(%q, %q) = %v, want %v", c.shown, c.raw, got, c.want)
		}
	}
}

// TestHiddenLevels is the rule's table: which keys of a column's JSON or
// serialized values show as HiddenKey, pooled across its rows, and which
// levels fire.
func TestHiddenLevels(t *testing.T) {
	const (
		js, ad, bo = `"jsmith@example.com"`, `"adoe@example.com"`, `"bob@example.com"`
		ph1, ph2   = `"+1 202 555 0143"`, `"+1 202 555 0187"`
	)
	pair := func(k1, k2, field, v1, v2 string) string {
		return fmt.Sprintf(`{%q: {%q: %s}, %q: {%q: %s}}`, k1, field, v1, k2, field, v2)
	}
	logins := phpArr(phpStr("jsmith"), phpArr(phpStr("email"), phpStr("jsmith@example.com")),
		phpStr("adoe"), phpArr(phpStr("email"), phpStr("adoe@example.com")))
	cut := phpArr(phpStr("jsmith"), phpArr(phpStr("email"), phpStr("jsmith@example.com")),
		phpStr("adoe"), phpArr(phpStr("email"), phpStr("adoe@example.com")),
		phpStr("bob"), phpArr(phpStr("phone"), phpStr("+1 202 555 0143"), phpStr("email"), phpStr("bob@example.com")))
	cut = cut[:strings.Index(cut, "bob@")+3] // the sampler's cut, inside bob's email
	cron := func(ts, hash, email string) string {
		return "i:" + ts + ";" + phpArr(phpStr("send_reminder"), phpArr(phpStr(hash),
			phpArr(phpStr("schedule"), "b:0;", phpStr("args"), phpArr("i:0;", phpStr(email)))))
	}
	var capped strings.Builder
	capped.WriteString(`{"settings": {`)
	for i := range maxPaths {
		if i > 0 {
			capped.WriteString(", ")
		}
		fmt.Fprintf(&capped, `"k%c%c%c": "x"`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
	}
	capped.WriteString(`}, "users": ` + pair("jsmith", "adoe", "email", js, ad) + `}`)

	for _, c := range []struct {
		name   string
		rows   []string
		shown  []string
		levels []string
	}{
		{"logins in JSON", []string{pair("jsmith", "adoe", "email", js, ad)},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"logins in a PHP array", []string{logins},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"logins in PHP objects", []string{phpObj(phpStr("jsmith"), phpObj(phpStr("email"), phpStr("jsmith@example.com")),
			phpStr("adoe"), phpObj(phpStr("email"), phpStr("adoe@example.com")))},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"JSON inside PHP", []string{phpArr(phpStr("jsmith"), phpStr(`{"email": `+js+`}`), phpStr("adoe"), phpStr(`{"email": `+ad+`}`))},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},

		// K at its edge.
		{"one record", []string{`{"jsmith": {"email": ` + js + `}}`},
			[]string{"jsmith.email"}, nil},
		{"a login beside one with an apostrophe", []string{pair("jsmith", "sean.o'brien", "email", js, ad)},
			[]string{"(key hidden).email", "*.email"}, []string{lv("", 1)}},
		{"a login beside records keyed by email", []string{`{"jsmith": {"city": "Patras", "email": ` + js + `}, "adoe@example.com": {"email": ` + ad + `}}`},
			[]string{"(key hidden).city", "(key hidden).email", "*.email", "{}"}, []string{lv("", 1)}},
		{"a label beside a record keyed by email", []string{pair("billing", "adoe@example.com", "email", js, ad)},
			[]string{"*.email", "billing.email", "{}"}, []string{lv("", 0, "billing")}},
		{"a login beside a templated key", []string{pair("jsmith", "user_10234", "email", js, ad)},
			[]string{"(key hidden).email", "user_*.email"}, []string{lv("", 1)}},
		{"a login beside a name with a space", []string{pair("jsmith", "Ana Doe", "email", js, ad)},
			[]string{"(key hidden).email", "*.email"}, []string{lv("", 1)}},
		{"a login beside a hash", []string{pair("jsmith", "9f86d081884c7d65", "email", js, ad)},
			[]string{"(key hidden).email", "*.email"}, []string{lv("", 1)}},
		{"a section beside numbered orders: hidden by mistake", []string{`{"summary": {"email": ` + js + `}, "order_100234": {"email": ` + ad + `}, "order_100235": {"email": ` + bo + `}}`},
			[]string{"(key hidden).email", "order_*.email"}, []string{lv("", 1)}},
		{"a login and an email key, one per row", []string{`{"jsmith": {"email": ` + js + `}}`, `{"adoe@example.com": {"email": ` + ad + `}}`},
			[]string{"(key hidden).email", "*.email", "{}"}, []string{lv("", 1)}},
		{"two templated families: nothing to hide", []string{pair("user_10234", "form_20345", "email", js, ad)},
			[]string{"form_*.email", "user_*.email"}, nil},
		{"a login beside a numbered record: numbers don't count", []string{pair("jsmith", "0", "email", js, ad)},
			[]string{"[].email", "jsmith.email"}, nil},
		{"three records", []string{`{"jsmith": {"email": ` + js + `}, "adoe": {"email": ` + ad + `}, "bob": {"email": ` + bo + `}}`},
			[]string{"(key hidden).email"}, []string{lv("", 3)}},

		// What a level pools.
		{"an optional field", []string{`{"jsmith": {"email": ` + js + `, "phone": ` + ph1 + `}, "adoe": {"email": ` + ad + `}}`},
			[]string{"(key hidden).email", "(key hidden).phone"}, []string{lv("", 2)}},
		{"a record cut with one finding read", []string{cut},
			[]string{"(key hidden).email", "(key hidden).phone"}, []string{lv("", 3)}},
		{"one login per row", []string{`{"jsmith": {"email": ` + js + `}}`, `{"adoe": {"email": ` + ad + `}}`},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"user, device and record: both levels", []string{`{"jsmith": {"iphone": {"email": ` + js + `}}, "adoe": {"laptop": {"email": ` + ad + `}}}`},
			[]string{"(key hidden).(key hidden).email"}, []string{lv("", 2), lv("(key hidden)", 2)}},
		{"a section inside each record", []string{`{"jsmith": {"contact": {"email": ` + js + `}}, "adoe": {"contact": {"email": ` + ad + `}}}`},
			[]string{"(key hidden).contact.email"}, []string{lv("", 2)}},
		{"past the path cap", []string{capped.String()},
			[]string{"users.(key hidden).email"}, []string{lv("users", 2)}},

		// Scalars beside records: one that holds a finding hides with them,
		// unless it is a label.
		{"a scalar with a finding hides", []string{`{"jsmith": ` + js + `, "adoe": {"email": ` + ad + `}, "bob": {"email": ` + bo + `}}`},
			[]string{"(key hidden)", "(key hidden).email"}, []string{lv("", 3)}},
		{"a scalar without one", []string{`{"count": "3", "adoe": {"email": ` + ad + `}, "bob": {"email": ` + bo + `}}`},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"a scalar label keeps its name", []string{`{"from": "shop@example.com", "jsmith": {"email": ` + js + `}, "adoe": {"email": ` + ad + `}}`},
			[]string{"(key hidden).email", "from"}, []string{lv("", 2, "from")}},

		// No level.
		{"findings at different fields", []string{`{"jsmith": {"email": ` + js + `}, "adoe": {"phone": ` + ph1 + `}}`},
			[]string{"adoe.phone", "jsmith.email"}, nil},
		{"settings sharing a field that holds nothing", []string{`{"stripe": {"enabled": "yes", "account_email": "shop@example.com"}, "paypal": {"enabled": "yes", "mode": "live"}}`},
			[]string{"stripe.account_email"}, nil},
		{"WP-Cron's shape", []string{phpArr(cron("1700000000", "9f86d081884c7d659a2feaa0c55ad015", "jsmith@example.com"),
			cron("1700003600", "2c26b46b68ffc68ff99b453c1d304134", "adoe@example.com"), phpStr("version"), "i:2;")},
			[]string{"[].send_reminder.*.args[]"}, nil},
		{"a map of scalars", []string{`{"jsmith": ` + js + `, "adoe": ` + ad + `}`},
			[]string{"adoe", "jsmith"}, nil},
		{"a login mapped to a list", []string{`{"jsmith": [` + js + `], "adoe": [` + ad + `]}`},
			[]string{"adoe[]", "jsmith[]"}, nil},
		// A key's own name is never its field, so the scalar email is no
		// candidate and nothing fires.
		{"a scalar email beside contact.email", []string{`{"email": "shop@example.com", "contact": {"email": ` + js + `}}`},
			[]string{"contact.email", "email"}, nil},

		// Labels count toward K and keep their names.
		{"sender and recipient", []string{pair("sender", "recipient", "phone", ph1, ph2)},
			[]string{"recipient.phone", "sender.phone"}, []string{lv("", 0, "recipient", "sender")}},
		{"from and to", []string{pair("from", "to", "phone", ph1, ph2)},
			[]string{"from.phone", "to.phone"}, []string{lv("", 0, "from", "to")}},
		{"billing and shipping", []string{pair("billing", "shipping", "phone", ph1, ph2)},
			[]string{"billing.phone", "shipping.phone"}, []string{lv("", 0, "billing", "shipping")}},
		{"labels with numbers and case", []string{pair("billing_address_1", "shippingAddress", "phone", ph1, ph2)},
			[]string{"billing_address_1.phone", "shippingAddress.phone"}, []string{lv("", 0, "billing_address_1", "shippingAddress")}},
		{"an unlisted label beside a listed one", []string{pair("store", "billing", "phone", ph1, ph2)},
			[]string{"(key hidden).phone", "billing.phone"}, []string{lv("", 1, "billing")}},
		{"a pair outside the lists", []string{pair("left", "right", "phone", ph1, ph2)},
			[]string{"(key hidden).phone"}, []string{lv("", 2)}},
		{"prefixed logins", []string{pair("user_jsmith", "user_adoe", "email", js, ad)},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"vendor slugs", []string{pair("vendor_acme", "vendor_bobs", "email", `"sales@example.com"`, `"info@example.com"`)},
			[]string{"(key hidden).email"}, []string{lv("", 2)}},
		{"admin beside two logins", []string{`{"admin": {"email": "shop@example.com"}, "jsmith": {"email": ` + js + `}, "adoe": {"email": ` + ad + `}}`},
			[]string{"(key hidden).email", "admin.email"}, []string{lv("", 2, "admin")}},
		{"admin beside one login", []string{pair("admin", "jsmith", "email", `"shop@example.com"`, js)},
			[]string{"(key hidden).email", "admin.email"}, []string{lv("", 1, "admin")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			shown, levels := hideRows(c.rows...)
			if !slices.Equal(shown, c.shown) {
				t.Errorf("shown paths = %q, want %q", shown, c.shown)
			}
			var got []string
			for _, l := range levels {
				got = append(got, lv(l.Prefix, l.Hidden, l.Kept...))
			}
			if !slices.Equal(got, c.levels) {
				t.Errorf("levels = %q, want %q", got, c.levels)
			}
		})
	}
}

// TestHiddenPathsInFindings checks what Analyze reports for a column whose
// keys read as records about people: each finding at its shown path, one
// per shown path and kind of data, the strongest of them whole with a
// reason that counts its keys, the cap of 25 after the merge, and no word
// of a hidden key in any reason.
func TestHiddenPathsInFindings(t *testing.T) {
	sub := Subject{Table: "settings", Column: "value", Name: "value", DataType: "longtext", Sampled: true}
	var logins, labels strings.Builder
	for i := range 30 {
		fmt.Fprintf(&logins, `"a%c%c": {"email": "a%c%c@mail.fixture.gr"}, `, 'a'+i/26, 'a'+i%26, 'a'+i/26, 'a'+i%26)
	}
	for i := 1; i <= 24; i++ {
		fmt.Fprintf(&labels, `, "email_%d": "e%d@mail.fixture.gr"`, i, i)
	}
	for _, c := range []struct {
		name  string
		row   string
		hint  *Hint
		want  []string                                // path, category, severity and the reasons the merge adds or rewrites
		check func(t *testing.T, got []model.Finding) // in place of want
	}{
		{name: "the strongest kept whole", row: `{"jsmith": {"email": "jsmith@mail.fixture.gr"}, "adoe": {"email": "adoe@example.com"}}`,
			want: []string{"(key hidden).email email high +found under 2 keys that read as records about people"}},
		{name: "one per kind of data", row: `{"jsmith": {"email": "jsmith@mail.fixture.gr", "phone": "+1 202 555 0143"}, ` +
			`"adoe": {"email": "adoe@mail.fixture.gr", "phone": "+1 202 555 0187"}}`,
			want: []string{"(key hidden).email email high +found under 2 keys that read as records about people",
				"(key hidden).phone phone high +found under 2 keys that read as records about people"}},
		{name: "two kinds at one shown path", row: `{"jsmith": {"contact": "jsmith@mail.fixture.gr"}, "adoe": {"contact": "GB82WEST12345698765432"}, ` +
			`"bob": {"contact": "bob@mail.fixture.gr"}}`,
			want: []string{"(key hidden).contact bank_account high +found under a key that reads as a record about a person",
				"(key hidden).contact email high +found under 2 keys that read as records about people"}},
		{name: "a hidden key's words out of the reasons", row: `{"jsmith": {"phone": "+1 202 555 0143"}, "adoe": {"phone": "+1 202 555 0187"}, ` +
			`"phone_bob": "+1 202 555 0111"}`,
			want: []string{"(key hidden) phone high +the key's name matches a naming rule +found under a key that reads as a record about a person",
				"(key hidden).phone phone high +found under 2 keys that read as records about people"}},
		{name: "two levels counted at the outer", row: `{"jsmith": {"iphone": {"email": "jsmith@mail.fixture.gr"}, ` +
			`"laptop": {"email": "js@mail.fixture.gr"}}, "adoe": {"laptop": {"email": "adoe@mail.fixture.gr"}}}`,
			want: []string{"(key hidden).(key hidden).email email high +found under 2 keys that read as records about people"}},
		{name: "the cap after the merge", row: `{` + logins.String() + `"x": "y"` + labels.String() + `}`,
			check: func(t *testing.T, got []model.Finding) {
				var paths []string
				for _, f := range got {
					paths = append(paths, f.Path)
				}
				if len(got) != maxPathFindings || !slices.Contains(paths, "(key hidden).email") || !slices.Contains(paths, "email_24") {
					t.Errorf("paths = %q, want (key hidden).email and the 24 labels", paths)
				}
			}},
		{name: "the whole-key collapse", row: `{"jsmith": {"email": "jsmith@mail.fixture.gr"}, "adoe": {"email": "adoe@example.com"}}`,
			hint: &Hint{Delete: true, Source: "preset:test"},
			check: func(t *testing.T, got []model.Finding) {
				if len(got) != 1 || got[0].Path != "" || got[0].Mask != "delete" || len(got[0].Reasons) == 0 ||
					!strings.HasPrefix(got[0].Reasons[0], "(key hidden).email: ") {
					t.Errorf("findings = %+v, want one to delete, its reasons under (key hidden).email", got)
				}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProfile()
			p.Add(c.row)
			s := sub
			s.Hint = c.hint
			got := Analyze(s, p)
			raw := pathFindings(model.Finding{Table: sub.Table, Column: sub.Column}, nil, Tokens(sub.Name), p)
			for _, f := range got {
				for _, r := range f.Reasons {
					for _, w := range []string{"jsmith", "adoe", "bob", "aab"} {
						if strings.Contains(r, w) {
							t.Errorf("%s: a reason holds %q: %q", f.Path, w, r)
						}
					}
				}
			}
			if c.check != nil {
				c.check(t, got)
				return
			}
			var lines []string
			for _, f := range got {
				lines = append(lines, shownLine(t, f, raw, p))
			}
			slices.Sort(lines)
			if !slices.Equal(lines, c.want) {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(c.want, "\n"))
			}
			// Every kind of data a raw path holds is still reported at its
			// shown path.
			for _, r := range raw {
				if !slices.ContainsFunc(got, func(f model.Finding) bool {
					return f.Category == r.Category && MatchShown(f.Path, p.pathKeys[r.Path])
				}) {
					t.Errorf("%s's %s finding has no finding at its shown path", r.Path, r.Category)
				}
			}
		})
	}
}

// shownLine checks that a finding is one of the raw paths' findings, whole
// but for its path and the reasons the merge adds or rewrites, and the
// strongest of those at its shown path; it returns the finding's path,
// kind, severity and those reasons.
func shownLine(t *testing.T, f model.Finding, raw []model.Finding, p *Profile) string {
	t.Helper()
	var best *model.Finding
	for i, r := range raw {
		if r.Category == f.Category && MatchShown(f.Path, p.pathKeys[r.Path]) && (best == nil || better(r, *best) ||
			!better(*best, r) && r.Matched > best.Matched) {
			best = &raw[i]
		}
	}
	if best == nil {
		t.Errorf("%s: no raw path's %s finding", f.Path, f.Category)
		return f.Path
	}
	line := fmt.Sprintf("%s %s %s", f.Path, f.Category, f.Severity)
	var kept []string
	for _, r := range f.Reasons {
		if slices.Contains(best.Reasons, r) {
			kept = append(kept, r)
		} else {
			line += " +" + r
		}
	}
	w, g := *best, f
	w.Path, w.Reasons, g.Reasons = "", nil, nil
	g.Path = ""
	if fmt.Sprint(w) != fmt.Sprint(g) {
		t.Errorf("%s: kept %+v, want the strongest raw finding %+v", f.Path, g, w)
	}
	for _, r := range best.Reasons {
		if !slices.Contains(kept, r) && !strings.HasPrefix(r, "name contains ") {
			t.Errorf("%s: lost the reason %q", f.Path, r)
		}
	}
	return line
}

// TestWalkStaysRaw checks that Walk and Flatten give the raw paths of a
// value whose keys read as records about people: only what the scan shows
// hides, so the presets and the copy keep reading real names.
func TestWalkStaysRaw(t *testing.T) {
	want := []string{"adoe.email", "jsmith.email"}
	for _, v := range []string{
		`{"jsmith": {"email": "jsmith@mail.fixture.gr"}, "adoe": {"email": "adoe@mail.fixture.gr"}}`,
		phpArr(phpStr("jsmith"), phpArr(phpStr("email"), phpStr("jsmith@mail.fixture.gr")),
			phpStr("adoe"), phpArr(phpStr("email"), phpStr("adoe@mail.fixture.gr"))),
	} {
		var walked []string
		Walk(v, func(path []string, _ string) { walked = append(walked, JoinPath(path)) })
		slices.Sort(walked)
		if !slices.Equal(walked, want) {
			t.Errorf("Walk gave %q, want %q", walked, want)
		}
		var flat []string
		for k := range Flatten(v) {
			flat = append(flat, k)
		}
		slices.Sort(flat)
		if !slices.Equal(flat, want) {
			t.Errorf("Flatten gave %q, want %q", flat, want)
		}
	}
}

// hideRows builds a column's profile from rows, as the scan samples them,
// and returns the shown paths of its findings, sorted and unique, with the
// levels that fired.
func hideRows(rows ...string) ([]string, []HiddenLevel) {
	p := NewProfile()
	for _, r := range rows {
		p.Add(r)
	}
	found := map[string]bool{}
	for _, f := range pathFindings(model.Finding{Table: "settings", Column: "value"}, nil, nil, p) {
		found[f.Path] = true
	}
	shown, levels := HiddenPaths(p, found)
	var out []string
	for _, s := range shown {
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out), levels
}

// lv writes a fired level for comparison.
func lv(prefix string, hidden int, kept ...string) string {
	return fmt.Sprintf("%q hid %d kept %q", prefix, hidden, kept)
}

// phpArr and phpObj write PHP-serialized arrays and objects, from keys and
// values already serialized, as phpStr writes strings.
func phpArr(kv ...string) string {
	return "a:" + strconv.Itoa(len(kv)/2) + ":{" + strings.Join(kv, "") + "}"
}

func phpObj(kv ...string) string {
	return `O:8:"stdClass":` + strconv.Itoa(len(kv)/2) + ":{" + strings.Join(kv, "") + "}"
}
