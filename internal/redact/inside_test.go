package redact

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// one shows one value of docs.doc, a column no name rule flags, with the
// findings a scan made at paths inside it.
func one(copy bool, value string, found ...model.Finding) (string, Shown) {
	h := newHarness(copy, found, table("docs", "id int", "doc longtext"))
	out := h.run("SELECT d.doc FROM docs d", []string{"d.doc LONGTEXT"}, []Value{text(value)})
	s, _ := out.Rows[0][0].(string)
	return s, out
}

// at is a finding on a path inside docs.doc.
func at(path string, cat model.Category) model.Finding {
	return model.Finding{Table: "docs", Column: "doc", Path: path, Category: cat, Severity: model.SeverityHigh,
		Confidence: model.ConfidenceHigh, Matched: 2}
}

// holds checks a value as it shows: what must not show in it, and what must.
func holds(t *testing.T, what, shown string, gone, kept []string) {
	t.Helper()
	for _, s := range gone {
		if strings.Contains(shown, s) {
			t.Errorf("%s: %q shows in %s", what, s, shown)
		}
	}
	for _, s := range kept {
		if !strings.Contains(shown, s) {
			t.Errorf("%s: %q doesn't show in %s", what, s, shown)
		}
	}
}

// php writes a PHP-serialized array of texts, integers and arrays.
func php(pairs ...any) string {
	var b strings.Builder
	str := func(s string) { fmt.Fprintf(&b, `s:%d:"%s";`, len(s), s) }
	fmt.Fprintf(&b, "a:%d:{", len(pairs)/2)
	for i, v := range pairs {
		switch v := v.(type) {
		case int:
			fmt.Fprintf(&b, "i:%d;", v)
		case string:
			if i%2 == 1 && strings.HasPrefix(v, "a:") {
				b.WriteString(v)
				continue
			}
			str(v)
		}
	}
	return b.String() + "}"
}

// TestSettingWithManyPaths: a key/value setting whose value has more than one
// flagged path keeps none of them, whichever finding is the strongest, and
// wherever the findings come from.
func TestSettingWithManyPaths(t *testing.T) {
	const one, two, name = "made-up-entry-one", "Winter-2031", "Ada Lovelace"
	found := func(key, path string, cat model.Category, sev model.Severity) model.Finding {
		return model.Finding{Table: "app_meta", Column: "meta_value", MetaKey: key, Path: path, Category: cat, Severity: sev,
			Confidence: model.ConfidenceHigh, Matched: 2}
	}
	for _, v := range []struct{ form, value string }{
		{"JSON", `{"relay":{"entry":"` + one + `","host":"mail.fixture"},"smtp":{"pass":"` + two + `"},"customer":{"name":"` + name + `"},"theme":"dark"}`},
		{"PHP", php("relay", php("entry", one, "host", "mail.fixture"), "smtp", php("pass", two), "customer", php("name", name), "theme", "dark")},
	} {
		for _, key := range []string{"mail_setup", "mail_*"} {
			h := newHarness(false, []model.Finding{
				found(key, "smtp.pass", model.CatSecret, model.SeverityHigh),
				found(key, "relay.entry", model.CatSecret, model.SeverityCritical),
				found(key, "customer.name", model.CatPersonName, model.SeverityMedium),
			}, table("app_meta", "meta_id int", "meta_key varchar", "meta_value longtext"))
			out := h.run("SELECT m.meta_key, m.meta_value FROM app_meta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
				[]Value{text("mail_setup"), text(v.value)})
			s, _ := out.Rows[0][1].(string)
			holds(t, v.form+", found under "+key, s, []string{one, two, name}, []string{"mail.fixture", "dark"})
		}
	}
}

// TestWholeSettings: a finding on a whole setting replaces it, also when one
// on a path inside it is worse.
func TestWholeSettings(t *testing.T) {
	f := model.Finding{Table: "app_meta", Column: "meta_value", MetaKey: "device_logins", Category: model.CatSecret,
		Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2}
	inside := f
	inside.Path, inside.Category, inside.Severity = "last_ip", model.CatIPAddress, model.SeverityCritical
	h := newHarness(false, []model.Finding{inside, f}, table("app_meta", "meta_id int", "meta_key varchar", "meta_value longtext"))
	out := h.run("SELECT m.meta_key, m.meta_value FROM app_meta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
		[]Value{text("device_logins"), text(`{"last_ip":"none yet","entry":"Winter-2031"}`)})
	if kindOf(out.Rows[0][1]) != "secret" {
		t.Errorf("a setting flagged whole shows as %v", out.Rows[0][1])
	}
}

// TestKeyNames: a key name that holds data shows a token in the data's place,
// however the statement reads the key column, and any other key name shows as
// stored.
func TestKeyNames(t *testing.T) {
	const login = "adamadeupfixture-mailgr"
	usermeta := func() *model.Table {
		return table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext")
	}
	for _, c := range []struct{ sql, label string }{
		{"SELECT meta_key, COUNT(*) FROM wp_usermeta GROUP BY meta_key", "wp_usermeta.meta_key"},
		{"SELECT DISTINCT m.meta_key FROM wp_usermeta m", "m.meta_key"},
		{"SELECT MAX(meta_key) FROM wp_usermeta", "MAX(meta_key)"},
		{"WITH k AS (SELECT meta_key FROM wp_usermeta) SELECT meta_key FROM k", "k.meta_key"},
		{"SELECT meta_key FROM wp_usermeta UNION SELECT meta_key FROM wp_usermeta", "meta_key"},
	} {
		h := newHarness(false, nil, usermeta())
		out := h.run(c.sql, []string{c.label + " VARCHAR"}, []Value{text("um_email_as_username_" + login)}, []Value{text("wp_capabilities")},
			[]Value{text("billing_first_name")}, []Value{text("closedpostboxes_page")})
		if out.Withheld > 0 { // the statement can't show where it comes from
			t.Errorf("%s: withheld: %v", c.sql, out.Notes)
			continue
		}
		s, _ := out.Rows[0][0].(string)
		holds(t, c.sql, s, []string{login}, []string{"um_email_as_username_["})
		for i, plain := range []string{"wp_capabilities", "billing_first_name", "closedpostboxes_page"} {
			if out.Rows[i+1][0] != plain {
				t.Errorf("%s: the key %s shows as %v", c.sql, plain, out.Rows[i+1][0])
			}
		}
	}
	h := newHarness(false, nil, usermeta())
	out := h.run("SELECT GROUP_CONCAT(meta_key) AS k FROM wp_usermeta", []string{"k TEXT"}, []Value{text("nickname,um_email_as_username_" + login + ",wp_user_level")})
	s, _ := out.Rows[0][0].(string)
	if s != Withheld {
		holds(t, "GROUP_CONCAT", s, []string{login}, []string{"nickname,", ",wp_user_level"})
	}
	// An address that isn't all plain letters goes whole, and what's beside it shows.
	for name, want := range map[string]string{"lockout_sean.o'zed": "[", "lockout_sean.o\u02bczed": "[", "lockout_sean.m\xc3\xbczed": "[",
		"lockout_sean@fixture-mail.gr-m\xc3\xbczed": "[", "um_email_as_username_sean.o'zed": "um_email_as_username_["} {
		out = newHarness(false, nil, usermeta()).run("SELECT GROUP_CONCAT(m.meta_key) AS k FROM wp_usermeta m", []string{"k TEXT"},
			[]Value{text("nickname," + name + "@fixture-mail.gr,wp_user_level")})
		s, _ = out.Rows[0][0].(string)
		holds(t, name, s, []string{"sean", "zed", "fixture"}, []string{"nickname," + want + "email ", "],wp_user_level"})
	}
	out = newHarness(true, nil, usermeta()).run("SELECT m.meta_key FROM wp_usermeta m", []string{"m.meta_key VARCHAR"},
		[]Value{text("um_email_as_username_" + login)})
	if out.Rows[0][0] != "um_email_as_username_"+login {
		t.Errorf("a checked copy's key name shows as %v", out.Rows[0][0])
	}
}

// TestKeysThatAreData: a key of a map that is a value in a known form is
// replaced as the value would be, for secrets under --copy too, and other
// keys show.
func TestKeysThatAreData(t *testing.T) {
	secret := "sk_" + "live_" + strings.Repeat("Ab1", 8)
	hash := "$2y$10$" + strings.Repeat("abcdefghijk", 5)[:53]
	card := "4539" + "5787" + "6362" + "1486"
	for _, c := range []struct {
		what, key string
		copy      bool // replaced in a checked copy too
	}{
		{"an address", "ada@fixture-mail.gr", false}, {"a phone number", "+30 210 555 0143", false}, {"a card number", card, false},
		{"an IP address", "198.18.5.77", false}, {"an API key", secret, true}, {"a password hash", hash, true},
		{"an API key in a longer key", "key:" + secret, true},
	} {
		for form, value := range map[string]string{
			"JSON": `{"theme":"dark","seen":{"` + c.key + `":{"n":"three"}}}`, "PHP": php("theme", "dark", "seen", php(c.key, php("n", "three"))),
		} {
			s, _ := one(false, value)
			holds(t, c.what+" as a key in "+form, s, []string{c.key}, []string{"theme", "dark", "seen", "three"})
			s, _ = one(true, value)
			if c.copy == strings.Contains(s, c.key) {
				t.Errorf("%s as a key in %s, in a checked copy: %s", c.what, form, s)
			}
		}
	}
}

// TestDeepKeys: a value is judged by its nearest key at any depth, and its
// neighbours show.
func TestDeepKeys(t *testing.T) {
	const pass = "letmein2024"
	for depth := range 14 {
		j := `{"settings":{"set_password":"` + pass + `","label":"Join us"}}`
		p := php("settings", php("set_password", pass, "label", "Join us"))
		for range depth {
			j, p = `{"elements":[`+j+`]}`, php("elements", php(0, p))
		}
		for form, v := range map[string]string{"JSON": j, "PHP": p} {
			s, _ := one(false, v)
			holds(t, fmt.Sprintf("%s, %d levels", form, depth), s, []string{pass}, []string{"Join us", "settings"})
		}
	}
}

// TestNumbers: a flagged number becomes a token without quotes, in PHP with
// the lengths around it kept, and the rest of its value shows. A card number
// is known by its form, in a number as in a text, whatever the other rows
// hold.
func TestNumbers(t *testing.T) {
	const birth = "19900102"
	for _, c := range []struct{ form, value, want string }{
		{"JSON", `{"born":` + birth + `,"plan":2}`, `{"born":[date_of_birth `},
		{"JSON in a text", `{"doc":"{\"born\":` + birth + `,\"plan\":2}","x":1}`, `\"born\":[date_of_birth `},
		{"PHP", php("born", 19900102, "plan", 2), `s:4:"born";i:[date_of_birth `},
		{"JSON in PHP", php("doc", `{"born":`+birth+`,"plan":2}`), `{"born":[date_of_birth `},
	} {
		s, out := one(false, c.value, at("born", model.CatDateOfBirth), at("doc.born", model.CatDateOfBirth))
		holds(t, c.form, s, []string{birth}, []string{c.want, "plan", "2"})
		if out.Replaced != 1 || out.Withheld != 0 {
			t.Errorf("%s: %d replaced, %d withheld", c.form, out.Replaced, out.Withheld)
		}
	}
	// PHP gives a text's length, which must hold with the token in it.
	s, _ := one(false, php("doc", `{"born":`+birth+`,"plan":2}`), at("doc.born", model.CatDateOfBirth))
	if _, _, err := detect.EditStructured(s, func(detect.Leaf) (string, bool) { return "", false }); err != nil {
		t.Errorf("%s: %v", s, err)
	}
	// The same number has the same token everywhere.
	a, _ := one(false, `{"born":`+birth+`}`, at("born", model.CatDateOfBirth))
	b, _ := one(false, `{"plan":2,"born":"`+birth+`"}`, at("born", model.CatDateOfBirth))
	if x, y := tokenText.FindString(a), tokenText.FindString(b); x == "" || x != y {
		t.Errorf("one value, two tokens: %s and %s", a, b)
	}

	card := "4539" + "5787" + "6362" + "1486"
	h := newHarness(false, nil, table("docs", "id int", "doc longtext"))
	for _, v := range []string{`{"ref":` + card + `,"n":1}`, php("ref", card)[:len("a:1:{s:3:\"ref\";")] + "i:" + card + ";}", `{"ref":"` + card + `","n":1}`} {
		rows := [][]Value{{text(v)}}
		for i := range 60 {
			rows = append(rows, []Value{text(fmt.Sprintf(`{"ref":%d,"n":1}`, 1000+i))})
		}
		out := h.run("SELECT d.doc FROM docs d", []string{"d.doc LONGTEXT"}, rows...)
		s, _ := out.Rows[0][0].(string)
		holds(t, "a card number", s, []string{card}, []string{"ref", "[card"})
		if out.Rows[1][0] != `{"ref":1000,"n":1}` {
			t.Errorf("another number beside a card's: %v", out.Rows[1][0])
		}
	}
}

// TestEmptyValues: an empty value under a flagged key shows as empty, since
// it says that nothing is stored there.
func TestEmptyValues(t *testing.T) {
	for _, v := range []string{`{"password":"","smtp":{"pass":""},"theme":"dark"}`, php("password", "", "smtp", php("pass", ""), "theme", "dark")} {
		if s, _ := one(false, v, at("smtp.pass", model.CatSecret)); s != v {
			t.Errorf("%s shows as %s", v, s)
		}
	}
	h := newHarness(false, nil, customers())
	out := h.run("SELECT c.first_name FROM customers c", []string{"c.first_name VARCHAR"}, []Value{text("")}, []Value{text("Ada")})
	if out.Rows[0][0] != "" || kindOf(out.Rows[1][0]) != "person_name" {
		t.Errorf("an empty name and a name: %v", out.Rows)
	}
}

// TestPieces: a text that holds a piece of a JSON or serialized value, such as
// a log line, keeps its text, and what stands beside personal keys is
// replaced. A piece whose paths can't be told is withheld where some are
// flagged.
func TestPieces(t *testing.T) {
	const pass = "Winter-2031"
	for _, c := range []struct {
		what, value string
		kept        []string // nil when it's withheld
	}{
		{"a log line", `2031-01-02 POST /login {"user":7,"password":"` + pass + `","remember":true} 302`, []string{"2031-01-02 POST /login", `"remember":true} 302`}},
		{"a JSON text in a log line", `payload: "{\"password\":\"` + pass + `\",\"theme\":\"dark\"}" sent`, []string{"payload:", `\"theme\":\"dark\"}" sent`}},
		{"a quote in the value", `sent {"password":"Win\"ter-2031","n":1`, []string{"sent {", `"n":1`}},
		{"cut inside the value", `{"theme":"dark","password":"Winter-20`, []string{"theme", "dark", "password"}},
		{"PHP", `saved a:2:{s:8:"password";s:11:"` + pass + `";s:5:"theme";s:4:"dark";} ok`, []string{"saved a:2:", "theme", "dark", "ok"}},
		{"PHP in a log line, cut inside the value", `saved a:1:{s:8:"password";s:11:"Winter-20`, []string{"saved", "password"}},
		{"PHP, cut", `a:2:{s:8:"password";s:11:"` + pass + `";s:5:"theme`, nil},
		{"PHP, a quote in the value", `x a:1:{s:8:"password";s:12:"Win"ter-2031";} ok`, []string{"x a:1:", "ok"}},
		{"a block of a post", `<!-- wp:contact {"password":"` + pass + `","label":"Call us"} --> <p>Our shop opens at nine.</p>`, []string{"Call us", "Our shop opens at nine."}},
		{"under a list", `{"passwords":["` + pass + `","other"],"theme":`, nil},
	} {
		s, out := one(false, c.value)
		holds(t, c.what, s, []string{pass, "Winter-20", "ter-2031"}, c.kept)
		if c.kept == nil && s != Withheld {
			t.Errorf("%s shows as %s, notes %v", c.what, s, out.Notes)
		}
	}
	for _, plain := range []string{`{"theme":"dark","items":[{"sku":"A-1","title":"Blue mu`, `He said "note": bring the "password": not here`,
		`{"password":"","theme":"dark"} ok`, `{"password":null,"theme":"dark"} ok`, `He typed s:5 and "quit";`} {
		if s, _ := one(false, plain); s != plain {
			t.Errorf("%s shows as %s", plain, s)
		}
	}
	// A piece of a value whose sampled paths are flagged: nothing says which
	// part of it they are in.
	if s, out := one(false, `{"smtp":{"host":"mail.fixture","pass":"`+pass, at("smtp.pass", model.CatSecret)); s != Withheld || !hasNote(out, "a piece of a JSON") {
		t.Errorf("a piece of a flagged value shows as %s, notes %v", s, out.Notes)
	}
}

// TestLongLabels: the driver names an expression by its text, which may hold a
// dot. It shows whole, and is judged as one without a dot is.
func TestLongLabels(t *testing.T) {
	h := newHarness(false, nil, customers())
	for _, c := range []struct{ sql, label, kind string }{
		{"SELECT CONCAT(last_name, '.') FROM customers", "CONCAT(last_name, '.')", "person_name"},
		{"SELECT CONCAT(last_name, '-') FROM customers", "CONCAT(last_name, '-')", "person_name"},
		{"SELECT CONCAT(c.last_name, '.') FROM customers c", "CONCAT(c.last_name, '.')", "person_name"},
		{"SELECT UPPER(c.status) FROM customers c", "UPPER(c.status)", ""},
		{"SELECT CONCAT(status, '.') FROM customers", "CONCAT(status, '.')", ""},
	} {
		out := h.r.Result(t.Context(), c.sql, []Column{{Name: c.label, Type: "VARCHAR"}}, [][]Value{{text("Lovelace")}})
		if kindOf(out.Rows[0][0]) != c.kind || out.Columns[0].Label != c.label || out.Columns[0].Table != "" {
			t.Errorf("%s: %v under %+v", c.sql, out.Rows[0][0], out.Columns[0])
		}
	}
	out := h.run("SELECT COUNT(c.id) FROM customers c", []string{"COUNT(c.id) BIGINT"}, []Value{text("3")})
	if out.Rows[0][0] != "3" || out.Columns[0].Label != "COUNT(c.id)" || out.Columns[0].Table != "" {
		t.Errorf("COUNT(c.id): %v under %+v", out.Rows[0][0], out.Columns[0])
	}
}

// TestFoldedNames: MariaDB takes a long s for an s in a name, so a column
// written with one is the column it names.
func TestFoldedNames(t *testing.T) {
	h := newHarness(false, []model.Finding{{Table: "settings", Column: "setting_value", MetaKey: "smtp_pass", Category: model.CatSecret,
		Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh, Matched: 2}},
		table("settings", "id int", "section varchar", "setting_key varchar", "setting_value longtext"))
	out := h.run("SELECT s.\u017fection AS setting_key, s.setting_value FROM settings s", []string{"s.setting_key VARCHAR", "s.setting_value LONGTEXT"},
		[]Value{text("mail"), text("Winter-2031")})
	if out.Rows[0][1] != Withheld {
		t.Errorf("a value under another column's name shows as %v", out.Rows[0][1])
	}
}

// TestClassNames: Laravel keeps a job's class under displayName, which reads
// as a person's name. A class shows there, and a person doesn't.
func TestClassNames(t *testing.T) {
	flagged := model.Finding{Table: "failed_jobs", Column: "payload", Path: "displayName", Category: model.CatPersonName,
		Severity: model.SeverityMedium, Confidence: model.ConfidenceMedium}
	for _, found := range [][]model.Finding{nil, {flagged}} {
		h := newHarness(false, found, table("failed_jobs", "id int", "payload longtext"))
		for value, shows := range map[string]bool{
			`App\Jobs\SendInvoice`: true, `\App\Jobs\Billing\Retry_2`: true,
			"Ada Lovelace": false, `CORP\Ada`: false, `Users\ada\Reports`: false, `App\Jobs\`: false,
		} {
			quoted := `"` + strings.ReplaceAll(value, `\`, `\\`) + `"`
			for _, c := range [][3]string{
				{"SELECT payload FROM failed_jobs", "failed_jobs.payload LONGTEXT", `{"displayName":` + quoted + `,"tries":3}`},
				{"SELECT payload->>'$.displayName' AS job FROM failed_jobs", "job LONGTEXT", value},
				{"SELECT payload->>'$.displayName' FROM failed_jobs", "payload->>'$.displayName' LONGTEXT", value},
				{"SELECT JSON_EXTRACT(payload, '$.displayName') AS job FROM failed_jobs", "job LONGTEXT", quoted},
				{"SELECT JSON_EXTRACT(payload, '$.displayName', '$.job') AS v FROM failed_jobs", "v LONGTEXT", "[" + quoted + "]"},
				{"SELECT JSON_OBJECT('job', payload->>'$.displayName') AS v FROM failed_jobs", "v LONGTEXT", `{"job":` + quoted + `}`},
			} {
				out := h.run(c[0], []string{c[1]}, []Value{text(c[2])})
				if got := out.Rows[0][0]; got != c[2] == shows {
					t.Errorf("%d findings: %s: %s shows as %v", len(found), c[0], c[2], got)
				}
			}
		}
	}

	// A table's own column of names holds no class.
	h := newHarness(false, nil, table("staff", "id int", "full_name varchar"), table("reports", "id int", "totals longtext"))
	if out := h.run("SELECT full_name FROM staff", []string{"staff.full_name VARCHAR"}, []Value{text(`CORP\Sales\Ada`)}); out.Rows[0][0] == `CORP\Sales\Ada` {
		t.Errorf("a name shows as %v", out.Rows[0][0])
	}
	// A name only by its values and the keys above it.
	out := h.run("SELECT totals->>'$.customer.name' AS v FROM reports", []string{"v LONGTEXT"},
		[]Value{text("Ada Lovelace")}, []Value{text("Grace Hopper")}, []Value{text("Emma Smith")}, []Value{text(`App\Jobs\SendInvoice`)})
	if out.Rows[0][0] == "Ada Lovelace" || out.Rows[3][0] != `App\Jobs\SendInvoice` {
		t.Errorf("names and a class give %v", out.Rows)
	}
}
