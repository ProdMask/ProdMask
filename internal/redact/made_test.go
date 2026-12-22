package redact

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// A tenant's config: values flagged by their key's name, by the keys above
// it and by the sampled values alone, beside harmless ones, two of them under
// the last key of a flagged path.
const (
	madePass, madeName, madeRef = "Winter-2031", "Ada Lovelace", "acct-7f31"
	madeSMTP                    = `{"host":"mail.fixture","pass":"Winter-2031"}`
	madeItems                   = `[{"name":"Blue mug","ref":"A-17","qty":2}]`
	madeDoc                     = `{"name":"North office","theme":"dark","smtp":` + madeSMTP + `,"customer":{"name":"Ada Lovelace"},` +
		`"ref":"acct-7f31","items":` + madeItems + `}`
)

// everything are the config's harmless texts.
var everything = []string{"North office", "dark", "mail.fixture", "Blue mug", "A-17"}

func madeFindings(table, column string) []model.Finding {
	f := func(path string, cat model.Category, sev model.Severity) model.Finding {
		return model.Finding{Table: table, Column: column, Path: path, Category: cat, Severity: sev, Confidence: model.ConfidenceHigh, Matched: 2}
	}
	return []model.Finding{f("smtp.pass", model.CatSecret, model.SeverityCritical), f("customer.name", model.CatPersonName, model.SeverityHigh),
		f("ref", model.CatPaymentToken, model.SeverityHigh)}
}

func madeHarness(checkedCopy bool) *harness {
	return newHarness(checkedCopy, madeFindings("tenants", "config"), table("tenants", "id int", "plan varchar", "config longtext"), table("paths", "path varchar"))
}

// configHarness has a config with the findings given.
func configHarness(found ...model.Finding) *harness {
	for i := range found {
		found[i].Table, found[i].Column = "tenants", "config"
	}
	return newHarness(false, found, table("tenants", "id int", "plan varchar", "config longtext"))
}

// madeShows is what one value shows as, and its notes.
func madeShows(t *testing.T, h *harness, sql, label, value string) (string, []string) {
	t.Helper()
	out := h.r.Result(t.Context(), sql, []Column{{Name: label, Type: "LONGTEXT"}}, [][]Value{{text(value)}})
	shown, _ := out.Rows[0][0].(string)
	return shown, out.Notes
}

// flaggedIn are the flagged texts in what shows, in letters of either case.
func flaggedIn(shown string) []string {
	return slices.DeleteFunc([]string{madePass, madeName, madeRef, "eyJz"}, func(s string) bool {
		return !strings.Contains(strings.ToLower(shown), strings.ToLower(s))
	})
}

// TestMadeFrom reads a column of JSON in each form a statement can: no form
// shows what a plain SELECT of it hides, and what one shows still shows.
func TestMadeFrom(t *testing.T) {
	from := func(text string) string { return madeDoc[strings.Index(madeDoc, text):] }
	put := func(what string) string { return strings.Replace(madeDoc, `{"name"`, `{`+what+`,"name"`, 1) }
	host := []string{"mail.fixture"}
	for _, c := range []struct {
		form, sql, label, value string
		shows                   []string // what still shows
	}{
		{"plain", "SELECT config FROM tenants", "tenants.config", madeDoc, everything},
		{"a new label", "SELECT config AS cfg FROM tenants", "tenants.cfg", madeDoc, everything},
		{"a label in quotes", "SELECT config AS 'cfg' FROM tenants", "cfg", madeDoc, everything},
		{"WITH", "WITH w AS (SELECT * FROM tenants) SELECT config FROM w", "w.config", madeDoc, everything},
		{"WITH, renamed", "WITH w AS (SELECT config AS c FROM tenants) SELECT c FROM w", "w.c", madeDoc, everything},
		{"WITH and a column list", "WITH w (c) AS (SELECT config FROM tenants) SELECT c FROM w", "w.c", madeDoc, everything},
		{"a subquery", "SELECT x.config FROM (SELECT config FROM tenants) x", "x.config", madeDoc, everything},
		{"a scalar subquery", "SELECT (SELECT config FROM tenants LIMIT 1) AS c", "c", madeDoc, everything},
		{"UNION ALL", "SELECT config FROM tenants UNION ALL SELECT config FROM tenants", "config", madeDoc, everything},
		{"a union's later branch", "SELECT plan AS v FROM tenants UNION ALL SELECT config FROM tenants", "v", madeDoc, everything},
		{"UNION ALL, the whole value and a part", "SELECT config FROM tenants UNION ALL SELECT config->'$.smtp' FROM tenants", "config", madeDoc, everything},
		{"UNION ALL, a part and the whole value", "SELECT config->'$.items' AS c FROM tenants UNION ALL SELECT config FROM tenants", "c", madeDoc, everything},
		{"UNION ALL, every column and a part", "SELECT * FROM tenants UNION ALL SELECT id, plan, config->'$.smtp' FROM tenants", "config", madeDoc, everything},
		{"WITH, one label for the whole value and a part", "WITH a AS (SELECT id, config AS c FROM tenants), b AS (SELECT id, config->'$.items' AS c FROM tenants) " +
			"SELECT a.c, b.c FROM a JOIN b USING (id)", "a.c", madeDoc, everything},
		{"a join, one label for the whole value and a part", "SELECT t.config AS c, j.c FROM tenants t JOIN (SELECT id, config->'$.items' AS c FROM tenants) j USING (id)",
			"t.c", madeDoc, everything},
		{"a renamed column, the whole value and a part", "WITH a AS (SELECT id, config AS c FROM tenants) SELECT c AS v FROM a UNION ALL SELECT c->'$.items' FROM a", "v", madeDoc, everything},
		{"a renamed column, a part and the whole value", "WITH a (id, c) AS (SELECT id, config FROM tenants) SELECT c->'$.items' AS v FROM a UNION ALL SELECT c FROM a", "v", madeDoc, everything},
		{"an alias used twice", "SELECT t.config FROM tenants t WHERE t.id IN (SELECT t.id FROM tenants t)", "t.config", madeDoc, everything},
		{"no table, as under ROLLUP", "SELECT config FROM tenants GROUP BY config WITH ROLLUP", "config", madeDoc, everything},
		{"parentheses", "SELECT (config) FROM tenants", "config", madeDoc, everything},
		{"MAX", "SELECT MAX(config) FROM tenants", "MAX(config)", madeDoc, everything},
		{"COALESCE", "SELECT COALESCE(config, '{}') AS c FROM tenants", "c", madeDoc, everything},
		{"IFNULL, beside a text like a path", "SELECT IFNULL(config, '$') AS c FROM tenants", "c", madeDoc, everything[1:]},
		{"a window function", "SELECT FIRST_VALUE(config) OVER (ORDER BY id) AS c FROM tenants", "c", madeDoc, everything},
		{"CASE", "SELECT CASE WHEN id > 5 THEN config END AS c FROM tenants", "c", madeDoc, everything},
		{"CASE on one value", "SELECT CASE WHEN config->>'$.theme' = 'dark' THEN config END AS c FROM tenants", "c", madeDoc, everything},
		{"JSON_PRETTY", "SELECT JSON_PRETTY(config) AS c FROM tenants", "c", strings.ReplaceAll(madeDoc, `,`, ",\n  "), everything},
		{"capitals", "SELECT UPPER(config) AS c FROM tenants", "c", strings.ToUpper(madeDoc), []string{"NORTH OFFICE", "BLUE MUG"}},

		{"the path of the whole value", "SELECT JSON_EXTRACT(config, '$') AS c FROM tenants", "c", madeDoc, everything},
		{"the path of the whole value, ->", "SELECT config->'$' FROM tenants", "config->'$'", madeDoc, everything},
		{"the path of the whole value, in a subquery", "SELECT JSON_PRETTY(x.d) AS c FROM (SELECT JSON_QUERY(config, '$') AS d FROM tenants) x", "c", madeDoc, everything},
		{"the whole value as a first element", "SELECT JSON_EXTRACT(config, '$[0]') AS c FROM tenants", "c", madeDoc, everything},
		{"JSON_TABLE, the whole value", "SELECT j.v FROM tenants, JSON_TABLE(config, '$' COLUMNS (v JSON PATH '$')) j", "j.v", madeDoc, everything},

		{"JSON_REMOVE", "SELECT JSON_REMOVE(config, '$.items') AS c FROM tenants", "c", strings.Replace(madeDoc, madeItems, "[]", 1), []string{"North office", "mail.fixture"}},
		{"JSON_REMOVE of a flagged value", "SELECT JSON_REMOVE(config, '$.smtp.pass') AS c FROM tenants", "c", strings.Replace(madeDoc, `,"pass":"Winter-2031"`, "", 1), everything},
		{"JSON_SET", "SELECT JSON_SET(config, '$.seen', 1) AS c FROM tenants", "c", put(`"seen":1`), everything[:4]},
		{"JSON_SET, a flagged part", "SELECT JSON_SET(config, '$.x', config->'$.smtp') AS c FROM tenants", "c", put(`"x":` + madeSMTP), everything[:4]},
		{"JSON_SET, a flagged value", "SELECT JSON_SET(config, '$.x', config->>'$.ref') AS c FROM tenants", "c", put(`"x":"acct-7f31"`), nil},
		{"JSON_REPLACE, a flagged value", "SELECT JSON_REPLACE(config, '$.theme', JSON_VALUE(config, '$.ref')) AS c FROM tenants", "c", strings.Replace(madeDoc, "dark", madeRef, 1), nil},
		{"JSON_INSERT, a flagged value", "SELECT JSON_INSERT('{}', '$.x', config->>'$.ref') AS c FROM tenants", "c", `{"x":"acct-7f31"}`, nil},
		{"JSON_ARRAYAGG", "SELECT JSON_ARRAYAGG(config) AS c FROM tenants", "c", "[" + madeDoc + "," + madeDoc + "]", everything},
		{"JSON_OBJECT", "SELECT JSON_OBJECT('id', id, 'name', plan, 'c', config) AS o FROM tenants", "o", `{"id":1,"name":"premium","c":` + madeDoc + `}`, append([]string{"premium"}, everything[:4]...)},
		{"JSON_MERGE_PATCH", `SELECT JSON_MERGE_PATCH(config, '{"seen": 1}') AS o FROM tenants`, "o", put(`"seen":1`), everything[:4]},
		{"JSON_OBJECT, a flagged value as a key", "SELECT JSON_OBJECT(config->>'$.ref', id) AS o FROM tenants", "o", `{"acct-7f31":1}`, nil},
		{"JSON_OBJECT, the whole value as a key", "SELECT JSON_OBJECT(config, id) AS o FROM tenants", "o", `{` + strconv.Quote(madeDoc) + `:1}`, nil},
		{"JSON_OBJECT, a level's values as a key", "SELECT JSON_OBJECT(JSON_EXTRACT(config, '$.smtp.*'), id) AS o FROM tenants", "o", `{"[\"mail.fixture\", \"Winter-2031\"]":1}`, nil},

		{"a preview", "SELECT LEFT(config, 150) AS c FROM tenants", "c", madeDoc[:150], nil},
		{"a preview under its own name", "SELECT SUBSTRING(config, 1, 150) AS config FROM tenants", "config", madeDoc[:150], nil},
		{"a short preview", "SELECT LEFT(config, 4) AS c FROM tenants", "c", madeDoc[:4], nil},
		{"a preview from the middle", "SELECT SUBSTRING(config, 90, 40) AS c FROM tenants", "c", from("Winter")[:40], nil},
		{"a preview from a flagged value", "SELECT SUBSTRING(config, 90, 11) AS c FROM tenants", "c", madePass, nil},
		{"a text cut by hand", `SELECT SUBSTRING_INDEX(SUBSTRING_INDEX(config, '"pass":"', -1), '"', 1) AS c FROM tenants`, "c", madePass, nil},
		{"a text trimmed by hand", `SELECT TRIM(LEADING '{"ref":"' FROM config) AS c FROM tenants`, "c", from("acct"), nil},
		{"CONCAT", "SELECT CONCAT(id, ': ', config) AS c FROM tenants", "c", "1: " + madeDoc, nil},
		{"GROUP_CONCAT", "SELECT GROUP_CONCAT(config) AS c FROM tenants", "c", madeDoc + "," + madeDoc, nil},
		{"a function prodmask doesn't know", "SELECT TO_BASE64(config) AS c FROM tenants", "c", "eyJzbXRwIjp7InBhc3MiOiJXaW50ZXIt", nil},
		{"a stored function named as a known one", "SELECT shop.left(config) AS c FROM tenants", "c", madePass, nil},

		{"one value", "SELECT config->>'$.smtp.pass' AS p FROM tenants", "p", madePass, nil},
		{"one value, no label", "SELECT tenants.config->>'$.ref' FROM tenants", "tenants.config->>'$.ref'", madeRef, nil},
		{"one value, its path in double quotes", `SELECT config->>"$.smtp.pass" AS p FROM tenants`, "p", madePass, nil},
		{"one value, in quotes", "SELECT config->'$.smtp.pass' AS p FROM tenants", "p", `"` + madePass + `"`, nil},
		{"one value by the keys above it", "SELECT JSON_VALUE(config, '$.customer.name') AS n FROM tenants", "n", madeName, nil},
		{"one value by its sampled values", "SELECT JSON_UNQUOTE(JSON_EXTRACT(config, '$.ref')) AS r FROM tenants", "r", madeRef, nil},
		{"one value, a path with spaces and quotes", `SELECT JSON_VALUE(config, '$ . "ref"') AS r FROM tenants`, "r", madeRef, nil},
		{"one value, a path in two texts", "SELECT JSON_VALUE(config, '$.re' 'f') AS r FROM tenants", "r", madeRef, nil},
		{"one value, a path in hex", "SELECT JSON_VALUE(config, 0x242E726566) AS r FROM tenants", "r", madeRef, nil},
		{"one value with RETURNING", "SELECT JSON_VALUE(config, '$.ref' RETURNING CHAR(20)) AS r FROM tenants", "r", madeRef, nil},
		{"one value in capitals", "SELECT UPPER(JSON_VALUE(config, '$.smtp.pass')) AS p FROM tenants", "p", strings.ToUpper(madePass), nil},
		{"one value in WITH", "WITH w AS (SELECT config AS c FROM tenants) SELECT JSON_VALUE(c, '$.smtp.pass') AS p FROM w", "p", madePass, nil},
		{"one value under the column's name", "SELECT JSON_VALUE(config, '$.ref') AS config FROM tenants", "config", madeRef, nil},
		{"one value, a derived table named as the table", "SELECT tenants.config FROM (SELECT config->>'$.ref' AS config FROM tenants) tenants", "tenants.config", madeRef, nil},
		{"two steps", "SELECT JSON_VALUE(JSON_EXTRACT(config, '$.smtp'), '$.pass') AS p FROM tenants", "p", madePass, nil},
		{"two steps, the column's name kept", "SELECT x.config->>'$.name' AS n FROM (SELECT config->'$.customer' AS config FROM tenants) x", "n", madeName, nil},
		{"two steps, by a union", "SELECT x.config->>'$.name' AS n FROM (SELECT config FROM tenants UNION ALL SELECT config->'$.customer' FROM tenants) x", "n", madeName, nil},
		{"one value out of a built one", "SELECT JSON_VALUE(JSON_OBJECT('a', config), '$.a.ref') AS r FROM tenants", "r", madeRef, nil},
		{"one value out of a built one, in WITH", "WITH w AS (SELECT JSON_OBJECT('cfg', config) AS doc FROM tenants) SELECT doc->>'$.cfg.ref' AS r FROM w", "r", madeRef, nil},
		{"one value out of a part in a built one", "SELECT JSON_VALUE(JSON_OBJECT('c', JSON_EXTRACT(config, '$.customer')), '$.c.name') AS n FROM tenants", "n", madeName, nil},
		{"a part out of a built value", "SELECT JSON_EXTRACT(JSON_OBJECT('a', config), '$.a.customer') AS c FROM tenants", "c", `{"name":"Ada Lovelace"}`, nil},
		{"the whole value out of a built one", "SELECT JSON_EXTRACT(JSON_OBJECT('a', config), '$.a') AS c FROM tenants", "c", madeDoc, everything[:4]},
		{"every value out of a built one", "SELECT JSON_EXTRACT(JSON_OBJECT('a', config), '$.a.*') AS c FROM tenants", "c", `["dark","acct-7f31"]`, nil},
		{"any key", "SELECT JSON_EXTRACT(config, '$**.pass') AS p FROM tenants", "p", `["` + madePass + `"]`, nil},
		{"every key of a level", "SELECT JSON_EXTRACT(config, '$.smtp.*') AS p FROM tenants", "p", `["mail.fixture","` + madePass + `"]`, nil},
		{"every key of a level, in an object", "SELECT JSON_OBJECT('id', id, 'x', JSON_EXTRACT(config, '$.smtp.*')) AS o FROM tenants", "o", `{"id":1,"x":["mail.fixture","Winter-2031"]}`, nil},
		{"every key of a level, put in a value", "SELECT JSON_SET('{}', '$.x', JSON_EXTRACT(config, '$.smtp.*')) AS o FROM tenants", "o", `{"x":["mail.fixture","Winter-2031"]}`, nil},
		{"every key of a level, as a text in an object", "SELECT JSON_OBJECT('x', LEFT(JSON_EXTRACT(config, '$.*'), 90)) AS o FROM tenants", "o", `{"x":"[\"dark\",\"acct-7f31\"]"}`, nil},
		{"a path that isn't written out", "SELECT JSON_VALUE(config, CONCAT('$', '.smtp.pass')) AS p FROM tenants", "p", madePass, nil},
		{"a path from a column", "SELECT JSON_VALUE(t.config, p.path) AS v FROM tenants t JOIN paths p", "v", madePass, nil},
		{"two values, one flagged", "SELECT CONCAT_WS('|', config->>'$.theme', config->>'$.ref') AS v FROM tenants", "v", "dark|" + madeRef, nil},

		{"a harmless value", "SELECT config->>'$.theme' AS p FROM tenants", "p", "dark", []string{"dark"}},
		{"a harmless value with RETURNING", "SELECT JSON_VALUE(config, '$.theme' RETURNING CHAR(20)) AS p FROM tenants", "p", "dark", []string{"dark"}},
		{"a harmless value beside a flagged one", "SELECT JSON_VALUE(config, '$.smtp.host') AS p FROM tenants", "p", "mail.fixture", host},
		{"a harmless value with a flagged one's last key", "SELECT config->>'$.name' AS n FROM tenants", "n", "North office", []string{"North office"}},
		{"the same in WITH", "WITH w AS (SELECT id, config FROM tenants) SELECT JSON_VALUE(w.config, '$.name') AS n FROM w", "n", "North office", []string{"North office"}},
		{"the same in a list", "SELECT config->>'$.items[0].ref' AS n FROM tenants", "n", "A-17", []string{"A-17"}},
		{"two harmless values", "SELECT CONCAT(config->>'$.name', ', ', config->>'$.theme') AS n FROM tenants", "n", "North office, dark", []string{"North office, dark"}},
		{"a harmless value's start", "SELECT LEFT(config->>'$.name', 5) AS n FROM tenants", "n", "North", []string{"North"}},
		{"a harmless value changed", "SELECT REPLACE(config->>'$.name', 'North', 'South') AS n FROM tenants", "n", "South office", []string{"South office"}},
		{"a part", "SELECT config->'$.smtp' AS s FROM tenants", "s", madeSMTP, host},
		{"a part in an object", "SELECT JSON_OBJECT('id', id, 's', config->'$.smtp') AS o FROM tenants", "o", `{"id":1,"s":` + madeSMTP + `}`, host},
		{"a harmless part", "SELECT config->'$.items' AS s FROM tenants", "s", madeItems, []string{"Blue mug", "A-17"}},
		{"a harmless part under the column's name", "SELECT config->'$.items' AS config FROM tenants", "config", madeItems, []string{"Blue mug", "A-17"}},
		{"a harmless value out of a built one", "SELECT JSON_VALUE(JSON_OBJECT('a', config), '$.a.theme') AS p FROM tenants", "p", "dark", []string{"dark"}},
		{"a part under a personal name, beside the id", "SELECT JSON_OBJECT('id', id, 'who', JSON_EXTRACT(config, '$.customer')) AS o FROM tenants", "o",
			`{"id":"a7","who":{"name":"Ada Lovelace","tier":"gold"}}`, []string{"a7", "gold"}},
		{"JSON_TABLE", "SELECT j.pw FROM tenants, JSON_TABLE(config, '$.smtp' COLUMNS (pw VARCHAR(99) PATH '$.pass', host VARCHAR(99) PATH '$.host')) j", "j.pw", madePass, nil},
		{"JSON_TABLE, a harmless column", "SELECT j.host FROM tenants, JSON_TABLE(config, '$.smtp' COLUMNS (pw VARCHAR(99) PATH '$.pass', host VARCHAR(99) PATH '$.host')) j", "j.host", "mail.fixture", host},
		{"JSON_TABLE, NESTED PATH", "SELECT j.n FROM tenants, JSON_TABLE(config, '$' COLUMNS (NESTED PATH '$.customer' COLUMNS (n VARCHAR(99) PATH '$.name'))) j", "j.n", madeName, nil},
		{"JSON_KEYS", "SELECT JSON_KEYS(config, '$.smtp') AS k FROM tenants", "k", `["host","pass"]`, []string{"host", "pass"}},
		{"what a statement says of it", "SELECT CASE WHEN config LIKE '%pass%' THEN 'has one' ELSE 'none' END AS c FROM tenants", "c", "has one", []string{"has one"}},
	} {
		shown, notes := madeShows(t, madeHarness(false), c.sql, c.label, c.value)
		if leaks := flaggedIn(shown); len(leaks) > 0 {
			t.Errorf("%s: %s shows in %s", c.form, leaks, shown)
		}
		for _, s := range c.shows {
			if !strings.Contains(shown, s) {
				t.Errorf("%s: %s is lost: %s %v", c.form, s, shown, notes)
			}
		}
		// A checked copy holds no real values: they show as stored.
		if shown, _ := madeShows(t, madeHarness(true), c.sql, c.label, c.value); shown != c.value {
			t.Errorf("%s, --copy: %s shows as %s", c.form, c.value, shown)
		}
	}
}

// TestPathNames: a key whose name says what it holds counts where the scan's
// sample didn't have it. What a JSON path leads to stands under the path's last
// key, also in a list, or once the expression builds a value with it.
func TestPathNames(t *testing.T) {
	const pass = "hunter2" + "hunter"
	h := newHarness(false, nil, table("tenants", "id int", "plan varchar", "config longtext"))
	for _, c := range []struct{ sql, value, kept string }{
		{"SELECT config->>'$.code.password' AS v FROM tenants", pass, ""},
		{"SELECT config->'$.passwords' AS v FROM tenants", `["` + pass + `","none"]`, ""},
		{"SELECT config->'$.*.password' AS v FROM tenants", `["` + pass + `",12896411]`, ""},
		{"SELECT config->'$**.password' AS v FROM tenants", `["` + pass + `",12896411]`, ""},
		{"SELECT JSON_ARRAY(1, config->>'$.code.password') AS v FROM tenants", `[1,"` + pass + `"]`, ""},
		{"SELECT JSON_OBJECT('x', config->'$.code.password') AS v FROM tenants", `{"x":"` + pass + `"}`, ""},
		{"SELECT JSON_OBJECT('x', JSON_ARRAY(config->'$.code.password')) AS v FROM tenants", `{"x":[12896411]}`, ""},
		{"SELECT JSON_OBJECT(config->>'$.code.password', 1) AS v FROM tenants", `{"` + pass + `":1}`, ""},
		{"SELECT x.v FROM (SELECT JSON_ARRAY(config->>'$.code.password') AS v FROM tenants) x", `["` + pass + `"]`, ""},
		{"SELECT JSON_OBJECT('tenants', JSON_OBJECTAGG(plan, config->>'$.code.password')) AS v FROM tenants", `{"tenants":{"basic":"` + pass + `"}}`, ""},
		{"SELECT JSON_OBJECTAGG(plan, config->>'$.code.password') AS v FROM tenants", `{"basic":"` + pass + `"}`, ""},
		{"SELECT JSON_OBJECT('x', JSON_OBJECT('a b', config->>'$.code.password')) AS v FROM tenants", `{"x":{"a b":"` + pass + `"}}`, ""},
		{"SELECT IFNULL(config->>'$.code.password', 'not set') AS v FROM tenants", "not set", "not set"},
		{"SELECT JSON_OBJECT('x', config->>'$.code.theme') AS v FROM tenants", `{"x":"dark"}`, `{"x":"dark"}`},
		{"SELECT config->'$.code' AS v FROM tenants", `{"theme":"dark","password":"` + pass + `"}`, `"theme":"dark"`},
		{"SELECT JSON_OBJECT('id', id, 'office', JSON_EXTRACT(config, '$.address')) AS v FROM tenants", `{"id":"a7","office":{"tier":"gold"}}`, `"tier":"gold"`},
		{"SELECT config->'$.password_rules' AS v FROM tenants", `{"length":"twelve","symbols":"two"}`, `{"length":"twelve","symbols":"two"}`},
	} {
		shown, _ := madeShows(t, h, c.sql, "v", c.value)
		if strings.Contains(shown, pass) || strings.Contains(shown, "12896411") || !strings.Contains(shown, c.kept) {
			t.Errorf("%s: %s shows as %s", c.sql, c.value, shown)
		}
	}
	// The keys above a part count for the names inside it.
	person := `{"name":"` + madeName + `","tier":"gold"}`
	for sql, value := range map[string]string{
		"SELECT config->'$.customer' AS v FROM tenants":                             person,
		"SELECT config->'$.customers' AS v FROM tenants":                            "[" + person + "]",
		"SELECT config->'$.shipping.recipient' AS v FROM tenants":                   person,
		"SELECT JSON_ARRAYAGG(config->'$.customer') AS v FROM tenants":              "[" + person + "," + person + "]",
		"SELECT JSON_OBJECT('id', id, 'c', config->'$.customer') AS v FROM tenants": `{"id":"a7","c":` + person + `}`,
		"SELECT JSON_EXTRACT(config, '$.customer', '$.room') AS v FROM tenants":     "[" + person + `,"B2"]`,
		// Another part's keys don't take the meaning from this one's.
		"SELECT JSON_EXTRACT(config, '$.customer', '$.items') AS v FROM tenants":                            "[" + person + `,[{"name":"Blue mug"}]]`,
		"SELECT JSON_OBJECT('who', config->'$.customer', 'product', config->'$.product') AS v FROM tenants": `{"who":` + person + `,"product":{"name":"Blue mug"}}`,
	} {
		if shown, _ := madeShows(t, h, sql, "v", value); strings.Contains(shown, madeName) || !strings.Contains(shown, "gold") {
			t.Errorf("%s: %s shows as %s", sql, value, shown)
		}
	}
	// A label adds to what those keys say, and takes nothing from it.
	for _, c := range []struct{ sql, label string }{
		{"SELECT config->'$.customer' AS item FROM tenants", "item"},
		{"SELECT JSON_ARRAYAGG(config->'$.customer') AS products FROM tenants", "products"},
		{"SELECT config->'$.x' AS customer FROM tenants", "customer"},
	} {
		if shown, _ := madeShows(t, h, c.sql, c.label, person); strings.Contains(shown, madeName) || !strings.Contains(shown, "gold") {
			t.Errorf("%s: %s shows as %s", c.sql, person, shown)
		}
	}
	// So it does where other rows hold more paths than prodmask counts.
	var many []string
	for i := range 2100 {
		many = append(many, fmt.Sprintf(`"opt_%c%c%c":1`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26))
	}
	out := h.r.Result(t.Context(), "SELECT config->'$.customer' AS v FROM tenants", []Column{{Name: "v", Type: "LONGTEXT"}},
		[][]Value{{text("{" + strings.Join(many, ",") + "}")}, {text(person)}})
	if shown, _ := out.Rows[1][0].(string); strings.Contains(shown, madeName) || !strings.Contains(shown, "gold") {
		t.Errorf("after a value of many paths, %s shows as %s", person, shown)
	}
	// A key that may be data says nothing, so the one above it counts.
	for sql, value := range map[string]string{
		"SELECT config->'$.passwords' AS v FROM tenants":                  `{"Main office":"` + pass + `"}`,
		"SELECT config->>'$.passwords.\"Main office\"' AS v FROM tenants": pass,
		"SELECT config->'$.notes' AS v FROM tenants":                      `{"2026-12-01":"` + pass + `"}`,
	} {
		if shown, _ := madeShows(t, h, sql, "v", value); strings.Contains(shown, pass) {
			t.Errorf("%s: %s shows as %s", sql, value, shown)
		}
	}
	// Under such a key some rows hold a part, where the scan flags a value.
	h = newHarness(false, []model.Finding{{Table: "tenants", Column: "config", Path: "first_name.ref", Category: model.CatPaymentToken,
		Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2}}, table("tenants", "id int", "config longtext"))
	for sql, want := range map[string]string{
		"SELECT config->'$.first_name' AS v FROM tenants":                             `"tier":"gold"`,
		"SELECT JSON_OBJECT('id', id, 'x', config->'$.first_name') AS v FROM tenants": `"id":"a7"`,
	} {
		value := `[12896411,{"ref":"` + madeRef + `","tier":"gold"}]`
		if strings.Contains(sql, "JSON_OBJECT") {
			value = `{"id":"a7","x":{"ref":"` + madeRef + `","tier":"gold"}}`
		}
		if shown, _ := madeShows(t, h, sql, "v", value); strings.Contains(shown, madeRef) || strings.Contains(shown, "12896411") || !strings.Contains(shown, want) {
			t.Errorf("%s: %s shows as %s", sql, value, shown)
		}
	}
}

// TestDataKeys: a flagged path shows some keys as data, or hidden. Each stands
// for the keys that the scan shows so, and for no other.
func TestDataKeys(t *testing.T) {
	hidden, answers := at("(key hidden)", model.CatIPAddress), at("answers.*", model.CatEmail)
	const site = "shop-2026.example" // shown as shop-*.example
	for _, c := range []struct {
		found                  model.Finding
		sql, value, gone, kept string
	}{
		{answers, "SELECT config->>'$.answers.\"Full name\"' AS v FROM tenants", madeName, madeName, ""},
		{answers, "SELECT config->>'$.answers.Topic' AS v FROM tenants", "Billing", "-", "Billing"},
		{answers, "SELECT config->'$.answers' AS v FROM tenants", `{"Full name":"` + madeName + `","Topic":"Billing"}`, madeName, "Billing"},
		{answers, "WITH l AS (SELECT id, config AS c FROM tenants) SELECT c->>'$.source' AS v FROM l", "landing", "-", "landing"},
		// Beside one, an unflagged key keeps what its own name says.
		{at("*.ref", model.CatPaymentToken), "SELECT JSON_OBJECT('id', id, 'k', config->>'$.password') AS v FROM tenants", `{"id":"a7","k":"` + madePass + `"}`, madePass, ""},
		// Data names nothing, so the key above it does.
		{answers, "SELECT config->>'$.api_key.\"Main shop\"' AS v FROM tenants", madeRef, madeRef, ""},
		{answers, "SELECT config->'$.api_key' AS v FROM tenants", `{"Main shop":"` + madeRef + `"}`, madeRef, "Main shop"},

		// The expression's own keys show beside the logins a wildcard leads to.
		{at("days.mon.(key hidden).ref", model.CatPaymentToken), "SELECT JSON_OBJECT('x', config->'$.days.*') AS v FROM tenants", `{"x":[{"jsmith":{"tier":"gold"}}]}`, "jsmith", `{"x":[`},
		// The dots of a key are no steps down.
		{at("sites."+detect.PathKey(site)+".ref", model.CatPaymentToken), "SELECT config->>'$.sites.\"" + site + "\".ref' AS v FROM tenants", madeRef, madeRef, ""},
		{at("sites."+detect.PathKey(site)+".ref", model.CatPaymentToken), "SELECT config->'$.sites.\"" + site + "\"' AS v FROM tenants", `{"ref":"` + madeRef + `","tier":"gold"}`, madeRef, "gold"},
		{at("sites."+detect.PathKey(site), model.CatPaymentToken), "WITH l AS (SELECT config->'$.sites' AS c FROM tenants) SELECT c->>'$.\"" + site + "\"' AS v FROM l", madeRef, madeRef, ""},
		{at("sites."+detect.PathKey(site), model.CatPaymentToken), "SELECT config->>'$.sites.example' AS v FROM tenants", "landing", "-", "landing"},

		{hidden, "SELECT config->>'$.source' AS v FROM tenants", "landing", "-", "landing"},
		{hidden, "WITH l AS (SELECT id, config AS c FROM tenants) SELECT c->>'$.source' AS v FROM l", "landing", "-", "landing"},
		{hidden, "SELECT JSON_OBJECT('id', id, 'x', config->>'$.remote') AS v FROM tenants", `{"id":7,"x":"gateway-7"}`, "gateway-7", ""},
	} {
		shown, _ := madeShows(t, configHarness(c.found), c.sql, "v", c.value)
		if strings.Contains(shown, c.gone) || !strings.Contains(shown, c.kept) {
			t.Errorf("%s: %s: %s shows as %s", c.found.Path, c.sql, c.value, shown)
		}
	}
}

// TestKeyShapes: whatever a key looks like, a path that names it hides what a
// plain SELECT does.
func TestKeyShapes(t *testing.T) {
	var keys []string
	for _, a := range []string{"shop", "Main", "J", "é", "x_", "17", "2026", "3f9a1c2b7d4e", "192.0.2.17"} {
		for _, sep := range []string{".", "-", " ", "_", ":", ".."} {
			for _, b := range []string{"office", "ref", "17", "2026-12-01", "a1b2c3d4", "example"} {
				keys = append(keys, a+sep+b)
			}
		}
	}
	const part = `{"ref":"` + madeRef + `","tier":"gold"}`
	for _, key := range keys {
		for _, shown := range []string{detect.PathKey(key), detect.HiddenKey} {
			h, doc := configHarness(at("sites."+shown+".ref", model.CatPaymentToken)), `{"sites":{"`+key+`":`+part+`}}`
			if plain, _ := madeShows(t, h, "SELECT config FROM tenants", "tenants.config", doc); strings.Contains(plain, madeRef) {
				continue // a label, or a key of digits
			}
			for sql, value := range map[string]string{
				`SELECT config->>'$.sites."` + key + `".ref' AS v FROM tenants`:                                       madeRef,
				`SELECT config->'$.sites."` + key + `"' AS v FROM tenants`:                                            part,
				`WITH w AS (SELECT config->'$.sites' AS c FROM tenants) SELECT c->>'$."` + key + `".ref' AS v FROM w`: madeRef,
				`SELECT JSON_OBJECT('id', id, 'site', config->'$.sites."` + key + `"') AS v FROM tenants`:             `{"id":7,"site":` + part + `}`,
			} {
				if got, _ := madeShows(t, h, sql, "v", value); strings.Contains(got, madeRef) {
					t.Errorf("with %s flagged, %s shows %s", "sites."+shown+".ref", sql, got)
				}
			}
		}
	}
}

// TestNumberedKeys: the scan shows a map's numbers as [], as it does a list's
// elements, and a JSON path that names one leads to what it flags there.
func TestNumberedKeys(t *testing.T) {
	h := configHarness(at("customers[].name", model.CatPersonName), at("users[].ref", model.CatPaymentToken))
	const user = `{"ref":"acct-7f31","tier":"gold"}`
	for _, c := range []struct{ sql, value, kept string }{
		{`WITH w AS (SELECT config->'$.customers' AS c FROM tenants) SELECT c->>'$."17".name' AS v FROM w`, madeName, ""},
		{`SELECT JSON_EXTRACT(config, '$.customers."17"', '$.customers."18"') AS v FROM tenants`, `[{"name":"Ada Lovelace","tier":"gold"}]`, "gold"},
		{`SELECT JSON_EXTRACT(config, '$.customers."17"', '$.room') AS v FROM tenants`, `[{"name":"Ada Lovelace","tier":"gold"},"B2"]`, "gold"},
		{`SELECT config->>'$.users."17".ref' AS v FROM tenants`, madeRef, ""},
		{`SELECT config->>'$.users."-5".ref' AS v FROM tenants`, madeRef, ""},
		{`SELECT config->'$.users."17"' AS v FROM tenants`, user, "gold"},
		{`SELECT JSON_OBJECT('id', id, 'user', config->'$.users."17"') AS v FROM tenants`, `{"id":7,"user":` + user + `}`, "gold"},
		{`SELECT j.v FROM tenants, JSON_TABLE(config, '$.users."17"' COLUMNS (v VARCHAR(99) PATH '$.ref')) j`, madeRef, ""},
		{`SELECT LEFT(config->'$.users."17"', 20) AS v FROM tenants`, user[:20], ""},
		{`SELECT config->>'$.password."17"' AS v FROM tenants`, madePass, ""},
		{`SELECT config->>'$.users."17".tier' AS v FROM tenants`, "gold", "gold"},
		{`SELECT config->>'$."17".tier' AS v FROM tenants`, "gold", "gold"},
	} {
		if shown, _ := madeShows(t, h, c.sql, "v", c.value); len(flaggedIn(shown)) > 0 || !strings.Contains(shown, c.kept) {
			t.Errorf("%s: %s shows as %s", c.sql, c.value, shown)
		}
	}
}

// TestKeysAndTypes: JSON_KEYS, JSON_SEARCH and JSON_TYPE say what a value is like. A
// name that the scan hides stays hidden however it's listed, and the others show
// under a key that says what its value holds.
func TestKeysAndTypes(t *testing.T) {
	h := configHarness(at("logins.(key hidden).ref", model.CatPaymentToken))
	const login = "alovelace 7"
	for _, c := range []struct{ sql, value, kept string }{
		{"SELECT JSON_KEYS(config, '$.logins') AS v FROM tenants", `["` + login + `"]`, ""},
		{"SELECT j.v FROM tenants, JSON_TABLE(JSON_KEYS(config, '$.logins'), '$[*]' COLUMNS (v VARCHAR(64) PATH '$')) j", login, ""},
		{"SELECT GROUP_CONCAT(j.k) AS v FROM tenants, JSON_TABLE(JSON_KEYS(config, '$.logins'), '$[*]' COLUMNS (k VARCHAR(64) PATH '$')) j", login + "," + login, ""},
		{"SELECT JSON_UNQUOTE(JSON_EXTRACT(JSON_KEYS(config, '$.logins'), '$[0]')) AS v FROM tenants", login, ""},
		{"SELECT UPPER(JSON_UNQUOTE(JSON_EXTRACT(JSON_KEYS(config->'$.logins'), '$[0]'))) AS v FROM tenants", strings.ToUpper(login), ""},
		{"SELECT COALESCE(JSON_KEYS(config->'$.logins'), 'none') AS v FROM tenants", "none", "none"},
		{"SELECT JSON_KEYS(JSON_OBJECTAGG(config->>'$.code.password', 1)) AS v FROM tenants", `["` + login + `"]`, ""}, // each once
		{"SELECT JSON_KEYS(JSON_SET(config, '$.seen', 1), '$.logins') AS v FROM tenants", `["` + login + `"]`, ""},
		{"SELECT JSON_SET(JSON_OBJECT('id', id), '$.logins', JSON_KEYS(config, '$.logins')) AS v FROM tenants", `{"id":3,"logins":["` + login + `"]}`, "3"},
		{"SELECT JSON_SEARCH(config, 'one', 'x%') AS v FROM tenants", `"$.logins.\"` + login + `\".ref"`, ""},
		{"SELECT JSON_SEARCH(config, 'all', 'x%') AS v FROM tenants", `["$.plan","$.logins.\"` + login + `\".ref"]`, ""},
		{"SELECT JSON_OBJECT('found', JSON_SEARCH(config, 'one', 'x%')) AS v FROM tenants", `{"found":"$.logins.\"` + login + `\".ref"}`, "found"},
		{"SELECT JSON_OBJECTAGG(JSON_SEARCH(config, 'one', 'x%'), 1) AS v FROM tenants", `{"\"$.logins.\\\"` + login + `\\\".ref\"":1}`, ""},
		{"SELECT IF(JSON_SEARCH(config, 'all', 'x%') IS NULL, config, NULL) AS v FROM tenants", `{"plan":"gold"}`, "gold"},

		{"SELECT JSON_KEYS(config->'$.billing_address') AS v FROM tenants", `["street","city"]`, `["street","city"]`},
		{"SELECT JSON_KEYS(config, '$.phone') AS v FROM tenants", `["home","work"]`, `["home","work"]`},
		{"SELECT j.v FROM tenants, JSON_TABLE(JSON_KEYS(config, '$.address'), '$[*]' COLUMNS (v VARCHAR(64) PATH '$')) j", "street", "street"},
		{"SELECT IFNULL(JSON_KEYS(config, '$.phone'), config->>'$.password') AS v FROM tenants", login, ""},
		{"SELECT IFNULL((SELECT JSON_KEYS(config, '$.phone')), config->>'$.password') AS v FROM tenants", login, ""},
		{"SELECT JSON_TYPE(config->'$.address') AS v FROM tenants", "OBJECT", "OBJECT"},
		{"SELECT JSON_TYPE(JSON_EXTRACT(config, '$.password')) AS v FROM tenants", "STRING", "STRING"},
		{"SELECT JSON_TYPE(config->'$.birth_date') AS v FROM tenants", "UNSIGNED INTEGER", "UNSIGNED INTEGER"},
	} {
		if shown, _ := madeShows(t, h, c.sql, "v", c.value); strings.Contains(strings.ToLower(shown), "alovelace") || !strings.Contains(shown, c.kept) {
			t.Errorf("%s: %s shows as %s", c.sql, c.value, shown)
		}
	}
}

// TestEveryRule has a statement for each rule that only it stops.
func TestEveryRule(t *testing.T) {
	for _, c := range []struct {
		what               string
		found              model.Finding
		sql, value, secret string
	}{
		{"hidden keys in a part", at("team.(key hidden).email", model.CatEmail), "SELECT config->'$.team' AS v FROM tenants", `{"jsmith":{"tier":"gold"}}`, "jsmith"},
		{"hidden keys in a built value", at("(key hidden).email", model.CatEmail), "SELECT JSON_OBJECT('x', config) AS v FROM tenants", `{"x":{"jsmith":{"tier":"gold"}}}`, "jsmith"},
		{"a map's keys by JSON_KEYS", at("members{}", model.CatUsername), "SELECT JSON_KEYS(config, '$.members') AS v FROM tenants", `["jsmith"]`, "jsmith"},
		{"hidden keys a wildcard leads to", at("days.mon.(key hidden).ref", model.CatPaymentToken), "SELECT config->'$.days.*' AS v FROM tenants", `[{"jsmith":{"tier":"gold"}}]`, "jsmith"},
		{"hidden keys under numbers", at("days[].(key hidden).ref", model.CatPaymentToken), "SELECT config->'$.days.*' AS v FROM tenants", `[{"jsmith":{"tier":"gold"}}]`, "jsmith"},
		{"hidden keys a wildcard leads to, in a built value", at("days.mon.(key hidden).ref", model.CatPaymentToken), "SELECT JSON_OBJECT('x', config->'$.days.*') AS v FROM tenants", `{"x":[{"jsmith":{"tier":"gold"}}]}`, "jsmith"},
		{"hidden keys by JSON_SEARCH", at("(key hidden).email", model.CatEmail), "SELECT JSON_SEARCH(config, 'one', '%x%') AS v FROM tenants", `"$.jsmith.email"`, "jsmith"},
		{"below where the scan's paths end", at("a.b.c.d.e.f.g.h", model.CatSecret), "SELECT config->>'$.a.b.c.d.e.f.g.h.i.j' AS v FROM tenants", madeRef, madeRef},
		{"a piece in a text of a part", at("job.data.ref", model.CatPaymentToken), "SELECT config->'$.job' AS v FROM tenants", `{"data":"run {\"ref\":\"acct-7f31\"} now"}`, madeRef},
		{"a whole value cut out of a text", at("smtp.ref", model.CatPaymentToken), "SELECT SUBSTRING_INDEX(config, '\"smtp\":', -1) AS v FROM tenants", `{"ref":"acct-7f31","host":"m"}`, madeRef},
		{"a list of numbers cut short", at("phones[]", model.CatPhone), "SELECT LEFT(config->'$.phones', 9) AS v FROM tenants", `[2105550123, 21`, "2105550123"},
		{"a list cut short by its new type", at("[][]", model.CatPersonName), "SELECT CAST(config AS CHAR(30)) AS v FROM tenants", `[[12,"Melusine Ashdown","gol`, "Ashdown"},
		{"a list cut short by CONVERT", at("[][]", model.CatPersonName), "SELECT CONVERT(config, CHAR(30)) AS v FROM tenants", `[[12,"Melusine Ashdown","gol`, "Ashdown"},
	} {
		if shown, _ := madeShows(t, configHarness(c.found), c.sql, "v", c.value); strings.Contains(shown, c.secret) {
			t.Errorf("%s: %s shows as %s", c.what, c.value, shown)
		}
	}
}

// TestStillShows are harmless values in ordinary statements that a rule here
// could take for others.
func TestStillShows(t *testing.T) {
	view := table("order_summary", "id int", "label varchar")
	view.Type = "VIEW"
	h := newHarness(false, append(madeFindings("tenants", "config"),
		model.Finding{Table: "activity_log", Column: "properties", Path: "(key hidden)", Category: model.CatIPAddress, Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Matched: 2},
		model.Finding{Table: "activity_log", Column: "properties", Path: "old.email", Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2},
		model.Finding{Table: "activity_log", Column: "properties", Path: "logins.(key hidden).ref", Category: model.CatPaymentToken, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2}),
		table("tenants", "id int", "plan varchar", "config longtext"), table("activity_log", "id int", "properties longtext"), table("orders", "id int", "meta longtext"),
		table("products", "id int", "prefs longtext"), table("users", "id int", "email varchar", "prefs longtext", "extra longtext", "raw longblob"), view)
	for _, c := range []struct{ sql, label, value, kept, gone string }{
		{"WITH s AS (SELECT id, label FROM order_summary) SELECT s.label, t.plan FROM s JOIN tenants t ON t.id = s.id", "s.label", "Order 1", "Order 1", "-"},
		{"SELECT x.label FROM (SELECT label FROM order_summary) x JOIN tenants t", "x.label", "Order 1", "Order 1", "-"},
		{"SELECT meta->>'$.shipping.method' AS name FROM orders", "name", "courier", "courier", "-"},
		// Not a person's name in the plain SELECT, for the keys above it.
		{"SELECT prefs->'$.dashboard.widgets' AS v FROM users", "v", `[{"name":"Open orders"}]`, "Open orders", "-"},
		{"SELECT JSON_OBJECT('id', id, 'v', prefs->'$.dashboard.widgets') AS v FROM users", "v", `{"id":7,"v":[{"name":"Open orders"}]}`, "Open orders", "-"},
		{"SELECT JSON_OBJECT('customer', prefs->'$.customer', 'items', prefs->'$.items') AS v FROM users", "v", `{"customer":{"name":"Ada"},"items":[{"name":"Blue mug"}]}`, "Blue mug", "Ada"},
		{"SELECT p.prefs->'$.variant' AS v FROM products p JOIN users u ON u.id = p.id", "v", `{"name":"Large, blue"}`, "Large, blue", "-"},
		// But it is where the statement also hands on a whole column.
		{"SELECT prefs->'$.dashboard.widgets' AS v FROM users UNION ALL SELECT extra FROM users", "v", `{"name":"Ada"}`, "", "Ada"},
		{"WITH w (a, b) AS (SELECT prefs->'$.dashboard.widgets', extra FROM users) SELECT b FROM w", "b", `{"name":"Ada"}`, "", "Ada"},
		{"SELECT JSON_OBJECT('w', prefs->'$.dashboard.widgets', 'x', extra) AS v FROM users", "v", `{"w":[],"x":{"name":"Ada"}}`, "", "Ada"},
		{"SELECT JSON_ARRAY(prefs->'$.dashboard.widgets', extra->'$') AS v FROM users", "v", `[[],{"name":"Ada"}]`, "", "Ada"},
		{"SELECT COALESCE(prefs->'$.dashboard.widgets', extra) AS v FROM users", "v", `{"name":"Ada"}`, "", "Ada"},
		{"SELECT JSON_ARRAY(prefs->'$.dashboard.widgets', CONVERT(raw USING utf8mb4)) AS v FROM users", "v", `[[],{"name":"Ada"}]`, "", "Ada"},
		// The name of the column's own table counts beside a joined one.
		{"SELECT u.extra->'$.x' AS v FROM users u JOIN products p ON p.id = u.id", "v", `{"name":"Ada"}`, "", "Ada"},
		// Beside a hidden key stand labels, such as old, which aren't hidden, and
		// objects, which hold values of their own.
		{"SELECT properties->>'$.old' AS v FROM activity_log", "v", "deleted", "deleted", "-"},
		{"SELECT JSON_VALUE(JSON_EXTRACT(properties, '$'), '$.old') AS v FROM activity_log", "v", "deleted", "deleted", "-"},
		{"SELECT properties->>'$.logins.billing.ref' AS v FROM activity_log", "v", "INV7", "INV7", "-"},
		{"SELECT properties->>'$.logins.jsmith.ref' AS v FROM activity_log", "v", "INV7", "", "INV7"},
		{"SELECT properties->'$.attributes' AS v FROM activity_log", "v", `{"status":"active","credit":125}`, `{"status":"active","credit":125}`, "-"},
		{"SELECT properties->'$.old' AS v FROM activity_log", "v", `{"status":"active","email":"ada@fixture-mail.gr"}`, `"status":"active"`, "ada@"},
		{"SELECT properties->>'$.ip' AS v FROM activity_log", "v", "192.0.2.17", "", "192.0.2.17"},
		{"SELECT properties->>'$.remote' AS v FROM activity_log", "v", "gateway-7", "", "gateway-7"},
	} {
		if shown, notes := madeShows(t, h, c.sql, c.label, c.value); !strings.Contains(shown, c.kept) || strings.Contains(shown, c.gone) {
			t.Errorf("%s: %s shows as %s %v", c.sql, c.value, shown, notes)
		}
	}
}

// TestManyPaths: a value made from hundreds of paths takes no longer for each
// of them, and the names and what the scan flags still count.
func TestManyPaths(t *testing.T) {
	var pairs, paths, object, list []string
	add := func(key, path, value string) {
		pairs, object = append(pairs, "'"+key+"', "+path), append(object, `"`+key+`":"`+value+`"`)
		paths, list = append(paths, path), append(list, value)
	}
	for i := range 400 {
		add(fmt.Sprint("f", i), fmt.Sprintf("config->>'$.f%d'", i), fmt.Sprint("value ", i))
	}
	add("p", "config->>'$.code.password'", madePass)
	for sql, value := range map[string]string{
		"SELECT JSON_OBJECT(" + strings.Join(pairs, ", ") + ") AS v FROM tenants":      "{" + strings.Join(object, ",") + "}",
		"SELECT CONCAT_WS(' | ', " + strings.Join(paths, ", ") + ") AS v FROM tenants": strings.Join(list, " | "),
	} {
		start := time.Now()
		out := madeHarness(false).r.Result(t.Context(), sql, []Column{{Name: "v", Type: "LONGTEXT"}}, slices.Repeat([][]Value{{text(value)}}, 200))
		if shown, _ := out.Rows[0][0].(string); strings.Contains(shown, madePass) {
			t.Errorf("%.30s: the password shows in %s", sql, shown)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%.30s: 400 paths and 200 rows took %v", sql, took)
		}
	}
}

// TestEveryFunction puts the column in each place a call can hold it, for
// each function prodmask knows and some it doesn't, and gives back the worst
// a server could: no flagged value shows.
func TestEveryFunction(t *testing.T) {
	const customer = `{"name":"Ada Lovelace"}`
	inJSON := func(s string) string {
		if s[0] == '{' || s[0] == '[' {
			return s
		}
		return strconv.Quote(s)
	}
	// gives is what a function of a kind can give of a value.
	gives := func(kind callKind, value string) []string {
		out := []string{value}
		if kind == 0 || kind == changes {
			out = append(out, "["+inJSON(value)+"]")
		}
		if kind&(builds|changes) != 0 {
			out = append(out, `{"x":`+inJSON(value)+`}`, `{"name":"a","x":[`+inJSON(value)+`]}`, `{`+strconv.Quote(value)+`:1}`, "1: "+value, value+","+value)
		}
		if kind&(starts|cuts|changes) != 0 {
			out = append(out, value[:len(value)*4/5], strings.ToUpper(value))
		}
		if kind&(cuts|changes) != 0 {
			for _, flagged := range flaggedIn(value) {
				at := strings.Index(value, flagged)
				out = append(out, flagged, value[at:], value[max(0, at-9):at+len(flagged)])
			}
		}
		return out
	}
	kinds := map[string]callKind{"REPLACE": changes, "REVERSE": changes, "JSON_KEY_VALUE": changes, "shop.left": changes}
	for name, kind := range callKinds {
		if name != "->" && name != "JSON_TABLE" && name != "COLUMNS" {
			kinds[name] = kind
		}
	}
	ran := 0
	for name, kind := range kinds {
		for _, c := range []struct {
			args  string
			value string   // what the function works on
			read  []string // what a JSON path beside it leads to
		}{
			{"config", madeDoc, nil},
			{"config, 1, 200", madeDoc, nil},
			{"id, config, 'x'", madeDoc, nil},
			{"config, '$'", madeDoc, []string{madeDoc}},
			{"config, '$.theme'", madeDoc, []string{"dark"}},
			{"config, '$.ref'", madeDoc, []string{madeRef, strconv.Quote(madeRef)}},
			{"config, '$.customer'", madeDoc, []string{customer}},
			{"config, '$.theme', '$.ref'", madeDoc, []string{`["dark","acct-7f31"]`}},
			{"config, '$.*'", madeDoc, []string{`["dark",` + customer + `,"acct-7f31"]`}},
			{"config, '$.x', config->>'$.ref'", madeRef, []string{madeDoc}},
			{"'{}', '$.x', config->'$.customer'", customer, nil},
			{"config->>'$.ref'", madeRef, nil},
			{"config->'$.customer'", customer, nil},
			{"config->'$'", madeDoc, nil},
			{"JSON_QUERY(config, '$.customer'), '$.name'", customer, []string{madeName}},
			{"RIGHT(config, 120)", madeDoc[len(madeDoc)-120:], nil},
			{"(SELECT config FROM tenants LIMIT 1)", madeDoc, nil},
			{"j.part", customer, nil},
			{"j.part, '$.seen', 1", customer, nil},
		} {
			from := " AS v FROM tenants"
			if strings.HasPrefix(c.args, "j.") {
				from += ", JSON_TABLE(config, '$' COLUMNS (part JSON PATH '$.customer')) j"
			}
			answers := gives(kind, c.value)
			switch {
			case kind == reads:
				answers = c.read
			case kind == changes:
				answers = append(answers, c.read...)
			case kind == cuts && strings.Contains(c.args, ", 1, "): // from its start
				answers = gives(starts, c.value)
			case name == "JSON_KEYS" || name == "JSON_LENGTH" || name == "JSON_EXISTS": // only say something of it
				answers = nil
			}
			for _, value := range answers {
				ran++
				sql := "SELECT " + name + "(" + c.args + ")" + from
				if shown, _ := madeShows(t, madeHarness(false), sql, "v", value); len(flaggedIn(shown)) > 0 {
					t.Errorf("%s: %s shows as %s", sql, value, shown)
				}
			}
		}
	}
	// A path reads from what each function builds or edits as it does from the
	// column, whatever reads it.
	reads := []struct{ sql, label string }{
		{"SELECT JSON_EXTRACT(%s, '%s') AS v FROM tenants", "v"},
		{"SELECT JSON_OBJECT('z', JSON_EXTRACT(%s, '%s')) AS v FROM tenants", "v"},
		{"SELECT JSON_QUERY(%s, '%s') AS v FROM tenants", "v"},
		{"SELECT j.v FROM tenants, JSON_TABLE(%s, '$' COLUMNS (v JSON PATH '%s')) j", "j.v"},
		{"SELECT j.v FROM tenants, JSON_TABLE(%s, '%s' COLUMNS (v JSON PATH '$')) j", "j.v"},
		{"SELECT j.v FROM tenants, JSON_TABLE(%s, '$' COLUMNS (NESTED PATH '%s' COLUMNS (v JSON PATH '$'))) j", "j.v"},
	}
	built := map[string]string{
		"$.x": madeDoc, "$.x.ref": madeRef, `$."x"."ref"`: madeRef, "$[0].ref": madeRef, "$.x.y.ref": madeRef, "$**.ref": `["acct-7f31","A-17"]`,
		"$.x.customer": customer, "$.x.customer.name": madeName, "$.x.y.customer": customer, "$.x.*": `["dark","acct-7f31"]`, "$.*": "[" + madeDoc + "]", "$.*.*": `["acct-7f31"]`,
	}
	edited := map[string]string{"$": madeDoc, "$.ref": madeRef, "$.smtp": madeSMTP, "$.smtp.pass": madePass, "$.customer": customer,
		"$.*": `["light",` + customer + `,"acct-7f31"]`, "$**.ref": `["acct-7f31","A-17"]`}
	for name, kind := range kinds {
		for args, paths := range map[string]map[string]string{
			"config": built, "'x', config": built, "id, 1, 'x', config": built, "'{}', '$.x', config": built,
			"JSON_OBJECT('x', config)": built, "'x', JSON_OBJECT('y', config)": built,
			"config, '$.theme'": edited, "config, '$.theme', 'light'": edited, `config, '{"seen":1}'`: edited,
		} {
			reads := reads
			if kind&(builds|edits) == 0 {
				if reads = reads[:2]; !strings.Contains(args, "JSON_OBJECT") {
					continue
				}
			}
			for path, value := range paths {
				for _, read := range reads {
					ran++
					answer := value
					if strings.HasPrefix(read.sql, "SELECT JSON_OBJECT") {
						answer = `{"z":` + inJSON(value) + `}`
					}
					sql := fmt.Sprintf(read.sql, name+"("+args+")", path)
					if shown, _ := madeShows(t, madeHarness(false), sql, read.label, answer); len(flaggedIn(shown)) > 0 {
						t.Errorf("%s: %s shows as %s", sql, answer, shown)
					}
				}
			}
		}
	}
	if ran < 11000 {
		t.Errorf("%d cases ran", ran)
	}
}
