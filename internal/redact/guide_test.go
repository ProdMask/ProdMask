package redact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// TestGuide reads values as docs/coding-agents.md says they show: each case
// is a sentence of the guide, with a statement that it speaks of.
func TestGuide(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "coding-agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	guide := string(b)
	tenants := madeHarness(false)
	people := newHarness(false, []model.Finding{
		{Table: "people", Column: "doc", Path: "birth_year", Category: model.CatDateOfBirth, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2},
	}, table("people", "id int", "doc longtext"), table("files", "id int", "data blob"), table("reports", "id int", "totals longtext"))
	users := newHarness(false, []model.Finding{
		{Table: "users", Column: "email", Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 2},
	}, table("users", "id int", "email varchar", "preferences longtext"))
	view := table("meta_view", "meta_key varchar", "meta_value longtext")
	view.Type = "VIEW"
	keys := newHarness(false, []model.Finding{
		{Table: "wp_usermeta", Column: "meta_key", MetaKey: "um_email_as_username_*", KeyName: true, Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 1},
	}, table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext"), view)
	apiKey := "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	for _, c := range []struct {
		says         string // in the guide
		h            *harness
		sql          string
		cols         []string
		row          []string
		hides, shows []string
	}{
		{"becomes a token, and the rest shows", tenants, "SELECT config FROM tenants", []string{"tenants.config LONGTEXT"}, []string{madeDoc},
			[]string{madePass, madeName, madeRef}, everything},
		{"`SELECT preferences AS prefs FROM users` gives one token for each whole value", users, "SELECT preferences AS prefs FROM users",
			[]string{"users.prefs LONGTEXT"}, []string{`{"theme":"dark"}`}, []string{"dark"}, []string{"[email "}},
		{"by a function such as `MAX`", tenants, "SELECT MAX(config) AS c FROM tenants", []string{"c LONGTEXT"}, []string{madeDoc},
			[]string{madePass, madeName, madeRef}, everything},
		{"as in `config->>'$.smtp.pass'`", tenants, "SELECT config->>'$.smtp.pass' AS p FROM tenants", []string{"p LONGTEXT"}, []string{madePass}, []string{madePass}, nil},
		{"or a part taken out by a JSON path", tenants, "SELECT config->'$.smtp' AS p FROM tenants", []string{"p JSON"}, []string{madeSMTP}, []string{madePass}, []string{"mail.fixture"}},
		{"such as `password`, counts even where the sample didn't have it", people, "SELECT totals, JSON_ARRAY(totals->'$.a.password') FROM reports",
			[]string{"reports.totals LONGTEXT", "JSON_ARRAY(totals->'$.a.password') JSON"}, []string{`{"a":{"password":"Winter-2031"}}`, `["Winter-2031"]`}, []string{"Winter-2031"}, nil},
		{"or taken by its path into a column of its own, the key's name still counts", people, "SELECT totals->>'$.a.password' AS v FROM reports",
			[]string{"v LONGTEXT"}, []string{"Winter-2031"}, []string{"Winter-2031"}, nil},
		{"A PHP class's name shows where it has three parts or more and each starts with a capital, such as `App\\Jobs\\SendInvoice` under a Laravel job's `displayName`", people, "SELECT totals->>'$.displayName' AS job FROM reports",
			[]string{"job LONGTEXT"}, []string{`App\Jobs\SendInvoice`}, nil, []string{`App\Jobs\SendInvoice`}},
		{"all of it becomes tokens, as `id` does in `JSON_OBJECT('id', id, 'pass', config->>'$.smtp.pass')`", tenants, "SELECT JSON_OBJECT('id', id, 'pass', config->>'$.smtp.pass') AS v FROM tenants",
			[]string{"v JSON"}, []string{`{"id":4711,"pass":"` + madePass + `"}`}, []string{madePass, "4711"}, nil},
		{"Where one result column is made from several things and one is a path to something flagged", tenants,
			"SELECT JSON_EXTRACT(config, '$.theme', '$.ref') AS v FROM tenants", []string{"v JSON"}, []string{`["dark","acct-7f31"]`}, []string{madeRef, "dark"}, nil},
		{"whatever stands under the same last key as something flagged does too", tenants,
			"SELECT JSON_OBJECT('id', id, 'config', config) AS v FROM tenants", []string{"v JSON"}, []string{`{"id":1,"config":` + madeDoc + `}`},
			[]string{madePass, madeName, madeRef, "A-17"}, []string{"North office", "dark", "mail.fixture", "Blue mug"}},
		{"Where a key's own name holds personal data, as `um_email_as_username_…` does, a token stands in its place", keys,
			"SELECT meta_key, meta_value FROM wp_usermeta", []string{"wp_usermeta.meta_key VARCHAR", "wp_usermeta.meta_value LONGTEXT"},
			[]string{"um_email_as_username_adafixture-mailgr", "1"}, []string{"adafixture"}, []string{"um_email_as_username_["}},
		{"as values and as keys", people, "SELECT totals FROM reports", []string{"reports.totals LONGTEXT"}, []string{`{"ada@fixture-mail.gr":3}`}, []string{"ada@"}, []string{":3}"}},
		{"`LEFT(config, 200)` and `REPLACE(config, …)` are such text", tenants, "SELECT LEFT(config, 200), REPLACE(config, 'dark', 'light') FROM tenants",
			[]string{"LEFT(config, 200) VARCHAR", "REPLACE(config, 'dark', 'light') LONGTEXT"}, []string{madeDoc, madeDoc}, append([]string{madePass, madeName, madeRef}, everything...), []string{Withheld}},
		{"a token in a number's place has no quotes", people, "SELECT doc FROM people", []string{"people.doc LONGTEXT"}, []string{`{"birth_year":1984,"n":5}`}, []string{"1984"}, []string{`"birth_year":[`, `],"n":5}`}},
		{"An empty value stays empty", tenants, "SELECT config FROM tenants", []string{"tenants.config LONGTEXT"}, []string{`{"smtp":{"pass":""}}`}, nil, []string{`{"smtp":{"pass":""}}`}},
		{"What the scan flags inside a JSON or PHP-serialized value stays replaced there", tenants, "SELECT x.n FROM (SELECT config AS n FROM tenants) x",
			[]string{"x.n LONGTEXT"}, []string{madeDoc}, []string{madePass, madeName, madeRef}, everything},

		// What it doesn't catch.
		{"such as `CAST(doc->>'$.birth_year' AS UNSIGNED) AS y`", people, "SELECT CAST(doc->>'$.birth_year' AS UNSIGNED) AS y FROM people", []string{"y BIGINT"}, []string{"1984"}, nil, []string{"1984"}},
		{"as the wildcard in `config->'$.smtp.*'` does", people, "SELECT totals->'$.a.*' AS v FROM reports", []string{"v JSON"},
			[]string{`["Winter-2031"]`}, nil, []string{"Winter-2031"}},
		{"such as `{\"Ada Lovelace\": {\"email\": …}}`", people, "SELECT totals FROM reports", []string{"reports.totals LONGTEXT"},
			[]string{`{"Ada Lovelace": {"email": "ada@fixture-mail.gr"}}`}, []string{"ada@"}, []string{"Ada Lovelace"}},
		{"it doesn't see that one reads a key/value table", keys, "SELECT meta_key, meta_value FROM meta_view", []string{"meta_view.meta_key VARCHAR", "meta_view.meta_value LONGTEXT"},
			[]string{"first_name", "Ada"}, nil, []string{"Ada"}},
		{"as with `CONVERT(data USING utf8mb4)`", people, "SELECT CONVERT(data USING utf8mb4) AS d FROM files", []string{"d LONGTEXT"},
			[]string{`{"email":"ada@fixture-mail.gr","ref":"acct-7f31"}`}, []string{"ada@"}, []string{madeRef}},

		// A prodmask Pro copy.
		{"a password someone typed included", madeHarness(true), "SELECT config FROM tenants", []string{"tenants.config LONGTEXT"},
			[]string{`{"smtp":{"pass":"Winter-2031"},"key":"` + apiKey + `"}`}, []string{apiKey}, []string{madePass}},
	} {
		if !strings.Contains(guide, c.says) {
			t.Errorf("the guide doesn't say %q", c.says)
		}
		var row []Value
		for _, v := range c.row {
			row = append(row, text(v))
		}
		out := c.h.run(c.sql, c.cols, row)
		var shown strings.Builder
		for _, v := range out.Rows[0] {
			s, _ := v.(string)
			shown.WriteString(s + "\n")
		}
		holds(t, c.says, shown.String(), c.hides, c.shows)
	}
}
