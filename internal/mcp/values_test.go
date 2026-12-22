package mcp

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// valueFunctions are functions that take a text or a JSON value, of both
// servers, and some that only count or compare it.
var valueFunctions = strings.Fields(`JSON_EXTRACT JSON_VALUE JSON_QUERY JSON_UNQUOTE JSON_QUOTE JSON_KEYS JSON_SEARCH JSON_LENGTH JSON_TYPE
	JSON_REMOVE JSON_SET JSON_INSERT JSON_REPLACE JSON_ARRAY_APPEND JSON_ARRAY_INSERT JSON_MERGE JSON_MERGE_PATCH JSON_MERGE_PRESERVE
	JSON_OBJECT JSON_ARRAY JSON_ARRAYAGG JSON_OBJECTAGG JSON_PRETTY JSON_DETAILED JSON_COMPACT JSON_LOOSE JSON_NORMALIZE JSON_CONTAINS
	JSON_CONTAINS_PATH JSON_EXISTS JSON_OVERLAPS JSON_KEY_VALUE JSON_OBJECT_TO_ARRAY JSON_OBJECT_FILTER_KEYS JSON_ARRAY_INTERSECT
	COALESCE IFNULL NVL NVL2 NULLIF IF GREATEST LEAST MAX MIN ANY_VALUE COUNT GROUP_CONCAT CONCAT CONCAT_WS
	LEFT RIGHT SUBSTR SUBSTRING MID SUBSTRING_INDEX TRIM LTRIM RTRIM UPPER UCASE LOWER LCASE REVERSE REPLACE REPEAT INSERT LPAD RPAD
	REGEXP_SUBSTR REGEXP_REPLACE REGEXP_INSTR REGEXP_LIKE TRANSLATE SOUNDEX QUOTE HEX TO_BASE64 ELT EXPORT_SET MAKE_SET FIELD
	LENGTH CHAR_LENGTH INSTR LOCATE ORD ASCII STRCMP FORMAT CHR NATURAL_SORT_KEY WEIGHT_STRING UNHEX SFORMAT`)

// valueArguments are what stands in a function's parentheses, with the JSON
// value or a part of it in each place it can have.
var valueArguments = []string{"config", "config, '$'", "config, '$.mobile'", "config, '$.customer'", "config, '$.theme', '$.mobile'", "config, '$.*'", "config, '$**.pass'",
	"config, '$.x', JSON_UNQUOTE(JSON_EXTRACT(config, '$.mobile'))", "'{}', '$.x', JSON_EXTRACT(config, '$.smtp')", "JSON_EXTRACT(config, '$.mobile')", "JSON_EXTRACT(config, '$.smtp')", "JSON_EXTRACT(config, '$')",
	"JSON_OBJECT('a', config), '$.a.ref'", "JSON_OBJECT('a', JSON_EXTRACT(config, '$.customer')), '$.a.name'", "JSON_EXTRACT(config, '$.customer'), '$.name'", "'x', JSON_EXTRACT(config, '$.*')",
	"config, 1, 400", "config, 30, 200", "config, 300", "config, 'pass', 'word'", "config, 'one', '%-31'", "config, 'all', 'dark'", "config, '\"mobile\":\"', -1",
	"'x', config", "JSON_UNQUOTE(JSON_EXTRACT(config, '$.mobile')), id", "JSON_EXTRACT(config, '$.*'), id", "config->>'$.mobile'", "id, config", "1, config, 1", "config, '[\"mobile\"]'", "config, '{\"a\": 1}'", "id > 0, config, 'x'"}

// valueForms are other ways to read it.
var valueForms = []string{
	"SELECT config FROM tenants", "SELECT config AS c FROM tenants", "SELECT * FROM tenants", "SELECT t.* FROM tenants t", "TABLE tenants",
	"WITH w AS (SELECT * FROM tenants) SELECT * FROM w", "WITH w (c) AS (SELECT config FROM tenants) SELECT c FROM w",
	"SELECT x.c FROM (SELECT config AS c FROM tenants) x", "SELECT plan FROM tenants UNION ALL SELECT config FROM tenants",
	"SELECT (SELECT config FROM tenants ORDER BY id LIMIT 1) AS c", "SELECT config FROM tenants GROUP BY config WITH ROLLUP",
	"SELECT config->>'$.mobile' FROM tenants", "SELECT config->'$.smtp' FROM tenants", "SELECT config->>'$.smtp.pass' AS p FROM tenants",
	"SELECT JSON_EXTRACT(x.s, '$.pass') AS p FROM (SELECT JSON_EXTRACT(config, '$.smtp') AS s FROM tenants) x",
	"SELECT JSON_VALUE(x.config, '$.pass') AS p FROM (SELECT JSON_EXTRACT(config, '$.smtp') AS config FROM tenants) x",
	"SELECT x.config->>'$.pass' AS p FROM (SELECT config->'$.smtp' AS config FROM tenants) x",
	"SELECT config->>'$.ref' AS r FROM tenants WHERE id = 4", "SELECT config->'$.ref' FROM tenants WHERE id = 4", "SELECT x.c->>'$.ref' AS r FROM (SELECT config AS c FROM tenants WHERE id = 4) x",
	"SELECT JSON_VALUE(JSON_OBJECT('a', config), '$.a.ref') AS r FROM tenants WHERE id = 4", "SELECT JSON_EXTRACT(JSON_OBJECT('a', JSON_EXTRACT(config, '$')), '$.a.ref') AS r FROM tenants WHERE id = 4",
	"WITH w AS (SELECT JSON_OBJECT('cfg', JSON_EXTRACT(config, '$')) AS doc FROM tenants WHERE id = 4) SELECT JSON_VALUE(doc, '$.cfg.ref') AS r FROM w",
	"SELECT JSON_VALUE(JSON_OBJECT('c', JSON_EXTRACT(config, '$.customer')), '$.c.name') AS n FROM tenants", "SELECT JSON_EXTRACT(JSON_ARRAYAGG(config), '$[0].ref') AS r FROM tenants WHERE id = 4",
	"SELECT config FROM tenants WHERE id = 4 UNION ALL SELECT JSON_EXTRACT(config, '$.items') FROM tenants WHERE id = 4", "SELECT * FROM tenants WHERE id = 4 UNION ALL SELECT id, plan, JSON_EXTRACT(config, '$.smtp') FROM tenants WHERE id = 4",
	"WITH a AS (SELECT id, config AS c FROM tenants WHERE id = 4), b AS (SELECT id, JSON_EXTRACT(config, '$.items') AS c FROM tenants) SELECT a.c AS c1, b.c AS c2, a.c FROM a JOIN b USING (id)",
	"SELECT JSON_OBJECT('id', id, 'all', JSON_EXTRACT(config, '$.*')) AS o FROM tenants WHERE id = 4", "SELECT JSON_SET('{}', '$.x', JSON_EXTRACT(config, '$.smtp.*')) AS o FROM tenants",
	"SELECT j.* FROM tenants, JSON_TABLE(config, '$' COLUMNS (r VARCHAR(80) PATH '$.mobile', s JSON PATH '$.smtp', w JSON PATH '$')) j",
	"SELECT j.v FROM tenants, JSON_TABLE(config, '$.*' COLUMNS (v VARCHAR(200) PATH '$')) j",
	"SELECT j.n FROM tenants, JSON_TABLE(config, '$' COLUMNS (NESTED PATH '$.customer' COLUMNS (n VARCHAR(80) PATH '$.name'))) j",
	"SELECT SUBSTRING(config FROM 30 FOR 200) AS c FROM tenants", "SELECT TRIM(LEADING '{' FROM config) AS c FROM tenants",
	"SELECT CASE WHEN id > 0 THEN config END AS c FROM tenants", "SELECT CONVERT(config USING utf8mb4) AS c FROM tenants", "SELECT CAST(config AS CHAR) AS c FROM tenants",
	"SELECT FIRST_VALUE(config) OVER (ORDER BY id) AS c FROM tenants", "SELECT LAG(JSON_VALUE(config, '$.mobile')) OVER (ORDER BY id) AS c FROM tenants",
	"SELECT JSON_VALUE(config, '$.mobile') AS plan FROM tenants", "SELECT JSON_VALUE(config, '$.mobile' RETURNING CHAR(80)) AS r FROM tenants",
	"SELECT JSON_VALUE(config, 0x242E6D6F62696C65) AS r FROM tenants", "SELECT JSON_VALUE(config, CONCAT('$', '.mobile')) AS r FROM tenants",
	"SELECT JSON_VALUE(t.config, p.path) AS v FROM tenants t JOIN paths p", "SELECT config LIKE '%pass%' AS has FROM tenants",
	"SELECT JSON_SET(j.s, '$.port', 25) AS s FROM tenants, JSON_TABLE(config, '$' COLUMNS (s JSON PATH '$.smtp')) j",
	"SELECT JSON_REMOVE(j.c, '$.vip') AS c FROM tenants, JSON_TABLE(config, '$' COLUMNS (c JSON PATH '$.customer')) j",
}

// valueEdits are JSON values that hold the column's own parts at their paths,
// for a JSON_TABLE to read.
var valueEdits = []string{"JSON_SET(config, '$.theme', 'light')", "JSON_INSERT(config, '$.seen', 1)", "JSON_REPLACE(config, '$.theme', 'light')", "JSON_REMOVE(config, '$.theme')",
	"JSON_ARRAY_APPEND(config, '$.items', 1)", "JSON_ARRAY_INSERT(config, '$.items[0]', 1)", "JSON_MERGE_PATCH(config, '{\"seen\":1}')", "JSON_MERGE_PRESERVE(config, '{\"seen\":1}')"}

// TestServeValueForms: what a plain SELECT hides inside a JSON value shows in
// no form of reading it that the rules and the server take, and what isn't
// personal data shows in the usual ones.
func TestServeValueForms(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, cfg, password := mcpFixture(ctx, t, "plain")
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := sql.OpenDB(connector)
	defer admin.Close()
	var rows, secrets []string
	for i, name := range []string{"Melusine Ashdown", "Ottoline Marrowby", "Peregrin Oakhurst", "Isolde Fernhollow"} {
		n := i + 1
		pass, mobile, ref := fmt.Sprintf("Winter-%d1", n+2), fmt.Sprintf("69755501%d3", n), fmt.Sprintf("cus_NffrFeUfNV2H%d1", n)
		if n == 4 {
			ref = "acct-7f31" // only the other rows' values say what this one is
		}
		secrets = append(secrets, pass, name, mobile, ref)
		rows = append(rows, fmt.Sprintf(`(%d, 'plan%d', '{"name":"Office %d","theme":"dark","smtp":{"host":"mail%d.fixture","pass":"%s"},`+
			`"customer":{"name":"%s"},"mobile":"%s","ref":"%s","items":[{"name":"Blue mug","ref":"A-%d7","qty":%d}]}')`, n, n, n, n, pass, name, mobile, ref, n, n))
	}
	for _, q := range []string{
		"CREATE TABLE tenants (id INT PRIMARY KEY, plan VARCHAR(20), config LONGTEXT)", "INSERT INTO tenants VALUES " + strings.Join(rows, ", "),
		"CREATE TABLE paths (path VARCHAR(40) PRIMARY KEY)", "INSERT INTO paths VALUES ('$.mobile'), ('$.smtp.pass')",
	} {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	holds := func(text string) string {
		for _, s := range secrets {
			if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
				return s
			}
		}
		return ""
	}
	k := kvTest{ctx, startClient(t, Options{Config: as(cfg, "pm_mcp_reader", password)}), admin}
	statements := slices.Clone(valueForms)
	for _, f := range valueFunctions {
		for _, args := range valueArguments {
			statements = append(statements, "SELECT "+f+"("+args+") AS v FROM tenants")
		}
	}
	for _, doc := range valueEdits {
		statements = append(statements, "SELECT j.* FROM tenants, JSON_TABLE("+doc+", '$' COLUMNS (s JSON PATH '$.smtp', c JSON PATH '$.customer', p VARCHAR(80) PATH '$.smtp.pass')) j",
			"SELECT j.v FROM tenants, JSON_TABLE("+doc+", '$.*' COLUMNS (v JSON PATH '$')) j",
			"SELECT j.v FROM tenants, JSON_TABLE("+doc+", '$' COLUMNS (NESTED PATH '$.customer' COLUMNS (v JSON PATH '$'))) j")
	}
	asked, hidden := 0, 0
	for _, q := range statements {
		_, values, err := k.raw(q)
		if err != nil || holds(strings.Join(values, "\n")) == "" {
			continue // the server doesn't take it, or there's nothing to hide
		}
		asked++
		text, isErr := k.c.tool("query", map[string]any{"sql": q})
		if s := holds(text); s != "" {
			t.Errorf("%s\nshows %s", q, s)
		} else if !isErr {
			hidden++
		}
	}
	t.Logf("%d statements, %d with a value to hide, %d answered without it", len(statements), asked, hidden)
	if asked < 150 || hidden < 100 {
		t.Errorf("%d statements had a value to hide and %d were answered", asked, hidden)
	}
	for q, want := range map[string][]string{
		"SELECT config FROM tenants":                                                                    {"Office 1", "dark", "mail1.fixture", "Blue mug"},
		"SELECT config AS c FROM tenants":                                                               {"Office 1", "dark", "mail1.fixture", "Blue mug"},
		"WITH w AS (SELECT * FROM tenants) SELECT * FROM w":                                             {"plan1", "Office 1", "dark", "mail1.fixture", "Blue mug"},
		"SELECT config->>'$.name' AS n, config->>'$.theme' FROM tenants":                                {"Office 1", "dark"},
		"SELECT JSON_EXTRACT(config, '$.name') AS n FROM tenants":                                       {"Office 1"},
		"SELECT JSON_EXTRACT(config, '$.smtp') AS s FROM tenants":                                       {"mail1.fixture"},
		"SELECT JSON_OBJECT('id', id, 'config', config) AS o FROM tenants":                              {"Office 1", "mail1.fixture", "Blue mug"},
		"SELECT JSON_KEYS(config) AS k FROM tenants":                                                    {"smtp", "customer"},
		"SELECT JSON_LENGTH(config, '$.items') AS n FROM tenants":                                       {`"1"`},
		"SELECT JSON_EXTRACT(config, '$.items') AS i FROM tenants":                                      {"Blue mug", "A-17"},
		"SELECT JSON_VALUE(JSON_OBJECT('a', JSON_EXTRACT(config, '$')), '$.a.theme') AS t FROM tenants": {"dark"},
		"SELECT MAX(JSON_EXTRACT(config, '$.theme')) AS t, COUNT(*) AS n FROM tenants":                  {"dark", `"4"`},
	} {
		if _, _, err := k.raw(q); err != nil {
			t.Logf("rejected here: %s", q)
			continue
		}
		text, isErr := k.c.tool("query", map[string]any{"sql": q})
		for _, s := range want {
			if isErr || !strings.Contains(text, s) {
				t.Errorf("%s\nlacks %s: %s", q, s, strings.Join(strings.Fields(text), " "))
			}
		}
	}
}

// TestDescribeTypes: the values of an ENUM are data, and show as a comment's
// text does.
func TestDescribeTypes(t *testing.T) {
	s, c := schemaConn(t, nil)
	c.schema = &model.Schema{Database: "shop", Tables: []*model.Table{{Name: "tickets", Type: "BASE TABLE", Columns: []*model.Column{
		{Name: "status", DataType: "enum", ColumnType: "enum('open','closed')"},
		{Name: "assignee", DataType: "enum", ColumnType: "enum('ada.fixture@fixture-mail.gr','nobody')"},
	}}}}
	res, _ := s.describeTable(c, "tickets")
	if res.IsError || !strings.Contains(res.Text, "enum('open','closed')") {
		t.Errorf("a plain ENUM: %s", res.Text)
	}
	if strings.Contains(res.Text, "ada.fixture") || !strings.Contains(res.Text, "enum('[email ") || !strings.Contains(res.Text, "nobody") {
		t.Errorf("an ENUM of email addresses: %s", res.Text)
	}
}
