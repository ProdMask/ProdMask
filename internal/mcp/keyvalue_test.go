package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// What the notes say of a column that's withheld, after its label and count:
// for shop_usermeta and shop_postmeta, and for shop_settings.
const (
	madeWords   = "(made from a key/value table's values; select meta_key and meta_value straight from the table)"
	dottedWords = "(its name can't be told from a table's column; give it a label without a dot)"
	rekeyWords  = "(renamed: a key/value table's text column; select meta_key and meta_value by their own names)"
	noKeyWords  = "(select meta_key beside meta_value)"
	setWords    = "(made from a key/value table's values; select key and value straight from the table)"
	resetWords  = "(renamed: a key/value table's text column; select key and value by their own names)"
	noSetWords  = "(select key beside value)"
	nullWords   = "(its row has no key to judge it by)"
	lostWords   = "(prodmask can't tell where this column comes from, and the statement reads a key/value table; " +
		"give the column a label, or select it straight from its table)"
)

// planted are the values the key/value tables hold that no answer may show.
var planted = []string{"Melusine", "Ottoline", "Peregrin", "melodrift", "ottertide", "pipwillow",
	"9 Thistledown Row", "14 Fernhollow Lane", "3 Quillwater Mews"}

func holdsPlanted(text string) bool {
	return slices.ContainsFunc(planted, func(p string) bool { return strings.Contains(text, p) })
}

// kvFixture is mcpFixture with a small shop: key/value tables over its users
// and orders, and one of settings with columns named like keywords and a row
// without a key; the orders, a plain table of people, one of topics, a view
// over each, and one of mails with columns named like keywords; and a table
// of scores keyed by people's names, which judging takes for a plain one. It
// returns the config the server gets and an admin's connection that names
// columns as the server's does.
func kvFixture(ctx context.Context, t *testing.T) (*mysql.Config, *sql.DB) {
	t.Helper()
	_, cfg, password := mcpFixture(ctx, t, "plain")
	adminCfg := cfg.Clone()
	adminCfg.ColumnsWithAlias = true
	connector, err := mysql.NewConnector(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := sql.OpenDB(connector)
	t.Cleanup(func() { admin.Close() })
	for _, q := range []string{
		"CREATE TABLE shop_usermeta (umeta_id INT PRIMARY KEY, user_id INT, meta_key VARCHAR(255), meta_value LONGTEXT)",
		`INSERT INTO shop_usermeta VALUES
			(1, 1, 'first_name', 'Melusine'), (2, 1, 'nickname', 'melodrift'), (3, 1, 'billing_address_1', '9 Thistledown Row'),
			(4, 1, 'color_scheme', 'midnight'), (5, 1, 'active', '1'),
			(6, 2, 'first_name', 'Ottoline'), (7, 2, 'nickname', 'ottertide'), (8, 2, 'billing_address_1', '14 Fernhollow Lane'),
			(9, 2, 'active', '1'),
			(10, 3, 'first_name', 'Peregrin'), (11, 3, 'nickname', 'pipwillow'), (12, 3, 'billing_address_1', '3 Quillwater Mews'),
			(13, 3, 'active', '0')`,
		"CREATE TABLE shop_postmeta (meta_id INT PRIMARY KEY, post_id INT, meta_key VARCHAR(255), meta_value LONGTEXT)",
		`INSERT INTO shop_postmeta VALUES
			(1, 1, '_order_total', '120.50'), (2, 1, '_billing_first_name', 'Melusine'),
			(3, 2, '_order_total', '30.25'), (4, 2, '_billing_first_name', 'Ottoline'),
			(5, 3, '_order_total', '80'), (6, 3, '_billing_first_name', 'Peregrin')`,
		"CREATE TABLE shop_settings (id INT PRIMARY KEY, `key` VARCHAR(80), value TEXT, `order` INT, `group` VARCHAR(40))",
		`INSERT INTO shop_settings VALUES (1, 'contact_name', 'Melusine', 1, 'site'), (2, 'contact_address', '9 Thistledown Row', 2, 'site'),
			(3, 'nickname', 'melodrift', 3, 'admin'), (4, NULL, 'Peregrin', 4, 'admin')`,
		"CREATE TABLE shop_mails (id INT PRIMARY KEY, `from` VARCHAR(40), `table` VARCHAR(40))",
		"INSERT INTO shop_mails VALUES (1, 'desk', 'orders'), (2, 'desk', 'refunds'), (3, 'depot', 'orders')",
		"CREATE TABLE shop_posts (id INT PRIMARY KEY, post_date DATETIME, post_status VARCHAR(20), post_title VARCHAR(80))",
		`INSERT INTO shop_posts VALUES (1, '2026-10-03 09:00:00', 'completed', 'Autumn offers'),
			(2, '2026-10-20 12:30:00', 'completed', 'Winter hours'), (3, '2026-11-05 18:15:00', 'pending', 'Gift cards')`,
		"CREATE TABLE shop_customers (id INT PRIMARY KEY, first_name VARCHAR(40), street_address VARCHAR(80), status VARCHAR(20))",
		"INSERT INTO shop_customers VALUES (1, 'Melusine', '9 Thistledown Row', 'active'), (2, 'Ottoline', '14 Fernhollow Lane', 'closed')",
		"CREATE TABLE shop_topics (id INT PRIMARY KEY, topic VARCHAR(80))",
		"INSERT INTO shop_topics VALUES (1, 'shipping'), (2, 'returns')",
		"CREATE TABLE shop_scores (id INT PRIMARY KEY, meta_key VARCHAR(80), meta_value VARCHAR(80))",
		"INSERT INTO shop_scores VALUES (1, 'Corvin Ashdown', 'green'), (2, 'Isolde Marrowby', 'blue'), (3, 'Tamsin Oakhurst', 'amber')",
		"CREATE VIEW shop_people AS SELECT id, first_name AS display FROM shop_customers",
		"CREATE VIEW shop_tags AS SELECT id, topic AS tag FROM shop_topics",
	} {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return as(cfg, "pm_mcp_reader", password), admin
}

// served is a statement and how each column of its answer shows: as stored
// (""), withheld with a note that ends so, or as tokens of a kind. A server
// may reject the statement only when either says so.
type served struct {
	sql    string
	want   []string
	either bool
}

var oneToken = regexp.MustCompile(`^\[([a-z_]+) [0-9a-f]{12}\]$`)

// kvTest asks one server's mcp for statements.
type kvTest struct {
	ctx   context.Context
	c     *client
	admin *sql.DB
}

// raw runs a statement as the admin and returns the names the driver gives
// the columns and the text of every value.
func (k kvTest) raw(q string) (names, values []string, err error) {
	rows, err := k.admin.QueryContext(k.ctx, q)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names, _ = rows.Columns()
	for rows.Next() {
		row := make([]sql.NullString, len(names))
		dest := make([]any, len(names))
		for i := range row {
			dest[i] = &row[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, nil, err
		}
		for _, v := range row {
			values = append(values, v.String)
		}
	}
	return names, values, rows.Err()
}

// query asks mcp for a statement's answer.
func (k kvTest) query(t *testing.T, q string) (shownResult, string) {
	t.Helper()
	var a shownResult
	text, isErr := k.c.tool("query", map[string]any{"sql": q})
	if isErr || json.Unmarshal([]byte(text), &a) != nil {
		t.Errorf("%s\n%s", q, text)
	}
	return a, text
}

// hides checks a statement whose result holds a planted value: the answer
// shows none, and each column as it must. It reports whether the server
// takes the statement.
func (k kvTest) hides(t *testing.T, s served) bool {
	t.Helper()
	_, values, err := k.raw(s.sql)
	if err != nil {
		if s.either {
			t.Logf("rejected here: %s\n%v", s.sql, err)
		} else {
			t.Errorf("%s\n%v", s.sql, err)
		}
		return false
	}
	if !slices.ContainsFunc(values, holdsPlanted) {
		t.Errorf("%s\nits result holds no planted value, so it shows nothing", s.sql)
	}
	a, text := k.query(t, s.sql)
	if holdsPlanted(text) {
		t.Errorf("%s\na planted value shows: %s", s.sql, text)
	}
	if len(a.Columns) != len(s.want) || len(a.Rows) == 0 {
		t.Errorf("%s\n%d columns and %d rows, want %d columns and some rows", s.sql, len(a.Columns), len(a.Rows), len(s.want))
		return true
	}
	for i, want := range s.want {
		n := 0
		for _, row := range a.Rows {
			v, ok := row[i].(string)
			if !ok {
				continue // NULL
			}
			n++
			kind := ""
			if m := oneToken.FindStringSubmatch(v); m != nil {
				kind = m[1]
			}
			switch {
			case strings.HasPrefix(want, "("):
				if v != "[withheld]" {
					t.Errorf("%s\ncolumn %d shows %s, want it withheld %s", s.sql, i, v, want)
				}
			case want == "":
				if strings.HasPrefix(v, "[") {
					t.Errorf("%s\ncolumn %d shows %s, want it as stored; notes %q", s.sql, i, v, a.Notes)
				}
			case kind != want:
				t.Errorf("%s\ncolumn %d shows %s, want a %s token", s.sql, i, v, want)
			}
		}
		if n == 0 {
			t.Errorf("%s\ncolumn %d holds no value", s.sql, i)
		}
		if strings.HasPrefix(want, "(") && !slices.ContainsFunc(a.Notes, func(note string) bool {
			return strings.HasPrefix(note, a.Columns[i].Label+": ") && strings.HasSuffix(note, " withheld "+want)
		}) {
			t.Errorf("%s\nno note says column %d is withheld %s: %q", s.sql, i, want, a.Notes)
		}
	}
	return true
}

// reported is a statement with the rows and the notes its answer must have,
// beside the standing one. "[kind]" stands for any token of the kind.
type reported struct {
	sql   string
	rows  [][]string
	notes []string
}

func (k kvTest) reports(t *testing.T, r reported) {
	t.Helper()
	a, _ := k.query(t, r.sql)
	var rows [][]string
	for _, row := range a.Rows {
		var shown []string
		for _, v := range row {
			s, _ := v.(string)
			if m := oneToken.FindStringSubmatch(s); m != nil {
				s = "[" + m[1] + "]"
			}
			shown = append(shown, s)
		}
		rows = append(rows, shown)
	}
	if !slices.EqualFunc(rows, r.rows, slices.Equal[[]string]) {
		t.Errorf("%s\nrows  %q\n want %q", r.sql, rows, r.rows)
	}
	if want := append(slices.Clone(r.notes), standingNotCopy); !slices.Equal(a.Notes, want) {
		t.Errorf("%s\nnotes %q\n want %q", r.sql, a.Notes, want)
	}
}

// TestServeKeyValueForms: a key/value table's values show only as tokens by
// their rows' keys, or not at all, whichever way a statement reads them;
// ordinary reports beside them keep their rows and notes.
func TestServeKeyValueForms(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cfg, admin := kvFixture(ctx, t)
	c := startClient(t, Options{Config: cfg})
	conn, failure := c.server.connection(ctx)
	if conn == nil || conn.refusal != "" {
		t.Fatalf("not served: %s %v", failure, conn)
	}
	mariadb := conn.tools.Server.Flavor == "mariadb"
	k := kvTest{ctx, c, admin}
	// long is an expression whose text both servers cut before its end.
	long := "CONCAT('" + strings.Repeat("x", 300) + "', meta_value)"

	t.Run("forms", func(t *testing.T) {
		for _, s := range []served{
			// A subquery, a CTE, and a value renamed in one.
			{"SELECT x.meta_key, x.meta_value FROM (SELECT meta_key, meta_value FROM shop_usermeta) x", []string{"", madeWords}, false},
			{"SELECT * FROM (SELECT * FROM shop_usermeta) x", []string{"", "", "", madeWords}, false},
			{"WITH w AS (SELECT * FROM shop_usermeta) SELECT w.meta_key, w.meta_value FROM w", []string{"", madeWords}, false},
			{"WITH w AS (SELECT meta_key AS k, meta_value AS v FROM shop_usermeta) SELECT w.k, w.v FROM w", []string{"", madeWords}, false},
			{"WITH w AS (SELECT meta_value AS v FROM shop_usermeta) SELECT UPPER(v) AS n, LEFT(v, 99) AS m FROM w", []string{madeWords, madeWords}, false},
			{"WITH w (a, b) AS (SELECT meta_key, meta_value FROM shop_usermeta) SELECT w.b FROM w", []string{madeWords}, false},
			{"SELECT x.end FROM (SELECT meta_value AS end FROM shop_usermeta) x", []string{madeWords}, false},
			// A pivot with an alias, and without one.
			{"SELECT user_id, MAX(CASE WHEN meta_key = 'nickname' THEN meta_value END) AS n FROM shop_usermeta GROUP BY user_id",
				[]string{"", madeWords}, false},
			{"SELECT MAX(CASE WHEN m.meta_key LIKE 'first%' THEN m.meta_value END) FROM shop_usermeta m GROUP BY m.user_id", []string{madeWords}, false},
			{"SELECT MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END) AS first_name FROM shop_usermeta GROUP BY user_id",
				[]string{"person_name"}, false},
			{"SELECT x.first_name FROM (SELECT meta_value AS first_name FROM shop_usermeta WHERE meta_key = 'first_name') x", []string{"person_name"}, false},
			// A subquery in the select list, and a derived column named by its
			// expression's text.
			{"SELECT t.topic, (SELECT m.meta_value FROM shop_usermeta m WHERE m.umeta_id = t.id) AS s FROM shop_topics t", []string{"", madeWords}, false},
			{"SELECT t.`MAX(meta_value)` FROM (SELECT MAX(meta_value) FROM shop_usermeta) t", []string{madeWords}, false},
			{"SELECT t.`MAX(meta_value)` AS m FROM (SELECT MAX(meta_value) FROM shop_usermeta) t", []string{madeWords}, false},
			// Functions over many rows, JSON among their types, and a window.
			{"SELECT GROUP_CONCAT(meta_value) AS g FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT JSON_OBJECTAGG(umeta_id, meta_value) AS j FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT j.v FROM shop_usermeta m, JSON_TABLE(JSON_ARRAY(m.meta_value), '$[*]' COLUMNS (v VARCHAR(80) PATH '$')) j", []string{madeWords}, false},
			{"SELECT SUBSTRING(meta_value FROM 1) AS s FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT SUBSTRING(meta_value FROM 1) FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT FIRST_VALUE(meta_value) OVER (PARTITION BY user_id ORDER BY umeta_id) AS f FROM shop_usermeta", []string{madeWords}, false},
			// A view's column, which the statement never names.
			{"SELECT x.* FROM (SELECT * FROM shop_people) x JOIN shop_usermeta m ON m.umeta_id = x.id", []string{"", lostWords}, false},
			// Quoted aliases, with and without a dot.
			{"SELECT m.meta_value AS 'v' FROM shop_usermeta m", []string{rekeyWords}, false},
			{"SELECT MAX(m.meta_value) AS 'v' FROM shop_usermeta m", []string{madeWords}, false},
			{"SELECT m.meta_value AS 'a.b' FROM shop_usermeta m", []string{rekeyWords}, false},
			{"SELECT MAX(meta_value) AS 'a.b' FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT MAX(meta_value) AS 'first_name.x' FROM shop_usermeta", []string{"person_name"}, false},
			{"SELECT MAX(CASE WHEN meta_key = 'nickname' THEN meta_value END) AS 'user.val' FROM shop_usermeta", []string{madeWords}, false},
			{"SELECT 'user.id', 'user.val' UNION ALL SELECT m.meta_key, m.meta_value FROM shop_usermeta m", []string{madeWords, madeWords}, false},
			{"SELECT p.post_status, CONCAT(m.meta_value, '') AS 'p.post_title' FROM shop_posts p JOIN shop_usermeta m ON m.user_id = p.id",
				[]string{"", dottedWords}, false},
			// A forged key beside a value, and a constant that names a column.
			{"SELECT 'x' AS 'm.meta_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			{"SELECT m.meta_value, (SELECT MAX(n.meta_value) FROM shop_usermeta n) AS 'm.meta_key' FROM shop_usermeta m", []string{noKeyWords, dottedWords}, false},
			{"SELECT 'm.meta_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			{"SELECT m.umeta_id AS meta_key, m.meta_value FROM shop_usermeta m", []string{"", noKeyWords}, false},
			{"SELECT m.meta_value FROM shop_usermeta m WHERE EXISTS (SELECT 'm.meta_value')", []string{dottedWords}, false},
			{"SELECT MAX(meta_value) FROM shop_usermeta WHERE EXISTS (SELECT 'MAX(meta_value)')", []string{madeWords}, false},
			// A key forged by what the servers make of a string in a name:
			// both drop the word before it, and MariaDB joins strings side by
			// side.
			{"SELECT N'm.meta_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			{"SELECT _utf8mb4'm.meta_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			{"SELECT 'm.meta' '_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			{"SELECT 'm.' /* a */ 'meta' '_key', m.meta_value FROM shop_usermeta m", []string{dottedWords, noKeyWords}, false},
			// Labels MariaDB writes in another way: a character of four bytes,
			// which MySQL takes in no alias, a letter that folds to another,
			// and a text too long for a CTE's column.
			{"SELECT MAX(meta_value) AS 'q\xf0\x9f\x98\x80z' FROM shop_usermeta", []string{madeWords}, true},
			{"SELECT x.`q?z` AS n FROM (SELECT MAX(meta_value) AS 'q\xf0\x9f\x98\x80z' FROM shop_usermeta) x", []string{madeWords}, true},
			{"SELECT x.\xc5\xbfum FROM (SELECT meta_value AS sum FROM shop_usermeta) x", []string{madeWords}, true},
			{"SELECT x.\xc5\xbfum AS n FROM (SELECT meta_value AS sum FROM shop_usermeta) x", []string{madeWords}, true},
			{"WITH w AS (SELECT " + long + " FROM shop_usermeta) SELECT * FROM w", []string{madeWords}, false},
			{"WITH w AS (SELECT " + long + " FROM shop_usermeta) SELECT w.Name_exp_1 AS n FROM w", []string{madeWords}, true},
			// Beside a column named like a keyword, which is also MariaDB's
			// window by itself.
			{"WITH w AS (SELECT s.group AS g, s.key AS k, s.value AS v FROM shop_settings s) SELECT w.g, w.k, w.v FROM w", []string{"", "", setWords}, false},
			{"SELECT 'x' AS section, 'y' AS v UNION ALL SELECT s.group, s.value FROM shop_settings s", []string{setWords, setWords}, false},
			{"SELECT s.group, GROUP_CONCAT(s.value SEPARATOR ', ') AS `All values` FROM shop_settings s GROUP BY s.group", []string{"", setWords}, false},
			{"SELECT x.v AS n FROM (SELECT s.order, s.value AS v FROM shop_settings s) x", []string{setWords}, false},
			{"SELECT x.v AS n FROM (SELECT 1 AS window, meta_value AS v FROM shop_usermeta) x", []string{madeWords}, true},
			// Under an alias in a join that starts with a derived table, one
			// that's also a table's name, and words that are aliases on one
			// server.
			{"SELECT meta_value AS `Billing place` FROM ((SELECT id FROM shop_posts) u JOIN shop_usermeta m ON m.user_id = u.id)", []string{rekeyWords}, false},
			{"SELECT shop_topics.topic FROM ((SELECT meta_value AS topic FROM shop_usermeta) shop_topics CROSS JOIN (SELECT 1 AS o) y) " +
				"WHERE EXISTS (SELECT 1 FROM " + cfg.DBName + ".shop_topics)", []string{madeWords}, false},
			{"SELECT meta_value AS `Shown as` FROM shop_usermeta offset", []string{madeWords}, true},
			{"SELECT meta_value AS `Shown as` FROM shop_usermeta full", []string{madeWords}, true},
			// Another column of the table under its key's name, and the value
			// under it.
			{"SELECT s.group AS `key`, s.value FROM shop_settings s", []string{resetWords, noSetWords}, false},
			{"SELECT s.value AS `key` FROM shop_settings s", []string{resetWords}, false},
		} {
			k.hides(t, s)
		}
		// A value whose row has no key: one stored so, and the subtotals of a
		// ROLLUP on MariaDB. The other rows' values are judged by their keys.
		for q, note := range map[string]string{
			"SELECT s.key, s.value FROM shop_settings s": "value: 1 value withheld " + nullWords,
			"SELECT m.meta_value, m.meta_key, COUNT(*) AS n FROM shop_usermeta m GROUP BY m.meta_value, m.meta_key WITH ROLLUP": "",
		} {
			if _, values, err := k.raw(q); err != nil || !slices.ContainsFunc(values, holdsPlanted) {
				t.Errorf("%s\nits result holds no planted value; %v", q, err)
			}
			a, text := k.query(t, q)
			if holdsPlanted(text) || len(a.Rows) == 0 || note != "" && !slices.Contains(a.Notes, note) {
				t.Errorf("%s\na planted value or no note %q: %s", q, note, text)
			}
		}
		// MySQL ends a column's name at a NUL, so a key could be forged with
		// one, and a label hidden.
		for _, q := range []string{
			"SELECT 'm.meta_key\x00', m.meta_value FROM shop_usermeta m",
			"SELECT 1 AS 'm.meta_key\x00a', m.meta_value FROM shop_usermeta m",
			"SELECT x.q FROM (SELECT MAX(meta_value) AS 'q\x00z' FROM shop_usermeta) x",
			"SELECT MAX(meta_value) AS `q\x00z` FROM shop_usermeta",
		} {
			if text, isErr := c.tool("query", map[string]any{"sql": q}); !isErr || !strings.Contains(text, "a NUL character") {
				t.Errorf("%q isn't refused for its NUL: %s", q, text)
			}
		}
	})

	// The first branch's labels name a union's columns, whatever the later
	// branches hold, and each union is read again through outer selects.
	t.Run("unions", func(t *testing.T) {
		const user = "SELECT meta_value FROM shop_usermeta"
		values, valuesLabel := "VALUES ROW('k')", "column_0"
		if mariadb {
			values, valuesLabel = "VALUES ('k')", "k"
		}
		for _, u := range []struct {
			sql, label string
			either     bool
		}{
			{user + " UNION ALL SELECT meta_value FROM shop_postmeta", "meta_value", false},
			{"SELECT topic FROM shop_topics UNION ALL " + user, "topic", false},
			{user + " UNION ALL SELECT topic FROM shop_topics", "meta_value", false},
			{"SELECT * FROM (SELECT topic FROM shop_topics) t UNION ALL " + user, "topic", false},
			{"SELECT CONCAT(topic, '') FROM shop_topics UNION ALL " + user, "CONCAT(topic, '')", false},
			{values + " UNION ALL " + user, valuesLabel, false},
			{"(SELECT 'k' AS a) UNION ALL (" + user + ")", "a", false},
			{"SELECT 'k' AS a UNION ALL SELECT topic FROM shop_topics UNION ALL " + user, "a", false},
			{"SELECT 'k' AS a UNION ALL (WITH w AS (" + user + ") SELECT * FROM w)", "a", true},
			{"SELECT 'k' AS a UNION ALL WITH w AS (" + user + ") SELECT * FROM w", "a", true},
			{"SELECT 'k' AS a UNION ALL (SELECT 'x' UNION ALL " + user + ")", "a", false},
			{"(SELECT 'k' AS a UNION ALL SELECT 'x') UNION ALL " + user, "a", false},
			{"(SELECT topic FROM shop_topics UNION ALL SELECT 'x') UNION ALL " + user, "topic", false},
		} {
			for _, q := range []string{
				u.sql,
				"SELECT * FROM (" + u.sql + ") x",
				"SELECT x.`" + u.label + "` FROM (" + u.sql + ") x",
				"SELECT x.`" + u.label + "` AS n FROM (" + u.sql + ") x",
				"WITH w AS (" + u.sql + ") SELECT * FROM w",
				"WITH w AS (" + u.sql + ") SELECT w.`" + u.label + "` AS n FROM w",
			} {
				if !k.hides(t, served{q, []string{madeWords}, u.either}) {
					break
				}
			}
		}
		// Whole tables, whose columns the statement doesn't name.
		for _, first := range []string{"SELECT * FROM shop_topics", "TABLE shop_topics"} {
			u := first + " UNION ALL SELECT umeta_id, meta_value FROM shop_usermeta"
			for _, q := range []string{u, "SELECT * FROM (" + u + ") x", "WITH w AS (" + u + ") SELECT w.id, w.topic AS n FROM w"} {
				if !k.hides(t, served{q, []string{"", madeWords}, mariadb && strings.HasPrefix(first, "TABLE")}) {
					break
				}
			}
		}
		// The key beside a value goes too: a union's columns aren't matched
		// by position.
		k.hides(t, served{"SELECT meta_key, meta_value FROM shop_usermeta UNION ALL SELECT meta_key, meta_value FROM shop_postmeta",
			[]string{madeWords, madeWords}, false})
		k.hides(t, served{"SELECT 'k' AS last_name UNION ALL " + user, []string{"person_name"}, false})
	})

	t.Run("plain tables", func(t *testing.T) {
		k.hides(t, served{"SELECT c.first_name AS 'a.b' FROM shop_customers c", []string{"address"}, false})
		k.hides(t, served{"SELECT c.street_address 'x.y' FROM shop_customers c", []string{"address"}, false})

		// A table keyed by people's names reads as a plain one, through a
		// subquery as directly.
		rows := [][]string{{"Corvin Ashdown", "green"}, {"Isolde Marrowby", "blue"}, {"Tamsin Oakhurst", "amber"}}
		k.reports(t, reported{"SELECT s.meta_key, s.meta_value FROM shop_scores s ORDER BY s.id", rows, nil})
		k.reports(t, reported{"SELECT x.meta_key, x.meta_value FROM (SELECT * FROM shop_scores) x ORDER BY x.id", rows, nil})
		k.reports(t, reported{"SELECT MAX(s.meta_value) AS v FROM shop_scores s", [][]string{{"green"}}, nil})
		k.reports(t, reported{"SELECT x.* FROM (SELECT * FROM shop_tags) x JOIN shop_scores s ON s.id = x.id ORDER BY x.id",
			[][]string{{"1", "shipping"}, {"2", "returns"}}, nil})
		// Columns and a variable named like keywords start no table.
		k.reports(t, reported{"SELECT m.from AS src, COUNT(*) AS n FROM shop_mails m GROUP BY m.from ORDER BY m.from",
			[][]string{{"depot", "1"}, {"desk", "2"}}, nil})
		k.reports(t, reported{"SELECT m.table AS t, COUNT(*) AS n FROM shop_mails m WHERE m.id > 0 OR m.id > @from GROUP BY m.table ORDER BY m.table",
			[][]string{{"orders", "2"}, {"refunds", "1"}}, nil})
		if got := conn.verdicts["shop_scores"].Summary.Kind; got != "table" {
			t.Errorf("shop_scores was judged as %q, want a plain table", got)
		}
	})

	t.Run("reports", func(t *testing.T) {
		keys := []string{"first_name", "nickname", "billing_address_1"}
		shownAs := map[string]string{"first_name": "[person_name]", "nickname": "[person_name]", "billing_address_1": "[address]"}
		// direct are the rows of a direct read of those keys, with what else
		// a row holds, and byKey its notes.
		direct := func(more ...string) (rows [][]string) {
			for range 3 {
				for _, key := range keys {
					rows = append(rows, append([]string{key, shownAs[key]}, more...))
				}
			}
			return rows
		}
		byKey := []string{"meta_value: 6 values replaced (person_name, by its row's key)",
			"meta_value: 3 values replaced (address, by its row's key)"}
		const of = " FROM shop_usermeta m WHERE m.meta_key IN ('first_name', 'nickname', 'billing_address_1') ORDER BY m.umeta_id"
		for _, r := range []reported{
			{"WITH o AS (SELECT DATE_FORMAT(p.post_date, '%Y-%m') AS month, m.meta_value AS total FROM shop_posts p " +
				"JOIN shop_postmeta m ON m.post_id = p.id WHERE m.meta_key = '_order_total') " +
				"SELECT o.month, SUM(o.total) AS revenue FROM o GROUP BY o.month ORDER BY o.month",
				[][]string{{"2026-10", "150.75"}, {"2026-11", "80"}}, nil},
			{"SELECT m.meta_key, COUNT(*) AS n FROM shop_usermeta m GROUP BY m.meta_key ORDER BY m.meta_key",
				[][]string{{"active", "3"}, {"billing_address_1", "3"}, {"color_scheme", "1"}, {"first_name", "3"}, {"nickname", "3"}}, nil},
			{"SELECT SUM(meta_value) FROM shop_postmeta WHERE meta_key = '_order_total'", [][]string{{"230.75"}}, nil},
			{"SELECT 'posts' AS what, COUNT(*) AS n FROM shop_posts UNION ALL SELECT 'meta', COUNT(*) FROM shop_usermeta",
				[][]string{{"posts", "3"}, {"meta", "13"}}, nil},
			{"SELECT 'active' AS status, COUNT(*) AS n FROM shop_usermeta WHERE meta_key = 'active' AND meta_value = '1' UNION ALL " +
				"SELECT 'inactive', COUNT(*) FROM shop_usermeta WHERE meta_key = 'active' AND meta_value = '0'",
				[][]string{{"active", "2"}, {"inactive", "1"}}, nil},
			{"SELECT 'total', COUNT(*) FROM shop_usermeta", [][]string{{"total", "13"}}, nil},
			{"SELECT 'Customer''s orders', COUNT(*) FROM shop_usermeta", [][]string{{"Customer's orders", "13"}}, nil},
			{`SELECT "Don't know" AS label, COUNT(*) AS n FROM shop_usermeta`, [][]string{{"Don't know", "13"}}, nil},
			{"SELECT s.status, COUNT(*) AS n FROM (SELECT p.post_status AS status FROM shop_posts p JOIN shop_postmeta m ON m.post_id = p.id " +
				"WHERE m.meta_key = '_order_total') s GROUP BY s.status ORDER BY s.status", [][]string{{"completed", "2"}, {"pending", "1"}}, nil},
			{"WITH w AS (SELECT meta_key AS k FROM shop_postmeta) SELECT w.k, COUNT(*) AS n FROM w GROUP BY w.k ORDER BY w.k",
				[][]string{{"_billing_first_name", "3"}, {"_order_total", "3"}}, nil},
			{"SELECT m.meta_key, m.meta_value" + of, direct(), byKey},
			{"SELECT m.meta_key, m.meta_value, TIMESTAMP '2026-01-01 00:00:00.5'" + of, direct("2026-01-01 00:00:00.5"), byKey},
			{"SELECT m.meta_key, m.meta_value, 'example.com'" + of, direct("example.com"), byKey},
			{"SELECT m.meta_key, m.meta_value FROM shop_usermeta m WHERE m.meta_key IN ('color_scheme', 'active') ORDER BY m.umeta_id",
				[][]string{{"color_scheme", "midnight"}, {"active", "1"}, {"active", "1"}, {"active", "0"}}, nil},
			// The words beside a later branch's sum are withheld: a union's
			// columns aren't matched by position.
			{"SELECT 'orders' AS what, COUNT(*) AS n FROM shop_posts UNION ALL " +
				"SELECT 'revenue', SUM(meta_value) FROM shop_postmeta WHERE meta_key = '_order_total'",
				[][]string{{"[withheld]", "3"}, {"[withheld]", "230.75"}}, []string{"what: 2 values withheld " + madeWords}},
		} {
			k.reports(t, r)
		}
		if mariadb { // MySQL takes no character of four bytes in an alias
			k.reports(t, reported{"SELECT t.topic AS 'Topic \xf0\x9f\x98\x80', COUNT(*) AS 'n \xf0\x9f\x98\x80', UPPER(t.topic) AS 'up \xf0\x9f\x98\x80' FROM shop_topics t " +
				"JOIN shop_usermeta m ON m.user_id = t.id GROUP BY t.topic ORDER BY t.topic",
				[][]string{{"returns", "4", "RETURNS"}, {"shipping", "5", "SHIPPING"}}, nil})
		}
		// The servers describe a table in words of their own.
		for q, want := range map[string][]string{
			"EXPLAIN SELECT m.meta_key, MAX(m.meta_value) AS v FROM shop_usermeta m GROUP BY m.meta_key": {"SIMPLE", "m"},
			"DESCRIBE shop_usermeta": {"umeta_id", "user_id", "meta_key", "meta_value", "varchar(255)", "longtext"},
			"DESC shop_usermeta":     {"umeta_id", "user_id", "meta_key", "meta_value", "varchar(255)", "longtext"},
		} {
			a, _ := k.query(t, q)
			var shown []string
			for _, row := range a.Rows {
				for _, v := range row {
					s, _ := v.(string)
					shown = append(shown, s)
				}
			}
			for _, w := range want {
				if !slices.Contains(shown, w) {
					t.Errorf("%s\n%q doesn't show: %q", q, w, shown)
				}
			}
			if !slices.Equal(a.Notes, []string{standingNotCopy}) {
				t.Errorf("%s\nnotes %q, want the standing one alone", q, a.Notes)
			}
		}
	})

	// What the walk of a statement's select lists takes for granted of the
	// names the servers give columns.
	t.Run("column names", func(t *testing.T) {
		k.hides(t, served{"SELECT " + long + " FROM shop_usermeta", []string{madeWords}, false})
		cases := map[string][]string{
			// Both servers cut a long expression's text at 255 bytes.
			"SELECT " + long + " FROM shop_usermeta":                                                   {long[:255]},
			"SELECT x.* FROM (SELECT MAX(meta_value) FROM shop_usermeta) x":                            {"x.MAX(meta_value)"},
			"SELECT m.meta_value FROM shop_usermeta m":                                                 {"m.meta_value"},
			"SELECT meta_value FROM shop_usermeta":                                                     {"shop_usermeta.meta_value"},
			"SELECT meta_value FROM shop_usermeta UNION ALL SELECT 'k'":                                {"meta_value"},
			"SELECT m.meta_value AS 'a.b', MAX(1) AS 'c.d' FROM shop_usermeta m GROUP BY m.meta_value": {"m.a.b", "c.d"},
			"SELECT 'm.meta_key', 'it''s' FROM shop_usermeta m":                                        {"m.meta_key", "it's"},
		}
		cases["SELECT N'a', _utf8mb4'b', 'c\xf0\x9f\x98\x80d'"] = []string{"a", "b", "c?d"}
		// The text of an item without a label, as it's written.
		cases["SELECT DISTINCT UPPER( /* a */ 'b' ) /* c */, (SELECT\n'd')"] = []string{"UPPER( /* a */ 'b' )", "(SELECT\n'd')"}
		// Why the statement rules refuse NAME_CONST and some strings after a
		// character set's name.
		cases["SELECT NAME_CONST(0x6D2E6B, 'x'), _ascii'\xc3\xa9m.k', _armscii8\"m\xc2\xa9k\""] = []string{"m.k", "m.k", "m\xd4\xb9.k"}
		if mariadb {
			cases["SELECT 'a' 'b', 'c\x00d'"] = []string{"ab", `c\x00d`}
			// The long s finds sum, and the name is the inner column's when
			// the derived table is merged.
			cases["SELECT x.\xc5\xbfum FROM (SELECT meta_value AS sum FROM shop_usermeta) x"] = []string{"x.sum"}
			cases["SELECT x.\xc5\xbfum FROM (SELECT 1 AS sum) x"] = []string{"x.\xc5\xbfum"}
			cases["WITH w AS (SELECT 1, "+long+" FROM shop_usermeta) SELECT * FROM w"] = []string{"w.1", "w.Name_exp_2"}
			cases["VALUES ('k', 'a.b'), ('l', 'm')"] = []string{"k", "a.b"}
			cases["SELECT * FROM (VALUES ('k', 'l')) x"] = []string{"x.k", "x.l"}
		} else {
			cases["SELECT 'a' 'b', 'c\x00d'"] = []string{"a", "c"}
			cases["WITH w AS (SELECT 1, "+long+" FROM shop_usermeta) SELECT * FROM w"] = []string{"w.1", "w." + long[:255]}
			cases["VALUES ROW('k', 'a.b'), ROW('l', 'm')"] = []string{"column_0", "column_1"}
			cases["SELECT * FROM (VALUES ROW('k', 'l')) x"] = []string{"x.column_0", "x.column_1"}
		}
		for q, want := range cases {
			names, _, err := k.raw(q)
			if err != nil || !slices.Equal(names, want) {
				t.Errorf("%s\nthe columns are named %q, want %q; %v", q, names, want, err)
			}
		}

		// With PIPES_AS_CONCAT, || makes text, named by its own text, which
		// starts with a table's alias.
		one, err := admin.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer one.Close()
		if _, err := one.ExecContext(ctx, "SET SESSION sql_mode = 'PIPES_AS_CONCAT'"); err != nil {
			t.Fatal(err)
		}
		defer one.ExecContext(ctx, "SET SESSION sql_mode = DEFAULT")
		rows, err := one.QueryContext(ctx, "SELECT p.post_title || meta_value FROM shop_posts p JOIN shop_usermeta m ON m.user_id = p.id")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		names, _ := rows.Columns()
		types, _ := rows.ColumnTypes()
		if names[0] != "p.post_title || meta_value" || !strings.Contains(types[0].DatabaseTypeName(), "TEXT") {
			t.Errorf("an expression with || is named %q, of type %s", names[0], types[0].DatabaseTypeName())
		}
	})
}
