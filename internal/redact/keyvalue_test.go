package redact

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/preset"
	"github.com/ProdMask/ProdMask/pkg/scan"
)

// How a cell shows, beside as stored ("") and a token's kind: withheld, with
// the words its note holds.
const (
	madeNote    = "withheld (made from a key/value table's values; select meta_key and meta_value straight from the table)"
	unknownNote = "withheld (prodmask can't tell where this column comes from, and the statement reads a key/value table; " +
		"give the column a label, or select it straight from its table)"
	dottedNote  = "withheld (its name can't be told from a table's column; give it a label without a dot)"
	unreadNote  = "withheld (the statement reads a table prodmask couldn't read as it is now; try again)"
	renamedNote = "withheld (renamed: a key/value table's text column; select meta_key and meta_value by their own names)"
	noKeyNote   = "withheld (select meta_key beside meta_value)"
	nullKeyNote = "withheld (its row has no key to judge it by)"
)

// cell is a column of a one-row result: its name and type as the driver
// gives them, its value, and how it must show.
type cell struct{ name, typ, value, want string }

// form is a statement and its result.
type form struct {
	sql   string
	cells []cell
}

// check runs a form and compares each cell. When every cell must show as
// stored, the result must have no notes either.
func (h *harness) check(t *testing.T, f form) {
	t.Helper()
	var cols []Column
	var row []Value
	stored := true
	for _, c := range f.cells {
		cols = append(cols, Column{Name: c.name, Type: c.typ})
		row = append(row, text(c.value))
		stored = stored && c.want == ""
	}
	out := h.r.Result(context.Background(), f.sql, cols, [][]Value{row})
	for i, c := range f.cells {
		got := out.Rows[0][i]
		switch {
		case c.want == "":
			if got != c.value {
				t.Errorf("%s\n%s shows as %v, want it as stored; notes %q", f.sql, c.name, got, out.Notes)
			}
		case strings.HasPrefix(c.want, "withheld"):
			if got != Withheld || !hasNote(out, out.Columns[i].Label+": 1 value "+c.want) {
				t.Errorf("%s\n%s shows as %v, want it %s; notes %q", f.sql, c.name, got, c.want, out.Notes)
			}
		case kindOf(got) != c.want:
			t.Errorf("%s\n%s shows as %v, want a %s token; notes %q", f.sql, c.name, got, c.want, out.Notes)
		}
	}
	if stored && len(out.Notes) > 0 {
		t.Errorf("%s\nnotes %q, want none", f.sql, out.Notes)
	}
}

// shop is a WordPress shop's tables, beside a plain table of notes and a
// view over the users.
func shop() []*model.Table {
	shoppers := table("shoppers", "id int", "display varchar")
	shoppers.Type = "VIEW"
	return []*model.Table{
		table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext"),
		table("wp_postmeta", "meta_id int", "post_id int", "meta_key varchar", "meta_value longtext"),
		table("wp_posts", "id int", "post_date datetime", "post_status varchar", "post_title varchar"),
		table("notes", "id int", "topic varchar"),
		customers(), shoppers,
	}
}

// TestKeyValueComputed: text made from a key/value table's values, read any
// way but straight from the table, is withheld or takes the token its label
// names; so is text the walk can't trace in such a statement.
func TestKeyValueComputed(t *testing.T) {
	h := newHarness(false, nil, shop()...)
	// one is a form whose result is one column of text, made from a value.
	one := func(sql, name, typ, want string) form { return form{sql, []cell{{name, typ, "Ada", want}}} }

	t.Run("made from a value", func(t *testing.T) {
		for _, f := range []form{
			// A subquery, a CTE, and a value renamed in one: the key still
			// shows.
			{"SELECT x.meta_key, x.meta_value FROM (SELECT meta_key, meta_value FROM wp_usermeta) x",
				[]cell{{"x.meta_key", "VARCHAR", "nickname", ""}, {"x.meta_value", "LONGTEXT", "Ada", madeNote}}},
			{"SELECT * FROM (SELECT * FROM wp_usermeta) x",
				[]cell{{"x.meta_key", "VARCHAR", "nickname", ""}, {"x.meta_value", "LONGTEXT", "Ada", madeNote}}},
			{"WITH w AS (SELECT * FROM wp_usermeta) SELECT w.meta_key, w.meta_value FROM w",
				[]cell{{"w.meta_key", "VARCHAR", "nickname", ""}, {"w.meta_value", "LONGTEXT", "Ada", madeNote}}},
			one("WITH w AS (SELECT meta_key AS k, meta_value AS v FROM wp_usermeta) SELECT w.v FROM w", "w.v", "LONGTEXT", madeNote),
			one("SELECT x.v AS n FROM (SELECT META_VALUE AS V FROM WP_USERMETA) x", "x.n", "LONGTEXT", madeNote),
			one("SELECT x.end FROM (SELECT meta_value AS end FROM wp_usermeta) x", "x.end", "LONGTEXT", madeNote),
			// A pivot with an alias, and one the driver names by its text.
			one("SELECT MAX(CASE WHEN meta_key = 'theme' THEN meta_value END) AS t FROM wp_usermeta GROUP BY user_id", "t", "LONGTEXT", madeNote),
			one("SELECT MAX(CASE WHEN m.meta_key = 'theme' THEN m.meta_value END) FROM wp_usermeta m GROUP BY m.user_id",
				"MAX(CASE WHEN m.meta_key = 'theme' THEN m.meta_value END)", "LONGTEXT", madeNote),
			// A subquery in the select list, and a derived column named by
			// its text.
			one("SELECT (SELECT m.meta_value FROM wp_usermeta m LIMIT 1) AS s FROM notes", "s", "LONGTEXT", madeNote),
			one("SELECT t.`MAX(meta_value)` FROM (SELECT MAX(meta_value) FROM wp_usermeta) t", "t.MAX(meta_value)", "LONGTEXT", madeNote),
			one("SELECT t.`MAX(meta_value)` AS m FROM (SELECT MAX(meta_value) FROM wp_usermeta) t", "t.m", "LONGTEXT", madeNote),
			// Functions over many rows, JSON among their types.
			one("SELECT GROUP_CONCAT(meta_value) AS g FROM wp_usermeta", "g", "TEXT", madeNote),
			one("SELECT JSON_OBJECTAGG(meta_key, meta_value) AS j FROM wp_usermeta", "j", "JSON", madeNote),
			one("SELECT j.v FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$[*]' COLUMNS (v VARCHAR(50) PATH '$.a')) j", "j.v", "VARCHAR", madeNote),
			one("SELECT SUBSTRING(meta_value FROM 2) AS s FROM wp_usermeta", "s", "LONGTEXT", madeNote),
			one("SELECT SUBSTRING(meta_value FROM 2) FROM wp_usermeta", "SUBSTRING(meta_value FROM 2)", "LONGTEXT", madeNote),
			one("SELECT FIRST_VALUE(meta_value) OVER (PARTITION BY user_id ORDER BY umeta_id) AS f FROM wp_usermeta", "f", "LONGTEXT", madeNote),
			one("SELECT IF(meta_value = 'yes', 'on', 'off') AS s FROM wp_usermeta", "s", "VARCHAR", madeNote),
			// A name the server cut before the value column.
			one("SELECT CONCAT('"+strings.Repeat("x", 250)+"', m.meta_value) FROM wp_usermeta m",
				"CONCAT('"+strings.Repeat("x", 248), "LONGTEXT", madeNote),
			// A label of two words, under an alias the walk doesn't read.
			one("SELECT meta_value AS 'Shown as' FROM wp_usermeta offset", "offset.Shown as", "LONGTEXT", madeNote),
			// Beside a column named like a keyword.
			one("WITH w AS (SELECT s.group AS g, s.meta_value AS v FROM wp_usermeta s) SELECT w.v FROM w", "w.v", "LONGTEXT", madeNote),
			// A constant elsewhere with the expression's text.
			one("SELECT MAX(meta_value) FROM wp_usermeta WHERE EXISTS (SELECT 'MAX(meta_value)')", "MAX(meta_value)", "LONGTEXT", madeNote),
		} {
			h.check(t, f)
		}
	})

	// A union's columns come without a table's alias, and a derived table's
	// or a CTE's with theirs.
	t.Run("unions", func(t *testing.T) {
		for _, u := range []struct{ sql, label string }{
			{"SELECT meta_value FROM wp_usermeta UNION ALL SELECT meta_value FROM wp_postmeta", "meta_value"},
			{"SELECT topic FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "topic"},
			{"SELECT meta_value FROM wp_usermeta UNION ALL SELECT topic FROM notes", "meta_value"},
			{"SELECT * FROM notes UNION ALL SELECT umeta_id, meta_value FROM wp_usermeta", "topic"},
			{"TABLE notes UNION ALL SELECT umeta_id, meta_value FROM wp_usermeta", "topic"},
			{"SELECT CONCAT(topic, '') FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "CONCAT(topic, '')"},
			{"VALUES ROW('k') UNION ALL SELECT meta_value FROM wp_usermeta", "column_0"},
			{"VALUES ('k') UNION ALL SELECT meta_value FROM wp_usermeta", "k"},
			{"(SELECT 'k' AS a) UNION ALL (SELECT meta_value FROM wp_usermeta)", "a"},
			{"SELECT 'k' AS a UNION ALL SELECT topic FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "a"},
			{"SELECT 'k' AS a UNION ALL (WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT v FROM w)", "a"},
			{"SELECT 'k' AS a UNION ALL WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT v FROM w", "a"},
			{"SELECT 'k' AS a UNION ALL (SELECT 'x' UNION ALL SELECT meta_value FROM wp_usermeta)", "a"},
			{"(SELECT 'k' AS a UNION ALL SELECT 'x') UNION ALL SELECT meta_value FROM wp_usermeta", "a"},
			{"(SELECT topic FROM notes UNION ALL SELECT 'x') UNION ALL SELECT meta_value FROM wp_usermeta", "topic"},
		} {
			h.check(t, one(u.sql, u.label, "LONGTEXT", madeNote))
			h.check(t, one("SELECT * FROM ("+u.sql+") x", "x."+u.label, "LONGTEXT", madeNote))
			h.check(t, one("SELECT x.`"+u.label+"` FROM ("+u.sql+") x", "x."+u.label, "LONGTEXT", madeNote))
			h.check(t, one("SELECT x.`"+u.label+"` AS n FROM ("+u.sql+") x", "x.n", "LONGTEXT", madeNote))
			h.check(t, one("WITH w AS ("+u.sql+") SELECT * FROM w", "w."+u.label, "LONGTEXT", madeNote))
			h.check(t, one("WITH w AS ("+u.sql+") SELECT w.`"+u.label+"` AS n FROM w", "w.n", "LONGTEXT", madeNote))
		}
		// Positions aren't matched, so a key beside a value is withheld too,
		// and so are a report's words beside a later branch's sum.
		h.check(t, form{"SELECT meta_key, meta_value FROM wp_usermeta UNION ALL SELECT meta_key, meta_value FROM wp_postmeta",
			[]cell{{"meta_key", "VARCHAR", "nickname", madeNote}, {"meta_value", "LONGTEXT", "Ada", madeNote}}})
		h.check(t, form{"SELECT 'orders' AS what, COUNT(*) AS n FROM wp_posts UNION ALL " +
			"SELECT 'revenue', SUM(meta_value) FROM wp_postmeta WHERE meta_key = '_order_total'",
			[]cell{{"what", "VARCHAR", "orders", madeNote}, {"n", "DOUBLE", "12", ""}}})
	})

	t.Run("a label that says what it holds", func(t *testing.T) {
		for _, f := range []form{
			one("SELECT x.first_name FROM (SELECT meta_value AS first_name FROM wp_usermeta) x", "x.first_name", "LONGTEXT", "person_name"),
			one("SELECT MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END) AS first_name FROM wp_usermeta GROUP BY user_id",
				"first_name", "LONGTEXT", "person_name"),
			one("SELECT 'k' AS last_name UNION ALL SELECT meta_value FROM wp_usermeta", "last_name", "LONGTEXT", "person_name"),
		} {
			h.check(t, f)
		}
	})

	// The walk can't tell where a column comes from when the statement
	// doesn't name it, unless it's a column of a table the statement names.
	t.Run("unknown", func(t *testing.T) {
		for _, f := range []form{
			{"SELECT * FROM (SELECT * FROM shoppers) x JOIN wp_usermeta m ON m.user_id = x.id",
				[]cell{{"x.id", "INT", "7", ""}, {"x.display", "VARCHAR", "Ada", unknownNote}}},
			{"SELECT * FROM (SELECT * FROM wp_posts) x JOIN wp_usermeta m ON m.user_id = x.id",
				[]cell{{"x.post_status", "VARCHAR", "publish", ""}, {"x.POST_TITLE", "VARCHAR", "Autumn offers", ""}}},
			{"SELECT UPPER(x.post_status) AS s, x.post_title AS t FROM (SELECT * FROM wp_posts) x JOIN wp_usermeta m ON m.user_id = x.id",
				[]cell{{"s", "VARCHAR", "PUBLISH", ""}, {"x.t", "VARCHAR", "Autumn offers", ""}}},
			// Renamed or not, a column that no table has is one it lost.
			{"SELECT x.display AS d, UPPER(x.display) AS u FROM (SELECT * FROM shoppers) x JOIN wp_usermeta m ON m.user_id = x.id",
				[]cell{{"x.d", "VARCHAR", "Ada", unknownNote}, {"u", "VARCHAR", "ADA", unknownNote}}},
			// A statement that names no key/value table is judged as before.
			{"SELECT * FROM (SELECT * FROM shoppers) x JOIN notes n ON n.id = x.id",
				[]cell{{"x.id", "INT", "7", ""}, {"x.display", "VARCHAR", "blue", ""}}},
		} {
			h.check(t, f)
		}
	})

	// Ordinary reports show as they did, without a note.
	t.Run("reports", func(t *testing.T) {
		for _, f := range []form{
			{"WITH o AS (SELECT DATE_FORMAT(p.post_date, '%Y-%m') AS month, m.meta_value AS total FROM wp_posts p " +
				"JOIN wp_postmeta m ON m.post_id = p.id WHERE m.meta_key = '_order_total') " +
				"SELECT o.month, SUM(o.total) AS revenue FROM o GROUP BY o.month",
				[]cell{{"o.month", "VARCHAR", "2026-11", ""}, {"revenue", "DOUBLE", "1240.5", ""}}},
			{"SELECT m.meta_key, COUNT(*) AS n FROM wp_usermeta m GROUP BY m.meta_key",
				[]cell{{"m.meta_key", "VARCHAR", "nickname", ""}, {"n", "BIGINT", "31", ""}}},
			{"SELECT SUM(meta_value) FROM wp_postmeta WHERE meta_key = '_order_total'", []cell{{"SUM(meta_value)", "DOUBLE", "1240.5", ""}}},
			{"SELECT CAST(meta_value AS DATE) AS d FROM wp_usermeta WHERE meta_key = 'last_update'", []cell{{"d", "DATE", "2026-11-02", ""}}},
			{"SELECT 'posts' AS what, COUNT(*) AS n FROM wp_posts UNION ALL SELECT 'meta', COUNT(*) FROM wp_usermeta",
				[]cell{{"what", "VARCHAR", "posts", ""}, {"n", "BIGINT", "31", ""}}},
			{"SELECT 'active' AS status, COUNT(*) AS n FROM wp_usermeta WHERE meta_key = 'active' AND meta_value = '1' UNION ALL " +
				"SELECT 'inactive', COUNT(*) FROM wp_usermeta WHERE meta_key = 'active' AND meta_value = '0'",
				[]cell{{"status", "VARCHAR", "active", ""}, {"n", "BIGINT", "31", ""}}},
			{"SELECT 'total', COUNT(*) FROM wp_usermeta", []cell{{"total", "VARCHAR", "total", ""}, {"COUNT(*)", "BIGINT", "31", ""}}},
			{"SELECT 'Customer''s orders', COUNT(*) FROM wp_usermeta",
				[]cell{{"Customer's orders", "VARCHAR", "Customer's orders", ""}, {"COUNT(*)", "BIGINT", "31", ""}}},
			{"SELECT \"Don't know\" AS label, COUNT(*) AS n FROM wp_usermeta",
				[]cell{{"label", "VARCHAR", "Don't know", ""}, {"n", "BIGINT", "31", ""}}},
			{"SELECT s.status, COUNT(*) AS n FROM (SELECT p.post_status AS status FROM wp_posts p JOIN wp_postmeta m ON m.post_id = p.id " +
				"WHERE m.meta_value = 'x') s GROUP BY s.status", []cell{{"s.status", "VARCHAR", "publish", ""}, {"n", "BIGINT", "31", ""}}},
			{"WITH w AS (SELECT meta_key AS k FROM wp_usermeta) SELECT w.k, COUNT(*) AS n FROM w GROUP BY w.k",
				[]cell{{"w.k", "VARCHAR", "nickname", ""}, {"n", "BIGINT", "31", ""}}},
			// Direct reads, beside a literal with a dot.
			{"SELECT m.meta_key, m.meta_value FROM wp_usermeta m",
				[]cell{{"m.meta_key", "VARCHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
			{"SELECT m.meta_key, m.meta_value, TIMESTAMP '2026-01-01 00:00:00.5' FROM wp_usermeta m",
				[]cell{{"m.meta_key", "VARCHAR", "session_count", ""}, {"m.meta_value", "LONGTEXT", "3", ""},
					{"TIMESTAMP '2026-01-01 00:00:00.5'", "DATETIME", "2026-01-01 00:00:00.5", ""}}},
			{"SELECT m.meta_key, m.meta_value, 'example.com' FROM wp_usermeta m",
				[]cell{{"m.meta_key", "VARCHAR", "session_count", ""}, {"m.meta_value", "LONGTEXT", "3", ""},
					{"example.com", "VARCHAR", "example.com", ""}}},
		} {
			h.check(t, f)
		}
	})

	// EXPLAIN's and DESCRIBE's rows describe the table, not its values.
	t.Run("descriptions", func(t *testing.T) {
		explain := []cell{{"id", "BIGINT", "1", ""}, {"select_type", "VARCHAR", "SIMPLE", ""}, {"table", "VARCHAR", "m", ""},
			{"possible_keys", "VARCHAR", "meta_key", ""}, {"Extra", "VARCHAR", "Using where", ""}}
		describe := []cell{{"Field", "VARCHAR", "meta_value", ""}, {"Type", "VARCHAR", "longtext", ""}, {"Extra", "VARCHAR", "auto_increment", ""}}
		for _, f := range []form{
			{"EXPLAIN SELECT MAX(m.meta_value) FROM wp_usermeta m", explain},
			{"DESC SELECT MAX(m.meta_value) FROM wp_usermeta m", explain},
			{"describe wp_usermeta", describe},
			{"DESC wp_usermeta", describe},
			{"SHOW COLUMNS FROM wp_usermeta", describe},
			{"SELECT c.COLUMN_NAME, c.COLUMN_TYPE FROM information_schema.COLUMNS c WHERE c.TABLE_NAME = 'wp_usermeta'",
				[]cell{{"c.COLUMN_NAME", "VARCHAR", "meta_value", ""}, {"c.COLUMN_TYPE", "VARCHAR", "longtext", ""}}},
		} {
			h.check(t, f)
		}
	})

	t.Run("a checked copy", func(t *testing.T) {
		newHarness(true, nil, shop()...).check(t, one("SELECT MAX(meta_value) AS v FROM wp_usermeta", "v", "LONGTEXT", ""))
	})

	// A table's own column names stand in the note, whatever their case.
	t.Run("another table's columns", func(t *testing.T) {
		h := newHarness(false, nil, table("app_settings", "id int", "Setting_Key varchar", "Setting_Value text"))
		h.check(t, one("SELECT MAX(setting_value) AS v FROM app_settings", "v", "TEXT",
			"withheld (made from a key/value table's values; select Setting_Key and Setting_Value straight from the table)"))
	})

	// The key/value tables are sampled only for text that needs it.
	t.Run("what is judged", func(t *testing.T) {
		h := newHarness(false, nil, shop()...)
		h.check(t, form{"SELECT COUNT(*) AS n FROM wp_usermeta", []cell{{"n", "BIGINT", "31", ""}}})
		h.check(t, form{"SELECT 'k' AS a, n.topic FROM notes n", []cell{{"a", "VARCHAR", "k", ""}, {"n.topic", "VARCHAR", "blue", ""}}})
		if want := map[string]int{"notes": 1}; !maps.Equal(h.calls, want) {
			t.Errorf("judged %v, want %v", h.calls, want)
		}
		clear(h.calls)
		h.check(t, form{"SELECT MAX(meta_value) AS a, MIN(meta_value) AS b FROM wp_usermeta JOIN wp_posts p ON p.id = user_id",
			[]cell{{"a", "LONGTEXT", "Ada", madeNote}, {"b", "LONGTEXT", "Ada", madeNote}}})
		if want := map[string]int{"wp_usermeta": 1}; !maps.Equal(h.calls, want) {
			t.Errorf("judged %v, want %v", h.calls, want)
		}
	})

	// A table keyed by data, such as people's names, reads as a plain one
	// through a subquery as it does directly.
	t.Run("a table judged plain", func(t *testing.T) {
		h := newHarness(false, []model.Finding{{Table: "wp_usermeta", Column: "meta_key", Category: model.CatPersonName,
			Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Matched: 9}}, shop()...)
		judge := h.r.src.Judge
		h.r.src.Judge = func(ctx context.Context, t *model.Table) scan.TableVerdict {
			v := judge(ctx, t)
			v.Summary.Kind, v.Summary.KeyColumn, v.Summary.ValueColumn = "table", "", ""
			return v
		}
		for _, f := range []form{
			{"SELECT m.meta_key, m.meta_value FROM wp_usermeta m",
				[]cell{{"m.meta_key", "VARCHAR", "Ada", "person_name"}, {"m.meta_value", "LONGTEXT", "blue", ""}}},
			{"SELECT x.meta_key, x.meta_value FROM (SELECT * FROM wp_usermeta) x",
				[]cell{{"x.meta_key", "VARCHAR", "Ada", "person_name"}, {"x.meta_value", "LONGTEXT", "blue", ""}}},
			{"SELECT * FROM notes UNION ALL SELECT umeta_id, meta_value FROM wp_usermeta",
				[]cell{{"id", "INT", "7", ""}, {"topic", "VARCHAR", "blue", ""}}},
			{"SELECT * FROM (SELECT * FROM shoppers) x JOIN wp_usermeta m ON m.user_id = x.id",
				[]cell{{"x.display", "VARCHAR", "blue", ""}}},
		} {
			h.check(t, f)
		}
	})
}

// TestDottedAlias: a quoted label with a dot can neither hide a column from
// its table nor pass for a table's column or a row's key.
func TestDottedAlias(t *testing.T) {
	h := newHarness(false, nil, shop()...)
	for _, f := range []form{
		// Under a table's alias, the column is a renamed one of that table,
		// which takes the worst verdict among its columns of text.
		{"SELECT c.first_name AS 'a.b' FROM customers c", []cell{{"c.a.b", "VARCHAR", "Ada", "address"}}},
		{"SELECT c.street_address 'x.y' FROM customers c", []cell{{"c.x.y", "VARCHAR", "12 Ermou", "address"}}},
		{"SELECT m.meta_value AS 'A.b' FROM wp_usermeta m", []cell{{"m.A.b", "LONGTEXT", "Ada", renamedNote}}},
		{"SELECT m.meta_value AS 'v' FROM wp_usermeta m", []cell{{"m.v", "LONGTEXT", "Ada", renamedNote}}},

		// Without one, it's computed, by its whole name.
		{"SELECT MAX(meta_value) AS 'v' FROM wp_usermeta", []cell{{"v", "LONGTEXT", "Ada", madeNote}}},
		{"SELECT MAX(meta_value) AS 'a.b' FROM wp_usermeta", []cell{{"a.b", "LONGTEXT", "Ada", madeNote}}},
		{"SELECT MAX(CASE WHEN meta_key = 'theme' THEN meta_value END) AS 'user.val' FROM wp_usermeta",
			[]cell{{"user.val", "LONGTEXT", "Ada", madeNote}}},
		{"SELECT 'user.id', 'user.val' UNION ALL SELECT m.meta_key, m.meta_value FROM wp_usermeta m",
			[]cell{{"user.id", "VARCHAR", "nickname", madeNote}, {"user.val", "LONGTEXT", "Ada", madeNote}}},
		{"SELECT MAX(meta_value) AS 'first_name.x' FROM wp_usermeta", []cell{{"first_name.x", "LONGTEXT", "Ada", "person_name"}}},
		{"SELECT UPPER(n.topic) AS 'a.b' FROM notes n", []cell{{"a.b", "VARCHAR", "BLUE", ""}}},

		// A name that could be a table's column is withheld, whichever
		// column of the statement has it.
		{"SELECT p.post_status, CONCAT(m.meta_value, '') AS 'p.post_title' FROM wp_posts p JOIN wp_usermeta m ON m.user_id = p.id",
			[]cell{{"p.post_status", "VARCHAR", "publish", ""}, {"p.post_title", "LONGTEXT", "Ada", dottedNote}}},
		{"SELECT m.meta_key, m.meta_value FROM wp_usermeta m WHERE EXISTS (SELECT 'M.meta_value')",
			[]cell{{"m.meta_key", "VARCHAR", "session_count", ""}, {"m.meta_value", "LONGTEXT", "Ada", dottedNote}}},
		{"SELECT REVERSE(c.first_name) AS 'c.status' FROM customers c", []cell{{"c.status", "VARCHAR", "adA", dottedNote}}},
		{"SELECT COUNT(*) AS 'c.n' FROM customers c", []cell{{"c.n", "BIGINT", "31", dottedNote}}},

		// Nor is such a name a row's key: the value has none beside it.
		{"SELECT 'x' AS 'm.meta_key', m.meta_value FROM wp_usermeta m",
			[]cell{{"m.meta_key", "VARCHAR", "x", dottedNote}, {"m.meta_value", "LONGTEXT", "Ada", noKeyNote}}},
		{"SELECT MAX(m.meta_value) AS 'm.meta_key', m.meta_value FROM wp_usermeta m",
			[]cell{{"m.meta_key", "LONGTEXT", "Ada", dottedNote}, {"m.meta_value", "LONGTEXT", "Ada", noKeyNote}}},
		{"SELECT 'm.meta_key', m.meta_value FROM wp_usermeta m",
			[]cell{{"m.meta_key", "VARCHAR", "m.meta_key", dottedNote}, {"m.meta_value", "LONGTEXT", "Ada", noKeyNote}}},
	} {
		h.check(t, f)
	}

	// The column is shown under its label: whole when no table's alias
	// stands before the dot.
	out := h.run("SELECT COUNT(*) AS 'a.b', c.status AS 'x.y' FROM customers c", []string{"a.b BIGINT", "c.x.y VARCHAR"},
		[]Value{text("31"), text("active")})
	if got := out.Columns[0]; got.Label != "a.b" || got.Table != "" {
		t.Errorf("a computed column shows as %+v, want the label a.b and no table", got)
	}
	if got := out.Columns[1]; got.Label != "x.y" || got.Table != "c" {
		t.Errorf("a table's column shows as %+v, want the label x.y under c", got)
	}
}

// TestRowKeyType: a number under the key column's name is no key to a table
// keyed by text, and is one to a table keyed by numbers, such as Magento's.
func TestRowKeyType(t *testing.T) {
	h := newHarness(false, nil, shop()...)
	for _, f := range []form{
		{"SELECT m.umeta_id AS meta_key, m.meta_value FROM wp_usermeta m",
			[]cell{{"m.meta_key", "UNSIGNED BIGINT", "17", ""}, {"m.meta_value", "LONGTEXT", "Ada", noKeyNote}}},
		{"SELECT NOW() AS meta_key, m.meta_key, m.meta_value FROM wp_usermeta m",
			[]cell{{"meta_key", "DATETIME", "2026-11-02 10:00:00", ""}, {"m.meta_key", "VARCHAR", "nickname", ""},
				{"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
		{"SELECT m.meta_key, m.meta_value FROM wp_usermeta m",
			[]cell{{"m.meta_key", "CHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
	} {
		h.check(t, f)
	}

	const name = "customer_entity_varchar"
	presets := &preset.Result{Meta: map[string]*preset.MetaTable{name: {Key: "attribute_id", Value: "value",
		Label: func(key string) string { return map[string]string{"5": "firstname", "9": "prefix_style"}[key] }}}}
	h = newHarness(false, nil, table(name, "value_id int", "attribute_id smallint", "entity_id int", "value varchar"))
	h.r.src.Presets = presets
	h.r.src.Judge = func(ctx context.Context, t *model.Table) scan.TableVerdict {
		return scan.JudgeTable(ctx, nil, presets, t, scan.Options{})
	}
	for _, f := range []form{
		{"SELECT v.attribute_id, v.value FROM customer_entity_varchar v",
			[]cell{{"v.attribute_id", "UNSIGNED SMALLINT", "5", ""}, {"v.value", "VARCHAR", "Ada", "person_name"}}},
		{"SELECT v.attribute_id, v.value FROM customer_entity_varchar v",
			[]cell{{"v.attribute_id", "UNSIGNED SMALLINT", "9", ""}, {"v.value", "VARCHAR", "compact", ""}}},
		{"SELECT v.value AS attribute_id, v.value FROM customer_entity_varchar v",
			[]cell{{"v.attribute_id", "VARCHAR", "Ada", "withheld (renamed: a key/value table's text column; select attribute_id and value by their own names)"},
				{"v.value", "VARCHAR", "Ada", "withheld (select attribute_id beside value)"}}},
	} {
		h.check(t, f)
	}
}

// TestRenamedKey: another column of the table under its key column's name is
// no key, and the value column under another column's name is no such
// column.
func TestRenamedKey(t *testing.T) {
	h := newHarness(false, nil, append(shop(), table("wp_options", "option_id int", "option_name varchar", "option_value longtext", "autoload varchar"))...)
	const (
		noOption     = "withheld (select option_name beside option_value)"
		reoptionNote = "withheld (renamed: a key/value table's text column; select option_name and option_value by their own names)"
	)
	for _, f := range []form{
		{"SELECT o.option_name, o.option_value FROM wp_options o",
			[]cell{{"o.option_name", "VARCHAR", "session_count", ""}, {"o.option_value", "LONGTEXT", "3", ""}}},
		{"SELECT o.autoload AS option_name, o.option_value FROM wp_options o",
			[]cell{{"o.option_name", "VARCHAR", "yes", reoptionNote}, {"o.option_value", "LONGTEXT", "Ada", noOption}}},
		{"SELECT o.autoload option_name, o.option_value FROM wp_options o WHERE o.option_name = 'theme'",
			[]cell{{"o.option_name", "VARCHAR", "yes", reoptionNote}, {"o.option_value", "LONGTEXT", "Ada", noOption}}},
		{"SELECT @a := 1, o.autoload AS option_name, o.option_value FROM wp_options o",
			[]cell{{"@a := 1", "BIGINT", "1", ""}, {"o.option_name", "VARCHAR", "yes", reoptionNote}, {"o.option_value", "LONGTEXT", "Ada", noOption}}},
		{"SELECT m.meta_value AS meta_key FROM wp_usermeta m", []cell{{"m.meta_key", "LONGTEXT", "Ada", renamedNote}}},
		// The key read again elsewhere is still the key.
		{"SELECT m.meta_key, m.meta_value FROM wp_usermeta m WHERE m.meta_key IN (SELECT LOWER(meta_key) AS meta_key FROM wp_usermeta)",
			[]cell{{"m.meta_key", "VARCHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
		{"SELECT @n := @n + 1 AS n, m.meta_key, m.meta_value FROM wp_usermeta m",
			[]cell{{"n", "BIGINT", "1", ""}, {"m.meta_key", "VARCHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
		// A CTE's column list that names the key column beside another
		// column renames nothing of the table read directly.
		{"WITH busy (meta_key, n) AS (SELECT meta_key, COUNT(user_id) FROM wp_usermeta GROUP BY meta_key) " +
			"SELECT m.meta_key, m.meta_value FROM wp_usermeta m JOIN busy b ON b.meta_key = m.meta_key WHERE b.n > 1",
			[]cell{{"m.meta_key", "VARCHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
		{"WITH picked (user_id, meta_key) AS (SELECT user_id, meta_key FROM wp_usermeta) " +
			"SELECT m.meta_key, m.meta_value FROM wp_usermeta m JOIN picked p ON p.user_id = m.user_id AND p.meta_key = m.meta_key",
			[]cell{{"m.meta_key", "VARCHAR", "nickname", ""}, {"m.meta_value", "LONGTEXT", "Ada", "person_name"}}},
	} {
		h.check(t, f)
	}
}

// TestRowWithoutKey: a value is withheld when its row's key is NULL, as a
// ROLLUP's subtotals have it, or can't be read; a NULL value stays one.
func TestRowWithoutKey(t *testing.T) {
	h := newHarness(false, nil, shop()...)
	const sql = "SELECT m.meta_key, m.meta_value FROM wp_usermeta m"
	cols := []Column{{Name: "m.meta_key", Type: "VARCHAR"}, {Name: "m.meta_value", Type: "LONGTEXT"}}
	out := h.r.Result(context.Background(), sql, cols, [][]Value{
		{text("theme"), text("blue")},
		{{Null: true}, text("Ada")},
		{{Withheld: 2 << 20}, text("Ada")},
		{text("nick\xff"), text("Ada")},
		{{Null: true}, {Null: true}},
	})
	for i, want := range []any{"blue", Withheld, Withheld, Withheld, nil} {
		if got := out.Rows[i][1]; got != want {
			t.Errorf("row %d shows %v, want %v", i, got, want)
		}
	}
	if !hasNote(out, "meta_value: 3 values "+nullKeyNote) {
		t.Errorf("notes %q", out.Notes)
	}
}

// TestExpressionUnderAlias: the driver names an expression by its text, so
// one that starts with a table's column reads as a column of that table.
// Text so named is followed as a computed column's is. The server gives text
// for || with PIPES_AS_CONCAT in its sql_mode.
func TestExpressionUnderAlias(t *testing.T) {
	h := newHarness(false, nil, append(shop(), table("refunds", "id int", "customer's_ref varchar"))...)
	const from = " FROM wp_posts p JOIN wp_usermeta m ON m.user_id = p.id"
	for _, f := range []form{
		{"SELECT p.post_title || meta_value" + from, []cell{{"p.post_title || meta_value", "LONGTEXT", "Offers Ada", madeNote}}},
		{"SELECT p.`post_title` || meta_value" + from, []cell{{"p.`post_title` || meta_value", "LONGTEXT", "Offers Ada", madeNote}}},
		{"SELECT s.display || meta_value FROM shoppers s JOIN wp_usermeta m ON m.user_id = s.id",
			[]cell{{"s.display || meta_value", "LONGTEXT", "blue Ada", madeNote}}},
		// A string with the expression's text doesn't make it a label.
		{"SELECT p.post_title || m.meta_value" + from + " WHERE EXISTS (SELECT 'post_title || m.meta_value')",
			[]cell{{"p.post_title || m.meta_value", "LONGTEXT", "Offers Ada", madeNote}}},
		{"SELECT p.post_title || post_status" + from, []cell{{"p.post_title || post_status", "VARCHAR", "Offers publish", ""}}},
		{"SELECT p.post_date + INTERVAL 1 DAY" + from, []cell{{"p.post_date + INTERVAL 1 DAY", "DATETIME", "2026-11-03 00:00:00", ""}}},
		// A table's own columns, and renamed ones, keep their answer, even
		// when a name can't be read as an expression, or is also a value's.
		{"SELECT r.`customer's_ref` FROM refunds r JOIN wp_usermeta m ON m.user_id = r.id",
			[]cell{{"r.customer's_ref", "VARCHAR", "A-17", ""}}},
		{"SELECT p.post_status AS v FROM wp_posts p WHERE p.id IN (SELECT MAX(meta_value) AS v FROM wp_usermeta)",
			[]cell{{"p.v", "VARCHAR", "publish", ""}}},
		{"SELECT p.post_title, p.post_status AS state" + from, []cell{{"p.post_title", "VARCHAR", "Offers", ""}, {"p.state", "VARCHAR", "publish", ""}}},
		{"SELECT p.post_title AS 'Customer''s title'" + from, []cell{{"p.Customer's title", "VARCHAR", "Offers", ""}}},
		{"SELECT p.post_title AS 'Post title', p.post_status AS '\xce\xba \xce\xb1'" + from,
			[]cell{{"p.Post title", "VARCHAR", "Offers", ""}, {"p.\xce\xba \xce\xb1", "VARCHAR", "publish", ""}}},
		{"SELECT c.first_name AS 'First name' FROM customers c JOIN wp_usermeta m ON m.user_id = c.id",
			[]cell{{"c.First name", "VARCHAR", "Ada", "address"}}},
		{"SELECT s.display AS 'Shown as' FROM shoppers s JOIN wp_usermeta m ON m.user_id = s.id", []cell{{"s.Shown as", "VARCHAR", "blue", ""}}},
		// Nor does a statement that names no key/value table change, or an
		// EXPLAIN.
		{"SELECT p.post_title || post_status FROM wp_posts p", []cell{{"p.post_title || post_status", "VARCHAR", "Offers publish", ""}}},
		{"EXPLAIN SELECT 1" + from, []cell{{"p.a || meta_value", "VARCHAR", "x", ""}}},
	} {
		h.check(t, f)
	}
}
