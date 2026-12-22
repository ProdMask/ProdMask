package dbconn

import (
	"maps"
	"math/rand"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// valueColumn is the column the tests follow, a key/value table's value.
const valueColumn = "meta_value"

// origin is what a caller that knows the tables takes from Sources.
type origin string

const (
	fromValue origin = "made from the value, or from any column"
	known     origin = "made from other columns"
	lost      origin = "traced to a name that's no table's column"
)

func originOf(from, ends map[string]bool) origin {
	if from[valueColumn] || from["*"] {
		return fromValue
	}
	for name := range ends {
		if !statementColumns[name] {
			return lost
		}
	}
	return known
}

// clauseWords are the keywords the walks look for. After a dot or an @ each
// is a name.
var clauseWords = strings.Fields("as except fetch from group having intersect into join limit lock minus offset order " +
	"procedure select straight_join table union values where window with")

// statementColumns are the columns of the tables the tests' statements read.
var statementColumns = map[string]bool{"umeta_id": true, "user_id": true, "meta_key": true, "meta_value": true, "note": true, "id": true}

// TestSources: for each rule of the walk, a statement, a column's name as
// the driver gives it, and where it comes from.
func TestSources(t *testing.T) {
	// Texts of more than 250 bytes, which the servers cut at about 256:
	// the value column's name stands past the cut.
	notes := strings.Repeat("note, ", 45)
	longText := "CONCAT(" + notes + "meta_value)"
	longLabel := strings.Repeat("a customer first name, ", 12)
	for _, c := range []struct {
		q, name string
		want    origin
	}{
		// A direct read, a rename, an alias of each kind, and the same
		// through a derived table or a CTE.
		{"SELECT x.meta_value FROM (SELECT meta_value FROM wp_usermeta) x", "x.meta_value", fromValue},
		{"SELECT x.v FROM (SELECT meta_value AS v FROM wp_usermeta) x", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT meta_value V FROM wp_usermeta) x", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT meta_value 'v' FROM wp_usermeta) x", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT MAX(meta_value) 'v' FROM wp_usermeta) x", "x.v", fromValue},
		{`SELECT x.v FROM (SELECT MAX(meta_value) "v" FROM wp_usermeta) x`, "x.v", fromValue},
		{"SELECT x.v FROM (SELECT MAX(meta_value) ` v ` FROM wp_usermeta) x", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT MAX(meta_value) AS 'v' FROM wp_usermeta) x", "x.v", fromValue},
		{"WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT v AS name FROM w", "w.name", fromValue},
		{"WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT UPPER(v) FROM w", "UPPER(v)", fromValue},
		{"WITH w AS (SELECT meta_value AS v FROM wp_usermeta) TABLE w", "w.v", fromValue},
		{"SELECT x.end FROM (SELECT meta_value AS end FROM wp_usermeta) x", "x.end", fromValue},
		{"SELECT x.`Customer's value` FROM (SELECT meta_value AS 'Customer''s value' FROM wp_usermeta) x", "x.Customer's value", fromValue},
		{"SELECT DISTINCT x.v FROM (SELECT ALL meta_value AS v FROM wp_usermeta) x", "x.v", fromValue},
		// Functions, pivots and subqueries in the select list.
		{"SELECT MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END) AS fn FROM wp_usermeta", "fn", fromValue},
		{"SELECT MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END) FROM wp_usermeta",
			"MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END)", fromValue},
		{"SELECT (SELECT meta_value FROM wp_usermeta LIMIT 1) AS s FROM users", "s", fromValue},
		{"SELECT (SELECT meta_value FROM wp_usermeta LIMIT 1) FROM users",
			"(SELECT meta_value FROM wp_usermeta LIMIT 1)", fromValue},
		{"WITH w AS (SELECT meta_value FROM wp_usermeta) SELECT (SELECT * FROM w LIMIT 1) FROM users",
			"(SELECT * FROM w LIMIT 1)", fromValue},
		{"SELECT SUBSTRING(meta_value FROM 2) AS s FROM wp_usermeta", "s", fromValue},
		{"SELECT SUBSTRING(meta_value FROM 2) FROM wp_usermeta", "SUBSTRING(meta_value FROM 2)", fromValue},
		{"SELECT NTH_VALUE(meta_value, 2) FROM FIRST OVER (ORDER BY umeta_id) AS n FROM wp_usermeta", "n", fromValue},
		{"SELECT GROUP_CONCAT(meta_value ORDER BY umeta_id SEPARATOR '|') AS g FROM wp_usermeta", "g", fromValue},
		{"SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n) OVER () AS p, MAX(meta_value) AS v FROM wp_usermeta", "v", fromValue},
		// A quoted name's own text, and a derived column the server names by
		// its text.
		{"SELECT t.`MAX(meta_value)` FROM (SELECT MAX(meta_value) FROM wp_usermeta) t", "t.MAX(meta_value)", fromValue},
		{"SELECT t.`MAX(meta_value)` AS m FROM (SELECT MAX(meta_value) FROM wp_usermeta) t", "t.m", fromValue},
		{"SELECT t.`MAX(``meta_value``)` AS m FROM (SELECT MAX(`meta_value`) FROM wp_usermeta) t", "t.m", fromValue},
		{"SELECT t.`MAX(``a b``)` AS m FROM (SELECT MAX(`a b`) FROM wp_usermeta) t", "t.m", known},
		{"SELECT t.`it's a value` AS m FROM (SELECT 1) t", "t.m", lost},
		{"SELECT t.Name_exp_2 AS m FROM (SELECT 1, CONCAT(meta_value) FROM wp_usermeta) t", "t.m", fromValue},
		{`SELECT "` + strings.Repeat("n'", 130) + `" AS m FROM wp_usermeta`, "m", fromValue},
		// A label another item has too, and a label that leads to itself.
		{"SELECT x.note FROM (SELECT note FROM notes) x JOIN (SELECT meta_value AS note FROM wp_usermeta) y ON 1=1", "x.note", fromValue},
		{"SELECT a AS b, b AS a, meta_value AS c FROM wp_usermeta", "a", known},
		// A letter whose case folds to another's: the servers may take both
		// spellings for one name.
		{"SELECT x.\xc5\xbfum AS a FROM (SELECT meta_value AS sum FROM wp_usermeta) x", "x.a", fromValue},

		// What must not count.
		{"SELECT DATE_FORMAT(p.post_date, '%Y-%m') AS month, COUNT(*) FROM wp_posts p JOIN wp_usermeta m ON 1=1 WHERE m.meta_value = 'x' GROUP BY month",
			"month", known},
		{"WITH o AS (SELECT DATE_FORMAT(p.post_date, '%Y-%m') AS month, m.meta_value AS total FROM wp_posts p JOIN wp_postmeta m ON m.post_id = p.id) SELECT o.month, SUM(o.total) FROM o GROUP BY o.month",
			"o.month", known},
		// A function's name is no column's, whatever another item is called.
		{"SELECT MAX(p.post_title) AS t, MAX(m.meta_value) AS max FROM wp_posts p JOIN wp_postmeta m ON m.post_id = p.id", "t", known},
		{"SELECT UPPER(max) AS t FROM (SELECT MAX(meta_value) AS max FROM wp_postmeta) x", "t", fromValue},
		{"SELECT COUNT(*) FROM wp_usermeta WHERE meta_value = 'x'", "COUNT(*)", known},
		{"SELECT m.meta_key, DATE '2026-01-01' FROM wp_usermeta m", "DATE '2026-01-01'", known},
		{"SELECT MAX(m.meta_value) IS NULL, CASE WHEN p.a THEN 'x' ELSE NULL END AS size FROM wp_posts p, wp_postmeta m", "size", known},
		{"SELECT MAX(m.meta_value) + 1, LEFT(p.post_title, 1) AS t FROM wp_posts p, wp_postmeta m", "t", known},
		{"SELECT user_id * umeta_id AS a FROM wp_usermeta", "a", known},
		// What an operator stands before is no label.
		{"SELECT m.meta_value + n, UPPER(p.n) AS u FROM wp_usermeta m, notes p", "u", known},
		{"SELECT m.meta_value = 'n', UPPER(p.n) AS u FROM wp_usermeta m, notes p", "u", known},
		{"SELECT id + v, x.v AS n FROM (SELECT * FROM notes) x, wp_usermeta", "x.n", lost},
		{"SELECT {fn UPPER(meta_value)} v FROM wp_usermeta", "v", fromValue},
		{"SELECT CAST(user_id AS CHAR) FROM wp_usermeta", "CAST(user_id AS CHAR)", known},
		{"SELECT CAST(user_id AS CHAR) FROM wp_usermeta", "char", lost},
		{"SELECT 'total', COUNT(*) FROM wp_usermeta", "total", known},
		// A union that starts with a constant leaves the columns beside it alone.
		{"SELECT DATE_FORMAT(p.post_date, '%Y') AS y, x.n FROM wp_posts p, (SELECT 'a', COUNT(*) AS n FROM wp_posts UNION ALL " +
			"SELECT 'b', COUNT(meta_value) FROM wp_usermeta) x", "y", known},
		{"SELECT 'Customer''s orders', COUNT(*) FROM wp_usermeta", "Customer's orders", known},
		{"SELECT p.post_title AS 'Customer''s title' FROM wp_posts p, wp_usermeta m", "p.Customer's title", known},
		{`SELECT "Don't know" AS label, COUNT(*) FROM wp_usermeta`, "label", known},
		{"WITH w AS (SELECT meta_key AS k FROM wp_usermeta) SELECT k, COUNT(*) FROM w GROUP BY k", "w.k", known},
		{"SELECT s.status, COUNT(*) FROM (SELECT p.post_status AS status FROM wp_posts p JOIN wp_postmeta m ON m.post_id = p.id WHERE m.meta_value = 'x') s GROUP BY s.status",
			"s.status", known},

		// Set operators: a chain, parenthesised branches, and branches that
		// nest their own.
		{"SELECT 'k' AS a UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"SELECT 'k' UNION ALL SELECT meta_value FROM wp_usermeta", "k", fromValue},
		{"SELECT note FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"SELECT meta_value AS a FROM wp_usermeta EXCEPT SELECT 'k'", "a", fromValue},
		{"SELECT 'k' AS a INTERSECT SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"SELECT note AS a FROM notes MINUS SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"SELECT note AS a FROM notes MINUS (SELECT meta_value FROM wp_usermeta)", "a", fromValue},
		{"SELECT x.minus AS a FROM (SELECT meta_value AS minus FROM wp_usermeta) x", "x.a", fromValue},
		{"SELECT 'x' AS a UNION ALL SELECT 'y' UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"(SELECT 'k' AS a) UNION ALL (SELECT meta_value FROM wp_usermeta)", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL (SELECT 'x' UNION ALL SELECT meta_value FROM wp_usermeta)", "a", fromValue},
		{"(SELECT 'k' AS a UNION ALL SELECT 'x') UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"(SELECT a FROM notes UNION ALL SELECT 'x') UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"(((SELECT 'k' AS a UNION ALL SELECT 'x') UNION ALL SELECT 'y') EXCEPT SELECT 'z') UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL (WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT v FROM w)", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL WITH w AS (SELECT meta_value AS v FROM wp_usermeta) SELECT v FROM w", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL SELECT * FROM (SELECT meta_value FROM wp_usermeta) x", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL TABLE wp_usermeta", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL (TABLE wp_usermeta)", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL (WITH w AS (SELECT 1) TABLE wp_usermeta)", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL VALUES ROW('x'), ROW((SELECT meta_value FROM wp_usermeta LIMIT 1))", "a", fromValue},
		{"SELECT 'k' AS a UNION ALL meta", "a", fromValue}, // a branch the walk can't read
		{"SELECT x.k FROM (SELECT x.k FROM (SELECT 'k' AS k) x UNION ALL SELECT meta_value FROM wp_usermeta) x", "x.k", fromValue},
		// A column the statement never names: a first branch with a *, a
		// TABLE, an item without a label, or a VALUES.
		{"SELECT * FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"SELECT n.* FROM notes n UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"TABLE notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"SELECT CONCAT(note, '') FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "CONCAT(note, '')", fromValue},
		{"SELECT note LIKE 'v' FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note LIKE 'v'", fromValue},
		{"SELECT note IS NULL FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note IS NULL", fromValue},
		{"SELECT CASE WHEN note THEN 'a' END FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "column_0", lost},
		{"SELECT note LIKE 'v' FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "column_0", lost},
		{"SELECT x.note AS n FROM (SELECT * FROM notes UNION ALL SELECT meta_value FROM wp_usermeta) x", "x.n", fromValue},
		{"SELECT x.note FROM (SELECT * FROM notes UNION ALL SELECT meta_value FROM wp_usermeta) x", "x.note", fromValue},
		{"WITH w AS (SELECT * FROM notes UNION ALL SELECT meta_value FROM wp_usermeta) SELECT w.note AS n FROM w", "w.n", fromValue},
		{"VALUES ROW('k') UNION ALL SELECT meta_value FROM wp_usermeta", "column_0", fromValue},
		{"VALUES ('k') UNION ALL SELECT meta_value FROM wp_usermeta", "k", fromValue},
		{"VALUES ('k'), ((SELECT meta_value FROM wp_usermeta LIMIT 1))", "k", fromValue},
		{"SELECT v.column_0 AS a FROM (VALUES ROW((SELECT meta_value FROM wp_usermeta LIMIT 1))) v", "v.a", fromValue},
		// A WHERE of the later branch makes no column, and a count makes
		// none from the value.
		{"SELECT 'active' AS status, COUNT(*) FROM wp_usermeta WHERE meta_value = '1' UNION ALL SELECT 'inactive', COUNT(*) FROM wp_usermeta WHERE meta_value = '0'",
			"status", known},
		{"SELECT 'posts' AS what, COUNT(*) FROM wp_posts UNION ALL SELECT 'meta', COUNT(*) FROM wp_usermeta", "what", known},
		{"SELECT 'posts' AS what, COUNT(*) FROM wp_posts UNION ALL ((SELECT 'meta', COUNT(*) FROM wp_usermeta))", "what", known},
		{"SELECT 'orders' AS what, COUNT(*) FROM wp_posts UNION ALL SELECT 'revenue', SUM(meta_value) FROM wp_postmeta", "what", fromValue},

		// Column lists.
		{"WITH w (a, b) AS (SELECT meta_key, meta_value FROM wp_usermeta) SELECT b FROM w", "w.b", fromValue},
		{"WITH RECURSIVE v AS (SELECT 1), w (a, b) AS (SELECT meta_key, meta_value FROM wp_usermeta) SELECT a FROM w", "w.a", fromValue},
		{"SELECT x.v FROM (SELECT meta_value FROM wp_usermeta) AS x (v)", "x.v", fromValue},
		{"SELECT x.v FROM ((SELECT meta_value FROM wp_usermeta)) x (`V`)", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT * FROM wp_usermeta) x (a, b, c, v)", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT DISTINCT * FROM wp_usermeta) x (a, b, c, v)", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT 1, * FROM wp_usermeta) x (z, a, b, c, v)", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT m.* FROM wp_usermeta m) x (a, b, c, v)", "x.v", fromValue},
		{"WITH w (v) AS (TABLE wp_usermeta) SELECT v FROM w", "w.v", fromValue},
		{"WITH w (n) AS (SELECT COUNT(*) FROM wp_usermeta) SELECT n FROM w", "w.n", known},
		{"WITH w (a) AS (SELECT 'k'), v AS (SELECT meta_value FROM wp_usermeta) SELECT a FROM w", "w.a", known},
		{"SELECT (SELECT 1) IN (meta_value, x) AS b FROM wp_usermeta", "x", lost},

		// JSON_TABLE's columns, nested ones included.
		{"SELECT j.fn FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$' COLUMNS (fn VARCHAR(50) PATH '$.first_name')) AS j", "j.fn", fromValue},
		{"SELECT j.ln FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$' COLUMNS (id FOR ORDINALITY, NESTED PATH '$.n[*]' COLUMNS (ln VARCHAR(50) PATH '$.last'))) j",
			"j.ln", fromValue},
		{"SELECT j.id FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$' COLUMNS (id FOR ORDINALITY, NESTED PATH '$.n[*]' COLUMNS (ln VARCHAR(50) PATH '$.last'))) j",
			"j.id", fromValue},
		{"SELECT j.a FROM JSON_TABLE('[1]', '$[*]' COLUMNS (a INT PATH '$')) j JOIN wp_usermeta m ON m.meta_value = 'x'", "j.a", known},
		{"SELECT j.b FROM JSON_TABLE('[1]', '$[*]' COLUMNS (NESTED PATH '$' COLUMNS (b INT PATH '$'))) j JOIN wp_usermeta m ON m.meta_value = 'x'", "j.b", known},
		{"SELECT j.fn FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$' COLUMNS (fn VARCHAR(50) PATH '$.x')) AS j", "j.varchar", lost},

		// A name with a dot: a quoted label, an alias and a label, or an
		// expression's text.
		{"SELECT MAX(meta_value) AS 'a.b' FROM wp_usermeta", "a.b", fromValue},
		{"SELECT MAX(meta_value) 'user.val' FROM wp_usermeta user", "user.val", fromValue},
		{"SELECT * FROM (SELECT MAX(meta_value) AS ' a.b' FROM wp_usermeta) x", "x.a.b", fromValue},
		{"SELECT CONCAT(n.note, m.meta_value) FROM notes n JOIN wp_usermeta m ON 1=1", "CONCAT(n.note, m.meta_value)", fromValue},
		{"SELECT m.meta_value LIKE 'a%' FROM wp_usermeta m", "m.meta_value LIKE 'a%'", fromValue},
		{"SELECT x.note FROM (SELECT * FROM notes) x JOIN wp_usermeta m ON 1=1", "x.note", known},
		{"SELECT * FROM (SELECT * FROM notes) x JOIN wp_usermeta m ON 1=1", "x.note", known},
		// The label after an alias counts, whether the statement defines the
		// alias or not.
		{"SELECT * FROM (SELECT meta_value AS note FROM wp_usermeta) x", "y.note", fromValue},
		// A constant can't vouch for an expression with its text, and a name
		// the statement never gives a column is lost.
		{"SELECT MAX(meta_value) FROM wp_usermeta WHERE EXISTS (SELECT 'MAX(meta_value)')", "MAX(meta_value)", fromValue},
		{"SELECT 1 FROM wp_usermeta", "it's", lost},
		{"SELECT 1 FROM wp_usermeta", "10:00", lost},
		{"SELECT 'it''s', meta_value AS \"it's\" FROM wp_usermeta", "it's", fromValue},
		// Strings side by side: MariaDB names the column after all of them,
		// and MySQL after the first.
		{"SELECT 'a' 'b' UNION ALL SELECT meta_value FROM wp_usermeta", "ab", fromValue},
		{"SELECT 'a' 'b' UNION ALL SELECT meta_value FROM wp_usermeta", "a", fromValue},
		{`SELECT 'a' "b" /* c */ 'd' UNION ALL SELECT meta_value FROM wp_usermeta`, "abd", fromValue},
		{"SELECT x.ab AS n FROM (SELECT 'a' 'b' UNION ALL SELECT meta_value FROM wp_usermeta) x", "x.n", fromValue},
		{"SELECT _utf8mb4'a' 'b', COUNT(*) FROM wp_usermeta", "ab", known},
		{"SELECT 'it''s' ' so', COUNT(*) FROM wp_usermeta", "it's so", known},
		{"SELECT 'it''s' ' so', COUNT(*) FROM wp_usermeta", "it's", known},
		// A character of four bytes, for which MariaDB writes ? in a name.
		{"SELECT MAX(meta_value) AS 'q\xf0\x9f\x98\x80z' FROM wp_usermeta", "q?z", fromValue},
		{"SELECT MAX(meta_value) `q\xf0\x9f\x98\x80z` FROM wp_usermeta", "q?z", fromValue},
		{"SELECT x.`q?z` AS n FROM (SELECT MAX(meta_value) AS 'q\xf0\x9f\x98\x80z' FROM wp_usermeta) x", "x.n", fromValue},
		{"WITH w (`q\xf0\x9f\x98\x80`) AS (SELECT meta_value FROM wp_usermeta) SELECT * FROM w", "w.q?", fromValue},
		{"SELECT n.note AS 'Our \xf0\x9f\x98\x80 notes' FROM notes n JOIN wp_usermeta m ON 1=1", "n.Our ? notes", known},
		{"SELECT 'it''s \xf0\x9f\x98\x80', COUNT(*) FROM wp_usermeta", "it's ?", known},
		// The first branch's columns the statement doesn't name count for
		// every label.
		{"SELECT x.k FROM (SELECT 'q' AS k) x JOIN (SELECT * FROM notes UNION ALL SELECT meta_value FROM wp_usermeta) y ON 1=1", "x.k", fromValue},

		// A name the server may have cut counts as any column, whatever it
		// was, and so does a reference to one.
		{"SELECT " + longText + " FROM wp_usermeta, notes", longText[:256], fromValue},
		{"SELECT * FROM (SELECT " + longText + " FROM notes, wp_usermeta) x", "x." + longText[:256], fromValue},
		{"SELECT averyveryverylongalias.a LIKE " + longText + " FROM wp_usermeta averyveryverylongalias", "averyveryverylongalias.a LIKE " + longText[:226], fromValue},
		{"SELECT MAX(meta_value) AS '" + longLabel + "' FROM wp_usermeta", longLabel[:256], fromValue},
		{"SELECT x.`" + longText[:256] + "` AS a FROM (SELECT " + longText + " FROM notes, wp_usermeta) x", "x.a", fromValue},

		// Words that are names until a clause's grammar follows, on MariaDB.
		{"SELECT x.v AS n FROM (SELECT 1 AS window, m.meta_value AS v FROM wp_usermeta m) x", "x.n", fromValue},
		{"SELECT x.window AS n FROM (SELECT m.meta_value AS window FROM wp_usermeta m) x", "x.n", fromValue},
		{"SELECT 1 AS `window`, (SELECT MAX(meta_value) FROM wp_usermeta) window", "window", fromValue},
		{"SELECT RANK() OVER w AS r, UPPER(n.note) AS v FROM notes n, wp_usermeta m WINDOW w AS (ORDER BY n.id)", "v", known},
		{"SELECT (SELECT 1 AS v) AS a, (SELECT MAX(meta_value) FROM wp_usermeta) v FETCH FIRST 1 ROW ONLY", "v", fromValue},
		{"SELECT (SELECT 1 AS v) AS a, (SELECT MAX(meta_value) FROM wp_usermeta) v OFFSET 0 ROWS", "v", fromValue},
		{"SELECT x.offset AS n FROM (SELECT 1 AS fetch, m.meta_value AS offset FROM wp_usermeta m) x", "x.n", fromValue},
		// A FROM that ends no list: the walk took one to end too soon, so
		// any column may be made from any.
		{"SELECT note IS DISTINCT FROM 'x', MAX(meta_value) AS v FROM wp_usermeta, notes", "v", fromValue},
		{"SELECT x.v FROM (SELECT id IS DISTINCT FROM 1, note AS v FROM notes) x, wp_usermeta", "x.v", fromValue},

		// An item without a label has its own text for a name, comments and
		// spaces included.
		{"SELECT UPPER( /* a */ note\n) FROM notes, wp_usermeta", "UPPER( /* a */ note\n)", known},
		{"SELECT SQL_NO_CACHE DISTINCT UPPER(note), 1 FROM notes, wp_usermeta", "UPPER(note)", known},
		{"SELECT n.id * 2, 1 FROM notes n, wp_usermeta", "n.id * 2", known},
		{"SELECT x.`UPPER(v)` AS n FROM (SELECT UPPER(v) FROM (SELECT meta_value AS v FROM wp_usermeta) y) x", "x.n", fromValue},
		{"SELECT 1 FROM notes, wp_usermeta", "UPPER(note)", lost},
		{"SELECT meta_value AS 'Shown as' FROM wp_usermeta offset", "offset.Shown as", fromValue}, // an alias the walk doesn't read
		{"SELECT (x.v), 1 FROM (SELECT meta_value AS v FROM wp_usermeta) x", "x.v", fromValue},
		{"SELECT (n.note), 1 FROM notes n UNION ALL SELECT meta_value, 2 FROM wp_usermeta", "note", fromValue},
		{"SELECT +note, 1 FROM notes UNION ALL SELECT meta_value, 2 FROM wp_usermeta", "note", fromValue},

		// A column that nothing defines and no table has: the walk missed
		// what it is.
		{"SELECT x.v FROM (SELECT * FROM notes) x, wp_usermeta", "x.v", lost},
		{"SELECT x.v AS n FROM (SELECT * FROM notes) x, wp_usermeta", "x.n", lost},
		{"SELECT v AS n FROM (SELECT * FROM notes) x, wp_usermeta", "x.n", lost},
		{"SELECT x.v v FROM (SELECT * FROM notes) x, wp_usermeta", "x.v", lost},
		{"SELECT UPPER(x.v) AS n FROM (SELECT * FROM notes) x, wp_usermeta", "n", lost},
		{"SELECT UPPER(x.v) AS v FROM (SELECT * FROM notes) x, wp_usermeta", "v", lost}, // an item vouches for nothing it uses
		{"SELECT (SELECT LOWER(x.v) AS v FROM notes LIMIT 1) AS v FROM (SELECT * FROM notes) x, wp_usermeta", "v", lost},
		{"WITH w (v) AS (SELECT UPPER(x.v) FROM (SELECT id FROM notes) x) SELECT w.v FROM w, wp_usermeta", "w.v", lost},
		{"SELECT UPPER(x.v) AS v FROM (SELECT LOWER(note) AS v FROM notes) x, wp_usermeta", "v", known},
		{"SELECT UPPER(x.note) AS note FROM (SELECT * FROM notes) x, wp_usermeta", "note", known},
		{"SELECT x.n FROM (SELECT UPPER(y.`v w`) AS n FROM (SELECT * FROM notes) y) x, wp_usermeta", "x.n", lost},
		{"SELECT 'k' AS n UNION ALL SELECT x.v FROM (SELECT id FROM notes) x, wp_usermeta", "n", lost},
		{"SELECT UPPER(c.v) AS n FROM (SELECT * FROM notes) c WHERE EXISTS (SELECT 1 FROM wp_usermeta c)", "n", lost},
		// What isn't a column, or is one of a table the server has checked.
		{"SELECT DATE_ADD('2026-01-01', INTERVAL s.seq DAY) AS day FROM seq_0_to_30 s, wp_usermeta", "day", known},
		{"SELECT (SELECT MAX(n.note) FROM shop.notes n) AS t FROM wp_usermeta", "t", known},
		{"SELECT shop.initials(note) AS t FROM notes, wp_usermeta", "t", known},
		{"SELECT NULL AS a, CURRENT_DATE AS b, 1.5e3 AS c, 2 AS d FROM wp_usermeta", "a", known},
		{"SELECT NULL AS a, CURRENT_DATE AS b, 1.5e3 AS c, 2 AS d FROM wp_usermeta", "b", known},
		{"SELECT NULL AS a, CURRENT_DATE AS b, 1.5e3 AS c, 2 AS d FROM wp_usermeta", "c", known},
		{"SELECT NULL AS a, CURRENT_DATE AS b, 1.5e3 AS c, 2 AS d FROM wp_usermeta", "d", known},

		// A value kept in a user variable and read back in the same
		// statement.
		{"SELECT @v := meta_value, @v AS x FROM wp_usermeta", "x", fromValue},
		{"SELECT @v AS x FROM wp_usermeta WHERE (@v := meta_value) IS NOT NULL", "x", fromValue},
	} {
		from, ends := StatementAliases(c.q).Sources(c.name)
		if got := originOf(from, ends); got != c.want {
			t.Errorf("%s:\n%q: %s, want %s; from %v, ends %v",
				c.q, c.name, got, c.want, slices.Sorted(maps.Keys(from)), slices.Sorted(maps.Keys(ends)))
		}
	}
	// A column or a variable named like a keyword leaves the items beside it
	// in their list, and the lists after it.
	for _, w := range clauseWords {
		for _, c := range []struct {
			q, name string
			want    origin
		}{
			{"SELECT x.v AS n FROM (SELECT t." + w + ", m.meta_value AS v FROM wp_usermeta m, notes t) x", "x.n", fromValue},
			{"SELECT x.v AS n FROM (SELECT @" + w + ", m.meta_value AS v FROM wp_usermeta m) x", "x.n", fromValue},
			{"WITH w AS (SELECT s." + w + " AS g, UPPER(s.meta_value) AS v FROM wp_usermeta s) SELECT w.g, w.v FROM w", "w.v", fromValue},
			{"SELECT 1 AS a, 'k' AS n UNION ALL SELECT t." + w + ", m.meta_value FROM wp_usermeta m, notes t", "n", fromValue},
			{"SELECT t." + w + ", GROUP_CONCAT(m.meta_value) AS `All values` FROM wp_usermeta m, notes t", "All values", fromValue},
			{"SELECT t." + w + ", UPPER(t.note) AS n FROM wp_usermeta m, notes t GROUP BY t." + w, "n", known},
			{"SELECT @" + w + ", UPPER(t.note) AS n FROM wp_usermeta m, notes t WHERE t.id > @" + w, "n", known},
		} {
			from, ends := StatementAliases(c.q).Sources(c.name)
			if got := originOf(from, ends); got != c.want {
				t.Errorf("%s:\n%q: %s, want %s", c.q, c.name, got, c.want)
			}
		}
	}
	// A statement the tokenizer refuses never runs; its columns may be made
	// from anything.
	if from, _ := StatementAliases(`SELECT 'a\'`).Sources("a"); !from["*"] {
		t.Errorf("an unreadable statement: from %v", from)
	}
}

// TestSourcesLabels: every way to label an item without AS, and labels the
// servers change, read by an outer select that renames the column: a label
// the walk missed would leave that column made from nothing.
func TestSourcesLabels(t *testing.T) {
	for _, c := range [][2]string{
		{"meta_value v", "v"}, {"meta_value 'v'", "v"}, {"meta_value`v`", "v"}, {"meta_value \"v\"", "v"},
		{"MAX(meta_value) 'v'", "v"}, {"MAX(meta_value) v", "v"}, {"meta_value'v'", "v"},
		{"meta_value end", "end"}, {"CASE WHEN a THEN meta_value END end", "end"}, {"meta_value unknown", "unknown"},
		{"meta_value 2fa", "2fa"}, {"meta_value `1`", "`1`"}, {"meta_value AS end", "end"}, {"meta_value AS null", "null"},
		{"meta_value AS '\x01 v'", "v"}, {"meta_value ' V '", "v"},
		// A column whose name is also a character set's, an operator's or a
		// literal's word.
		{"_m 'v', meta_value AS _m", "v"}, {"escape 'v', meta_value AS escape", "v"}, {"t.x'v', meta_value AS x", "v"},
		{"t.date 'v', meta_value AS date", "v"},
	} {
		q := "SELECT x." + c[1] + " AS a FROM (SELECT " + c[0] + " FROM wp_usermeta t) x"
		if from, _ := StatementAliases(q).Sources("x.a"); !from[valueColumn] {
			t.Errorf("%s: from %v", q, slices.Sorted(maps.Keys(from)))
		}
	}
	// A name keeps its own spelling beside the one it compares by, for the
	// caller's look.
	if from, _ := StatementAliases("SELECT MAX(A\xc4\xb1klama) AS t FROM x").Sources("t"); !from["a\xc4\xb1klama"] {
		t.Errorf("a name isn't in the sources as written: %v", from)
	}
	// A function's argument is no label: a column of that name is one the
	// statement doesn't place.
	if _, ends := StatementAliases("SELECT COUNT(a) FROM t").Sources("a"); !ends["a"] {
		t.Error("SELECT COUNT(a) FROM t: \"a\" is a label")
	}
}

// TestDottedLabels: every quoted text with a dot is listed, in the forms
// the servers may give it back as a label: in an alias, alone, after a
// character set's name, before another string, or in a VALUES.
func TestDottedLabels(t *testing.T) {
	for q, want := range map[string][]string{
		"SELECT m.meta_value AS ' M.V' FROM wp_usermeta m":               {"m.v"},
		"SELECT m.meta_value AS '\x01\tm.v' FROM wp_usermeta m":          {"m.v"},
		"SELECT m.meta_value AS 'm.v ' FROM wp_usermeta m":               {"m.v", "m.v "},
		"SELECT m.meta_value, 'm.meta_key' FROM wp_usermeta m":           {"m.meta_key"},
		"SELECT m.meta_value, _utf8mb4'm.meta_key' FROM wp_usermeta m":   {"m.meta_key"},
		"SELECT m.meta_value, _note 'm.meta_key' FROM wp_usermeta m, n":  {"m.meta_key"},
		"SELECT m.meta_value, 'm.meta_key' 'x' FROM wp_usermeta m":       {"m.meta_key", "m.meta_keyx"},
		"SELECT m.meta_value, 'm.meta' '_key' FROM wp_usermeta m":        {"m.meta", "m.meta_key"},
		"SELECT m.meta_value, 'm' \"\" '.Meta' /* a */ '_key' FROM t m":  {".meta", "m.meta_key"},
		"SELECT m.meta_value, 'm.a' `b`, 'c' FROM wp_usermeta m":         {"m.a"},
		"SELECT m.meta_value AS 'm.\xf0\x9f\x98\x80' FROM wp_usermeta m": {"m.?", "m.\xf0\x9f\x98\x80"},
		"SELECT MAX(a) \"a.b\", COUNT(*) `c.d` FROM t":                   {"a.b", "c.d"},
		"VALUES ('a.b', 'c')":                                              {"a.b"},
		"SELECT 'a', x.y, 1.5, 'b' FROM x":                                 {},
		"SELECT a FROM t WHERE EXISTS (SELECT 'm.meta_value') AND b = 'c'": {"m.meta_value"},
	} {
		got := slices.Sorted(maps.Keys(StatementAliases(q).DottedLabels))
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
	long := "m." + strings.Repeat("x", 300)
	wide := "m." + strings.Repeat("\xc3\xa9", 300)
	for text, cut := range map[string]string{long: long[:256], wide: string([]rune(wide)[:256])} {
		dotted := StatementAliases("SELECT MAX(a) AS '" + text + "' FROM t").DottedLabels
		if !dotted[text] || !dotted[cut] {
			t.Errorf("a long label isn't listed both whole and cut: %d forms", len(dotted))
		}
	}
	if dotted := StatementAliases("SELECT MAX(a) AS '" + wide + "' FROM t").DottedLabels; !dotted[wide[:256]] {
		t.Errorf("a long label isn't listed as cut at 256 bytes")
	}
}

// TestCTEs: the CTE names a statement defines, lower-cased.
func TestCTEs(t *testing.T) {
	got := StatementAliases("WITH W AS (SELECT 1), `x y` (a) AS (SELECT 2) SELECT * FROM (WITH v AS (SELECT 3) SELECT * FROM v) d, w").CTEs
	if want := map[string]bool{"w": true, "x y": true, "v": true}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestCollectAliasesNoWalk: the statement rules, which call collectAliases,
// never build the select-list walk.
func TestCollectAliasesNoWalk(t *testing.T) {
	toks, err := statementTokens("SELECT MAX(meta_value) AS 'a.b' FROM wp_usermeta UNION SELECT 1")
	if err != nil {
		t.Fatal(err)
	}
	if al, _ := collectAliases(toks); al.cols != nil || al.DottedLabels != nil {
		t.Errorf("collectAliases built the walk: %+v", al)
	}
}

// query is a statement under construction, with the column that holds the
// value: the names the servers may give it, each as its table's alias and
// its label.
type query struct {
	sql   string
	names []named
}

type named struct{ table, label string }

// ref is how an outer select names the column of its derived table or CTE.
func (n named) ref(alias string) string {
	if plainName(n.label) {
		return alias + "." + n.label
	}
	return alias + ".`" + strings.ReplaceAll(n.label, "`", "``") + "`"
}

// columnName is the driver's name for a column, as ColumnsWithAlias gives
// it, the label cut at 256 bytes as the servers cut it.
func columnName(n named) string {
	label := n.label
	if len(label) > 256 {
		label = label[:256]
		for !utf8.ValidString(label) {
			label = label[:len(label)-1]
		}
	}
	if n.table == "" {
		return label
	}
	return n.table + "." + label
}

// gen makes statements whose last select list has one column, made from the
// value column through renames, subqueries, CTEs, set operators and quoted
// names. The wrappers take new names from gen's counter, so a connection the
// walk finds is one it followed, not two labels that happen to be the same.
type gen struct{ n int }

func (g *gen) name(prefix string) string {
	g.n++
	return prefix + strconv.Itoa(g.n)
}

// bases are statements that read the value column straight from its table.
var bases = []func(*gen) query{
	func(g *gen) query {
		return query{"SELECT meta_value FROM wp_usermeta", []named{{"wp_usermeta", "meta_value"}}}
	},
	func(g *gen) query {
		return query{"SELECT `meta_value` FROM wp_usermeta", []named{{"wp_usermeta", "meta_value"}}}
	},
	func(g *gen) query {
		v := g.name("v")
		return query{"SELECT m.meta_value AS " + v + " FROM wp_usermeta m", []named{{"m", v}}}
	},
	func(g *gen) query {
		return query{"SELECT MAX(meta_value) FROM wp_usermeta", []named{{"", "MAX(meta_value)"}}}
	},
	func(g *gen) query {
		v := g.name("v")
		return query{"SELECT CONCAT(m.meta_value, '') AS '" + v + "' FROM wp_usermeta m", []named{{"", v}}}
	},
	func(g *gen) query {
		v := g.name("v")
		return query{`SELECT MAX(CASE WHEN meta_key = 'first_name' THEN meta_value END) "` + v + `" FROM wp_usermeta`, []named{{"", v}}}
	},
	func(g *gen) query {
		v := g.name("v")
		return query{"SELECT SUBSTRING(meta_value FROM 2) `" + v + "` FROM wp_usermeta", []named{{"", v}}}
	},
	func(g *gen) query {
		return query{"SELECT (SELECT meta_value FROM wp_usermeta LIMIT 1) FROM users",
			[]named{{"", "(SELECT meta_value FROM wp_usermeta LIMIT 1)"}}}
	},
	func(g *gen) query {
		return query{"SELECT NTH_VALUE(meta_value, 2) FROM FIRST OVER (ORDER BY umeta_id) FROM wp_usermeta",
			[]named{{"", "NTH_VALUE(meta_value, 2) FROM FIRST OVER (ORDER BY umeta_id)"}}}
	},
	func(g *gen) query {
		f, j := g.name("f"), g.name("j")
		return query{"SELECT " + j + "." + f + " FROM wp_usermeta m, JSON_TABLE(m.meta_value, '$' COLUMNS (id FOR ORDINALITY, NESTED PATH '$.n' COLUMNS (" + f + " VARCHAR(50) PATH '$.f'))) AS " + j,
			[]named{{j, f}}}
	},
	func(g *gen) query {
		q := g.name("q")
		return query{"SELECT " + q + ".meta_value FROM (TABLE wp_usermeta) " + q, []named{{q, "meta_value"}}}
	},
	func(g *gen) query {
		return query{"SELECT GROUP_CONCAT(DISTINCT meta_value ORDER BY umeta_id SEPARATOR ', ') FROM wp_usermeta GROUP BY user_id",
			[]named{{"", "GROUP_CONCAT(DISTINCT meta_value ORDER BY umeta_id SEPARATOR ', ')"}}}
	},
}

// wrappers put a query inside another, which passes its value column on.
var wrappers = []func(*gen, query) query{
	// Derived tables and CTEs, passing the column through by name, by *, or
	// renamed, with every kind of quoting.
	func(g *gen, q query) query {
		x := g.name("x")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + " FROM (" + q.sql + ") " + x, named{x, n.label}
		})
	},
	func(g *gen, q query) query {
		x := g.name("x")
		return each(q, func(n named) (string, named) { return "SELECT * FROM (" + q.sql + ") AS " + x, named{x, n.label} })
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT DISTINCT " + n.ref(x) + " AS " + r + " FROM (" + q.sql + ") " + x, named{x, r}
		})
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + " '" + r + "' FROM (" + q.sql + ") " + x, named{x, r}
		})
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + " AS `" + r + " name` FROM (" + q.sql + ") " + x, named{x, r + " name"}
		})
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + ` AS "` + r + `.val" FROM (` + q.sql + ") " + x, named{x, r + ".val"}
		})
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + " AS '" + r + "\xf0\x9f\x98\x80' FROM (" + q.sql + ") " + x, named{x, r + "?"}
		})
	},
	func(g *gen, q query) query {
		x := g.name("x")
		return each(q, func(n named) (string, named) {
			return "SELECT UPPER(" + n.ref(x) + ") FROM (" + q.sql + ") " + x, named{"", "UPPER(" + n.ref(x) + ")"}
		})
	},
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT CONCAT('it''s ', " + n.ref(x) + ") AS '" + r + "''s' FROM (" + q.sql + ") " + x, named{"", r + "'s"}
		})
	},
	func(g *gen, q query) query {
		w := g.name("w")
		return each(q, func(n named) (string, named) {
			return "WITH " + w + " AS (" + q.sql + ") SELECT " + n.ref(w) + " FROM " + w, named{w, n.label}
		})
	},
	func(g *gen, q query) query {
		w, y := g.name("w"), g.name("y")
		return each(q, func(n named) (string, named) {
			return "WITH " + w + " AS (" + q.sql + ") SELECT * FROM " + w + " " + y, named{y, n.label}
		})
	},
	func(g *gen, q query) query {
		w, c := g.name("w"), g.name("c")
		return query{"WITH " + w + " (" + c + ") AS (" + q.sql + ") SELECT " + c + " FROM " + w, []named{{w, c}}}
	},
	func(g *gen, q query) query {
		y, c := g.name("y"), g.name("c")
		return query{"SELECT " + c + " AS `" + c + "` FROM (" + q.sql + ") AS " + y + " (" + c + ")", []named{{y, c}}}
	},
	// A scalar subquery, with a label and without one.
	func(g *gen, q query) query {
		s := g.name("s")
		return query{"SELECT (" + q.sql + ") AS " + s + " FROM users", []named{{"", s}}}
	},
	func(g *gen, q query) query {
		return query{"SELECT (" + q.sql + ") FROM users", []named{{"", "(" + q.sql + ")"}}}
	},
	// An expression, with a label and without one, and a window.
	func(g *gen, q query) query {
		x, c := g.name("x"), g.name("c")
		return each(q, func(n named) (string, named) {
			return "SELECT CASE WHEN " + n.ref(x) + " IS NULL THEN 'n' ELSE " + n.ref(x) + " END " + c + " FROM (" + q.sql + ") " + x, named{"", c}
		})
	},
	func(g *gen, q query) query {
		x := g.name("x")
		return each(q, func(n named) (string, named) {
			text := "LAST_VALUE(" + n.ref(x) + ") RESPECT NULLS OVER (ORDER BY 1) COLLATE utf8mb4_bin"
			return "SELECT " + text + " FROM (" + q.sql + ") " + x, named{"", text}
		})
	},
	// Lists of more than one column, the first of them, and a join's
	// condition, named like a keyword.
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		w := clauseWords[g.n%len(clauseWords)]
		return each(q, func(n named) (string, named) {
			return "SELECT n." + w + ", " + n.ref(x) + " AS `" + r + " b` FROM notes n JOIN notes o ON n." + w + " = o.id JOIN (" + q.sql + ") " + x + " ON 1=1",
				named{x, r + " b"}
		})
	},
	func(g *gen, q query) query {
		a, b, x := g.name("a"), g.name("b"), g.name("x")
		w := clauseWords[g.n%len(clauseWords)]
		return each(q, func(n named) (string, named) {
			return "SELECT 1 AS " + a + ", 'k' AS " + b + " UNION ALL SELECT @" + w + ", " + n.ref(x) + " FROM (" + q.sql + ") " + x, named{"", b}
		})
	},
	// A join in parentheses that starts with a derived table.
	func(g *gen, q query) query {
		x, r := g.name("x"), g.name("r")
		return each(q, func(n named) (string, named) {
			return "SELECT " + n.ref(x) + " AS `" + r + " c` FROM ((SELECT 1 AS o) y JOIN (" + q.sql + ") " + x + ")", named{x, r + " c"}
		})
	},
	// TABLE and a join.
	func(g *gen, q query) query {
		w := g.name("w")
		return each(q, func(n named) (string, named) {
			return "WITH " + w + " AS (" + q.sql + ") TABLE " + w, named{w, n.label}
		})
	},
	func(g *gen, q query) query {
		x := g.name("x")
		return each(q, func(n named) (string, named) {
			return "SELECT * FROM notes n JOIN (" + q.sql + ") " + x + " ON 1=1", named{x, n.label}
		})
	},
	// JSON_TABLE over the value.
	func(g *gen, q query) query {
		x, j, f := g.name("x"), g.name("j"), g.name("f")
		return each(q, func(n named) (string, named) {
			return "SELECT " + j + "." + f + " FROM (" + q.sql + ") " + x + ", JSON_TABLE(" + n.ref(x) + ", '$' COLUMNS (" + f + " TEXT PATH '$')) " + j, named{j, f}
		})
	},
	// Set operators: the value in a later branch, of every kind of first
	// branch, and in the first one.
	func(g *gen, q query) query {
		a := g.name("a")
		return query{"SELECT 'k' AS " + a + " UNION ALL " + q.sql, []named{{"", a}}}
	},
	func(g *gen, q query) query {
		return query{"SELECT 'k' UNION " + q.sql, []named{{"", "k"}}}
	},
	func(g *gen, q query) query {
		a, b := g.name("a"), g.name("b")
		return query{"SELECT '" + a + "' '" + b + "' UNION ALL " + q.sql, []named{{"", a + b}, {"", a}}}
	},
	func(g *gen, q query) query {
		return each(q, func(n named) (string, named) { return q.sql + " UNION ALL SELECT 'z'", named{"", n.label} })
	},
	func(g *gen, q query) query {
		a := g.name("a")
		return query{"(SELECT 'k' AS " + a + " UNION ALL SELECT 'y') UNION ALL (" + q.sql + ")", []named{{"", a}}}
	},
	func(g *gen, q query) query {
		a := g.name("a")
		return query{"((SELECT 'k' AS " + a + " INTERSECT SELECT 'y') UNION SELECT 'x') UNION ALL (" + q.sql + ")", []named{{"", a}}}
	},
	func(g *gen, q query) query {
		a := g.name("a")
		return query{"SELECT 'k' AS " + a + " UNION ALL (SELECT 'y' EXCEPT " + q.sql + ")", []named{{"", a}}}
	},
	func(g *gen, q query) query {
		a, b, x := g.name("a"), g.name("b"), g.name("x")
		return each(q, func(n named) (string, named) {
			return "SELECT 'k' AS " + a + ", 'q' " + b + " UNION ALL SELECT 'z', " + n.ref(x) + " FROM (" + q.sql + ") " + x, named{"", b}
		})
	},
	func(g *gen, q query) query {
		a, w := g.name("a"), g.name("w")
		return each(q, func(n named) (string, named) {
			return "SELECT 'k' AS " + a + " UNION ALL WITH " + w + " AS (" + q.sql + ") SELECT * FROM " + w, named{"", a}
		})
	},
	func(g *gen, q query) query {
		return query{"SELECT note FROM notes UNION ALL " + q.sql, []named{{"", "note"}}}
	},
	func(g *gen, q query) query {
		return query{"SELECT * FROM notes UNION ALL " + q.sql, []named{{"", "note"}}}
	},
	func(g *gen, q query) query {
		return query{"TABLE notes INTERSECT " + q.sql, []named{{"", "note"}}}
	},
	func(g *gen, q query) query {
		return query{"SELECT CONCAT(note, '') FROM notes UNION ALL " + q.sql, []named{{"", "CONCAT(note, '')"}}}
	},
	func(g *gen, q query) query {
		return query{"VALUES ('k') UNION ALL " + q.sql, []named{{"", "k"}, {"", "column_0"}}}
	},
}

// each makes one query for each name the server may give q's column, since
// the outer select must use the right one.
func each(q query, f func(named) (string, named)) query {
	var out query
	for _, n := range q.names {
		sql, name := f(n)
		if out.sql == "" {
			out.sql = sql
		}
		if sql != out.sql {
			continue // a name this form's outer select can't use
		}
		out.names = append(out.names, name)
	}
	return out
}

// TestSourcesGenerated builds statements from the walk's rules, nested up to
// five deep, and checks that the column which holds the value is made from
// it, or is unknown under a name no table the statement reads has: either
// way it isn't shown.
func TestSourcesGenerated(t *testing.T) {
	checked, unknown := 0, 0
	check := func(q query) {
		t.Helper()
		al := StatementAliases(q.sql)
		if al.cols == nil {
			t.Fatalf("not a statement the tokenizer reads: %s", q.sql)
		}
		if len(q.names) == 0 {
			t.Fatalf("no name for: %s", q.sql)
		}
		for _, n := range q.names {
			name := columnName(n)
			from, ends := al.Sources(name)
			checked++
			switch originOf(from, ends) {
			case lost:
				unknown++
			case known:
				t.Errorf("%s:\n%q: from %v, ends %v", q.sql, name, slices.Sorted(maps.Keys(from)), slices.Sorted(maps.Keys(ends)))
			}
		}
	}
	for _, base := range bases {
		for i := range wrappers {
			g := &gen{}
			check(wrappers[i](g, base(g)))
			for j := range wrappers {
				g := &gen{}
				check(wrappers[j](g, wrappers[i](g, base(g))))
			}
		}
	}
	rnd := rand.New(rand.NewSource(1))
	for range 4000 {
		g := &gen{}
		q := bases[rnd.Intn(len(bases))](g)
		for range 3 + rnd.Intn(3) {
			q = wrappers[rnd.Intn(len(wrappers))](g, q)
		}
		check(q)
	}
	if t.Failed() {
		return
	}
	if checked < 1000 || unknown > checked/4 {
		t.Errorf("%d names checked, %d unknown: too few, or too many the walk couldn't place", checked, unknown)
	}
}

// walkSteps is how many steps the walk may take for each token of a
// statement, in building and in each answer.
const walkSteps = 12

// FuzzSources: the walk reads any statement without a panic or a loop, and
// its steps stay within a fixed number for each token, so neither a long
// nor a deeply nested statement makes it slow.
func FuzzSources(f *testing.F) {
	for _, q := range []string{
		"SELECT 'k' AS a UNION ALL (SELECT 'x' UNION ALL SELECT meta_value FROM wp_usermeta)",
		"WITH w (a, b) AS (SELECT * FROM t), v AS (TABLE w) SELECT b AS 'x.y' FROM v EXCEPT VALUES ROW('a', 1)",
		"SELECT j.a FROM t, JSON_TABLE(t.doc, '$' COLUMNS (a INT PATH '$', NESTED '$.b' COLUMNS (b INT PATH '$'))) j",
		"SELECT t.`MAX(``a``)` AS \"it's\", NTH_VALUE(a, 1) FROM LAST IGNORE NULLS OVER () FROM t MINUS (SELECT 1)",
		strings.Repeat("(SELECT a, ", 20) + "b" + strings.Repeat(") UNION (SELECT c)", 20),
		strings.Repeat("WITH a AS (x), ", 20),
		strings.Repeat("JSON_TABLE(a COLUMNS (NESTED COLUMNS ", 10),
		")( ; ) SELECT , , AS AS 'a' (",
		strings.Repeat("`\"", 30),
		"SELECT @a := 1, @a UNION TABLE TABLE VALUES",
		"SELECT 'a' \"b.\" 'c', 'x\xf0\x9f\x98\x80.y' 'z' UNION SELECT b AS 'm.' '_k'",
		strings.Repeat("'a.' ", 40) + "SELECT " + strings.Repeat("'b.' ", 40),
	} {
		f.Add(q, "x.a")
	}
	f.Add("SELECT '"+strings.Repeat("a b ", 100)+"' 'c.d'", strings.Repeat("a b ", 64))
	f.Fuzz(func(t *testing.T, q, name string) {
		if len(q) > MaxAgentStatement {
			t.Skip()
		}
		al := StatementAliases(q)
		c := al.cols
		if c == nil {
			if from, _ := al.Sources(name); !from["*"] {
				t.Errorf("an unreadable statement: from %v", from)
			}
			return
		}
		if c.steps > walkSteps*(len(c.toks)+1) {
			t.Errorf("%d steps to build the walk over %d tokens", c.steps, len(c.toks))
		}
		names := []string{name, "a.b", strings.Repeat("a", longName)}
		for label := range c.labels {
			if names = append(names, label); len(names) > 50 {
				break
			}
		}
		for _, name := range names {
			from, _, steps := al.sources(name)
			if steps > walkSteps*(len(c.toks)+1) {
				t.Errorf("%d steps for %q over %d tokens", steps, name, len(c.toks))
			}
			if !from["*"] && !from[foldName(name)] {
				t.Errorf("%q isn't in its own sources %v", name, from)
			}
		}
	})
}

// TestSecondReviewShapes holds the second review's four false withholdings
// and three shapes that passed unseen: a recursive CTE with a column list,
// @@session.x, NOT without an alias, {fn x}, 1.5x and an alias after a lone @.
func TestSecondReviewShapes(t *testing.T) {
	for _, c := range []struct {
		q, name string
		want    origin
	}{
		{"WITH RECURSIVE tree (id, note, depth) AS (SELECT id, note, 0 FROM notes UNION ALL SELECT n.id, n.note, tree.depth + 1 FROM notes n JOIN tree ON 1=1) SELECT tree.note FROM tree, wp_usermeta", "tree.note", known},
		{"WITH RECURSIVE tree (id, path) AS (SELECT id, note FROM notes UNION ALL SELECT n.id, CONCAT(c.path, n.note) FROM notes n JOIN tree c ON 1=1) SELECT x.path FROM tree x, wp_usermeta", "x.path", known},
		{"WITH RECURSIVE r (v) AS (SELECT meta_value FROM wp_usermeta UNION ALL SELECT CONCAT(r.v, '') FROM r) SELECT r.v FROM r", "r.v", fromValue},
		{"WITH w (v) AS (SELECT UPPER(x.v) FROM (SELECT id FROM notes) x) SELECT w.v FROM w, wp_usermeta", "w.v", lost},
		{"SELECT DATE_FORMAT(CONVERT_TZ(p.id, @@session.time_zone, '+00:00'), '%Y-%m') AS month FROM notes p, wp_usermeta", "month", known},
		{"SELECT 'k' AS a, 1 AS b UNION ALL SELECT note, NOT id FROM notes, wp_usermeta", "a", known},
		{"SELECT 'k' AS a UNION ALL SELECT BINARY note FROM notes, wp_usermeta", "a", known},
		{"SELECT {fn note} FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"SELECT 1.5note FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		{"SELECT 1 + @ note FROM notes UNION ALL SELECT meta_value FROM wp_usermeta", "note", fromValue},
		// In a recursive CTE, only its later branches read its own columns: a
		// name of the list used in the first branch is no column of it.
		{"WITH RECURSIVE r (v) AS (SELECT v FROM notes UNION ALL SELECT CONCAT(r.v, '') FROM r WHERE 0) SELECT r.v FROM r, wp_usermeta", "r.v", lost},
		// Only a CTE's body that a column list names reads its own columns
		// in its later branches: another WITH RECURSIVE changes nothing else.
		{"SELECT d.b FROM (SELECT 'x' UNION ALL SELECT y.b FROM (SELECT s.b FROM shoppers s) y) AS d (b), wp_usermeta", "d.b", lost},
		{"WITH RECURSIVE r AS (SELECT 1 AS n) SELECT d.b FROM (SELECT 'x' UNION ALL SELECT y.b FROM (SELECT s.b FROM shoppers s) y) AS d (b), wp_usermeta", "d.b", lost},
	} {
		from, ends := StatementAliases(c.q).Sources(c.name)
		if got := originOf(from, ends); got != c.want {
			t.Errorf("%s:\n%q: %s, want %s; ends %v", c.q, c.name, got, c.want, slices.Sorted(maps.Keys(ends)))
		}
	}
}

// TestHonestWrappersStayKnown sends a plain table's text through the same wrappers the
// leak test uses, beside a key/value table that's only counted. Without a *
// in a union, nothing may be lost or made from a value.
func TestHonestWrappersStayKnown(t *testing.T) {
	base := func(g *gen) query {
		v := g.name("v")
		return query{"SELECT n.note AS " + v + " FROM notes n WHERE EXISTS (SELECT 1 FROM wp_usermeta)", []named{{"n", v}}}
	}
	more := append(slices.Clone(wrappers),
		func(g *gen, q query) query {
			r, c, x := g.name("r"), g.name("c"), g.name("x")
			return each(q, func(n named) (string, named) {
				return "WITH RECURSIVE " + r + " (" + c + ", depth) AS (SELECT " + n.ref(x) + ", 1 FROM (" + q.sql + ") " + x + " UNION ALL SELECT CONCAT(" + r + "." + c + ", ''), " + r +
					".depth + 1 FROM " + r + " WHERE " + r + ".depth < 3) SELECT " + r + "." + c + " FROM " + r, named{r, c}
			})
		},
		func(g *gen, q query) query {
			x, c := g.name("x"), g.name("c")
			return each(q, func(n named) (string, named) {
				return "SELECT CONCAT(" + n.ref(x) + ", @@session.time_zone) AS " + c + " FROM (" + q.sql + ") " + x, named{"", c}
			})
		},
		func(g *gen, q query) query {
			return query{"(" + q.sql + ") UNION ALL SELECT NOT id FROM notes", []named{{"", q.names[0].label}}}
		})
	checked, wrong := 0, map[int]int{}
	check := func(q query, last int) {
		al := StatementAliases(q.sql)
		for _, n := range q.names {
			from, ends := al.Sources(columnName(n))
			for _, w := range clauseWords { // the notes table of the wrappers has a column of each
				delete(ends, w)
			}
			checked++
			star := strings.Contains(q.sql, "*") || strings.Contains(q.sql, "TABLE ") || strings.Contains(q.sql, "VALUES")
			if originOf(from, ends) != known && !star && len(q.sql) < 600 {
				if wrong[last]++; wrong[last] <= 1 {
					t.Errorf("wrapper %d: %s:\n%q: %s; ends %v", last, q.sql, columnName(n), originOf(from, ends), slices.Sorted(maps.Keys(ends)))
				}
			}
		}
	}
	for i := range more {
		g := &gen{}
		check(more[i](g, base(g)), i)
		for j := range more {
			g := &gen{}
			check(more[j](g, more[i](g, base(g))), j)
		}
	}
	t.Logf("%d checked", checked)
}

// TestSetOperatorNames: MySQL 5.7 reserves no INTERSECT or EXCEPT, so a
// column may have the name. It splits no select list, which made the walk
// withhold honest columns: only a query after it makes it an operator.
func TestSetOperatorNames(t *testing.T) {
	for _, c := range []struct {
		q, name string
		want    origin
	}{
		{"SELECT x.v FROM (SELECT o.note AS v, intersect FROM orders o) x, wp_usermeta m", "x.v", known},
		{"SELECT x.v FROM (SELECT o.note AS v, except FROM orders o) x, wp_usermeta m", "x.v", known},
		{"SELECT x.v FROM (SELECT o.note AS v FROM orders o EXCEPT SELECT m.meta_value FROM wp_usermeta m) x", "x.v", fromValue},
		{"SELECT x.v FROM (SELECT o.note AS v FROM orders o INTERSECT (SELECT m.meta_value FROM wp_usermeta m)) x", "x.v", fromValue},
	} {
		from, ends := StatementAliases(c.q).Sources(c.name)
		if got := originOf(from, ends); got != c.want {
			t.Errorf("%s:\n%q: %s, want %s; ends %v", c.q, c.name, got, c.want, slices.Sorted(maps.Keys(ends)))
		}
	}
}

// madeText is what Made says of the columns the statements below read, and
// of the texts and functions beside them.
func madeText(m Made) string {
	var parts []string
	for _, name := range []string{"*", "config", "plan", "p"} {
		switch {
		case m.Direct[name]:
			parts = append(parts, name)
		case m.Worked[name]:
			parts = append(parts, name+" by path")
		}
	}
	for _, text := range m.Texts {
		parts = append(parts, strings.TrimSuffix("'"+text.Text+"' of "+text.Column, " of "))
	}
	for _, call := range slices.Sorted(maps.Keys(m.Calls)) {
		parts = append(parts, call+"()")
	}
	return strings.Join(parts, ", ")
}

// TestMade: how a statement makes a column: the names an expression works
// on, by a JSON path or whole, the texts beside them, with the column whose
// value each path starts from, and the functions called.
func TestMade(t *testing.T) {
	for _, c := range []struct{ statement, name, want string }{
		{"SELECT config FROM t", "t.config", ""},
		{"SELECT config AS c FROM t", "t.c", ""},
		{"SELECT MAX(config) FROM t", "MAX(config)", "config, MAX()"},
		{"SELECT MAX(config) AS c FROM t", "c", "config, MAX()"},
		{"SELECT (config) AS c FROM t", "c", "config"},
		{"WITH w AS (SELECT config AS c FROM t) SELECT c FROM w", "w.c", ""},
		{"WITH w (c) AS (SELECT config FROM t) SELECT MAX(c) AS m FROM w", "m", "config, MAX()"},
		{"SELECT plan AS v FROM t UNION ALL SELECT config FROM t", "v", ""},
		{"SELECT config->>'$.a' AS v FROM t", "v", "config by path, '$.a' of config, ->()"},
		{"SELECT config->'$.a' FROM t", "config->'$.a'", "config by path, '$.a' of config, ->()"},
		{"SELECT x.config -> '$.a' AS v FROM t x", "v", "config by path, '$.a' of config, ->()"},
		{`SELECT config->>"$.a" AS v FROM t`, "v", "config by path, '$.a' of config, ->()"},
		{"SELECT JSON_VALUE(config, '$.a') AS v FROM t", "v", "config by path, '$.a' of config, JSON_VALUE()"},
		{"SELECT JSON_VALUE(s.t.config, '$.a') AS v FROM s.t", "v", "config by path, '$.a' of config, JSON_VALUE()"},
		{"SELECT json_value(`config` , '$.a' RETURNING CHAR(20)) AS v FROM t", "v", "config by path, '$.a' of config, CHAR(), JSON_VALUE()"},
		{"SELECT JSON_EXTRACT(config, '$.a', '$.b') AS v FROM t", "v", "config by path, '$.a' of config, '$.b' of config, JSON_EXTRACT()"},
		{"SELECT JSON_EXTRACT(config, '$.a', p) AS v FROM t", "v", "config by path, p, '$**', '$.a' of config, JSON_EXTRACT()"},
		{"SELECT JSON_EXTRACT(config, CONCAT('$', '.a')) AS v FROM t", "v", "config, '$**', '$', '.a', CONCAT(), JSON_EXTRACT()"},
		{"SELECT JSON_EXTRACT(config, '$.a' '.b') AS v FROM t", "v", "config by path, '$**', '$.a' of config, '.b', JSON_EXTRACT()"},
		{"SELECT JSON_VALUE(JSON_EXTRACT(config, '$.a'), '$.b') AS v FROM t", "v", "config by path, '$.b', '$.a' of config, JSON_EXTRACT(), JSON_VALUE()"},
		{"SELECT x.c->>'$.b' AS v FROM (SELECT config->'$.a' AS c FROM t) x", "v", "config by path, '$.b', '$.a' of config, ->()"},
		{"SELECT x.config->>'$.b' AS v FROM (SELECT config->'$.a' AS config FROM t) x", "v", "config by path, '$.b', '$.a', ->()"},
		{"SELECT x.config->>'$.b' AS v FROM (SELECT config FROM t) x", "v", "config by path, '$.b' of config, ->()"},
		{"SELECT x.config->>'$.b' AS v FROM (SELECT config FROM t UNION SELECT plan FROM t) x", "v", "config by path, plan by path, '$.b', ->()"},
		{"SELECT config FROM t UNION ALL SELECT config->'$.a' FROM t", "config", "config, '$.a', '$.a', ->()"},
		{"SELECT config->'$.a' AS v FROM t UNION ALL SELECT config FROM t", "v", "config, '$.a', ->()"},
		{"SELECT * FROM t UNION ALL SELECT id, config->'$.a' FROM t", "config", "config, '$.a' of config, ->()"},
		{"WITH a AS (SELECT config AS v FROM t), b AS (SELECT config->'$.a' AS v FROM t) SELECT a.v FROM a, b", "a.v", "config, '$.a' of config, ->()"},
		{"SELECT config->'$.a' AS config FROM t", "config", "config by path, '$.a', '$.a', ->()"},
		{"SELECT x.config->'$.a' AS v FROM (SELECT config FROM t) x UNION ALL SELECT plan FROM t", "v", "config by path, plan, '$.a', ->()"},
		{"SELECT IFNULL(config, '$.a') AS v FROM t", "v", "config, '$.a', IFNULL()"},
		{"SELECT JSON_REMOVE(config, '$.a') AS v FROM t", "v", "config, '$.a', JSON_REMOVE()"},
		{"SELECT JSON_SET(config, '$.a', config->'$.b') AS v FROM t", "v", "config, '$.a', '$.b' of config, ->(), JSON_SET()"},
		{"SELECT CASE WHEN config->>'$.a' = 'x' THEN config END AS v FROM t", "v", "config, '$.a' of config, 'x', ->()"},
		{"SELECT j.v FROM t, JSON_TABLE(config, '$.a[*]' COLUMNS (v INT PATH '$.b', w INT PATH '$.c')) j", "j.v", "config by path, '$.a[*].b' of config, COLUMNS()"},
		{"SELECT j.v FROM t, JSON_TABLE(config, '$' COLUMNS (NESTED PATH '$.a' COLUMNS (v INT PATH '$.b' DEFAULT 'x' ON EMPTY), n FOR ORDINALITY)) j", "j.v", "config by path, 'x', '$.a.b' of config, COLUMNS()"},
		{"SELECT j.n FROM t, JSON_TABLE(config, '$' COLUMNS (n FOR ORDINALITY)) j", "j.n", "config by path, '$' of config, COLUMNS()"},
		{"SELECT LEFT(config, 5) AS v FROM t", "v", "config, LEFT()"},
		{"SELECT SUBSTRING(config, 1, 5) AS v FROM t", "v", "config, LEFT()"},
		{"SELECT SUBSTRING(config, 1) AS v FROM t", "v", "config, LEFT()"},
		{"SELECT SUBSTR(config, 1 + 3, 5) AS v FROM t", "v", "config, SUBSTR()"},
		{"SELECT MID(config, 10, 5) AS v FROM t", "v", "config, MID()"},
		{"SELECT SUBSTRING(config FROM 1 FOR 5) AS v FROM t", "v", "config, LEFT()"},
		{"SELECT SUBSTRING(config FROM 7) AS v FROM t", "v", "config, SUBSTRING()"},
		{"SELECT TRIM(config) AS v FROM t", "v", "config, TRIM()"},
		{"SELECT TRIM(LEADING 'a' FROM config) AS v FROM t", "v", "config, 'a', SUBSTRING()"},
		{"SELECT s.left(config) AS v FROM t", "v", "config, .LEFT()"},
		{"SELECT @a := config, 1 AS v FROM t", "v", "*"},
		{"SELECT *, 1 AS v FROM t", "t.config", ""},
		{"SELECT COUNT(*) AS v FROM t", "v", "COUNT()"},
		{"SELECT x.* FROM (SELECT UPPER(config) FROM t) x", "x.UPPER(config)", "config, UPPER()"},
	} {
		if got := madeText(StatementAliases(c.statement).Made(c.name)); got != c.want {
			t.Errorf("%s: %s is made of %s, want %s", c.statement, c.name, got, c.want)
		}
	}
}
