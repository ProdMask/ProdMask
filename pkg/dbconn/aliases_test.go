package dbconn

import (
	"reflect"
	"slices"
	"testing"
)

func TestStatementAliases(t *testing.T) {
	cases := []struct {
		q      string
		tables map[string]string
		twice  []string
		read   []string
	}{
		{"SELECT * FROM customers", map[string]string{"customers": "customers"}, nil, []string{"customers"}},
		{"SELECT c.email FROM shop.customers AS c", map[string]string{"c": "customers"}, nil, []string{"customers"}},
		{"SELECT * FROM customers c JOIN orders o ON o.customer_id = c.id, wp_usermeta m",
			map[string]string{"c": "customers", "o": "orders", "m": "wp_usermeta"}, nil, []string{"customers", "orders", "wp_usermeta"}},
		{"SELECT * FROM customers c LEFT JOIN orders USING (id) WHERE c.id IN (SELECT customer_id FROM orders c)",
			map[string]string{"c": "orders", "orders": "orders"}, []string{"c", "orders"}, []string{"customers", "orders"}},
		{"SELECT d.n FROM (SELECT COUNT(*) AS n FROM orders o) AS d",
			map[string]string{"d": "", "o": "orders"}, nil, []string{"orders"}},
		// A CTE's name stays among the tables read: a table may share it.
		{"WITH w AS (SELECT * FROM customers) SELECT w.email FROM w",
			map[string]string{"w": "", "customers": "customers"}, nil, []string{"customers", "w"}},
		{"WITH w (a) AS (SELECT 1), v AS (SELECT 2) SELECT * FROM w x, v",
			map[string]string{"w": "", "v": "", "x": ""}, nil, []string{"w", "v"}},
		{"WITH customers AS (SELECT * FROM customers) SELECT CONCAT(first_name) FROM customers",
			map[string]string{"customers": ""}, nil, []string{"customers"}},
		// An alias after PARTITION (...); the reviewer's case, where missing
		// it tied c to orders.
		{"SELECT c.note FROM customers PARTITION (p0) c WHERE EXISTS (SELECT 1 FROM orders c)",
			map[string]string{"c": "orders"}, []string{"c"}, []string{"customers", "orders"}},
		{"SELECT c.a FROM customers PARTITION (p0, p1) AS c USE INDEX FOR JOIN (i) WHERE 1",
			map[string]string{"c": "customers"}, nil, []string{"customers"}},
		// The reviewer's other forms: ODBC's {oj}, parenthesised joins and an
		// index hint whose ORDER BY doesn't end the FROM list.
		{"SELECT c.note FROM {oj customers c LEFT OUTER JOIN orders o ON 1=1}",
			map[string]string{"c": "customers", "o": "orders"}, nil, []string{"customers", "orders"}},
		{"SELECT c.note FROM {oj customers c LEFT OUTER JOIN orders o ON 1=1} WHERE EXISTS (SELECT 1 FROM orders c)",
			map[string]string{"c": "orders", "o": "orders"}, []string{"c"}, []string{"customers", "orders"}},
		{"SELECT c.note FROM ((customers c) JOIN orders o ON 1=1) WHERE EXISTS (SELECT 1 FROM orders c)",
			map[string]string{"c": "orders", "o": "orders"}, []string{"c"}, []string{"customers", "orders"}},
		{"SELECT c.note FROM t LEFT JOIN ((customers c)) ON 1=1",
			map[string]string{"t": "t", "c": "customers"}, nil, []string{"t", "customers"}},
		{"SELECT o.note FROM t USE INDEX FOR ORDER BY (i) JOIN orders o WHERE EXISTS (SELECT 1 FROM customers o)",
			map[string]string{"t": "t", "o": "customers"}, []string{"o"}, []string{"t", "orders", "customers"}},
		{"SELECT d.a FROM ((SELECT 1 AS a) UNION (SELECT 2)) AS d", map[string]string{"d": ""}, nil, nil},
		// A parenthesised join that starts with a derived table, and one
		// named like a table read elsewhere.
		{"SELECT o.note FROM ((SELECT id FROM customers) c JOIN orders o ON o.c = c.id) LEFT JOIN t ON 1=1",
			map[string]string{"customers": "customers", "c": "", "o": "orders", "t": "t"}, nil, []string{"customers", "orders", "t"}},
		{"SELECT x.a FROM (((SELECT 1 AS a) x JOIN orders) JOIN customers)",
			map[string]string{"x": "", "orders": "orders", "customers": "customers"}, nil, []string{"orders", "customers"}},
		{"SELECT orders.note FROM ((SELECT note FROM customers) orders CROSS JOIN t) WHERE EXISTS (SELECT 1 FROM shop.orders)",
			map[string]string{"customers": "customers", "orders": "orders", "t": "t"}, []string{"orders"}, []string{"customers", "t", "orders"}},
		{"SELECT o.note FROM {abs (SELECT note FROM orders) o}", map[string]string{"orders": "orders", "o": ""}, nil, []string{"orders"}},
		{"TABLE customers", map[string]string{"customers": "customers"}, nil, []string{"customers"}},
		// FROM between a function's arguments reads no table; a subquery
		// inside one has its own.
		{"SELECT EXTRACT(YEAR FROM o.created) FROM orders o", map[string]string{"o": "orders"}, nil, []string{"orders"}},
		{"SELECT TRIM(' ' FROM (SELECT n FROM t)) FROM orders o",
			map[string]string{"t": "t", "o": "orders"}, nil, []string{"t", "orders"}},
		{"SELECT 1 UNION TABLE shop.orders", map[string]string{"orders": "orders"}, nil, []string{"orders"}},
		{"SELECT * FROM (customers c JOIN orders o ON o.c = c.id)",
			map[string]string{"c": "customers", "o": "orders"}, nil, []string{"customers", "orders"}},
		{"SELECT * FROM customers USE INDEX (i) WHERE 1", map[string]string{"customers": "customers"}, nil, []string{"customers"}},
		{"SELECT a FROM t1 UNION SELECT b FROM t2", map[string]string{"t1": "t1", "t2": "t2"}, nil, []string{"t1", "t2"}},
		{"SELECT (SELECT COUNT(*) FROM orders o WHERE o.c = c.id) AS n FROM customers c",
			map[string]string{"o": "orders", "c": "customers"}, nil, []string{"orders", "customers"}},
		{"SELECT j.a FROM t, JSON_TABLE(t.doc, '$[*]' COLUMNS (a INT PATH '$.a')) AS j",
			map[string]string{"t": "t", "j": ""}, nil, []string{"t"}},
		{"SELECT * FROM `Customers` AS `C`", map[string]string{"c": "Customers"}, nil, []string{"Customers"}},
		{"SHOW CREATE TABLE customers", map[string]string{}, nil, nil},
		{"SELECT 'x\\' FROM t", map[string]string{}, nil, nil},
	}
	for _, c := range cases {
		got := StatementAliases(c.q)
		var twice []string
		for k := range got.Twice {
			twice = append(twice, k)
		}
		slices.Sort(twice)
		if !reflect.DeepEqual(got.Tables, c.tables) || !slices.Equal(twice, c.twice) || !slices.Equal(got.Read, c.read) {
			t.Errorf("%s:\n got %v, twice %v, read %v\nwant %v, twice %v, read %v", c.q, got.Tables, twice, got.Read, c.tables, c.twice, c.read)
		}
	}
}

// TestStatementAliasesRead: Read holds only real tables. An
// information_schema table ties to "", with an alias or without one, and
// stays a qualifier; DUAL by itself and NTH_VALUE's FROM FIRST name no
// table.
func TestStatementAliasesRead(t *testing.T) {
	cases := []struct {
		q      string
		tables map[string]string
		read   []string
	}{
		{"SELECT t.TABLE_NAME FROM information_schema.TABLES t", map[string]string{"t": ""}, nil},
		{"SELECT TABLES.TABLE_NAME FROM information_schema.TABLES", map[string]string{"tables": ""}, nil},
		{"SELECT c.COLUMN_NAME, o.id FROM INFORMATION_SCHEMA.COLUMNS AS c JOIN orders o ON 1=1",
			map[string]string{"c": "", "o": "orders"}, []string{"orders"}},
		// A table of the session's named like an information_schema one is
		// still read.
		{"SELECT s.a FROM information_schema.STATISTICS x JOIN statistics s ON 1=1",
			map[string]string{"x": "", "s": "statistics"}, []string{"statistics"}},
		{"SELECT 1 FROM DUAL", map[string]string{}, nil},
		{"SELECT 1 FROM dual WHERE 1 = 1", map[string]string{}, nil},
		{"SELECT (SELECT COUNT(*) FROM a) AS x FROM DUAL", map[string]string{"a": "a"}, []string{"a"}},
		{"SELECT 1 FROM `dual`", map[string]string{"dual": "dual"}, []string{"dual"}},
		{"SELECT 1 FROM shop.DUAL", map[string]string{"dual": "DUAL"}, []string{"DUAL"}},
		{"SELECT NTH_VALUE(o.total, 2) FROM FIRST OVER (ORDER BY o.id) AS n, o.id FROM orders o",
			map[string]string{"o": "orders"}, []string{"orders"}},
		{"SELECT NTH_VALUE(total, 2) FROM LAST IGNORE NULLS OVER w, id FROM orders WINDOW w AS (ORDER BY id)",
			map[string]string{"orders": "orders"}, []string{"orders"}},
		{"SELECT NTH_VALUE(total, 2) FROM FIRST RESPECT NULLS OVER (ORDER BY id) FROM orders",
			map[string]string{"orders": "orders"}, []string{"orders"}},
		{"SELECT f.a FROM first f, last", map[string]string{"f": "first", "last": "last"}, []string{"first", "last"}},
		// A number's dot makes no name of the word after it, nor does an @
		// alone, which MySQL takes for a variable.
		{"SELECT 1. FROM orders o", map[string]string{"o": "orders"}, []string{"orders"}},
		// A dot that ends a user variable's name, or a dot and a space,
		// leave the next word a keyword: the servers look it up again.
		{"SELECT @a. FROM orders o", map[string]string{"o": "orders"}, []string{"orders"}},
		{"SELECT @a.b. /* c */ FROM orders o", map[string]string{"o": "orders"}, []string{"orders"}},
		// MariaDB and MySQL 5.7 reserve no WINDOW, and MySQL 5.7 no
		// INTERSECT or EXCEPT: there a column may have the name.
		{"SELECT o.id FROM orders o JOIN customers c ON window = 1 JOIN wp_usermeta m ON m.user_id = c.id",
			map[string]string{"o": "orders", "c": "customers", "m": "wp_usermeta"}, []string{"orders", "customers", "wp_usermeta"}},
		{"SELECT o.id FROM orders o JOIN customers c ON intersect = 1 JOIN wp_usermeta m ON 1=1",
			map[string]string{"o": "orders", "c": "customers", "m": "wp_usermeta"}, []string{"orders", "customers", "wp_usermeta"}},
		{"SELECT o.id FROM orders o, customers c WHERE except = 1 OR o.id IN (SELECT m.user_id FROM wp_usermeta m)",
			map[string]string{"o": "orders", "c": "customers", "m": "wp_usermeta"}, []string{"orders", "customers", "wp_usermeta"}},
		// Where they start their clauses, they still end the list.
		{"SELECT o.id FROM orders o WINDOW w AS (ORDER BY o.id), customers c", map[string]string{"o": "orders"}, []string{"orders"}},
		{"SELECT o.id FROM orders o INTERSECT ALL SELECT c.id FROM customers c",
			map[string]string{"o": "orders", "c": "customers"}, []string{"orders", "customers"}},
		{"SELECT @ FROM orders o", map[string]string{"o": "orders"}, []string{"orders"}},
	}
	// A column or a variable named like a keyword starts and ends nothing.
	for _, w := range clauseWords {
		for q, read := range map[string][]string{
			"SELECT m." + w + " AS a, COUNT(*) AS n FROM mails m WHERE m.id > @" + w + " AND m.id < 9 GROUP BY m." + w + ", m.id": {"mails"},
			"SELECT c.id FROM mails m JOIN notes n ON m." + w + " = n." + w + " AND n.id > @" + w + " JOIN customers c ON 1=1":    {"mails", "notes", "customers"},
		} {
			if got := StatementAliases(q); !slices.Equal(got.Read, read) || len(got.Tables) != len(read) {
				t.Errorf("%s:\n got %v, read %v", q, got.Tables, got.Read)
			}
		}
	}
	for _, c := range cases {
		got := StatementAliases(c.q)
		if !reflect.DeepEqual(got.Tables, c.tables) || !slices.Equal(got.Read, c.read) {
			t.Errorf("%s:\n got %v, read %v\nwant %v, read %v", c.q, got.Tables, got.Read, c.tables, c.read)
		}
	}
	for _, q := range []string{
		"SELECT TABLES.TABLE_NAME FROM information_schema.TABLES",
		"SELECT t.TABLE_NAME FROM information_schema.TABLES t",
		"SELECT 1 FROM DUAL",
		"SELECT NTH_VALUE(o.total, 2) FROM FIRST OVER (ORDER BY o.id) AS n FROM orders o",
	} {
		if err := CheckAgentStatement(q, testScope("mysql")); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// TestStatementAliasesBackstop: an alias in a form the walk doesn't read,
// here after MariaDB's FOR SYSTEM_TIME, stands bare a second time when the
// statement defines it again, and is marked Twice.
func TestStatementAliasesBackstop(t *testing.T) {
	al := StatementAliases("SELECT c.a FROM customers FOR SYSTEM_TIME ALL c WHERE EXISTS (SELECT 1 FROM orders c)")
	if !al.Twice["c"] {
		t.Errorf("an alias the walk missed, defined again: %+v", al)
	}
	if al := StatementAliases("SELECT c.a FROM customers FOR SYSTEM_TIME ALL c"); al.Tables["c"] != "" || al.Twice["c"] {
		t.Errorf("an alias the walk missed, defined once: %+v", al)
	}
}

// TestAliasesMixed: a name that stands for one table each time is Twice alone;
// one that the statement gives to two things is Mixed too.
func TestAliasesMixed(t *testing.T) {
	for _, c := range []struct {
		q, name      string
		twice, mixed bool
	}{
		{"SELECT a FROM customers", "customers", false, false},
		{"SELECT a FROM customers WHERE id = (SELECT MAX(id) FROM customers)", "customers", true, false},
		{"SELECT a FROM customers WHERE id = (SELECT MAX(c.id) FROM customers c)", "customers", true, false},
		{"SELECT c.a FROM customers c WHERE c.id = (SELECT MAX(c.id) FROM Customers c)", "c", true, false},
		{"SELECT a FROM customers WHERE customers > 1", "customers", true, false},
		{"SELECT c.a FROM customers c WHERE EXISTS (SELECT 1 FROM orders c)", "c", true, true},
		{"SELECT a FROM customers WHERE id IN (SELECT customers.id FROM orders customers)", "customers", true, true},
		{"SELECT a FROM customers WHERE id IN (SELECT id FROM (SELECT id FROM orders) customers)", "customers", true, true},
		{"SELECT c.a FROM orders c WHERE c.id IN (SELECT c.id FROM customers c JOIN customers x WHERE c.id IN (SELECT c.id FROM customers c))", "c", true, true},
	} {
		if al := StatementAliases(c.q); al.Twice[c.name] != c.twice || al.Mixed[c.name] != c.mixed {
			t.Errorf("%s: %s twice %v, mixed %v", c.q, c.name, al.Twice[c.name], al.Mixed[c.name])
		}
	}
}

// TestCollectAliasesQualifiers: the database part of each table reference,
// and nothing else.
func TestCollectAliasesQualifiers(t *testing.T) {
	for q, want := range map[string][]string{
		"SELECT x.a FROM hr.salaries x JOIN shop.t ON x.b = t.b":      {"hr", "shop"},
		"SELECT * FROM {oj hr.s LEFT OUTER JOIN t ON 1=1}, ((db2.u))": {"hr", "db2"},
		"TABLE hr.s":    {"hr"},
		"DESCRIBE hr.s": {"hr"},
		"SELECT EXTRACT(YEAR FROM o.created) FROM shop.orders o": {"shop"},
		"SHOW COLUMNS FROM hr.s FROM shop":                       {"hr"},
		"SELECT hr.s.a, f(x.y) FROM t":                           nil,
		"SELECT * FROM t WHERE t.a IN (1, 2)":                    nil,
	} {
		toks, err := statementTokens(q)
		if err != nil {
			t.Fatal(err)
		}
		_, quals := collectAliases(toks)
		var got []string
		for k := range toks {
			if quals[k] {
				got = append(got, toks[k].raw)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: qualifiers %q, want %q", q, got, want)
		}
	}
}

func TestLeadingWord(t *testing.T) {
	for q, want := range map[string]string{
		"SHOW TRIGGERS":               "SHOW",
		"-- triggers\nSHOW TRIGGERS":  "SHOW",
		"/**/SHOW TRIGGERS":           "SHOW",
		"(SELECT 1) UNION (SELECT 2)": "SELECT",
		"  # x\n  select 1":           "SELECT",
		"SELECT '\\'":                 "",
	} {
		if got := LeadingWord(q); got != want {
			t.Errorf("LeadingWord(%q) = %q, want %q", q, got, want)
		}
	}
}

func TestInformationSchemaOnly(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT TABLE_NAME, TABLE_COMMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()":            true,
		"SELECT c.COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS c JOIN information_schema.TABLES t USING (TABLE_NAME)": true,
		"SELECT * FROM (SELECT TABLE_NAME FROM information_schema.TABLES) d":                                         true,
		"SELECT t.TABLE_NAME, c.email FROM information_schema.TABLES t JOIN customers c ON 1=1":                      false,
		"SELECT * FROM shop.customers": false,
		"SELECT 1":                     false,
	} {
		if got := StatementAliases(q).InformationSchemaOnly; got != want {
			t.Errorf("%s: %v, want %v", q, got, want)
		}
	}
}

// TestInformationSchemaOnlyTable: the TABLE statement on a table named
// status is a table reference (only SHOW TABLE STATUS isn't), and a stored
// function's call takes a result out of the information_schema-only kind.
func TestInformationSchemaOnlyTable(t *testing.T) {
	for _, q := range []string{
		"TABLE status UNION SELECT ENGINE, 1 FROM information_schema.ENGINES",
		"SELECT ENGINE, 1 FROM information_schema.ENGINES UNION TABLE status",
		"SELECT ENGINE FROM information_schema.ENGINES WHERE ENGINE IN (TABLE status)",
		"SELECT ENGINE, (SELECT MAX(s.note) FROM (TABLE status) s) FROM information_schema.ENGINES",
		"SELECT shop.f(1), 2 FROM information_schema.ENGINES",
	} {
		if StatementAliases(q).InformationSchemaOnly {
			t.Errorf("%s: information_schema-only", q)
		}
	}
	if al := StatementAliases("SHOW TABLE STATUS LIKE 'x'"); len(al.Tables) != 0 || len(al.Read) != 0 {
		t.Errorf("SHOW TABLE STATUS reads a table: %+v", al)
	}
	if al := StatementAliases("SELECT t.TABLE_NAME FROM information_schema.TABLES t"); al.Names["tables"] || al.Names["information_schema"] || !al.Names["t"] {
		t.Errorf("names outside the information_schema pair: %v", al.Names)
	}
}
