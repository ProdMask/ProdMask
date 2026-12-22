package mcp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// tableServer is a fake server whose database, shop, holds tables: it
// answers the check's list and looks from them, and leaves every other
// statement to the fake server in it.
type tableServer struct {
	fakeServer
	tables map[string][]string // each table's kind, then its columns with their types
	fails  string              // the check's read that fails: tablesQuery or lookQuery
	looked []string            // the tables looked at
}

func (s *tableServer) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := s.fakeServer.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &tableConn{conn.(*fakeConn), s}, nil
}

type tableConn struct {
	*fakeConn
	server *tableServer
}

func (c *tableConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	s := c.server
	if q != tablesQuery && q != lookQuery {
		return c.fakeConn.QueryContext(ctx, q, args)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, q)
	if q == s.fails {
		return nil, errors.New("fake: the read fails")
	}
	var values []any
	for _, a := range args {
		values = append(values, a.Value)
	}
	if q == tablesQuery {
		if !slices.Equal(values, []any{"shop"}) {
			return nil, fmt.Errorf("fake: the list's arguments: %v", values)
		}
		return nameRows(slices.Sorted(maps.Keys(s.tables))), nil
	}
	if len(values) != 4 || !slices.Equal(values, []any{"shop", values[1], "shop", values[1]}) {
		return nil, fmt.Errorf("fake: a look's arguments: %v", values)
	}
	name := values[1].(string)
	s.looked = append(s.looked, name)
	return nameRows(s.tables[name]), nil
}

func nameRows(names []string) driver.Rows {
	rows := &fakeRows{cols: []string{"name"}}
	for _, name := range names {
		rows.rows = append(rows.rows, []driver.Value{[]byte(name)})
	}
	return rows
}

// TestTablesHold: the check compares the tables a statement names, and no
// other, with the schema: their kinds, and their columns in any order. A
// failed read is neither the same nor a change.
func TestTablesHold(t *testing.T) {
	const statement = "SELECT o.status, r.id FROM orders o JOIN recent_orders r ON r.id = o.id"
	both := []string{"orders", "recent_orders"}
	for _, tc := range []struct {
		name, statement string
		change          func(s *tableServer, c *connection)
		same, ok        bool
		looked          []string
	}{
		{"same", statement, func(*tableServer, *connection) {}, true, true, both},
		{"same, the columns in another order", statement, func(s *tableServer, _ *connection) {
			s.tables["orders"] = []string{"BASE TABLE", "status varchar(20)", "id int"}
		}, true, true, both},
		{"same, named in capitals", "SELECT ID FROM ORDERS", func(*tableServer, *connection) {}, true, true, []string{"orders"}},
		{"another column", statement, func(s *tableServer, _ *connection) {
			s.tables["orders"] = []string{"BASE TABLE", "id int", "status varchar(20)", "note text"}
		}, false, true, both},
		{"a column of another name", statement, func(s *tableServer, _ *connection) {
			s.tables["orders"] = []string{"BASE TABLE", "id int", "state varchar(20)"}
		}, false, true, both},
		{"a column of another type", statement, func(s *tableServer, _ *connection) {
			s.tables["orders"] = []string{"BASE TABLE", "id int", "status text"}
		}, false, true, both},
		{"another kind", statement, func(s *tableServer, _ *connection) {
			s.tables["recent_orders"] = []string{"BASE TABLE", "id int"}
		}, false, true, both},
		{"gone", statement, func(s *tableServer, _ *connection) { delete(s.tables, "orders") }, false, true, []string{"recent_orders"}},
		{"new", "SELECT id FROM refunds", func(s *tableServer, _ *connection) {
			s.tables["refunds"] = []string{"BASE TABLE", "id int"}
		}, false, true, []string{"refunds"}},
		{"held with no columns", statement, func(_ *tableServer, c *connection) { c.schema.Table("orders").Columns = nil }, false, true, both},
		{"not named", statement, func(s *tableServer, _ *connection) {
			s.tables["customers"] = []string{"BASE TABLE", "id int", "email text"}
			s.tables["refunds"] = []string{"BASE TABLE", "id int"}
		}, true, true, both},
		{"in no list", "SELECT seq FROM seq_1_to_3", func(*tableServer, *connection) {}, true, true, nil},
		{"the list fails", statement, func(s *tableServer, _ *connection) { s.fails = tablesQuery }, false, false, nil},
		{"a look fails", statement, func(s *tableServer, _ *connection) { s.fails = lookQuery }, false, false, nil},
	} {
		s := &tableServer{tables: map[string][]string{
			"orders":        {"BASE TABLE", "id int", "status varchar(20)"},
			"recent_orders": {"VIEW", "id int"},
			"customers":     {"BASE TABLE", "id int"},
		}}
		c := &connection{database: "shop", schema: &model.Schema{Database: "shop"}}
		for _, name := range slices.Sorted(maps.Keys(s.tables)) {
			table := &model.Table{Name: name, Type: s.tables[name][0]}
			for _, col := range s.tables[name][1:] {
				column, columnType, _ := strings.Cut(col, " ")
				table.Columns = append(table.Columns, &model.Column{Name: column, ColumnType: columnType})
			}
			c.schema.Tables = append(c.schema.Tables, table)
		}
		db := sql.OpenDB(s)
		c.tools = &dbconn.Session{DB: db}
		tc.change(s, c)
		same, ok := c.tablesHold(context.Background(), tc.statement)
		if same != tc.same || ok != tc.ok {
			t.Errorf("%s: same %v, ok %v, want %v, %v", tc.name, same, ok, tc.same, tc.ok)
		}
		if !slices.Equal(s.looked, tc.looked) {
			t.Errorf("%s: looked at %q, want %q", tc.name, s.looked, tc.looked)
		}
		db.Close()
	}
}

// TestQueryTablesChecked: query checks the tables once its statement has
// run, reads them again and runs the statement again on a change only, and
// says so for the call's line. Load reads them up to 3 times when the server's
// time limit stops it, and once more when a table was made meanwhile. A check
// or a read again that fails leaves the schema as it was, and refuses this
// call alone. Under --copy nothing is checked.
func TestQueryTablesChecked(t *testing.T) {
	const statement = "SELECT body FROM notes"
	const rowsWords = "1 rows, 0 values replaced, 0 withheld"
	none := func(*tableServer) {}
	fails := func(q string) func(*tableServer) { return func(ts *tableServer) { ts.fails = q } }
	for _, tc := range []struct {
		name    string
		changed bool               // the schema was read before the table notes was made
		first   func(*tableServer) // run before the call
		second  func(*tableServer) // run as the statement runs again
		load    error              // introspect.Load's error
		late    bool               // the table notes is made just after the call first lists the tables
		copy    bool
		words   string // the error's words, or none
		outcome string
		runs    int
		reread  bool
		lists   int // the times the call lists the tables for the schema
	}{
		{name: "nothing changed", first: none, outcome: rowsWords, runs: 1},
		{name: "a new table", changed: true, first: none, second: none, outcome: rowsWords + ", tables read again", runs: 2, reread: true, lists: 1},
		{name: "a table made while they're read again", changed: true, first: none, late: true,
			outcome: rowsWords + ", tables read again", runs: 2, reread: true, lists: 2},
		{name: "a table that changes again", changed: true, first: none,
			second: func(ts *tableServer) { ts.tables["notes"] = []string{"BASE TABLE", "id int", "body text", "extra int"} },
			words:  string(errTablesChanging), outcome: "refused, tables read again", runs: 2, reread: true, lists: 1},
		{name: "the read again fails", changed: true, first: none, load: &mysql.MySQLError{Number: 1030},
			words: "prodmask couldn't read the database's tables (MySQL error 1030); try again", outcome: "refused", runs: 1, lists: 1},
		{name: "the read again is stopped every time", changed: true, first: none, load: &mysql.MySQLError{Number: 1969},
			words: "prodmask couldn't read the database's tables (timed out); try again", outcome: "refused", runs: 1, lists: 3},
		{name: "the list fails", first: fails(tablesQuery), words: string(errTablesUnchecked), outcome: "refused", runs: 1},
		{name: "a look fails", changed: true, first: fails(lookQuery), words: string(errTablesUnchecked), outcome: "refused", runs: 1},
		{name: "the second check fails", changed: true, first: none, second: fails(lookQuery),
			words: string(errTablesUnchecked), outcome: "refused, tables read again", runs: 2, reread: true, lists: 1},
		{name: "--copy", changed: true, first: none, copy: true, outcome: rowsWords, runs: 1},
	} {
		runs := 0
		ts := &tableServer{tables: map[string][]string{"notes": {"BASE TABLE", "id int", "body text"}, "recent_notes": {"VIEW", "body text"}}}
		var load error
		late := tc.late
		answer := func(_ context.Context, q string) (driver.Rows, error) {
			if rows, ok := loadRows(q); ok {
				if late && strings.Contains(q, "IFNULL(TABLE_COMMENT, '')") {
					late = false
					recent := rows.(*fakeRows)
					recent.rows = recent.rows[1:]
				}
				return rows, load
			}
			switch q {
			case statement:
				if runs++; runs == 2 && tc.second != nil {
					tc.second(ts)
				}
				return &fakeRows{cols: []string{"notes.body"}, rows: [][]driver.Value{{[]byte("buy more string")}}}, nil
			case schemataQuery:
				return nameRows([]string{"shop"}), nil
			}
			return nil, errors.New("fake: not read here")
		}
		ts.agent = answer
		s, c := schemaConn(t, answer)
		db := sql.OpenDB(ts)
		c.tools = &dbconn.Session{DB: db, Server: model.ServerInfo{Flavor: "mysql"}, Timeout: 5 * time.Second,
			ServerTimeout: true, Settings: fakeSettings}
		c.agent, c.copyShown = c.tools, tc.copy
		var err error
		if c.runner, err = NewRunner(c.agent, c.tools, 3, c.scope, nil); err != nil {
			t.Fatal(err)
		}
		if !tc.changed {
			if err := s.readSchema(context.Background(), c); err != nil {
				t.Fatal(err)
			}
		}
		tc.first(ts)
		load = tc.load
		schema, before := c.schema, len(ts.sentCopy())

		res, outcome := s.query(context.Background(), c, statement, 0)
		if outcome != tc.outcome || res.IsError != (tc.words != "") || tc.words != "" && res.Text != tc.words {
			t.Errorf("%s: %q, %s", tc.name, outcome, res.Text)
		}
		if tc.words == "" && !strings.Contains(res.Text, "buy more string") {
			t.Errorf("%s: the row isn't shown: %s", tc.name, res.Text)
		}
		if runs != tc.runs {
			t.Errorf("%s: the statement ran %d times, want %d", tc.name, runs, tc.runs)
		}
		if (c.schema != schema) != tc.reread || c.refusal != "" {
			t.Errorf("%s: the schema was replaced: %v, want %v; refusal %q", tc.name, c.schema != schema, tc.reread, c.refusal)
		}
		// The check comes after the statement, and not at all under --copy.
		sent := ts.sentCopy()
		lists := 0
		for _, q := range sent[before:] {
			if strings.Contains(q, "IFNULL(TABLE_COMMENT, '')") {
				lists++
			}
		}
		if lists != tc.lists {
			t.Errorf("%s: the tables were listed %d times for the schema, want %d", tc.name, lists, tc.lists)
		}
		list := slices.Index(sent, tablesQuery)
		if tc.copy != (list < 0) || !tc.copy && list < slices.Index(sent, statement) || tc.copy && slices.Contains(sent, lookQuery) {
			t.Errorf("%s: the statements sent: %q", tc.name, sent)
		}
		db.Close()
	}
}

// metaRows are the rows of the tests' key/value tables: a harmless key,
// shown as stored, and a name, a nickname and an address, shown as tokens.
var metaRows = [][2]string{{"color_scheme", "midnight"}, {"first_name", "Melusine"}, {"nickname", "melodrift"},
	{"billing_address_1", "9 Thistledown Row"}}

// metaFixture is mcpFixture with a key/value table, app_usermeta, that holds
// metaRows. It returns the reader's config and a function that runs
// statements in the database as the admin.
func metaFixture(ctx context.Context, t *testing.T) (*mysql.Config, func(stmts ...string)) {
	t.Helper()
	_, cfg, password := mcpFixture(ctx, t, "plain")
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := sql.OpenDB(connector)
	t.Cleanup(func() { admin.Close() })
	run := func(stmts ...string) {
		t.Helper()
		for _, q := range stmts {
			if _, err := admin.ExecContext(ctx, q); err != nil {
				// A runner's hook calls this from the server's goroutine.
				t.Errorf("%s: %v", q, err)
			}
		}
	}
	run("CREATE TABLE app_usermeta (umeta_id INT PRIMARY KEY, user_id INT, meta_key VARCHAR(255), meta_value LONGTEXT)")
	for i, r := range metaRows {
		run(fmt.Sprintf("INSERT INTO app_usermeta VALUES (%d, 1, '%s', '%s')", i+1, r[0], r[1]))
	}
	return as(cfg, "pm_mcp_reader", password), run
}

// checkMeta checks a query's answer: it holds metaRows, each personal value
// as a token given by its row's key, and the harmless one as stored.
func checkMeta(t *testing.T, what, text string, isErr bool) {
	t.Helper()
	var a shownResult
	if isErr || json.Unmarshal([]byte(text), &a) != nil {
		t.Errorf("%s: %s", what, text)
		return
	}
	key, value := -1, -1
	for i, c := range a.Columns {
		switch strings.ToLower(c.Label) {
		case "meta_key":
			key = i
		case "meta_value":
			value = i
		}
	}
	if key < 0 || value < 0 || len(a.Rows) != len(metaRows) {
		t.Errorf("%s: not the key/value table's rows: %s", what, text)
		return
	}
	shown := map[any]any{}
	for _, row := range a.Rows {
		shown[row[key]] = row[value]
	}
	for i, r := range metaRows {
		got, _ := shown[r[0]].(string)
		if i == 0 && got != r[1] {
			t.Errorf("%s: %s is %q, want it as stored", what, r[0], got)
		}
		if i > 0 && (!strings.HasPrefix(got, "[") || strings.Contains(text, r[1])) {
			t.Errorf("%s: %s isn't a token: %s", what, r[0], text)
		}
	}
	byKey := 0
	for _, note := range a.Notes {
		if _, words, _ := strings.Cut(note, ": "); strings.HasSuffix(words, ", by its row's key)") {
			n := 0
			fmt.Sscanf(words, "%d", &n)
			byKey += n
		}
	}
	if byKey != len(metaRows)-1 {
		t.Errorf("%s: %d values were replaced by their row's key, want %d: %s", what, byKey, len(metaRows)-1, text)
	}
}

// rereads counts the calls whose line on standard error says the tables were
// read again.
func (c *client) rereads() int { return strings.Count(c.stderr.String(), "tables read again") }

// TestServeChangedTables changes tables after mcp has connected: the next
// query that names one reads the tables again and judges it as it is now.
func TestServeChangedTables(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	t.Run("key/value tables", func(t *testing.T) {
		cfg, run := metaFixture(ctx, t)
		plain := []string{"CREATE TABLE %s (umeta_id INT PRIMARY KEY, user_id INT, code VARCHAR(255), label LONGTEXT)",
			"INSERT INTO %s VALUES (1, 1, 'depth', 'shallow'), (2, 1, 'width', 'narrow')"}
		cases := []struct {
			name          string
			before, after []string // run before mcp connects, and after it
			old           bool     // the table is known, and read through mcp before it changes
		}{
			{"copied", nil, []string{"CREATE TABLE %s AS SELECT * FROM app_usermeta"}, false},
			{"renamed", []string{"CREATE TABLE %s_was AS SELECT * FROM app_usermeta"}, []string{"RENAME TABLE %[1]s_was TO %[1]s"}, false},
			{"swapped", plain, []string{"CREATE TABLE %s_next AS SELECT * FROM app_usermeta",
				"RENAME TABLE %[1]s TO %[1]s_was, %[1]s_next TO %[1]s"}, true},
			{"altered", plain, []string{"DELETE FROM %s", "ALTER TABLE %s CHANGE code meta_key VARCHAR(255), CHANGE label meta_value LONGTEXT",
				"INSERT INTO %s SELECT * FROM app_usermeta"}, true},
			{"viewed", []string{"CREATE VIEW %s AS SELECT umeta_id, user_id, meta_key, meta_value FROM app_usermeta"},
				[]string{"DROP VIEW %s", "CREATE TABLE %s AS SELECT * FROM app_usermeta"}, true},
		}
		// Each form of query meets a change of its own, since the first to
		// name a changed table has the schema read again.
		forms := []string{"SELECT m.meta_key, m.meta_value FROM %s m", "SELECT meta_key, meta_value FROM %s", "SELECT * FROM %s",
			"SELECT meta_key, meta_value FROM " + mcpDB + ".%s", "SELECT M.META_KEY, M.META_VALUE FROM %s M",
			"SELECT `m`.`meta_key`, `m`.`meta_value` FROM `%s` AS `m`"}
		const capitals = 4
		prepare := func(stmts []string, table string) {
			for _, q := range stmts {
				run(fmt.Sprintf(q, table))
			}
		}
		for _, tc := range cases {
			for i := range forms {
				prepare(tc.before, tc.name+strconv.Itoa(i))
			}
		}
		c := startClient(t, Options{Config: cfg})
		text, isErr := c.tool("query", map[string]any{"sql": "SELECT meta_key, meta_value FROM app_usermeta"})
		checkMeta(t, "a table mcp knows", text, isErr)
		conn, _ := c.server.connection(ctx)
		for _, tc := range cases {
			for i, form := range forms {
				table := tc.name + strconv.Itoa(i)
				if tc.old {
					if text, isErr := c.tool("query", map[string]any{"sql": "SELECT * FROM " + table}); isErr {
						t.Errorf("%s, before its change: %s", table, text)
					}
				}
				before := c.rereads()
				prepare(tc.after, table)
				// A server that keeps names' case finds no table in capitals.
				if i == capitals && conn.foldCase {
					table = strings.ToUpper(table)
				}
				q := fmt.Sprintf(form, table)
				text, isErr := c.tool("query", map[string]any{"sql": q})
				checkMeta(t, q, text, isErr)
				if n := c.rereads() - before; n != 1 {
					t.Errorf("%s: standard error says %d times that the tables were read again", q, n)
				}
			}
		}
		log := c.stderr.String()
		for _, name := range []string{"app_usermeta", "copied", "renamed", "swapped", "altered", "viewed", mcpDB} {
			if strings.Contains(strings.ToLower(log), name) {
				t.Errorf("standard error names %s:\n%s", name, log)
			}
		}
	})

	t.Run("renamed columns", func(t *testing.T) {
		cfg, run := metaFixture(ctx, t)
		run("CREATE TABLE guests (id INT PRIMARY KEY, first_name VARCHAR(40), last_name VARCHAR(40), room VARCHAR(40))",
			"INSERT INTO guests VALUES (1, 'Melusine', 'Thornbury', 'attic'), (2, 'Peregrine', 'Oakhollow', 'cellar')")
		c := startClient(t, Options{Config: cfg})
		if text, isErr := c.tool("query", map[string]any{"sql": "SELECT first_name AS a FROM guests"}); isErr {
			t.Fatalf("before the rename: %s", text)
		}
		run("RENAME TABLE guests TO visitors")
		text, isErr := c.tool("query", map[string]any{"sql": "SELECT first_name AS a FROM visitors"})
		var a shownResult
		if isErr || json.Unmarshal([]byte(text), &a) != nil || len(a.Rows) != 2 {
			t.Fatalf("after the rename: %s", text)
		}
		for _, row := range a.Rows {
			if v, _ := row[0].(string); !strings.HasPrefix(v, "[person_name ") {
				t.Errorf("a renamed column of a renamed table shows %v", row[0])
			}
		}
		if n := c.rereads(); n != 1 {
			t.Errorf("standard error says %d times that the tables were read again", n)
		}
	})

	t.Run("no columns at connect", func(t *testing.T) {
		cfg, _ := metaFixture(ctx, t)
		c := startClient(t, Options{Config: cfg})
		if text, isErr := c.tool("list_tables", nil); isErr {
			t.Fatal(text)
		}
		conn, _ := c.server.connection(ctx)
		conn.schema.Table("app_usermeta").Columns = nil
		text, isErr := c.tool("query", map[string]any{"sql": "SELECT meta_key, meta_value FROM app_usermeta"})
		checkMeta(t, "a table held with no columns", text, isErr)
		if n := len(conn.schema.Table("app_usermeta").Columns); n != 4 || c.rereads() != 1 {
			t.Errorf("the table has %d columns, and its tables were read again %d times", n, c.rereads())
		}
	})

	t.Run("stored functions", func(t *testing.T) {
		cfg, run := metaFixture(ctx, t)
		run("GRANT EXECUTE ON " + mcpDB + ".* TO 'pm_mcp_reader'@'%'")
		c := startClient(t, Options{Config: cfg})
		call := map[string]any{"sql": "SELECT " + mcpDB + ".half(84) AS n"}
		if text, isErr := c.tool("query", map[string]any{"sql": "SELECT COUNT(*) FROM customers"}); isErr {
			t.Fatal(text)
		}
		run("CREATE FUNCTION half(x INT) RETURNS INT DETERMINISTIC NO SQL RETURN x DIV 2", "CREATE TABLE later (id INT PRIMARY KEY)")
		if text, isErr := c.tool("query", call); !isErr || c.rereads() != 0 {
			t.Fatalf("a function made after mcp connected, before a read again: %s", text)
		}
		if text, isErr := c.tool("query", map[string]any{"sql": "SELECT COUNT(*) FROM later"}); isErr || c.rereads() != 1 {
			t.Fatalf("a table made after mcp connected: %s", text)
		}
		if text, isErr := c.tool("query", call); isErr || !strings.Contains(text, "42") {
			t.Errorf("a function made after mcp connected, after a read again: %s", text)
		}
	})

	t.Run("--copy", func(t *testing.T) {
		admin, cfg, fakes := copyFixture(ctx, t, "abcdefgh2345")
		c := startClient(t, Options{Config: cfg, Copy: true})
		if text, isErr := c.tool("query", map[string]any{"sql": "SELECT * FROM customers"}); isErr {
			t.Fatal(text)
		}
		conn, _ := c.server.connection(ctx)
		schema := conn.schema
		// selects counts the statements the tools' session has read with.
		selects := func() int {
			var name string
			var n int
			if err := conn.tools.DB.QueryRowContext(ctx, "SHOW SESSION STATUS LIKE 'Com_select'").Scan(&name, &n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		if _, err := admin.ExecContext(ctx, "CREATE TABLE "+copyDB+".later_meta AS SELECT id, 'first_name' AS meta_key, "+
			"first_name AS meta_value FROM "+copyDB+".customers"); err != nil {
			t.Fatal(err)
		}
		before := selects()
		text, isErr := c.tool("query", map[string]any{"sql": "SELECT meta_key, meta_value FROM later_meta"})
		if isErr || !strings.Contains(text, fakes["first_name"]) {
			t.Errorf("a table made after mcp connected, under --copy: %s", text)
		}
		// The list of databases, as for each statement.
		if n := selects() - before; n != 1 {
			t.Errorf("under --copy the tools' session ran %d SELECTs for a query, want 1", n)
		}
		if conn.schema != schema || c.rereads() != 0 {
			t.Errorf("under --copy the tables were read again:\n%s", c.stderr)
		}
	})
}

// TestServeTableChangedMeanwhile changes a table through the runner's hook,
// just before the statement runs or just after it: the rows shown are the new
// table's, judged by it. A table that changes at every run gives no rows.
func TestServeTableChangedMeanwhile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, when := range []string{"before", "after"} {
		t.Run(when, func(t *testing.T) {
			cfg, run := metaFixture(ctx, t)
			run("CREATE TABLE tour (id INT PRIMARY KEY, code VARCHAR(40), label VARCHAR(40))",
				"INSERT INTO tour VALUES (1, 'depth', 'shallow'), (2, 'width', 'narrow')")
			c := startClient(t, Options{Config: cfg})
			query := map[string]any{"sql": "SELECT * FROM tour"}
			if text, isErr := c.tool("query", query); isErr || !strings.Contains(text, "shallow") {
				t.Fatalf("the old table: %s", text)
			}
			conn, _ := c.server.connection(ctx)
			changed := false
			conn.runner.hook = func(stage string, _ *sql.Conn) {
				if stage == when && !changed {
					changed = true
					run("CREATE TABLE tour_next AS SELECT * FROM app_usermeta", "RENAME TABLE tour TO tour_was, tour_next TO tour")
				}
			}
			text, isErr := c.tool("query", query)
			checkMeta(t, "a table changed "+when+" the statement", text, isErr)
			if n := c.rereads(); n != 1 {
				t.Errorf("standard error says %d times that the tables were read again", n)
			}
		})
	}
	t.Run("at every run", func(t *testing.T) {
		cfg, run := metaFixture(ctx, t)
		c := startClient(t, Options{Config: cfg})
		query := map[string]any{"sql": "SELECT meta_key, meta_value FROM app_usermeta"}
		if text, isErr := c.tool("query", query); isErr {
			t.Fatal(text)
		}
		conn, _ := c.server.connection(ctx)
		runs := 0
		conn.runner.hook = func(stage string, _ *sql.Conn) {
			if stage == "before" {
				runs++
				run(fmt.Sprintf("ALTER TABLE app_usermeta ADD COLUMN extra%d INT", runs))
			}
		}
		text, isErr := c.tool("query", query)
		if !isErr || text != "a table the statement names changed again while it ran; try again" || runs != 2 {
			t.Errorf("a table changed at each of %d runs: %s", runs, text)
		}
		if n := c.rereads(); n != 1 {
			t.Errorf("standard error says %d times that the tables were read again", n)
		}
		conn.runner.hook = nil
		text, isErr = c.tool("query", query)
		checkMeta(t, "the next call", text, isErr)
	})
}

// TestServeSchemaUnread closes the tools' session once the statement has
// run: the check fails, so the call shows no rows, and the connection keeps
// the schema it had.
func TestServeSchemaUnread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg, _ := metaFixture(ctx, t)
	c := startClient(t, Options{Config: cfg})
	query := map[string]any{"sql": "SELECT meta_key, meta_value FROM app_usermeta"}
	if text, isErr := c.tool("query", query); isErr {
		t.Fatal(text)
	}
	conn, _ := c.server.connection(ctx)
	schema, closed := conn.schema, false
	conn.runner.hook = func(stage string, _ *sql.Conn) {
		if stage == "after" {
			conn.tools.DB.Close()
			closed = true
		}
	}
	text, isErr := c.tool("query", query)
	if !closed || !isErr || text != "prodmask couldn't check the tables the statement names; try again" {
		t.Errorf("a check that couldn't read the tables (the session closed: %v): %s", closed, text)
	}
	if conn.schema != schema || conn.refusal != "" || c.rereads() != 0 {
		t.Errorf("the schema was replaced: %v; refusal %q\n%s", conn.schema != schema, conn.refusal, c.stderr)
	}
}
