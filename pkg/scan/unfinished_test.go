package scan

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// stopping is a driver that answers a scan's statements without a database: it
// lists the tables it's given, finds them empty but for wp_options, and stops
// each statement that holds one of the texts in stops.
type stopping struct {
	tables  []*model.Table
	stops   []string
	partway bool // whether a stopped statement gives its rows first
	stopped int
	rest    string // how it answers for a table that isn't there: "" as it should, or "denied", or "there"
}

func (s *stopping) Connect(context.Context) (driver.Conn, error) { return stoppingConn{s}, nil }
func (s *stopping) Driver() driver.Driver                        { return nil }

type stoppingConn struct{ s *stopping }

func (stoppingConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fake: nothing is prepared")
}
func (stoppingConn) Close() error              { return nil }
func (stoppingConn) Begin() (driver.Tx, error) { return nil, errors.New("fake: no transactions") }

func (c stoppingConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	var stopped error
	if slices.ContainsFunc(c.s.stops, func(text string) bool { return strings.Contains(q, text) }) {
		// The first one runs out of time, and those after it meet a lock.
		stopped = &mysql.MySQLError{Number: 3024, Message: "Query execution was interrupted"}
		if c.s.stopped++; c.s.stopped > 1 {
			stopped = &mysql.MySQLError{Number: 1205, Message: "Lock wait timeout exceeded"}
		}
		if !c.s.partway {
			return nil, stopped
		}
	}
	var rows [][]driver.Value
	switch {
	case strings.Contains(q, "prodmask_no_such_table") && c.s.rest == "denied":
		return nil, &mysql.MySQLError{Number: 1142, SQLState: [5]byte([]byte("42000")), Message: "SELECT command denied to user"}
	case strings.Contains(q, "prodmask_no_such_table") && c.s.rest == "":
		return nil, &mysql.MySQLError{Number: 1146, SQLState: [5]byte([]byte("42S02")), Message: "Table doesn't exist"}
	case strings.Contains(q, "information_schema.TABLES"):
		for _, t := range c.s.tables {
			rows = append(rows, []driver.Value{t.Name, "BASE TABLE", "InnoDB", t.RowsEstimate, t.DataBytes, ""})
		}
	case strings.Contains(q, "information_schema.COLUMNS"):
		for _, t := range c.s.tables {
			for i, col := range t.Columns {
				rows = append(rows, []driver.Value{t.Name, col.Name, int64(i + 1), col.DataType, col.DataType, "YES", nil, nil, "", "", "", "", ""})
			}
		}
	case strings.Contains(q, "information_schema.STATISTICS"):
		for _, t := range c.s.tables {
			for i, col := range t.Columns {
				name, more, part := col.Name, int64(1), driver.Value(int64(10))
				if i == 0 {
					name, more, part = "PRIMARY", 0, nil
				}
				rows = append(rows, []driver.Value{t.Name, name, more, int64(1), col.Name, part, "BTREE"})
			}
		}
	case strings.HasPrefix(q, "SELECT COUNT("):
		rows = [][]driver.Value{{int64(0)}}
	case strings.HasPrefix(q, "SELECT MIN(`option_id`)"):
		rows = [][]driver.Value{{int64(1), int64(5)}}
	case strings.HasPrefix(q, "SELECT MIN("):
		rows = [][]driver.Value{{nil, nil}}
	case strings.HasPrefix(q, "SELECT `option_id`, "):
		rows = [][]driver.Value{{int64(1), "blogname", "Shop"}}
	case strings.HasPrefix(q, "SELECT `option_name`, `option_id`"):
		rows = [][]driver.Value{{"blogname", int64(1), "Shop"}}
	case strings.HasPrefix(q, "SELECT DISTINCT `option_name`"):
		for i := range 60 { // more than one statement looks up
			rows = append(rows, []driver.Value{fmt.Sprintf("plugin_%c%c_notes", 'a'+i/26, 'a'+i%26)})
		}
	case strings.HasPrefix(q, "(SELECT "):
		var first int64
		fmt.Sscanf(q, "(SELECT %d,", &first)
		rows = [][]driver.Value{{first, args[0].Value, first + 1, "Shop"}}
	}
	return &stoppingRows{rows: rows, end: stopped}, nil
}

type stoppingRows struct {
	rows [][]driver.Value
	end  error // what comes after the last row, if not the end
}

func (r *stoppingRows) Columns() []string {
	if len(r.rows) == 0 {
		return []string{"x"}
	}
	return make([]string, len(r.rows[0]))
}

// Close reads to the end, as the real driver does.
func (r *stoppingRows) Close() error { return r.end }

func (r *stoppingRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return cmp.Or(r.end, io.EOF)
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// TestUnfinished stops some of a scan's reads at a time, before their rows and
// after them, and checks what the result says wasn't finished: a table that a
// read of failed, and a platform read.
func TestUnfinished(t *testing.T) {
	const (
		whole  = "SELECT `option_name`, `option_id`"
		list   = "SELECT DISTINCT `option_name`"
		lookup = "(SELECT 0, `option_name`" // a listed key's lookup, or a probe of a key presets know
		later  = "(SELECT 50, `option_name`"
		table  = `{"what":"table","could_hide":"critical","why":"timed out"}`
		locked = `{"what":"table","could_hide":"critical","why":"MySQL error 1205"}`
	)
	for _, c := range []struct {
		name   string
		rows   int64 // what the server says each table has, of 100 bytes: a small key/value table is read whole, and a big one sampled
		stops  []string
		want   string // the result's JSON
		failed bool   // the summary of wp_options says that a read of its keys failed
	}{
		{"nothing", 5, nil, "", false},
		{"nothing, with keys to list", 50000, nil, "", false},
		{"nothing, with keys to probe", 5000000, nil, "", false},
		{"the whole read", 5, []string{whole}, table, true},
		{"the list of keys", 50000, []string{list}, table, true},
		{"the lookups", 50000, []string{lookup}, table, true},
		{"the second statement of the lookups", 50000, []string{later}, table, true},
		{"the whole read and the lookups", 5, []string{whole, lookup}, table, true},
		{"the list of keys and the probes", 50000, []string{list, lookup}, table, true},
		{"the probes", 5000000, []string{lookup}, table, true},
		{"the sample's range", 5, []string{"SELECT MIN(`option_id`)"}, table, false},
		{"the sample", 5, []string{"SELECT `option_id`, "}, table, false},
		{"the lookups and then the sample", 50000, []string{"SELECT `option_id`, ", lookup}, locked, true},
		{"the privacy requests", 5, []string{"post_type = 'user_request'"}, `{"what":"platform read","could_hide":"high","why":"timed out"}`, false},
		{"a platform read", 5, []string{"option_name LIKE ? LIMIT 500"}, `{"what":"platform read","could_hide":"medium","why":"timed out"}`, false},
	} {
		for _, partway := range []bool{false, true} {
			res, err := runStopping(&stopping{tables: shopOf(c.rows), stops: c.stops, partway: partway})
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			want := c.want
			if want != "" {
				want = "[" + want + "]"
			}
			if got := unfinishedJSON(t, res); got != want {
				t.Errorf("%s stopped, after its rows %t: unfinished %s, want %s\nwarnings %q", c.name, partway, got, want, res.Warnings)
			}
			if got := tableOf(res, "wp_options").ReadFailed; got != c.failed {
				t.Errorf("%s stopped, after its rows %t: a failed read of wp_options is %v, want %v", c.name, partway, got, c.failed)
			}
			// leak-check hash leaves out the same tables.
			failed, entries := 0, 0
			for _, ts := range res.Tables {
				if ts.Error != "" || ts.ReadFailed {
					failed++
				}
			}
			for _, u := range res.Unfinished {
				if u.What == model.UnfinishedTable {
					entries++
				}
			}
			if failed != entries {
				t.Errorf("%s stopped, after its rows %t: %d tables with an error or a failed read, and %d entries", c.name, partway, failed, entries)
			}
		}
	}
}

// shopOf makes three tables of a WordPress site, with as many rows each.
func shopOf(rows int64) []*model.Table {
	text := func(name string) *model.Column { return col(name, "varchar") }
	return []*model.Table{
		{Name: "wp_options", RowsEstimate: rows, DataBytes: rows * 100, Columns: []*model.Column{col("option_id", "int"), text("option_name"), text("option_value")}},
		{Name: "wp_postmeta", RowsEstimate: rows, DataBytes: rows * 100, Columns: []*model.Column{col("meta_id", "int"), text("meta_key"), text("meta_value")}},
		{Name: "wp_posts", RowsEstimate: rows, DataBytes: rows * 100, Columns: []*model.Column{col("ID", "int"), text("post_type"), text("post_title")}},
	}
}

// runStopping scans a made-up server.
func runStopping(s *stopping) (*model.Result, error) {
	db := sql.OpenDB(s)
	defer db.Close()
	sess := &dbconn.Session{DB: db, Database: "shop", Timeout: time.Second, ServerTimeout: true}
	return Run(context.Background(), sess, Options{SampleRows: 300, MetaSampleRows: 300, Samples: true, Preset: "auto"})
}

// TestSchemaReadCutShort stops each read of the schema after its rows. The scan
// fails, since what came may not be all of it.
func TestSchemaReadCutShort(t *testing.T) {
	for _, read := range []string{"TABLES", "COLUMNS", "STATISTICS", "KEY_COLUMN_USAGE"} {
		_, err := runStopping(&stopping{tables: shopOf(5), stops: []string{"information_schema." + read}, partway: true})
		if got := dbconn.ErrorText(err); got != "MySQL error 1205" { // the retry's error
			t.Errorf("%s: the scan's error is %q", read, got)
		}
	}
}

// unfinishedJSON is the result's list of what wasn't finished as its JSON
// report writes it, or nothing when it's left out.
func unfinishedJSON(t *testing.T, res *model.Result) string {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	return string(fields["unfinished"])
}

// TestPartOfTheDatabase checks what a report says of a login that has no right to
// the rest of the database, and of one the server couldn't be asked about.
func TestPartOfTheDatabase(t *testing.T) {
	for _, c := range []struct {
		name             string
		server           *stopping
		why, said, grant string
	}{
		{"all of it", &stopping{}, "", "", ""},
		{"a part", &stopping{rest: "denied"}, "no right",
			"the login isn't allowed to read the whole database (MySQL error 1142), and the server doesn't name what it leaves out, so this report can lack tables and columns",
			". To show them all, grant the login SELECT and SHOW VIEW on `shop`.*"},
		{"no answer", &stopping{stops: []string{"prodmask_no_such_table"}}, "timed out",
			"couldn't ask whether the login is allowed to read the whole database (timed out), so this report can lack tables and columns", ""},
		{"a table of that name", &stopping{rest: "there"}, "a table named prodmask_no_such_table is there",
			"couldn't ask whether the login is allowed to read the whole database (a table named prodmask_no_such_table is there), so this report can lack tables and columns", ""},
	} {
		c.server.tables = shopOf(5)
		res, err := runStopping(c.server)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want, warned := "", 0
		if c.why != "" {
			want, warned = `[{"what":"the rest of the database","could_hide":"critical","why":"`+c.why+`"}]`, 1
		}
		if got := unfinishedJSON(t, res); got != want {
			t.Errorf("%s: unfinished %s, want %s", c.name, got, want)
		}
		var said []string
		for _, w := range res.Warnings {
			if strings.Contains(w, "the whole database") {
				said = append(said, w)
			}
		}
		if len(said) != warned || warned > 0 && said[0] != c.said+c.grant {
			t.Errorf("%s: warnings %q, want %q", c.name, said, c.said+c.grant)
		}
	}
}

// TestUnfinishedNoColumns checks a table the server lists without its columns,
// with samples and without.
func TestUnfinishedNoColumns(t *testing.T) {
	for _, samples := range []bool{true, false} {
		db := sql.OpenDB(&stopping{tables: []*model.Table{{Name: "members"}, {Name: "notes", Columns: []*model.Column{col("id", "int")}}}})
		defer db.Close()
		sess := &dbconn.Session{DB: db, Database: "shop", Timeout: time.Second, ServerTimeout: true}
		res, err := Run(context.Background(), sess, Options{SampleRows: 300, MetaSampleRows: 300, Samples: samples, Preset: "auto"})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := unfinishedJSON(t, res), `[{"what":"table","could_hide":"critical","why":"no columns listed"}]`; got != want {
			t.Errorf("samples %v: unfinished %s, want %s", samples, got, want)
		}
	}
}

// TestDumpUnfinished checks that a dump's result has no list of reads that
// weren't finished, but for a second shop: its unread statements are listed on
// their own.
func TestDumpUnfinished(t *testing.T) {
	res, _ := scanDump(t, "CREATE TABLE `wp_options` (`option_id` int NOT NULL, `option_name` varchar(191), `option_value` longtext, PRIMARY KEY (`option_id`));\n"+
		"CREATE TABLE `wp_posts` (`ID` int NOT NULL, `post_type` varchar(20), `post_title` text, PRIMARY KEY (`ID`));\n"+
		"CREATE TABLE `wp_postmeta` (`meta_id` int NOT NULL, `meta_key` varchar(191), `meta_value` longtext, PRIMARY KEY (`meta_id`));\n"+
		"INSERT INTO `wp_options` VALUES (1,CONCAT('a','b'),'c');\n", nil)
	if got := unfinishedJSON(t, res); got != "" || res.Dump.Unread != 1 || len(res.Platforms) == 0 {
		t.Errorf("unfinished %s, %d statements unread, platforms %v", got, res.Dump.Unread, res.Platforms)
	}
}
