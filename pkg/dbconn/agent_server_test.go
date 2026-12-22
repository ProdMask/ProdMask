package dbconn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// helpFunctionCategories are the server help categories whose topics are
// functions and operators: the ones the list's generator reads. Those for
// loadable functions, components and plugins are left out. They're compared in
// lower case, as MariaDB 11.8.10 spells some in another; it keeps the spatial
// functions in a category of its own, Geographic Features.
var helpFunctionCategories = wordLines(`Aggregate Functions and Modifiers
Bit Functions
Cast Functions and Operators
Comparison Operators
Date and Time Functions
Encryption Functions
Flow Control Functions
Control Flow Functions
Geometry Constructors
Geometry Property Functions
Geometry Relation Functions
GeometryCollection Property Functions
GTID
Information Functions
Internal Functions
LineString Property Functions
Locking Functions
Logical Operators
MBR Functions
MBR
Miscellaneous Functions
Numeric Functions
Performance Schema Functions
Point Property Functions
Polygon Property Functions
String Functions
Window Functions
WKB Functions
WKT Functions
WKB
WKT
XML
Arithmetic Operators
Dynamic Column Functions
Functions and Modifiers for Use with GROUP BY
Galera Functions
GeoJSON
Geometry Properties
Geometry Relations
JSON Functions
LineString Properties
Point Properties
Polygon Properties
Sequences
Functions
Operators
Spider Functions
Geographic Features`)

func wordLines(s string) map[string]bool {
	m := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		m[strings.ToLower(strings.TrimSpace(line))] = true
	}
	return m
}

var helpIdent = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// helpTopicName is a help topic's function name, or "" for an operator or a
// statement, as the generator reads it.
func helpTopicName(topic string) string {
	t := strings.ToUpper(strings.TrimSpace(topic))
	for _, suffix := range []string{" FUNCTION", " OPERATOR", "()"} {
		t = strings.TrimSpace(strings.TrimSuffix(t, suffix))
	}
	if !helpIdent.MatchString(t) {
		return ""
	}
	return t
}

// keepsName reports whether the server keeps a function's name for itself, so
// that no loadable function can have it: it refuses to read a CREATE FUNCTION
// for one. Preparing that statement creates nothing. The help tables can't say:
// MariaDB 11.8.10's describe functions 11.8 lacks, such as TRUNC.
func keepsName(ctx context.Context, t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	stmt, err := db.PrepareContext(ctx, "CREATE FUNCTION `"+name+"` RETURNS INTEGER SONAME 'x.so'")
	if err == nil {
		stmt.Close()
		return false
	}
	var my *mysql.MySQLError
	if errors.As(err, &my) {
		switch my.Number {
		case 1585: // ER_NATIVE_FCT_NAME_COLLISION
			return true
		case 1295: // ER_UNSUPPORTED_PS, from a server that prepares no CREATE FUNCTION
			return false
		}
	}
	t.Fatalf("preparing a loadable function called %s: %v, want error 1585 or 1295, or none", name, err)
	return false
}

// TestAgentFunctionsCoverServer checks agent_functions.go against the
// server it runs on, as its root user: the help tables, and on MariaDB its
// registry of functions, aren't empty; every function in them that the
// server has is on the list for this flavour; and no loadable function has,
// or on the versions the list is for can have, a name the rules let stand
// before '('. A new server version that adds a function fails it, so the
// function is classified before an agent can call it.
func TestAgentFunctionsCoverServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, _ := snapshotServer(t)
	var version, comment string
	if err := admin.QueryRowContext(ctx, "SELECT VERSION(), @@version_comment").Scan(&version, &comment); err != nil {
		t.Fatal(err)
	}
	flavor, bit := "mysql", onMySQL
	if strings.Contains(strings.ToLower(version+" "+comment), "mariadb") {
		flavor, bit = "mariadb", onMariaDB
	}
	names := map[string]bool{}
	rows, err := admin.QueryContext(ctx, "SELECT t.name, c.name FROM mysql.help_topic t "+
		"JOIN mysql.help_category c ON c.help_category_id = t.help_category_id")
	if err != nil {
		t.Fatal(err)
	}
	topics := 0
	for rows.Next() {
		var topic, category string
		if err := rows.Scan(&topic, &category); err != nil {
			t.Fatal(err)
		}
		topics++
		if n := helpTopicName(topic); n != "" && helpFunctionCategories[strings.ToLower(category)] {
			names[n] = true
		}
	}
	rows.Close()
	delete(names, "GEOMETRY") // a type, which MariaDB 11.8.10's help has beside the spatial functions
	if topics == 0 || len(names) < 200 {
		t.Fatalf("%s's help tables hold %d topics and %d functions: load them, or the list can't be checked", flavor, topics, len(names))
	}
	loadableQuery := "SELECT UDF_NAME FROM performance_schema.user_defined_functions"
	if flavor == "mariadb" {
		before := len(names)
		rows, err := admin.QueryContext(ctx, "SELECT FUNCTION FROM information_schema.SQL_FUNCTIONS")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			names[strings.ToUpper(n)] = true
		}
		rows.Close()
		if len(names) == before {
			t.Fatal("information_schema.SQL_FUNCTIONS added no function")
		}
		loadableQuery = "SELECT name FROM mysql.func"
	}
	var loadable []string
	rows, err = admin.QueryContext(ctx, loadableQuery)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		loadable = append(loadable, strings.ToUpper(n))
		delete(names, strings.ToUpper(n))
	}
	rows.Close()
	for n, want := range map[string]bool{"ABS": true, "PRODMASK_NO_SUCH": false} {
		if got := keepsName(ctx, t, admin, n); got != want {
			t.Fatalf("%s keeps the name %s for itself: %v, want %v", flavor, n, got, want)
		}
	}
	var missing []string
	for n := range names {
		f, ok := agentFuncs[n]
		listed := ok && f.flavors&bit != 0
		// The rules let a word of parenKeywords, such as RLIKE, stand before
		// '(' without asking the list.
		if !listed && !parenKeywords[n] && keepsName(ctx, t, admin, n) {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%s (%s) has functions agent_functions.go doesn't list for it; classify them: %s", flavor, version, strings.Join(missing, " "))
	}
	allowed := wordSet(`ANY SOME AGAINST COLUMNS ROW`) // nonReservedAt's, on both servers
	if flavor == "mysql" {
		allowed["LATERAL"], allowed["OF"] = true, true
	}
	maps.Copy(allowed, parenKeywords)
	for n, f := range agentFuncs {
		if f.class.allowed() && f.flavors&bit != 0 {
			allowed[n] = true
		}
	}
	var free []string
	for n := range allowed {
		if !keepsName(ctx, t, admin, n) {
			free = append(free, n)
		}
	}
	if len(free) > 0 {
		var major, minor int
		if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil {
			t.Fatalf("%s's version is %q: %v", flavor, version, err)
		}
		report := t.Errorf
		if oldest := map[string][2]int{"mysql": {8, 4}, "mariadb": {11, 8}}[flavor]; major < oldest[0] || major == oldest[0] && minor < oldest[1] {
			report = t.Logf // the list is for later versions
		}
		sort.Strings(free)
		report("%s (%s) doesn't keep these names the rules allow, so a loadable function could have one: %s", flavor, version, strings.Join(free, " "))
	}
	for _, n := range loadable {
		if allowed[n] {
			t.Errorf("%s is a loadable function on this server, and the rules allow it", n)
		}
	}
}

// TestAgentAllowedRun runs every read the agent's rules allow, on a
// database that has what they name, through a Session: the rules let
// through only statements the server reads as reads.
func TestAgentAllowedRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const db = "prodmask_fixture_agent"
	_, _, sess := sessionDatabase(ctx, t, db,
		"CREATE TABLE "+db+".customers (id INT PRIMARY KEY, name VARCHAR(40), first_name VARCHAR(40), FULLTEXT ft (name))",
		"CREATE TABLE "+db+".orders (id INT PRIMARY KEY, customer_id INT, total DECIMAL(10,2), a VARCHAR(20))",
		"CREATE TABLE "+db+".t (id INT PRIMARY KEY, a VARCHAR(20), b INT, d DATE, created_at DATETIME, v VARCHAR(10), INDEX i (a)) "+
			"PARTITION BY KEY (id) PARTITIONS 2",
		"CREATE TABLE "+db+".big (i INT PRIMARY KEY)",
		"CREATE TABLE "+db+".wp_usermeta (umeta_id INT PRIMARY KEY, user_id INT, meta_key VARCHAR(255), meta_value LONGTEXT)",
		"CREATE VIEW "+db+".v AS SELECT id FROM "+db+".t",
		"CREATE TRIGGER "+db+".tr BEFORE INSERT ON "+db+".t FOR EACH ROW SET NEW.b = 1",
		"CREATE FUNCTION "+db+".discount(x INT) RETURNS INT DETERMINISTIC NO SQL RETURN x - 1")
	scope := AgentScope{Flavor: sess.Flavor(), Database: db,
		Tables:    []string{"customers", "orders", "t", "big", "wp_usermeta", "v"},
		Functions: []string{"discount"}}
	rows, err := sess.DB.QueryContext(ctx, "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		scope.Databases = append(scope.Databases, n)
	}
	rows.Close()
	list := append([]string(nil), agentAllowed...)
	if scope.Flavor == "mariadb" {
		list = append(list, agentAllowedMariaDB...)
	} else {
		list = append(list, agentAllowedMySQL...)
	}
	shop := regexp.MustCompile(`\bshop\b`)
	for _, q := range list {
		q = shop.ReplaceAllString(q, db)
		if err := CheckAgentStatement(q, scope); err != nil {
			t.Errorf("%q: %v", q, err)
			continue
		}
		rows, err := sess.DB.QueryContext(ctx, q)
		if err != nil {
			t.Errorf("%q: %v", q, err)
			continue
		}
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			t.Errorf("%q: %v", q, err)
		}
		rows.Close()
	}
}

// TestTraditionalExplain: an agent's session sets explain_format where MySQL
// has it, so the runner reads it back with the other settings; MariaDB has
// none to set.
func TestTraditionalExplain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const db = "prodmask_fixture_explain"
	_, cfg, sess := sessionDatabase(ctx, t, db, "CREATE TABLE "+db+".t (id INT PRIMARY KEY)")
	agent, err := OpenWith(ctx, cfg, SessionOptions{Timeout: 30 * time.Second, TraditionalExplain: true})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	var probe sql.NullString
	has := sess.Server.Flavor == "mysql" && sess.DB.QueryRowContext(ctx, "SELECT @@SESSION.explain_format").Scan(&probe) == nil
	if got, ok := agent.Settings["explain_format"]; ok != has || has && got != "TRADITIONAL" {
		t.Fatalf("explain_format in the settings: %q, %v; the server has it: %v", got, ok, has)
	}
	if !has {
		return
	}
	var format string
	if err := agent.DB.QueryRowContext(ctx, "SELECT @@SESSION.explain_format").Scan(&format); err != nil || format != "TRADITIONAL" {
		t.Errorf("the session's explain_format: %q, %v", format, err)
	}
}

// TestServerBigSelects: an agent's session leaves sql_big_selects at the
// server's value, so a DBA's max_join_size still refuses the largest joins;
// the scan's own session sets it.
func TestServerBigSelects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const db = "prodmask_fixture_bigselects"
	_, cfg, sess := sessionDatabase(ctx, t, db, "CREATE TABLE "+db+".t (id INT PRIMARY KEY)")
	agent, err := OpenWith(ctx, cfg, SessionOptions{Timeout: 30 * time.Second, ServerBigSelects: true})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if v, ok := agent.Settings["sql_big_selects"]; ok {
		t.Errorf("the agent's session sets sql_big_selects to %q", v)
	}
	if v := sess.Settings["sql_big_selects"]; v != "1" {
		t.Errorf("the scan's session sets sql_big_selects to %q, want 1", v)
	}
}

// TestKeywordLettersServer: the servers take no word with a letter such as a
// dotless i for a keyword, as the rules don't. They run a call after one, so
// the rules must look at it; and each statement that passes the rules with
// one, and wouldn't with the keyword, is an error here.
func TestKeywordLettersServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const db = "prodmask_fixture_letters"
	_, _, sess := sessionDatabase(ctx, t, db, "CREATE TABLE "+db+".t (id INT PRIMARY KEY, a VARCHAR(20))", "INSERT INTO "+db+".t VALUES (1, 'x')")
	scope := testScope(sess.Flavor())
	run := func(q string) error {
		rows, err := sess.DB.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
		}
		return rows.Err()
	}
	for _, word := range []string{"x", "w\u0131th"} {
		q := "SELECT {" + word + " SLEEP(0)}"
		if err := run(q); err != nil {
			t.Errorf("%q: %v, and the servers run it", q, err)
		}
		if err := CheckAgentStatement(q, scope); !errors.Is(err, ErrAgentStatement) {
			t.Errorf("%q: %v, want a refusal", q, err)
		}
	}
	passed := 0
	for _, q := range agentRefused {
		eachLookalike(t, q, func(changed, word string, _, _ int) {
			if CheckAgentStatement(changed, scope) != nil {
				return
			}
			passed++
			var refused *mysql.MySQLError
			if err := run(changed); !errors.As(err, &refused) {
				t.Errorf("%q, with other letters in %s, runs here: %v", changed, word, err)
			}
		})
	}
	if passed == 0 {
		t.Error("no statement passed the rules, so none was asked")
	}
}
