package introspect_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/introspect"
)

// refuses is a Querier that has every statement fail with err.
type refuses struct{ err error }

func (r refuses) QueryContext(context.Context, string, ...any) (*sql.Rows, error) { return nil, r.err }

// TestWholeDatabaseAnswers checks what each answer means: also Vitess's for a
// table that isn't there, which no server here gives, and those that say nothing
// about the login's rights.
func TestWholeDatabaseAnswers(t *testing.T) {
	answer := func(number uint16, state string) error {
		return &mysql.MySQLError{Number: number, SQLState: [5]byte([]byte(state))}
	}
	for _, c := range []struct {
		name          string
		err           error
		whole, denied bool
	}{
		{"no such table", answer(1146, "42S02"), true, false},
		{"no such table, on Vitess", answer(1109, "42S02"), true, false},
		{"no such table, from a proxy that drops the state", &mysql.MySQLError{Number: 1146}, true, false},
		{"denied the table", answer(1142, "42000"), false, true},
		{"denied the database", answer(1044, "42000"), false, true},
		{"another error", answer(1105, "HY000"), false, false},
		{"timed out", context.DeadlineExceeded, false, false},
	} {
		err := introspect.WholeDatabase(context.Background(), refuses{c.err}, "shop")
		if (err == nil) != c.whole || dbconn.IsDenied(err) != c.denied {
			t.Errorf("%s: %v, denied %t; want whole %t, denied %t", c.name, err, dbconn.IsDenied(err), c.whole, c.denied)
		}
	}
}

// TestWholeDatabase asks the server, for logins with different rights, whether
// they may read the whole database, and compares the answer with what the
// login can read.
func TestWholeDatabase(t *testing.T) {
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	cfg.DBName = ""
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := sql.OpenDB(connector)
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := func(queries ...string) {
		t.Helper()
		for _, q := range queries {
			if _, err := admin.ExecContext(ctx, q); err != nil {
				q, _, _ = strings.Cut(q, " IDENTIFIED")
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	b := make([]byte, 12)
	rand.Read(b)
	password := "Pm1-" + hex.EncodeToString(b)
	const db, account, role = "prodmask_it_whole", "'pm_whole_reader'@'%'", "'pm_whole_role'"
	run("DROP DATABASE IF EXISTS "+db, "CREATE DATABASE "+db, "CREATE TABLE "+db+".users (id INT PRIMARY KEY, email VARCHAR(80))",
		"CREATE TABLE "+db+".orders (id INT PRIMARY KEY)", "DROP ROLE IF EXISTS "+role, "CREATE ROLE "+role, "GRANT SELECT ON "+db+".* TO "+role)
	defer run("DROP DATABASE IF EXISTS "+db, "DROP USER IF EXISTS "+account, "DROP ROLE IF EXISTS "+role)
	setRole := " TO "
	if err := admin.QueryRowContext(ctx, "SELECT IF(VERSION() LIKE '%MariaDB%', ' FOR ', ' TO ')").Scan(&setRole); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		grants []string // each with TO and the account after it
		whole  bool
	}{
		{"the README's grant", []string{"GRANT SELECT, SHOW VIEW ON " + db + ".*"}, true},
		{"every database", []string{"GRANT SELECT ON *.*"}, true},
		{"a pattern", []string{`GRANT SELECT ON ` + "`" + `prodmask\_it\_who%` + "`" + `.*`}, true},
		{"a role in force", []string{"GRANT " + role, "SET DEFAULT ROLE " + role}, true},
		{"a role that isn't, and one table", []string{"GRANT " + role, "GRANT SELECT ON " + db + ".users"}, false},
		{"one table", []string{"GRANT SELECT ON " + db + ".users"}, false},
		{"one column", []string{"GRANT SELECT (id) ON " + db + ".users"}, false},
		{"every table by its name", []string{"GRANT SELECT ON " + db + ".users", "GRANT SELECT ON " + db + ".orders"}, false},
		{"another right on the database, and one table", []string{"GRANT SHOW VIEW ON " + db + ".*", "GRANT SELECT ON " + db + ".users"}, false},
	} {
		run("DROP USER IF EXISTS "+account, "CREATE USER "+account+" IDENTIFIED BY '"+password+"'")
		for _, g := range c.grants {
			to := " TO "
			if strings.HasPrefix(g, "SET") {
				to = setRole
			}
			run(g + to + account)
		}
		login := cfg.Clone()
		login.User, login.Passwd, login.DBName = "pm_whole_reader", password, db
		sess, err := dbconn.Open(ctx, login, 10*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = introspect.WholeDatabase(ctx, sess.DB, db)
		if c.whole && err != nil || !c.whole && dbconn.ErrorText(err) != "MySQL error 1142" {
			t.Errorf("%s: %v, want whole %v", c.name, err, c.whole)
		}
		// Whoever may read it all sees it all.
		if s, err := introspect.Load(ctx, sess.DB, db); err != nil || c.whole && (len(s.Tables) != 2 || len(s.Table("users").Columns) != 2) {
			t.Errorf("%s: %v, and the tables are %+v", c.name, err, s)
		}
		sess.Close()
	}
}
