package cli

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
)

// TestTableWithoutColumns runs scan and leak-check hash with a login that
// can read one of a database's two tables. The server lists the other one
// without its columns, and both commands say it wasn't read.
func TestTableWithoutColumns(t *testing.T) {
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	t.Setenv("PRODMASK_PASSWORD", "")
	t.Setenv(keyEnv, "")
	cfg.DBName = ""
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	b := make([]byte, 12)
	rand.Read(b)
	password := "Pm1-" + hex.EncodeToString(b)
	const database, account = "prodmask_cli_fixture_nocolumns", "'pm_nocolumns_reader'@'%'"
	defer db.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+database)
	defer db.ExecContext(context.Background(), "DROP USER IF EXISTS "+account)
	queries := []string{"DROP DATABASE IF EXISTS " + database, "CREATE DATABASE " + database + " CHARACTER SET utf8mb4", "USE " + database}
	queries = append(queries, people()...)
	queries = append(queries, "CREATE TABLE members LIKE customers", "INSERT INTO members SELECT * FROM customers",
		"DROP USER IF EXISTS "+account, "CREATE USER "+account+" IDENTIFIED BY '"+password+"'",
		"GRANT SHOW VIEW ON "+database+".* TO "+account, "GRANT SELECT ON "+database+".customers TO "+account)
	for _, q := range queries {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			q, _, _ = strings.Cut(q, " IDENTIFIED")
			t.Fatalf("%s: %v", q, err)
		}
	}
	reader := cfg.Clone()
	reader.User, reader.Passwd, reader.DBName = "pm_nocolumns_reader", password, database

	const why = "the server lists none of its columns; the login may not be able to read it, or it was being changed"
	const warning = "could not sample members: " + why
	for _, flags := range [][]string{nil, {"--no-samples"}} {
		code, stdout, stderr := run(New("1.2.3"), append([]string{"scan", "--dsn", reader.FormatDSN(), "--format", "json"}, flags...)...)
		if code != ExitOK {
			t.Fatalf("scan %v: status %d\n%s", flags, code, stderr)
		}
		var res struct {
			Warnings []string
			Tables   []struct{ Name, Error string }
		}
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatal(err)
		}
		warned := 0
		for _, w := range res.Warnings {
			if strings.HasPrefix(w, "could not sample") {
				warned++
				if w != warning {
					t.Errorf("scan %v warns %q", flags, w)
				}
			}
		}
		errs := map[string]string{}
		for _, tab := range res.Tables {
			errs[tab.Name] = tab.Error
		}
		if warned != 1 || len(errs) != 2 || errs["customers"] != "" || errs["members"] != why {
			t.Errorf("scan %v: %d warnings, and the tables' errors are %q", flags, warned, errs)
		}
	}

	// The other table has findings, but none is critical.
	for _, flags := range [][]string{nil, {"--no-samples"}} {
		for _, c := range []struct {
			failOn, said string
			code         int
		}{
			{"high", "prodmask: found high-severity items (--fail-on high)\n", ExitFindings},
			{"critical", "prodmask: 1 table couldn't be finished (1 no columns listed), so the --fail-on critical gate fails. " +
				"The report's warnings name it.\n", ExitError},
		} {
			code, _, said := scanJSON(t, reader.FormatDSN(), append([]string{"--fail-on", c.failOn}, flags...)...)
			if code != c.code || said != c.said {
				t.Errorf("scan %v --fail-on %s: status %d, and it says %q", flags, c.failOn, code, said)
			}
		}
	}

	dir := t.TempDir()
	key := filepath.Join(dir, "leak.key")
	if code, _, stderr := run(New("1.2.3"), "leak-check", "key", "--out", key); code != ExitOK {
		t.Fatalf("leak-check key: status %d\n%s", code, stderr)
	}
	code, stdout, stderr := run(New("1.2.3"), "leak-check", "hash", "--dsn", reader.FormatDSN(), "--key-file", key, "--out", filepath.Join(dir, "hashes.json"))
	if code != ExitOK || !strings.Contains(stderr, "prodmask: warning: "+warning+"\n") {
		t.Errorf("leak-check hash: status %d\n%s", code, stderr)
	}
	for _, want := range []string{"\n  customers.email  ", "\n  members  the scan could not read all of this table: compare will count it as not read\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("leak-check hash doesn't print %q:\n%s", want, stdout)
		}
	}
}
