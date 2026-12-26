package cli

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/leak"
)

// makeLogin makes a login with these rights, each a GRANT without its TO, and
// returns its DSN for the database of dsn. The login goes when the test ends.
func makeLogin(t *testing.T, dsn, user string, grants ...string) string {
	t.Helper()
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 12)
	rand.Read(b)
	password, account := "Pm1-"+hex.EncodeToString(b), "'"+user+"'@'%'"
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), "DROP USER IF EXISTS "+account); err != nil {
			t.Errorf("DROP USER: %v", err)
		}
		db.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	queries := []string{"DROP USER IF EXISTS " + account, "CREATE USER " + account + " IDENTIFIED BY '" + password + "'"}
	for _, g := range grants {
		queries = append(queries, g+" TO "+account)
	}
	for _, q := range queries {
		if _, err := db.ExecContext(ctx, q); err != nil {
			q, _, _ = strings.Cut(q, " IDENTIFIED")
			t.Fatalf("%s: %v", q, err)
		}
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("the DSN doesn't parse")
	}
	cfg.User, cfg.Passwd = user, password
	return cfg.FormatDSN()
}

// TestPartOfADatabase scans a shop with a login that may read a table with
// nothing in it to find, and one that holds people, but not the one that holds
// more people. The server names neither that table nor what's in it. So the
// report says that it can lack some, and a gate fails, here and in a leak-check
// against such a login's hash file, until --fail-except accepts it.
func TestPartOfADatabase(t *testing.T) {
	const database = "prodmask_cli_fixture_part"
	dsn := makeDatabase(t, database, append(people(),
		"CREATE TABLE members LIKE customers", "INSERT INTO members SELECT * FROM customers", "CREATE TABLE stock (id INT PRIMARY KEY, amount INT NOT NULL)")...)
	t.Setenv(keyEnv, "")
	const (
		except = "the rest of the database"
		warns  = "the login isn't allowed to read the whole database (MySQL error 1142), and the server doesn't name what it leaves out, so this report can lack " +
			"tables and columns. To show them all, grant the login SELECT and SHOW VIEW on `" + database + "`.*"
		fails = "prodmask: the login isn't allowed to read the whole database, so the check at --fail-on high can be incomplete and the gate fails: see the report. " +
			"For a login limited on purpose, add --fail-except \"the rest of the database\".\n"
		accepts = "prodmask: the login isn't allowed to read the whole database, so the check at --fail-on high covers only what it may read: see the report.\n"
		found   = "prodmask: found high-severity items (--fail-on high)\n"
	)
	onStock := makeLogin(t, dsn, "pm_part_stock", "GRANT SELECT ON "+database+".stock")
	named := makeLogin(t, dsn, "pm_part_named", "GRANT SELECT ON "+database+".stock", "GRANT SELECT ON "+database+".customers")
	whole := makeLogin(t, dsn, "pm_part_whole", "GRANT SELECT ON "+database+".*")
	for _, c := range []struct {
		name, dsn string
		flags     []string
		code      int
		said      string
		warned    bool
	}{
		{"no gate", onStock, nil, ExitOK, "", true},
		{"a gate", onStock, []string{"--fail-on", "high"}, ExitError, fails, true},
		{"a gate, without presets", onStock, []string{"--fail-on", "high", "--preset", "none"}, ExitError, fails, true},
		{"accepted", onStock, []string{"--fail-on", "high", "--fail-except", except}, ExitOK, accepts, true},
		{"a finding comes first", named, []string{"--fail-on", "high"}, ExitFindings, found, true},
		{"and isn't accepted", named, []string{"--fail-on", "high", "--fail-except", except}, ExitFindings, found, true},
		{"the whole database", whole, []string{"--fail-on", "critical"}, ExitOK, "", false},
	} {
		code, stdout, stderr := run(New("1.2.3"), append([]string{"scan", "--dsn", c.dsn}, c.flags...)...)
		_, said, _ := strings.Cut(stderr, "(read-only)...\n")
		if code != c.code || said != c.said {
			t.Errorf("%s: status %d, want %d, and it says\n%swant\n%s", c.name, code, c.code, said, c.said)
		}
		if got := strings.Contains(strings.Join(strings.Fields(stdout), " "), warns); got != c.warned {
			t.Errorf("%s: warned %v, want %v:\n%s", c.name, got, c.warned, stdout)
		}
	}

	dir := t.TempDir()
	key := filepath.Join(dir, "leak.key")
	if code, _, stderr := run(New("1.2.3"), "leak-check", "key", "--out", key); code != ExitOK {
		t.Fatalf("leak-check key: status %d\n%s", code, stderr)
	}
	// A login that sees no personal data gets no file, whatever else it can't see.
	code, _, stderr := run(New("1.2.3"), "leak-check", "hash", "--dsn", onStock, "--key-file", key, "--out", filepath.Join(dir, "stock.json"))
	if code != ExitError || !strings.Contains(stderr, leak.ErrNothingToHash.Error()) {
		t.Errorf("hash with nothing to hash: status %d\n%s", code, stderr)
	}
	clean := makeDatabase(t, database+"_clean", "CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(191), phone VARCHAR(40), name VARCHAR(80))")
	for _, c := range []struct {
		name, dsn string
		left      bool
		flags     []string
		code      int
	}{
		{"named", named, true, nil, ExitError},
		{"named, accepted", named, true, []string{"--fail-except", except}, ExitOK},
		{"whole", whole, false, nil, ExitError}, // members isn't in the copy
	} {
		hashes := filepath.Join(dir, c.name+".json")
		code, stdout, stderr := run(New("1.2.3"), "leak-check", "hash", "--dsn", c.dsn, "--key-file", key, "--out", hashes)
		if code != ExitOK || strings.Contains(stdout, "\n  "+except+"  the login isn't allowed to read the whole database: compare will count it as not read\n") != c.left {
			t.Errorf("hash as %s: status %d, want its line %v\n%s%s", c.name, code, c.left, stdout, stderr)
		}
		code, stdout, stderr = run(New("1.2.3"), append([]string{"leak-check", "compare", "--dsn", clean, "--key-file", key, "--hashes", hashes, "--fail-on", "high"}, c.flags...)...)
		if code != c.code {
			t.Errorf("compare as %s: status %d, want %d\n%s%s", c.name, code, c.code, stdout, stderr)
		}
	}
}
