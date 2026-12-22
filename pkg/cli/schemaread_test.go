package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
	"github.com/ProdMask/ProdMask/pkg/introspect"
)

// schemaNote is the note before a read of the tables and columns, and
// schemaWords is the error after the last, at a limit.
func schemaNote(limit string, read int) string {
	return fmt.Sprintf("The server took longer than --timeout (%s) to list the tables and columns, as one that has only just started can. "+
		"Reading them again (%d of 6).\n", limit, read)
}

func schemaWords(limit, longer string) string {
	return "the server took longer than --timeout (" + limit + ") to list the tables and columns, 6 times in a row. " +
		"If it has only just started or is busy, run this again. If a table is being changed, wait until that's done. " +
		"If the database has thousands of tables, allow more time, such as --timeout " + longer + "."
}

// TestSchemaReadWords checks the note and the error at several limits, and
// that no other error's words change.
func TestSchemaReadWords(t *testing.T) {
	stopped := fmt.Errorf("scan: %w", &introspect.TimeLimitError{Reads: 6, Err: errors.New("the server's words")})
	for _, c := range []struct {
		timeout       time.Duration
		limit, longer string
	}{
		{10 * time.Second, "10s", "60s"},
		{1500 * time.Millisecond, "1.5s", "60s"},
		{60 * time.Second, "60s", "120s"},
		{90 * time.Second, "90s", "180s"},
	} {
		var stderr bytes.Buffer
		r := schemaRetry(&stderr, c.timeout)
		r.Again(2)
		r.Again(6)
		if got, want := stderr.String(), schemaNote(c.limit, 2)+schemaNote(c.limit, 6); r.Reads != 6 || got != want {
			t.Errorf("at %s: %d reads, and the notes are\n%swant\n%s", c.limit, r.Reads, got, want)
		}
		if got, want := schemaError(stopped, c.timeout).Error(), schemaWords(c.limit, c.longer); got != want {
			t.Errorf("at %s: got\n%s\nwant\n%s", c.limit, got, want)
		}
		if other := errors.New("list tables: lost the connection"); schemaError(other, c.timeout) != other {
			t.Error("another error was changed")
		}
	}
}

// noteWriter is a command's standard error. It calls noted at each note that
// the tables and columns are being read again.
type noteWriter struct {
	bytes.Buffer
	noted func()
}

func (w *noteWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Reading them again") {
		w.noted()
	}
	return w.Buffer.Write(p)
}

// people is a table of customers who don't exist.
func people() []string {
	var rows []string
	for i := 1; i <= 200; i++ {
		rows = append(rows, fmt.Sprintf("(%d, 'customer.%d@mailbox.prodmask-fixture.dev', '+30 69 %d')", i, i, 10000000+i))
	}
	return []string{
		"CREATE TABLE customers (id INT NOT NULL PRIMARY KEY, email VARCHAR(190), phone VARCHAR(32))",
		"INSERT INTO customers VALUES " + strings.Join(rows, ", "),
	}
}

// TestReadsAgain runs scan, leak-check hash and leak-check compare on a
// server whose time limit stops the list of tables, as it can when the
// server has only just started. Stopped once, the command says so and
// passes. Stopped every time, it says what to do.
func TestReadsAgain(t *testing.T) {
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	t.Setenv("PRODMASK_PASSWORD", "")
	t.Setenv(keyEnv, "")
	dsn := func(database string) string {
		c := cfg.Clone()
		c.DBName = database
		return c.FormatDSN()
	}
	dir := t.TempDir()
	key, hashes := filepath.Join(dir, "leak.key"), filepath.Join(dir, "hashes.json")
	if code, _, stderr := run(New("1.2.3"), "leak-check", "key", "--out", key); code != ExitOK {
		t.Fatalf("leak-check key: status %d\n%s", code, stderr)
	}
	// compare needs a file that hash wrote, so this database isn't held.
	const production = "prodmask_cli_fixture_again_production"
	letGo := testdb.Hold(t, production, people()...)
	letGo()
	if code, _, stderr := run(New("1.2.3"), "leak-check", "hash", "--dsn", dsn(production), "--key-file", key, "--out", hashes); code != ExitOK {
		t.Fatalf("leak-check hash: status %d\n%s", code, stderr)
	}

	for _, c := range []struct {
		name, database string
		args           func(dir string) []string
		files          string // the files a run that passes writes
	}{
		{"scan", "prodmask_cli_fixture_again_scan", func(dir string) []string {
			return []string{"scan", "--format", "json", "--out", filepath.Join(dir, "report.json"), "--config-out", filepath.Join(dir, "prodmask.yml")}
		}, "prodmask.yml report.json"},
		{"hash", "prodmask_cli_fixture_again_hash", func(dir string) []string {
			return []string{"leak-check", "hash", "--key-file", key, "--out", filepath.Join(dir, "hashes.json")}
		}, "hashes.json"},
		{"compare", "prodmask_cli_fixture_again_compare", func(dir string) []string {
			return []string{"leak-check", "compare", "--key-file", key, "--hashes", hashes, "--format", "json", "--out", filepath.Join(dir, "report.json")}
		}, "report.json"},
	} {
		// try runs the command, calling noted at each note.
		try := func(t *testing.T, noted func()) (code int, stderr, files string) {
			dir := t.TempDir()
			var out bytes.Buffer
			errOut := &noteWriter{noted: noted}
			code = New("1.2.3").Run(context.Background(), append(c.args(dir), "--dsn", dsn(c.database), "--timeout", "1s"), &out, errOut)
			written, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range written {
				names = append(names, e.Name())
			}
			return code, errOut.String(), strings.Join(names, " ")
		}
		t.Run(c.name+" stopped once", func(t *testing.T) {
			code, stderr, files := try(t, testdb.Hold(t, c.database, people()...))
			if code != ExitOK || files != c.files {
				t.Errorf("status %d, and wrote %q, want %q", code, files, c.files)
			}
			if !strings.Contains(stderr, schemaNote("1s", 2)) || strings.Contains(stderr, "in a row") {
				t.Errorf("standard error:\n%s", stderr)
			}
		})
		t.Run(c.name+" stopped every time", func(t *testing.T) {
			testdb.Hold(t, c.database, people()...)
			code, stderr, files := try(t, func() {})
			if code != ExitError || files != "" {
				t.Errorf("status %d, and wrote %q", code, files)
			}
			_, said, _ := strings.Cut(stderr, "(read-only)...\n")
			var want strings.Builder
			for read := 2; read <= 6; read++ {
				want.WriteString(schemaNote("1s", read))
			}
			want.WriteString("prodmask: " + schemaWords("1s", "60s") + "\n")
			if said != want.String() {
				t.Errorf("standard error:\n%s\nwant\n%s", stderr, want.String())
			}
		})
	}
}
