package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// hooked is a Querier that calls before with each statement, then sends it.
type hooked struct {
	Querier
	before func(query string)
}

func (h hooked) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	h.before(query)
	return h.Querier.QueryContext(ctx, query, args...)
}

// TestLoadStopped has the server's time limit stop Load's read, as it can on
// a server that has only just started, and checks that Load reads again.
func TestLoadStopped(t *testing.T) {
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	const database = "prodmask_fixture_introspect_stopped"
	letGo := testdb.Hold(t, database)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg.DBName = database
	sess, err := dbconn.Open(ctx, cfg, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	var again []int
	_, err = LoadWith(ctx, sess.DB, database, Retry{Reads: 2, Again: func(read int) { again = append(again, read) }})
	var limit *TimeLimitError
	if !errors.As(err, &limit) || limit.Reads != 2 || !slices.Equal(again, []int{2}) {
		t.Errorf("every read stopped: got %v, and Again was told %v", err, again)
	}

	reads := 0
	s, err := Load(ctx, hooked{sess.DB, func(query string) {
		if strings.Contains(query, "information_schema.TABLES") {
			if reads++; reads == 2 {
				letGo()
			}
		}
	}}, database)
	if err != nil {
		t.Fatalf("only the first read stopped: %v", err)
	}
	for _, name := range []string{"hold_a2", "hold_b2"} {
		if tab := s.Table(name); tab == nil || tab.Column("id") == nil {
			t.Errorf("%s isn't listed with its column", name)
		}
	}
	if len(s.Tables) != 2 {
		t.Errorf("%d tables listed, want 2", len(s.Tables))
	}
}

// TestLoadRenamed renames a table while Load reads, once it has listed the
// tables. Load reads once more, and finds the table's new name.
func TestLoadRenamed(t *testing.T) {
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	cfg.DBName = ""
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	exec := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	const database = "prodmask_fixture_introspect_renamed"
	exec("DROP DATABASE IF EXISTS " + database)
	exec("CREATE DATABASE " + database)
	defer db.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+database)
	exec("CREATE TABLE " + database + ".people_0 (id INT NOT NULL)")

	renames, name := 0, "people_0"
	rename := func() {
		t.Helper()
		renames++
		old := name
		name = fmt.Sprintf("people_%d", renames)
		exec("RENAME TABLE " + database + "." + old + " TO " + database + "." + name)
	}
	// load calls before with each of Load's statements and the read it's in.
	load := func(ctx context.Context, before func(read int, query string)) (s *model.Schema, reads int, err error) {
		s, err = Load(ctx, hooked{db, func(query string) {
			if strings.Contains(query, "information_schema.TABLES") {
				reads++
			}
			before(reads, query)
		}}, database)
		return s, reads, err
	}

	// The table gets a key, then a foreign key, only when that list's turn
	// comes, so one list alone shows each new name.
	for _, c := range []struct{ list, add string }{
		{"COLUMNS", "COLUMN boss INT"},
		{"STATISTICS", "PRIMARY KEY (id)"},
		{"KEY_COLUMN_USAGE", "FOREIGN KEY (boss) REFERENCES people_2 (id)"}, // people_2 is the table itself
	} {
		exec("ALTER TABLE " + database + "." + name + " ADD " + c.add)
		s, reads, err := load(ctx, func(read int, query string) {
			if read == 1 && strings.Contains(query, "information_schema."+c.list) {
				rename()
			}
		})
		if err != nil {
			t.Fatalf("renamed before the first read of %s: %v", c.list, err)
		}
		if tab := s.Table(name); reads != 2 || len(s.Tables) != 1 || tab == nil || len(tab.Columns) != 2 {
			t.Errorf("renamed before the first read of %s: %d reads, %d tables listed, and %s is %+v", c.list, reads, len(s.Tables), name, tab)
		}
	}

	// Renamed in every read, the table can't be listed right. Load doesn't
	// go on trying.
	if _, reads, err := load(ctx, func(_ int, query string) {
		if strings.Contains(query, "information_schema.COLUMNS") {
			rename()
		}
	}); err != nil || reads != 2 {
		t.Errorf("renamed in every read: %d reads, %v", reads, err)
	}

	// When the second read fails, so does Load.
	stopped, stop := context.WithCancel(ctx)
	defer stop()
	if s, reads, err := load(stopped, func(read int, query string) {
		switch {
		case read == 2:
			stop()
		case strings.Contains(query, "information_schema.COLUMNS"):
			rename()
		}
	}); s != nil || reads != 2 || !errors.Is(err, context.Canceled) {
		t.Errorf("stopped in the second read: %d reads, %+v, %v", reads, s, err)
	}
}
