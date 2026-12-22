package testdb

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Hold makes a database for one test, runs the test's statements in it, and
// makes the server wait whenever it lists the database's tables. It returns
// once that's so.
//
// A RENAME TABLE does it, of hold_a to hold_a2 and hold_b to hold_b2. It locks
// hold_a and waits for a transaction that has read hold_b. A prodmask session
// then waits for hold_a until its time limit stops it, if that's under the 5
// seconds of its lock_wait_timeout.
//
// letGo ends the transaction, and returns once the tables have their new
// names. Calling it again does nothing. When the test ends, Hold lets go and
// drops the database, so the test mustn't drop it, and no other test may use
// its name.
func Hold(t testing.TB, database string, statements ...string) (letGo func()) {
	t.Helper()
	cfg, err := mysql.ParseDSN(DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	// With these limits, a mistake fails the test instead of hanging it.
	cfg.DBName, cfg.Params = "", map[string]string{"lock_wait_timeout": "60"}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	db := sql.OpenDB(connector)
	t.Cleanup(func() {
		db.Close()
		cancel()
	})
	open := func() *sql.Conn {
		t.Helper()
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	exec := func(c *sql.Conn, queries ...string) {
		t.Helper()
		for _, q := range queries {
			if _, err := c.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}

	reader, renamer := open(), open()
	sent, renamed := false, make(chan error, 1)
	var once sync.Once
	letGo = func() {
		once.Do(func() {
			if _, err := reader.ExecContext(ctx, "ROLLBACK"); err != nil {
				t.Errorf("ROLLBACK: %v", err)
			}
			if !sent {
				return
			}
			if err := <-renamed; err != nil {
				t.Errorf("RENAME TABLE: %v", err)
			}
		})
	}
	t.Cleanup(func() {
		letGo()
		if _, err := db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+database); err != nil {
			t.Errorf("DROP DATABASE: %v", err)
		}
	})

	exec(reader, "DROP DATABASE IF EXISTS "+database, "CREATE DATABASE "+database+" CHARACTER SET utf8mb4", "USE "+database,
		"CREATE TABLE hold_a (id INT NOT NULL PRIMARY KEY)", "CREATE TABLE hold_b (id INT NOT NULL PRIMARY KEY)")
	exec(reader, statements...)
	exec(reader, "START TRANSACTION", "SELECT id FROM hold_b")

	exec(renamer, "USE "+database)
	var id int64
	if err := renamer.QueryRowContext(ctx, "SELECT CONNECTION_ID()").Scan(&id); err != nil {
		t.Fatal(err)
	}
	sent = true
	go func() {
		_, err := renamer.ExecContext(ctx, "RENAME TABLE hold_a TO hold_a2, hold_b TO hold_b2")
		renamed <- err
	}()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		var state sql.NullString
		if err := db.QueryRowContext(ctx, "SELECT STATE FROM information_schema.PROCESSLIST WHERE ID = ?", id).Scan(&state); err != nil {
			t.Fatalf("read RENAME TABLE's state: %v", err)
		}
		if state.String == "Waiting for table metadata lock" {
			return letGo
		}
		if time.Since(start) > 30*time.Second {
			t.Fatalf("RENAME TABLE isn't waiting: its state is %q", state.String)
		}
	}
}
