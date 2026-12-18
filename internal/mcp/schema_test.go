package mcp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/preset"
	"github.com/ProdMask/ProdMask/pkg/scan"
)

// loadRows answers introspect.Load's four reads, known by their own column
// lists, with a table and a view. It reports false for any other statement,
// other reads of information_schema's TABLES and COLUMNS included.
func loadRows(q string) (driver.Rows, bool) {
	switch {
	case strings.Contains(q, "IFNULL(TABLE_COMMENT, '')"):
		return &fakeRows{cols: []string{"TABLE_NAME", "TABLE_TYPE", "ENGINE", "TABLE_ROWS", "DATA_LENGTH", "TABLE_COMMENT"},
			rows: [][]driver.Value{
				{[]byte("notes"), []byte("BASE TABLE"), []byte("InnoDB"), int64(2), int64(16384), []byte("")},
				{[]byte("recent_notes"), []byte("VIEW"), []byte(""), int64(0), int64(0), []byte("")},
			}}, true
	case strings.Contains(q, "IFNULL(COLUMN_COMMENT, '')"):
		return &fakeRows{cols: []string{"TABLE_NAME", "COLUMN_NAME", "ORDINAL_POSITION", "DATA_TYPE", "COLUMN_TYPE",
			"IS_NULLABLE", "CHARACTER_MAXIMUM_LENGTH", "CHARACTER_OCTET_LENGTH", "CHARACTER_SET_NAME", "COLLATION_NAME",
			"COLUMN_KEY", "EXTRA", "COLUMN_COMMENT"},
			rows: [][]driver.Value{
				{[]byte("notes"), []byte("id"), int64(1), []byte("int"), []byte("int"), []byte("NO"), nil, nil,
					[]byte(""), []byte(""), []byte("PRI"), []byte("auto_increment"), []byte("")},
				{[]byte("notes"), []byte("body"), int64(2), []byte("text"), []byte("text"), []byte("YES"), int64(65535),
					int64(65535), []byte("utf8mb4"), []byte("utf8mb4_general_ci"), []byte(""), []byte(""), []byte("")},
				{[]byte("recent_notes"), []byte("body"), int64(1), []byte("text"), []byte("text"), []byte("YES"),
					int64(65535), int64(65535), []byte("utf8mb4"), []byte("utf8mb4_general_ci"), []byte(""), []byte(""),
					[]byte("")},
			}}, true
	case strings.Contains(q, "information_schema.STATISTICS "):
		return &fakeRows{cols: []string{"TABLE_NAME", "INDEX_NAME", "NON_UNIQUE", "SEQ_IN_INDEX", "COLUMN_NAME", "SUB_PART",
			"INDEX_TYPE"}}, true
	case strings.Contains(q, "information_schema.KEY_COLUMN_USAGE"):
		return &fakeRows{cols: []string{"TABLE_NAME", "CONSTRAINT_NAME", "COLUMN_NAME", "REFERENCED_TABLE_SCHEMA",
			"REFERENCED_TABLE_NAME", "REFERENCED_COLUMN_NAME"}}, true
	}
	return nil, false
}

// schemaConn returns a server and a connection whose tools' session is a
// fake that answers through answer. The connection already holds a schema,
// presets, stored functions, databases and a verdict, read before.
func schemaConn(t *testing.T, answer func(ctx context.Context, q string) (driver.Rows, error)) (*Server, *connection) {
	t.Helper()
	db := sql.OpenDB(&fakeServer{agent: answer})
	t.Cleanup(func() { db.Close() })
	return NewServer(Options{Timeout: time.Second}), &connection{
		tools:     &dbconn.Session{DB: db, Server: model.ServerInfo{Flavor: "mysql"}},
		database:  "shop",
		schema:    &model.Schema{Database: "shop", Tables: []*model.Table{{Name: "orders", Type: "BASE TABLE"}}},
		presets:   &preset.Result{Prefixes: []string{"shop_"}},
		functions: []string{"order_total"},
		databases: []string{"shop"},
		verdicts:  map[string]scan.TableVerdict{"orders": {}},
	}
}

// unchanged checks that the connection's earlier reads are as they were.
func unchanged(t *testing.T, c *connection, schema *model.Schema, presets *preset.Result) {
	t.Helper()
	if c.schema != schema {
		t.Error("the schema was replaced")
	}
	if c.presets != presets {
		t.Error("the presets were replaced")
	}
	if !slices.Equal(c.functions, []string{"order_total"}) {
		t.Errorf("the stored functions are now %q", c.functions)
	}
	if !slices.Equal(c.databases, []string{"shop"}) {
		t.Errorf("the databases are now %q", c.databases)
	}
	if _, ok := c.verdicts["orders"]; !ok {
		t.Error("the verdicts were dropped")
	}
}

// TestReadSchemaCancelled: a call cancelled once Load's reads are done
// leaves the schema and the presets read before, since preset.Detect
// returns no error and would give empty presets.
func TestReadSchemaCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cut := false
	s, c := schemaConn(t, func(qctx context.Context, q string) (driver.Rows, error) {
		if rows, ok := loadRows(q); ok {
			return rows, nil
		}
		cut = true
		cancel()
		return nil, qctx.Err()
	})
	schema, presets := c.schema, c.presets
	err := s.readSchema(ctx, c)
	if !cut {
		t.Fatalf("the call wasn't cut short after Load's reads: %v", err)
	}
	var refused refusalError
	if !errors.As(err, &refused) || string(refused) != "prodmask couldn't read the database's tables (cancelled); try again" {
		t.Errorf("a read cut short: %v", err)
	}
	unchanged(t, c, schema, presets)
}

// TestReadSchemaLoadFails: a failed Load gives its words and changes
// nothing, and nothing is read after it.
func TestReadSchemaLoadFails(t *testing.T) {
	var sent []string
	s, c := schemaConn(t, func(_ context.Context, q string) (driver.Rows, error) {
		sent = append(sent, q)
		if strings.Contains(q, "IFNULL(COLUMN_COMMENT, '')") {
			return nil, &mysql.MySQLError{Number: 1030, Message: "Got error 28 from storage engine"}
		}
		if rows, ok := loadRows(q); ok {
			return rows, nil
		}
		return &fakeRows{cols: []string{"name"}}, nil
	})
	schema, presets := c.schema, c.presets
	err := s.readSchema(context.Background(), c)
	var refused refusalError
	if !errors.As(err, &refused) || string(refused) != "prodmask couldn't read the database's tables (MySQL error 1030); try again" {
		t.Errorf("a failed Load: %v", err)
	}
	if len(sent) != 2 {
		t.Errorf("statements sent: %q", sent)
	}
	unchanged(t, c, schema, presets)
}

// TestReadSchema: a whole read sets the schema, the presets, the stored
// functions and the databases, and drops the verdicts read on the old
// schema.
func TestReadSchema(t *testing.T) {
	s, c := schemaConn(t, func(_ context.Context, q string) (driver.Rows, error) {
		if rows, ok := loadRows(q); ok {
			return rows, nil
		}
		switch {
		case strings.Contains(q, "information_schema.ROUTINES "):
			return &fakeRows{cols: []string{"ROUTINE_NAME"}, rows: [][]driver.Value{{[]byte("note_count")}}}, nil
		case q == schemataQuery:
			return &fakeRows{cols: []string{"SCHEMA_NAME"}, rows: [][]driver.Value{{[]byte("shop")}, {[]byte("archive")}}}, nil
		}
		return nil, errors.New("fake: an unexpected statement")
	})
	schema, presets := c.schema, c.presets
	if err := s.readSchema(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.schema == schema || c.schema.Table("notes") == nil || len(c.schema.Table("notes").Columns) != 2 ||
		c.schema.Table("recent_notes") == nil || c.schema.Table("orders") != nil {
		t.Errorf("the schema read: %+v", c.schema)
	}
	if c.presets == presets || c.presets == nil {
		t.Errorf("the presets: %+v", c.presets)
	}
	if !slices.Equal(c.functions, []string{"note_count"}) || !slices.Equal(c.databases, []string{"shop", "archive"}) {
		t.Errorf("the stored functions %q and the databases %q", c.functions, c.databases)
	}
	if c.verdicts != nil {
		t.Errorf("the verdicts weren't dropped: %v", c.verdicts)
	}
}
