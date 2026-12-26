// Package introspect reads table, column, index and foreign key definitions
// from information_schema.
package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// Querier is the part of *sql.DB the package needs.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Load reads the definitions of every table and view in the database. When
// the server's own time limit stops a read, it reads them again, up to 3
// times in all.
func Load(ctx context.Context, q Querier, database string) (*model.Schema, error) {
	return LoadWith(ctx, q, database, Retry{})
}

// LoadWith is Load with the caller's own Retry. A read that finds that a
// table was made or renamed meanwhile is done over, once, and Retry counts
// the two as one.
func LoadWith(ctx context.Context, q Querier, database string, r Retry) (*model.Schema, error) {
	return r.read(ctx, func() (*model.Schema, error) {
		s, changed, err := load(ctx, q, database)
		if err == nil && changed {
			// Once more only: on a server that makes tables all the time,
			// the lists may never agree.
			s, _, err = load(ctx, q, database)
		}
		return s, err
	})
}

// WholeDatabase returns nil when the login may read every table of the
// database, an error that dbconn.IsDenied knows when it may not, and another
// error when the question went unanswered. information_schema leaves out the
// tables and columns a login has no right on, so what Load reads can lack some
// without an error. But when a login asks for a table that isn't there, the
// server says so only if it may read them all, and denies it otherwise,
// wherever its rights come from: a grant, a pattern, a role or a revoke.
// ErrAskedTable means that the table asked for is there, which says nothing.
func WholeDatabase(ctx context.Context, q Querier, database string) error {
	rows, err := q.QueryContext(ctx, "SELECT 1 FROM `"+strings.ReplaceAll(database, "`", "``")+"`.`prodmask_no_such_table` LIMIT 1")
	var my *mysql.MySQLError
	switch {
	case err == nil:
		rows.Close()
		return ErrAskedTable
	case errors.As(err, &my) && (my.Number == 1146 || string(my.SQLState[:]) == noSuchTable):
		return nil
	}
	return err
}

// ErrAskedTable is WholeDatabase's error for a database that has the table it asks
// for.
var ErrAskedTable = errors.New("a table named prodmask_no_such_table is there")

// noSuchTable is the SQL state of a table that isn't there: error 1146, or 1109
// on Vitess.
const noSuchTable = "42S02"

// Retry says how the schema is read again when the server's own time limit
// stops a read. On a server that has only just started, each read gets
// further, since the tables a stopped one opened stay in memory.
type Retry struct {
	// Reads is the most reads in all. 0 means 3.
	Reads int
	// Again is called before each read after the first, with its number. It
	// may be nil.
	Again func(read int)
}

// read calls attempt until the server's time limit doesn't stop it, or has
// stopped it r.Reads times.
func (r Retry) read(ctx context.Context, attempt func() (*model.Schema, error)) (*model.Schema, error) {
	most := r.Reads
	if most == 0 {
		most = 3
	}
	for n := 1; ; n++ {
		s, err := attempt()
		if err == nil || !dbconn.IsServerTimeLimit(err) || ctx.Err() != nil {
			return s, err
		}
		if n >= most {
			return nil, &TimeLimitError{Reads: n, Err: err}
		}
		if r.Again != nil {
			r.Again(n + 1)
		}
	}
}

// TimeLimitError is Load's error when the server's own time limit stopped
// every read. Its text leaves out the server's message.
type TimeLimitError struct {
	Reads int
	Err   error // the last read's
}

func (e *TimeLimitError) Error() string {
	return fmt.Sprintf("list the tables and columns: the server's time limit stopped every read (%d)", e.Reads)
}

func (e *TimeLimitError) Unwrap() error { return e.Err }

// load reads the schema once. changed reports that the columns, indexes or
// foreign keys name a table that the list of tables doesn't, so it was made
// or renamed meanwhile.
func load(ctx context.Context, q Querier, database string) (s *model.Schema, changed bool, err error) {
	s = &model.Schema{Database: database}
	byName := map[string]*model.Table{}
	// listed finds the table that a later list names. It returns nil if the
	// list of tables doesn't have it.
	listed := func(name string) *model.Table {
		t := byName[name]
		if t == nil {
			changed = true
		}
		return t
	}

	rows, err := q.QueryContext(ctx, `SELECT TABLE_NAME, TABLE_TYPE, IFNULL(ENGINE, ''),
		IFNULL(TABLE_ROWS, 0), IFNULL(DATA_LENGTH, 0), IFNULL(TABLE_COMMENT, '')
		FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?`, database)
	if err != nil {
		return nil, false, fmt.Errorf("list tables: %w", err)
	}
	err = each(rows, func() error {
		t := &model.Table{}
		if err := rows.Scan(&t.Name, &t.Type, &t.Engine, &t.RowsEstimate, &t.DataBytes, &t.Comment); err != nil {
			return err
		}
		t.Type = strings.ToUpper(t.Type)
		s.Tables = append(s.Tables, t)
		byName[t.Name] = t
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list tables: %w", err)
	}

	rows, err = q.QueryContext(ctx, `SELECT TABLE_NAME, COLUMN_NAME, ORDINAL_POSITION, DATA_TYPE, COLUMN_TYPE,
		IS_NULLABLE, CHARACTER_MAXIMUM_LENGTH, CHARACTER_OCTET_LENGTH,
		IFNULL(CHARACTER_SET_NAME, ''), IFNULL(COLLATION_NAME, ''), COLUMN_KEY, EXTRA, IFNULL(COLUMN_COMMENT, '')
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ?`, database)
	if err != nil {
		return nil, false, fmt.Errorf("list columns: %w", err)
	}
	err = each(rows, func() error {
		var (
			table, nullable  string
			maxLen, octetLen sql.NullInt64
			c                model.Column
		)
		if err := rows.Scan(&table, &c.Name, &c.Position, &c.DataType, &c.ColumnType,
			&nullable, &maxLen, &octetLen, &c.Charset, &c.Collation, &c.Key, &c.Extra, &c.Comment); err != nil {
			return err
		}
		c.DataType = strings.ToLower(c.DataType)
		c.Nullable = nullable == "YES"
		c.MaxLength = maxLen.Int64
		c.OctetLength = octetLen.Int64
		c.Charset = strings.ToLower(c.Charset)
		c.Collation = strings.ToLower(c.Collation)
		if t := listed(table); t != nil {
			t.Columns = append(t.Columns, &c)
		}
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list columns: %w", err)
	}

	rows, err = q.QueryContext(ctx, `SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, SUB_PART, INDEX_TYPE
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ?
		ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX`, database)
	if err != nil {
		return nil, false, fmt.Errorf("list indexes: %w", err)
	}
	err = each(rows, func() error {
		var (
			table, index string
			nonUnique    int
			seq          int
			column       sql.NullString
			subPart      sql.NullInt64
			indexType    sql.NullString
		)
		if err := rows.Scan(&table, &index, &nonUnique, &seq, &column, &subPart, &indexType); err != nil {
			return err
		}
		t := listed(table)
		if t == nil {
			return nil
		}
		if seq == 1 || len(t.Indexes) == 0 || t.Indexes[len(t.Indexes)-1].Name != index {
			t.Indexes = append(t.Indexes, model.Index{Name: index, Unique: nonUnique == 0, Type: strings.ToUpper(indexType.String)})
		}
		ix := &t.Indexes[len(t.Indexes)-1]
		ix.Columns = append(ix.Columns, column.String) // empty for functional key parts
		ix.SubParts = append(ix.SubParts, int(subPart.Int64))
		if index == "PRIMARY" && column.Valid {
			t.PrimaryKey = append(t.PrimaryKey, column.String)
		}
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list indexes: %w", err)
	}

	rows, err = q.QueryContext(ctx, `SELECT TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME,
		REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
		FROM information_schema.KEY_COLUMN_USAGE
		WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL
		ORDER BY TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION`, database)
	if err != nil {
		return nil, false, fmt.Errorf("list foreign keys: %w", err)
	}
	err = each(rows, func() error {
		var table, name, column, refSchema, refTable, refColumn string
		if err := rows.Scan(&table, &name, &column, &refSchema, &refTable, &refColumn); err != nil {
			return err
		}
		t := listed(table)
		if t == nil {
			return nil
		}
		if n := len(t.ForeignKeys); n == 0 || t.ForeignKeys[n-1].Name != name {
			t.ForeignKeys = append(t.ForeignKeys, model.ForeignKey{Name: name, RefSchema: refSchema, RefTable: refTable})
		}
		fk := &t.ForeignKeys[len(t.ForeignKeys)-1]
		fk.Columns = append(fk.Columns, column)
		fk.RefColumns = append(fk.RefColumns, refColumn)
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list foreign keys: %w", err)
	}

	sort.Slice(s.Tables, func(i, j int) bool { return s.Tables[i].Name < s.Tables[j].Name })
	for _, t := range s.Tables {
		sort.Slice(t.Columns, func(i, j int) bool { return t.Columns[i].Position < t.Columns[j].Position })
	}
	return s, changed, nil
}

func each(rows *sql.Rows, fn func() error) error {
	defer rows.Close()
	for rows.Next() {
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}
