package introspect

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// failed is the error Load gives for a statement the server ended.
func failed(number uint16) error {
	return fmt.Errorf("list tables: %w", &mysql.MySQLError{Number: number, Message: "the server's words"})
}

// TestRetryRead checks that only the server's own time limit makes the schema
// be read again, and how many times.
func TestRetryRead(t *testing.T) {
	stopped := failed(1969)
	for _, c := range []struct {
		name string
		most int     // Retry's Reads
		ends []error // how each read ends, in turn: nil is one that passes
	}{
		{"passes at once", 0, []error{nil}},
		{"stopped once", 0, []error{stopped, nil}},
		{"stopped twice, on either server", 0, []error{stopped, failed(3024), nil}},
		{"stopped every time", 0, []error{stopped, stopped, stopped}},
		{"one read at most", 1, []error{stopped}},
		{"six at most, and the last passes", 6, []error{stopped, stopped, stopped, stopped, stopped, nil}},
		{"six at most, all stopped", 6, []error{stopped, stopped, stopped, stopped, stopped, stopped}},
		{"a killed statement", 0, []error{failed(1317)}},
		{"a lost connection", 0, []error{driver.ErrBadConn}},
		{"the caller's deadline", 0, []error{context.DeadlineExceeded}},
		{"another error after a stop", 0, []error{stopped, failed(1142)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			reads := 0
			var again []int
			r := Retry{Reads: c.most, Again: func(read int) { again = append(again, read) }}
			s, err := r.read(context.Background(), func() (*model.Schema, error) {
				if reads++; reads > len(c.ends) {
					t.Fatalf("read %d", reads)
				}
				if end := c.ends[reads-1]; end != nil {
					return nil, end
				}
				return &model.Schema{Database: fmt.Sprint("read ", reads)}, nil
			})
			if reads != len(c.ends) {
				t.Errorf("%d reads, want %d", reads, len(c.ends))
			}
			var want []int
			for n := 2; n <= len(c.ends); n++ {
				want = append(want, n)
			}
			if !slices.Equal(again, want) {
				t.Errorf("Again was told %v, want %v", again, want)
			}
			last := c.ends[len(c.ends)-1]
			var limit *TimeLimitError
			switch {
			case last == nil:
				if err != nil || s == nil || s.Database != fmt.Sprint("read ", reads) {
					t.Errorf("got %+v, %v, want the last read's schema", s, err)
				}
			case !dbconn.IsServerTimeLimit(last):
				if err != last || s != nil {
					t.Errorf("got %+v, %v, want the error as it is", s, err)
				}
			case !errors.As(err, &limit) || s != nil:
				t.Errorf("got %+v, %v, want a TimeLimitError", s, err)
			default:
				if limit.Reads != len(c.ends) || !errors.Is(err, last) {
					t.Errorf("the TimeLimitError has %d reads and unwraps to %v", limit.Reads, limit.Err)
				}
			}
		})
	}
}

// TestRetryReadCancelled checks that a read isn't started again once the
// caller has given up.
func TestRetryReadCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stopped, reads := failed(1969), 0
	_, err := Retry{Again: func(int) { t.Error("Again was called") }}.read(ctx, func() (*model.Schema, error) {
		reads++
		cancel()
		return nil, stopped
	})
	if reads != 1 || err != stopped {
		t.Errorf("%d reads, %v", reads, err)
	}
}

// TestRetryReadQuiet checks that Again can be left out, as Load leaves it.
func TestRetryReadQuiet(t *testing.T) {
	reads := 0
	if _, err := (Retry{}).read(context.Background(), func() (*model.Schema, error) {
		if reads++; reads == 1 {
			return nil, failed(1969)
		}
		return &model.Schema{}, nil
	}); reads != 2 || err != nil {
		t.Errorf("%d reads, %v", reads, err)
	}
}

// TestTimeLimitError checks that the error's text doesn't hold the server's
// message, and that what callers show of it stays the same.
func TestTimeLimitError(t *testing.T) {
	err := error(&TimeLimitError{Reads: 3, Err: failed(1969)})
	if got := err.Error(); got != "list the tables and columns: the server's time limit stopped every read (3)" {
		t.Errorf("got %q", got)
	}
	if strings.Contains(err.Error(), "the server's words") {
		t.Error("the text holds the server's message")
	}
	if got := dbconn.ErrorText(fmt.Errorf("scan: %w", err)); got != "timed out" {
		t.Errorf("ErrorText is %q", got)
	}
}
