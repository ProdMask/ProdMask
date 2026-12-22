package dbconn

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestIsServerTimeLimit checks which errors mean that the server's own time
// limit stopped a statement. IsTimeout counts those and more: a killed
// statement, and the client's own deadline.
func TestIsServerTimeLimit(t *testing.T) {
	server := func(number uint16) error { return &mysql.MySQLError{Number: number, Message: "the server's words"} }
	for _, c := range []struct {
		name            string
		err             error
		limit, timedOut bool
	}{
		{"MariaDB's max_statement_time", server(1969), true, true},
		{"MySQL's max_execution_time", server(3024), true, true},
		{"MySQL's max_execution_time before 5.7.8", server(1907), true, true},
		{"a killed statement", server(1317), false, true},
		{"a lock wait that ran out", server(1205), false, false},
		{"a missing table", server(1146), false, false},
		{"the client's deadline", context.DeadlineExceeded, false, true},
		{"a cancel", context.Canceled, false, false},
		{"another error with the number in its text", errors.New("Error 1969"), false, false},
	} {
		for _, err := range []error{c.err, fmt.Errorf("list tables: %w", c.err), fmt.Errorf("scan: %w", fmt.Errorf("list tables: %w", c.err))} {
			if got := IsServerTimeLimit(err); got != c.limit {
				t.Errorf("%s (%v): IsServerTimeLimit is %v", c.name, err, got)
			}
			if got := IsTimeout(err); got != c.timedOut {
				t.Errorf("%s (%v): IsTimeout is %v", c.name, err, got)
			}
		}
	}
	if IsServerTimeLimit(nil) || IsTimeout(nil) {
		t.Error("no error counts as a time limit")
	}
}
