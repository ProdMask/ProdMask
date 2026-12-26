package dbconn

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"

	"github.com/go-sql-driver/mysql"
)

// Server error numbers for statements stopped by a time limit or killed.
const (
	errQueryInterrupted  = 1317 // ER_QUERY_INTERRUPTED
	errMariaDBStatement  = 1969 // ER_STATEMENT_TIMEOUT (max_statement_time)
	errMySQLExecution    = 3024 // ER_QUERY_TIMEOUT (max_execution_time)
	errMySQLExecutionOld = 1907 // ER_QUERY_TIMEOUT before MySQL 5.7.8
)

// Server error numbers for a read that the login has no right to.
const (
	errDatabaseDenied = 1044 // ER_DBACCESS_DENIED_ERROR
	errTableDenied    = 1142 // ER_TABLEACCESS_DENIED_ERROR
)

// ErrorText describes a failed statement without quoting the server's
// message, which can repeat bound arguments or bytes from a row. Reports and
// warnings use it for every statement that reads keys or values. A
// statement the read-only rules stopped gets their own words, so a warning
// shows it as the fault it is.
func ErrorText(err error) string {
	var my *mysql.MySQLError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrStatementRefused):
		return ErrStatementRefused.Error()
	case IsTimeout(err):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &my):
		return fmt.Sprintf("MySQL error %d", my.Number)
	case errors.Is(err, mysql.ErrInvalidConn), errors.Is(err, driver.ErrBadConn):
		return "lost the connection"
	}
	return "query failed"
}

// IsDenied reports whether the server refused to read a table because the login
// has no right to it.
func IsDenied(err error) bool {
	var my *mysql.MySQLError
	return errors.As(err, &my) && (my.Number == errDatabaseDenied || my.Number == errTableDenied)
}

// IsTimeout reports whether a statement was stopped by the client or server
// time limit.
func IsTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || IsServerTimeLimit(err) {
		return true
	}
	var my *mysql.MySQLError
	return errors.As(err, &my) && my.Number == errQueryInterrupted
}

// IsServerTimeLimit reports whether the server's own time limit stopped a
// statement: MariaDB's max_statement_time or MySQL's max_execution_time. A
// statement someone killed (1317) isn't one.
func IsServerTimeLimit(err error) bool {
	var my *mysql.MySQLError
	if errors.As(err, &my) {
		switch my.Number {
		case errMariaDBStatement, errMySQLExecution, errMySQLExecutionOld:
			return true
		}
	}
	return false
}
