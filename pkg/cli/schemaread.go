package cli

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProdMask/ProdMask/pkg/introspect"
)

// schemaReads is how many times scan and leak-check try to read the tables
// and columns. At scan's default --timeout, that's a minute.
const schemaReads = 6

// schemaRetry has a command read the tables and columns again when the
// server's time limit stops that, with a note on stderr each time. The limit
// is written in seconds, as the flag takes it: a Duration's own text for a
// minute is 1m0s.
func schemaRetry(stderr io.Writer, timeout time.Duration) introspect.Retry {
	return introspect.Retry{Reads: schemaReads, Again: func(read int) {
		fmt.Fprintf(stderr, "The server took longer than --timeout (%gs) to list the tables and columns, as one that has only just started can. "+
			"Reading them again (%d of %d).\n", timeout.Seconds(), read, schemaReads)
	}}
}

// schemaError gives a command's error words of its own when the server's
// time limit stopped every read of the tables and columns: what may be
// wrong, and what to do. Any other error stays as it is.
func schemaError(err error, timeout time.Duration) error {
	var limit *introspect.TimeLimitError
	if !errors.As(err, &limit) {
		return err
	}
	return fmt.Errorf("the server took longer than --timeout (%gs) to list the tables and columns, %d times in a row. "+
		"If it has only just started or is busy, run this again. If a table is being changed, wait until that's done. "+
		"If the database has thousands of tables, allow more time, such as --timeout %gs.",
		timeout.Seconds(), limit.Reads, max(time.Minute, 2*timeout).Seconds())
}
