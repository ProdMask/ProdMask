package dbconn

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"maps"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// TestCutsReads checks which values of sql_select_limit cut a read, and what
// an error in place of the value means: a server that doesn't know the
// variable, in whatever words, has no limit, and nor has one whose number the
// driver can't read, while a stopped statement or a lost connection says
// nothing about one, so its error comes back.
func TestCutsReads(t *testing.T) {
	value := func(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
	for _, c := range []struct {
		name  string
		limit sql.NullString
		want  bool
	}{
		{"5", value("5"), true},
		{"one under noRowLimit", value("9223372036854775806"), true},
		{"0", value("0"), false},
		{"noRowLimit", value(noRowLimit), false},
		{"the default", value("18446744073709551615"), false},
		{"text", value("DEFAULT"), false},
		{"NULL", sql.NullString{}, false},
	} {
		if got := cutsReads(c.limit); got != c.want {
			t.Errorf("%s: cutsReads is %v", c.name, got)
		}
	}

	ctx := context.Background()
	server := func(number uint16) error { return &mysql.MySQLError{Number: number, Message: "the server's words"} }
	for _, c := range []struct {
		name      string
		err, want error
	}{
		{"an unknown variable", server(1193), nil},
		{"an unknown error", server(1105), nil},
		{"the default in a signed column", &strconv.NumError{Func: "ParseInt", Num: "18446744073709551615", Err: strconv.ErrRange}, nil},
		{"a killed statement", server(1317), server(1317)},
		{"a killed connection", server(1927), server(1927)},
		{"a lost connection", mysql.ErrInvalidConn, mysql.ErrInvalidConn},
	} {
		db := sql.OpenDB(checkedConnector{&fakeDriver{err: c.err}})
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if limited, err := rowLimited(ctx, conn); limited || !errors.Is(err, c.want) {
			t.Errorf("%s: rowLimited is %v, %v; want false, %v", c.name, limited, err, c.want)
		}
		conn.Close()
		db.Close()
	}
}

// TestOpenLiftsRowLimit gives every connection a row limit, as a server can,
// and checks that a session lifts it or puts its own SelectLimit in its
// place, on the first connection and on the next one the pool opens. A limit
// that cuts nothing, such as the server's default, gets no setting.
func TestOpenLiftsRowLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, server := snapshotServer(t)
	server.DBName = "mysql"
	for _, c := range []struct {
		limit       string // what a connection starts with
		selectLimit int
		setting     string // what the session sets, "" for nothing
	}{
		{"5", 0, noRowLimit},
		{"5", 101, "101"},
		{noRowLimit, 0, ""},
		{"18446744073709551615", 0, ""},
	} {
		cfg := server.Clone()
		if err := cfg.Apply(mysql.BeforeConnect(func(_ context.Context, conn *mysql.Config) error {
			params := map[string]string{"sql_select_limit": c.limit}
			maps.Copy(params, conn.Params)
			conn.Params = params
			return nil
		})); err != nil {
			t.Fatal(err)
		}
		sess, err := OpenWith(ctx, cfg, SessionOptions{Timeout: 30 * time.Second, SelectLimit: c.selectLimit})
		if err != nil {
			t.Fatalf("a limit of %s: %v", c.limit, err)
		}
		if got := sess.Settings["sql_select_limit"]; got != c.setting {
			t.Errorf("a limit of %s, SelectLimit %d: the session sets %q, want %q", c.limit, c.selectLimit, got, c.setting)
		}
		want := cmp.Or(c.setting, c.limit)
		for _, conn := range []string{"first", "next"} {
			var got string
			if err := sess.DB.QueryRowContext(ctx, "SELECT @@SESSION.sql_select_limit").Scan(&got); err != nil || got != want {
				t.Errorf("a limit of %s, SelectLimit %d: the %s connection has %q, want %s: %v",
					c.limit, c.selectLimit, conn, got, want, err)
			}
			// The pool keeps no connection from here on.
			sess.DB.SetMaxIdleConns(0)
		}
		sess.Close()
	}
}

// limitLost is a connection that's lost when the row limit is read.
type limitLost struct{ net.Conn }

func (c limitLost) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("@@SESSION.sql_select_limit")) {
		c.Close()
	}
	return c.Conn.Write(b)
}

// TestOpenNeedsRowLimit loses the connection when the row limit is read.
// Neither a session nor a snapshot opens then: a limit nobody saw would cut
// their reads without an error.
func TestOpenNeedsRowLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, cfg := snapshotServer(t)
	cfg.DBName = "mysql"
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return limitLost{conn}, err
	}
	sess, err := Open(ctx, cfg, 30*time.Second)
	if err == nil {
		sess.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "read sql_select_limit") {
		t.Errorf("Open: %v, want an error that names the read", err)
	}
	snap, err := OpenSnapshot(ctx, cfg, SnapshotOptions{})
	if err == nil {
		snap.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "read sql_select_limit") {
		t.Errorf("OpenSnapshot: %v, want an error that names the read", err)
	}
}
