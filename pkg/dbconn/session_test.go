package dbconn

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// answering is a connection to a server that answers the reads of some
// variables itself, with an error, and passes on the rest.
type answering struct {
	net.Conn
	errors map[string]uint16 // by how the variable's name starts
	answer []byte            // what the next reads give
}

func (c *answering) Write(b []byte) (int, error) {
	for name, number := range c.errors {
		if bytes.Contains(b, []byte("@@SESSION."+name)) {
			// An error packet: its length, its place after the statement's
			// packet, and 0xff with the number, a state and the words.
			said := append([]byte{0xff, byte(number), byte(number >> 8)}, "#HY000stopped"...)
			c.answer = append([]byte{byte(len(said)), 0, 0, 1}, said...)
			return len(b), nil
		}
	}
	return c.Conn.Write(b)
}

func (c *answering) Read(b []byte) (int, error) {
	if len(c.answer) == 0 {
		return c.Conn.Read(b)
	}
	n := copy(b, c.answer)
	c.answer = c.answer[n:]
	return n, nil
}

// TestOpenNeedsVariables stops the read of each of a session's variables, and
// then answers it with a lost connection's error, on a connection that goes on
// working. Neither a session nor a snapshot opens: it could stay writable, or
// go without the time limit that lets a scan list a table's keys.
func TestOpenNeedsVariables(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, server := snapshotServer(t)
	server.DBName = "mysql"
	for _, c := range []struct {
		variable string // or how its name starts
		snapshot bool   // whether a snapshot reads it too
	}{
		{"transaction_read_only", false},
		{"tx_read_only", false}, // read where the server doesn't know the other
		{"max_", true},          // max_statement_time on MariaDB, max_execution_time on MySQL
	} {
		for _, number := range []uint16{3024, 1927} {
			errors := map[string]uint16{c.variable: number}
			if c.variable == "tx_read_only" {
				errors["transaction_read_only"] = 1193
			}
			cfg := server.Clone()
			cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				return &answering{Conn: conn, errors: errors}, err
			}
			want := func(what string, err error) {
				if err == nil || !strings.Contains(err.Error(), "read "+c.variable) || !strings.Contains(err.Error(), fmt.Sprint(number)) {
					t.Errorf("%s, with error %d at %s: %v, want an error that names both", what, number, c.variable, err)
				}
			}
			sess, err := Open(ctx, cfg, 30*time.Second)
			if err == nil {
				sess.Close()
			}
			want("Open", err)
			if !c.snapshot {
				continue
			}
			snap, err := OpenSnapshot(ctx, cfg, SnapshotOptions{})
			if err == nil {
				snap.Close()
			}
			want("OpenSnapshot", err)
		}
	}
}

// TestOpenSetsTimeLimit checks that a session has the server's own time limit for
// a statement, and that a snapshot lifts the one its connection starts with.
func TestOpenSetsTimeLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, cfg := snapshotServer(t)
	cfg.DBName = "mysql"
	sess, err := Open(ctx, cfg, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	name, want := "max_execution_time", 30000.0 // milliseconds
	if sess.Server.Flavor == "mariadb" {
		name, want = "max_statement_time", 30 // seconds
	}
	var got float64
	err = sess.DB.QueryRowContext(ctx, "SELECT @@SESSION."+name).Scan(&got)
	if err != nil || got != want || !sess.ServerTimeout {
		t.Errorf("a session's %s is %v, want %v, and its ServerTimeout is %v: %v", name, got, want, sess.ServerTimeout, err)
	}

	cfg.Params = map[string]string{name: "60000"} // as a server can set it for every connection
	snap, err := OpenSnapshot(ctx, cfg, SnapshotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if err := snap.QueryRowContext(ctx, "SELECT @@SESSION."+name).Scan(&got); err != nil || got != 0 {
		t.Errorf("a snapshot's %s is %v, want 0: %v", name, got, err)
	}
}

// TestFirstVariable checks what an error in place of a variable's value means.
// A stopped statement or a lost connection says nothing about the server, so
// its error comes back. After any other, the server doesn't have the variable.
// The error is the second name's: the made-up server doesn't know the first.
func TestFirstVariable(t *testing.T) {
	ctx := context.Background()
	server := func(number uint16) error { return &mysql.MySQLError{Number: number, Message: "the server's words"} }
	for _, c := range []struct {
		name      string
		err, want error
	}{
		{"an unknown variable", server(1193), nil},
		{"an unknown error", server(1105), nil},
		{"a word in a column of numbers", &strconv.NumError{Func: "ParseInt", Num: "OFF", Err: strconv.ErrSyntax}, nil},
		{"an empty answer", nil, nil},
		{"a killed statement", server(1317), server(1317)},
		{"a killed connection", server(1927), server(1927)},
		{"a lost connection", mysql.ErrInvalidConn, mysql.ErrInvalidConn},
	} {
		db := sql.OpenDB(checkedConnector{&fakeDriver{err: c.err}})
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if name, err := firstVariable(ctx, conn, "fail", "tx_read_only"); name != "" || !errors.Is(err, c.want) {
			t.Errorf("%s: firstVariable is %q, %v; want none, %v", c.name, name, err, c.want)
		}
		conn.Close()
		db.Close()
	}
}
