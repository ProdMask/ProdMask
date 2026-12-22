package leak

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/report"
	"github.com/ProdMask/ProdMask/pkg/sqldump"
)

// All values here are invented, at a domain that doesn't exist.

// The first and the last lines of a dump by mysqldump, as few as tell a whole
// dump from one that looks cut short.
const (
	cutHead = "-- MySQL dump 10.13  Distrib 8.4.13, for Linux (x86_64)\n\n/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;\n" +
		"/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n"
	cutFoot = "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;\n/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n\n-- Dump completed on 2026-12-21 10:00:00\n"
	cutShop = "CREATE DATABASE `shop`;\nUSE `shop`;\n"
)

// lockedTable is a table of people as mysqldump writes it, rows from..to.
func lockedTable(name string, from, to int) string {
	return tableOf(name) + "LOCK TABLES `" + name + "` WRITE;\n" + mailRows(name, from, to) + "UNLOCK TABLES;\n"
}

// insideRow is the start of a statement the file ends inside.
func insideRow(table string) string { return "INSERT INTO `" + table + "` VALUES (99," }

// restOfTheDump is the line such a dump leaves in the hash file. A released
// compare prints it, and --fail-except names it.
var restOfTheDump = model.LeakLeftOut{Location: "the rest of the dump", Why: "the dump looks cut short", NotRead: true}

func countOf(list []string, s string) int {
	n := 0
	for _, x := range list {
		if x == s {
			n++
		}
	}
	return n
}

// The tables after the end of a dump that looks cut short were never scanned,
// so the hash file has a line for them.
func TestHashDumpLooksCutShort(t *testing.T) {
	const logs = "CREATE TABLE `logs` (`id` int NOT NULL, `n` int DEFAULT NULL, PRIMARY KEY (`id`));\nINSERT INTO `logs` VALUES (1,7);\n"
	users, members := lockedTable("users", 1, 20), lockedTable("members", 1, 20)
	for _, c := range []struct {
		name, sql, database, warning string
		want                         []model.LeakLeftOut
	}{
		{"whole", cutHead + cutShop + users + members + cutFoot, "", "", nil},
		{"cut after its first table", cutHead + cutShop + users, "", sqldump.WarnCutShort, []model.LeakLeftOut{restOfTheDump}},
		{"ends inside a statement of a sampled table", cutHead + cutShop + users + members + insideRow("members"), "", sqldump.WarnEndsInside,
			[]model.LeakLeftOut{{Location: "members.email", Why: "a statement of this table in the dump wasn't read", NotRead: true}, restOfTheDump}},
		{"ends inside a statement of a table with nothing sampled", cutHead + cutShop + users + logs + insideRow("logs"), "", sqldump.WarnEndsInside,
			[]model.LeakLeftOut{{Location: "logs", Why: "the scan could not read all of this table", NotRead: true}, restOfTheDump}},
		{"no first line of a tool's, cut between two statements", prodHead + users, "", "", nil},
		// The reader judges the file, not one database of it: a false alarm.
		{"cut in another database", cutHead + "CREATE DATABASE `a`;\nUSE `a`;\n" + users + "CREATE DATABASE `b`;\nUSE `b`;\n" + members, "a",
			sqldump.WarnCutShort, []model.LeakLeftOut{restOfTheDump}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, warnings, err := hashDump(t, c.sql, HashDumpOptions{Database: c.database})
			if err != nil {
				t.Fatal(err)
			}
			dumpColumn(t, f, "users", "email", "")
			if !slices.Equal(f.LeftOut, c.want) {
				t.Errorf("left out %+v, want %+v", f.LeftOut, c.want)
			}
			// The file is read three times, and the warning is given once.
			for _, w := range []string{sqldump.WarnCutShort, sqldump.WarnEndsInside} {
				want := 0
				if w == c.warning {
					want = 1
				}
				if n := countOf(warnings, w); n != want {
					t.Errorf("%d times, want %d: %q", n, want, w)
				}
			}
		})
	}
}

// compare's gate fails against the hash file of such a dump, whatever
// staging's holds, until --fail-except names the line.
func TestHashDumpCutShortGate(t *testing.T) {
	f := mustHashDump(t, cutHead+cutShop+lockedTable("users", 1, 20), HashDumpOptions{})
	staging := cutHead + cutShop + lockedTable("users", 101, 120) + cutFoot
	for _, c := range []struct {
		except    []string
		unchecked int
	}{{nil, 1}, {[]string{"users"}, 1}, {[]string{"the rest of the dump"}, 0}} {
		res := compareDump(t, staging, f, testKey(t), CompareDumpOptions{FailExcept: c.except})
		for _, at := range []model.Severity{model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical} {
			if hits, unchecked := Gate(res, at); hits != 0 || unchecked != c.unchecked {
				t.Errorf("--fail-except %q, --fail-on %s: %d hits, %d unchecked, want 0 and %d", c.except, at, hits, unchecked, c.unchecked)
			}
		}
		if out := text(t, res); !strings.Contains(out, "the rest of the dump") || !strings.Contains(out, "the dump looks cut short on production") {
			t.Errorf("--fail-except %q: the report has no line for it:\n%s", c.except, out)
		}
	}
}

// The line is one a released compare reads: an entry like any other, in a file
// of the same format.
func TestHashFileCutShortOldFormat(t *testing.T) {
	f := mustHashDump(t, cutHead+cutShop+lockedTable("users", 1, 20), HashDumpOptions{})
	var b bytes.Buffer
	if err := f.Write(&b); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Format  string           `json:"format"`
		Version int              `json:"version"`
		LeftOut []map[string]any `json:"left_out"`
	}
	if err := json.Unmarshal(b.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"location": "the rest of the dump", "why": "the dump looks cut short", "not_read": true}
	if raw.Format != "prodmask-leak-hashes" || raw.Version != 1 || len(raw.LeftOut) != 1 || fmt.Sprint(raw.LeftOut[0]) != fmt.Sprint(want) {
		t.Errorf("format %q, version %d, left out %v, want one of %v", raw.Format, raw.Version, raw.LeftOut, want)
	}
	if strings.Contains(b.String(), "cut_short") {
		t.Error("the file has a field for it")
	}
	g, err := parseFile(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.LeftOut, []model.LeakLeftOut{restOfTheDump}) {
		t.Errorf("read back: %+v", g.LeftOut)
	}
}

// A dump cut before any value to hash ends as a dump with none does, and the
// warning says why.
func TestHashDumpCutBeforeAnyColumn(t *testing.T) {
	for name, sql := range map[string]string{
		"its head alone":              cutHead,
		"cut before its first rows":   cutHead + cutShop + tableOf("users"),
		"cut after a table of no use": cutHead + cutShop + "CREATE TABLE `logs` (`id` int NOT NULL, `n` int DEFAULT NULL);\nINSERT INTO `logs` VALUES (1,7);\n",
	} {
		f, warnings, err := hashDump(t, sql, HashDumpOptions{})
		if f != nil || !errors.Is(err, ErrNothingToHash) || countOf(warnings, sqldump.WarnCutShort) != 1 {
			t.Errorf("%s: file %v, error %v, warnings %q", name, f != nil, err, warnings)
		}
	}
}

// staging's dump, cut in the rows of a table, between two tables, or in
// another database.
func TestCompareDumpLooksCutShort(t *testing.T) {
	const (
		reason = "the dump looks cut short at this table"
		noRow  = "the dump looks cut short, and it holds no row of this table"
	)
	key := testKey(t)
	f := hashFile(t, key, email("customers", "email", mailA), email("orders", "email", mailA))
	customers, orders := lockedTable("customers", 1, 20), lockedTable("orders", 1, 40)
	cutOrders := strings.TrimSuffix(orders, "UNLOCK TABLES;\n")
	for _, c := range []struct {
		name, sql, database string
		cut                 bool
		state, by, line     string // of orders.email
		unchecked           int
	}{
		{"whole", cutHead + cutShop + customers + orders + cutFoot, "", false, model.LeakRead, "", "", 0},
		{"whole, with orders emptied", cutHead + cutShop + customers + tableOf("orders") + cutFoot, "", false, model.LeakRead, "", "", 0},
		{"cut after an INSERT of orders", cutHead + cutShop + customers + cutOrders, "", true, model.LeakStopped, reason, "stopped after 40 rows (" + reason + ")", 1},
		{"cut after customers", cutHead + cutShop + customers, "", true, model.LeakNotOnStaging, "", "not in the dump", 1},
		// Fails closed: whether its rows come later can't be told.
		{"cut after orders, which was emptied", cutHead + cutShop + customers + tableOf("orders") + "DROP TABLE IF EXISTS `logs`;\n", "", true,
			model.LeakStopped, noRow, "stopped after 0 rows (" + noRow + ")", 1},
		{"cut in orders, by another letter case", cutHead + cutShop + customers + strings.ReplaceAll(cutOrders, "`orders`", "`Orders`"), "", true, model.LeakStopped, reason, "", 1},
		{"cut in orders, with a statement of it that wasn't read", cutHead + cutShop + customers + cutOrders + "INSERT INTO `orders` SELECT 1;\n", "", true,
			model.LeakStopped, "a statement of this table in the dump wasn't read", "", 1},
		{"cut in another database's orders", cutHead + "CREATE DATABASE `a`;\nUSE `a`;\n" + customers + orders + "CREATE DATABASE `b`;\nUSE `b`;\n" + cutOrders, "a", true,
			model.LeakRead, "", "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := compareDump(t, c.sql, f, key, CompareDumpOptions{Database: c.database})
			got := columnOf(t, res, "orders.email", model.LeakEmail)
			if got.State != c.state || got.StoppedBy != c.by || !strings.Contains(got.Line, c.line) {
				t.Errorf("orders.email is %s by %q, want %s by %q; line %q, want %q", got.State, got.StoppedBy, c.state, c.by, got.Line, c.line)
			}
			if got := columnOf(t, res, "customers.email", model.LeakEmail); got.State != model.LeakRead {
				t.Errorf("customers.email is %s by %q", got.State, got.StoppedBy)
			}
			if n := countOf(res.Warnings, sqldump.WarnCutShort); res.Dump.CutShort != c.cut || (n == 1) != c.cut || n > 1 {
				t.Errorf("CutShort %v, warned %d times, want %v", res.Dump.CutShort, n, c.cut)
			}
			var js bytes.Buffer
			if err := report.LeakJSON(&js, res); err != nil {
				t.Fatal(err)
			}
			var raw struct{ Dump map[string]any }
			if err := json.Unmarshal(js.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if v, ok := raw.Dump["cut_short"]; ok != c.cut || ok && v != true {
				t.Errorf("cut_short in the JSON report: %v, there %v", v, ok)
			}
			if hits, unchecked := Gate(res, model.SeverityHigh); hits != 0 || unchecked != c.unchecked {
				t.Errorf("gate: %d hits, %d unchecked, want 0 and %d", hits, unchecked, c.unchecked)
			}
			res = compareDump(t, c.sql, f, key, CompareDumpOptions{Database: c.database, FailExcept: []string{"orders"}})
			if _, unchecked := Gate(res, model.SeverityHigh); unchecked != 0 {
				t.Errorf("--fail-except orders: %d unchecked", unchecked)
			}
		})
	}
}

// A file can hold every table's structure first and the rows after it, as
// mysqldump --no-data and then --no-create-info make it. Cut in its second
// part, it has a table with no row, which isn't read.
func TestCompareDumpTwoPartsCutShort(t *testing.T) {
	key := testKey(t)
	f := hashFile(t, key, email("customers", "email", mailA), email("orders", "email", mailA))
	rows := func(table string, n int) string {
		return strings.TrimPrefix(lockedTable(table, 1, n), tableOf(table))
	}
	structure := cutHead + cutShop + tableOf("customers") + tableOf("logs") + tableOf("orders") + cutFoot
	customers, logs := cutHead+cutShop+rows("customers", 20), rows("logs", 5)
	for _, c := range []struct {
		name, rows string
		warning    string
		unchecked  int
	}{
		{"whole", customers + logs + rows("orders", 40) + cutFoot, "", 0},
		{"cut after customers", customers, sqldump.WarnCutShort, 1},
		{"cut after logs", customers + logs, sqldump.WarnCutShort, 1},
		{"ends inside a statement of logs", customers + insideRow("logs"), sqldump.WarnEndsInside, 1},
		{"cut before any row", cutHead + cutShop, sqldump.WarnCutShort, 2},
	} {
		res := compareDump(t, structure+c.rows, f, key, CompareDumpOptions{})
		if _, unchecked := Gate(res, model.SeverityHigh); unchecked != c.unchecked || c.warning != "" && countOf(res.Warnings, c.warning) != 1 {
			t.Errorf("%s: %d unchecked, want %d; warnings %q", c.name, unchecked, c.unchecked, res.Warnings)
		}
	}
}

// The reader sends the cut-short warnings last, so a report that keeps the
// first 20 warnings keeps these too.
func TestCompareDumpCutShortPastTheCap(t *testing.T) {
	key := testKey(t)
	f := hashFile(t, key, email("users", "email", mailA))
	var lost strings.Builder // rows of 25 tables the dump never creates: a warning for each
	for i := range 25 {
		fmt.Fprintf(&lost, "INSERT INTO `lost_%d` VALUES (1);\n", i)
	}
	sql := cutHead + cutShop + lockedTable("users", 1, 20) + lost.String()
	for _, c := range []struct{ sql, want string }{
		{sql, sqldump.WarnCutShort},
		{sql + insideRow("users"), sqldump.WarnEndsInside},
	} {
		res := compareDump(t, c.sql, f, key, CompareDumpOptions{})
		if countOf(res.Warnings, c.want) != 1 || countOf(res.Warnings, "5 more warnings about the dump aren't listed") != 1 {
			t.Errorf("%d warnings, without %q or the count of the rest: %q", len(res.Warnings), c.want, res.Warnings)
		}
	}
}

// --fail-except "the rest of the dump" is no mistake in a check of a dump, whole
// or not. A check of a live server warns when it covers nothing there.
func TestExceptRestOfDump(t *testing.T) {
	for dump, want := range map[bool][]string{true: nil, false: {"--fail-except value 1 matches no column in the hash file"}} {
		res := &model.LeakResult{}
		applyExcept(res, []string{"The rest of the dump"}, dump)
		if !slices.Equal(res.Warnings, want) {
			t.Errorf("a check of a dump: %v; warned %q, want %q", dump, res.Warnings, want)
		}
	}
}
