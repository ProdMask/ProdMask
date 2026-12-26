package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/sqldump"
)

// Every dump that looks cut short fails compare's gate, with a line on standard
// error, also when each column the hash file names was read. --fail-except
// accepts the cut and nothing else: a table that is missing needs its own name.
func TestLeakCompareDumpCutShort(t *testing.T) {
	t.Setenv(keyEnv, "")
	t.Setenv("PRODMASK_DSN", "")
	dir := t.TempDir()
	app := New("1.2.3")
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, text string) string {
		if err := os.WriteFile(path(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	const (
		real, fake = "mailbox.prodmask-fixture.dev", "elsewhere.invalid"
		except     = "the rest of the dump"
		logs       = "CREATE TABLE `logs` (`id` int NOT NULL);\nINSERT INTO `logs` VALUES (1);\n"

		failLine = "prodmask: the dump looks cut short, so the check at --fail-on low is incomplete and the gate fails: see the report. " +
			"For a file cut on purpose, such as one piece of a split dump, add --fail-except \"the rest of the dump\".\n"
		okLine      = "prodmask: the dump looks cut short, so the check at --fail-on low covers only what the file holds: see the report.\n"
		nothingLine = "prodmask: nothing was read in the dump, so nothing is known about it.\n"
		columnLine  = "prodmask: 1 columns at or above --fail-on low couldn't be checked in full, so the gate fails: see the report."
		wayOut      = " The dump looks cut short. For a file cut on purpose, add --fail-except \"the rest of the dump\" and one --fail-except for each name the report lists as not read.\n"
		wayOutLeft  = " The dump looks cut short. For a file cut on purpose, add one --fail-except for each name the report lists as not read.\n"
	)
	table := func(name, domain string) string {
		return strings.ReplaceAll(hashDumpTable, "`customers`", "`"+name+"`") + hashDumpRows(name, domain, 20) + "UNLOCK TABLES;\n"
	}
	write("prod.sql", mysqldumpHead+table("customers", real)+table("orders", real)+mysqldumpFoot)
	if code, _, stderr := run(app, "leak-check", "key", "--out", path("leak.key")); code != ExitOK {
		t.Fatalf("key: %d\n%s", code, stderr)
	}
	if code, stdout, stderr := run(app, "leak-check", "hash", "--key-file", path("leak.key"), "--dump", path("prod.sql"), "--out", path("h.json")); code != ExitOK {
		t.Fatalf("hash: %d\n%s%s", code, stdout, stderr)
	}

	both := mysqldumpHead + table("customers", fake) + table("orders", fake)
	low := []string{"--fail-on", "low"}
	for _, c := range []struct {
		name, sql string
		args      []string
		code      int
		last      string // the end of standard error, or "" for no line about the gate
	}{
		{"whole", both + mysqldumpFoot, low, ExitOK, ""},
		{"whole, with --fail-except", both + mysqldumpFoot, append(low, "--fail-except", except), ExitOK, ""},
		{"cut after every table the hash file names", both + logs, low, ExitError, failLine},
		{"accepted", both + logs, append(low, "--fail-except", except), ExitOK, okLine},
		{"accepted in capitals", both + logs, append(low, "--fail-except", strings.ToUpper(except)), ExitOK, okLine},
		{"without --fail-on", both + logs, nil, ExitOK, ""},
		{"with a real value", mysqldumpHead + table("customers", real) + table("orders", fake) + logs, low, ExitFindings, ""},
		{"accepted, with a real value", mysqldumpHead + table("customers", real) + table("orders", fake) + logs, append(low, "--fail-except", except), ExitFindings, ""},
		{"ends inside a statement of a table the hash file doesn't name", both + logs + "INSERT INTO `logs` VALUES (2", low, ExitError, failLine},
		{"the same, accepted", both + logs + "INSERT INTO `logs` VALUES (2", append(low, "--fail-except", except), ExitOK, okLine},
		{"ends inside a statement whose table can't be told", both + "CREATE TABLE `logs` (`id` int", low, ExitError, strings.Replace(columnLine, "1 columns", "2 columns", 1) + "\n"},
		{"whole, without orders", mysqldumpHead + table("customers", fake) + mysqldumpFoot, low, ExitError, columnLine + "\n"},
		{"cut before orders", mysqldumpHead + table("customers", fake), low, ExitError, columnLine + wayOut},
		{"cut before orders, accepted", mysqldumpHead + table("customers", fake), append(low, "--fail-except", except), ExitError, columnLine + wayOutLeft},
		{"cut before orders, customers named", mysqldumpHead + table("customers", fake), append(low, "--fail-except", "customers"), ExitError, columnLine + "\n"},
		{"cut before orders, orders named", mysqldumpHead + table("customers", fake), append(low, "--fail-except", "orders"), ExitError, failLine},
		{"cut before orders, both named", mysqldumpHead + table("customers", fake), append(low, "--fail-except", "orders", "--fail-except", except), ExitOK, okLine},
		{"nothing read, all accepted", mysqldumpHead + logs, append(low, "--fail-except", "customers", "--fail-except", "orders", "--fail-except", except), ExitError, nothingLine},
		{"every column below --fail-on", both + logs, []string{"--fail-on", "critical"}, ExitError, strings.ReplaceAll(failLine, "--fail-on low", "--fail-on critical")},
		{"every column below --fail-on, accepted", both + logs, []string{"--fail-on", "critical", "--fail-except", except}, ExitOK, strings.ReplaceAll(okLine, "--fail-on low", "--fail-on critical")},
		{"every column below --fail-on, nothing read", mysqldumpHead + logs, []string{"--fail-on", "critical"}, ExitError, nothingLine},
	} {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"leak-check", "compare", "--key-file", path("leak.key"), "--hashes", path("h.json"), "--dump", write("staging.sql", c.sql)}, c.args...)
			code, stdout, stderr := run(app, args...)
			if code != c.code || !strings.HasSuffix(stderr, c.last) || c.last == "" && (strings.Contains(stderr, "cut short") || strings.Contains(stderr, "the gate fails")) {
				t.Errorf("status %d, want %d; standard error:\n%swant it to end in %q", code, c.code, stderr, c.last)
			}
			if cut := !strings.HasSuffix(c.sql, mysqldumpFoot); strings.Contains(stdout, sqldump.WarnCutShort) != cut && !strings.Contains(stdout, sqldump.WarnEndsInside) {
				t.Errorf("the report's warning, want %v:\n%s", cut, stdout)
			}
			if strings.Contains(stdout, "matches no column") {
				t.Errorf("--fail-except is called a mistake:\n%s", stdout)
			}
		})
	}

	// The words accept a cut on both sides: production's dump and the one read.
	if code, stdout, stderr := run(app, "leak-check", "hash", "--key-file", path("leak.key"), "--dump", write("prod-cut.sql", mysqldumpHead+table("customers", real)+table("orders", real)), "--out", path("h-cut.json")); code != ExitOK {
		t.Fatalf("hash of a cut dump: %d\n%s%s", code, stdout, stderr)
	}
	for _, c := range []struct {
		args []string
		code int
		last string
	}{{low, ExitError, columnLine + wayOut}, {append(low, "--fail-except", except), ExitOK, okLine}} {
		args := append([]string{"leak-check", "compare", "--key-file", path("leak.key"), "--hashes", path("h-cut.json"), "--dump", write("staging.sql", both+logs)}, c.args...)
		if code, stdout, stderr := run(app, args...); code != c.code || !strings.HasSuffix(stderr, c.last) {
			t.Errorf("both cut, %q: status %d, want %d\n%s%s", c.args, code, c.code, stdout, stderr)
		}
	}

	_, _, help := run(app, "leak-check", "compare", "-h")
	help = strings.Join(strings.Fields(help), " ")
	for _, w := range []string{
		`So does a dump that looks cut short, unless --fail-except "the rest of the dump" is given.`,
		`couldn't be checked in full or a dump that looks cut short, 2 bad usage`,
		`couldn't be checked in full, or a dump looks cut short: none, low, medium, high or critical.`,
		`"the rest of the dump" accepts a dump that looks cut short.`,
		`"the rest of the database" accepts a hash file made by a login that may read only some tables.`,
	} {
		if !strings.Contains(help, w) {
			t.Errorf("compare -h doesn't say %q", w)
		}
	}
}

// The way out is named only while a column the gate judges was read in whole:
// at critical, addresses that were read don't count.
func TestCutWayOut(t *testing.T) {
	res := &model.LeakResult{Dump: &model.DumpInfo{CutShort: true}, Columns: []model.LeakColumn{
		{State: model.LeakRead, Severity: model.SeverityHigh}, {State: model.LeakNotOnStaging, Severity: model.SeverityCritical}}}
	for threshold, want := range map[model.Severity]bool{model.SeverityHigh: true, model.SeverityCritical: false} {
		if got := cutWayOut(res, threshold, false); (got != "") != want {
			t.Errorf("--fail-on %s: %q, want a way out: %v", threshold, got, want)
		}
	}
}
