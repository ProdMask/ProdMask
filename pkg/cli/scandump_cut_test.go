package cli

import (
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/sqldump"
)

// The first and the last lines of a dump by mysqldump, as few as tell a whole
// dump from one that looks cut short.
const (
	mysqldumpHead = "-- MySQL dump 10.13  Distrib 8.4.13, for Linux (x86_64)\n\n/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;\n" +
		"/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n"
	mysqldumpFoot = "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;\n/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n\n-- Dump completed on 2026-12-21 10:00:00\n"
)

// A dump that looks cut short gets a warning and its own read line, and fails
// --fail-on with a line on standard error when nothing else does. --fail-except
// accepts it, and nothing but it.
func TestScanDumpCutShort(t *testing.T) {
	const (
		notes  = "CREATE TABLE `t` (`id` int NOT NULL, `note` varchar(20) DEFAULT NULL, PRIMARY KEY (`id`));\nINSERT INTO `t` VALUES (1,'a');\n"
		people = "CREATE TABLE `people` (`id` int NOT NULL, `email` varchar(100) DEFAULT NULL, PRIMARY KEY (`id`));\n" +
			"INSERT INTO `people` VALUES (1,'customer.one@fixture-store.gr'),(2,'customer.two@fixture-store.gr');\n"
		inside = "INSERT INTO `t` VALUES (2,"

		allRead = "every statement was read."
		cutRead = "every statement in the file was read, but the dump looks cut short, see Warnings."
		unread  = "1 statement wasn't read, see Warnings."
		cutLine = "prodmask: the dump looks cut short, so the check at --fail-on high is incomplete and the gate fails: see the report. " +
			"For a file cut on purpose, such as one piece of a split dump, add --fail-except \"the rest of the dump\".\n"
		unreadLine = "prodmask: 1 statement of the dump wasn't read, so the check at --fail-on high is incomplete and the gate fails: see the report.\n"
		except     = "the rest of the dump"
		okLine     = "prodmask: the dump looks cut short, so the check at --fail-on high covers only what the file holds: see the report.\n"
		noTable    = "prodmask: the dump holds no tables of this database, so the --fail-on high gate fails.\n"
	)
	two := "CREATE DATABASE `a`;\nUSE `a`;\n" + notes + "CREATE DATABASE `b`;\nUSE `b`;\n" + notes + inside
	for _, c := range []struct {
		name, sql string
		args      []string
		code      int
		read      string // the end of the report's read line
		warning   string // sent once, or "" for neither
		stderr    string // the whole of it
	}{
		{"cut between two tables", mysqldumpHead + notes, []string{"--fail-on", "high"}, ExitError, cutRead, sqldump.WarnCutShort, cutLine},
		{"cut before its first row", mysqldumpHead + notes[:strings.Index(notes, "INSERT")], []string{"--fail-on", "high"}, ExitError, cutRead, sqldump.WarnCutShort, cutLine},
		{"accepted", mysqldumpHead + notes, []string{"--fail-on", "high", "--fail-except", except}, ExitOK, cutRead, sqldump.WarnCutShort, okLine},
		{"accepted in capitals", mysqldumpHead + notes, []string{"--fail-on", "high", "--fail-except", strings.ToUpper(except)}, ExitOK, cutRead, sqldump.WarnCutShort, okLine},
		{"no table", mysqldumpHead, []string{"--fail-on", "high"}, ExitError, cutRead, sqldump.WarnCutShort, noTable},
		{"no table, accepted", mysqldumpHead, []string{"--fail-on", "high", "--fail-except", except}, ExitError, cutRead, sqldump.WarnCutShort, noTable},
		{"accepted, without --fail-on", mysqldumpHead + notes, []string{"--fail-except", except}, ExitOK, cutRead, sqldump.WarnCutShort, ""},
		{"accepted, with a finding", mysqldumpHead + people, []string{"--fail-on", "high", "--fail-except", except}, ExitFindings, cutRead, sqldump.WarnCutShort,
			"prodmask: found high-severity items (--fail-on high)\n"},
		{"with a finding", mysqldumpHead + people, []string{"--fail-on", "high"}, ExitFindings, cutRead, sqldump.WarnCutShort,
			"prodmask: found high-severity items (--fail-on high)\n"},
		{"without --fail-on", mysqldumpHead + notes, nil, ExitOK, cutRead, sqldump.WarnCutShort, ""},
		{"--fail-on none", mysqldumpHead + notes, []string{"--fail-on", "none"}, ExitOK, cutRead, sqldump.WarnCutShort, ""},
		{"ends inside a statement", mysqldumpHead + notes + inside, []string{"--fail-on", "high"}, ExitError, unread, sqldump.WarnEndsInside, unreadLine},
		{"ends inside a statement, accepted", mysqldumpHead + notes + inside, []string{"--fail-on", "high", "--fail-except", except}, ExitError, unread, sqldump.WarnEndsInside, unreadLine},
		{"ends inside a statement of another database", mysqldumpHead + two, []string{"--database", "a", "--fail-on", "high"}, ExitError, unread, sqldump.WarnEndsInside, cutLine},
		{"the same, accepted", mysqldumpHead + two, []string{"--database", "a", "--fail-on", "high", "--fail-except", except}, ExitOK, unread, sqldump.WarnEndsInside, okLine},
		{"whole", mysqldumpHead + notes + mysqldumpFoot, []string{"--fail-on", "high"}, ExitOK, allRead, "", ""},
		{"whole, with --fail-except", mysqldumpHead + notes + mysqldumpFoot, []string{"--fail-on", "high", "--fail-except", except}, ExitOK, allRead, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := writeDump(t, c.sql)
			for _, format := range []string{"text", "markdown", "json"} {
				code, stdout, stderr := scanDump(t, append([]string{"--dump", path, "--format", format}, c.args...)...)
				if format == "text" {
					stdout = joined(stdout)
				}
				if code != c.code || stderr != c.stderr {
					t.Errorf("%s: status %d, want %d; stderr %q, want %q", format, code, c.code, stderr, c.stderr)
				}
				for _, w := range []string{sqldump.WarnCutShort, sqldump.WarnEndsInside} {
					want := 0
					if w == c.warning {
						want = 1
					}
					if n := strings.Count(stdout, w); n != want {
						t.Errorf("%s: %d times in the report, want %d: %q\n%s", format, n, want, w, stdout)
					}
				}
				if format != "json" {
					if !strings.Contains(stdout, "passes); "+c.read) {
						t.Errorf("%s: the read line doesn't end in %q:\n%s", format, c.read, stdout)
					}
				} else if strings.Contains(stdout, `"cut_short": true`) != (c.warning != "") || c.warning == "" && strings.Contains(stdout, "cut_short") {
					t.Errorf("cut_short in the JSON report:\n%s", stdout)
				}
			}
		})
	}
}
