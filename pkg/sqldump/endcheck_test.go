package sqldump

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

// What mysqldump 8.4 writes round its tables: a first line, eight settings
// saved (seven by the 16 bytes the reader keeps of a name), the settings put
// back, and the closing line.
const (
	endLine  = "-- MySQL dump 10.13  Distrib 8.4.13, for Linux (x86_64)\n"
	endSaves = `/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
`
	endBack1 = "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;\n\n"
	endBack2 = "/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n"
	endBacks = endBack1 + endBack2 + `/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;
`
	endDone = "\n-- Dump completed on 2026-12-21 10:00:00\n"
	endHead = endLine + endSaves
	endFoot = endBacks + endDone
)

// endTable is a table as mysqldump writes it, with its DROP and its locks or
// without.
func endTable(name string, drop, locks bool) string {
	s := ""
	if drop {
		s = "DROP TABLE IF EXISTS `" + name + "`;\n"
	}
	s += "/*!40101 SET @saved_cs_client     = @@character_set_client */;\n/*!50503 SET character_set_client = utf8mb4 */;\n" +
		"CREATE TABLE `" + name + "` (\n  `id` int NOT NULL,\n  `email` varchar(190) NOT NULL\n) ENGINE=InnoDB;\n" +
		"/*!40101 SET character_set_client = @saved_cs_client */;\n"
	rows := "INSERT INTO `" + name + "` VALUES (1,'a@fixture-mail.gr'),(2,'b@fixture-mail.gr');\n"
	if !locks {
		return s + rows
	}
	return s + "LOCK TABLES `" + name + "` WRITE;\n/*!40000 ALTER TABLE `" + name + "` DISABLE KEYS */;\n" + rows +
		"/*!40000 ALTER TABLE `" + name + "` ENABLE KEYS */;\nUNLOCK TABLES;\n"
}

// endRows is a table's rows as mariadb-dump 11.8 writes them, with the
// autocommit setting saved and put back round each table's.
func endRows(name string) string {
	return "SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;\nLOCK TABLES `" + name + "` WRITE;\n" +
		"INSERT INTO `" + name + "` VALUES (1,'a@fixture-mail.gr');\nUNLOCK TABLES;\nCOMMIT;\nSET AUTOCOMMIT=@OLD_AUTOCOMMIT;\n"
}

// endRoutine is a routine as mysqldump writes it with no DROP before it: four
// settings saved, the body, and the four put back.
func endRoutine(create string) string {
	return endRoutineSaves + "DELIMITER ;;\n" + create + ";;\nDELIMITER ;\n" +
		"/*!50003 SET sql_mode              = @saved_sql_mode */ ;\n/*!50003 SET character_set_client  = @saved_cs_client */ ;\n" +
		"/*!50003 SET character_set_results = @saved_cs_results */ ;\n/*!50003 SET collation_connection  = @saved_col_connection */ ;\n"
}

const endRoutineSaves = "/*!50003 SET @saved_cs_client      = @@character_set_client */ ;\n/*!50003 SET @saved_cs_results     = @@character_set_results */ ;\n" +
	"/*!50003 SET @saved_col_connection = @@collation_connection */ ;\n/*!50003 SET character_set_client  = utf8mb4 */ ;\n" +
	"/*!50003 SET @saved_sql_mode       = @@sql_mode */ ;\n/*!50003 SET sql_mode              = 'ONLY_FULL_GROUP_BY' */ ;\n"

func endProc(name, comment string) string {
	return "CREATE DEFINER=`root`@`localhost` PROCEDURE `" + name + "`()\nBEGIN\n  " + comment + "\n  SELECT 1;\nEND "
}

func endTrigger(name, comment string) string {
	return "/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `" + name + "` BEFORE INSERT ON `customers` FOR EACH ROW BEGIN\n  " +
		comment + "\n  SET NEW.id = NEW.id;\nEND */"
}

// endVerdictOf gives the verdict of a read by the warnings sent: "", "cut",
// "inside" or "inside, cut". It checks that each is sent once at most, that
// the stats agree, and that a table is named only with a dump that stopped.
func endVerdictOf(t *testing.T, v *rec, st Stats) string {
	t.Helper()
	cut, inside := 0, 0
	for _, w := range v.warns {
		switch w {
		case WarnCutShort:
			cut++
		case WarnEndsInside:
			inside++
		}
	}
	if cut > 1 || inside > 1 || st.CutShort != (cut+inside > 0) || cut == 0 && len(st.CutIn) > 0 {
		t.Errorf("sent %d and %d times, but CutShort %v and CutIn %v", cut, inside, st.CutShort, st.CutIn)
	}
	switch {
	case cut > 0 && inside > 0:
		return "inside, cut"
	case cut > 0:
		return "cut"
	case inside > 0:
		return "inside"
	}
	return ""
}

// endIn lists the tables the dumps stopped in.
func endIn(st Stats) string {
	var out []string
	for _, c := range st.CutIn {
		out = append(out, c.Database+"."+c.Table)
	}
	return strings.Join(out, " ")
}

// endSamples holds the dumps in the repository, by file name.
func endSamples(t *testing.T) map[string]string {
	t.Helper()
	files := []string{"../../examples/shop.sql"}
	for _, dir := range []string{"real", "handwritten"} {
		found, err := filepath.Glob(filepath.Join("testdata", dir, "*.sql"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	if len(files) != 10 {
		t.Fatalf("samples: %v", files)
	}
	out := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(b)
	}
	return out
}

// No whole sample looks cut short.
func TestEndCheckSamplesWhole(t *testing.T) {
	for name, text := range endSamples(t) {
		t.Run(name, func(t *testing.T) {
			v, st := readSQL(t, text)
			if got := endVerdictOf(t, v, st); got != "" {
				t.Errorf("verdict %q, in %q", got, endIn(st))
			}
		})
	}
}

// Every sample cut after each of its lines. One of a judged tool looks cut
// short from the line that saves a second setting to the last one with no more
// settings put back than left; any file does where a statement is open.
func TestEndCheckSamplesCut(t *testing.T) {
	const second, back = "@OLD_COLLATION_CONNECTION=@@", "SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS "
	judged := map[string]bool{
		"mysqldump-5.7.sql": true, "mysqldump-8.0.sql": true, "mysqldump-9.x.sql": true,
		"mysqldump-8.4.13-shapes.sql": true, "mariadb-dump-10.11.sql": true,
		"mariadb-dump-11.8.9-shapes.sql": true, "mysqldump-php.sql": true, "gdpr-dump-5.0.7-shapes.sql": true,
	}
	seen := 0
	for name, text := range endSamples(t) {
		from, to := len(text), 0
		if judged[name] {
			seen++
			from, to = strings.Index(text, second), strings.LastIndex(text, back)
			if from < 0 || to < from {
				t.Fatalf("%s: from %d to %d", name, from, to)
			}
		}
		t.Run(name, func(t *testing.T) {
			lines := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
			off, delim, open := 0, ";", false
			for i, l := range lines[:len(lines)-1] {
				off += len(l)
				switch l = strings.TrimSpace(l); {
				case strings.HasPrefix(l, "DELIMITER "):
					delim = l[len("DELIMITER "):]
				case l != "" && !strings.HasPrefix(l, "--") && !strings.HasPrefix(l, "/*M!999999"):
					open = !strings.HasSuffix(l, delim)
				}
				if len(lines) > 5000 && i >= 200 && i < len(lines)-20 && i%500 != 0 {
					continue // shop.sql is 4 MB
				}
				want := ""
				if open {
					want = "inside"
				} else if off > from && off <= to {
					want = "cut"
				}
				v, st := readSQL(t, text[:off])
				if got := endVerdictOf(t, v, st); got != want {
					t.Fatalf("cut after line %d: verdict %q, want %q", i+1, got, want)
				}
			}
		})
	}
	if seen != len(judged) {
		t.Errorf("%d samples of a judged tool, want %d", seen, len(judged))
	}
}

func TestEndCheckCases(t *testing.T) {
	a, b := endTable("customers", true, true), endTable("logs", true, true)
	aBare, bBare := endTable("customers", false, false), endTable("logs", false, false)
	whole := endHead + a + b + endFoot

	maria := func(s string) string {
		return strings.NewReplacer(
			endLine, "/*M!999999\\- enable the sandbox mode */ \n-- MariaDB dump 10.20-11.8.9-MariaDB, for Linux (x86_64)\n",
			"/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;", "/*M!100616 SET @OLD_NOTE_VERBOSITY=@@NOTE_VERBOSITY, NOTE_VERBOSITY=0 */;",
			"/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;", "/*M!100616 SET NOTE_VERBOSITY=@OLD_NOTE_VERBOSITY */;").Replace(s)
	}
	// mariadb-dump 13.1 writes its SETs in no comment.
	bare := func(s string) string {
		lines := strings.SplitAfter(s, "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "/*!4") || strings.HasPrefix(l, "/*!5") {
				lines[i] = strings.TrimSuffix(l[strings.Index(l, " ")+1:], " */;\n") + ";\n"
			}
		}
		return strings.Join(lines, "")
	}
	mTable := func(name string) string {
		s := endTable(name, true, true)
		return s[:strings.Index(s, "LOCK TABLES")] + endRows(name)
	}
	mWhole := maria(endHead + mTable("customers") + mTable("logs") + endFoot)
	// An empty table with no locks.
	const empty = "SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;\nCOMMIT;\nSET AUTOCOMMIT=@OLD_AUTOCOMMIT;\n"
	// A versioned table has two settings of its own.
	history := "SET @old_system_versioning_insert_history=@@session.system_versioning_insert_history, @@session.system_versioning_insert_history=1;\n" +
		endRows("customers") + "SET system_versioning_insert_history=@old_system_versioning_insert_history;\n"
	// Nine releases write their line for the client another way.
	old := func(s string) string {
		return strings.Replace(s, "/*M!999999\\- enable the sandbox mode */", oldSandboxLine, 1)
	}
	// With --no-create-info it leaves one name out.
	mData := strings.Replace(maria(endHead+endRows("customers")+endRows("logs")+endFoot), "/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;\n", "", 1)

	// mysqldump 5.0 and older name no release.
	const old50 = "-- MySQL dump 10.11\n" + endSaves
	const phpLine = "-- mysqldump-php https://github.com/ifsnop/mysqldump-php\n--\n-- Host: localhost\tDatabase: shop\n"
	const phpDone = "\n-- Dump completed on: Mon, 21 Dec 2026 10:00:00 +0000\n"
	const gtid = "SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\nSET @@SESSION.SQL_LOG_BIN= 0;\n"

	const pmaCut = "-- phpMyAdmin SQL Dump\n-- version 5.2.1\n\nSET SQL_MODE = \"NO_AUTO_VALUE_ON_ZERO\";\nSTART TRANSACTION;\nSET time_zone = \"+00:00\";\n\n" +
		"/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;\n" +
		"/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;\nCREATE TABLE `p` (`id` int NOT NULL);\nINSERT INTO `p` (`id`) VALUES (1);\nCOMMIT;\n"
	const pmaWhole = pmaCut + "/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;\n/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;\n"
	proCut := "-- prodmask copy dump, masked (rules).\n\nSET @prodmask_sql_mode = @@SESSION.sql_mode, @prodmask_time_zone = @@SESSION.time_zone;\nSET SESSION sql_mode = '';\n" + a
	proWhole := proCut + "SET SESSION sql_mode = @prodmask_sql_mode, time_zone = @prodmask_time_zone;\n-- prodmask dump complete\n"

	createDB := func(name string) string {
		return "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `" + name + "`;\nUSE `" + name + "`;\n"
	}
	const outer = "SET @W1=@@foreign_key_checks, @W2=@@unique_checks;\n"
	const outerBack = "SET foreign_key_checks=@W1, unique_checks=@W2;\n"
	proc := endRoutine(endProc("p1", "-- one")) + endRoutine(endProc("p2", "-- two"))
	trig := endRoutine(endTrigger("t1", "-- one")) + endRoutine(endTrigger("t2", "-- two"))

	for _, tc := range []struct {
		name, sql, want string
		unread          int // at least
	}{
		{"mysqldump, whole", whole, "", 0},
		{"mysqldump, cut after a table", endHead + a, "cut", 0},
		{"mysqldump, cut after CREATE TABLE", endHead + a + b[:strings.Index(b, "LOCK TABLES")], "cut", 0},
		{"mysqldump, its head alone", endHead, "cut", 0},
		{"mysqldump, cut after one put-back", endHead + a + b + endBack1, "cut", 0},
		{"mysqldump, cut after two put-backs", endHead + a + b + endBack1 + endBack2, "cut", 0},
		{"mysqldump, cut before its last put-back", endHead + a + b + endBacks[:strings.LastIndex(endBacks, "/*!")], "", 0},
		{"mysqldump, its closing line filtered out", endHead + a + b + endBacks, "", 0},
		{"mysqldump, its put-backs taken out", endHead + a + b + endDone, "", 0},
		{"mysqldump, its closing line after a #", endHead + a + b + "# Dump completed\n", "", 0},
		{"mysqldump, a table named like the closing line, cut", endHead + "-- Table structure for table `Dump completed`\n" + endTable("Dump completed", true, true), "cut", 0},
		{"mysqldump, no DROP, whole", endHead + endTable("customers", false, true) + endTable("logs", false, true) + endFoot, "", 0},
		{"mysqldump, no DROP, cut after a table", endHead + endTable("customers", false, true), "cut", 0},
		{"mysqldump's first line after other statements, whole", "CREATE DATABASE `shop`;\nUSE `shop`;\n" + whole, "", 0},
		{"mysqldump's first line after other statements, cut", "CREATE DATABASE `shop`;\nUSE `shop`;\n" + endHead + a, "cut", 0},
		{"mysqldump's first line after 300 comment lines, cut", strings.Repeat("-- a line of notes\n", 300) + endHead + a, "cut", 0},

		{"mariadb-dump 11.8, whole", mWhole, "", 0},
		{"mariadb-dump 11.8, cut after a table's autocommit is put back", maria(endHead + mTable("customers")), "cut", 0},
		{"mariadb-dump 11.8, cut before it", maria(endHead + strings.TrimSuffix(mTable("customers"), "SET AUTOCOMMIT=@OLD_AUTOCOMMIT;\n")), "cut", 0},
		{"mariadb-dump 11.8, --no-create-info, whole", mData, "", 0},
		{"mariadb-dump 11.8, --no-create-info, cut after the first table", maria(endHead + endRows("customers")), "cut", 0},
		{"mariadb-dump 11.8, --no-create-info, cut after the second", maria(endHead + endRows("customers") + endRows("logs")), "cut", 0},
		{"mariadb-dump 11.8, --no-create-info, eight empty tables, no closing line", maria(endHead + strings.Repeat(empty, 8) + endBacks), "", 0},
		{"mariadb-dump 11.8, --no-create-info, eight empty tables, cut", maria(endHead + strings.Repeat(empty, 8)), "cut", 0},
		{"mariadb-dump 11.8, --no-create-info --dump-history, no closing line", maria(endHead + history + endBacks), "", 0},
		{"mariadb-dump 11.8, --no-create-info --dump-history, cut after the first table", maria(endHead + history), "cut", 0},
		{"mariadb-dump 13.1, whole", bare(mWhole), "", 0},
		{"mariadb-dump 13.1, cut", bare(maria(endHead + mTable("customers"))), "cut", 0},
		{"mariadb-dump 10.11.8, whole", old(mWhole), "", 0},
		{"mariadb-dump 10.11.8, cut", old(maria(endHead + mTable("customers"))), "cut", 0},
		{"mysqldump 5.7 on a GTID server never puts one name back, whole", endHead + gtid + a + b + endFoot, "", 0},
		{"mysqldump 5.7 on a GTID server, no closing line", endHead + gtid + a + b + endBacks, "", 0},
		{"mysqldump 5.7 on a GTID server, cut", endHead + gtid + a, "cut", 0},
		{"mysqldump 5.0, whole", old50 + a + b + endFoot, "", 0},
		{"mysqldump 5.0, cut", old50 + a, "cut", 0},
		{"mysqldump 4.1, which writes no closing line, whole", strings.Replace(old50, "10.11", "10.9", 1) + a + b + endBacks, "", 0},
		{"mysqldump-php, whole", phpLine + endSaves + a + b + endBacks + phpDone, "", 0},
		{"mysqldump-php, cut", phpLine + endSaves + a, "cut", 0},

		{"phpMyAdmin, whole", pmaWhole, "", 0},
		{"phpMyAdmin, cut (not judged)", pmaCut, "", 0},
		{"--compact, whole", aBare + bBare, "", 0},
		{"--compact, cut (not judged)", aBare, "", 0},
		{"--skip-comments, whole", endSaves + a + b + endBacks, "", 0},
		{"--skip-comments, cut (not judged)", endSaves + a, "", 0},
		{"a tool that never puts back and has no line of its own, as WPvivid", "/* # site_url: https://shop.example */;\n" + endSaves + a, "", 0},
		{"a tool that never puts back, by its name, as Duplicator", "-- Duplicator\n" + endSaves + a, "", 0},
		{"a line that only starts like mysqldump's (not judged)", "-- MySQL dump by another tool\n" + endSaves + a, "", 0},
		{"prodmask's own, whole", proWhole, "", 0},
		{"prodmask's own, cut (not judged)", proCut, "", 0},

		{"--databases a b, whole", endHead + createDB("a") + a + createDB("b") + b + endFoot, "", 0},
		{"--databases a b, cut after a", endHead + createDB("a") + a + createDB("b"), "cut", 0},
		{"[whole][whole]", whole + whole, "", 0},
		{"[whole][cut]", whole + endHead + a, "cut", 0},
		{"[cut][whole]", endHead + a + whole, "cut", 0},
		{"[cut][cut]", endHead + a + endHead + b, "cut", 0},
		{"[whole][its head alone]", whole + endHead, "cut", 0},
		{"[whole][cut within its first settings]", whole + endHead[:strings.Index(endHead, "/*!40014")], "cut", 0},
		{"[cut mysqldump][whole phpMyAdmin]", endHead + a + pmaWhole, "cut", 0},
		{"[whole phpMyAdmin][cut mysqldump]", pmaWhole + endHead + a, "cut", 0},
		{"[whole phpMyAdmin][whole mysqldump]", pmaWhole + whole, "", 0},
		{"[whole mysqldump][cut phpMyAdmin]", whole + pmaCut, "", 0},
		{"[whole, no closing line][another tool's, which never puts back]", endHead + a + b + endBacks + "-- MySQL dump by another tool\n" + endSaves + a, "", 0},
		{"[whole, with no table][a tool that never puts back]", endHead + endFoot + endSaves + a, "", 0},
		{"[whole mysqldump][a tool that never puts back]", whole + endSaves + b, "", 0},
		{"a piece of a split dump: the first lines and not the last", endHead + "--\n-- Table structure for table `customers`\n--\n\n" + a + "--\n-- Table structure for table `logs`\n--\n\n", "cut", 0},

		// A comment in a body is no line of a tool's.
		{"whole, a routine's comment starts like a first line", endHead + a + endRoutine(endProc("p1", "-- MySQL dump of the totals follows")) + b + endFoot, "", 0},
		{"whole, a routine's comment is a first line", endHead + a + endRoutine(endProc("p1", endLine)) + b + endFoot, "", 0},
		{"whole, a trigger's comment is a first line", endHead + a + endRoutine(endTrigger("t1", endLine)) + b + endFoot, "", 0},
		{"a trigger's comment starts with Dump completed, then a cut", endHead + a + endRoutine(endTrigger("t1", "-- Dump completed rows are skipped")) + b, "cut", 0},
		{"a routine's # comment starts with Dump completed, then a cut", endHead + a + endRoutine(endProc("p1", "# Dump completed")) + b, "cut", 0},
		{"false alarm: whole, a comment between two statements starts like a first line", endHead + a + "-- MySQL dump of the logs follows\n" + b + endFoot, "cut", 0},

		{"miss: [cut inside an INSERT][whole]", endHead + a + "INSERT INTO `logs` VALUES (1,'a@fixture-mail.gr'),\n" + whole, "", 1},
		{"[cut inside a string][whole]", endHead + a + "INSERT INTO `logs` VALUES (1,'a@fix" + whole, "inside", 1},
		{"[cut][cut inside an INSERT]", endHead + a + endHead + a + "INSERT INTO `logs` VALUES (1,", "inside, cut", 1},

		{"a wrapper's own pair round a whole dump", outer + whole + outerBack, "", 0},
		{"a wrapper's own pair round a cut dump", outer + endHead + a + outerBack, "cut", 0},
		{"two settings saved before a whole dump, never put back", outer + whole, "", 0},
		{"two settings saved after the head of a whole dump, never put back", endHead + outer + a + b + endFoot, "", 0},
		{"the same, its closing line filtered out", endHead + outer + a + b + endBacks, "", 0},
		{"[whole, two settings never put back][a first line and nothing saved]", endHead + outer + a + b + endFoot + endLine + a, "", 0},
		{"rows added after a whole dump, as Laravel does", whole + "INSERT INTO `migrations` VALUES (1,'x',1);\n", "", 0},

		// The first block of a dump of routines or triggers with no DROP saves
		// its four settings at the top and puts them back, which ends nothing.
		{"routines only, whole", endHead + proc + endFoot, "", 0},
		{"routines only, cut after the first", endHead + endRoutine(endProc("p1", "-- one")), "cut", 0},
		{"routines only, cut after the second one's settings", endHead + endRoutine(endProc("p1", "-- one")) + endRoutineSaves, "cut", 0},
		{"routines only, cut after the second", endHead + proc, "cut", 0},
		{"two settings, a routine that puts back four, a table's DROP, cut", endLine + "SET @OLD_SQL_MODE=@@SQL_MODE;\nSET @OLD_SQL_NOTES=@@SQL_NOTES;\n" +
			endRoutine(endProc("p1", "-- one")) + "DROP TABLE IF EXISTS `logs`;\n", "cut", 0},
		{"two settings, a routine that puts back four, the next one's settings, cut", endLine + "SET @OLD_SQL_MODE=@@SQL_MODE;\nSET @OLD_SQL_NOTES=@@SQL_NOTES;\n" +
			endRoutine(endProc("p1", "-- one")) + endRoutineSaves, "cut", 0},
		{"routines only, with a DROP, cut after the first", endHead + "/*!50003 DROP PROCEDURE IF EXISTS `p1` */;\n" + endRoutine(endProc("p1", "-- one")), "cut", 0},
		{"triggers only, whole", endHead + trig + endFoot, "", 0},
		{"triggers only, cut after the first", endHead + endRoutine(endTrigger("t1", "-- one")), "cut", 0},
		{"triggers only, cut after the second", endHead + trig, "cut", 0},

		{"miss: a head and an end with no table between", endHead + endFoot, "", 0},
		{"miss: a cut dump with a closing line a script added", endHead + a + endDone, "", 0},
		{"miss: [whole][cut, with no first line]", whole + endSaves + a, "", 0},
		{"miss: [cut][whole, with no comment line]", endHead + a + endSaves + b + endBacks, "", 0},
		{"a wrapper that saves two of the dump's own names round a cut dump",
			"SET @OLD_TIME_ZONE=@@time_zone, @OLD_SQL_MODE=@@sql_mode;\n" + endHead + a + "SET time_zone=@OLD_TIME_ZONE, sql_mode=@OLD_SQL_MODE;\n", "cut", 0},
		{"miss: mysqldump's password warning, merged on top with 2>&1, swallows the first line",
			"mysqldump: [Warning] Using a password on the command line interface can be insecure.\n" + endHead + a, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, st := readSQL(t, tc.sql)
			got := endVerdictOf(t, v, st)
			if got != tc.want || st.Unread < tc.unread || tc.unread == 0 && st.Unread != 0 {
				t.Errorf("verdict %q, want %q; %d unread, want %d: %+v", got, tc.want, st.Unread, tc.unread, v.unread)
			}
			// scan --dump and leak-check hash --dump read the file again.
			v2, st2 := readSQL(t, tc.sql)
			if again := endVerdictOf(t, v2, st2); again != got || endIn(st2) != endIn(st) {
				t.Errorf("a second read says %q in %q, the first %q in %q", again, endIn(st2), got, endIn(st))
			}
		})
	}
}

// The table a dump stopped in, when the tool wasn't done with it.
func TestEndCheckTable(t *testing.T) {
	a, b := endTable("customers", true, true), endTable("logs", true, true)
	aNoLocks, bNoLocks := endTable("customers", true, false), endTable("logs", true, false)
	createLogs := b[:strings.Index(b, "LOCK TABLES")]
	inserted := func(s string) string { return s[:strings.Index(s, "/*!40000 ALTER TABLE `logs` ENABLE")] }
	for _, tc := range []struct{ name, sql, want string }{
		{"cut after CREATE TABLE", endHead + a + createLogs, ".logs"},
		{"cut after an INSERT, before UNLOCK TABLES", endHead + a + inserted(b), ".logs"},
		{"cut after UNLOCK TABLES", endHead + a + b, ""},
		{"cut after the next table's DROP TABLE", endHead + a + "DROP TABLE IF EXISTS `logs`;\n", ""},
		{"its head alone", endHead, ""},
		{"no locks, cut after an INSERT", endHead + aNoLocks + bNoLocks, ".logs"},
		{"no locks, cut after the next table's DROP TABLE", endHead + aNoLocks + "DROP TABLE IF EXISTS `logs`;\n", ""},
		{"no locks, cut after CREATE DATABASE", endHead + "CREATE DATABASE `a`;\nUSE `a`;\n" + aNoLocks + "CREATE DATABASE `b`;\n", "a.customers"},
		{"no locks, cut after USE", endHead + "CREATE DATABASE `a`;\nUSE `a`;\n" + aNoLocks + "CREATE DATABASE `b`;\nUSE `b`;\n", ""},
		{"no locks, cut after a routine", endHead + aNoLocks + endRoutine(endProc("p1", "-- one")), ".customers"},
		{"a table the reader doesn't know", endHead + aNoLocks + "INSERT INTO `logs` SELECT 1;\n", ""},
		{"[cut][cut]", endHead + a + inserted(b) + endHead + aNoLocks, ".logs .customers"},
		{"[whole, no locks][its head alone]", endHead + aNoLocks + endFoot + endHead, ""},
		{"[whole, no locks, no closing line][its head alone]", endHead + aNoLocks + endBacks + endHead, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, st := readSQL(t, tc.sql)
			if got := endVerdictOf(t, v, st); got != "cut" || endIn(st) != tc.want {
				t.Errorf("verdict %q in %q, want one in %q", got, endIn(st), tc.want)
			}
		})
	}
}

func TestEndCheckEndsInside(t *testing.T) {
	const table = "SET sql_mode='';\nCREATE TABLE `t` (`id` int, `name` varchar(9));\n"
	for _, tc := range []struct{ name, sql, want string }{
		{"inside a string", table + "INSERT INTO `t` VALUES (1,'ab", "inside"},
		{"inside an INSERT", table + "INSERT INTO `t` VALUES (1,'ab'),", "inside"},
		{"inside a SET", table + "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE", "inside"},
		{"after a last statement with no ;", table + "INSERT INTO `t` VALUES (1,'ab')", "inside"},
		{"the same, and a newline", table + "INSERT INTO `t` VALUES (1,'ab')\n", "inside"},
		{"after COMMIT with no ;", table + "COMMIT", "inside"},
		{"inside a statement of a dump that is cut there", endHead + endTable("customers", true, true) + "INSERT INTO `customers` VALUES (3,", "inside"},
		{"after a whole statement", table, ""},
		{"inside a line comment", table + "-- the end", ""},
		{"inside a block comment", table + "/* the end", ""},
		{"with a DELIMITER line", table + "DELIMITER ;;\n", ""},
		{"with a DELIMITER line and no newline", table + "DELIMITER ;", ""},
		{"with nothing in it", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, st := readSQL(t, tc.sql)
			if got := endVerdictOf(t, v, st); got != tc.want {
				t.Errorf("verdict %q, want %q", got, tc.want)
			}
		})
	}
}

// A file that wasn't followed to its end gets no verdict, not even for a dump
// before the place the read stopped at: those fail closed already.
func TestEndCheckNoVerdict(t *testing.T) {
	table := endTable("customers", true, true)
	cut := endHead + table
	for name, sql := range map[string]string{
		"a head and a table": cut,
		"[cut][whole]":       cut + endHead + table + endFoot,
	} {
		t.Run(name, func(t *testing.T) {
			v, st := readSQL(t, sql)
			if got := endVerdictOf(t, v, st); got != "cut" {
				t.Fatalf("read as it is: verdict %q, want a cut", got)
			}
			none := func(what string, v *rec, st Stats) {
				t.Helper()
				if got := endVerdictOf(t, v, st); got != "" || st.CutShort || len(st.CutIn) > 0 {
					t.Errorf("%s: verdict %q, CutShort %v, in %q", what, got, st.CutShort, endIn(st))
				}
			}
			for _, end := range []string{"source more.sql\n", "\\q\n", "SET sql_mode=@unknown;\n"} {
				v, st := readSQL(t, sql+end)
				if st.Unread != 1 || !v.unread[0].ToEnd {
					t.Fatalf("%q doesn't stop the reader: %+v", end, v.unread)
				}
				none(end, v, st)
			}
			// Inside a statement of the first dump, inside one of the last, and
			// after the last statement.
			for _, at := range []int{len(cut) - 30, len(sql) - 100, len(sql) - 1} {
				v := &rec{}
				st, err := Read(context.Background(), io.MultiReader(strings.NewReader(sql[:at]), iotest.ErrReader(errors.New("made-up"))), v, testOpts())
				if !errors.Is(err, ErrRead) {
					t.Fatalf("a read error at %d: %v", at, err)
				}
				none("a read error", v, st)

				ctx, cancel := context.WithCancel(context.Background())
				rest := strings.NewReader(sql[at:])
				v = &rec{}
				st, err = Read(ctx, io.MultiReader(strings.NewReader(sql[:at]), readerFunc(func(p []byte) (int, error) {
					cancel()
					return rest.Read(p)
				})), v, testOpts())
				cancel()
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled at %d: %v", at, err)
				}
				none("a cancelled context", v, st)
			}
		})
	}
}

// What counts as a setting saved at the top of a dump: two make it judged.
func TestEndCheckSaves(t *testing.T) {
	table := endTable("customers", true, true)
	for _, tc := range []struct{ name, sets, want string }{
		{"= and @@X", "SET @a=@@sql_mode;\nSET @b=@@time_zone;\n", "cut"},
		{":= and @@SESSION.", "SET @a := @@SESSION.sql_mode, @b := @@session.time_zone;\n", "cut"},
		{"@@GLOBAL.", "SET @a = @@GLOBAL.sql_mode, @b = @@global.time_zone;\n", "cut"},
		{"literals", "SET @a = 1, @b = 'x';\n", "cut"},
		{"expressions", "SET @a = @@sql_mode + 0, @b = CONCAT(@@time_zone, '');\n", "cut"},
		{"in version comments", "/*!40101 SET @a=@@sql_mode */;\n/*M!100616 SET @b=@@note_verbosity */;\n", "cut"},
		{"after CREATE DATABASE, USE and START TRANSACTION", "CREATE DATABASE `a`;\nUSE `a`;\nSTART TRANSACTION;\nSET @a=@@sql_mode, @b=@@time_zone;\n", "cut"},
		{"none", "", ""},
		{"one", "SET @a = @@sql_mode;\n", ""},
		{"SET GLOBAL", "SET GLOBAL @a = @@sql_mode, GLOBAL @b = @@time_zone;\n", ""},
		{"one name twice", "SET @a = @@sql_mode;\nSET @A = @@time_zone;\n", ""},
		{"two names with the same first 16 bytes", "SET @OLD_CHARACTER_SET_CLIENT=@@character_set_client, @OLD_CHARACTER_SET_RESULTS=@@character_set_results;\n", ""},
		{"system variables", "SET SESSION sql_mode='', @@time_zone='+00:00', @@SESSION.unique_checks=0;\n", ""},
		{"after the first table", table + "SET @a=@@sql_mode;\nSET @b=@@time_zone;\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, st := readSQL(t, endLine+tc.sets+table)
			if got := endVerdictOf(t, v, st); got != tc.want {
				t.Errorf("verdict %q, want %q", got, tc.want)
			}
		})
	}
}

// What a file can make the end check keep is bounded.
func TestEndCheckBounds(t *testing.T) {
	saves := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "SET @v%d = 1;\n", i)
		}
		return b.String()
	}
	// The names past the first maxVars aren't kept, so putting back more of
	// them than that ends nothing.
	var backs strings.Builder
	for i := range maxVars + 1 {
		fmt.Fprintf(&backs, "SET SQL_NOTES=@v%d;\n", maxVars+i)
	}
	if _, st := readSQL(t, endLine+saves(2*maxVars+1)+endTable("customers", true, true)+backs.String()); !st.CutShort {
		t.Errorf("a name past the first %d is kept", maxVars)
	}
	var cuts strings.Builder
	for i := range maxUnreadListed + 1 {
		cuts.WriteString(endLine + saves(2) + endTable(fmt.Sprintf("t%d", i), true, false))
	}
	if _, st := readSQL(t, cuts.String()); len(st.CutIn) != maxUnreadListed {
		t.Errorf("%d tables listed, want %d", len(st.CutIn), maxUnreadListed)
	}
}

// The warnings hold nothing of the file.
func TestEndCheckWordsFixed(t *testing.T) {
	const mark = "zzcanary"
	head := endLine + "SET @" + mark + "_a=@@sql_mode, @" + mark + "_b=@@time_zone;\nCREATE DATABASE " + mark + "db;\nUSE " + mark + "db;\n"
	table := endTable(mark+"t", true, false)
	for _, tc := range []struct{ name, sql, want string }{
		{"cut", head + table, "cut"},
		{"inside", head + table + "INSERT INTO `" + mark + "t` VALUES (3,'" + mark, "inside"},
		{"both", head + table + head + table + "INSERT INTO `" + mark + "t` VALUES (3,'" + mark, "inside, cut"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, st := readSQL(t, tc.sql)
			if got := endVerdictOf(t, v, st); got != tc.want {
				t.Fatalf("verdict %q, want %q", got, tc.want)
			}
			for _, w := range v.warns {
				if strings.Contains(w, mark) {
					t.Errorf("a warning holds a name: %q", w)
				}
			}
		})
	}
}
