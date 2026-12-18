package dbconn

import (
	"errors"
	"strings"
	"testing"
)

// The words of the two refusals these tests are about.
const (
	numberRefusal    = "a number with a word right after it; put a space between them, or backticks around a name that starts with a digit"
	backslashRefusal = `a backslash outside a string; write NULL for \N, and leave out \G`
)

// refusedFor checks that checkStatement refuses q, in the words why.
func refusedFor(t *testing.T, q, why string) {
	t.Helper()
	if err := checkStatement(q, false); !errors.Is(err, ErrStatementRefused) || !strings.Contains(err.Error(), why) {
		t.Errorf("%q: %v, want a refusal for %s", q, err, why)
	}
}

// TestWordRightAfterANumber: MySQL and MariaDB read a word written straight
// after a decimal or an exponent as a word of its own, where these rules
// would take it for part of the number. So it's refused, and passes once a
// space stands between.
func TestWordRightAfterANumber(t *testing.T) {
	for _, n := range []string{"1e0", "1E5", "1e+5", "1e-5", "1.5", ".5", "5.", "1.5e3", "1.5E-3", ".5e3", "1.e3"} {
		for _, word := range []string{"x", "_x", "$x", "\xc3\xa9"} {
			refusedFor(t, "SELECT "+n+word, numberRefusal)
			if err := checkStatement("SELECT "+n+" "+word, false); err != nil {
				t.Errorf("with a space, %s %s: %v", n, word, err)
			}
		}
	}
	// An e with no digit after it is no exponent, but a word.
	for _, n := range []string{"1.e", ".5e", "1.5e+"} {
		for _, after := range []string{"", ", 2", ".x", "-- c", "/* c */", "# c"} {
			refusedFor(t, "SELECT "+n+after, numberRefusal)
		}
	}
}

// TestDotBeforeANumber: a word right after a dot is a name, digits first or
// not, only when a name ends right at the dot. Anywhere else the dot and a
// digit start a number.
func TestDotBeforeANumber(t *testing.T) {
	for _, before := range []string{"0x1aF", "0b01", "1e5", "1.5", "`t`", `"t"`, "'t'", "(1)", "t ", "t/* c */", "1.", "t.", "t.a."} {
		refusedFor(t, "SELECT "+before+".5x", numberRefusal)
		refusedFor(t, "SELECT "+before+".5e3x", numberRefusal)
	}
	refusedFor(t, "SELECT t. 1e0x", numberRefusal)
	refusedFor(t, "SELECT t./* c */1e0x", numberRefusal)
	// Two dots are one token to MariaDB, so the number starts at the 1.
	refusedFor(t, "SELECT ..1.e", numberRefusal)
}

// TestBackslashOutsideAString: MariaDB and MySQL 5.7 read \N as NULL, and
// what follows it as a word of its own. No statement needs a backslash there.
func TestBackslashOutsideAString(t *testing.T) {
	for _, q := range []string{`SELECT \N`, `SELECT \Nx`, `SELECT a FROM t\G`, `SELECT a\nFROM t`} {
		refusedFor(t, q, backslashRefusal)
	}
}

// TestNumbersAndDigitNames: numbers with no word right after them pass, and
// so do names that start with digits where the servers read a name.
func TestNumbersAndDigitNames(t *testing.T) {
	for _, q := range []string{
		"SELECT 1, 1.5, .5, 5., 1e5, 1E+5, 1e-5, 1.5e3, 1.5e-3, .5e3, 1.e3, -.5, 0x1F, 0b01",
		"SELECT 1.5 AS x, 1e5 x, (1.5), 1.5+1, 1e5*2, 1.5-1, 1.5/2, a<.5, 1.5=.5 FROM t",
		"SELECT a FROM t WHERE a BETWEEN 0.5 AND 1.5e3 OR b IN (1.5,2.5,.5) LIMIT 10",
		"SELECT 2024_sales, 2fa, 1_000, 1e, 1ea, 1e+a, 0x1z, 0X1F, 0b1a, a1e0, _1e0 FROM 2024_orders",
		"SELECT t.5x, t.1e0x, t.1.5x, 2024_sales.5x, 1e.5x, 0x1z.5x, 0X1F.5x, shop.2024_sales.2fa FROM shop.2024_sales",
		"SELECT `1e0x`, `a\\N`, '1.5x', \"1.e\" FROM t",
		"SELECT 1.5 /* 1e0x \\N */ FROM t -- 1.5x \\N",
		"SELECT 1.5 # 1.e \\N\n FROM t",
		"SELECT 1.5;",
	} {
		if err := checkStatement(q, false); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
}

// TestAgentNumbers: an agent reads the same words, which never quote its
// statement, and what they tell it to write passes.
func TestAgentNumbers(t *testing.T) {
	const canary = "zq7canary"
	for _, flavor := range []string{"mysql", "mariadb"} {
		scope := testScope(flavor)
		scope.Tables = append(scope.Tables, "2024_sales")
		for q, why := range map[string]string{
			"SELECT 1.5" + canary:                          numberRefusal,
			"SELECT '" + canary + "', 1.e FROM t":          numberRefusal,
			"SELECT " + canary + " FROM `shop`.2024_sales": numberRefusal,
			`SELECT \N` + canary:                           backslashRefusal,
			`SELECT ` + canary + ` FROM t\G`:               backslashRefusal,
		} {
			err := CheckAgentStatement(q, scope)
			if !errors.Is(err, ErrAgentStatement) || !strings.HasSuffix(err.Error(), ": "+why) {
				t.Errorf("%s: %q: %v, want a refusal for %s", flavor, q, err, why)
			}
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Errorf("%s: the refusal of %q quotes it: %v", flavor, q, err)
			}
		}
		for _, q := range []string{
			"SELECT 1.5 x, .5, 1e5, 0x1F, NULL FROM t WHERE a > 1.5e3",
			"SELECT s.5x, s.2fa FROM `shop`.`2024_sales` s",
			"SELECT 2024_sales.5x, shop.2024_sales.2fa FROM shop.2024_sales",
		} {
			if err := CheckAgentStatement(q, scope); err != nil {
				t.Errorf("%s: %q: %v", flavor, q, err)
			}
		}
	}
}
