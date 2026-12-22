package dbconn

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseGrants(t *testing.T) {
	g := ParseGrants([]string{
		"GRANT USAGE ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD " + fakeHash,
		"GRANT SELECT, SHOW VIEW ON `shop`.* TO `u`@`%`",
		"GRANT SELECT (`id`, `v`), UPDATE (`v`) ON `shop`.`t` TO `u`@`%`",
		"GRANT EXECUTE ON FUNCTION `shop`.`f` TO `u`@`%`",
		"GRANT PROCESS, FILE, BINLOG MONITOR, READ_ONLY ADMIN ON *.* TO `u`@`%` WITH GRANT OPTION",
		"GRANT BACKUP_ADMIN,SYSTEM_VARIABLES_ADMIN ON *.* TO `u`@`%`",
		"GRANT `r1`@`%`,`r2`@`%` TO `u`@`%`",
		"GRANT `kit_writer` TO `u`@`%` WITH ADMIN OPTION",
		"GRANT INSERT ON `shop`.* TO `kit_writer`",
		"GRANT SELECT ON `test\\_%`.* TO PUBLIC",
		"SET DEFAULT ROLE `kit_writer` FOR `u`@`%`",
		"REVOKE INSERT ON `shop`.* FROM `u`@`%`",
		"something else",
	})
	if len(g.Grants) != 8 {
		t.Fatalf("grants: %d, want 8: %+v", len(g.Grants), g.Grants)
	}
	if got := g.Grants[0]; got.Grantee != "`u`@`%`" || !got.Global() || !reflect.DeepEqual(got.Privileges, []string{"USAGE"}) {
		t.Errorf("the line with a password: %+v", got)
	}
	for _, gr := range g.Grants {
		if strings.Contains(gr.Grantee+gr.Target, "AAAA") {
			t.Errorf("a password hash kept in %+v", gr)
		}
	}
	if got := g.Grants[2].Privileges; !reflect.DeepEqual(got, []string{"SELECT", "UPDATE"}) {
		t.Errorf("column lists: %v", got)
	}
	if got := g.Grants[3].Target; got != "FUNCTION `shop`.`f`" {
		t.Errorf("a routine's target: %q", got)
	}
	if got := g.Grants[4]; !got.GrantOption || !reflect.DeepEqual(got.Privileges, []string{"PROCESS", "FILE", "BINLOG MONITOR", "READ_ONLY ADMIN"}) {
		t.Errorf("space-spelled privileges and the grant option: %+v", got)
	}
	if got := g.Grants[5].Privileges; !reflect.DeepEqual(got, []string{"BACKUP_ADMIN", "SYSTEM_VARIABLES_ADMIN"}) {
		t.Errorf("dynamic privileges: %v", got)
	}
	if got := g.Grants[6]; got.Grantee != "`kit_writer`" {
		t.Errorf("a role's own line: %+v", got)
	}
	if got := g.Grants[7]; got.Grantee != "PUBLIC" || got.Target != "`test\\_%`.*" {
		t.Errorf("PUBLIC's line: %+v", got)
	}
	if want := []string{"`r1`@`%`", "`r2`@`%`", "`kit_writer`"}; !reflect.DeepEqual(g.Roles, want) {
		t.Errorf("roles: %q, want %q", g.Roles, want)
	}
	if want := []string{"`kit_writer`"}; !reflect.DeepEqual(g.DefaultRoles, want) {
		t.Errorf("default roles: %q", g.DefaultRoles)
	}
	if !g.RoleAdmin {
		t.Error("a role granted WITH ADMIN OPTION isn't read")
	}
	if ParseGrants([]string{"GRANT `r1`@`%` TO `u`@`%`", "GRANT SELECT ON `shop`.* TO `u`@`%` WITH GRANT OPTION"}).RoleAdmin {
		t.Error("RoleAdmin without an ADMIN OPTION")
	}
	if len(g.Revokes) != 1 || g.Revokes[0].Target != "`shop`.*" || !reflect.DeepEqual(g.Revokes[0].Privileges, []string{"INSERT"}) {
		t.Errorf("revokes: %+v", g.Revokes)
	}
	if g.Unread != 1 {
		t.Errorf("unread: %d, want 1", g.Unread)
	}
	if got := g.On("shop"); !reflect.DeepEqual(got, []string{"BACKUP_ADMIN", "BINLOG MONITOR", "EXECUTE", "FILE", "INSERT",
		"PROCESS", "READ_ONLY ADMIN", "SELECT", "SHOW VIEW", "SYSTEM_VARIABLES_ADMIN", "UPDATE", "USAGE"}) {
		t.Errorf("On(shop): %v", got)
	}
	if got := g.On("test_eu"); !reflect.DeepEqual(got, []string{"BACKUP_ADMIN", "BINLOG MONITOR", "FILE", "PROCESS",
		"READ_ONLY ADMIN", "SELECT", "SYSTEM_VARIABLES_ADMIN", "USAGE"}) {
		t.Errorf("On(test_eu), through PUBLIC's escaped pattern: %v", got)
	}
	if got := g.On("testxeu"); strings.Contains(strings.Join(got, ","), "SELECT") {
		t.Errorf("an escaped underscore matched any character: %v", got)
	}
}

// TestGrantNames checks quoting and wildcards in a grant's database name:
// a doubled backtick is one, an unescaped _ or % is a wildcard, and a name
// may be printed unquoted.
func TestGrantNames(t *testing.T) {
	cases := []struct {
		line, database string
		covers         bool
	}{
		{"GRANT SELECT ON `we``ird`.* TO `u`@`%`", "we`ird", true},
		{"GRANT SELECT ON `we``ird`.* TO `u`@`%`", "weird", false},
		{"GRANT INSERT ON `sh_p`.* TO `u`@`%`", "shop", true},
		{"GRANT INSERT ON `sh\\_p`.* TO `u`@`%`", "shop", false},
		{"GRANT INSERT ON `sh\\_p`.* TO `u`@`%`", "sh_p", true},
		{"GRANT DELETE ON `s%`.* TO `u`@`%`", "shop", true},
		{"GRANT DELETE ON `s%`.* TO `u`@`%`", "blog", false},
		{"GRANT SELECT ON shop.* TO u@'%'", "shop", true},
		{"GRANT INSERT ON `blog`.`t` TO `u`@`%`", "shop", false},
		{"GRANT INSERT ON `SHOP`.* TO `u`@`%`", "shop", true},
		{"GRANT EXECUTE ON PROCEDURE `shop`.`p` TO `u`@`%`", "shop", true},
	}
	for _, c := range cases {
		g := ParseGrants([]string{c.line})
		if len(g.Grants) != 1 || g.Grants[0].Covers(c.database) != c.covers || (len(g.On(c.database)) > 0) != c.covers {
			t.Errorf("%s on %q: covers %v, want %v", c.line, c.database, !c.covers, c.covers)
		}
	}
}

// TestGrantsAnyName: a line is read alike whatever its names hold, in the
// quotes SHOW GRANTS puts around them: backticks, or double quotes where
// sql_mode holds ANSI_QUOTES.
func TestGrantsAnyName(t *testing.T) {
	names := []string{"orders", "price (net", "a)", "a, b", "x ON y", "x TO y", "x FROM y", "WITH GRANT OPTION", "ad\u0131", "\u0131\u015f\u0131lt\u0131l\u0131",
		"sh\u0250p", strings.Repeat("\u0250", 20), "\xe4\xe4", "we`ird", `say "hi"`, "it's", " ", "a.b", "*"}
	for _, quote := range []string{"`", `"`} {
		q := func(name string) string { return quote + strings.ReplaceAll(name, quote, quote+quote) + quote }
		to := " TO " + q("u") + "@" + q("%")
		for _, name := range names {
			g := ParseGrants([]string{
				"GRANT USAGE ON *.*" + to,
				"GRANT SELECT, INSERT ON " + q(name) + ".*" + to,
				"GRANT SELECT (" + q(name) + "), UPDATE (" + q(name) + ", " + q("b") + ") ON " + q("shop") + "." + q(name) + to,
				"GRANT EXECUTE ON PROCEDURE " + q("shop") + "." + q(name) + to,
				"GRANT DELETE ON " + q("shop") + ".* TO " + q(name) + "@" + q("%"),
				"GRANT " + q(name) + "@" + q("%") + "," + q("r2") + "@" + q("%") + to,
				"REVOKE DROP ON " + q(name) + ".* FROM " + q("u") + "@" + q("%"),
			})
			if g.Unread != 0 || len(g.Grants) != 5 || len(g.Roles) != 2 || len(g.Revokes) != 1 || g.RoleAdmin {
				t.Errorf("%s: %+v", q(name), g)
				continue
			}
			if got := g.On("shop"); !reflect.DeepEqual(got, []string{"DELETE", "EXECUTE", "SELECT", "UPDATE", "USAGE"}) && name != "*" {
				t.Errorf("%s: On(shop) is %v", q(name), got)
			}
			if got := g.Grants[1]; !got.Covers(name) || !reflect.DeepEqual(got.Privileges, []string{"SELECT", "INSERT"}) || got.Global() {
				t.Errorf("%s: its own database's line: %+v", q(name), got)
			}
			for _, gr := range g.Grants {
				if gr.GrantOption {
					t.Errorf("%s: a grant option in %+v", q(name), gr)
				}
			}
		}
	}
}

// TestGrantsUnread: a line in a shape the reader doesn't know counts as
// unread, which refuses the login, and so does one cut before its grantee.
func TestGrantsUnread(t *testing.T) {
	for _, line := range []string{
		"", "GRANT", "GRANT SELECT", "GRANT SELECT ON `shop`.*", "GRANT ON `shop`.* TO `u`@`%`", "GRANT SELECT ON `shop` TO `u`@`%`",
		"GRANT SELECT ON TO `u`@`%`", "GRANT SELECT, ON `shop`.* TO `u`@`%`", "GRANT SELECT `x` ON `shop`.* TO `u`@`%`",
		"GRANT SELECT ON `shop.* TO `u`@`%`", "GRANT SELECT (`a` ON `shop`.`t` TO `u`@`%`", "REVOKE `r1`@`%` FROM `u`@`%`",
		"GRANT SELECT ON [shop].* TO [u]@[%]", "ALTER USER `u`@`%` DEFAULT ROLE NONE",
	} {
		if g := ParseGrants([]string{line}); g.Unread != 1 || len(g.Grants)+len(g.Roles)+len(g.Revokes) > 0 {
			t.Errorf("%q: %+v, want it unread", line, g)
		}
	}
	for _, line := range []string{
		"GRANT SELECT (`price (net`), UPDATE (`ad\u0131`) ON `shop`.`t` TO `u`@`%` WITH GRANT OPTION",
		`GRANT SELECT, INSERT ON "sh\u0250p".* TO "u"@"%"`,
		"GRANT EXECUTE ON PROCEDURE `shop`.`p` TO `u`@`%`",
	} {
		for i := range len(line) {
			if g := ParseGrants([]string{line[:i]}); g.Unread != 1 && i < strings.LastIndex(line, " TO ")+len(" TO") {
				t.Errorf("%q: %+v, want it unread", line[:i], g)
			}
		}
	}
}

// TestGrantTails: what stands after the grantee never makes a line unread,
// or loses a privilege the scan warns of. An older server prints an account
// without escaping its quote.
func TestGrantTails(t *testing.T) {
	for _, to := range []string{`'o\'brien'@'%'`, `'o''brien'@'%'`, `'o'brien'@'%'`, `'back\'@'%'`, "`o'brien`@`%`", "u@localhost", "u@10.0.0.%", "PUBLIC"} {
		for _, tail := range []string{"", ";", " ", " IDENTIFIED BY PASSWORD '" + fakeHash + "'", ` IDENTIFIED VIA pam USING 'it\'s'`, ` IDENTIFIED VIA pam USING 'it's'`,
			` REQUIRE SUBJECT '/CN=O\'Brien'`, " REQUIRE SSL WITH MAX_USER_CONNECTIONS 5", " AS `root`@`localhost` WITH ROLE NONE"} {
			for _, option := range []bool{false, true} {
				grant, role := "GRANT SELECT, INSERT ON `shop`.* TO "+to+tail, "GRANT `r1` TO "+to+tail
				if option {
					grant, role = grant+" WITH GRANT OPTION", role+" WITH ADMIN OPTION"
				}
				g := ParseGrants([]string{grant, role})
				if g.Unread != 0 || len(g.Grants) != 1 || !reflect.DeepEqual(g.Roles, []string{"`r1`"}) || g.Grants[0].GrantOption != option || g.RoleAdmin != option {
					t.Errorf("%s: %+v", grant, g)
					continue
				}
				if strings.Contains(g.Grants[0].Grantee, "AAAA") {
					t.Errorf("a password hash kept in %+v", g.Grants[0])
				}
				if got := WritePrivileges([]string{grant}, "shop"); !reflect.DeepEqual(got, []string{"INSERT"}) {
					t.Errorf("%s: %v", grant, got)
				}
			}
		}
	}
}

// TestGrantKinds: a grant on an object of any kind belongs to the database in
// the object's name, whether the reader knows the kind or not.
func TestGrantKinds(t *testing.T) {
	for _, kind := range []string{"", "TABLE ", "FUNCTION ", "PROCEDURE ", "PACKAGE ", "PACKAGE BODY ", "LIBRARY ", "EVENT ", "SOMETHING NEW "} {
		for _, target := range []string{"`shop`.`x`", `"shop"."x"`, "shop.x"} {
			g := ParseGrants([]string{"GRANT ALTER ROUTINE ON " + kind + target + " TO `u`@`%`"})
			if got := g.On("shop"); g.Unread != 0 || !reflect.DeepEqual(got, []string{"ALTER ROUTINE"}) || len(g.On("blog")) > 0 {
				t.Errorf("%s%s: %+v", kind, target, g)
			}
		}
	}
}
