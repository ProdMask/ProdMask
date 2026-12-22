package dbconn

import (
	"slices"
	"sort"
	"strings"
)

// Grant is one GRANT … ON … TO … line of SHOW GRANTS: privileges on a
// target, given to a grantee.
type Grant struct {
	// Privileges are upper-cased, with runs of spaces made one and column
	// lists dropped: SELECT, SHOW VIEW, BINLOG MONITOR, SYSTEM_VARIABLES_ADMIN.
	Privileges []string
	// Target is the line's target as written: *.*, `shop`.*, `shop`.`t`,
	// FUNCTION `shop`.`f`, or an account for PROXY.
	Target string
	// Grantee is the account, role or PUBLIC the line gives to, as written.
	Grantee string
	// GrantOption marks WITH GRANT OPTION.
	GrantOption bool
}

// Grants is SHOW GRANTS' output, parsed. Its lines never leave it: MariaDB
// prints the account's password hash in them.
type Grants struct {
	Grants []Grant
	// Revokes are MySQL's partial revokes, REVOKE … ON … FROM … lines.
	Revokes []Grant
	// Roles are the role-granting lines' roles, as written: those granted to
	// the account and to its roles.
	Roles []string
	// DefaultRoles are the roles of MariaDB's SET DEFAULT ROLE line.
	DefaultRoles []string
	// RoleAdmin is set by a role-granting line WITH ADMIN OPTION: the login
	// can grant those roles to other accounts.
	RoleAdmin bool
	// Unread counts the lines of no shape it knows.
	Unread int
}

// ParseGrants reads SHOW GRANTS lines. Every GRANT … ON … TO … line counts,
// whatever its grantee: SHOW GRANTS lists an active role's privileges
// either merged into the account's own line (MySQL) or as the role's own
// lines (MariaDB), and a role that isn't active shows no privilege line.
func ParseGrants(lines []string) Grants {
	var g Grants
	for _, line := range lines {
		if !g.read(line) {
			g.Unread++
		}
	}
	return g
}

// read adds one line, or reports false for one of no shape it knows. What
// follows the grantee's TO needn't be: older servers don't escape a quote
// there.
func (g *Grants) read(line string) bool {
	toks, end := grantTokens(line)
	first, by := 1, "TO"
	switch {
	case word(toks, 0, "GRANT"):
	case word(toks, 0, "REVOKE"):
		by = "FROM"
	case word(toks, 0, "SET") && word(toks, 1, "DEFAULT") && word(toks, 2, "ROLE"):
		first, by = 3, "FOR"
	default:
		return false
	}
	to := keyword(toks, first, by)
	if to < 0 {
		return false
	}
	may := func(option string) bool { // WITH GRANT OPTION or WITH ADMIN OPTION
		return keyword(toks, to, option) >= 0 && keyword(toks, to, "OPTION") >= 0 || strings.Contains(upper(line[end:]), option+" OPTION")
	}
	on := keyword(toks[:to], first, "ON")
	if on < 0 {
		switch by {
		case "TO":
			g.Roles = append(g.Roles, roleList(line, toks[first:to])...)
			g.RoleAdmin = g.RoleAdmin || may("ADMIN")
		case "FOR":
			g.DefaultRoles = append(g.DefaultRoles, roleList(line, toks[first:to])...)
		}
		return by != "FROM"
	}
	privs, ok := privileges(toks[first:on])
	// PROXY's target is an account, and any other's names a database.
	if _, named := grantDatabase(toks[on+1 : to]); !ok || by == "FOR" || !named && !slices.Contains(privs, "PROXY") {
		return false
	}
	gr := Grant{privs, strings.TrimSpace(line[toks[on].end:toks[to].start]), grantee(line[toks[to].end:]), by == "TO" && may("GRANT")}
	if by == "FROM" {
		g.Revokes = append(g.Revokes, gr)
	} else {
		g.Grants = append(g.Grants, gr)
	}
	return true
}

// grantToken is a word, a quoted name or one other character of a SHOW
// GRANTS line.
type grantToken struct {
	text       string // a word upper-cased, or a name without its quotes
	name       bool   // it's in quotes: a name or a string
	start, end int
}

// grantTokens splits a SHOW GRANTS line, up to a quote that isn't closed, at
// end. Names stand in backticks, in double quotes where sql_mode holds
// ANSI_QUOTES, or bare, and may hold anything.
func grantTokens(line string) (toks []grantToken, end int) {
	for i := 0; i < len(line); {
		c, start := line[i], i
		i++
		switch {
		case c == '`' || c == '"' || c == '\'':
			for ; ; i++ {
				if i >= len(line) {
					return toks, start
				}
				if c == '\'' && line[i] == '\\' || line[i] == c && i+1 < len(line) && line[i+1] == c {
					i++
				} else if line[i] == c {
					break
				}
			}
			i++
			quote := string(c)
			toks = append(toks, grantToken{strings.ReplaceAll(line[start+1:i-1], quote+quote, quote), true, start, i})
		case wordByte(c):
			for i < len(line) && wordByte(line[i]) {
				i++
			}
			toks = append(toks, grantToken{upper(line[start:i]), false, start, i})
		case c != ' ':
			toks = append(toks, grantToken{string(c), false, start, i})
		}
	}
	return toks, len(line)
}

// word reports whether the token at i is a word outside quotes, or another
// character.
func word(toks []grantToken, i int, text string) bool {
	return i >= 0 && i < len(toks) && !toks[i].name && toks[i].text == text
}

// keyword finds a word outside quotes and column lists, or returns -1.
func keyword(toks []grantToken, from int, text string) int {
	depth := 0
	for i := from; i < len(toks); i++ {
		switch {
		case word(toks, i, "("):
			depth++
		case word(toks, i, ")"):
			depth--
		case depth == 0 && word(toks, i, text):
			return i
		}
	}
	return -1
}

// privileges reads a line's privileges, without their column lists. ok is
// false where something else stands among them.
func privileges(toks []grantToken) (out []string, ok bool) {
	var words []string
	depth := 0
	for i := 0; i <= len(toks); i++ {
		switch {
		case word(toks, i, "("):
			depth++
		case word(toks, i, ")"):
			depth--
		case depth > 0 && i < len(toks):
		case i == len(toks) || word(toks, i, ","):
			if len(words) == 0 {
				return nil, false
			}
			out, words = append(out, strings.Join(words, " ")), nil
		case toks[i].name || !wordByte(toks[i].text[0]):
			return nil, false
		default:
			words = append(words, toks[i].text)
		}
	}
	return out, depth == 0
}

// roleList reads a role-granting line's roles, as written.
func roleList(line string, toks []grantToken) []string {
	var out []string
	for i := 0; i < len(toks); i++ {
		start := i
		for i < len(toks) && !word(toks, i, ",") {
			i++
		}
		if i > start {
			out = append(out, line[toks[start].start:toks[i-1].end])
		}
	}
	return out
}

// grantee is what follows TO or FROM, up to IDENTIFIED, REQUIRE or WITH, so
// that no password's hash is kept.
func grantee(s string) string {
	up := upper(s)
	end := len(s)
	for _, kw := range []string{" IDENTIFIED ", " REQUIRE ", " WITH ", " PASSWORD "} {
		if i := strings.Index(up, kw); i >= 0 && i < end {
			end = i
		}
	}
	return strings.TrimSpace(s[:end])
}

// grantDatabase is the database a grant's target names, as a pattern, or *
// for every one: *.*, `shop`.*, `shop`.`orders`, or a name after the kind of
// object it is, as in FUNCTION `shop`.`f`. ok is false for any other shape.
func grantDatabase(toks []grantToken) (database string, ok bool) {
	dot := len(toks) - 2
	if dot < 1 || !word(toks, dot, ".") {
		return "", false
	}
	isName := func(i int) bool { return toks[i].name || toks[i].text == "*" || wordByte(toks[i].text[0]) }
	for _, kind := range toks[:dot-1] {
		if kind.name || !wordByte(kind.text[0]) {
			return "", false
		}
	}
	return toks[dot-1].text, isName(dot-1) && isName(dot+1)
}

// grantCovers reports whether a grant target such as *.*, `shop`.* or
// `shop`.`orders` applies to the database.
func grantCovers(target, database string) bool {
	toks, _ := grantTokens(target)
	db, ok := grantDatabase(toks)
	return ok && (db == "*" || grantPattern(db).MatchString(database))
}

// On returns the privileges of the grants that reach the database: on *.*,
// on the database by its pattern, or on its tables, columns or routines.
// Sorted, each once.
func (g Grants) On(database string) []string {
	found := map[string]bool{}
	for _, gr := range g.Grants {
		if !grantCovers(gr.Target, database) {
			continue
		}
		for _, p := range gr.Privileges {
			found[p] = true
		}
	}
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Covers reports whether a grant's target reaches the database: *.*, the
// database by its pattern, or one of its tables or routines.
func (gr Grant) Covers(database string) bool { return grantCovers(gr.Target, database) }

// Global reports whether a grant's target is the whole server, *.*.
func (gr Grant) Global() bool {
	t := strings.TrimSpace(gr.Target)
	return t == "*.*" || t == "*"
}
