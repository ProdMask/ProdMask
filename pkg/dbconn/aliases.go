package dbconn

import (
	"slices"
	"strings"
)

// Aliases are the names a statement gives what it reads, for tying a result
// column's table alias, as the driver reports it, to a table. Its keys are
// lower case.
type Aliases struct {
	// Tables maps each alias, or table named without one, to the base table
	// it names as written, or to "" for a derived table, a CTE or an
	// information_schema table. DUAL by itself is no table, and has no key.
	Tables map[string]string
	// Twice holds the names defined more than once, as by a subquery
	// reusing an outer alias, and the names that stand bare more than once
	// (see collectAliases): a column tied to one can't be placed by it alone.
	Twice map[string]bool
	// Mixed holds the names among Twice that the statement gives to more than
	// one thing, as to two tables. Any other stands for one table each time,
	// as far as the walk reads the statement.
	Mixed map[string]bool
	// Read lists the base tables the statement reads, each once, as
	// written, those of its subqueries and derived tables included, and a
	// name a CTE shares with a table. It holds no information_schema table
	// and no DUAL by itself.
	Read []string
	// InformationSchemaOnly marks a statement whose every table reference
	// is in information_schema, and which calls no function by a qualified
	// name (a stored one): its result is the schema's metadata.
	InformationSchemaOnly bool
	// Names are the statement's names outside each information_schema.x
	// pair, lower-cased, for a check against the session's tables that
	// doesn't rest on the walk having read every form.
	Names map[string]bool
	// CTEs are the names of the statement's CTEs, lower-cased.
	CTEs map[string]bool
	// DottedLabels are the statement's quoted texts that hold a dot, each
	// of which may be a column's label: lower-cased, without the spaces
	// before them, a long one also as the servers cut it. The driver's name
	// for a column so labelled can't be told from a table's alias, a dot
	// and a column. Any string counts, since the servers also name a column
	// after one that stands alone, or after a character set's name.
	DottedLabels map[string]bool
	// cols is the walk of the select lists that Sources answers from
	// (columns.go); nil for the statement rules.
	cols *columns
}

// clauseEnds are the words that end a FROM list at its depth, where they
// start their clause (clauseAt).
var clauseEnds = wordSet(`WHERE GROUP HAVING ORDER LIMIT WINDOW UNION INTERSECT EXCEPT INTO LOCK PROCEDURE`)

// fromFunctions take FROM between their arguments: EXTRACT(YEAR FROM d),
// TRIM(' ' FROM s), SUBSTRING(s FROM 2) and their synonyms.
var fromFunctions = wordSet(`EXTRACT TRIM SUBSTRING SUBSTR MID TRIM_ORACLE SUBSTR_ORACLE`)

// setOpStarts are the words that may follow a set operator, beside '('.
var setOpStarts = wordSet(`SELECT ALL DISTINCT TABLE VALUES WITH`)

// clauseAt reports whether the word at k starts its clause. MariaDB and
// MySQL 5.7 reserve no WINDOW, and MySQL 5.7 no INTERSECT or EXCEPT, so
// there a column may have the name: only WINDOW w AS ( starts a window
// clause, and only a query after it makes INTERSECT or EXCEPT an operator.
func clauseAt(toks []stmtToken, k int) bool {
	next := tokenAt(toks, k+1)
	switch tokenAt(toks, k).text {
	case "WINDOW":
		return isName(next) && tokenAt(toks, k+2).word("AS") && tokenAt(toks, k+3).is('(')
	case "INTERSECT", "EXCEPT":
		return next.is('(') || next.kind == tokWord && setOpStarts[next.text]
	}
	return true
}

// StatementAliases collects a statement's aliases from its tokens: a table
// after FROM, JOIN, a comma of a FROM list or TABLE, with an optional AS
// and an alias; a derived table's closing parenthesis and alias; a CTE's
// name. A name it can't place isn't added, so a column tied to it reads as
// computed. It also walks the select lists, for Sources. A statement the
// tokenizer refuses gives no aliases.
func StatementAliases(query string) Aliases {
	toks, err := statementTokens(query)
	if err != nil {
		return Aliases{Tables: map[string]string{}, Twice: map[string]bool{}}
	}
	toks = memberNames(toks)
	al, quals := collectAliases(toks)
	al.cols = newColumns(query, toks, al, quals)
	al.DottedLabels = dottedLabels(toks)
	return al
}

// memberNames makes each word glued to a dot or an @ a name, as both
// servers read it, whatever keyword it spells: s.group, m.from, @limit.
// After a space or a comment the servers look keywords up again: in @a.
// FROM t, the dot ends the variable's name and FROM is a keyword. A word
// glued to a number's dot, as in 1.FROM, is refused (statementTokens).
func memberNames(toks []stmtToken) []stmtToken {
	out := slices.Clone(toks)
	for k, t := range toks {
		if prev := tokenAt(toks, k-1); t.kind == tokWord && t.glued && (prev.is('.') || prev.is('@')) {
			out[k].kind = tokQuoted
		}
	}
	return out
}

// collectAliases is StatementAliases on tokens. It also returns the tokens
// that stand as the database part of a table reference: x in FROM x.y,
// TABLE x.y and DESCRIBE x.y. The agent rules mark SHOW's own (showName).
//
// As a backstop for forms it doesn't read, a name tied to a base table that
// stands bare (neither before nor after a dot) more than once is marked
// Twice: an alias is defined bare and used before a dot, so two bare stands
// may be two definitions. A column named like an alias is marked too, which
// only makes the alias's columns read as computed. A CTE's or derived
// table's name is never tied, so it needs no mark.
func collectAliases(toks []stmtToken) (Aliases, map[int]bool) {
	al := Aliases{Tables: map[string]string{}, Twice: map[string]bool{}, Mixed: map[string]bool{}}
	quals := map[int]bool{}
	at := func(k int) stmtToken {
		if k < 0 || k >= len(toks) {
			return stmtToken{}
		}
		return toks[k]
	}
	define := func(name, table string) {
		key := strings.ToLower(name)
		if before, ok := al.Tables[key]; ok {
			al.Twice[key] = true
			al.Mixed[key] = al.Mixed[key] || !strings.EqualFold(before, table)
		}
		al.Tables[key] = table
	}
	aliasAt := func(j int) (string, int) {
		if at(j).word("AS") {
			j++
		}
		if n := at(j); isName(n) && !(n.kind == tokWord && notAliases[n.text]) {
			return n.raw, j + 1
		}
		return "", j
	}
	// skipHints steps past a table's index hints, such as USE INDEX FOR
	// ORDER BY (i), whose ORDER would otherwise end the FROM list.
	skipHints := func(j int) int {
		for (at(j).word("USE") || at(j).word("FORCE") || at(j).word("IGNORE")) && (at(j+1).word("INDEX") || at(j+1).word("KEY")) {
			h := j + 2
			if at(h).word("FOR") {
				if at(h+1).word("ORDER") || at(h+1).word("GROUP") {
					h++
				}
				h += 2
			}
			if !at(h).is('(') {
				break
			}
			j = skipGroup(toks, h)
		}
		return j
	}

	// CTE names first, so a FROM naming one reads it as no base table.
	ctes := map[string]bool{}
	for k := range toks {
		if !toks[k].word("WITH") || at(k+1).word("ROLLUP") {
			continue
		}
		j := k + 1
		if at(j).word("RECURSIVE") {
			j++
		}
		for isName(at(j)) {
			ctes[strings.ToLower(at(j).raw)] = true
			define(at(j).raw, "")
			j++
			if at(j).is('(') {
				j = skipGroup(toks, j)
			}
			if !at(j).word("AS") || !at(j+1).is('(') {
				break
			}
			j = skipGroup(toks, j+1)
			if !at(j).is(',') {
				break
			}
			j++
		}
	}

	read := map[string]bool{}
	infoRefs, otherRefs := 0, 0
	// What a '(' opens: a derived table or JSON_TABLE's columns, after which
	// an alias may stand, or a parenthesised join.
	derived, fromParen := map[int]bool{}, map[int]bool{}
	// ref reads one table reference at j and returns where the walk goes
	// on: past a table, its alias and its index hints, or at a parenthesis
	// it marked.
	ref := func(j int) int {
		if at(j).is('{') && isName(at(j+1)) { // {OJ …}; MariaDB takes any word
			j += 2
		}
		if at(j).word("LATERAL") {
			j++
		}
		t := at(j)
		switch {
		case t.is('('):
			// Two parentheses may open either: ((SELECT 1) UNION SELECT 2) d
			// or ((SELECT 1) a JOIN b).
			first := at(j + 1)
			query := first.word("SELECT") || first.word("WITH") || first.word("VALUES") || first.word("TABLE")
			derived[j], fromParen[j] = query || first.is('('), !query
			return j
		case t.word("JSON_TABLE") && at(j+1).is('('):
			derived[j+1] = true
			return j + 1
		case isName(t):
			name, end := t.raw, j+1
			if at(j+1).is('.') && isName(at(j+2)) {
				quals[j] = true
				name, end = at(j+2).raw, j+3
			}
			info := end == j+3 && strings.EqualFold(t.raw, "information_schema")
			if info {
				infoRefs++
			} else {
				otherRefs++
			}
			if end == j+1 && t.word("DUAL") {
				// Both servers read DUAL by itself as no table. Quoted, or
				// after a database's name, it can name one.
				_, after := aliasAt(end)
				return skipHints(after)
			}
			key := strings.ToLower(name)
			target := name
			if ctes[key] || info {
				target = ""
			}
			// A CTE's name may also be a table's, read inside its own
			// definition: it stays a candidate.
			if !info && !read[key] {
				read[key] = true
				al.Read = append(al.Read, name)
			}
			if at(end).word("PARTITION") && at(end+1).is('(') {
				end = skipGroup(toks, end+1)
			}
			alias, after := aliasAt(end)
			switch {
			case alias != "":
				define(alias, target)
			case target != "" || info:
				define(name, target)
			}
			return skipHints(after)
		}
		return j
	}

	depth, inFrom := 0, map[int]bool{}
	var open []int
	// argFrom reports a FROM between a function's arguments: its innermost
	// parenthesis follows the function's name. A FROM clause inside such a
	// function stands in a subquery's own parentheses.
	argFrom := func() bool {
		if len(open) == 0 {
			return false
		}
		f := at(open[len(open)-1] - 1)
		return f.kind == tokWord && fromFunctions[f.text]
	}
	for k := 0; k < len(toks); {
		t := toks[k]
		switch {
		case t.is('('):
			open = append(open, k)
			depth++
			if fromParen[k] {
				inFrom[depth] = true
				k = max(ref(k+1), k+1)
				continue
			}
			k++
		case t.is(')'):
			delete(inFrom, depth)
			depth--
			opened := -1
			if len(open) > 0 {
				opened, open = open[len(open)-1], open[:len(open)-1]
			}
			k++
			if derived[opened] {
				alias, end := aliasAt(k)
				if alias != "" {
					define(alias, "")
				}
				k = end
			}
		case t.word("FROM") && !argFrom() && !nthFrom(toks, k):
			inFrom[depth] = true
			k = max(ref(k+1), k+1)
		case inFrom[depth] && (t.word("JOIN") || t.word("STRAIGHT_JOIN") || t.is(',')):
			k = max(ref(k+1), k+1)
		case isTable(toks, k):
			k = max(ref(k+1), k+1)
		case (t.word("DESCRIBE") || t.word("DESC") || t.word("EXPLAIN")) && isName(at(k+1)) && at(k+2).is('.') && isName(at(k+3)):
			// DESCRIBE or EXPLAIN x.y, a table's columns.
			quals[k+1] = true
			k++
		case t.kind == tokWord && clauseEnds[t.text] && clauseAt(toks, k):
			delete(inFrom, depth)
			k++
		default:
			k++
		}
	}

	bare := map[string]int{}
	for k, t := range toks {
		if isName(t) && !at(k-1).is('.') && !at(k+1).is('.') {
			bare[strings.ToLower(t.raw)]++
		}
	}
	for key, table := range al.Tables {
		if table != "" && bare[key] > 1 {
			al.Twice[key] = true
		}
	}
	al.Names = map[string]bool{}
	qualifiedCall := false
	for k, t := range toks {
		if !isName(t) {
			continue
		}
		if !(strings.EqualFold(t.raw, "information_schema") && at(k+1).is('.') ||
			at(k-1).is('.') && strings.EqualFold(at(k-2).raw, "information_schema")) {
			al.Names[strings.ToLower(t.raw)], al.Names[foldName(t.raw)] = true, true
		}
		if at(k+1).is('.') && isName(at(k+2)) && at(k+3).is('(') {
			qualifiedCall = true
		}
	}
	al.CTEs = ctes
	al.InformationSchemaOnly = infoRefs > 0 && otherRefs == 0 && !qualifiedCall
	return al, quals
}

// nthFrom reports the FROM FIRST or FROM LAST of NTH_VALUE(x, n) at token
// k, before OVER, RESPECT NULLS or IGNORE NULLS: it's part of the function,
// and starts no FROM clause.
func nthFrom(toks []stmtToken, k int) bool {
	at := func(j int) stmtToken { return tokenAt(toks, j) }
	return at(k).word("FROM") && (at(k+1).word("FIRST") || at(k+1).word("LAST")) &&
		(at(k+2).word("OVER") || (at(k+2).word("RESPECT") || at(k+2).word("IGNORE")) && at(k+3).word("NULLS"))
}

// isTable reports TABLE t at token k: the statement, or one in a union or a
// subquery.
func isTable(toks []stmtToken, k int) bool {
	prev := tokenAt(toks, k-1)
	return tokenAt(toks, k).word("TABLE") && !prev.word("CREATE") && !prev.word("SHOW") && isName(tokenAt(toks, k+1))
}

// tokenAt is token k, or none past either end.
func tokenAt(toks []stmtToken, k int) stmtToken {
	if k < 0 || k >= len(toks) {
		return stmtToken{}
	}
	return toks[k]
}

// LeadingWord is a statement's first keyword, upper-cased, comments and
// parentheses before it skipped; "" when the statement can't be read.
func LeadingWord(query string) string {
	toks, err := statementTokens(query)
	if err != nil {
		return ""
	}
	for _, t := range toks {
		if t.kind == tokWord {
			return t.text
		}
		if !t.is('(') {
			return ""
		}
	}
	return ""
}
