package dbconn

import (
	"slices"
	"strings"
)

// longName is the length, in bytes, from which a column's name may be one
// the server cut: both servers cut a name at about 256 characters.
const longName = 250

// Sources gives the names a result column may be made from, from the
// statement's text alone: name is the driver's name for the column, as
// ColumnsWithAlias gives it. from holds names lower-cased, and "*" for a
// column that may be made from any column. ends are the columns among them
// that nothing in the statement defines. Each should be a column of a table
// the statement reads: one that isn't shows the walk missed something, and
// the result column may be made from any.
//
// The answer errs towards more. A label is made from every item that has
// it, wherever it stands; a union's columns aren't matched by position, so
// the first branch's are made from everything a later branch selects; and a
// name that the server may have cut counts as any column. So does every
// column of a statement that sets a user variable, which can carry a value
// to any of them, and of one whose select lists the walk misread.
func (al Aliases) Sources(name string) (from, ends map[string]bool) {
	from, ends, _ = al.sources(name)
	return from, ends
}

// sources is Sources, with the steps it took.
func (al Aliases) sources(name string) (from, ends map[string]bool, steps int) {
	c := al.cols
	if c == nil || c.any || len(name) >= longName {
		return map[string]bool{"*": true}, nil, 0
	}
	// The driver gives a table's alias, a dot and a label as one string, as
	// it gives a label or an expression that holds a dot.
	own := name
	if _, label, ok := strings.Cut(name, "."); ok {
		own = label
	}
	names := []string{strings.ToLower(name), strings.ToLower(own)}
	// The names in its text count too: a label, even a constant's, can't
	// vouch for an expression of the same text.
	toks, _ := statementTokens(name)
	for k := range toks {
		names = append(names, tokenNames(toks, k)...)
	}
	from, ends, steps = c.follow(names)
	if len(c.defined[foldName(name)])+len(c.defined[foldName(own)]) == 0 {
		ends[strings.ToLower(own)] = true
	}
	return from, ends, steps
}

// Renames gives the names in the items that the statement gives a label to
// which isn't their column's own, as autoload in o.autoload AS option_name. A
// column that the server ties to a table under that label may be one of them.
func (al Aliases) Renames(label string) map[string]bool {
	names := map[string]bool{}
	if al.cols == nil {
		return names
	}
	for _, n := range al.cols.defined[foldName(label)] {
		if item := al.cols.nodes[n]; item.item {
			for _, token := range al.cols.names[item.start:item.end] {
				for _, name := range token {
					names[name] = true
				}
			}
		}
	}
	return names
}

// columns is what a statement's select lists say of where its result's
// columns come from: each name they give a column, and what it may be made
// from. StatementAliases builds it, for Sources; the statement rules never
// do.
//
// A label leads to parts of the statement, not to names, so that building
// it and each answer stay linear in the tokens, however deep they nest:
// each part is read once, and leads to the parts inside and around it.
type columns struct {
	query  string
	toks   []stmtToken
	names  [][]string // what tokenNames gives each token
	opens  []int32    // the node of the parentheses a '(' opens, or 0
	nodes  []colNode  // the statement, its parentheses, then what they hold
	labels map[string][]colRef
	// defined leads from each label to the nodes that give it to a column,
	// but for an item that only passes a column on under its own name. ends
	// marks the tokens that name a column no node defines.
	defined map[string][]int32
	ends    []bool
	marker  []colRef // what every column may be made from: see scan
	any     bool     // every column may be made from any: see Sources
	// recursive marks a WITH RECURSIVE.
	recursive bool
	steps     int // taken to build it
}

// colNode is a run of the statement's tokens: the statement itself, a pair
// of parentheses, an item, a list (a select list, a VALUES with its rows,
// or a TABLE), or a later branch of a set operator. The statement and each
// pair of parentheses are also their own first branch.
type colNode struct {
	start, end    int
	parent        int32 // the branch that holds it, or -1
	next          int32 // a branch's next one, after a set operator, or 0
	lists, groups []int32
	item          bool  // a select list's item
	later         bool  // a later branch
	hasList       bool  // a list stands in it, at any depth
	json          int32 // the JSON_TABLE that holds a COLUMNS list
	cte           bool  // a CTE's body that a column list names
}

// colRef is something a label may be made from.
type colRef struct {
	kind colRefKind
	node int32
}

type colRefKind uint8

const (
	refNames    colRefKind = iota // the names in a node
	refBranches                   // the names in the lists of a branch and those after it, at any depth
	refAfter                      // the branches after the one a node is or stands in, at each level
)

// selectModifiers may stand between SELECT and the first item.
var selectModifiers = wordSet(`ALL DISTINCT DISTINCTROW HIGH_PRIORITY STRAIGHT_JOIN SQL_SMALL_RESULT SQL_BIG_RESULT
	SQL_BUFFER_RESULT SQL_CACHE SQL_NO_CACHE SQL_CALC_FOUND_ROWS`)

// literals are bare words that are values, or stand before one, and name no
// column.
var literals = wordSet(`NOT BINARY NULL TRUE FALSE CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP LOCALTIME LOCALTIMESTAMP
	UTC_DATE UTC_TIME UTC_TIMESTAMP`)

// minusBefore are the words before which MINUS is a set operator.
var minusBefore = wordSet(`SELECT VALUES TABLE WITH ALL DISTINCT`)

// newColumns reads a statement's select lists. quals are the tokens that
// stand as the database part of a table's name (collectAliases).
func newColumns(query string, toks []stmtToken, al Aliases, quals map[int]bool) *columns {
	c := &columns{query: query, toks: toks, names: make([][]string, len(toks)), opens: make([]int32, len(toks)),
		nodes:  []colNode{{end: len(toks), parent: -1}},
		labels: map[string][]colRef{}, defined: map[string][]int32{}, ends: make([]bool, len(toks))}
	open := []int32{0}
	for k, t := range toks {
		c.steps++
		c.names[k] = tokenNames(toks, k)
		switch table := strings.ToLower(c.at(k - 2).raw); {
		case t.is('('):
			c.opens[k] = c.node(colNode{start: k + 1, end: len(toks)})
			open = append(open, c.opens[k])
		case t.is(')') && len(open) > 1:
			c.nodes[open[len(open)-1]].end = k
			open = open[:len(open)-1]
		case t.is(':') && c.at(k+1).is('='):
			c.any = true
		case t.word("RECURSIVE") && c.at(k-1).word("WITH"):
			c.recursive = true
		case c.at(k-1).is('.') && isColumn(t) && isName(c.at(k-2)) && !c.at(k+1).is('.') && !c.at(k+1).is('('):
			// A base table's own column needs no definition, and @@session.x is
			// none.
			c.ends[k] = !quals[k-2] && !c.at(k-3).is('@') && (al.Tables[table] == "" || al.Twice[table])
		}
	}
	// Parentheses come after those that hold them.
	for g := range len(c.nodes) {
		c.scan(int32(g))
	}
	// What defines a column stands outside its use: UPPER(x.v) AS v says
	// nothing of x.v. A recursive CTE's later branches stand outside its first,
	// whose columns they read.
	for k := range toks {
		c.ends[k] = c.ends[k] && !slices.ContainsFunc(c.defined[foldName(toks[k].raw)], func(n int32) bool {
			end := c.nodes[n].end
			if next := c.nodes[n].next; next > 0 && c.recursive && c.nodes[n].cte {
				end = c.nodes[next].start
			}
			return k < c.nodes[n].start || k >= end
		})
	}
	return c
}

// isValue reports a bare word that's a value: a whole number, NULL and so
// on.
func isValue(t stmtToken) bool { return t.kind == tokWord && (literals[t.text] || allDigits(t.text)) }

// isColumn reports a token that names a column where the grammar takes one:
// a name that's no value, such as 5e3 in 1.5e3 or, by default, a text in
// double quotes.
func isColumn(t stmtToken) bool {
	return isName(t) && !isValue(t) && !t.double && (t.raw == "" || t.raw[0] < '0' || t.raw[0] > '9')
}

func (c *columns) node(n colNode) int32 {
	c.nodes = append(c.nodes, n)
	return int32(len(c.nodes) - 1)
}

func (c *columns) at(k int) stmtToken { return tokenAt(c.toks, k) }

// opened is the node of the parentheses the '(' at token k opens, or 0.
func (c *columns) opened(k int) int32 {
	if k < len(c.opens) {
		return c.opens[k]
	}
	return 0
}

// tokenNames are the names token k stands for: its own, lower-cased, unless
// it's a value, or a function's or a keyword before '('; and "*", any
// column, for a * that stands for a table's columns, for TABLE t, and for a
// name the server may have cut or made up (Name_exp_1).
func tokenNames(toks []stmtToken, k int) []string {
	t, prev := toks[k], tokenAt(toks, k-1)
	switch {
	case isTable(toks, k),
		t.is('*') && (prev.is(',') || prev.is('.') || prev.word("SELECT") || prev.kind == tokWord && selectModifiers[prev.text]):
		return []string{"*"}
	case !isName(t) || isValue(t) || tokenAt(toks, k+1).is('('):
		return nil
	}
	name := strings.ToLower(t.raw)
	if len(name) >= longName || strings.HasPrefix(name, "name_exp_") {
		return []string{name, "*"}
	}
	return []string{name}
}

// scan reads what stands directly in the statement or a pair of
// parentheses, g: its branches, their lists, and the lists' items.
//
// The result's columns take the first branch's names. Where the walk can't
// tell one, as for a *, a TABLE or a VALUES, the marker leads every column
// to the branches after it, and to the names in a VALUES.
func (c *columns) scan(g int32) {
	branch, end := g, c.nodes[g].end
	list, item := int32(0), 0 // the list being read, or 0, and where its item starts
	for k := c.nodes[g].start; k <= end; k++ {
		c.steps++
		if in := c.opened(k); in > 0 {
			c.nodes[in].parent = branch
			c.nodes[branch].groups = append(c.nodes[branch].groups, in)
			c.columnLists(k, g, in)
			k = c.nodes[in].end
			continue
		}
		t, reading := c.at(k), list > 0
		if ends := c.endsList(k); reading && (ends || t.is(',')) {
			c.addItem(branch, item, k)
			item = k + 1
			if ends {
				c.nodes[list].end = k
				list = 0
			}
		}
		switch {
		case list > 0:
		case t.word("SELECT"), t.word("VALUES"):
			list, item = c.addList(branch, k, end), k+1
			for m := c.at(item); t.word("SELECT") && m.kind == tokWord && selectModifiers[m.text]; m = c.at(item) {
				item++
			}
			if t.word("VALUES") {
				c.marker = append(c.marker, colRef{refNames, list}, colRef{refAfter, branch})
			}
		case isTable(c.toks, k):
			c.addList(branch, k, k+1)
			c.marker = append(c.marker, colRef{refAfter, branch})
		case c.isSetOp(k):
			next := c.node(colNode{start: k, parent: c.nodes[g].parent, later: true})
			c.nodes[branch].next = next
			branch = next
		case t.word("FROM") && !reading && !nthFrom(c.toks, k) && (c.nodes[branch].later || len(c.nodes[branch].lists) > 0):
			// A FROM clause ends its branch's select list, so the walk took
			// this one's to end too soon.
			c.any = true
		}
	}
}

// endsList reports a token that ends a list of its parentheses.
func (c *columns) endsList(k int) bool {
	t, next := c.at(k), c.at(k+1)
	switch {
	case t.word("FROM"):
		return !nthFrom(c.toks, k)
	case t.word("GROUP"):
		return !c.at(k - 1).word("WITHIN") // PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n)
	case t.word("FETCH"):
		return next.word("FIRST") || next.word("NEXT") // MariaDB's FETCH FIRST 1 ROW ONLY
	case t.word("OFFSET"):
		return next.kind == tokWord && allDigits(next.text) // and OFFSET 1 ROW
	}
	return t.kind == 0 || t.is(';') || t.is(')') || t.kind == tokWord && clauseEnds[t.text] && clauseAt(c.toks, k) || c.isSetOp(k)
}

// isSetOp reports a set operator at token k. MINUS is one to MariaDB in
// Oracle mode, and a name elsewhere; INTERSECT and EXCEPT, a name on MySQL
// 5.7 (clauseAt).
func (c *columns) isSetOp(k int) bool {
	t, next := c.at(k), c.at(k+1)
	return t.word("UNION") || (t.word("INTERSECT") || t.word("EXCEPT")) && clauseAt(c.toks, k) ||
		t.word("MINUS") && (next.is('(') || next.kind == tokWord && minusBefore[next.text])
}

func (c *columns) addList(branch int32, start, end int) int32 {
	list := c.node(colNode{start: start, end: end})
	c.nodes[branch].lists = append(c.nodes[branch].lists, list)
	for b := branch; b >= 0 && !c.nodes[b].hasList; b = c.nodes[b].parent {
		c.nodes[b].hasList = true
	}
	return list
}

// addItem records the names the servers may give a list's item, the tokens
// from start up to end, for the column it makes:
//   - its last token, when that's a name or a string, which is its alias or
//     the column it passes on, unless an operator stands before it, as in
//     a + b. MariaDB names a column after all of the strings side by side,
//     and MySQL after the first;
//   - its text, when no AS stands before the last token.
func (c *columns) addItem(branch int32, start, end int) {
	if start >= end {
		return
	}
	first, last, before := c.toks[start], c.toks[end-1], c.at(end-2)
	operator := end-1 > start && before.kind == tokPunct && !before.is('.') && !before.is(')') && !before.is('}')
	item := c.node(colNode{start: start, end: end, item: true})
	passed := c.passedOn(start, end)
	label := func(label string) {
		c.record(label, item, passed == "" || foldName(label) != foldName(passed), colRef{refAfter, branch})
	}
	labelled := !operator && (isName(last) || last.str)
	if labelled {
		label(last.raw + last.value)
		side := end - 1 // where the strings that end the item start
		for side > start && isString(c.toks[side]) && isString(c.toks[side-1]) {
			c.steps++
			side--
		}
		if side < end-1 {
			label(c.toks[side].raw + c.toks[side].value)
			label(joined(c.toks[side:end]))
		}
	}
	if text := c.query[first.start:last.end]; !before.word("AS") && len(text) < longName {
		label(text)
	}
	// An item without a label may have a name its text doesn't show: the
	// servers name (a), +a and {fn a} as they name a, and a *'s columns by
	// their own names.
	if !labelled {
		c.marker = append(c.marker, colRef{refAfter, branch})
	}
}

// passedOn is the name of the column that an item only passes on, as v, t.v
// and db.t.v do, with an alias or without one, or "". It marks a bare v as
// naming a column, unless a string follows: DATE '2026-01-01' is a value.
func (c *columns) passedOn(start, end int) string {
	k := start
	for k+2 < end && isName(c.toks[k]) && c.toks[k+1].is('.') {
		k += 2
	}
	next := c.at(k + 1)
	switch end - k {
	case 1:
	case 2:
		if !isName(next) && !next.str {
			return ""
		}
	case 3:
		if !next.word("AS") {
			return ""
		}
	default:
		return ""
	}
	if !isColumn(c.toks[k]) {
		return ""
	}
	c.ends[k] = c.ends[k] || k == start && !(end-k == 2 && next.str)
	return c.toks[k].raw
}

// record keeps a label with the node whose names it's made from, what else
// it's made from, and whether the node defines it.
func (c *columns) record(label string, node int32, defines bool, refs ...colRef) {
	for _, form := range labelForms(label) {
		key := foldName(form)
		c.labels[key] = append(append(c.labels[key], colRef{refNames, node}), refs...)
		if defines {
			c.defined[key] = append(c.defined[key], node)
		}
	}
}

// labelForms are a label as written and, when it holds a character of four
// bytes, as MariaDB gives it back, with a ? for each.
func labelForms(label string) []string {
	short := strings.Map(func(r rune) rune {
		if r > 0xffff {
			return '?'
		}
		return r
	}, label)
	if short == label {
		return []string{label}
	}
	return []string{label, short}
}

// isString reports a token the default sql_mode reads as a string.
func isString(t stmtToken) bool { return t.str || t.double }

// joined is the text of strings side by side.
func joined(toks []stmtToken) string {
	var b strings.Builder
	for _, t := range toks {
		b.WriteString(t.raw + t.value)
	}
	return b.String()
}

// columnLists records the names that a list beside a query, a JSON_TABLE or
// a VALUES gives its columns. in are the parentheses that open at token k,
// directly in g.
func (c *columns) columnLists(k int, g, in int32) {
	switch prev := c.at(k - 1); {
	case prev.word("JSON_TABLE"):
		c.nodes[in].json = in
	case prev.word("COLUMNS"): // a JSON_TABLE's, or one after NESTED in it
		c.nodes[in].json = c.nodes[g].json
		c.recordEntries(in, c.nodes[g].json)
	case prev.word("VALUES"):
		c.recordEntries(in, in) // MariaDB names the columns after the first row
	}
	k = c.nodes[in].end + 1
	as := c.at(k).word("AS")
	if as {
		k++
	}
	if query := c.opened(k); as && query > 0 { // WITH w (a, b) AS (SELECT …)
		c.recordEntries(in, query)
		c.nodes[query].cte = true
	}
	if list, t := c.opened(k+1), c.at(k); list > 0 && isName(t) && !(t.kind == tokWord && parenKeywords[t.text]) {
		c.recordEntries(list, in) // (SELECT …) AS d (a, b)
	}
}

// recordEntries records the name or string that starts each entry of list,
// made from everything in body.
func (c *columns) recordEntries(list, body int32) {
	for k := c.nodes[list].start; k < c.nodes[list].end; k++ {
		c.steps++
		if in := c.opens[k]; in > 0 {
			k = c.nodes[in].end
			continue
		}
		if t, prev := c.toks[k], c.at(k-1); (prev.is('(') || prev.is(',')) && (isName(t) || t.str) {
			c.record(t.raw+t.value, body, true)
		}
	}
}

// follow gives every name that names may be made from, through the labels
// they lead to and the marker, reading each part of the statement once, and
// the ends among them. It also returns the steps it took: the parts, and the
// tokens in them.
func (c *columns) follow(names []string) (from, ends map[string]bool, steps int) {
	from, ends = map[string]bool{}, map[string]bool{}
	refs := slices.Clone(c.marker)
	add := func(names []string) {
		for _, name := range names {
			if from[name] {
				continue
			}
			for _, s := range []string{name, foldName(name)} {
				if !from[s] {
					from[s] = true
					refs = append(refs, c.labels[s]...)
				}
			}
		}
	}
	add(names)
	for seen := map[colRef]bool{}; len(refs) > 0; steps++ {
		r := refs[len(refs)-1]
		refs = refs[:len(refs)-1]
		if seen[r] {
			continue
		}
		seen[r] = true
		n := &c.nodes[r.node]
		switch r.kind {
		case refNames:
			for k := n.start; k < n.end; k++ {
				steps++
				if in := c.opens[k]; in > 0 {
					refs = append(refs, colRef{refNames, in})
					k = c.nodes[in].end
					continue
				}
				add(c.names[k])
				if c.ends[k] {
					ends[strings.ToLower(c.toks[k].raw)] = true
				}
			}
			continue
		case refBranches:
			for _, list := range n.lists {
				refs = append(refs, colRef{refNames, list})
			}
			for _, g := range n.groups {
				refs = append(refs, colRef{refBranches, g})
			}
			if n.later && !n.hasList {
				add([]string{"*"})
			}
		case refAfter:
			if n.parent >= 0 {
				refs = append(refs, colRef{refAfter, n.parent})
			}
		}
		if n.next > 0 {
			refs = append(refs, colRef{refBranches, n.next})
		}
	}
	return from, ends, steps
}

// foldName is the form in which labels and names compare: without what
// the servers strip before a label, and in one case, for a letter with two
// lower-case forms too, such as the long s.
func foldName(s string) string {
	return strings.ToLower(strings.ToUpper(strings.TrimFunc(s, notGraphic)))
}

func notGraphic(r rune) bool { return r <= ' ' || r == 0x7f }

// dottedLabels are Aliases.DottedLabels: the statement's quoted texts that
// hold a dot, as the servers would give them back as labels.
func dottedLabels(toks []stmtToken) map[string]bool {
	var texts []string
	for k := 0; k < len(toks); {
		end := k + 1
		for isString(toks[k]) && end < len(toks) && isString(toks[end]) {
			end++
		}
		if end > k+1 { // strings side by side, joined in MariaDB's name
			texts = append(texts, joined(toks[k:end]))
		}
		for ; k < end; k++ {
			if toks[k].kind == tokQuoted {
				texts = append(texts, toks[k].raw+toks[k].value)
			}
		}
	}
	out := map[string]bool{}
	for _, text := range texts {
		if !strings.Contains(text, ".") {
			continue
		}
		for _, form := range labelForms(text) {
			addDotted(out, strings.TrimLeftFunc(form, notGraphic))
		}
	}
	return out
}

// addDotted adds a label to the dotted ones, as the servers give it back.
func addDotted(out map[string]bool, text string) {
	out[strings.ToLower(text)] = true
	out[strings.ToLower(strings.TrimRight(text, " "))] = true
	// A long one, cut at about 256 bytes or characters.
	chars := 0
	for i := range text {
		if i >= longName && i <= 256 || chars >= longName && chars <= 256 {
			out[strings.ToLower(text[:i])] = true
		}
		chars++
	}
}
