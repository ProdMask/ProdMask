// Package redact decides what of a query's result prodmask mcp shows an
// agent: the scan's own verdicts on the columns a result
// ties to, the result's own values, key/value rows by their keys, spans in
// free text, and accounts in SHOW output, replaced by tokens; what can't be
// checked is withheld. It never claims more than it does: what it doesn't
// recognise shows as stored.
package redact

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/preset"
	"github.com/ProdMask/ProdMask/pkg/report"
	"github.com/ProdMask/ProdMask/pkg/scan"
)

// The caps on what a result shows.
const (
	// ResultCap is where a result's JSON stops.
	ResultCap = 256 << 10
	// ValueChars is where a value shown is cut, after replacement.
	ValueChars = 1000
)

// Withheld stands for a value the agent doesn't see.
const Withheld = "[withheld]"

// Column is a result column as the driver gives it: its label, with the
// table's alias and a dot before it under ColumnsWithAlias, and its type's
// name.
type Column struct{ Name, Type string }

// Value is a result value: its bytes, NULL, or a value withheld unread
// because of its size.
type Value struct {
	Bytes    []byte
	Null     bool
	Withheld int
}

// Source is what the verdicts come from: the schema, the presets, and each
// table's judgement, which the caller reads on its tools' session and
// caches per connection.
type Source struct {
	Schema  *model.Schema
	Presets *preset.Result
	Judge   func(ctx context.Context, t *model.Table) scan.TableVerdict
}

// Redactor shows results. Its token key is the process's, so equal values
// get equal tokens within one run and nothing links runs.
type Redactor struct {
	src     Source
	copy    bool
	key     []byte
	finders []detect.SpanFinder
}

// New returns a Redactor. checkedCopy marks a checked --copy: values show as
// stored except secrets in a form prodmask knows, passwords in URLs and
// password hashes; binary values still show as tokens, and accounts in
// DEFINER and CONNECTION clauses and a SHOW's Definer as placeholders. key is
// the token key, 32 random bytes made at start and never written anywhere.
func New(src Source, checkedCopy bool, key []byte) *Redactor {
	if src.Presets == nil {
		src.Presets = &preset.Result{}
	}
	if src.Schema == nil {
		src.Schema = &model.Schema{}
	}
	return &Redactor{src: src, copy: checkedCopy, key: key, finders: finders(checkedCopy)}
}

// ShownColumn is a result column as the agent sees it.
type ShownColumn struct {
	Label string `json:"label"`
	Table string `json:"table,omitempty"`
	Type  string `json:"type"`
}

// Shown is a result as the agent sees it.
type Shown struct {
	Columns []ShownColumn
	Rows    [][]any
	// Notes say, by column, how many values were replaced or withheld and
	// why, never the values.
	Notes              []string
	Replaced, Withheld int
	// Stopped marks a result cut at ResultCap.
	Stopped bool
}

// Token is a value's token: its kind and the first 12 hex digits of
// HMAC-SHA-256 over the kind and the value.
func (r *Redactor) Token(kind string, value []byte) string {
	return "[" + kind + " " + r.mac(kind, value) + "]"
}

func (r *Redactor) mac(kind string, value []byte) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(value)
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// binaryToken is a binary value's token, with its size, so binary keys
// still join.
func (r *Redactor) binaryToken(value []byte) string {
	return fmt.Sprintf("[binary %d bytes %s]", len(value), r.mac("binary", value))
}

// verdict is what replaces a whole column's values: its category, how bad,
// and the note's reason.
type verdict struct {
	cat  model.Category
	sev  model.Severity
	conf model.Confidence
	why  string
}

func (v *verdict) worse(o *verdict) bool {
	switch {
	case o == nil:
		return false
	case v == nil:
		return true
	case o.sev != v.sev:
		return o.sev > v.sev
	}
	return o.conf > v.conf
}

// plan is how one result column's values are shown.
type plan struct {
	col      ShownColumn
	label    string // what the name rules read
	class    string
	own      bool // a table's own column, under its own name
	binary   bool
	withhold string
	whole    *verdict
	paths    map[string]model.Category
	levels   []string   // where paths hide keys (detect.HiddenPrefixes)
	made     *made      // for a column that an expression makes from flagged JSON or serialized values
	taken    [][]string // the JSON paths its values are taken out by, which end at a key: the table and column, and the keys
	parts    bool       // no text but what those paths lead to is in it
	named    *verdict   // what those keys say
	keys     bool       // it may hold a key/value table's key names
	kv       *kvPlan
	definer  bool
	words    []string // the table's name words, for profiling
	table    string
}

// kvPlan judges a key/value table's value column by its row's key.
type kvPlan struct {
	keyIndex int
	value    string // the value column's name
	// byValues are findings in the result's own values, by stored key.
	byValues map[string][]model.Finding
	table    *model.Table
	meta     *preset.MetaTable
	exact    map[string][]model.Finding
	families []model.Finding
}

// made is how an expression makes a result column from columns whose JSON or
// serialized values hold flagged paths (madeOf). A value may stand at another
// path there than in its table's column, or at none, so the JSON paths the
// statement writes, the functions it calls and the value's nearest keys
// judge it.
type made struct {
	flagged []spot     // what's flagged inside the columns it's made from, strongest first
	levels  []spot     // where those paths hide keys
	from    []jsonPath // where in those columns it may start
	at      *spot      // the flagged value a path of the expression ends at
	among   *spot      // one that a wildcard leads to, as in $.smtp.*
	maps    bool       // a wildcard leads to maps whose keys are hidden
	named   *spot      // what the last key of a path says by its name
	alone   *spot      // the same, for a path with nothing flagged below it
	inside  bool       // it may hold a whole value with flagged paths, or a part with some
	calls   callKind
	keys    bool            // it may hold a level's key names, by JSON_KEYS
	finds   bool            // it may hold paths with key names, by JSON_SEARCH
	others  bool            // it may hold a column's values as keys, by JSON_OBJECTAGG
	own     map[string]bool // the expression's own texts, which show
	memo    map[string]*spot
}

// spot is a flagged path inside a column's values, or a level that hides
// keys.
type spot struct {
	model.Finding
	path string // its keys, in lower case, without the marks of lists and maps
	cut  bool   // findings cut paths here, so it stands for what lies deeper too
	each bool   // it ends at each element of a list or a map with numbers for keys
}

func newSpot(f model.Finding, path string) spot {
	return spot{f, strings.Trim(marks.Replace(strings.ToLower(path)), "."), detect.CutHere(path), strings.HasSuffix(path, "[]")}
}

// marks are the parts of a shown path that stand for no key.
var marks = strings.NewReplacer("[]", "", "{}", "")

// callKind is what a function may do to a value it's given.
type callKind uint8

const (
	reads   callKind = 1 << iota // takes out what its JSON path leads to
	builds                       // puts it under a key, or in a text, of its own
	starts                       // gives it from its start, whole or cut, or in other letters
	cuts                         // cuts a text out of it, whose keys stay as they are
	edits                        // changes what its JSON paths lead to, and gives the rest
	changes                      // changes it: any function callKinds doesn't list
)

// callKinds are the functions that hand a value on as it is or say something
// of it, under 0, and those that do more.
var callKinds = func() map[string]callKind {
	m := map[string]callKind{}
	for kind, names := range map[callKind]string{
		reads:          `-> JSON_EXTRACT JSON_VALUE JSON_QUERY JSON_TABLE COLUMNS`, // COLUMNS is a JSON_TABLE's
		edits:          `JSON_REMOVE`,
		edits | builds: `JSON_SET JSON_INSERT JSON_REPLACE JSON_ARRAY_APPEND JSON_ARRAY_INSERT`,
		0: `JSON_UNQUOTE JSON_ARRAY JSON_ARRAYAGG JSON_PRETTY JSON_DETAILED JSON_COMPACT JSON_LOOSE
			JSON_KEYS JSON_SEARCH JSON_TYPE JSON_LENGTH JSON_DEPTH JSON_VALID JSON_CONTAINS JSON_CONTAINS_PATH JSON_EXISTS JSON_OVERLAPS
			COALESCE IFNULL NVL NVL2 NULLIF IF GREATEST LEAST MAX MIN ANY_VALUE FIRST_VALUE LAST_VALUE NTH_VALUE LAG LEAD
			CHAR CHARACTER NCHAR VARCHAR NVARCHAR BINARY VARBINARY DECIMAL DEC NUMERIC FIXED FLOAT DOUBLE REAL
			INT INTEGER BIGINT SMALLINT TINYINT MEDIUMINT BIT DATETIME TIMESTAMP
			COUNT SUM AVG ROUND FLOOR CEIL CEILING ABS MOD ROW_NUMBER RANK DENSE_RANK
			LENGTH OCTET_LENGTH CHAR_LENGTH CHARACTER_LENGTH INSTR LOCATE POSITION FIND_IN_SET STRCMP ISNULL REGEXP_LIKE REGEXP_INSTR
			DATE TIME YEAR MONTH DAY HOUR DATE_FORMAT DATE_ADD DATE_SUB DATEDIFF TIMESTAMPDIFF STR_TO_DATE FROM_UNIXTIME UNIX_TIMESTAMP NOW`,
		builds: `JSON_OBJECT JSON_OBJECTAGG JSON_MERGE JSON_MERGE_PATCH JSON_MERGE_PRESERVE CONCAT CONCAT_WS GROUP_CONCAT`,
		starts: `LEFT TRIM LTRIM RTRIM UPPER UCASE LOWER LCASE CAST CONVERT`, // CAST(x AS CHAR(30)) cuts
		cuts:   `RIGHT SUBSTR SUBSTRING MID SUBSTRING_INDEX REGEXP_SUBSTR`,
	} {
		for _, name := range strings.Fields(names) {
			m[name] = kind
		}
	}
	return m
}()

// addLevels adds the levels to has that it doesn't hold yet.
func addLevels(has []string, levels ...string) []string {
	for _, l := range levels {
		if !slices.Contains(has, l) {
			has = append(has, l)
		}
	}
	return has
}

// Result shows a statement's result.
func (r *Redactor) Result(ctx context.Context, statement string, cols []Column, rows [][]Value) Shown {
	plans, unsampled := r.plans(ctx, statement, cols, rows)
	out := Shown{Rows: [][]any{}}
	for _, p := range plans {
		out.Columns = append(out.Columns, p.col)
	}
	tally := map[string]int{}
	var order []string
	count := func(i int, what string) {
		key := plans[i].col.Label + ": " + what
		if tally[key] == 0 {
			order = append(order, key)
		}
		tally[key]++
	}
	size := 0
	for _, row := range rows {
		shownRow := make([]any, len(row))
		for i, v := range row {
			shown, outcome := r.value(plans[i], v, row)
			shownRow[i] = shown
			switch {
			case strings.HasPrefix(outcome, "withheld"):
				out.Withheld++
				count(i, outcome)
			case outcome != "":
				out.Replaced++
				count(i, outcome)
			}
		}
		b, _ := json.Marshal(shownRow)
		if size += len(b) + 1; size > ResultCap {
			out.Stopped = true
			break
		}
		out.Rows = append(out.Rows, shownRow)
	}
	for _, key := range order {
		label, what, _ := strings.Cut(key, ": ")
		n := tally[key]
		noun := "values"
		if n == 1 {
			noun = "value"
		}
		verb, why, _ := strings.Cut(what, " ")
		out.Notes = append(out.Notes, fmt.Sprintf("%s: %d %s %s %s", label, n, noun, verb, why))
	}
	for _, name := range unsampled {
		out.Notes = append(out.Notes, report.Clean(name)+" couldn't be sampled: its columns are judged by their names, the presets' hints and the result's values")
	}
	if out.Stopped {
		out.Notes = append(out.Notes, "the result stopped at 256 KB")
	}
	return out
}

// plans decides how each column is shown, and names the tables whose
// sample failed.
func (r *Redactor) plans(ctx context.Context, statement string, cols []Column, rows [][]Value) ([]*plan, []string) {
	aliases := dbconn.StatementAliases(statement)
	lead := dbconn.LeadingWord(statement)
	show := lead == "SHOW"
	// A SHOW's or information_schema's result is metadata: names and
	// comments, which list_tables and describe_table show too. Only the
	// span finders and the account rules apply to it.
	meta := show || aliases.InformationSchemaOnly && !r.namesTable(aliases.Names)
	// EXPLAIN's and DESCRIBE's rows describe a plan or a table: they hold
	// none of the values the statement reads.
	describes := lead == "EXPLAIN" || lead == "DESCRIBE" || lead == "DESC"
	unread := !describes && r.readsUnread(aliases)
	judged := map[string]scan.TableVerdict{}
	var unsampled []string
	judge := func(t *model.Table) scan.TableVerdict {
		if v, ok := judged[t.Name]; ok {
			return v
		}
		v := r.src.Judge(ctx, t)
		judged[t.Name] = v
		if v.SampleErr != nil {
			unsampled = append(unsampled, t.Name)
		}
		return v
	}
	keyValues := sync.OnceValue(func() []model.TableSummary { return r.keyValueTables(aliases.Names, judge) })
	plans := make([]*plan, len(cols))
	for i, c := range cols {
		p := &plan{class: typeClass(c.Type)}
		plans[i] = p
		// The driver gives a table's alias, a dot and a label as one string,
		// as it gives a label that holds a dot. A whole name the statement
		// writes in quotes is one, unless an alias stands before its dot:
		// then it can't be told which it is.
		alias, label, dotted := strings.Cut(c.Name, ".")
		whole := aliases.DottedLabels[strings.ToLower(c.Name)]
		_, aliased := aliases.Tables[strings.ToLower(alias)]
		if !dotted || whole && !aliased {
			alias, label = "", c.Name
		}
		p.col = ShownColumn{Label: report.Clean(label), Table: report.Clean(alias), Type: c.Type}
		p.label = label
		names := []string{label}
		if !aliased && alias != "" { // an expression's text, such as COUNT(o.id)
			p.col.Label, p.col.Table, p.label = report.Clean(c.Name), "", c.Name
			names = append(names, c.Name)
		}
		p.binary = p.class == "binary"
		if show && strings.EqualFold(label, "Definer") {
			p.definer = true
		}
		if r.copy || p.binary || p.definer || meta {
			continue
		}
		if whole && aliased {
			p.withhold = "withheld (its name can't be told from a table's column; give it a label without a dot)"
			continue
		}
		t := r.tied(aliases, alias, label)
		switch {
		case unread && (t == nil || len(t.Columns) == 0):
			p.withhold = "withheld (the statement reads a table prodmask couldn't read as it is now; try again)"
		case t == nil:
			r.computed(p, names, aliases, judge)
			r.namedTwice(p, aliases, alias, label, judge)
		case t.IsView():
			p.table, p.words = t.Name, detect.Tokens(t.Name)
			p.whole = byName(t.Name, label, p.class, "a view's column: judged by its name and values")
		default:
			r.base(p, t, label, alias, aliases, cols, judge(t))
		}
		// The driver names an expression by its text, so one that starts with
		// a table's column, such as p.title || meta_value, reads as a column
		// of that table. It's followed as a computed one is.
		traced := t == nil || t.Column(label) == nil && !plainLabel.MatchString(label)
		if traced && p.whole == nil && p.withhold == "" && p.class == "string" && !describes {
			p.withhold = r.fromKeyValue(c.Name, aliases, keyValues())
		}
		p.own = t != nil && t.Column(label) != nil && typeClass(t.Column(label).DataType) == p.class && !renamed(t, label, aliases)
		if !p.own && p.whole == nil && p.withhold == "" && p.class == "string" && !describes {
			r.madeOf(p, c.Name, aliases, judge)
		}
		if p.class == "string" && !describes {
			p.keys = r.holdsKeys(c.Name, p.own, t, label, aliases, keyValues())
		}
	}
	if r.copy || meta {
		return plans, unsampled
	}
	// The result's own values can only add: a key/value column's by key,
	// the others' by column.
	for i, p := range plans {
		if p.kv != nil && p.withhold == "" {
			r.profileKeys(p.kv, i, rows)
		}
		if p.binary || p.definer || p.withhold != "" || p.kv != nil {
			continue
		}
		profile := func(name string, context []string, single bool) *detect.Profile {
			prof := detect.NewProfileNamed(name).WithContext(context)
			for _, row := range rows {
				if v := row[i]; !v.Null && v.Withheld == 0 && utf8.Valid(v.Bytes) && !(single && opened.Match(v.Bytes)) {
					prof.Add(accounts(string(v.Bytes)))
				}
			}
			return prof
		}
		analyze := func(prof *detect.Profile, name string, context []string) []model.Finding {
			if prof.Values == 0 {
				return nil
			}
			fs := detect.Analyze(detect.Subject{Table: p.table, Column: p.label, Name: name, DataType: dataType(cols[i].Type),
				Context: context, Sampled: true, AllPaths: true}, prof)
			return slices.DeleteFunc(fs, func(f model.Finding) bool { return f.Confidence < model.ConfidenceMedium })
		}
		whole := profile(p.label, p.words, false)
		fs := analyze(whole, p.label, p.words)
		if v := worst(fs, "judged by its values"); p.whole.worse(v) {
			p.whole = v
		}
		// What stands inside a value that a JSON path leads to has the path's
		// keys above it, as in the value it's taken out of.
		if n := len(p.taken); n > 0 && n <= pathsJudged {
			if p.parts {
				fs = nil
			}
			for _, keys := range p.taken {
				words, prof := append(slices.Clone(p.words), detect.Tokens(strings.Join(keys, " "))...), whole
				if whole.Full() {
					prof = profile("", words, false)
				}
				// The label may say what the part holds, or take the meaning from
				// those keys, as "item" does from "customer".
				inside := append(analyze(prof, "", words), analyze(whole, p.label, words)...)
				fs = append(fs, slices.DeleteFunc(inside, func(f model.Finding) bool { return f.Path == "" })...)
			}
		}
		paths, levels := flagged(fs)
		for path, cat := range paths {
			if _, ok := p.paths[path]; !ok {
				if p.paths == nil {
					p.paths = map[string]model.Category{}
				}
				p.paths[path] = cat
			}
		}
		p.levels = addLevels(p.levels, levels...)
		// A value taken out by a JSON path is judged by the path's last key: by
		// its name alone, as inside a value, and with the values, as the scan
		// judges the path. A JSON or serialized one has names of its own.
		for _, keys := range p.taken {
			last := keys[len(keys)-1]
			if nm := nameSays(last); nm != nil {
				if v := (&verdict{nm.Category, model.SeverityLow, model.ConfidenceMedium, "by its JSON path"}); p.named.worse(v) {
					p.named = v
				}
			}
			if len(p.taken) > pathsJudged {
				continue
			}
			context := slices.Clone(p.words)
			for _, k := range keys[:len(keys)-1] {
				context = append(context, detect.Tokens(k)...)
			}
			if v := worst(analyze(profile(last, context, true), last, context), "by its JSON path"); p.named.worse(v) {
				p.named = v
			}
		}
	}
	return plans, unsampled
}

// pathsJudged is up to how many JSON paths a value is also judged with the
// column's values, under the keys of each: each may read them all again.
const pathsJudged = 8

// madeOf plans the values inside a column that isn't a table's own under its
// own name, from the columns the statement makes it from. One that it only
// hands on keeps its values, and so their paths.
func (r *Redactor) madeOf(p *plan, name string, al dbconn.Aliases, judge func(*model.Table) scan.TableVerdict) {
	how := al.Made(name)
	for column := range how.Ends {
		if !r.namesColumn(al.Names, column) && !r.viewNames(al.Names, column) { // the walk missed something
			how.From["*"], how.Worked["*"], how.Direct["*"] = true, true, true
		}
	}
	for i, text := range how.Texts {
		if how.From["*"] || !r.namesColumn(al.Names, text.Column) || r.viewNames(al.Names, text.Column) {
			how.Texts[i].Column = ""
		}
	}
	m := &made{own: map[string]bool{}, memo: map[string]*spot{}}
	for call := range how.Calls {
		kind, ok := callKinds[call]
		if !ok {
			kind = changes
		}
		m.calls |= kind
	}
	paths := jsonPaths(how.Texts)
	for i := range paths { // in an object the expression builds, a path's value may be the key
		paths[i].named = paths[i].named && m.calls&builds == 0
	}
	edited := m.calls&(reads|edits) == edits && !how.Calls["JSON_KEYS"] // which takes a path too
	if edited {
		paths = nil
	}
	p.parts = !how.From["*"] && len(r.columnsOf(al.Names, how.Direct, "string", "binary"))+len(r.columnsOf(al.Names, how.Handed, "string", "binary")) == 0
	sources := r.columnsOf(al.Names, how.From, "string")
	for _, path := range paths {
		keys := path.names()
		if len(keys) == 0 || path.on {
			p.parts = false
			continue
		}
		if path.named {
			continue
		}
		// Above its keys stand the column, where only one can be meant, and
		// that column's table.
		var above []string
		for column, tables := range sources {
			if len(tables) == 1 && (path.of == column || path.of == "" && len(sources) == 1) {
				above = append(slices.Clone(tables), column)
			}
		}
		p.taken = append(p.taken, append(above, keys...))
	}
	for _, text := range how.Texts {
		m.own[text.Text], m.own[detect.PathKey(text.Text)] = true, true
	}
	if how.Calls["JSON_TYPE"] {
		for _, kind := range jsonTypes {
			m.own[kind] = true
		}
	}
	if how.Direct["*"] {
		m.from = []jsonPath{{}}
	}
	for _, t := range r.src.Schema.Tables {
		if !al.Names[strings.ToLower(t.Name)] || !t.IsData() {
			continue
		}
		for _, c := range t.Columns {
			key := strings.ToLower(c.Name)
			if typeClass(c.DataType) != "string" || !how.From["*"] && !how.From[key] {
				continue
			}
			for _, f := range judge(t).Findings {
				if f.Path == "" || f.MetaKey != "" || f.Confidence < model.ConfidenceMedium || !strings.EqualFold(f.Column, c.Name) {
					continue
				}
				levels := detect.HiddenPrefixes(f.Path)
				if how.Worked["*"] || how.Worked[key] {
					m.flagged = append(m.flagged, newSpot(f, f.Path))
					for _, level := range levels {
						m.levels = append(m.levels, newSpot(f, level))
					}
					if (how.Direct[key] || edited) && !slices.ContainsFunc(m.from, func(p jsonPath) bool { return p.of == key }) {
						m.from = append(m.from, jsonPath{of: key})
					}
					continue
				}
				if _, ok := p.paths[f.Path]; !ok {
					if p.paths == nil {
						p.paths = map[string]model.Category{}
					}
					p.paths[f.Path] = f.Category
				}
				p.levels = addLevels(p.levels, levels...)
			}
		}
	}
	slices.SortStableFunc(m.flagged, func(a, b spot) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(b.Confidence, a.Confidence), strings.Compare(a.Path, b.Path))
	})
	m.keys, m.finds, m.others = how.Calls["JSON_KEYS"], how.Calls["JSON_SEARCH"], how.Calls["JSON_OBJECTAGG"]
	if len(paths) == 0 && len(m.from) == 0 { // the walk can't tell which part it reads
		m.from = []jsonPath{{}}
	}
	for _, path := range paths {
		near, keys := m.follow(path), path.names()
		if len(keys) == 0 || path.on || path.named {
			continue
		}
		if nm := nameSays(keys[len(keys)-1]); nm != nil {
			m.named = cmp.Or(m.named, &spot{Finding: model.Finding{Category: nm.Category}})
			if !near {
				m.alone = cmp.Or(m.alone, m.named)
			}
		}
	}
	// A path that starts in a value the expression builds may name that value's
	// own keys before those of the part of a column it holds.
	if m.calls&builds != 0 && len(m.from) > 0 {
		for _, path := range paths {
			for own := 1; path.of == "" && own <= len(path.keys); own++ {
				if path.on || own < len(path.keys) {
					m.follow(jsonPath{keys: path.keys[own:], on: path.on})
				}
			}
		}
	}
	m.inside = len(m.flagged) > 0 && len(m.from) > 0
	if m.at == nil && m.keys && slices.ContainsFunc(m.levels, func(level spot) bool {
		return slices.ContainsFunc(m.from, func(p jsonPath) bool { return p.at(&level) })
	}) { // the names of hidden keys
		m.at = &m.flagged[0]
	}
	if how.Worked["*"] {
		m.calls |= changes
	}
	if m.inside || m.at != nil || m.named != nil { // else no path of the statement leads near one
		p.made = m
	}
}

// columnsOf are the columns of the type classes given among some names, each
// with the names of the tables and views that have it and that the statement
// names. A binary one gives text by CONVERT(raw USING utf8mb4).
func (r *Redactor) columnsOf(names, among map[string]bool, classes ...string) map[string][]string {
	out := map[string][]string{}
	for _, t := range r.src.Schema.Tables {
		if !names[strings.ToLower(t.Name)] {
			continue
		}
		for _, c := range t.Columns {
			if key := strings.ToLower(c.Name); (among["*"] || among[key]) && slices.Contains(classes, typeClass(c.DataType)) {
				out[key] = append(out[key], t.Name)
			}
		}
	}
	return out
}

// jsonTypes are what JSON_TYPE gives.
var jsonTypes = []string{"OBJECT", "ARRAY", "STRING", "INTEGER", "UNSIGNED INTEGER", "DOUBLE", "DECIMAL", "BOOLEAN", "NULL",
	"DATE", "TIME", "DATETIME", "BLOB", "BIT", "OPAQUE"}

// nameSays is what a key's name alone says its value is, or nil.
func nameSays(key string) *detect.NameMatch {
	return detect.MatchName(detect.NameWords(key), nil, detect.TypeString)
}

// follow notes where a path of the expression leads: at a flagged value, among
// some, or to a part that holds one, which it reports.
func (m *made) follow(path jsonPath) (near bool) {
	for i := range m.flagged {
		switch f := &m.flagged[i]; {
		case !path.on && m.holds(f) && path.at(f):
			m.at = cmp.Or(m.at, f)
		case path.above(f):
			near = true
			if path.on && m.holds(f) {
				m.among = cmp.Or(m.among, f)
			}
		}
	}
	if near && path.on {
		m.maps = m.maps || slices.ContainsFunc(m.levels, func(level spot) bool { return path.above(&level) || level.each && path.at(&level) })
		path = jsonPath{}
	}
	if near {
		m.from = append(m.from, path)
	}
	return near
}

// jsonPath is where a JSON path of a statement leads: the keys it names, in
// order, after its last wildcard, and whether a wildcard ends it.
type jsonPath struct {
	// of is the table's column whose value the path starts from, or "" where
	// it may start from a part of one, with the keys above it unknown.
	of   string
	keys []string
	on   bool
	// named reports a path whose value gives only the names of its keys.
	named bool
}

var (
	pathMode = regexp.MustCompile(`(?i)^(?:lax|strict)\s+`)
	pathLeg  = regexp.MustCompile(`^\s*(?:\.\s*(?:"([^"\\]*)"|([^\s.\[*"\\]+)|(\*))|(\*\*)|\[[^\]]*\])`)
)

// jsonPaths reads the JSON paths among a statement's texts, each once. One
// prodmask can't read may lead anywhere.
func jsonPaths(texts []dbconn.Text) []jsonPath {
	var out []jsonPath
	seen := map[dbconn.Text]bool{}
	for _, text := range texts {
		s := strings.TrimSpace(pathMode.ReplaceAllString(strings.TrimSpace(text.Text), ""))
		if !strings.HasPrefix(s, "$") || seen[text] {
			continue
		}
		seen[text] = true
		p := jsonPath{of: text.Column, named: text.Named}
		for s = strings.TrimSpace(s[1:]); s != ""; {
			leg := pathLeg.FindStringSubmatch(s)
			if leg == nil {
				p = jsonPath{on: true, named: p.named}
				break
			}
			switch key := leg[1] + leg[2]; {
			case detect.PathKey(key) == "[]": // as a list's element
			case key != "" && p.on:
				p = jsonPath{keys: []string{key}, named: p.named}
			case key != "":
				p.keys = append(p.keys, key)
			case leg[3]+leg[4] != "":
				p.on = true
			}
			s = strings.TrimSpace(s[len(leg[0]):])
		}
		out = append(out, p)
	}
	return out
}

// names are the path's keys up to the last that isn't data itself, which names
// what's there, as it does inside a value.
func (p jsonPath) names() []string {
	n := len(p.keys)
	for n > 0 && detect.PathKey(p.keys[n-1]) == "*" {
		n--
	}
	return p.keys[:n]
}

// with is the path of a value that lies at the keys given in what p leads
// to.
func (p jsonPath) with(keys []string) jsonPath {
	p.keys = append(slices.Clip(p.keys), keys...)
	return p
}

// at reports whether p ends at a flagged path.
func (p jsonPath) at(f *spot) bool {
	if p.of != "" && !strings.EqualFold(p.of, f.Column) {
		return false
	}
	for n := len(p.keys); n >= 0; n-- {
		if rest, ok := after(f.path, p.keys[:n]); ok && rest == "" || p.of == "" && n > 0 && endsAt(f.path, p.keys[:n]) {
			return true
		}
		if !f.cut {
			break
		}
	}
	return false
}

// above reports whether a flagged path goes on from where p leads.
func (p jsonPath) above(f *spot) bool {
	if p.of != "" {
		rest, ok := after(f.path, p.keys)
		return ok && rest != "" && strings.EqualFold(p.of, f.Column)
	}
	for i, c := range f.path {
		if c == '.' && endsAt(f.path[:i], p.keys) {
			return true
		}
	}
	return len(p.keys) == 0
}

// shownAs is how a spot's path shows a key, among the ways that fit there: as
// it's written, as the scan shows one that may be data, which may hold dots as
// the key does, or hidden, unless it's a label. "" is for none of them.
func shownAs(key string, fits func(part string) bool) string {
	segment := detect.PathKey(key)
	for _, part := range []string{strings.ToLower(key), strings.ToLower(segment), detect.HiddenKey} {
		if fits(part) && (part != detect.HiddenKey || detect.HiddenInRows(segment)) {
			return part
		}
	}
	return ""
}

// after takes the keys given off the start of a spot's path.
func after(path string, keys []string) (rest string, ok bool) {
	for _, key := range keys {
		part := shownAs(key, func(part string) bool { return path != "" && strings.HasPrefix(path+".", part+".") })
		if part == "" {
			return "", false
		}
		path = path[min(len(path), len(part)+1):]
	}
	return path, true
}

// endsAt reports whether the last keys of a spot's path are the keys given,
// compared as in after.
func endsAt(path string, keys []string) bool {
	for i, key := range slices.Backward(keys) {
		part := shownAs(key, func(part string) bool { return strings.HasSuffix("."+path, "."+part) })
		if part == "" {
			return false
		}
		if path == part {
			return i == 0
		}
		path = path[:len(path)-len(part)-1]
	}
	return true
}

// lookup is the finding that judges a leaf of a structured value by the
// path from the value to it, or nil.
func (m *made) lookup(path []string) *spot {
	if m == nil {
		return nil
	}
	// A path to a hidden key's value leads to others as well, such as an object
	// under a key that stands beside it. What's in one is judged as it is there.
	keys := namedKeys(path)
	if m.at != nil && (len(keys) == 0 || m.calls != reads || !strings.HasSuffix(m.at.path, detect.HiddenKey)) {
		return m.at
	}
	memo := strings.Join(keys, "\x00")
	f, ok := m.memo[memo]
	if ok {
		return f
	}
	switch bare := len(keys) == 0; {
	case m.among != nil && (bare || m.calls&builds != 0): // its keys may all be the expression's own
		f = m.among
	case bare && m.inside && m.calls&(cuts|edits) != 0:
		f = &m.flagged[0]
	}
	for i := range m.flagged {
		if s := &m.flagged[i]; f == nil && m.holds(s) && m.leads(keys, s) {
			f = s
		}
	}
	if f == nil {
		f = m.led(keys)
	}
	m.memo[memo] = f
	return f
}

// led is what the last key of a path says by its name of the value under the
// keys given, or of the last of them, which may be a value too. The path leads
// to one without a key, or under one of the expression's own; what stands below
// such a key has its own names, unless values are the keys there.
func (m *made) led(keys []string) *spot {
	own := func(key string) bool { return m.own[key] || m.others }
	switch n := len(keys); {
	case n == 0:
		return m.named
	case m.calls&builds != 0 && (own(keys[n-1]) || !slices.ContainsFunc(keys, own)):
		return m.alone
	case keys[n-1] == "*": // data itself, which names nothing
		return m.led(keys[:n-1])
	}
	return nil
}

// holds reports whether a flagged path stands for values that may show here:
// one that ends at a map's keys does so only for JSON_KEYS.
func (m *made) holds(f *spot) bool { return m.keys || !strings.HasSuffix(f.Path, "{}") }

// found reports whether a text in what the expression made may hold a path
// from JSON_SEARCH with a hidden key in it.
func (m *made) found(s string) bool {
	return m != nil && m.finds && len(m.levels) > 0 && !m.own[s] && strings.Contains(s, "$")
}

// hides reports whether a key of the map at a path in the value is hidden.
// What a wildcard gives has no key above it but the expression's own.
func (m *made) hides(path []string, key string) bool {
	if m == nil {
		return false
	}
	keys := namedKeys(path)
	if m.maps && !m.own[key] && (len(keys) == 0 || m.calls&builds != 0) {
		return true
	}
	return slices.ContainsFunc(m.levels, func(level spot) bool { return m.leads(keys, &level) })
}

// leads reports whether the keys above a value in what the expression made
// lead to a spot of a column it read.
func (m *made) leads(keys []string, f *spot) bool {
	return m.any(keys, func(p jsonPath) bool { return p.at(f) })
}

// goesOn reports whether a flagged path may go on from the value under the
// keys given: a text there may be a piece of one that holds it.
func (m *made) goesOn(path []string) bool {
	keys := namedKeys(path)
	return m != nil && slices.ContainsFunc(m.flagged, func(f spot) bool {
		return m.any(keys, func(p jsonPath) bool { return p.at(&f) || p.above(&f) })
	})
}

// any calls is for each path where the value under the keys given may stand
// in the columns the expression read, until one is.
func (m *made) any(keys []string, is func(jsonPath) bool) bool {
	if m.calls&cuts != 0 { // a part that was cut out may start anywhere
		return len(keys) > 0 && is(jsonPath{keys: keys})
	}
	// Where the expression builds a value, the outer keys may be its own.
	for own := 0; own == 0 || own <= len(keys) && m.calls&builds != 0; own++ {
		if slices.ContainsFunc(m.from, func(p jsonPath) bool { return is(p.with(keys[own:])) }) {
			return true
		}
	}
	return false
}

// namedKeys are a path's parts that are keys.
func namedKeys(path []string) []string {
	return slices.DeleteFunc(slices.Clone(path), func(part string) bool { return part == "[]" || part == "{}" })
}

// holdsKeys reports whether a result column may hold a key/value table's
// key names.
func (r *Redactor) holdsKeys(name string, own bool, t *model.Table, label string, al dbconn.Aliases, kvs []model.TableSummary) bool {
	if len(kvs) == 0 {
		return false
	}
	if own {
		return slices.ContainsFunc(kvs, func(kv model.TableSummary) bool {
			return strings.EqualFold(kv.Name, t.Name) && strings.EqualFold(kv.KeyColumn, label)
		})
	}
	from, _ := al.Sources(name)
	return from["*"] || slices.ContainsFunc(kvs, func(kv model.TableSummary) bool { return from[strings.ToLower(kv.KeyColumn)] })
}

// namesTable reports whether a name the statement holds is one of the
// session's tables or views: then its result may hold their values, and
// isn't taken as metadata, whatever form the alias walk read.
func (r *Redactor) namesTable(names map[string]bool) bool {
	if r.src.Schema == nil {
		return len(names) > 0
	}
	for _, t := range r.src.Schema.Tables {
		if names[strings.ToLower(t.Name)] {
			return true
		}
	}
	return false
}

// sequenceTable is the name of a table MariaDB's sequence engine makes as a
// statement reads it.
var sequenceTable = regexp.MustCompile(`^seq_[0-9]+_to_[0-9]+(_step_[0-9]+)?$`)

// readsUnread reports whether the statement reads a table whose columns the
// schema doesn't know: one it doesn't hold, such as a table dropped right
// after the statement read it, or a base table it holds without columns. A
// CTE and a sequence table aren't the schema's to hold. A base table without
// columns counts under a CTE's name too, since the CTE may read it.
func (r *Redactor) readsUnread(al dbconn.Aliases) bool {
	return slices.ContainsFunc(al.Read, func(name string) bool {
		if t := r.table(name); t != nil {
			return t.IsData() && len(t.Columns) == 0
		}
		key := strings.ToLower(name)
		return !al.CTEs[key] && !sequenceTable.MatchString(key)
	})
}

// tied returns the base table or view a column's alias names, or nil when
// the column can't be placed: no alias, one defined twice, a label with
// another dot that the statement doesn't write in quotes, a derived table or
// CTE, or a name the schema doesn't hold.
func (r *Redactor) tied(al dbconn.Aliases, alias, label string) *model.Table {
	key := strings.ToLower(alias)
	if alias == "" || al.Twice[key] || strings.Contains(label, ".") && !al.DottedLabels[strings.ToLower(label)] {
		return nil
	}
	name, ok := al.Tables[key]
	if !ok || name == "" {
		return nil
	}
	return r.table(name)
}

// table finds a table by name, as the server matches it here.
func (r *Redactor) table(name string) *model.Table {
	if t := r.src.Schema.Table(name); t != nil {
		return t
	}
	for _, t := range r.src.Schema.Tables {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// base plans a column of a base table: its own verdict when the label is one
// of the table's columns of the same type class, else the worst verdict
// among its columns of that class, as a rename.
func (r *Redactor) base(p *plan, t *model.Table, label, alias string, al dbconn.Aliases, cols []Column, tv scan.TableVerdict) {
	p.table, p.words = t.Name, detect.Tokens(t.Name)
	col := t.Column(label)
	same := col != nil && typeClass(col.DataType) == p.class
	if tv.Summary.Kind == "key/value" {
		valueCol := t.Column(tv.Summary.ValueColumn)
		switch {
		case same && valueCol != nil && col == valueCol:
			r.kvValue(p, t, tv, alias, al, cols)
			return
		case p.class == "string" && (!same || renamed(t, col.Name, al)):
			p.withhold = fmt.Sprintf("withheld (renamed: a key/value table's text column; select %s and %s by their own names)",
				tv.Summary.KeyColumn, tv.Summary.ValueColumn)
			return
		}
	}
	if same {
		p.whole, p.paths = columnVerdict(tv, col.Name, "")
		for path := range p.paths {
			p.levels = addLevels(p.levels, detect.HiddenPrefixes(path)...)
		}
		if tv.SampleErr != nil && p.whole != nil {
			p.whole.why = "by name, as the table couldn't be sampled"
		}
		return
	}
	var w *verdict
	for _, c := range t.Columns {
		if typeClass(c.DataType) != p.class {
			continue
		}
		if v, _ := columnVerdict(tv, c.Name, "renamed: judged as its table's columns of this type"); w.worse(v) {
			w = v
		}
	}
	p.whole = w
}

// renamed reports whether the statement gives a column's name to another
// column of its table, as in m.meta_value AS meta_key: a result column of
// that name may be either.
func renamed(t *model.Table, column string, al dbconn.Aliases) bool {
	from := al.Renames(column)
	return slices.ContainsFunc(t.Columns, func(c *model.Column) bool {
		return !strings.EqualFold(c.Name, column) && from[strings.ToLower(c.Name)]
	})
}

// kvValue plans a key/value table's value column: each value is judged by
// its row's key, which must be in the result beside it, from the same
// table alias. A column of that name is never the key where it may be
// another: where the statement writes the whole name in quotes, as in 'x'
// AS 'm.meta_key', or gives the name to another column of the table.
func (r *Redactor) kvValue(p *plan, t *model.Table, tv scan.TableVerdict, alias string, al dbconn.Aliases, cols []Column) {
	keyIndex := -1
	for j, c := range cols {
		a, l, ok := strings.Cut(c.Name, ".")
		if ok && strings.EqualFold(a, alias) && strings.EqualFold(l, tv.Summary.KeyColumn) &&
			!al.DottedLabels[strings.ToLower(c.Name)] && !renamed(t, tv.Summary.KeyColumn, al) {
			if keyIndex >= 0 {
				p.withhold = "withheld (two key columns; select one " + tv.Summary.KeyColumn + ")"
				return
			}
			keyIndex = j
		}
	}
	if keyIndex < 0 {
		p.withhold = fmt.Sprintf("withheld (select %s beside %s)", tv.Summary.KeyColumn, tv.Summary.ValueColumn)
		return
	}
	kp := &kvPlan{keyIndex: keyIndex, value: tv.Summary.ValueColumn, table: t, meta: scan.KeyValueTable(t, r.src.Presets),
		byValues: map[string][]model.Finding{}, exact: map[string][]model.Finding{}}
	// The scan reports a key by its shown form (detect.ShowKey of its label),
	// a family by its pattern, and a key whose name may hold data as
	// detect.HiddenKey: a row's key is looked up the same way.
	for _, f := range tv.Findings {
		if f.MetaKey == "" || f.KeyName || f.Confidence < model.ConfidenceMedium ||
			!strings.EqualFold(f.Column, tv.Summary.ValueColumn) {
			continue
		}
		if f.MetaKey != detect.HiddenKey && strings.Contains(f.MetaKey, "*") {
			kp.families = append(kp.families, f)
		} else {
			key := strings.ToLower(f.MetaKey)
			kp.exact[key] = append(kp.exact[key], f)
		}
	}
	p.kv = kp
}

// computed plans a column tied to no base table: every base table the
// statement reads is a candidate. A label that is a column of a candidate
// takes the worst such verdict; otherwise its names, the label and the text
// of an expression, are judged against each candidate, the worst winning.
func (r *Redactor) computed(p *plan, names []string, al dbconn.Aliases, judge func(*model.Table) scan.TableVerdict) {
	const why = "computed: judged by its name and values"
	var cands []*model.Table
	for _, name := range al.Read {
		if t := r.table(name); t != nil && t.IsData() {
			cands = append(cands, t)
		}
	}
	var w *verdict
	for _, t := range cands {
		if c := t.Column(names[0]); c != nil {
			if v, _ := columnVerdict(judge(t), c.Name, why); w.worse(v) {
				w = v
			}
		}
	}
	if w == nil {
		if len(cands) == 0 {
			cands = []*model.Table{{}}
		}
		for _, t := range cands {
			for _, name := range names {
				if v := byName(t.Name, name, p.class, why); w.worse(v) {
					w = v
				}
			}
		}
	}
	if len(cands) == 1 {
		p.table, p.words = cands[0].Name, detect.Tokens(cands[0].Name)
	}
	p.whole = w
}

// namedTwice adds to a computed column's verdict that of the columns it renames,
// where it's computed only because the statement names its table more than once,
// as in SELECT last_name AS item FROM customers WHERE id = (SELECT MAX(id) FROM
// customers). Where the statement doesn't say which it renames, every column of
// the result's type counts.
func (r *Redactor) namedTwice(p *plan, al dbconn.Aliases, alias, label string, judge func(*model.Table) scan.TableVerdict) {
	key := strings.ToLower(alias)
	t := r.table(al.Tables[key])
	if !al.Twice[key] || al.Mixed[key] || t == nil || !t.IsData() {
		return
	}
	from := al.Renames(label)
	any := from["*"] || len(from) == 0 && t.Column(label) == nil && plainLabel.MatchString(label)
	for _, c := range t.Columns {
		if typeClass(c.DataType) == p.class && (any || from[strings.ToLower(c.Name)]) {
			if v, _ := columnVerdict(judge(t), c.Name, "renamed: judged as the column it was"); p.whole.worse(v) {
				p.whole = v
			}
		}
	}
}

// keyValueTables summarises the key/value tables a statement names. Like
// namesTable, it goes by every name the statement holds, not by the alias
// walk. A table judged as a plain one, since data such as people's names
// keys it, isn't one.
func (r *Redactor) keyValueTables(names map[string]bool, judge func(*model.Table) scan.TableVerdict) []model.TableSummary {
	var out []model.TableSummary
	for _, t := range r.src.Schema.Tables {
		if !names[strings.ToLower(t.Name)] || !t.IsData() || scan.KeyValueTable(t, r.src.Presets) == nil {
			continue
		}
		if s := judge(t).Summary; s.Kind == "key/value" {
			out = append(out, s)
		}
	}
	return out
}

// plainLabel is a label that can't be an expression's text.
var plainLabel = regexp.MustCompile(`^[0-9A-Za-z_$\x{80}-\x{10FFFF}]+$`)

// fromKeyValue says why a computed column of text whose label doesn't say
// what it holds is withheld, in a statement that names the key/value tables
// kvs: it may be made from a value, which only the key beside it in its own
// row judges, or the statement doesn't show where it comes from. "" shows
// it. name is the driver's whole name for the column.
func (r *Redactor) fromKeyValue(name string, al dbconn.Aliases, kvs []model.TableSummary) string {
	if len(kvs) == 0 {
		return ""
	}
	from, ends := al.Sources(name)
	for _, kv := range kvs {
		if from["*"] || from[strings.ToLower(kv.ValueColumn)] {
			return fmt.Sprintf("withheld (made from a key/value table's values; select %s and %s straight from the table)",
				kv.KeyColumn, kv.ValueColumn)
		}
	}
	for column := range ends {
		if !r.namesColumn(al.Names, column) {
			return "withheld (prodmask can't tell where this column comes from, and the statement reads a key/value table; " +
				"give the column a label, or select it straight from its table)"
		}
	}
	return ""
}

// viewNames reports whether a column is one of a view the statement names.
func (r *Redactor) viewNames(names map[string]bool, column string) bool {
	return slices.ContainsFunc(r.src.Schema.Tables, func(t *model.Table) bool {
		return names[strings.ToLower(t.Name)] && t.IsView() && t.Column(column) != nil
	})
}

// namesColumn reports whether a column is one of a data table the statement
// names.
func (r *Redactor) namesColumn(names map[string]bool, column string) bool {
	return slices.ContainsFunc(r.src.Schema.Tables, func(t *model.Table) bool {
		return names[strings.ToLower(t.Name)] && t.IsData() && t.Column(column) != nil
	})
}

// columnVerdict is a column's verdict from its table's findings: the worst
// finding on the whole column at medium confidence or higher, and the
// paths flagged inside its JSON or serialized values. An empty why says
// how the finding was made: by name, or by the sampled values.
func columnVerdict(tv scan.TableVerdict, column, why string) (*verdict, map[string]model.Category) {
	var w *verdict
	var paths map[string]model.Category
	for _, f := range tv.Findings {
		if !strings.EqualFold(f.Column, column) || f.MetaKey != "" || f.KeyName || f.Confidence < model.ConfidenceMedium {
			continue
		}
		if f.Path != "" {
			if paths == nil {
				paths = map[string]model.Category{}
			}
			paths[f.Path] = f.Category
			continue
		}
		how := why
		if how == "" {
			how = "by name"
			if f.Matched > 0 {
				how = "by its values"
			}
		}
		if v := (&verdict{f.Category, f.Severity, f.Confidence, how}); w.worse(v) {
			w = v
		}
	}
	return w, paths
}

// byName judges a label by the scan's name rules alone.
func byName(table, label, class, why string) *verdict {
	sub := detect.Subject{Table: table, Column: label, Name: label, DataType: classType(class), Context: detect.Tokens(table)}
	return worst(detect.Analyze(sub, nil), why)
}

// worst is the worst finding on the whole value at medium confidence or
// higher.
func worst(fs []model.Finding, why string) *verdict {
	var w *verdict
	for _, f := range fs {
		if f.Path != "" || f.Confidence < model.ConfidenceMedium {
			continue
		}
		if v := (&verdict{f.Category, f.Severity, f.Confidence, why}); w.worse(v) {
			w = v
		}
	}
	return w
}

// value shows one value, and says what happened to it: "" for shown as
// stored, "replaced (…)" or "withheld (…)".
func (r *Redactor) value(p *plan, v Value, row []Value) (any, string) {
	switch {
	case v.Null:
		return nil, ""
	case len(v.Bytes) == 0 && v.Withheld == 0:
		return "", ""
	case v.Withheld > 0:
		return Withheld, "withheld (over 1 MiB)"
	case p.binary:
		return r.binaryToken(v.Bytes), "replaced (binary, as tokens)"
	case p.withhold != "":
		return Withheld, p.withhold
	case !utf8.Valid(v.Bytes):
		return Withheld, "withheld (not valid UTF-8)"
	case p.definer:
		return "[account]", "replaced (accounts)"
	case p.whole != nil && (p.own || !isClass(p.whole.cat, v.Bytes)):
		return r.Token(string(p.whole.cat), v.Bytes), "replaced (" + string(p.whole.cat) + ", " + p.whole.why + ")"
	}
	paths, levels := p.paths, p.levels
	if p.kv != nil {
		key := row[p.kv.keyIndex]
		if key.Null || key.Withheld > 0 || !utf8.Valid(key.Bytes) {
			return Withheld, "withheld (its row has no key to judge it by)"
		}
		fs := r.keyFindings(p.kv, string(key.Bytes))
		if w := worst(fs, "by its row's key"); w != nil {
			return r.Token(string(w.cat), v.Bytes), "replaced (" + string(w.cat) + ", " + w.why + ")"
		}
		paths, levels = flagged(fs)
	}
	s, m := string(v.Bytes), p.made
	if p.keys {
		s = r.keyNames(s)
	}
	if m != nil && m.inside && (m.calls&changes != 0 || m.calls&(cuts|builds) == cuts|builds) && !m.own[s] && strings.TrimSpace(s) != "" {
		return Withheld, withheldCut
	}
	out, edited, held, err := r.text(s, paths, levels, m)
	if errors.Is(err, detect.ErrNotStructured) {
		// Not one whole JSON or serialized value: a part of one, a value taken
		// out of one, or plain text.
		inside, whole := s, true
		if !r.copy {
			inside, whole = r.piece(s, len(paths) > 0 || m != nil && m.inside)
		}
		switch {
		case p.made == nil && p.named == nil || m != nil && m.own[s] || strings.TrimSpace(s) == "" || s == "true" || s == "false" || s == "null":
		case m != nil && m.at != nil && !isClass(m.at.Category, unquoted(s)):
			return r.Token(string(m.at.Category), unquoted(s)), "replaced (" + string(m.at.Category) + ", by its JSON path)"
		case p.named != nil && !isClass(p.named.cat, unquoted(s)):
			return r.Token(string(p.named.cat), unquoted(s)), "replaced (" + string(p.named.cat) + ", " + p.named.why + ")"
		case m != nil && (m.among != nil || m.cutShort(s) || m.finds && len(m.levels) > 0):
			return Withheld, withheldCut
		}
		if !whole {
			return Withheld, withheldPiece
		}
		out = r.spans(accounts(inside))
		edited, err = out != string(v.Bytes), nil
	}
	switch {
	case err != nil:
		return Withheld, "withheld (a structured value prodmask couldn't edit)"
	case held:
		return cut(out), "replaced (found in the text, with a piece of a JSON or PHP value in it withheld)"
	case edited || s != string(v.Bytes):
		return cut(out), "replaced (found in the text)"
	}
	return cut(out), ""
}

const (
	withheldCut = "withheld (cut, changed or taken from a column whose JSON or PHP values hold flagged ones; " +
		"select the column itself, or one JSON value by its path)"
	withheldPiece = "withheld (a piece of a JSON or PHP value, whose flagged parts prodmask can't tell)"
)

// opened finds a text that starts as a JSON or PHP-serialized value does,
// in letters of either case, or in inText one that may hold a start.
var (
	opened = regexp.MustCompile(`(?i)^\s*(?:[{\[]|[a-z]:[0-9.\-]+[:;])`)
	inText = regexp.MustCompile(`(?i)[{\[]|\b[a-z]:[0-9.\-]+[:;]`)
)

// cutShort reports whether a text that is no whole JSON or serialized value
// may hold a piece of one with flagged values. What a function gives from a
// value's start shows how the value starts, and a text built around one holds
// its brackets.
func (m *made) cutShort(s string) bool {
	switch {
	case !m.inside:
		return false
	case m.calls&(cuts|edits) != 0:
		return true
	case m.calls&builds != 0:
		return inText.MatchString(s)
	}
	return m.calls&starts != 0 && opened.MatchString(s)
}

// className is a PHP class's full name, such as App\Jobs\SendInvoice. With one
// backslash, as in CORP\Jane, it may be a login.
var className = regexp.MustCompile(`^\\?[A-Z]\w*(?:\\[A-Z]\w*){2,}$`)

// isClass reports a class's name where a person's would stand: Laravel keeps
// a job's class under displayName.
func isClass(cat model.Category, value []byte) bool {
	return cat == model.CatPersonName && className.Match(value)
}

// unquoted is the text of a JSON string, so that its token is the one the
// text has everywhere.
func unquoted(s string) []byte {
	var text string
	if strings.HasPrefix(s, `"`) && json.Unmarshal([]byte(s), &text) == nil {
		return []byte(text)
	}
	return []byte(s)
}

// piece finds what only a JSON or PHP-serialized value, or a part of one,
// holds: its start, a key, or a text's length.
var piece = regexp.MustCompile(`^\s*(?:\[\s*)*(?:\{\s*(?:\\?"|\})|\[\s*(?:\\?"|\])|(?i:[aoc]):[0-9]+:)|"\s*:|\b[sS]:[0-9]+:\\?"`)

// pieceValue finds a key in a piece, and the text, number or list beside it:
// a JSON or PHP-serialized one, or one inside a JSON text, whose quotes have a
// backslash. The piece's end may cut a text short.
var pieceValue = regexp.MustCompile(`(?i)"([^"\\]+)"(?:\s*:\s*|;)(?:s:([0-9]+):"|"((?:[^"\\]|\\.)*)|(?:[id]:)?(-?[0-9][0-9.]*)|(\[|a:[0-9]+:\{i:))` +
	`|\\"([^"\\]+)\\"(?:\s*:\s*|;)(?:(?:s:[0-9]+:)?\\"((?:[^"\\]|\\[^"])*)|(?:[id]:)?(-?[0-9][0-9.]*)|(\[|a:[0-9]+:\{i:))`)

// piece shows a text that holds a piece of a JSON or serialized value, such
// as one a statement cut or a log line around one. The values beside keys
// whose names say what they hold become tokens, as in a whole value. ok is
// false for a text it can't show: a piece of a value that holds flagged ones,
// whose paths it can't tell, or one with such a key above a list.
func (r *Redactor) piece(s string, flagged bool) (out string, ok bool) {
	if !piece.MatchString(s) {
		return s, true
	}
	if flagged {
		return "", false
	}
	var b strings.Builder
	at := 0
	for _, m := range pieceValue.FindAllStringSubmatchIndex(s, -1) {
		group := func(i int) (from, to int) { return m[2*i], m[2*i+1] }
		key, text, number, list := 1, 3, 4, 5
		if m[2] < 0 { // a piece inside a JSON text
			key, text, number, list = 6, 7, 8, 9
		}
		from, to := group(key)
		nm := nameSays(s[from:to])
		if nm == nil {
			continue
		}
		if from, _ = group(list); from >= 0 {
			return "", false
		}
		if from, to = group(text); from < 0 {
			from, to = group(number)
		}
		if i, j := group(2); i >= 0 { // PHP gives a text's length
			n, _ := strconv.Atoi(s[i:j])
			from = m[1]
			to = min(len(s), from+n)
		}
		if from < at || from == to {
			continue
		}
		b.WriteString(s[at:from] + r.Token(string(nm.Category), []byte(s[from:to])))
		at = to
	}
	return b.String() + s[at:], true
}

// keyWord is a word of a key name.
var keyWord = regexp.MustCompile(`[^\s,;'"]+`)

// keyNames replaces the data that key names carry, such as an address after
// um_email_as_username_, as reports show it by *, and whole addresses that a
// template would cut, as at an apostrophe or an accent.
func (r *Redactor) keyNames(s string) string {
	var parts []detect.Span
	for _, w := range keyWord.FindAllStringIndex(s, -1) {
		t := detect.Template(s[w[0]:w[1]])
		before, _, ok := strings.Cut(t.Pattern, "*")
		if t.Carries == "" || !ok {
			continue
		}
		after := t.Pattern[strings.LastIndexByte(t.Pattern, '*')+1:]
		parts = append(parts, detect.Span{Start: w[0] + len(before), End: w[1] - len(after), Kind: string(t.Carries)})
	}
	for _, sp := range detect.FindSpans(s, r.finders) {
		if sp.Kind != detect.SpanEmail {
			continue
		}
		for _, p := range detect.DataPrefixes() {
			if strings.HasPrefix(s[sp.Start:sp.End], p) {
				sp.Start += len(p)
			}
		}
		parts = append(parts, sp)
	}
	slices.SortStableFunc(parts, func(a, b detect.Span) int { return a.Start - b.Start })
	var b strings.Builder
	at := 0
	for i := 0; i < len(parts); {
		p := parts[i]
		for i++; i < len(parts) && parts[i].Start < p.End; i++ {
			p.End = max(p.End, parts[i].End)
		}
		b.WriteString(s[at:p.Start] + r.Token(p.Kind, []byte(s[p.Start:p.End])))
		at = p.End
	}
	return b.String() + s[at:]
}

// profileKeys profiles each key's values in the result, as the scan
// profiles a key's sampled values, so a key the table's judgement didn't
// sample is still judged by what the result holds under it.
func (r *Redactor) profileKeys(kp *kvPlan, col int, rows [][]Value) {
	byKey := map[string][]string{}
	var order []string
	for _, row := range rows {
		k, v := row[kp.keyIndex], row[col]
		if k.Null || v.Null || k.Withheld > 0 || v.Withheld > 0 || !utf8.Valid(k.Bytes) || !utf8.Valid(v.Bytes) {
			continue
		}
		key := string(k.Bytes)
		if _, ok := byKey[key]; !ok {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], string(v.Bytes))
	}
	words := detect.Tokens(kp.table.Name)
	for _, key := range order {
		label := key
		if kp.meta != nil && kp.meta.Label != nil {
			label = kp.meta.Label(key)
		}
		prof := detect.NewProfileNamed(label).WithContext(words)
		for _, v := range byKey[key] {
			prof.Add(v)
		}
		sub := detect.Subject{Table: kp.table.Name, Column: kp.value, MetaKey: key, Name: label, Context: words, Sampled: true, AllPaths: true}
		for _, f := range detect.Analyze(sub, prof) {
			if f.Confidence >= model.ConfidenceMedium {
				kp.byValues[key] = append(kp.byValues[key], f)
			}
		}
	}
}

// keyFindings are the findings that judge a key/value row by its key: the
// table's for the key, a key family's, and the result's own values' under
// the key, or without any, the presets' hint and the key's name.
func (r *Redactor) keyFindings(kp *kvPlan, k string) []model.Finding {
	label := k
	var hint *detect.Hint
	shown := detect.ShowKey(k)
	if kp.meta != nil {
		if kp.meta.Label != nil {
			label = kp.meta.Label(k)
			shown = detect.ShowKey(label)
		}
		if kp.meta.Guard && detect.FreeTextKey(k) {
			shown = detect.HiddenKey
		}
		if h := kp.meta.Keys[k]; h != nil {
			hint = h
		} else if kp.meta.HintFor != nil {
			hint = kp.meta.HintFor(k)
		}
	}
	fs := slices.Clone(kp.exact[strings.ToLower(shown)])
	for _, f := range kp.families {
		if globMatch(strings.ToLower(f.MetaKey), strings.ToLower(label)) {
			fs = append(fs, f)
		}
	}
	if fs = append(fs, kp.byValues[k]...); len(fs) > 0 {
		return fs
	}
	sub := detect.Subject{Table: kp.table.Name, Column: kp.value, MetaKey: k, Name: label,
		Context: detect.Tokens(kp.table.Name), Hint: hint}
	return detect.Analyze(sub, nil)
}

// flagged gives the paths a row's findings flag inside its value, and the
// levels where they hide keys. A path keeps its first finding's category, so
// its tokens' kind comes from the table's findings, which every result shares,
// before the result's own.
func flagged(fs []model.Finding) (paths map[string]model.Category, levels []string) {
	paths = map[string]model.Category{}
	for _, f := range fs {
		if _, ok := paths[f.Path]; ok || f.Path == "" {
			continue
		}
		paths[f.Path] = f.Category
		levels = addLevels(levels, detect.HiddenPrefixes(f.Path)...)
	}
	return paths, levels
}

// globMatch matches a key against a family's pattern, where * stands for
// any run of characters.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(s, part)
		}
		j := strings.Index(s, part)
		if j < 0 {
			return false
		}
		s = s[j+len(part):]
	}
	return true
}

// text shows a text value: accounts in SHOW output, then a JSON or PHP-
// serialized value edited leaf by leaf, or spans in plain text. paths are
// the flagged paths as the findings show them, and levels where they hide
// keys: there a key shows as a token, as a key that is data does. held
// reports that a text inside is withheld. An error means the value is.
func (r *Redactor) text(s string, paths map[string]model.Category, levels []string, m *made) (out string, edited, held bool, err error) {
	s0 := s
	s = accounts(s)
	category := pathCategories(paths)
	var numbers []string // each number's stand-in, then its token
	token := func(l detect.Leaf, cat model.Category) (string, bool) {
		if l.Value == "" || isClass(cat, []byte(l.Value)) {
			return "", false
		}
		t := r.Token(string(cat), []byte(l.Value))
		if l.Kind != detect.LeafNumber {
			return t, true
		}
		// The editor writes only a number where one stood. This one is as long
		// as the token that takes its place below, so the lengths PHP writes
		// hold, and no two start with the same nine digits.
		n := fmt.Sprintf("9%08d%0*d", len(numbers), len(t)-9, 0)
		numbers = append(numbers, n, t)
		return n, true
	}
	out, edited, err = detect.EditStructured(s, func(l detect.Leaf) (string, bool) {
		switch l.Kind {
		case detect.LeafKey:
			if !r.copy && (l.DataKey || piece.MatchString(l.Key) || m.found(l.Key) || detect.HiddenInRows(l.Segment) && (atLevel(levels, l.Path) || m.hides(l.Full, l.Key))) {
				return r.Token(r.keyKind(l.Key), []byte(l.Key)), true
			}
			if m != nil && m.calls&(builds|changes) != 0 && !m.own[l.Key] { // a value of the column may be a key here
				if f := cmp.Or(m.at, m.among, m.led(append(namedKeys(l.Full), l.Key))); f != nil {
					return r.Token(string(f.Category), []byte(l.Key)), true
				}
			}
			if t := r.spans(l.Key); t != l.Key {
				return t, true
			}
		case detect.LeafString, detect.LeafNumber:
			if cat, ok := category(l.Path); ok {
				return token(l, cat)
			}
			if f := m.lookup(l.Full); f != nil {
				return token(l, f.Category)
			}
			if !r.copy && l.Name != "" {
				if nm := nameSays(l.Name); nm != nil {
					return token(l, nm.Category)
				}
			}
			if l.Kind == detect.LeafNumber {
				if spans := detect.FindSpans(l.Value, r.finders); len(spans) > 0 { // a card number
					return token(l, model.Category(spans[0].Kind))
				}
			} else if m.found(l.Value) {
				held = true
				return Withheld, true
			} else {
				inside := l.Value
				if !r.copy && piece.MatchString(inside) {
					var ok bool
					if inside, ok = r.piece(inside, goOn(paths, l.Path) || m.goesOn(l.Full)); !ok {
						held = true
						return Withheld, true
					}
				}
				if t := r.spans(inside); t != l.Value {
					return t, true
				}
			}
		}
		return "", false
	})
	if err != nil {
		return "", false, false, err
	}
	out = strings.NewReplacer(numbers...).Replace(out)
	return out, edited || out != s0, held, nil
}

// goOn reports whether a flagged path goes on from a leaf's raw path.
func goOn(paths map[string]model.Category, raw []string) bool {
	for p := range paths {
		for i := range p {
			if (p[i] == '.' || p[i] == '[' || p[i] == '{') && detect.MatchShown(p[:i], raw) {
				return true
			}
		}
	}
	return false
}

// pathCategories is pathCategory for the leaves of one value, whose paths
// often repeat.
func pathCategories(paths map[string]model.Category) func(raw []string) (model.Category, bool) {
	type answer struct {
		cat model.Category
		ok  bool
	}
	known := map[string]answer{}
	return func(raw []string) (model.Category, bool) {
		if len(paths) == 0 {
			return "", false
		}
		key := strings.Join(raw, "\x00")
		a, ok := known[key]
		if !ok {
			a.cat, a.ok = pathCategory(paths, raw)
			known[key] = a
		}
		return a.cat, a.ok
	}
}

// pathCategory is the category of the flagged path that stands for a leaf's
// raw path (detect.MatchShown). Where more than one path does, the one with
// the fewest hidden keys wins, then the first in order, so the choice never
// rests on a map's order.
//
// A path through a hidden key also stands for the keys at its level that
// held no finding, such as a version beside the logins. The mcp can't tell
// those from the keys the scan sampled, so a number there takes a token as
// well.
func pathCategory(paths map[string]model.Category, raw []string) (model.Category, bool) {
	hit, ok := "", false
	for p := range paths {
		if !detect.MatchShown(p, raw) {
			continue
		}
		if !ok || cmp.Or(cmp.Compare(strings.Count(p, detect.HiddenKey), strings.Count(hit, detect.HiddenKey)),
			strings.Compare(p, hit)) < 0 {
			hit, ok = p, true
		}
	}
	return paths[hit], ok
}

// atLevel reports whether a key sits at one of the levels: whether the raw
// path of the map that holds it matches one.
func atLevel(levels []string, holder []string) bool {
	return slices.ContainsFunc(levels, func(l string) bool { return detect.MatchShown(l, holder) })
}

// keyKind is the token kind of a key that is itself data.
func (r *Redactor) keyKind(key string) string {
	if spans := detect.FindSpans(key, r.finders); len(spans) > 0 {
		return spans[0].Kind
	}
	return "data_key"
}

// spans replaces the spans the finders find by their kind's token.
func (r *Redactor) spans(s string) string {
	spans := detect.FindSpans(s, r.finders)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	at := 0
	for _, sp := range spans {
		b.WriteString(s[at:sp.Start])
		b.WriteString(r.Token(sp.Kind, []byte(s[sp.Start:sp.End])))
		at = sp.End
	}
	b.WriteString(s[at:])
	return b.String()
}

// Text shows a text from the schema, such as a comment: accounts and spans
// replaced, withheld if it isn't valid UTF-8.
func (r *Redactor) Text(s string) string {
	if !utf8.ValidString(s) {
		return Withheld
	}
	return report.Clean(cut(r.spans(accounts(s))))
}

// finders are the span finders: under --copy, secrets, passwords in URLs
// and password hashes only; otherwise every built-in one but loose phone
// numbers, with the keep-list (reserved example emails, published test
// cards, and loopback, unspecified and documentation addresses) shown as
// stored. Both add the * and 40 hex hash, which the built-in finder doesn't
// read.
func finders(checkedCopy bool) []detect.SpanFinder {
	var out []detect.SpanFinder
	for _, f := range detect.SpanFinders() {
		switch f.Kind {
		case detect.SpanSecret, detect.SpanURLPassword, detect.SpanPasswordHash:
			out = append(out, f)
		case detect.SpanLoosePhone:
		default:
			if !checkedCopy {
				out = append(out, f.Keep(keep))
			}
		}
	}
	return append(out, detect.SpanFinder{Kind: detect.SpanPasswordHash, Find: nativeHashes})
}

// keep reports whether a span is replaced: not when it's on the keep-list.
func keep(text string, sp detect.Span) bool {
	switch sp.Kind {
	case detect.SpanEmail:
		return sp.Detail != "reserved"
	case detect.SpanCard:
		return sp.Detail != "test"
	case detect.SpanIP:
		addr, err := netip.ParseAddr(strings.Trim(text[sp.Start:sp.End], "[]"))
		return err != nil || !documentation(addr.Unmap())
	}
	return true
}

var docPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

// documentation reports a loopback, unspecified or documentation address.
func documentation(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	for _, p := range docPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// nativeHash is MySQL's mysql_native_password hash: * and 40 hex digits.
var nativeHash = regexp.MustCompile(`\*[0-9A-Fa-f]{40}`)

func nativeHashes(s string) []detect.Span {
	var out []detect.Span
	for _, loc := range nativeHash.FindAllStringIndex(s, -1) {
		if loc[1] < len(s) && isHex(s[loc[1]]) {
			continue
		}
		out = append(out, detect.Span{Start: loc[0], End: loc[1], Kind: detect.SpanPasswordHash, Detail: "mysql_native_password"})
	}
	return out
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// Accounts and connections in SHOW output: a view's, trigger's or
// routine's definer, and a FEDERATED table's connection string.
var (
	definerClause = regexp.MustCompile("(?i)\\bDEFINER\\s*=\\s*(`[^`]*`|'[^']*'|\"[^\"]*\"|[^\\s@]+)\\s*@\\s*(`[^`]*`|'[^']*'|\"[^\"]*\"|[^\\s*/]+)")
	connClause    = regexp.MustCompile(`(?i)\bCONNECTION\s*=\s*'(?:[^'\\]|\\.|'')*'`)
)

func accounts(s string) string {
	if !strings.Contains(strings.ToUpper(s), "DEFINER") && !strings.Contains(strings.ToUpper(s), "CONNECTION") {
		return s
	}
	s = definerClause.ReplaceAllString(s, "DEFINER=[account]")
	return connClause.ReplaceAllString(s, "CONNECTION='[redacted]'")
}

// tokenText finds the tokens in a value shown, so a cut never splits one.
var tokenText = regexp.MustCompile(`\[(?:[a-z_]+ [0-9a-f]{12}|binary \d+ bytes [0-9a-f]{12}|account|redacted|withheld)\]`)

// cut cuts a value shown at ValueChars characters, never inside a token.
func cut(s string) string {
	n := utf8.RuneCountInString(s)
	if n <= ValueChars {
		return s
	}
	at, i := 0, 0
	for at = range s {
		if i == ValueChars {
			break
		}
		i++
	}
	for _, loc := range tokenText.FindAllStringIndex(s, -1) {
		if loc[0] < at && at < loc[1] {
			at = loc[0]
			break
		}
	}
	return s[:at] + "…(" + thousands(utf8.RuneCountInString(s[at:])) + " more characters)"
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// typeClass is a result or schema column type's class: string, number,
// date and time, or binary (BLOB, VARBINARY, BINARY, BIT and GEOMETRY).
func typeClass(t string) string {
	t = strings.TrimPrefix(strings.ToUpper(t), "UNSIGNED ")
	switch {
	case strings.Contains(t, "BLOB") || strings.Contains(t, "BINARY") || t == "BIT" || t == "GEOMETRY":
		return "binary"
	case strings.Contains(t, "INT") || t == "DECIMAL" || t == "NUMERIC" || t == "FLOAT" || t == "DOUBLE" || t == "REAL" ||
		t == "NEWDECIMAL" || t == "DEC" || t == "FIXED":
		return "number"
	case t == "DATE" || t == "DATETIME" || t == "TIMESTAMP" || t == "TIME" || t == "YEAR" || t == "NEWDATE":
		return "date"
	}
	return "string"
}

// dataType is a result column's type as information_schema's DATA_TYPE
// would give it, for the name rules.
func dataType(t string) string {
	return strings.ToLower(strings.TrimPrefix(strings.ToUpper(t), "UNSIGNED "))
}

// classType is a type of the class, for judging a label by name. A number
// under a phone's name may be a count of them, so a number's type is one that
// holds no phone number: a column of its own type is judged by its table.
func classType(class string) string {
	switch class {
	case "number":
		return "mediumint"
	case "date":
		return "datetime"
	case "binary":
		return "blob"
	}
	return "varchar"
}
