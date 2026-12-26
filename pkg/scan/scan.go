// Package scan runs a read-only scan of one database. It reads the schema,
// samples rows, judges every column and meta key, works out how tables link
// up, and lists what a plain copy would let staging do to real people.
package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/infer"
	"github.com/ProdMask/ProdMask/pkg/introspect"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/preset"
	"github.com/ProdMask/ProdMask/pkg/sample"
)

// Options control a scan.
type Options struct {
	SampleRows     int  // rows per table
	MetaSampleRows int  // rows per key/value table too big to read whole
	KeySampleRows  int  // rows per key of a key/value table
	Samples        bool // false samples no rows; the platform checks still read settings rows
	// SampleKeysOnly reads every key/value table by sampling, as for tables
	// too large to list their keys: a window of rows plus probes for the
	// keys presets know.
	SampleKeysOnly bool
	Preset         string
	MaxValueLen    int
	Version        string
	Progress       func(done, total int, table string)
	// SchemaRetry says how the schema is read again when the server's time
	// limit stops a read.
	SchemaRetry introspect.Retry
}

// Defaults for Options.
const (
	DefaultSampleRows     = 300
	DefaultMetaSampleRows = 3000
	DefaultKeySampleRows  = 20
	DefaultMaxValueLen    = 4096
)

// noColumns is why a table the server lists without its columns wasn't
// sampled. Every table has columns, so the scan hasn't checked this one.
const noColumns = "the server lists none of its columns; the login may not be able to read it, or it was being changed"

// Run scans the database behind the session.
func Run(ctx context.Context, sess *dbconn.Session, opts Options) (*model.Result, error) {
	start := time.Now()
	if opts.MaxValueLen <= 0 {
		opts.MaxValueLen = DefaultMaxValueLen
	}
	if opts.KeySampleRows <= 0 {
		opts.KeySampleRows = DefaultKeySampleRows
	}
	res := &model.Result{
		Tool: "prodmask", Version: opts.Version, GeneratedAt: start.UTC().Truncate(time.Second),
		Server: sess.Server, Database: sess.Database,
		Options: model.ScanOptions{
			SampleRows: opts.SampleRows, MetaSampleRows: opts.MetaSampleRows, KeySampleRows: opts.KeySampleRows,
			Samples: opts.Samples, Preset: opts.Preset, TimeoutSeconds: sess.Timeout.Seconds(),
		},
		Warnings: append([]string(nil), sess.Warnings...),
	}

	schema, err := introspect.LoadWith(ctx, sess.DB, sess.Database, opts.SchemaRetry)
	if err != nil {
		return nil, err
	}
	if len(schema.Tables) == 0 {
		res.Warnings = append(res.Warnings, "the database has no tables, or the user cannot see them")
	} else if err := introspect.WholeDatabase(ctx, sess.DB, sess.Database); err != nil {
		why, more := dbconn.ErrorText(err), ""
		switch {
		case dbconn.IsDenied(err):
			more = fmt.Sprintf(" (%s), and the server doesn't name what it leaves out", why)
			why = model.NoRight
		case errors.Is(err, introspect.ErrAskedTable):
			why = err.Error()
		}
		res.Unfinished = append(res.Unfinished, model.Unfinished{What: model.RestOfDatabase, CouldHide: model.SeverityCritical, Why: why})
		said, denied := model.PartOfDatabase(res.Unfinished)
		said += more + ", so this report can lack tables and columns"
		if denied {
			said += fmt.Sprintf(". To show them all, grant the login SELECT and SHOW VIEW on `%s`.*", sess.Database)
		}
		res.Warnings = append(res.Warnings, said)
	}

	// Server-side timeouts stop slow statements; this is the backstop.
	queryTimeout := sess.Timeout + 15*time.Second
	pr := &preset.Result{}
	if opts.Preset != "none" {
		pr = preset.Detect(ctx, sess.DB, schema, opts.Preset, queryTimeout)
	}
	res.Platforms = pr.Platforms
	res.SideEffects = pr.SideEffects
	res.Warnings = append(res.Warnings, pr.Warnings...)
	res.Unfinished = append(res.Unfinished, pr.Unfinished...)

	sampler := &sample.Sampler{DB: sess.DB, MaxValueLen: opts.MaxValueLen, Timeout: queryTimeout, Hex: hexColumn(pr)}
	ids := infer.NewIDValues()

	metas := map[string]*preset.MetaTable{}
	for _, t := range schema.Tables {
		if !t.IsData() {
			continue
		}
		if m := pr.Meta[t.Name]; m != nil {
			metas[t.Name] = m
		} else if m := genericMeta(t, pr); m != nil {
			metas[t.Name] = m
		}
	}
	// Key/value tables first, the main site's before the others, so they
	// draw on the scan's budgets first.
	order := planOrder(schema.Tables, metas)
	b := newBudget()

	for i, t := range order {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if opts.Progress != nil {
			opts.Progress(i, len(order), t.Name)
		}
		ts := model.TableSummary{Name: t.Name, Kind: "table", RowsEstimate: t.RowsEstimate}
		if a, ok := pr.Actions[t.Name]; ok {
			ts.Action, ts.ActionReason = a.Action, a.Reason
		}
		if !t.IsData() {
			ts.Kind = strings.ToLower(t.Type)
			if t.IsView() {
				ts.Kind = "view"
			}
			res.Tables = append(res.Tables, ts)
			continue
		}
		meta := metas[t.Name]
		if meta != nil {
			ts.Kind = "key/value"
			ts.KeyColumn, ts.ValueColumn = meta.Key, meta.Value
		}

		var r tableReads
		why := "" // why the table's read isn't finished
		switch {
		case len(t.Columns) == 0:
			ts.Error, why = noColumns, "no columns listed"
		case opts.Samples:
			r = readTable(ctx, sess, sampler, t, meta, pr, opts, b)
			if r.kv != nil {
				why = r.kv.stopped
			}
			if r.sampleErr != nil {
				ts.Error = dbconn.ErrorText(r.sampleErr)
				why = ts.Error
			}
			if r.s != nil {
				ids.Collect(t, r.s)
			}
		}
		if ts.Error != "" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not sample %s: %s", t.Name, ts.Error))
		}
		if why != "" {
			res.Unfinished = append(res.Unfinished, model.Unfinished{What: model.UnfinishedTable, CouldHide: model.SeverityCritical, Why: why})
		}
		res.Unfinished = append(res.Unfinished, r.rowFailed...)
		judgeTable(res, t, ts, meta, r.s, r.kv, r.rows, r.rowWarns, pr, scanLimits)
	}
	if opts.Progress != nil {
		opts.Progress(len(order), len(order), "")
	}
	sort.SliceStable(res.Tables, func(i, j int) bool { return res.Tables[i].Name < res.Tables[j].Name })

	inf := &infer.Inferrer{Schema: schema, IDs: ids, Prefixes: pr.Prefixes, OtherPrefixes: pr.OtherPrefixes, Known: pr.Relationships}
	rels, warns := infer.Verify(ctx, sess.DB, ids, schema, inf.Relationships(), queryTimeout)
	res.Relationships = rels
	res.Warnings = append(res.Warnings, warns...)
	weakenDeviceReferences(res, schema)
	matchNumberLinks(res, schema)
	matchTextLinks(res, schema)

	detect.SortFindings(res.Findings)
	sortRelationships(res.Relationships)
	// Verify checked each link with its stored type value. From here on the
	// result carries only what a report may show of it, so every writer,
	// Pro's included, gets that.
	for i, r := range res.Relationships {
		res.Relationships[i].TypeValue = detect.ShowType(r.TypeValue)
	}
	summarize(res, time.Since(start))
	return res, nil
}

// hexColumn picks the columns the sampler reads as hex: short binary
// columns named like IP addresses, decoded in memory. A preset's column is
// judged as the preset says.
func hexColumn(pr *preset.Result) func(t *model.Table, c *model.Column) bool {
	return func(t *model.Table, c *model.Column) bool {
		return pr.ColumnHint(t.Name, c.Name) == nil && detect.BinaryIPColumn(t.Name, c.Name)
	}
}

// windowRows is how many rows a table's sample reads. Lookups read each
// key's oldest rows; the window adds the middle and newest ones for keys on
// many rows, such as a nickname every user has. A whole read needs no
// window for its values, nor does a table keyed by data.
func windowRows(opts Options, kv *kvRead) int {
	if kv != nil && kv.mode != modeWhole && !kv.demoted {
		return opts.MetaSampleRows
	}
	return opts.SampleRows
}

var cacheWords = wordSet("cache caches")

// cacheTable reports whether a table's name says it is a cache.
func cacheTable(t *model.Table) bool {
	return anyWord(detect.Tokens(t.Name), cacheWords)
}

// holdsText reports whether a table's sample, or its key/value reads, hold
// at least one filled text value.
func holdsText(s *sample.Sample, kv *kvRead) bool {
	if s != nil {
		for i, c := range s.Columns {
			if !sample.IsText(c) {
				continue
			}
			for _, r := range s.Rows {
				if r[i].Valid && strings.TrimSpace(r[i].String) != "" {
					return true
				}
			}
		}
	}
	if kv != nil {
		for _, rows := range kv.values {
			for _, r := range rows {
				if !r.Null && strings.TrimSpace(r.Value) != "" {
					return true
				}
			}
		}
	}
	return false
}

// weakenDeviceReferences lowers a device ID found on a column that a
// declared or confirmed relationship joins to a parent's primary key named
// id or uuid: such a column most likely references a devices table, as
// user_id does users. The tables' counts are redone.
func weakenDeviceReferences(res *model.Result, schema *model.Schema) {
	parents := map[string]string{}
	for _, r := range res.Relationships {
		if (r.Status != model.RelDeclared && r.Status != model.RelConfirmed) || len(r.ChildColumns) != 1 ||
			len(r.ParentColumns) != 1 {
			continue
		}
		if p := strings.ToLower(r.ParentColumns[0]); p != "id" && p != "uuid" {
			continue
		}
		if pt := schema.Table(r.ParentTable); pt == nil || pt.SinglePK() == nil ||
			!strings.EqualFold(pt.SinglePK().Name, r.ParentColumns[0]) {
			continue
		}
		parents[r.ChildTable+"\x00"+r.ChildColumns[0]] = r.ParentTable + "." + r.ParentColumns[0]
	}
	changed := map[string]bool{}
	for i := range res.Findings {
		f := &res.Findings[i]
		parent, ok := parents[f.Table+"\x00"+f.Column]
		if !ok || f.Category != model.CatDeviceID || f.Confidence == model.ConfidenceLow || f.MetaKey != "" {
			continue
		}
		f.Confidence, f.Severity = model.ConfidenceLow, model.SeverityLow
		note := "a relationship joins this column to " + parent + ": it's likely a reference; if " + parent +
			" holds the device IDs themselves, mask both the same way"
		if f.Note != "" {
			note = f.Note + "; " + note
		}
		f.Note = note
		changed[f.Table] = true
	}
	recount(res, changed)
}

// matchNumberLinks gives the number columns that declared or confirmed links
// join one rule, since a copy that replaces one end of a link alone breaks it.
// Where their numbers are IDs, the columns hold references, and their findings
// are lowered. Otherwise all of them take the best finding among them. Only
// masks that make another number count: a column that's emptied points at
// nothing, and kept ones still match.
func matchNumberLinks(res *model.Result, schema *model.Schema) {
	type end struct{ table, column string }
	type link struct{ child, parent end }
	var links []link
	columns := map[end]*model.Column{}
	for _, r := range res.Relationships {
		if (r.Status != model.RelDeclared && r.Status != model.RelConfirmed) || len(r.ChildColumns) == 0 ||
			len(r.ParentColumns) != len(r.ChildColumns) || r.TypeColumn != "" {
			continue
		}
		ct, pt := schema.Table(r.ChildTable), schema.Table(r.ParentTable)
		if ct == nil || pt == nil {
			continue
		}
		// A link of two columns or more joins them pair by pair, in its order. One
		// into its own table can name a column on both sides, which joins nothing.
		for i := range r.ChildColumns {
			cc, pc := ct.Column(r.ChildColumns[i]), pt.Column(r.ParentColumns[i])
			if cc == nil || pc == nil || cc == pc || !sample.IsInteger(cc) || !sample.IsInteger(pc) {
				continue
			}
			l := link{end{ct.Name, cc.Name}, end{pt.Name, pc.Name}}
			columns[l.child], columns[l.parent] = cc, pc
			links = append(links, l)
		}
	}
	whole := func(f *model.Finding) (end, bool) {
		e := end{f.Table, f.Column}
		return e, columns[e] != nil && f.Path == "" && f.MetaKey == "" && f.Where == "" && !f.KeyName && f.Confidence > model.ConfidenceLow
	}
	judged := map[end]*model.Finding{} // each column's most severe finding on its whole value
	for i := range res.Findings {
		f := &res.Findings[i]
		if e, ok := whole(f); ok && (judged[e] == nil || f.Severity > judged[e].Severity) {
			judged[e] = f
		}
	}

	// The links join the columns into groups: next leads from one to the last
	// of its group, which stands for it.
	next := map[end]end{}
	last := func(e end) end {
		for n, ok := next[e]; ok; n, ok = next[e] {
			if m, ok := next[n]; ok {
				next[e] = m // halves the way for the next call
			}
			e = n
		}
		return e
	}
	var ends []end
	points := map[end]bool{} // the columns that point at another, once each
	for _, l := range links {
		if clears(judged[l.child]) || clears(judged[l.parent]) {
			continue
		}
		for _, e := range []end{l.parent, l.child} {
			if _, ok := points[e]; !ok {
				points[e], ends = false, append(ends, e)
			}
		}
		points[l.child] = true
		if a, b := last(l.child), last(l.parent); a != b {
			next[a] = b
		}
	}
	// The columns that point at none come first, then by name, so the order of
	// the links settles nothing.
	sort.Slice(ends, func(i, j int) bool {
		a, b := ends[i], ends[j]
		if points[a] != points[b] {
			return points[b]
		}
		return cmp.Or(cmp.Compare(a.table, b.table), cmp.Compare(a.column, b.column)) < 0
	})
	type group struct {
		best        *model.Finding // its best finding whose mask makes another number
		from, id    end            // the columns of that finding, and of its IDs
		named, data bool           // what its columns that point at none are: named an ID, or anything else
		filled      bool           // the server fills one of its columns
	}
	// A finding is sure when the values match it, or when its name is a national
	// ID's, which no value can prove. An unsure one on columns that all lead to
	// an ID is a reference's name.
	sure := func(f *model.Finding) bool {
		return f.Confidence == model.ConfidenceHigh || f.Category == model.CatNationalID
	}
	references := func(g *group) bool { return g.filled || g.named && !g.data && !sure(g.best) }
	groups := map[end]*group{}
	for _, e := range ends {
		g := groups[last(e)]
		if g == nil {
			g = &group{}
			groups[last(e)] = g
		}
		f := judged[e]
		if fakes(f) && (g.best == nil || sure(f) && !sure(g.best) || sure(f) == sure(g.best) && f.Severity > g.best.Severity) {
			g.best, g.from = f, e
		}
		switch {
		case columns[e].AutoIncrement():
			g.filled, g.id = true, e
		case points[e]:
		case detect.IDName(e.column) && !fakes(f):
			g.named, g.id = true, cmp.Or(g.id, e)
		default:
			g.data = true
		}
	}

	changed := map[string]bool{}
	out := res.Findings[:0:0]
	for _, f := range res.Findings {
		if e, ok := whole(&f); ok {
			g := groups[last(e)]
			switch {
			case g == nil || g.best == nil:
			case references(g):
				if fakes(&f) {
					f.Confidence, f.Severity = model.ConfidenceLow, model.SeverityLow
					id := g.id.table + "." + g.id.column
					note := "relationships join this column to " + id + ", so it holds references"
					if !g.filled {
						note = "relationships join this column to " + id + ": it's likely a reference; if " + id +
							" holds the numbers themselves, mask both the same way"
					}
					f.Note = addNote(f.Note, note)
					changed[e.table] = true
				}
			case judged[e].Mask != g.best.Mask:
				continue // the group's finding takes its place
			}
		}
		out = append(out, f)
	}
	for _, e := range ends {
		g := groups[last(e)]
		if g.best == nil || references(g) || judged[e] != nil && judged[e].Mask == g.best.Mask {
			continue
		}
		f := *g.best // its source stays what found it
		f.Table, f.Column, f.RowMasks, f.Sampled, f.Matched, f.Note = e.table, e.column, nil, 0, 0, ""
		f.Reasons = []string{"relationships join it to " + g.from.table + "." + g.from.column + ", so both take one mask"}
		if schema.Table(e.table).SinglePK() == columns[e] {
			f.Note = sameNumbers
		}
		out = append(out, f)
		changed[e.table] = true
	}
	res.Findings = out
	recount(res, changed)
}

// sameNumbers is the note on a number key that a copy replaces.
const sameNumbers = "a column that holds the same numbers with no foreign key needs the same mask too"

// fakes reports a finding whose mask makes another value of the original's
// kind, and clears one whose mask empties the column.
func fakes(f *model.Finding) bool {
	return f != nil && (strings.HasPrefix(f.Mask, "fake_") || f.Mask == "test_card")
}

func clears(f *model.Finding) bool { return f != nil && !fakes(f) && f.Mask != "keep" }

// recount redoes the counts of the tables whose findings changed.
func recount(res *model.Result, changed map[string]bool) {
	tables := map[string]*model.TableSummary{}
	for i := range res.Tables {
		if ts := &res.Tables[i]; changed[ts.Name] {
			ts.Findings, ts.Highest = 0, model.SeverityNone
			tables[ts.Name] = ts
		}
	}
	for _, f := range res.Findings {
		if ts := tables[f.Table]; ts != nil && f.Confidence > model.ConfidenceLow {
			ts.Findings++
			ts.Highest = max(ts.Highest, f.Severity)
		}
	}
}

func analyzeColumns(t *model.Table, s *sample.Sample, pr *preset.Result, meta *preset.MetaTable, allPaths bool) []model.Finding {
	words := detect.Tokens(t.Name)
	pk := t.SinglePK()
	var out []model.Finding
	for _, c := range t.Columns {
		if c.AutoIncrement() {
			continue
		}
		if meta != nil && (strings.EqualFold(c.Name, meta.Key) || strings.EqualFold(c.Name, meta.Value)) {
			continue
		}
		sub := detect.Subject{
			Table: t.Name, Column: c.Name, Name: c.Name, DataType: c.DataType, Context: words,
			Hint: pr.ColumnHint(t.Name, c.Name), AllPaths: allPaths,
		}
		var p *detect.Profile
		if s != nil {
			if i := s.Index(c.Name); i >= 0 {
				sub.Sampled = true
				p = detect.NewProfileNamed(c.Name).WithContext(words)
				if s.Hex[i] {
					if !addBinaryIPs(p, s, i) {
						sub.Sampled, p = false, nil // nothing decoded: judged as if unread, as before
					}
				} else {
					for _, row := range s.Rows {
						if row[i].Valid {
							p.Add(row[i].String)
						}
					}
				}
			}
		}
		found := detect.Analyze(sub, p)
		if c == pk && sample.IsInteger(c) {
			// A number key is judged by its name alone: its values are IDs, which
			// read as cards or phone numbers by chance. A key can't be emptied, so
			// only a mask that makes another number says anything of it.
			found = slices.DeleteFunc(found, func(f model.Finding) bool { return f.Source == "value" || !fakes(&f) })
			for i := range found {
				found[i].Note = addNote(found[i].Note, sameNumbers)
			}
		}
		out = append(out, found...)
	}
	return out
}

// undecoded stands for a binary value that is no address the scanner
// knows; it matches no format.
const undecoded = "(binary)"

// addBinaryIPs adds the decoded values of a binary IP column, read as hex,
// to a profile. The addresses exist only in memory. It reports whether any
// value decoded to an address.
func addBinaryIPs(p *detect.Profile, s *sample.Sample, i int) bool {
	decoded := false
	for _, row := range s.Rows {
		if !row[i].Valid {
			continue
		}
		switch ip, empty, ok := detect.BinaryIP(row[i].String); {
		case empty:
			p.Add("")
		case ok:
			p.Add(ip)
			decoded = true
		default:
			p.Add(undecoded)
		}
	}
	return decoded
}

// Column pairs that make a table a key/value store even without a preset.
var metaPairs = [][2]string{
	{"meta_key", "meta_value"}, {"option_name", "option_value"}, {"setting_key", "setting_value"},
	{"config_key", "config_value"}, {"key", "value"}, {"name", "value"}, {"path", "value"}, {"param", "value"},
}

// vagueKeys are key columns that say little on their own: their table's
// name must have a settings word, and then they get no key-shape guard, or
// end in one (detect.EndsInSettings). That says less: stockoptions may hold
// people and what they own, so there they get it.
var vagueKeys = map[string]bool{"name": true, "path": true, "param": true}

var settingsWords = map[string]bool{"meta": true, "metadata": true, "option": true, "options": true,
	"setting": true, "settings": true, "config": true, "configuration": true, "preference": true,
	"preferences": true, "property": true, "properties": true, "attribute": true, "attributes": true}

// entryWords end the X of an X_name key column that names settings or form
// fields, as setting_name and field_name do.
var entryWords = wordSet("config setting settings option options param params parameter parameters property properties " +
	"attribute attributes field fields var vars variable variables meta pref prefs preference preferences")

// labelTableWords mark a translation table's name.
var labelTableWords = wordSet("language languages lang langs translation translations locale locales localization " +
	"localisation phrase phrases lexicon")

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func anyWord(ws []string, set map[string]bool) bool {
	for _, w := range ws {
		if set[w] {
			return true
		}
	}
	return false
}

// genericMeta recognises a key/value table without a preset: one of the
// usual column pairs; any X_key with an X_value beside it (Ultimate
// Member's um_key and um_value); or an X_name with a text X_value, when X
// names settings or fields. An X keyed by people (member_key, user_name), or
// an X_key or X_name that names data itself (customer_name, license_key),
// keeps its columns. Sessions aren't settings, and a pair a preset already
// describes column by column isn't one either. Binary values are never
// read, so a pair with one isn't a key/value table.
func genericMeta(t *model.Table, pr *preset.Result) *preset.MetaTable {
	tw := detect.Tokens(t.Name)
	word := anyWord(tw, settingsWords)
	settings := word || slices.ContainsFunc(tw, detect.EndsInSettings)
	lowerName := strings.ToLower(t.Name)
	labels := !settings && (anyWord(tw, labelTableWords) || strings.Contains(lowerName, "i18n") ||
		strings.Contains(lowerName, "l10n"))
	textKey := func(c *model.Column) bool { return c != nil && (c.DataType == "varchar" || c.DataType == "char") }
	hinted := func(k, v *model.Column) bool {
		return pr != nil && (pr.ColumnHint(t.Name, k.Name) != nil || pr.ColumnHint(t.Name, v.Name) != nil)
	}
	for _, pair := range metaPairs {
		k, v := t.Column(pair[0]), t.Column(pair[1])
		if v == nil || !sample.Sampleable(v) || !textKey(k) || (vagueKeys[pair[0]] && !settings) || hinted(k, v) {
			continue
		}
		return &preset.MetaTable{Key: k.Name, Value: v.Name, Labels: labels, Guard: !vagueKeys[pair[0]] || !word}
	}
	for _, k := range t.Columns {
		lower := strings.ToLower(k.Name)
		var base string
		switch {
		case strings.HasSuffix(lower, "_key"):
			base = k.Name[:len(k.Name)-len("_key")]
		case strings.HasSuffix(lower, "_name"):
			base = k.Name[:len(k.Name)-len("_name")]
		default:
			continue
		}
		v := t.Column(base + "_value")
		if !textKey(k) || v == nil || !sample.Sampleable(v) || strings.EqualFold(base, "session") || hinted(k, v) {
			continue
		}
		bw := detect.Tokens(base)
		if len(bw) == 0 || detect.PeopleWord(bw[len(bw)-1]) {
			continue
		}
		if m := detect.MatchName(detect.NameWords(k.Name), tw, detect.TypeString); m != nil && m.Category != model.CatFreeText {
			continue
		}
		if strings.HasSuffix(lower, "_name") && (!sample.IsText(v) || !(entryWords[bw[len(bw)-1]] || settings)) {
			continue
		}
		return &preset.MetaTable{Key: k.Name, Value: v.Name, Labels: labels, Guard: true}
	}
	return nil
}

func sortRelationships(rels []model.Relationship) {
	rank := map[string]int{model.RelDeclared: 0, model.RelConfirmed: 1, model.RelLikely: 2, model.RelUnverified: 3, model.RelWeak: 4}
	sort.SliceStable(rels, func(i, j int) bool {
		a, b := rels[i], rels[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		if a.ChildTable != b.ChildTable {
			return a.ChildTable < b.ChildTable
		}
		return strings.Join(a.ChildColumns, ",") < strings.Join(b.ChildColumns, ",")
	})
}

func summarize(res *model.Result, took time.Duration) {
	s := model.Summary{BySeverity: map[string]int{}, ByCategory: map[string]int{}, DurationMillis: took.Milliseconds()}
	tables := map[string]bool{}
	for _, f := range res.Findings {
		if f.Confidence == model.ConfidenceLow {
			continue
		}
		s.Findings++
		s.BySeverity[f.Severity.String()]++
		s.ByCategory[string(f.Category)]++
		tables[f.Table] = true
		if f.Severity > s.Highest {
			s.Highest = f.Severity
		}
	}
	for _, se := range res.SideEffects {
		if se.Severity > s.Highest {
			s.Highest = se.Severity
		}
	}
	for _, t := range res.Tables {
		s.Tables++
		switch {
		case t.Kind == "view":
			s.Views++
		case t.RowsSampled > 0:
			s.TablesSampled++
			s.RowsSampled += int64(t.RowsSampled)
		}
	}
	for _, r := range res.Relationships {
		s.Relationships++
		if r.Status == model.RelConfirmed {
			s.InferredConfirmed++
		}
	}
	s.TablesWithFindings = len(tables)
	s.SideEffects = len(res.SideEffects)
	res.Summary = s
}
