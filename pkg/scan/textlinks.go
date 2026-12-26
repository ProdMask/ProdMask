package scan

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/ProdMask/ProdMask/pkg/config"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// matchTextLinks gives the columns of text, or of bytes, that declared foreign
// keys join one mask, since a copy that masks them apart leaves no row of one
// matching a row of the other. Where the starter config would write two masks,
// or one that a joined column can't take (cantTake), it's hash, which each can
// take and which keeps equal values equal. Columns that one mask serves are left
// alone, except where it's keep, as for a lookup table's codes: a column with no
// finding then gets the finding too.
//
// A column's mask is the one of the finding the starter config writes
// (config.Better), a hash too where it leaves the line to prodmask Pro. Columns
// joined to one whose finding has other masks for some rows are left alone.
// Columns of bytes that would hold two hashes (hashHeld) aren't joined. Foreign
// keys of two or more columns, links by a type column and those only the values
// suggest aren't read.
func matchTextLinks(res *model.Result, schema *model.Schema) {
	type end struct{ table, column string }
	byName := func(a, b end) int {
		return cmp.Or(cmp.Compare(a.table, b.table), cmp.Compare(a.column, b.column))
	}
	type group struct{ ends []end }
	type column struct {
		*model.Column
		width    int              // its width in a unique index (uniqueWidths), or 0
		links    []end            // the columns at the other ends of its foreign keys
		findings []*model.Finding // the confident ones on its whole value
		best     *model.Finding   // the one the starter config writes
		mask     string           // that one's mask, before this step
		group    *group
	}
	columns := map[end]*column{}
	at := func(t *model.Table, c *model.Column) end {
		e := end{t.Name, c.Name}
		if columns[e] == nil {
			columns[e] = &column{Column: c, width: uniqueWidths(t)[c], group: &group{ends: []end{e}}}
		}
		return e
	}
	reads := func(c *model.Column) bool { return c != nil && takesHash(c) && !generated(c) }
	for _, r := range res.Relationships {
		if r.Status != model.RelDeclared || len(r.ChildColumns) != 1 || len(r.ParentColumns) != 1 || r.TypeColumn != "" {
			continue
		}
		ct, pt := schema.Table(r.ChildTable), schema.Table(r.ParentTable)
		if ct == nil || pt == nil {
			continue
		}
		cc, pc := ct.Column(r.ChildColumns[0]), pt.Column(r.ParentColumns[0])
		if !reads(cc) || !reads(pc) || cc == pc || hashHeld(cc) != hashHeld(pc) {
			continue
		}
		child, parent := at(ct, cc), at(pt, pc)
		columns[child].links = append(columns[child].links, parent)
		columns[parent].links = append(columns[parent].links, child)
		if a, b := columns[child].group, columns[parent].group; a != b {
			if len(a.ends) > len(b.ends) {
				a, b = b, a
			}
			b.ends = append(b.ends, a.ends...)
			for _, e := range a.ends {
				columns[e].group = b
			}
		}
	}
	for i := range res.Findings {
		f := &res.Findings[i]
		c := columns[end{f.Table, f.Column}]
		if c == nil || f.Path != "" || f.MetaKey != "" || f.Where != "" || f.KeyName || f.Confidence == model.ConfidenceLow {
			continue
		}
		c.findings = append(c.findings, f)
		if c.best == nil || config.Better(*f, *c.best) {
			c.best, c.mask = f, f.Mask
		}
	}

	// The order of the links and of the maps settles nothing: groups are read
	// by the name of their first column, and so are the columns in each.
	var groups []*group
	seen := map[*group]bool{}
	for _, e := range slices.SortedFunc(maps.Keys(columns), byName) {
		if g := columns[e].group; !seen[g] {
			slices.SortFunc(g.ends, byName)
			groups, seen[g] = append(groups, g), true
		}
	}
	// joined names the column at the other end of one of e's foreign keys: one
	// that had another mask, or else one that can't take e's, if there is any,
	// and of those the first by name.
	joined := func(e end) string {
		rank := func(o end) int {
			switch c, mask := columns[o], columns[e].mask; {
			case c.mask != "" && c.mask != mask:
				return 0
			case cantTake(c.Column, mask, c.width):
				return 1
			}
			return 2
		}
		o := slices.MinFunc(columns[e].links, func(a, b end) int { return cmp.Or(rank(a)-rank(b), byName(a, b)) })
		return o.table + "." + o.column
	}
	changed := map[string]bool{}
	var added []model.Finding
	for _, g := range groups {
		var first *model.Finding // the best of its first column with one, whose mask the others may share
		one, rows := true, false
		for _, e := range g.ends {
			c := columns[e]
			if c.best == nil {
				continue
			}
			first = cmp.Or(first, c.best)
			one = one && c.mask == first.Mask
			rows = rows || slices.ContainsFunc(c.findings, func(f *model.Finding) bool { return f.RowMasks != nil })
		}
		if first == nil || rows {
			continue
		}
		switch {
		case !one, slices.ContainsFunc(g.ends, func(e end) bool { return cantTake(columns[e].Column, first.Mask, columns[e].width) }):
			for _, e := range g.ends {
				c := columns[e]
				for _, f := range c.findings {
					if f.Mask != "hash" {
						f.Mask, f.Note = "hash", addNote(f.Note, oneMaskNote(f.Mask, joined(e)))
						_, f.ProChooses = judge(c.Column, f.Mask, c.width)
					}
				}
			}
		case first.Mask == "keep":
			from := first.Table + "." + first.Column
			for _, e := range g.ends {
				if columns[e].best != nil {
					continue
				}
				f := *first // its source stays what found it
				f.Table, f.Column, f.Sampled, f.Matched = e.table, e.column, 0, 0
				f.Reasons = []string{"foreign keys join it to " + from}
				f.Note = "kept like " + from + ", so that their rows still match in a copy"
				added = append(added, f)
				changed[e.table] = true
			}
		}
		// A secret found by its format alone gets a comment for a line, but not
		// where it decides its column's mask beside one whose line is live.
		if slices.ContainsFunc(g.ends, func(e end) bool { f := columns[e].best; return f != nil && config.Live(*f) }) {
			for _, e := range g.ends {
				if f := columns[e].best; f != nil {
					f.Joined = true
				}
			}
		}
	}
	res.Findings = append(res.Findings, added...)
	recount(res, changed)
}

// cantTake reports a mask that column c, of that width in a unique index or 0,
// can't take beside the columns it's joined to: null where it can't be NULL,
// which writes an empty value there, one value for every row of a unique column
// (clearingNote), or a fake that doesn't fit it (fitNote).
func cantTake(c *model.Column, mask string, width int) bool {
	return mask == "null" && !c.Nullable || width > 0 && clearingNote(c, mask) != "" || fitNote(c, mask, width) != ""
}

// oneMaskNote is the note on a finding whose mask, was, a foreign key's other
// end made hash.
func oneMaskNote(was, joined string) string {
	return fmt.Sprintf("hash, not %s, since a foreign key joins this column to %s, and their rows match in a copy only under one mask that both can take", was, joined)
}

// hashLength is how many characters a keyed hash has, in hex.
const hashLength = 64

// hashHeld is how long a hash is in column c if it's one of bytes, or 0 for one
// of text: prodmask Pro makes the values of joined text columns for the
// narrowest of them, but cuts a hash to each column of bytes by itself, and the
// server fills a BINARY up with zeros.
func hashHeld(c *model.Column) int64 {
	switch {
	case !binary(c):
		return 0
	case c.DataType == "binary":
		return c.MaxLength
	}
	return min(c.MaxLength, hashLength)
}
