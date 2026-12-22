package sqldump

import (
	"bytes"
	"strings"
)

const minOpen = 2 // settings still saved for a dump to look cut short

// endCheck is what the reader keeps to tell a dump that stopped part-way,
// between two of its statements. mysqldump, mariadb-dump and mysqldump-php
// save settings in user variables under their first line, and end with the
// settings put back and a "Dump completed" line. A dump under such a line
// that has neither looks cut short.
//
// Known misses: a dump with no such first line, or whose first line follows
// a statement with no delimiter (mysqldump's password warning, merged on top
// with 2>&1: that statement is unread); one whose tool, or a script, wrote
// the end after an error; one cut inside a statement with a whole dump after
// it; one whose settings a later part of the file puts back; and one cut
// before its second save, or after most of its settings are back.
type endCheck struct {
	judged bool                // in a dump whose tool's whole dumps put back what they save
	top    bool                // no statement but settings and databases since its first line
	open   map[string]struct{} // settings saved at its top and not put back, by endKey
	back   int                 // settings put back since the last save or other statement
	last   CutTable            // the table the last other statement named, or none
	inside bool                // the last statement met the end of the file

	// cut and cutIn are noted as the file is read. Only endVerdict
	// publishes them.
	cut   bool
	cutIn []CutTable
}

// endKey is a variable's name as the lexer keeps it in a value it skips: its
// first 16 bytes, here in lower case.
func endKey(name string) string { return strings.ToLower(name[:min(len(name), shortWord)]) }

// toolLine reports whether a comment's text is the first line of a dump
// tool's, and whether that tool's whole dumps put back what they save.
func toolLine(s []byte) (tool, balanced bool) {
	if bytes.HasPrefix(s, []byte("mysqldump-php")) {
		return true, true
	}
	for _, p := range producerPrefixes {
		if bytes.HasPrefix(s, []byte(p)) {
			short := shortProducer(string(s))
			return true, strings.HasPrefix(short, "mysqldump ") || strings.HasPrefix(short, "mariadb-dump ") ||
				strings.HasPrefix(short, "MySQL dump ") // mysqldump 5.0 and older name no release
		}
	}
	return false, false
}

// noteComment looks for a tool's first line and its closing line. It heeds
// only a comment between two statements: a routine's or a trigger's body
// keeps its comments in a dump.
func (r *reader) noteComment(text []byte) {
	if !r.lx.atStart {
		return
	}
	e := &r.e
	s := bytes.TrimPrefix(bytes.TrimPrefix(bytes.TrimSpace(text), []byte("--")), []byte("#"))
	s = bytes.TrimSpace(s)
	tool, balanced := toolLine(s)
	switch {
	case tool:
		r.judge() // a dump still open stopped before this one
		e.judged, e.top = balanced, true
	case e.judged && bytes.HasPrefix(s, []byte("Dump completed")):
		e.judged = false
	default:
		return
	}
	clear(e.open)
	e.last = CutTable{}
}

// noteSave notes a SET of a user variable, whatever its value.
func (r *reader) noteSave(name string) {
	e := &r.e
	e.back = 0 // an end saves nothing
	if !e.judged || !e.top || len(e.open) >= maxVars {
		return
	}
	e.open[endKey(name)] = struct{}{}
}

// noteBack notes a variable in the value of a SET.
func (r *reader) noteBack(name []byte) {
	e := &r.e
	k := endKey(string(name))
	if _, ok := e.open[k]; ok {
		delete(e.open, k)
		e.back++
	}
}

// noteStatement notes a statement of any class, once it is finished.
func (r *reader) noteStatement(st *stmt) {
	e := &r.e
	e.inside = st.eof
	switch st.kind {
	case KindSet, KindCreateDatabase, KindTransaction:
		return
	case KindUse:
		e.last = CutTable{}
		return
	}
	e.top, e.back = false, 0
	switch {
	case st.kind == KindUnlockTables || st.kind == KindDrop:
		e.last = CutTable{} // the tool was done with the table before
	case st.table != "":
		e.last = CutTable{}
		if r.isKnown(st.tableDB, st.table) {
			e.last = CutTable{st.tableDB, st.table}
		}
	}
}

// judge notes a dump that stopped before its end, and the table it was in.
// An end puts back more settings than it leaves; a table or a routine puts
// back a few of its own.
func (r *reader) judge() {
	e := &r.e
	if !e.judged || len(e.open) < minOpen || e.back > len(e.open) {
		return
	}
	e.cut = true
	if e.last.Table != "" && len(e.cutIn) < maxUnreadListed {
		e.cutIn = append(e.cutIn, e.last)
	}
}

// endVerdict says whether the dump looks cut short. It says nothing of a
// file the reader stopped following or couldn't read to its end: those fail
// closed already.
func (r *reader) endVerdict() {
	if r.stop || r.lx.err != nil {
		return
	}
	e := &r.e
	if e.inside {
		r.stats.CutShort = true
		r.v.Warning(Warning{Text: WarnEndsInside})
	} else {
		r.judge()
	}
	if e.cut {
		r.stats.CutShort, r.stats.CutIn = true, e.cutIn
		r.v.Warning(Warning{Text: WarnCutShort})
	}
}
