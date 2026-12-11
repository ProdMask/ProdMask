package evidence

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// theReport is what testdata/report.json holds.
var theReport = Envelope{
	Format:  Format,
	RunID:   "abcdefghij23",
	Made:    time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	Tool:    Tool{VersionLine: "prodmask Pro 1.0.0", ScanVersion: "v0.15.0", Generators: 2},
	Licence: Licence{Licensee: "Example Ltd", Plan: "pro"},
	Outcome: Outcome{Kind: OutcomeInPlace, Sentence: "The copy passed verification and is in place."},
	Output:  Output{Kind: OutputDatabase, Database: "shop_staging"},
}

// removed, given to changed, takes a field out.
type removed struct{}

// changed is testdata/report.json with the field at path, such as
// "output.kind", set to v.
func changed(t *testing.T, path string, v any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readFile(t, "report.json"), &m); err != nil {
		t.Fatal(err)
	}
	keys := strings.Split(path, ".")
	inner := m
	for _, k := range keys[:len(keys)-1] {
		inner = inner[k].(map[string]any)
	}
	if _, ok := v.(removed); ok {
		delete(inner, keys[len(keys)-1])
	} else {
		inner[keys[len(keys)-1]] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// dump is a dump's output part, with its field k set to v.
func dump(k string, v any) map[string]any {
	o := map[string]any{"kind": "dump", "file": "shop.sql", "sha256": sha, "bytes": 1234}
	if _, ok := v.(removed); ok {
		delete(o, k)
	} else if k != "" {
		o[k] = v
	}
	return o
}

// failedSentence is a failed copy's outcome sentence.
const failedSentence = "This copy failed verification, so nothing was put in place."

// failedWith is testdata/report.json as the report of a copy that failed
// verification, with o as its output part.
func failedWith(t *testing.T, o map[string]any) []byte {
	t.Helper()
	return outcomeWith(t, OutcomeFailedVerification, failedSentence, o)
}

// unfinishedWith is testdata/report.json as the report of a copy swapped in
// whose last steps failed, with o as its output part.
func unfinishedWith(t *testing.T, o map[string]any) []byte {
	t.Helper()
	return outcomeWith(t, OutcomeInPlaceUnfinished, "The copy passed verification and was swapped in, but the steps after the swap failed.", o)
}

// outcomeWith is testdata/report.json with the outcome kind and sentence,
// and o as its output part.
func outcomeWith(t *testing.T, kind, sentence string, o map[string]any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(changed(t, "outcome", map[string]any{"kind": kind, "sentence": sentence}), &m); err != nil {
		t.Fatal(err)
	}
	m["output"] = o
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadEnvelope(t *testing.T) {
	withDump := theReport
	withDump.Output = Output{Kind: OutputDump, File: "shop.sql", SHA256: sha, Bytes: 1234}
	unfinished := theReport
	unfinished.Outcome = Outcome{Kind: OutcomeInPlaceUnfinished, Sentence: "The copy passed verification and was swapped in, but the steps after the swap failed."}
	failed := theReport
	failed.Outcome = Outcome{Kind: OutcomeFailedVerification, Sentence: failedSentence}
	// A failed copy's dump wasn't kept: its report names it alone.
	failedDump := failed
	failedDump.Output = Output{Kind: OutputDump, File: "shop.sql"}
	cases := []struct {
		name string
		json []byte
		want Envelope
	}{
		{"the file", readFile(t, "report.json"), theReport},
		{"a part it doesn't read", changed(t, "risk", map[string]any{"units": []any{}}), theReport},
		{"a field it doesn't read", changed(t, "tool.os", "linux"), theReport},
		{"a time with an offset", changed(t, "made", "2026-12-01T12:00:00+02:00"), theReport},
		{"a dump", changed(t, "output", dump("", nil)), withDump},
		{"an unfinished run", changed(t, "outcome", map[string]any{"kind": unfinished.Outcome.Kind, "sentence": unfinished.Outcome.Sentence}), unfinished},
		{"a failed verification", changed(t, "outcome", map[string]any{"kind": failed.Outcome.Kind, "sentence": failed.Outcome.Sentence}), failed},
		{"a failed copy's dump", failedWith(t, map[string]any{"kind": "dump", "file": "shop.sql", "sha256": "", "bytes": 0}), failedDump},
		{"a failed copy's dump without the fields", failedWith(t, map[string]any{"kind": "dump", "file": "shop.sql"}), failedDump},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ReadEnvelope(c.json)
			if err != nil {
				t.Fatal(err)
			}
			if got.Made.Location() != time.UTC {
				t.Errorf("made is in %s, not UTC", got.Made.Location())
			}
			if !got.Made.Equal(c.want.Made) {
				t.Errorf("made %s, want %s", got.Made, c.want.Made)
			}
			got.Made, c.want.Made = time.Time{}, time.Time{}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func TestReadEnvelopeRefusals(t *testing.T) {
	const (
		newer     = "made by a newer prodmask: update prodmask"
		notReport = "the file isn't a prodmask evidence report: its format isn't prodmask-evidence/1"
		notJSON   = "the report doesn't read as prodmask-evidence/1 JSON"
		runID     = "the report's run_id isn't a prodmask run id"
		sha256    = "the report's output.sha256 isn't 64 lower-case hex digits"
		size      = "the report's output.bytes isn't the dump's size in bytes"
		notKept   = "the copy failed verification, so its dump wasn't kept, but the report gives the dump's output.sha256 or output.bytes"
	)
	cases := []struct {
		name string
		json []byte
		want string
	}{
		{"a newer format", changed(t, "format", "prodmask-evidence/2"), newer},
		{"a much newer format", changed(t, "format", "prodmask-evidence/10"), newer},
		// A newer format is named before anything else is read, since its
		// layout may not read as this one's.
		{"a newer format in another layout", []byte(`{"format": "prodmask-evidence/2", "made": 1}`), newer},
		{"format 0", changed(t, "format", "prodmask-evidence/0"), notReport},
		{"format 1.1", changed(t, "format", "prodmask-evidence/1.1"), notReport},
		{"format 01", changed(t, "format", "prodmask-evidence/01"), notReport},
		{"format +2", changed(t, "format", "prodmask-evidence/+2"), notReport},
		{"the namespace alone", changed(t, "format", "prodmask-evidence"), notReport},
		{"another format", changed(t, "format", "prodmask-leak-hashes"), notReport},
		{"a format that isn't text", changed(t, "format", 1), notReport},
		{"no format", changed(t, "format", removed{}), notReport},
		{"not JSON", []byte("{"), notJSON},
		{"a JSON array", []byte("[]"), notJSON},
		{"text after the JSON", append(readFile(t, "report.json"), "{}"...), notJSON},
		{"a time that isn't RFC 3339", changed(t, "made", "2026-12-01"), notJSON},
		{"a size that isn't whole", changed(t, "output", dump("bytes", 1.5)), notJSON},
		{"an upper-case run id", changed(t, "run_id", "ABCDEFGHIJ23"), runID},
		{"a short run id", changed(t, "run_id", "abcdefghij2"), runID},
		{"a run id with 1 and 8", changed(t, "run_id", "abcdefghij18"), runID},
		{"no run id", changed(t, "run_id", removed{}), runID},
		{"no made", changed(t, "made", removed{}), "the report has no made"},
		{"no version line", changed(t, "tool.version_line", removed{}), "the report has no tool.version_line"},
		{"no licensee", changed(t, "licence.licensee", ""), "the report has no licence.licensee"},
		{"another outcome", changed(t, "outcome.kind", "done"), "the report's outcome.kind isn't in_place, in_place_unfinished or failed_verification"},
		{"no sentence", changed(t, "outcome.sentence", removed{}), "the report has no outcome.sentence"},
		{"another output", changed(t, "output.kind", "file"), "the report's output.kind isn't database or dump"},
		{"no database", changed(t, "output.database", removed{}), "the report has no output.database"},
		{"a dump without its file", changed(t, "output", dump("file", removed{})), "the report has no output.file"},
		{"an upper-case SHA-256", changed(t, "output", dump("sha256", strings.ToUpper(sha))), sha256},
		{"a short SHA-256", changed(t, "output", dump("sha256", sha[:63])), sha256},
		{"a SHA-256 that isn't hex", changed(t, "output", dump("sha256", strings.Repeat("g", 64))), sha256},
		{"a dump of 0 bytes", changed(t, "output", dump("bytes", 0)), size},
		{"a dump without its size", changed(t, "output", dump("bytes", removed{})), size},
		{"a dump in place named alone", changed(t, "output", map[string]any{"kind": "dump", "file": "shop.sql", "sha256": "", "bytes": 0}), sha256},
		{"an unfinished copy's dump named alone", unfinishedWith(t, map[string]any{"kind": "dump", "file": "shop.sql"}), sha256},
		// A failed copy's dump wasn't kept: its report names it alone, and
		// one that gives its SHA-256 or its size is refused.
		{"a failed copy's dump with its SHA-256", failedWith(t, dump("bytes", 0)), notKept},
		{"a failed copy's dump with its size", failedWith(t, dump("sha256", "")), notKept},
		{"a failed copy's dump with both", failedWith(t, dump("", nil)), notKept},
		{"a failed copy's dump without its file", failedWith(t, map[string]any{"kind": "dump"}), "the report has no output.file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ReadEnvelope(c.json)
			if got := errText(err); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestReadHTMLRun(t *testing.T) {
	page := func(metas ...string) []byte {
		return []byte("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n" +
			strings.Join(metas, "\n") + "\n<title>Evidence report</title>\n</head>\n<body><p>Run abcdefghij23.</p></body>\n</html>\n")
	}
	meta := func(content string) string {
		return `<meta name="prodmask-evidence" content="` + content + `">`
	}
	const malformed = "the page's prodmask-evidence <meta> line doesn't hold prodmask-evidence/1 and a run id"
	cases := []struct{ name, html, run, want string }{
		{"the line", string(page(meta("prodmask-evidence/1 run:abcdefghij23"))), "abcdefghij23", ""},
		{"no line", string(page()), "", "the page has no prodmask-evidence <meta> line: it isn't an evidence report"},
		{"two lines", string(page(meta("prodmask-evidence/1 run:abcdefghij23"), meta("prodmask-evidence/1 run:abcdefghij24"))), "", "the page has more than one prodmask-evidence <meta> line"},
		{"a newer format", string(page(meta("prodmask-evidence/2 run:abcdefghij23"))), "", "made by a newer prodmask: update prodmask"},
		{"a newer format without a run", string(page(meta("prodmask-evidence/2"))), "", "made by a newer prodmask: update prodmask"},
		{"format 0", string(page(meta("prodmask-evidence/0 run:abcdefghij23"))), "", malformed},
		{"no run", string(page(meta("prodmask-evidence/1"))), "", malformed},
		{"an upper-case run id", string(page(meta("prodmask-evidence/1 run:ABCDEFGHIJ23"))), "", malformed},
		{"more after the run id", string(page(meta("prodmask-evidence/1 run:abcdefghij23 x"))), "", malformed},
		{"another attribute after content", string(page(`<meta name="prodmask-evidence" content="prodmask-evidence/1 run:abcdefghij23" id="x">`)), "", malformed},
		{"no closing quote", `<meta name="prodmask-evidence" content="prodmask-evidence/1 run:abcdefghij23`, "", malformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run, err := ReadHTMLRun([]byte(c.html))
			if got := errText(err); got != c.want || run != c.run {
				t.Errorf("got %q and %q, want %q and %q", run, got, c.run, c.want)
			}
		})
	}
}
