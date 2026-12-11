// Package evidence checks the evidence reports prodmask Pro writes after a
// copy. It uses Go's standard library alone, so the free build can check a
// report without a licence, a database or the network.
//
// A report is a JSON file and an HTML page, each signed on its own, the way
// ssh-keygen -Y sign -n prodmask-evidence signs a file, so anyone can also
// check one with ssh-keygen. ParsePublicKey reads the key a report was
// signed with, and Verify checks a signature with it. ReadEnvelope reads the
// few fields of the JSON that a check prints, and ReadHTMLRun the run id in
// the HTML's <meta> line.
package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// Format names the layout of a report's JSON and of its HTML's <meta>
	// line. A layout that a reader of this one would misread gets a new
	// number.
	Format = "prodmask-evidence/1"
	// Namespace is the namespace a report is signed in, as ssh-keygen -Y
	// sign -n takes it. A signature made with the same key for any other
	// use doesn't check as a report's.
	Namespace = "prodmask-evidence"
)

// formatPrefix starts every version of Format.
const formatPrefix = "prodmask-evidence/"

// The outcomes a report can give, as its outcome.kind holds them.
const (
	OutcomeInPlace            = "in_place"
	OutcomeInPlaceUnfinished  = "in_place_unfinished"
	OutcomeFailedVerification = "failed_verification"
)

// The outputs a report can name, as its output.kind holds them.
const (
	OutputDatabase = "database"
	OutputDump     = "dump"
)

// The errors reading a report can give. A newer format has words that ask
// for an update, since its file isn't damaged.
var (
	errNewer     = errors.New("made by a newer prodmask: update prodmask")
	errJSON      = errors.New("the report doesn't read as prodmask-evidence/1 JSON")
	errNotReport = errors.New("the file isn't a prodmask evidence report: its format isn't prodmask-evidence/1")
	errRunID     = errors.New("the report's run_id isn't a prodmask run id")
	errOutcome   = errors.New("the report's outcome.kind isn't in_place, in_place_unfinished or failed_verification")
	errOutput    = errors.New("the report's output.kind isn't database or dump")
	errSHA256    = errors.New("the report's output.sha256 isn't 64 lower-case hex digits")
	errBytes     = errors.New("the report's output.bytes isn't the dump's size in bytes")
	errNotKept   = errors.New("the copy failed verification, so its dump wasn't kept, but the report gives the dump's output.sha256 or output.bytes")
	errNoMeta    = errors.New("the page has no prodmask-evidence <meta> line: it isn't an evidence report")
	errTwoMetas  = errors.New("the page has more than one prodmask-evidence <meta> line")
	errMeta      = errors.New("the page's prodmask-evidence <meta> line doesn't hold prodmask-evidence/1 and a run id")
)

// Envelope is the part of a JSON report that a check prints or compares.
// A report holds much more, which ReadEnvelope passes over.
type Envelope struct {
	Format  string    `json:"format"`
	RunID   string    `json:"run_id"`
	Made    time.Time `json:"made"` // when the copy finished, in UTC
	Tool    Tool      `json:"tool"`
	Licence Licence   `json:"licence"`
	Outcome Outcome   `json:"outcome"`
	Output  Output    `json:"output"`
}

// Tool is the build that made a report.
type Tool struct {
	VersionLine string `json:"version_line"` // as prodmask version prints it
	ScanVersion string `json:"scan_version"` // the free scan the build carries
	Generators  int    `json:"generators"`   // the version of the generators that made the fakes
}

// Licence is who the build is licensed to. A report holds no licence id,
// since it's written for outsiders.
type Licence struct {
	Licensee string `json:"licensee"`
	Plan     string `json:"plan"`
}

// Outcome is how the copy ended: its kind, and the fixed sentence that says
// so.
type Outcome struct {
	Kind     string `json:"kind"`
	Sentence string `json:"sentence"`
}

// Output is where the copy went: a database, by name, or a dump, by its
// base name, its SHA-256 in lower-case hex and its size, which a check
// can compare with the dump itself. A copy that failed verification stopped
// before its dump got its name, so the dump wasn't kept: its report names
// the dump by its base name alone, with an empty SHA-256 and a size of 0.
type Output struct {
	Kind     string `json:"kind"`
	Database string `json:"database"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
}

// ReadEnvelope reads a JSON report's envelope, passing over every other
// field, so a report can gain parts without a new format. The format is read
// first, on its own: a newer layout may not read as this one, and its words
// should ask for an update rather than call the file damaged.
func ReadEnvelope(data []byte) (Envelope, error) {
	var head struct {
		Format any `json:"format"`
	}
	if json.Unmarshal(data, &head) != nil {
		return Envelope{}, errJSON
	}
	format, _ := head.Format.(string)
	if err := checkFormat(format, errNotReport); err != nil {
		return Envelope{}, err
	}
	var e Envelope
	if json.Unmarshal(data, &e) != nil {
		return Envelope{}, errJSON
	}
	e.Made = e.Made.UTC()
	if err := e.check(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// check refuses an envelope without what a check prints or compares. A
// field is named as the JSON names it, so the words point at the file. A
// dump has its SHA-256 and its size, but in the report of a copy that
// failed verification, whose dump wasn't kept, which gives neither.
func (e Envelope) check() error {
	switch {
	case !isRunID(e.RunID):
		return errRunID
	case e.Made.IsZero():
		return missing("made")
	case e.Tool.VersionLine == "":
		return missing("tool.version_line")
	case e.Licence.Licensee == "":
		return missing("licence.licensee")
	}
	switch e.Outcome.Kind {
	case OutcomeInPlace, OutcomeInPlaceUnfinished, OutcomeFailedVerification:
	default:
		return errOutcome
	}
	if e.Outcome.Sentence == "" {
		return missing("outcome.sentence")
	}
	switch o := e.Output; o.Kind {
	case OutputDatabase:
		if o.Database == "" {
			return missing("output.database")
		}
	case OutputDump:
		switch {
		case o.File == "":
			return missing("output.file")
		case e.Outcome.Kind == OutcomeFailedVerification:
			if o.SHA256 != "" || o.Bytes != 0 {
				return errNotKept
			}
		case !isSHA256Hex(o.SHA256):
			return errSHA256
		case o.Bytes <= 0:
			return errBytes
		}
	default:
		return errOutput
	}
	return nil
}

func missing(field string) error {
	return fmt.Errorf("the report has no %s", field)
}

// metaStart begins the one <meta> line of an HTML report that a check reads.
// The page's text is for people, so the line holds the format and the run
// id for programs.
const metaStart = `<meta name="prodmask-evidence" content="`

// ReadHTMLRun reads the run id from an HTML report's line
// <meta name="prodmask-evidence" content="prodmask-evidence/1 run:<id>">.
// The line must be written just so, and only once, so that no page can
// hold two run ids.
func ReadHTMLRun(html []byte) (string, error) {
	switch bytes.Count(html, []byte(metaStart)) {
	case 0:
		return "", errNoMeta
	case 1:
	default:
		return "", errTwoMetas
	}
	_, rest, _ := bytes.Cut(html, []byte(metaStart))
	content, after, ok := bytes.Cut(rest, []byte(`"`))
	if !ok || !bytes.HasPrefix(after, []byte(">")) {
		return "", errMeta
	}
	format, run, _ := strings.Cut(string(content), " ")
	if err := checkFormat(format, errMeta); err != nil {
		return "", err
	}
	id, ok := strings.CutPrefix(run, "run:")
	if !ok || !isRunID(id) {
		return "", errMeta
	}
	return id, nil
}

// checkFormat accepts Format, refuses a newer version of it with words that
// ask for an update, and refuses anything else with other.
func checkFormat(format string, other error) error {
	n, ok := strings.CutPrefix(format, formatPrefix)
	v, err := strconv.Atoi(n)
	switch {
	case format == Format:
		return nil
	case ok && err == nil && v > 1 && strconv.Itoa(v) == n:
		return errNewer
	}
	return other
}

// isRunID says s is a run id as prodmask makes one: 12 characters of
// lower-case base32.
func isRunID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
