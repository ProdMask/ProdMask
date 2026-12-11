package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The signer below is for these tests only. The shipped code holds none: a
// report is signed by prodmask Pro.

func sshString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

type testKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{pub, priv}
}

func (k testKey) blob() []byte {
	return sshString(sshString(nil, []byte("ssh-ed25519")), k.pub)
}

// line is the key as a .pub file holds it.
func (k testKey) line() string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(k.blob()) + " test-key"
}

func (k testKey) fingerprint() string {
	sum := sha256.Sum256(k.blob())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// sign makes an SSH signature of msg in the namespace prodmask-evidence,
// over SHA-512, laid out as PROTOCOL.sshsig has it.
func (k testKey) sign(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	data := []byte("SSHSIG")
	data = sshString(data, []byte("prodmask-evidence"))
	data = sshString(data, nil)
	data = sshString(data, []byte("sha512"))
	data = sshString(data, digest[:])
	inner := sshString(sshString(nil, []byte("ssh-ed25519")), ed25519.Sign(k.priv, data))

	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	blob = sshString(blob, k.blob())
	blob = sshString(blob, []byte("prodmask-evidence"))
	blob = sshString(blob, nil)
	blob = sshString(blob, []byte("sha512"))
	blob = sshString(blob, inner)

	text := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(text) > 70 {
		b.WriteString(text[:70] + "\n")
		text = text[70:]
	}
	b.WriteString(text + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

// reportFields are the parts of a report's JSON that the tests change: kind
// and outcome are the outcome's kind and sentence.
type reportFields struct {
	format, runID, licensee, kind, outcome, output string
}

func goodFields() reportFields {
	return reportFields{
		format:   "prodmask-evidence/1",
		runID:    "abcdefghij23",
		licensee: "Example Ltd",
		kind:     "in_place",
		outcome:  "The copy passed verification and is in place.",
		output:   `{"kind": "database", "database": "shop_staging"}`,
	}
}

// failedFields are a report of a copy that failed verification, whose
// output is output.
func failedFields(output string) reportFields {
	f := goodFields()
	f.kind, f.outcome, f.output = "failed_verification", "This copy failed verification, so nothing was put in place.", output
	return f
}

func (f reportFields) json() []byte {
	q := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	return []byte(fmt.Sprintf(`{
  "format": %s,
  "run_id": %s,
  "made": "2026-12-01T10:00:00Z",
  "tool": {"version_line": "prodmask Pro 1.0.0", "scan_version": "v0.15.0", "generators": 2},
  "licence": {"licensee": %s, "plan": "pro"},
  "outcome": {"kind": %s, "sentence": %s},
  "output": %s
}
`, q(f.format), q(f.runID), q(f.licensee), q(f.kind), q(f.outcome), f.output))
}

func dumpOutput(name string, dump []byte) string {
	sum := sha256.Sum256(dump)
	n, _ := json.Marshal(name)
	return fmt.Sprintf(`{"kind": "dump", "file": %s, "sha256": %q, "bytes": %d}`, n, hex.EncodeToString(sum[:]), len(dump))
}

func putFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// signedReport writes a report and its REPORT.sig, and returns the report's path.
func signedReport(t *testing.T, dir, name string, k testKey, data []byte) string {
	t.Helper()
	p := putFile(t, dir, name, data)
	putFile(t, dir, name+".sig", k.sign(data))
	return p
}

const vectors = "testdata/"

func wantLines(runID, fp, tool, made, licensee, outcome, output string) string {
	return "Verified: evidence report " + runID + ", signed by the holder of key " + fp + ".\n" +
		"Made by " + tool + " on " + made + " UTC, licensed to " + licensee + ".\n" +
		"Outcome: " + outcome + "\n" +
		"Output: " + output + "\n"
}

// A report and signature that ssh-keygen made, checked with the key as a
// file and as its line.
func TestEvidenceVerifyOpenSSHVectors(t *testing.T) {
	const fp = "SHA256:4as21GoajYJDYHEhscpFLXj2+LaskHtKbFqESNRFZwo"
	want := wantLines("abcdefghij23", fp, "prodmask Pro 1.0.0", "2026-12-01 10:00:00", "Example Ltd",
		"The copy passed verification and is in place.", "the database shop_staging.")
	line, err := os.ReadFile(vectors + "key.pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{vectors + "key.pub", strings.TrimSpace(string(line))} {
		code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", key, vectors+"report.json")
		if code != ExitOK || stdout != want || stderr != "" {
			t.Errorf("--key %q: got status %d\nstdout: %q\nstderr: %q", key, code, stdout, stderr)
		}
	}
	// A key given before another flag, and the signature named.
	code, stdout, _ := run(New("1.2.3"), "evidence", "verify", "--sig", vectors+"report.json.sha256.sig", "--key", vectors+"key.pub", vectors+"report.json")
	if code != ExitOK || stdout != want {
		t.Errorf("--sig: got status %d, %q", code, stdout)
	}
	// The key that signed it is the only one that passes.
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", vectors+"other.pub", vectors+"report.json")
	if code != ExitError || stdout != "" ||
		!strings.Contains(stderr, "signed with key "+fp+", not the key given (SHA256:zjg/NvH/B9D/tx84GcDq21caMOAlxp4cxiwdzDWyqbY)") {
		t.Errorf("another key: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
	// One changed byte.
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", vectors+"key.pub", "--sig", vectors+"report.json.sig", vectors+"report-changed.json")
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "the file changed after it was signed, or the signature isn't for it") {
		t.Errorf("changed byte: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

func TestEvidenceVerifyGenerated(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	f := goodFields()
	p := signedReport(t, dir, "report.json", k, f.json())
	want := wantLines("abcdefghij23", k.fingerprint(), "prodmask Pro 1.0.0", "2026-12-01 10:00:00", "Example Ltd",
		"The copy passed verification and is in place.", "the database shop_staging.")
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), p)
	if code != ExitOK || stdout != want || stderr != "" {
		t.Errorf("good .json: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// Another key, made as the test runs: the signature's own key never
	// stands in for the one given.
	other := newTestKey(t)
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", other.line(), p)
	wantErr := "prodmask evidence verify: signed with key " + k.fingerprint() + ", not the key given (" + other.fingerprint() + ")\n"
	if code != ExitError || stdout != "" || stderr != wantErr {
		t.Errorf("another key: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// A changed byte.
	changed := f.json()
	changed[strings.Index(string(changed), "Example")] = 'e'
	putFile(t, dir, "changed.json", changed)
	putFile(t, dir, "changed.json.sig", k.sign(f.json()))
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), filepath.Join(dir, "changed.json"))
	wantErr = "prodmask evidence verify: the file changed after it was signed, or the signature isn't for it\n"
	if code != ExitError || stdout != "" || stderr != wantErr {
		t.Errorf("changed byte: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// A newer format, signed correctly, asks for an update.
	nf := goodFields()
	nf.format = "prodmask-evidence/2"
	np := signedReport(t, dir, "newer.json", k, nf.json())
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), np)
	wantErr = "prodmask evidence verify: made by a newer prodmask: update prodmask\n"
	if code != ExitError || stdout != "" || stderr != wantErr {
		t.Errorf("newer format: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// A sentence with no full stop gets one; one with it gets no second.
	nf = goodFields()
	nf.outcome = "The copy failed verification, so nothing was put in place"
	np = signedReport(t, dir, "nostop.json", k, nf.json())
	_, stdout, _ = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), np)
	if !strings.Contains(stdout, "\nOutcome: The copy failed verification, so nothing was put in place.\n") {
		t.Errorf("outcome without a full stop: %q", stdout)
	}

	// The signature file can be named, and a missing one is a failed step.
	putFile(t, dir, "elsewhere.sig", k.sign(f.json()))
	code, stdout, _ = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--sig", filepath.Join(dir, "elsewhere.sig"), p)
	if code != ExitOK || stdout != want {
		t.Errorf("--sig: got status %d, %q", code, stdout)
	}
	putFile(t, dir, "lonely.json", f.json())
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), filepath.Join(dir, "lonely.json"))
	if code != ExitError || stdout != "" || stderr != "prodmask evidence verify: can't read the signature file: no such file\n" {
		t.Errorf("no signature: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

func TestEvidenceVerifyHTML(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	page := []byte("<!doctype html>\n<html><head>\n<meta name=\"prodmask-evidence\" content=\"prodmask-evidence/1 run:abcdefghij23\">\n</head><body>Example</body></html>\n")
	p := signedReport(t, dir, "report.html", k, page)
	want := "Verified: evidence report abcdefghij23, signed by the holder of key " + k.fingerprint() + ".\n"
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), p)
	if code != ExitOK || stdout != want || stderr != "" {
		t.Errorf("good .html: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// --dump needs the .json.
	putFile(t, dir, "dump.sql", []byte("x"))
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", filepath.Join(dir, "dump.sql"), p)
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "--dump needs the .json report") {
		t.Errorf("--dump with .html: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// A signed page that isn't a report fails its own step.
	np := signedReport(t, dir, "plain.html", k, []byte("<html></html>\n"))
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), np)
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "no prodmask-evidence <meta> line") {
		t.Errorf("plain .html: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

func TestEvidenceVerifyDump(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	dump := []byte("-- a made-up dump\nINSERT INTO t VALUES (1);\n")
	f := goodFields()
	f.output = dumpOutput("out/shop_staging.sql", dump)
	p := signedReport(t, dir, "report.json", k, f.json())
	good := putFile(t, dir, "shop_staging.sql", dump)

	want := wantLines("abcdefghij23", k.fingerprint(), "prodmask Pro 1.0.0", "2026-12-01 10:00:00", "Example Ltd",
		"The copy passed verification and is in place.", "the dump shop_staging.sql, whose SHA-256 matches.")
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", good, p)
	if code != ExitOK || stdout != want || stderr != "" {
		t.Errorf("good dump: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// Without --dump the output is named and nothing is claimed about the file.
	code, stdout, _ = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), p)
	if code != ExitOK || !strings.HasSuffix(stdout, "Output: the dump shop_staging.sql.\n") {
		t.Errorf("no --dump: got status %d, %q", code, stdout)
	}

	// One byte changed.
	bad := bytes.Clone(dump)
	bad[len(bad)-3] ^= 1
	badPath := putFile(t, dir, "changed.sql", bad)
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", badPath, p)
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "the dump isn't the report's output") {
		t.Errorf("changed dump: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// The size differs alone: the report holds the dump's SHA-256 and a size
	// one too many.
	sf := goodFields()
	sf.output = strings.Replace(dumpOutput("out/shop_staging.sql", dump), fmt.Sprintf(`"bytes": %d`, len(dump)), fmt.Sprintf(`"bytes": %d`, len(dump)+1), 1)
	sp := signedReport(t, dir, "size.json", k, sf.json())
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", good, sp)
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "the dump isn't the report's output") {
		t.Errorf("size alone: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	// A report of a database has no dump to compare.
	dbp := signedReport(t, dir, "db.json", k, goodFields().json())
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", good, dbp)
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "not a dump") {
		t.Errorf("dump against a database report: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

// A copy that failed verification stopped before its dump got its name, so
// the dump wasn't kept: its report names the dump by its base name alone,
// with an empty sha256 and bytes 0. It verifies, and says the dump wasn't
// kept; --dump fails on it, whatever file it names, since there is no dump to
// compare; and a failed report that gives the dump's SHA-256 or size fails
// step 3. A failed copy's report of a database names the database and says
// nothing was put in place there, and --dump fails on it as on any
// database's report.
func TestEvidenceVerifyFailedDump(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	dump := []byte("-- a made-up dump\nINSERT INTO t VALUES (1);\n")
	dumpPath := putFile(t, dir, "shop_staging.sql", dump)
	const notKept = `{"kind": "dump", "file": "out/shop_staging.sql", "sha256": "", "bytes": 0}`
	p := signedReport(t, dir, "failed.json", k, failedFields(notKept).json())

	want := wantLines("abcdefghij23", k.fingerprint(), "prodmask Pro 1.0.0", "2026-12-01 10:00:00", "Example Ltd",
		"This copy failed verification, so nothing was put in place.", "the dump shop_staging.sql, not kept.")
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), p)
	if code != ExitOK || stdout != want || stderr != "" {
		t.Errorf("a failed copy's report: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
	// The fields left out read as empty.
	alone := signedReport(t, dir, "alone.json", k, failedFields(`{"kind": "dump", "file": "out/shop_staging.sql"}`).json())
	if code, stdout, _ := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), alone); code != ExitOK || stdout != want {
		t.Errorf("a failed copy's report without sha256 and bytes: got status %d\nstdout: %q", code, stdout)
	}

	const noDump = "prodmask evidence verify: the copy failed verification, so its dump wasn't kept: there is no dump to compare\n"
	for _, given := range []string{dumpPath, filepath.Join(dir, "missing.sql")} {
		code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", given, p)
		if code != ExitError || stdout != "" || stderr != noDump {
			t.Errorf("--dump on a failed copy's report: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
		}
	}

	const gives = "prodmask evidence verify: the copy failed verification, so its dump wasn't kept, but the report gives the dump's " +
		"output.sha256 or output.bytes\n"
	sum := sha256.Sum256(dump)
	for name, output := range map[string]string{
		"its SHA-256": fmt.Sprintf(`{"kind": "dump", "file": "out/shop_staging.sql", "sha256": %q, "bytes": 0}`, hex.EncodeToString(sum[:])),
		"its size":    fmt.Sprintf(`{"kind": "dump", "file": "out/shop_staging.sql", "sha256": "", "bytes": %d}`, len(dump)),
		"both":        dumpOutput("out/shop_staging.sql", dump),
	} {
		fp := signedReport(t, dir, "gives.json", k, failedFields(output).json())
		code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), fp)
		if code != ExitError || stdout != "" || stderr != gives {
			t.Errorf("a failed copy's report that gives %s: got status %d\nstdout: %q\nstderr: %q", name, code, stdout, stderr)
		}
	}

	db := signedReport(t, dir, "faileddb.json", k, failedFields(goodFields().output).json())
	want = wantLines("abcdefghij23", k.fingerprint(), "prodmask Pro 1.0.0", "2026-12-01 10:00:00", "Example Ltd",
		"This copy failed verification, so nothing was put in place.", "the database shop_staging, not put in place.")
	if code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), db); code != ExitOK || stdout != want || stderr != "" {
		t.Errorf("a failed copy's report of a database: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", dumpPath, db)
	if code != ExitError || stdout != "" || !strings.Contains(stderr, "the report's output is a database, not a dump") {
		t.Errorf("--dump on a failed copy's report of a database: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

// Every field a check prints has its control characters replaced.
func TestEvidenceVerifyControlCharacters(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	dump := []byte("made-up dump\n")
	f := goodFields()
	f.licensee = "Example\x1b[31m Ltd\r\x07"
	f.outcome = "The copy\x1b]0;title\x07 is in place\u202e\u0085."
	f.output = dumpOutput("out/shop\x1b[2J.sql", dump)
	p := signedReport(t, dir, "report.json", k, f.json())
	dumpPath := putFile(t, dir, "dump.sql", dump)

	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--dump", dumpPath, p)
	if code != ExitOK || stderr != "" {
		t.Fatalf("got status %d\nstderr: %q", code, stderr)
	}
	for _, r := range stdout {
		if r != '\n' && (r < ' ' || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u202e') {
			t.Errorf("stdout holds the control character %U: %q", r, stdout)
		}
	}
	for _, want := range []string{
		"licensed to Example?[31m Ltd??.\n",
		"Outcome: The copy?]0;title? is in place??.\n",
		"Output: the dump shop?[2J.sql, whose SHA-256 matches.\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q: %q", want, stdout)
		}
	}

	// The same for a field in an error: a run id with a control character
	// doesn't read, and no word of the failure prints it.
	f = goodFields()
	f.runID = "abc\x1b[31mdefghij"
	np := signedReport(t, dir, "badrun.json", k, f.json())
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), np)
	if code != ExitError || stdout != "" || strings.ContainsRune(stderr, 0x1b) {
		t.Errorf("bad run id: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

func TestEvidenceVerifyUsageErrors(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	p := signedReport(t, dir, "report.json", k, goodFields().json())
	odd := putFile(t, dir, "report.txt", []byte("x"))
	notKey := putFile(t, dir, "notkey.pub", []byte("-----BEGIN OPENSSH PRIVATE"+" KEY-----\nsecret-material\n"))
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"evidence"}, "Usage: prodmask evidence verify"},
		{[]string{"evidence", "sign"}, "argument 1 isn't verify"},
		{[]string{"evidence", "verify"}, "--key is required"},
		{[]string{"evidence", "verify", "--key", k.line()}, "no REPORT"},
		{[]string{"evidence", "verify", "--key", k.line(), "--sig", p + ".sig"}, "no REPORT"},
		{[]string{"evidence", "verify", p}, "--key is required"},
		{[]string{"evidence", "verify", "--key", k.line(), odd}, "REPORT must be a .json or .html file"},
		{[]string{"evidence", "verify", "--key", k.line(), "--nope", p}, "is no flag it knows"},
		{[]string{"evidence", "verify", "--key", notKey, p}, "the public key holds more than one line"},
		{[]string{"evidence", "verify", "--key", filepath.Join(dir, "missing.pub"), p}, "can't read the file given to --key: no such file"},
	}
	for _, c := range cases {
		code, stdout, stderr := run(New("1.2.3"), c.args...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("prodmask %q: got status %d\nstdout: %q\nstderr: %q\nwant %q", c.args, code, stdout, stderr, c.want)
		}
		if strings.Contains(stderr, "secret-material") || strings.Contains(stderr, dir) {
			t.Errorf("prodmask %q printed what it read or a path: %q", c.args, stderr)
		}
	}
	if code, _, stderr := run(New("1.2.3"), "evidence", "verify", "-h"); code != ExitOK || !strings.Contains(stderr, "--dump") {
		t.Errorf("verify -h: got status %d, %q", code, stderr)
	}
	// A report that doesn't exist fails reading, not usage.
	if code, _, _ := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), filepath.Join(dir, "gone.json")); code != ExitError {
		t.Errorf("missing report: got status %d", code)
	}
}

// The help lists the command.
func TestEvidenceListedInHelp(t *testing.T) {
	_, stdout, _ := run(New("1.2.3"), "-h")
	if !strings.Contains(stdout, "prodmask evidence verify [flags] REPORT") {
		t.Errorf("prodmask -h doesn't list evidence verify:\n%s", stdout)
	}
}

// The vectors here, the files of testdata, are copies of pkg/evidence's, so
// this package's tests don't read another package's testdata. They must not
// drift. testdata's folders, such as the dump check's dump, hold no vector.
func TestEvidenceVectorCopiesMatch(t *testing.T) {
	names, err := filepath.Glob(filepath.Join("testdata", "*"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	for _, p := range names {
		name := filepath.Base(p)
		if fi, err := os.Stat(p); name == ".gitattributes" || err == nil && fi.IsDir() {
			continue
		}
		mine, err1 := os.ReadFile(p)
		theirs, err2 := os.ReadFile(filepath.Join("..", "evidence", "testdata", name))
		if err1 != nil || err2 != nil || !bytes.Equal(mine, theirs) {
			t.Errorf("testdata/%s isn't a byte-for-byte copy of pkg/evidence/testdata/%s", name, name)
		}
	}
}

// A report or a signature over the limit says so, not "it couldn't be read".
func TestEvidenceVerifyTooLarge(t *testing.T) {
	defer func(max int) { maxEvidenceFile = max }(maxEvidenceFile)
	maxEvidenceFile = 1 << 20
	dir := t.TempDir()
	k := newTestKey(t)
	big := make([]byte, maxEvidenceFile+1)
	small := goodFields().json()

	bigReport := putFile(t, dir, "big.json", big)
	putFile(t, dir, "big.json.sig", k.sign(small))
	code, stdout, stderr := run(New("1.2.3"), "evidence", "verify", "--key", k.line(), bigReport)
	if code != ExitError || stdout != "" || stderr != "prodmask evidence verify: can't read REPORT: the file is too large for a report\n" {
		t.Errorf("large report: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	smallReport := signedReport(t, dir, "small.json", k, small)
	bigSig := putFile(t, dir, "big.sig", big)
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", k.line(), "--sig", bigSig, smallReport)
	if code != ExitError || stdout != "" || stderr != "prodmask evidence verify: can't read the signature file: the file is too large for a report\n" {
		t.Errorf("large signature: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}

	bigKey := putFile(t, dir, "big.pub", big[:maxKeyFile+1])
	code, stdout, stderr = run(New("1.2.3"), "evidence", "verify", "--key", bigKey, smallReport)
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "too large for a public key") {
		t.Errorf("large key file: got status %d\nstdout: %q\nstderr: %q", code, stdout, stderr)
	}
}

// REPORT goes last. One that comes first, or between flags, gets words that say so.
func TestEvidenceVerifyReportPosition(t *testing.T) {
	dir := t.TempDir()
	k := newTestKey(t)
	p := signedReport(t, dir, "report.json", k, goodFields().json())
	for _, args := range [][]string{
		{"evidence", "verify", p, "--key", k.line()},
		{"evidence", "verify", "--key", k.line(), p, "--sig", p + ".sig"},
		{"evidence", "verify", "--key=" + k.line(), p, p},
	} {
		code, stdout, stderr := run(New("1.2.3"), args...)
		if code != ExitUsage || stdout != "" || stderr != "prodmask evidence verify: give REPORT as the last argument, after the flags\n" {
			t.Errorf("prodmask %q: got status %d\nstdout: %q\nstderr: %q", args, code, stdout, stderr)
		}
	}
	// A flag written as --flag=value, and a value that looks like a REPORT.
	if code, _, stderr := run(New("1.2.3"), "evidence", "verify", "--key="+k.line(), "--sig="+p+".sig", p); code != ExitOK {
		t.Errorf("--flag=value: got status %d, %q", code, stderr)
	}
}

func TestEvidenceUsageHasExitStatus(t *testing.T) {
	const want = "Exit status: 0 verified, 1 a check failed, 2 bad usage.\n"
	for _, args := range [][]string{{"evidence", "-h"}, {"evidence", "verify", "-h"}} {
		if _, _, stderr := run(New("1.2.3"), args...); !strings.Contains(stderr, want) {
			t.Errorf("prodmask %q lacks %q:\n%s", args, want, stderr)
		}
	}
}

// The words an evidence report's checker must never use: they claim more than
// a signature shows or than the tool did. The words are split here so that a
// search of the repository finds them only in the places that matter.
var bannedEvidenceWords = []string{
	"anonym" + "ised", "anonym" + "ized", "anonym" + "ise", "anonym" + "ize",
	"compl" + "iant", "GDPR compl" + "iant", "PII" + "-free", "leak" + "ed", "un" + "safe",
}

// bannedIn returns the banned words in text, ignoring case and counting a
// word inside a longer one.
func bannedIn(text string) []string {
	lower := strings.ToLower(text)
	var found []string
	for _, w := range bannedEvidenceWords {
		if strings.Contains(lower, strings.ToLower(w)) {
			found = append(found, w)
		}
	}
	return found
}

// stringLiterals returns every string literal in a Go source file.
func stringLiterals(t *testing.T, path string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return true
	})
	return out
}

func TestEvidenceWordingNeverClaims(t *testing.T) {
	// The matcher first, against a planted text.
	planted := "Anonym" + "ISED, an ANONYM" + "IZED step, not compl" + "IANT, a GDPR Compl" + "iant copy, PII" + "-Free, has leak" + "ED and is Un" + "Safe; nothing is Unsafe" + "ly kept"
	if got := bannedIn(planted); len(got) != len(bannedEvidenceWords) {
		t.Fatalf("the matcher found %q in the planted text, want all %d words", got, len(bannedEvidenceWords))
	}
	if got := bannedIn("Signed by the holder of key SHA256:abc; the file changed after it was signed."); len(got) != 0 {
		t.Fatalf("the matcher found %q in plain text", got)
	}

	// And the literal reader, against a planted Go file: a literal counts, a comment doesn't.
	nl := string(rune(10))
	planted2 := "package p" + nl + "// comment" + nl + "var x = `This copy is Un" + "safe`" + nl + "var y = `fine`" + nl
	src := putFile(t, t.TempDir(), "planted.go", []byte(planted2))
	if lits := stringLiterals(t, src); len(lits) != 2 || len(bannedIn(strings.Join(lits, nl))) != 1 {
		t.Fatalf("the literal reader found %q in the planted file", lits)
	}

	texts := map[string][]string{
		"the evidence usage":        {evidenceUsage},
		"the evidence verify usage": {evidenceVerifyUsage},
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "evidence.md"))
	if err != nil {
		t.Fatal(err)
	}
	texts["docs/evidence.md"] = []string{string(doc)}
	sources, err := filepath.Glob(filepath.Join("..", "evidence", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	sources = append(sources, "evidence.go")
	checked := 0
	for _, src := range sources {
		if strings.HasSuffix(src, "_test.go") {
			continue
		}
		checked++
		texts[src] = stringLiterals(t, src)
	}
	if checked < 4 {
		t.Fatalf("read only %d source files: %q", checked, sources)
	}
	for name, parts := range texts {
		for _, text := range parts {
			if found := bannedIn(text); len(found) != 0 {
				t.Errorf("%s holds %q:\n%.300s", name, found, text)
			}
		}
	}
}
