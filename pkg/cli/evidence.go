package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProdMask/ProdMask/pkg/evidence"
	"github.com/ProdMask/ProdMask/pkg/report"
)

const evidenceUsage = `Usage: prodmask evidence verify --key KEY [--sig FILE] [--dump FILE] REPORT

Checks an evidence report that prodmask Pro wrote after a copy. REPORT is the
.json or the .html file, kept as written. It needs no database, no licence and
no network.

  prodmask evidence verify --key customer.pub prodmask-evidence-20261201-100000-abcdefghij23.json

KEY is the .pub file of the key the report was signed with, or that key's line
("ssh-ed25519 AAAA..."). It comes from you alone: the key inside the signature
is only compared with it. A pass shows that the holder of the key signed these
bytes. It doesn't show that prodmask computed the report.

The signature is REPORT.sig unless --sig names another file. With --dump FILE,
which needs the .json, the dump's SHA-256 and size are compared with the
report's.

Exit status: 0 verified, 1 a check failed, 2 bad usage.

Run "prodmask evidence verify -h" for its flags. See
https://github.com/ProdMask/ProdMask/blob/main/docs/evidence.md
`

const evidenceVerifyUsage = `Usage: prodmask evidence verify --key KEY [--sig FILE] [--dump FILE] REPORT

Checks an evidence report: that its signature is made with KEY over the file's
bytes, that a .json reads as prodmask-evidence/1, and with --dump that the dump
is the report's output. It prints a few fields of the report and nothing else.

Exit status: 0 verified, 1 a check failed, 2 bad usage.
`

func evidenceCommand() *Command {
	return &Command{
		Name:    "evidence",
		Args:    "verify [flags] REPORT",
		Summary: "check a signed evidence report from prodmask Pro",
		Run:     runEvidence,
	}
}

func runEvidence(_ context.Context, env *Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, evidenceUsage)
		return ExitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(env.Stderr, evidenceUsage)
		return ExitOK
	case "verify":
		return runEvidenceVerify(env, args[1:])
	}
	fmt.Fprintln(env.Stderr, "prodmask evidence: argument 1 isn't verify; it isn't shown, in case it is a secret")
	return ExitUsage
}

// maxEvidenceFile bounds what verify reads into memory: a report or its
// signature. A network's report grows with its sites, and passes 64 MiB at
// several hundred. A dump is read as a stream.
var maxEvidenceFile = 256 << 20

// maxKeyFile bounds a public key file.
const maxKeyFile = 1 << 16

var errTooLarge = errors.New("the file is too large for a report")

func runEvidenceVerify(env *Env, args []string) int {
	const cmd = "evidence verify"
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	keyArg := fs.String("key", "", "the key the report was signed with: a .pub file, or its line (ssh-ed25519 AAAA...)")
	sigFile := fs.String("sig", "", "the signature file; default REPORT.sig")
	dumpFile := fs.String("dump", "", "a dump to compare with the report's SHA-256 and size; needs the .json")

	// REPORT is the one argument that is no flag and no flag's value, and it
	// comes last.
	var reportPath string
	if i := firstPositional(fs, args); i >= 0 {
		if i != len(args)-1 {
			fmt.Fprintf(env.Stderr, "prodmask %s: give REPORT as the last argument, after the flags\n", cmd)
			return ExitUsage
		}
		reportPath, args = args[i], args[:i]
	}
	if ok, code := parseQuiet(env, cmd, fs, evidenceVerifyUsage, args); !ok {
		return code
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "prodmask "+cmd+": "+format+"\n", a...)
		return ExitUsage
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "prodmask "+cmd+": "+format+"\n", a...)
		return ExitError
	}
	if *keyArg == "" {
		return usage("--key is required: the key the report was signed with")
	}
	if reportPath == "" {
		return usage("no REPORT: give the .json or .html file as the last argument")
	}
	kind := strings.ToLower(filepath.Ext(reportPath))
	if kind != ".json" && kind != ".html" {
		return usage("REPORT must be a .json or .html file")
	}
	if *dumpFile != "" && kind != ".json" {
		return usage("--dump needs the .json report: only it holds the dump's SHA-256")
	}

	pub, err := loadEvidenceKey(*keyArg)
	if err != nil {
		return usage("%s", report.Clean(err.Error()))
	}
	data, err := readLimited(reportPath)
	if err != nil {
		return fail("can't read REPORT: %s", report.Clean(fileProblem(err)))
	}
	sig := *sigFile
	if sig == "" {
		sig = reportPath + ".sig"
	}
	sigData, err := readLimited(sig)
	if err != nil {
		return fail("can't read the signature file: %s", report.Clean(fileProblem(err)))
	}

	// Steps 1 and 2: the signature's key is the one given, and it verifies.
	if err := evidence.Verify(pub, data, sigData); err != nil {
		return fail("%s", report.Clean(err.Error()))
	}
	fp := report.Clean(pub.Fingerprint())

	if kind == ".html" {
		run, err := evidence.ReadHTMLRun(data)
		if err != nil {
			return fail("%s", report.Clean(err.Error()))
		}
		fmt.Fprintf(env.Stdout, "Verified: evidence report %s, signed by the holder of key %s.\n", report.Clean(run), fp)
		return ExitOK
	}

	// Step 3: the envelope reads.
	e, err := evidence.ReadEnvelope(data)
	if err != nil {
		return fail("%s", report.Clean(err.Error()))
	}

	// Step 4: with --dump, the dump is the report's output. A copy that
	// failed verification stopped before its dump got its name, so its
	// report names a dump that wasn't kept, by its base name alone.
	failed := e.Outcome.Kind == evidence.OutcomeFailedVerification
	matches := false
	if *dumpFile != "" {
		switch {
		case e.Output.Kind != evidence.OutputDump:
			return fail("the report's output is a database, not a dump, so there is no dump to compare")
		case failed:
			return fail("the copy failed verification, so its dump wasn't kept: there is no dump to compare")
		}
		sum, size, err := hashFile(*dumpFile)
		if err != nil {
			return fail("can't read the file given to --dump: %s", report.Clean(fileProblem(err)))
		}
		if sum != e.Output.SHA256 || size != e.Output.Bytes {
			return fail("the dump isn't the report's output: its SHA-256 or size differs from the report's")
		}
		matches = true
	}

	fmt.Fprintf(env.Stdout, "Verified: evidence report %s, signed by the holder of key %s.\n", report.Clean(e.RunID), fp)
	fmt.Fprintf(env.Stdout, "Made by %s on %s UTC, licensed to %s.\n",
		report.Clean(e.Tool.VersionLine), e.Made.Format("2006-01-02 15:04:05"), report.Clean(e.Licence.Licensee))
	fmt.Fprintf(env.Stdout, "Outcome: %s.\n", strings.TrimSuffix(report.Clean(e.Outcome.Sentence), "."))
	suffix := ""
	if e.Output.Kind == evidence.OutputDatabase {
		if failed {
			suffix = ", not put in place"
		}
		fmt.Fprintf(env.Stdout, "Output: the database %s%s.\n", report.Clean(e.Output.Database), suffix)
	} else {
		name := report.Clean(filepath.Base(strings.ReplaceAll(e.Output.File, `\`, "/")))
		switch {
		case failed:
			suffix = ", not kept"
		case matches:
			suffix = ", whose SHA-256 matches"
		}
		fmt.Fprintf(env.Stdout, "Output: the dump %s%s.\n", name, suffix)
	}
	return ExitOK
}

// firstPositional returns the position of the first argument that is no flag
// and no flag's value, reading arguments as the flag package does, or -1 if
// there is none or an argument can't be read that way.
func firstPositional(fs *flag.FlagSet, args []string) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return -1
		}
		if len(a) < 2 || a[0] != '-' {
			return i
		}
		name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		name, _, hasValue := strings.Cut(name, "=")
		f := fs.Lookup(name)
		if f == nil {
			return -1
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !hasValue && !(ok && b.IsBoolFlag()) {
			i++
		}
	}
	return -1
}

// loadEvidenceKey reads the key from --key: its line when the argument
// starts with "ssh-ed25519 ", otherwise a file. Its errors never quote what
// it read, since a wrong file may hold a secret.
func loadEvidenceKey(arg string) (evidence.PublicKey, error) {
	text := arg
	if !strings.HasPrefix(arg, "ssh-ed25519 ") {
		b, err := readUpTo(arg, maxKeyFile)
		switch {
		case errors.Is(err, errTooLarge):
			return evidence.PublicKey{}, errors.New("the file given to --key is too large for a public key")
		case err != nil:
			return evidence.PublicKey{}, errors.New("can't read the file given to --key: " + fileProblem(err))
		}
		text = string(b)
	}
	return evidence.ParsePublicKey(text)
}

func readLimited(path string) ([]byte, error) {
	return readUpTo(path, maxEvidenceFile)
}

// readUpTo reads a file of at most max bytes, and gives errTooLarge for a
// longer one without reading the rest.
func readUpTo(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errTooLarge
	}
	return b, nil
}

func hashFile(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err = io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// fileProblem says what went wrong with a file without its path.
func fileProblem(err error) string {
	switch {
	case errors.Is(err, errTooLarge):
		return err.Error()
	case errors.Is(err, os.ErrNotExist):
		return "no such file"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	}
	return "it couldn't be read"
}
