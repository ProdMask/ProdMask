package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// Each form of mariadb-dump's first line, through every command that reads a
// dump.
func TestDumpSandboxLines(t *testing.T) {
	t.Setenv(keyEnv, "")
	app := New("1.2.3")
	key := filepath.Join(t.TempDir(), "leak.key")
	if code, _, stderr := run(app, "leak-check", "key", "--out", key); code != ExitOK {
		t.Fatalf("key: %d\n%s", code, stderr)
	}
	for _, c := range []struct{ name, line string }{
		{"10.11.8 and eight others", `/*!999999\- enable the sandbox mode */`},
		{"later releases", `/*M!999999\- enable the sandbox mode */`},
	} {
		t.Run(c.name, func(t *testing.T) {
			dump := func(domain string) string {
				return writeDump(t, c.line+" \n"+hashDumpHead+hashDumpTable+hashDumpRows("customers", domain, 20))
			}
			prod, masked := dump("mailbox.prodmask-fixture.dev"), dump("masked.prodmask-fixture.dev")
			code, stdout, stderr := scanDump(t, "--dump", prod, "--fail-on", "critical")
			if code != ExitOK || !strings.Contains(joined(stdout), "every statement was read.") {
				t.Errorf("scan: status %d\n%s%s", code, stdout, stderr)
			}
			hashes := filepath.Join(t.TempDir(), "h.json")
			code, stdout, stderr = run(app, "leak-check", "hash", "--key-file", key, "--dump", prod, "--out", hashes)
			if code != ExitOK || !strings.Contains(stdout, "20 values sampled from 1 columns") {
				t.Fatalf("hash: status %d\n%s%s", code, stdout, stderr)
			}
			code, stdout, stderr = run(app, "leak-check", "compare", "--key-file", key, "--hashes", hashes, "--no-color",
				"--dump", masked, "--fail-on", "high")
			if code != ExitOK || !strings.Contains(stdout, " 1 of 1 columns read ") {
				t.Errorf("compare: status %d\n%s%s", code, stdout, stderr)
			}
		})
	}
}
