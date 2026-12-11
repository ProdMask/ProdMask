package evidence

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fingerprints of testdata's two throwaway keys, as ssh-keygen -lf
// printed them, the same from OpenSSH 10.3p1 and OpenSSH for Windows 9.5p2:
//
//	256 SHA256:4as21GoajYJDYHEhscpFLXj2+LaskHtKbFqESNRFZwo m6-test (ED25519)
//	256 SHA256:zjg/NvH/B9D/tx84GcDq21caMOAlxp4cxiwdzDWyqbY m6-other (ED25519)
const (
	keyFingerprint   = "SHA256:4as21GoajYJDYHEhscpFLXj2+LaskHtKbFqESNRFZwo"
	otherFingerprint = "SHA256:zjg/NvH/B9D/tx84GcDq21caMOAlxp4cxiwdzDWyqbY"
)

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustKey(t *testing.T, name string) PublicKey {
	t.Helper()
	k, err := ParsePublicKey(string(readFile(t, name)))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return k
}

// errText is err's words, or "" for no error, so a table can hold both.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestFingerprint(t *testing.T) {
	for name, want := range map[string]string{"key.pub": keyFingerprint, "other.pub": otherFingerprint} {
		if got := mustKey(t, name).Fingerprint(); got != want {
			t.Errorf("%s: got %s, want %s, as ssh-keygen -lf printed it", name, got, want)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	text := string(readFile(t, "key.pub"))
	fields := strings.Fields(text)
	typ, b64 := fields[0], fields[1]
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	key := blob[len(blob)-32:]
	line := func(blob []byte) string {
		return keyType + " " + base64.StdEncoding.EncodeToString(blob) + " m6-test"
	}
	const otherType = "the public key isn't ssh-ed25519: evidence reports are signed with ssh-ed25519 keys"
	cases := []struct{ name, text, want string }{
		{"the .pub file", text, ""},
		{"the line alone", strings.TrimSpace(text), ""},
		{"without a comment", typ + " " + b64, ""},
		{"a comment of several words", typ + " " + b64 + " the key PE-1's vectors were made with", ""},
		{"CRLF", strings.TrimSpace(text) + "\r\n", ""},
		{"tabs and spaces around", " \t" + typ + "\t" + b64 + "  \n\n", ""},
		{"a UTF-8 BOM", "\xef\xbb\xbf" + text, ""},

		{"nothing", " \r\n", "no public key given: give the ssh-ed25519 line of a .pub file"},
		{"two keys", text + string(readFile(t, "other.pub")), "the public key holds more than one line: give the one line of a .pub file"},
		{"an RSA key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ m6-test", otherType},
		{"a security key", "sk-ssh-ed25519@openssh.com " + b64, otherType},
		{"a certificate", "ssh-ed25519-cert-v01@openssh.com " + b64, otherType},
		{"no base64", typ, "the public key's line has no base64 after ssh-ed25519"},
		{"a character outside base64", typ + " " + b64[:20] + "-" + b64[21:], "the public key's base64 holds a character outside base64's alphabet"},
		{"base64 cut short", typ + " " + b64[:len(b64)-1], "the public key's base64 doesn't decode: it's cut short or damaged"},
		{"a blob of another type", line(appendString(appendString(nil, []byte("ssh-rsa")), key)), "the public key isn't ssh-ed25519"},
		{"a blob cut short", line(blob[:40]), "the public key is cut short"},
		{"a 31-byte key", line(appendString(appendString(nil, []byte(keyType)), key[:31])), "the public key isn't 32 bytes"},
		{"bytes after the key", line(append(bytes.Clone(blob), 0, 0, 0, 0)), "the public key has bytes after its 32 bytes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k, err := ParsePublicKey(c.text)
			if got := errText(err); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
			if err == nil && k.Fingerprint() != keyFingerprint {
				t.Errorf("read the key as %s, want %s", k.Fingerprint(), keyFingerprint)
			}
		})
	}
}
