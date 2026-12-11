package evidence

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

// The words of the refusals the tests below share.
const (
	beginWords   = "the signature doesn't start with a -----BEGIN SSH SIGNATURE----- line"
	endWords     = "the signature has no -----END SSH SIGNATURE----- line"
	decodeWords  = "the signature's base64 doesn't decode: it's cut short or damaged"
	charWords    = "the signature's base64 holds a character outside base64's alphabet"
	shortWords   = "the signature is cut short: its blob ends inside a part"
	changedWords = "the file changed after it was signed, or the signature isn't for it"
	reservedWord = "the signature's reserved string isn't empty"
	sizeWords    = "the ssh-ed25519 signature isn't 64 bytes"
)

// TestVerifyVectors checks the signatures in testdata. ssh-keygen -Y sign,
// from OpenSSH 10.3p1, made the good ones with a throwaway ssh-ed25519 key;
// a helper built the tampered ones from the same key; and both private keys
// were deleted after. openssh records what ssh-keygen -Y check-novalidate
// said of each, the same from OpenSSH 10.3p1 and OpenSSH for Windows 9.5p2.
func TestVerifyVectors(t *testing.T) {
	cases := []struct {
		name          string
		key, msg, sig string
		openssh       bool   // check-novalidate passed it
		want          string // our refusal, or "" for a signature that checks
	}{
		{"SHA-512", "key.pub", "report.json", "report.json.sig", true, ""},
		{"SHA-256", "key.pub", "report.json", "report.json.sha256.sig", true, ""},
		{"a text file", "key.pub", "notes.txt", "notes.txt.sig", true, ""},
		{"CRLF line endings", "key.pub", "report.json", "report.json.crlf.sig", true, ""},
		{"text after the END line", "key.pub", "report.json", "report.json.after-end.sig", true, ""},
		// OpenSSH takes a version of 0 as well as 1.
		{"version 0", "key.pub", "report.json", "report.json.version-0.sig", true, "the signature's version is 0, and prodmask reads version 1 only"},
		{"version 2", "key.pub", "report.json", "report.json.version-2.sig", false, "the signature's version is 2, and prodmask reads version 1 only"},
		{"a reserved string signed over itself", "key.pub", "report.json", "report.json.reserved-over-itself.sig", false, reservedWord},
		// OpenSSH checks the signature over an empty reserved string,
		// whatever the blob holds, so it passes this one.
		{"a reserved string signed over an empty one", "key.pub", "report.json", "report.json.reserved-over-empty.sig", true, reservedWord},
		{"4 bytes after the signature", "key.pub", "report.json", "report.json.after-signature.sig", false, "the signature has bytes after its last part"},
		{"a byte after the 64", "key.pub", "report.json", "report.json.after-64.sig", false, "the ssh-ed25519 signature has bytes after its 64 bytes"},
		{"bytes after the key", "key.pub", "report.json", "report.json.after-key.sig", false, "the signature's key has bytes after its 32 bytes"},
		{"another namespace", "key.pub", "report.json", "report.json.namespace.sig", false, "the signature's namespace isn't prodmask-evidence: it was made for another use of the key"},
		{"another hash", "key.pub", "report.json", "report.json.hash.sig", false, "the signature's hash isn't sha512 or sha256"},
		{"a truncated blob", "key.pub", "report.json", "report.json.truncated.sig", false, shortWords},
		{"a line before BEGIN", "key.pub", "report.json", "report.json.line-before-begin.sig", false, beginWords},
		{"a character outside base64", "key.pub", "report.json", "report.json.bad-char.sig", false, charWords},
		{"a changed byte", "key.pub", "report-changed.json", "report.json.sig", false, changedWords},
		{"another file's signature", "key.pub", "report.json", "notes.txt.sig", false, changedWords},
		// check-novalidate takes no key: it passes this one and prints the
		// signer's fingerprint, which isn't the other key's. -Y verify, given
		// the other key alone, refuses it.
		{"another key", "other.pub", "report.json", "report.json.sig", true, "signed with key " + keyFingerprint + ", not the key given (" + otherFingerprint + ")"},
	}
	used := map[string]bool{}
	for _, c := range cases {
		used[c.sig] = true
		t.Run(c.name, func(t *testing.T) {
			if !c.openssh && c.want == "" {
				t.Fatal("OpenSSH refuses this signature, so the checker must too")
			}
			err := Verify(mustKey(t, c.key), readFile(t, c.msg), readFile(t, c.sig))
			if got := errText(err); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
	sigs, err := filepath.Glob(filepath.Join("testdata", "*.sig"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sigs {
		if !used[filepath.Base(s)] {
			t.Errorf("%s isn't a case here", filepath.Base(s))
		}
	}
}

// TestVectorsKeptTheirBytes guards the vectors against a checkout that
// converts line endings, which would leave the CRLF case testing LF.
// testdata/.gitattributes asks git to keep every byte.
func TestVectorsKeptTheirBytes(t *testing.T) {
	crlf := readFile(t, "report.json.crlf.sig")
	if n := bytes.Count(crlf, []byte("\n")); n == 0 || bytes.Count(crlf, []byte("\r\n")) != n {
		t.Error("report.json.crlf.sig lost its CRLF line endings")
	}
	for _, name := range []string{"report.json", "notes.txt", "report.json.sig"} {
		if bytes.IndexByte(readFile(t, name), '\r') >= 0 {
			t.Errorf("%s gained a CR", name)
		}
	}
}

// TestVerifyArmour checks the armour as ssh-keygen reads it, on copies of a
// good signature that change its text and not its blob.
func TestVerifyArmour(t *testing.T) {
	good := string(readFile(t, "report.json.sig"))
	body := strings.TrimSuffix(strings.TrimPrefix(good, armourBegin+"\n"), "\n"+armourEnd+"\n")
	lines := strings.Split(body, "\n")
	armoured := func(lines ...string) string {
		return armourBegin + "\n" + strings.Join(lines, "\n") + "\n" + armourEnd + "\n"
	}
	spaced := append([]string{" \t" + lines[0][:10] + " \t " + lines[0][10:] + "\t"}, lines[1:]...)
	last := lines[len(lines)-1]
	cases := []struct{ name, sig, want string }{
		{"the copy itself", armoured(lines...), ""},
		{"spaces and tabs in the body", armoured(spaced...), ""},
		{"CRLF in the body only", armoured(lines[0]+"\r", strings.Join(lines[1:], "\r\n")), ""},
		{"the body on one line", armoured(strings.Join(lines, "")), ""},
		{"no line end after END", strings.TrimSuffix(good, "\n"), ""},
		{"text after END on its line", strings.Replace(good, armourEnd, armourEnd+" and more", 1), ""},
		{"a second signature after END", good + good, ""},

		{"nothing", "", beginWords},
		{"a UTF-8 BOM before BEGIN", "\xef\xbb\xbf" + good, beginWords},
		{"a blank line before BEGIN", "\n" + good, beginWords},
		{"a space after BEGIN", strings.Replace(good, armourBegin, armourBegin+" ", 1), beginWords},
		{"CR alone after BEGIN", strings.Replace(good, armourBegin+"\n", armourBegin+"\r", 1), beginWords},
		{"no END line", strings.TrimSuffix(good, armourEnd+"\n"), endWords},
		{"END inside a line", strings.Replace(good, "\n"+armourEnd, " "+armourEnd, 1), endWords},
		{"an empty body", armourBegin + "\n" + armourEnd + "\n", endWords},
		// ssh-keygen would skip a vertical tab as space. The armour never
		// holds one, so it's refused as any other stray character is.
		{"a vertical tab in the body", armoured(append([]string{lines[0] + "\v"}, lines[1:]...)...), charWords},
		{"a NUL in the body", armoured(append([]string{lines[0] + "\x00"}, lines[1:]...)...), charWords},
		{"base64url", armoured(strings.ReplaceAll(strings.ReplaceAll(body, "+", "-"), "/", "_")), charWords},
		{"base64 without its padding", armoured(append(lines[:len(lines)-1:len(lines)-1], strings.TrimRight(last, "="))...), decodeWords},
		{"base64 with stray bits", armoured(append(lines[:len(lines)-1:len(lines)-1], last[:len(last)-3]+"B==")...), decodeWords},
		{"a base64 character too few", armoured(append(lines[:len(lines)-1:len(lines)-1], last[1:])...), decodeWords},
	}
	key, msg := mustKey(t, "key.pub"), readFile(t, "report.json")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := errText(Verify(key, msg, []byte(c.sig))); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// parts are a signature blob's parts, so a test can change one of them.
type parts struct {
	magic     string
	version   uint32
	key       []byte // the key's blob
	namespace string
	reserved  string
	hash      string
	sig       []byte // the signature part: its type, then its bytes
}

func (p parts) armoured() []byte {
	b := binary.BigEndian.AppendUint32([]byte(p.magic), p.version)
	b = appendString(b, p.key)
	b = appendString(b, []byte(p.namespace))
	b = appendString(b, []byte(p.reserved))
	b = appendString(b, []byte(p.hash))
	return armour(appendString(b, p.sig))
}

// armour wraps a blob as ssh-keygen does, 70 characters a line.
func armour(blob []byte) []byte {
	s := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString(armourBegin + "\n")
	for len(s) > 70 {
		b.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	b.WriteString(s + "\n" + armourEnd + "\n")
	return []byte(b.String())
}

func sigPart(typ string, sig []byte) []byte {
	return appendString(appendString(nil, []byte(typ)), sig)
}

// TestVerifyParts checks the refusals of a blob's parts that the vectors
// don't reach. Each changes a part of report.json.sig in a way that's
// refused before the signature itself is checked, so no key is needed to
// make it.
func TestVerifyParts(t *testing.T) {
	file := readFile(t, "report.json.sig")
	blob, err := dearmour(file)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseSignature(blob)
	if err != nil {
		t.Fatal(err)
	}
	good := parts{magic: sigMagic, version: sigVersion, key: keyBlob(s.key), namespace: Namespace, hash: s.hash, sig: sigPart(keyType, s.sig)}
	if !bytes.Equal(good.armoured(), file) {
		t.Fatal("the parts don't rebuild ssh-keygen's signature byte for byte")
	}
	key, msg := mustKey(t, "key.pub"), readFile(t, "report.json")
	changed := func(change func(*parts)) []byte {
		p := good
		change(&p)
		return p.armoured()
	}
	cases := []struct {
		name string
		sig  []byte
		want string
	}{
		{"the parts as they are", good.armoured(), ""},
		{"another magic", changed(func(p *parts) { p.magic = "SSHSIH" }), "the signature isn't an SSH signature: its blob doesn't start with SSHSIG"},
		{"a blob shorter than the magic", armour([]byte("SSH")), "the signature isn't an SSH signature: its blob doesn't start with SSHSIG"},
		{"the magic alone", armour([]byte(sigMagic)), shortWords},
		{"a key of another type", changed(func(p *parts) { p.key = appendString(appendString(nil, []byte("ssh-rsa")), s.key) }), "the signature's key isn't ssh-ed25519"},
		{"a key cut short", changed(func(p *parts) { p.key = p.key[:30] }), "the signature's key is cut short"},
		{"a 31-byte key", changed(func(p *parts) { p.key = appendString(appendString(nil, []byte(keyType)), s.key[:31]) }), "the signature's key isn't 32 bytes"},
		{"a signature of another type", changed(func(p *parts) { p.sig = sigPart("ssh-rsa", s.sig) }), "the signature isn't an ssh-ed25519 signature"},
		{"a 65-byte signature", changed(func(p *parts) { p.sig = sigPart(keyType, append(bytes.Clone(s.sig), 0)) }), sizeWords},
		{"a 63-byte signature", changed(func(p *parts) { p.sig = sigPart(keyType, s.sig[:63]) }), sizeWords},
		{"an empty signature part", changed(func(p *parts) { p.sig = nil }), shortWords},
		{"a signature part cut short", changed(func(p *parts) { p.sig = p.sig[:40] }), shortWords},
		// The hash's name is signed too, so naming the other hash fails.
		{"sha256 named over a SHA-512 signature", changed(func(p *parts) { p.hash = "sha256" }), changedWords},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := errText(Verify(key, msg, c.sig)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
	if got, want := errText(Verify(PublicKey{}, msg, file)), "no public key given to check the signature with"; got != want {
		t.Errorf("with no key: got %q, want %q", got, want)
	}
}
