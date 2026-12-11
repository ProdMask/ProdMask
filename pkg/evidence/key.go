package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// keyType is the only key type that signs a report. One type keeps the
// checker small, and every OpenSSH since 6.5 makes it.
const keyType = "ssh-ed25519"

// The errors a public key's line can give. None quotes what it read: a
// wrong file given as a key may hold a secret.
var (
	errKeyEmpty    = errors.New("no public key given: give the ssh-ed25519 line of a .pub file")
	errKeyLines    = errors.New("the public key holds more than one line: give the one line of a .pub file")
	errKeyType     = errors.New("the public key isn't ssh-ed25519: evidence reports are signed with ssh-ed25519 keys")
	errKeyNoBase64 = errors.New("the public key's line has no base64 after ssh-ed25519")
)

// PublicKey is the ssh-ed25519 key a report is signed with. The zero
// PublicKey holds no key, and Verify refuses it.
type PublicKey struct {
	key  ed25519.PublicKey
	blob []byte // the key in SSH's wire format, which its fingerprint hashes
}

// ParsePublicKey reads a public key as OpenSSH writes it: the line
// "ssh-ed25519 <base64> [comment]", given alone or as a .pub file's text.
// The comment is passed over, since it's only a label.
func ParsePublicKey(text string) (PublicKey, error) {
	line := strings.TrimSpace(strings.TrimPrefix(text, "\xef\xbb\xbf"))
	switch {
	case line == "":
		return PublicKey{}, errKeyEmpty
	case strings.ContainsAny(line, "\r\n"):
		return PublicKey{}, errKeyLines
	}
	fields := strings.Fields(line)
	if fields[0] != keyType {
		return PublicKey{}, errKeyType
	}
	if len(fields) < 2 {
		return PublicKey{}, errKeyNoBase64
	}
	blob, err := decodeBase64([]byte(fields[1]), "the public key's")
	if err != nil {
		return PublicKey{}, err
	}
	key, err := parseKeyBlob(blob, "the public key")
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{key: key, blob: keyBlob(key)}, nil
}

// Fingerprint is the key's fingerprint as ssh-keygen -l prints it: SHA256:
// and the unpadded base64 of the SHA-256 of the key's blob.
func (k PublicKey) Fingerprint() string {
	return fingerprint(k.blob)
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// parseKeyBlob reads an ssh-ed25519 key's blob: the string "ssh-ed25519",
// then the string of the 32-byte key, and nothing after it, as OpenSSH
// refuses trailing data. what names the key in the words of a refusal.
func parseKeyBlob(blob []byte, what string) (ed25519.PublicKey, error) {
	w := wire(blob)
	typ, ok := w.readString()
	if !ok {
		return nil, fmt.Errorf("%s is cut short", what)
	}
	if string(typ) != keyType {
		return nil, fmt.Errorf("%s isn't ssh-ed25519", what)
	}
	key, ok := w.readString()
	switch {
	case !ok:
		return nil, fmt.Errorf("%s is cut short", what)
	case len(key) != ed25519.PublicKeySize:
		return nil, fmt.Errorf("%s isn't 32 bytes", what)
	case len(w) != 0:
		return nil, fmt.Errorf("%s has bytes after its 32 bytes", what)
	}
	return ed25519.PublicKey(bytes.Clone(key)), nil
}

// keyBlob is key in SSH's wire format.
func keyBlob(key ed25519.PublicKey) []byte {
	return appendString(appendString(nil, []byte(keyType)), key)
}

// decodeBase64 decodes base64 as OpenSSH's b64_pton does once whitespace is
// gone: padded, and with no stray bits after the last byte. A character
// outside the alphabet gets words of its own, since a copy and paste that
// changed one is the likeliest fault. what names the text in a refusal.
func decodeBase64(text []byte, what string) ([]byte, error) {
	for _, c := range text {
		if !isBase64(c) {
			return nil, fmt.Errorf("%s base64 holds a character outside base64's alphabet", what)
		}
	}
	b, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil {
		return nil, fmt.Errorf("%s base64 doesn't decode: it's cut short or damaged", what)
	}
	return b, nil
}

// isBase64 says c is in standard base64's alphabet or is its padding.
func isBase64(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '='
}

// wire reads SSH's wire format, in which a string is a big-endian uint32
// length and then that many bytes. A read past the end fails rather than
// panics, since every byte comes from a file anyone may have edited.
type wire []byte

func (w *wire) readN(n int) ([]byte, bool) {
	if n < 0 || len(*w) < n {
		return nil, false
	}
	b := (*w)[:n]
	*w = (*w)[n:]
	return b, true
}

func (w *wire) readUint32() (uint32, bool) {
	b, ok := w.readN(4)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

func (w *wire) readString() ([]byte, bool) {
	n, ok := w.readUint32()
	if !ok || uint64(n) > uint64(len(*w)) {
		return nil, false
	}
	return w.readN(int(n))
}

// appendString appends s to b as SSH's wire format writes a string.
func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
