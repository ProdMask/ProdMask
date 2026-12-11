package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
)

// The layout of an SSH signature, from OpenSSH's PROTOCOL.sshsig.
const (
	armourBegin = "-----BEGIN SSH SIGNATURE-----"
	armourEnd   = "-----END SSH SIGNATURE-----"
	sigMagic    = "SSHSIG"
	sigVersion  = 1
)

// The errors a signature can give, besides those that name a key or a
// version. Each fault has words of its own, so whoever checks a report can
// tell a damaged signature from one made for something else.
var (
	errNoKey         = errors.New("no public key given to check the signature with")
	errBegin         = errors.New("the signature doesn't start with a " + armourBegin + " line")
	errEnd           = errors.New("the signature has no " + armourEnd + " line")
	errMagic         = errors.New("the signature isn't an SSH signature: its blob doesn't start with SSHSIG")
	errSigShort      = errors.New("the signature is cut short: its blob ends inside a part")
	errNamespace     = errors.New("the signature's namespace isn't prodmask-evidence: it was made for another use of the key")
	errReserved      = errors.New("the signature's reserved string isn't empty")
	errHash          = errors.New("the signature's hash isn't sha512 or sha256")
	errSigType       = errors.New("the signature isn't an ssh-ed25519 signature")
	errSigSize       = errors.New("the ssh-ed25519 signature isn't 64 bytes")
	errSigAfter64    = errors.New("the ssh-ed25519 signature has bytes after its 64 bytes")
	errSigAfterParts = errors.New("the signature has bytes after its last part")
	errChanged       = errors.New("the file changed after it was signed, or the signature isn't for it")
)

// Verify checks that signature is an SSH signature of message, made in
// Namespace with the key pub, as ssh-keygen -Y sign -n prodmask-evidence
// makes one.
//
// It reads the signature as ssh-keygen -Y check-novalidate does, and is
// stricter in two places. The version must be 1, the one PROTOCOL.sshsig
// defines, where OpenSSH also reads 0. The reserved string must be empty:
// OpenSSH checks the signature over an empty one whatever the blob holds,
// so anything else in the blob would go unsigned.
func Verify(pub PublicKey, message, signature []byte) error {
	if pub.key == nil {
		return errNoKey
	}
	blob, err := dearmour(signature)
	if err != nil {
		return err
	}
	s, err := parseSignature(blob)
	if err != nil {
		return err
	}
	if !bytes.Equal(s.key, pub.key) {
		return fmt.Errorf("signed with key %s, not the key given (%s)", fingerprint(keyBlob(s.key)), pub.Fingerprint())
	}
	if !ed25519.Verify(pub.key, signedData(s.hash, message), s.sig) {
		return errChanged
	}
	return nil
}

// dearmour reads a signature's text as ssh-keygen does. The BEGIN line comes
// first, ended by LF or CRLF. The body runs to the first line that starts
// with the END marker, and anything after that marker is never read, so a
// signature pasted with text after it still checks. Inside the body, CR,
// LF, spaces and tabs are skipped. Any other character outside base64's
// alphabet is refused, even the vertical tab and form feed that ssh-keygen
// would skip as spaces, since its armour never holds them.
func dearmour(text []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(text, []byte(armourBegin+"\n"))
	if !ok {
		rest, ok = bytes.CutPrefix(text, []byte(armourBegin+"\r\n"))
	}
	if !ok {
		return nil, errBegin
	}
	body, _, ok := bytes.Cut(rest, []byte("\n"+armourEnd))
	if !ok {
		return nil, errEnd
	}
	b64 := make([]byte, 0, len(body))
	for _, c := range body {
		switch c {
		case '\r', '\n', ' ', '\t':
		default:
			b64 = append(b64, c)
		}
	}
	return decodeBase64(b64, "the signature's")
}

// sigParts are what Verify needs from a signature's blob, once every part
// has been read and checked.
type sigParts struct {
	key  ed25519.PublicKey
	hash string // sha512 or sha256
	sig  []byte // the 64 bytes of the Ed25519 signature
}

// parseSignature reads a signature's blob: "SSHSIG", the uint32 version,
// then the strings publickey, namespace, reserved, hash_algorithm and
// signature, and nothing after them. Each part is checked as it's read.
func parseSignature(blob []byte) (sigParts, error) {
	w := wire(blob)
	if magic, ok := w.readN(len(sigMagic)); !ok || string(magic) != sigMagic {
		return sigParts{}, errMagic
	}
	version, ok := w.readUint32()
	if !ok {
		return sigParts{}, errSigShort
	}
	if version != sigVersion {
		return sigParts{}, fmt.Errorf("the signature's version is %d, and prodmask reads version 1 only", version)
	}
	kb, ok := w.readString()
	if !ok {
		return sigParts{}, errSigShort
	}
	key, err := parseKeyBlob(kb, "the signature's key")
	if err != nil {
		return sigParts{}, err
	}
	namespace, ok := w.readString()
	if !ok {
		return sigParts{}, errSigShort
	}
	if string(namespace) != Namespace {
		return sigParts{}, errNamespace
	}
	reserved, ok := w.readString()
	if !ok {
		return sigParts{}, errSigShort
	}
	if len(reserved) != 0 {
		return sigParts{}, errReserved
	}
	hash, ok := w.readString()
	if !ok {
		return sigParts{}, errSigShort
	}
	if h := string(hash); h != "sha512" && h != "sha256" {
		return sigParts{}, errHash
	}
	field, ok := w.readString()
	if !ok {
		return sigParts{}, errSigShort
	}
	sig, err := parseSigField(field)
	if err != nil {
		return sigParts{}, err
	}
	if len(w) != 0 {
		return sigParts{}, errSigAfterParts
	}
	return sigParts{key: key, hash: string(hash), sig: sig}, nil
}

// parseSigField reads the blob's signature part: the string "ssh-ed25519",
// then the string of the 64-byte signature, and nothing after it.
func parseSigField(field []byte) ([]byte, error) {
	w := wire(field)
	typ, ok := w.readString()
	if !ok {
		return nil, errSigShort
	}
	if string(typ) != keyType {
		return nil, errSigType
	}
	sig, ok := w.readString()
	switch {
	case !ok:
		return nil, errSigShort
	case len(sig) != ed25519.SignatureSize:
		return nil, errSigSize
	case len(w) != 0:
		return nil, errSigAfter64
	}
	return sig, nil
}

// signedData is what an SSH signature signs: "SSHSIG", then the strings
// namespace, reserved (empty), hash_algorithm and the message's hash.
func signedData(hash string, message []byte) []byte {
	var digest []byte
	if hash == "sha256" {
		sum := sha256.Sum256(message)
		digest = sum[:]
	} else {
		sum := sha512.Sum512(message)
		digest = sum[:]
	}
	b := []byte(sigMagic)
	b = appendString(b, []byte(Namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte(hash))
	return appendString(b, digest)
}
