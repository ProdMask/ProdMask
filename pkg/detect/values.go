package detect

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	reEmail = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)
	// Looser, for finding addresses inside text: emailsIn reads the matches. A
	// _ can come right after one, though \b counts it as a letter.
	reEmailIn = regexp.MustCompile(`[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?:\b|_)`)
	reIPv4In  = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b`)
	reCardIn  = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	// A country code, with or without an area code in parentheses, or an area
	// code alone, then groups of digits. One digit may stand alone after a
	// country code, as in +33 6 12 34 56 78, or after its area code, as in
	// +33 (0)1 23 45 67 89. After a country code, a dot beside that digit must
	// be on both sides: +363 1.26301 is a number with decimals.
	rePhoneIn = regexp.MustCompile(`(?:\+\d{1,3}(?:[ .-]?(?:\(\d{1,4}\)[ .-]?(?:\d[ .-])?)?|[ -]\d[ -]|\.\d\.)|\(\d{2,5}\)[ .-]?)\d{2,4}(?:[ .-]?\d{2,4}){1,4}`)

	reDate = regexp.MustCompile(`^(?:\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?.*)?|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})$`)
	reUA   = regexp.MustCompile(`^(?:Mozilla/\d|Opera/\d|curl/\d|Wget/\d|python-requests/|okhttp/|Dalvik/|WordPress/|` +
		`Go-http-client/|Java/\d|Apache-HttpClient/|facebookexternalhit/|Googlebot|bingbot|PostmanRuntime/)`)
	// Stripe and Braintree style object IDs: customers, payment methods,
	// cards, charges. Not secret, but they lead to a real payment profile.
	rePaymentID = regexp.MustCompile(`^(?:cus|pm|card|src|ba|pi|seti|sub|ch|py|acct)_[0-9A-Za-z]{8,}$`)
	reHex       = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$`)
)

// File extensions that follow an @ in image names like logo@2x.png.
var notTLD = words("png jpg jpeg gif svg webp avif bmp ico tif tiff css js mjs map json xml txt pdf zip gz mp4 webm mov woff woff2 ttf")

// What stands before a file's extension and isn't an address's end either, as in
// htmx@latest.min.js and backup@db.server.tar.gz.
var beforeExtension = words("min dist umd esm tar sql")

// IsEmail reports whether s is one email address.
func IsEmail(s string) bool {
	if len(s) > 254 || !reEmail.MatchString(s) {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	tld := s[strings.LastIndexByte(s, '.')+1:]
	return at > 0 && !notTLD[strings.ToLower(tld)]
}

// reservedEmail reports whether an address uses a domain reserved for
// examples and tests (RFC 2606, RFC 6761), as masking tools usually do.
func reservedEmail(s string) bool {
	d := strings.ToLower(s[strings.LastIndexByte(s, '@')+1:])
	switch d {
	case "example.com", "example.net", "example.org", "localhost":
		return true
	}
	for _, suffix := range []string{".example", ".test", ".invalid", ".localhost", ".example.com", ".example.net", ".example.org"} {
		if strings.HasSuffix(d, suffix) {
			return true
		}
	}
	return false
}

// HasEmail reports whether a value is, or contains, an email address. It
// is for reading settings; callers must never print the value.
func HasEmail(s string) bool {
	return IsEmail(strings.TrimSpace(s)) || containsEmail(s)
}

var reListSep = regexp.MustCompile(`[,;\s]+`)

// isListSep reports whether r can separate the addresses of a list.
func isListSep(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }

// emailList returns the addresses of a value made of two or more email
// addresses separated by commas, semicolons, spaces or line breaks, or nil.
func emailList(s string) []string {
	if len(s) > 2048 || !strings.Contains(s, "@") || !strings.ContainsFunc(s, isListSep) {
		return nil
	}
	var out []string
	for _, part := range reListSep.Split(s, -1) {
		if part == "" {
			continue
		}
		if !IsEmail(part) {
			return nil
		}
		out = append(out, part)
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// localIP reports whether an address, or every address of a list, is a
// loopback or unspecified address, which never identifies anyone.
func localIP(s string) bool {
	for _, p := range strings.Split(s, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(p))
		if err != nil || !(a.IsLoopback() || a.IsUnspecified()) {
			return false
		}
	}
	return true
}

func containsEmail(s string) bool {
	return len(emailsIn(s, 8)) > 0
}

// emailsIn returns where the addresses among a text's first n matches start and
// end, or among all of them for -1. A file can be named after one, as in
// jane@example.com.pdf: then it ends before the extension. In logo@2x.png and
// pkg@1.2.0.min.js, the @ comes before an image's scale or a version.
func emailsIn(s string, n int) (out [][2]int) {
	for _, m := range reEmailIn.FindAllStringSubmatchIndex(s, n) {
		a, b := m[0], m[3]
		if notTLD[strings.ToLower(s[m[2]:b])] {
			b = m[2] - 1
			if isDigitASCII(s[a+strings.IndexByte(s[a:b], '@')+1]) || !IsEmail(s[a:b]) ||
				beforeExtension[strings.ToLower(s[strings.LastIndexByte(s[:b], '.')+1:b])] {
				continue
			}
		}
		out = append(out, [2]int{a, b})
	}
	return out
}

// phoneShape reports whether s looks like a phone number. strict means the
// formatting itself says "phone" (+30 210 ..., (555) 010-1234), which is
// needed before a value alone, without a telling column name, counts.
func phoneShape(s string) (ok, strict bool) {
	if len(s) < 7 || len(s) > 32 {
		return false, false
	}
	digits, seps, groups := 0, 0, 0
	plus, parens, inDigits := false, false, false
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
			if !inDigits {
				groups++
				inDigits = true
			}
			continue
		case r == '+' && i == 0:
			plus = true
		case r == '(' || r == ')':
			parens = true
			seps++
		case r == ' ' || r == '-' || r == '.' || r == '/':
			seps++
		default:
			return false, false
		}
		inDigits = false
	}
	// A plus doesn't make a date or an IP address a phone number.
	bare := strings.TrimPrefix(s, "+")
	if digits < 7 || digits > 15 || reDate.MatchString(bare) || isIP(bare) || thousands(s) {
		return false, false
	}
	strict = (plus && digits >= 8) || parens || (seps >= 2 && groups >= 3)
	return true, strict
}

// thousands matches numbers written with group separators: 1.234.567.
func thousands(s string) bool {
	for _, sep := range []string{".", ","} {
		parts := strings.Split(s, sep)
		if len(parts) < 2 || len(parts[0]) > 3 {
			continue
		}
		ok := true
		for _, p := range parts[1:] {
			if len(p) != 3 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func containsPhone(s string) bool {
	for _, loc := range rePhoneIn.FindAllStringIndex(s, 8) {
		a, b := loc[0], loc[1]
		if ok, _ := phoneShape(s[a:b]); ok && !isbnAt(s, a, b) || phoneEnd(s, a, b) > 0 {
			return true
		}
	}
	return false
}

// isIP reports whether s is an IP address or a comma-separated list of them,
// as in X-Forwarded-For.
func isIP(s string) bool {
	if len(s) < 3 {
		return false
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		for _, p := range parts {
			if _, err := netip.ParseAddr(strings.TrimSpace(p)); err != nil {
				return false
			}
		}
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil && s != "::"
}

func containsIP(s string) bool {
	for _, m := range reIPv4In.FindAllString(s, 8) {
		if _, err := netip.ParseAddr(m); err == nil {
			return true
		}
	}
	return false
}

// addressLike reports whether t is more than the name of a country, a region or
// a gender: longer than any of them, or three words or more with a number among
// them, as an address has. A few places are named so, as Argentina's 25 de Mayo.
func addressLike(t string) bool {
	if utf8.RuneCountInString(t) > 60 {
		return true
	}
	words, number := 0, false
	for w := range strings.FieldsFuncSeq(t, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if !strings.ContainsFunc(w, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			words, number = 0, false // 840 - United States: a code and a name
			continue
		}
		words++
		number = number || isDigitASCII(w[0])
		if words >= 3 && number {
			return true
		}
	}
	return false
}

// isIBAN checks the shape of an IBAN and its mod-97 checksum.
func isIBAN(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i < 2 && (c < 'A' || c > 'Z'):
			return false
		case i >= 2 && i < 4 && (c < '0' || c > '9'):
			return false
		case !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z'):
			return false
		}
	}
	rem := 0
	for _, c := range s[4:] + s[:4] {
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			rem = (rem*100 + int(c-'A'+10)) % 97
		}
	}
	return rem == 1
}

// Card numbers that payment providers publish for testing.
var testCards = words("4242424242424242 4000056655665556 4111111111111111 4012888888881881 4000000000000002 " +
	"4000002500003155 4000000000003220 5555555555554444 5200828282828210 5105105105105100 2223003122003222 " +
	"378282246310005 371449635398431 6011111111111117 6011000990139424 3056930009020004 36227206271667 " +
	"3566002020360505 6200000000000005")

// cardNumber reports whether s is a payment card number: 13 to 19 digits
// (spaces and dashes allowed), a valid Luhn checksum and a known card
// network prefix, and not a product's barcode (ean13). Only digits written
// together count as a barcode: a card's number is often written in groups.
// test reports a published test number.
func cardNumber(s string) (ok, test bool) {
	var d []byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = append(d, c)
		case c == ' ' || c == '-':
		default:
			return false, false
		}
	}
	if len(d) < 13 || len(d) > 19 || allSame(d) || !luhn(d) || !cardNetwork(d) || len(d) == len(s) && ean13(d) {
		return false, false
	}
	return true, testCards[string(d)]
}

// ean13 reports whether a number is a product's barcode: 13 digits, the last
// one the check digit of the twelve before it. A tenth of the barcodes that
// start with 4, such as Germany's and Japan's, would otherwise read as one of
// Visa's old 13-digit cards.
func ean13(d []byte) bool {
	sum := 0
	for i, c := range d {
		sum += int(c-'0') * (1 + 2*(i%2))
	}
	return len(d) == 13 && sum%10 == 0
}

func containsCard(s string) bool {
	for _, m := range reCardIn.FindAllString(s, 8) {
		if ok, _ := cardNumber(m); ok {
			return true
		}
	}
	return false
}

func allSame(d []byte) bool {
	for _, c := range d[1:] {
		if c != d[0] {
			return false
		}
	}
	return true
}

func luhn(d []byte) bool {
	sum := 0
	double := false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

func prefixNum(d []byte, n int) int {
	v := 0
	for i := 0; i < n && i < len(d); i++ {
		v = v*10 + int(d[i]-'0')
	}
	return v
}

// cardNetwork checks the issuer prefix and length of the big card networks.
func cardNetwork(d []byte) bool {
	n := len(d)
	p1, p2, p3, p4 := prefixNum(d, 1), prefixNum(d, 2), prefixNum(d, 3), prefixNum(d, 4)
	switch {
	case p1 == 4: // Visa
		return n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return n == 16
	case p2 == 34 || p2 == 37: // American Express
		return n == 15
	case p4 == 6011, p3 >= 644 && p3 <= 649, p2 == 65: // Discover
		return n >= 16 && n <= 19
	case p4 >= 3528 && p4 <= 3589: // JCB
		return n >= 16 && n <= 19
	case p3 >= 300 && p3 <= 305, p2 == 36, p2 == 38, p2 == 39: // Diners Club
		return n >= 14 && n <= 19
	case p2 == 62: // UnionPay
		return n >= 16 && n <= 19
	}
	return false
}

type hashFormat struct {
	name string
	re   *regexp.Regexp
}

// Password hash formats used by PHP frameworks and other common stacks.
var hashFormats = []hashFormat{
	{"bcrypt", regexp.MustCompile(`^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$`)},
	{"WordPress bcrypt", regexp.MustCompile(`^\$wp\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$`)},
	{"phpass", regexp.MustCompile(`^\$[PH]\$[./0-9A-Za-z]{31}$`)},
	{"argon2", regexp.MustCompile(`^\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$`)},
	{"sha-crypt", regexp.MustCompile(`^\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}$`)},
	{"md5-crypt", regexp.MustCompile(`^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$`)},
	{"Drupal", regexp.MustCompile(`^\$S\$[./0-9A-Za-z]{52}$`)},
	{"PBKDF2", regexp.MustCompile(`^pbkdf2_sha(?:1|256|512)\$\d+\$[^$]+\$[A-Za-z0-9+/=]+$`)},
	{"Magento", regexp.MustCompile(`^[0-9a-f]{64}:[A-Za-z0-9]{0,64}:[0-9_]+$`)},
	// Magento 1 accounts moved to Magento 2 keep their MD5 digest.
	{"Magento", regexp.MustCompile(`^[0-9a-f]{32}:[A-Za-z0-9]{0,64}:[0-9_]+$`)},
	{"Magento 1", regexp.MustCompile(`^[0-9a-f]{32}:[A-Za-z0-9]{2,32}$`)},
}

func passwordHash(s string) string {
	if len(s) < 30 || len(s) > 512 {
		return ""
	}
	for _, f := range hashFormats {
		if f.re.MatchString(s) {
			return f.name
		}
	}
	return ""
}

func isUserAgent(s string) bool {
	return reUA.MatchString(s) || strings.Contains(s, "AppleWebKit/") || strings.Contains(s, " Gecko/")
}
