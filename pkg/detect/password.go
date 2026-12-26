package detect

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// pwKind is what a value could be when it is stored under a password's
// name: typed as is, a hash in a known format, or a hash-shaped string.
type pwKind uint8

const (
	pwNone       pwKind = iota // can't be a typed password: flags, emails, prose, field names
	pwToken                    // one token that could have been typed
	pwDigits                   // 4 to 12 digits: a PIN or a numeric password
	pwPhrase                   // a few words, as passphrases are
	pwReversible               // {cipher}…, ENC(…): decrypts to the credential
	pwNamed                    // a hash format with a marker: $2y$…, {SSHA}…, *<hex>
	pwHexDigest                // 32, 40, 64 or 128 hex digits
	pwB64Digest                // padded base64 of a digest's length
	pwDES                      // 13 crypt characters
	pwOther                    // other hash shapes
	pwShortHex                 // 16 to 31 hex digits and nothing else
	pwMode                     // a word that settings use for a mode, a type or a strength
	pwKinds
)

var (
	reMySQLPassword = regexp.MustCompile(`^\*[0-9A-F]{40}$`)
	reASPNetHash    = regexp.MustCompile(`^(?:A[A-Za-z0-9+/]{65}==|AQAAAA[A-Za-z0-9+/]{76}==)$`)
	reScheme        = regexp.MustCompile(`^\{([A-Za-z0-9._-]{1,32})\}(.+)$`)
	reJasypt        = regexp.MustCompile(`^ENC\(.+\)$`)
	reB64Digest     = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==)$`)
	reDES           = regexp.MustCompile(`^[./0-9A-Za-z]{13}$`)
	reLongHex       = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
	reHexOnly       = regexp.MustCompile(`^[0-9a-fA-F]{16,31}$`)
	reCryptTail     = regexp.MustCompile(`^[A-Za-z0-9./+=]{20,}$`)
	reSchemeTail    = regexp.MustCompile(`^[A-Za-z0-9./+=$]{20,}$`)
	reSlug          = regexp.MustCompile(`^[a-z]+(?:[-_][a-z]+)+$`)
	reCSSValue      = regexp.MustCompile(`^(?:#[0-9a-fA-F]{3,8}|(?:rgba?|hsla?)\(.*\)|[#.][A-Za-z_][\w-]*|\d+(?:\.\d+)?(?:px|em|rem|%|vh|vw|pt))$`)
	reYMD           = regexp.MustCompile(`^(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$`)
	reDigitsOnly    = regexp.MustCompile(`^\d+$`)
	reNumberList    = regexp.MustCompile(`^[\d\s.,:;/+-]+$`)
	// Small letters and digits in groups, as a slug, a version, a file's
	// name or a UUID has them: 3-day-pass, v1.2.3, gold.png.
	reGroups = regexp.MustCompile(`^[a-z0-9]+(?:[-_.][a-z0-9]+)+$`)
	// A number with its unit: 30days.
	rePeriod = regexp.MustCompile(`(?i)^\d+(?:(?:sec(?:ond)?|min(?:ute)?|hour|day|week|month|year)s?|k?hz)$`)
	// One PHP-serialized switch, number or text, as some shops store every
	// setting: b:1; i:60; d:0.5; s:4:"Auto";.
	reSerialized = regexp.MustCompile(`(?s)^(?:[bid]:([-+.\dE]+)|s:\d+:"(.*)");$`)
)

var (
	// Status words and algorithm names: what a setting about passwords
	// holds, never a password.
	statusWords = words("ok pass passed fail failed success error pending done valid invalid active inactive")
	algoWords   = words("md5 sha1 sha256 sha512 bcrypt argon2 argon2i argon2id pbkdf2 scrypt crypt des blowfish phpass " +
		"ssha plain plaintext cleartext hashed encrypted")
	redactWords = words("redacted filtered hidden removed masked censored")
	// Words a setting named for a password holds where it says how one is
	// asked for, shown or typed: a mode, a type's name, a strength. People
	// choose some of them as passwords too.
	modeWords = words("string text varchar char int integer bool boolean number object array type required optional default " +
		"auto automatic manual visible show hide always never both any all strong medium weak simple complex normal " +
		"custom random generated generate input field description properties basic digest bearer ntlm kerberos " +
		"empty undefined unset unknown missing inherit todo modal popup prompt inline session browser email username login match " +
		"checkout global local parent legacy native internal external expired reset private public " +
		// The same in German, Spanish, Portuguese, Polish, French and Dutch.
		"nein aktiv inaktiv pflicht pflichtfeld erforderlich versteckt keine " +
		"obligatorio obligatoria requerido requerida opcional oculto oculta ninguno ninguna activo activa inactivo inactiva " +
		"obrigatorio obrigat\u00f3rio obrigatoria obrigat\u00f3ria nenhum nenhuma ativo ativa inativo inativa " +
		"wymagane opcjonalne ukryte brak aktywne nieaktywne obligatoire requis facultatif optionnel aucun aucune actif inactif " +
		"verplicht vereist optioneel verborgen geen actief inactief")
	// Words before a password's that say what a form or a page does with one.
	pwFormWords = words("forgot forgotten lost confirm repeat require protect ask remember save")
	// Words that may follow pass in a password's name: pass_crypted. The
	// number in pass_md5 is a word of its own.
	passTail = words("crypted crypt encrypted enc md sha temp temporary old new")
	// A filter's pass, and a game's.
	passOther = words("low high band current")
	// Words that say which account a password is for, after its name.
	pwAccountWords = words("live prod production test sandbox staging dev")
	// Schemes that mark the rest of a value as plain text, or as text
	// encrypted with a key the app holds.
	plainSchemes      = words("plain clear cleartext noop")
	reversibleSchemes = words("cipher enc encrypted aes rsa base64 b64")
)

// pwClass classifies one value. format names a marked hash format that
// passwordHash doesn't know, for the "hash formats" reason.
func (p *Profile) pwClass(t string) (kind pwKind, format string) {
	if m := reScheme.FindStringSubmatch(t); m != nil {
		scheme, rest := strings.ToLower(m[1]), m[2]
		switch {
		case reversibleSchemes[scheme]:
			return pwReversible, ""
		case plainSchemes[scheme]:
			// The rest is plain text, judged as it stands: a prefix on it
			// isn't read again, so no value makes this recurse.
			if k, _ := p.pwClassBare(rest); k == pwToken || k == pwDigits || k == pwPhrase {
				return k, ""
			}
			return pwToken, ""
		case passwordHash(rest) != "" || reSchemeTail.MatchString(rest) || hashShaped(rest):
			return pwNamed, "LDAP scheme"
		}
		if k, _ := p.pwClassBare(rest); k == pwNone {
			return pwNone, "" // a lock mark, or nothing, as in {CRYPT}!
		}
	}
	return p.pwClassBare(t)
}

// pwClassBare classifies a value without a scheme prefix. The digest and
// crypt shapes come before the values no one types: a DES hash or a base64
// digest can start with "/" or "." and a letter, like a path or a CSS
// class.
func (p *Profile) pwClassBare(t string) (kind pwKind, format string) {
	switch {
	case reJasypt.MatchString(t):
		return pwReversible, ""
	case passwordHash(t) != "":
		return pwNamed, ""
	case reMySQLPassword.MatchString(t):
		return pwNamed, "MySQL PASSWORD()"
	case reASPNetHash.MatchString(t):
		return pwNamed, "ASP.NET Identity"
	case reHex.MatchString(t):
		return pwHexDigest, ""
	case reB64Digest.MatchString(t):
		return pwB64Digest, ""
	case desShaped(t):
		return pwDES, ""
	case p.notTyped(t):
		return pwNone, ""
	case modeWords[strings.ToLower(t)]:
		return pwMode, ""
	case reDigitsOnly.MatchString(t):
		if len(t) < 4 || len(t) > 12 || (len(t) == 10 && t[0] == '1') || reYMD.MatchString(t) {
			return pwNone, "" // too short or long for a PIN, a Unix time or a YYYYMMDD date
		}
		return pwDigits, ""
	case reHexOnly.MatchString(t):
		return pwShortHex, ""
	case otherHash(t):
		return pwOther, ""
	case reNumberList.MatchString(t):
		return pwNone, ""
	case !strings.ContainsFunc(t, unicode.IsSpace):
		if len(t) >= 4 && len(t) <= 128 {
			return pwToken, ""
		}
	case len(t) <= 128 && len(strings.Fields(t)) >= 2:
		return pwPhrase, ""
	}
	return pwNone, ""
}

// hashShaped reports whether a value has the shape of a digest, a DES
// crypt or some other hash format.
func hashShaped(t string) bool {
	return reHex.MatchString(t) || reB64Digest.MatchString(t) || reHexOnly.MatchString(t) || otherHash(t) || desShaped(t)
}

// desShaped reports whether a value has a DES crypt's shape: 13 characters
// of the crypt alphabet, of two kinds or more, so a mask (XXXXXXXXXXXXX) or
// a number isn't one. Random crypt characters are almost never all of one
// kind.
func desShaped(t string) bool { return reDES.MatchString(t) && charKinds(t) >= 2 }

// otherHash matches hashes in formats the scanner can't name: a long run of
// hex digits (Gitea, MediaWiki's :B:salt:hex, hash:salt pairs), or parts
// split by $, | or } that end in a long run of crypt or base64 characters
// (htpasswd's $apr1$, Drupal 7's U$S$, Nextcloud's 1|$2y$, Werkzeug's
// pbkdf2:sha256:N$…). my$secret$pass is no hash.
func otherHash(t string) bool {
	if reLongHex.MatchString(t) || strings.HasPrefix(t, ":A:") || strings.HasPrefix(t, ":B:") {
		return true
	}
	if !strings.ContainsAny(t, "$|}") {
		return false
	}
	parts := strings.FieldsFunc(t, func(r rune) bool { return r == '$' || r == '|' || r == '}' })
	return len(parts) >= 2 && reCryptTail.MatchString(parts[len(parts)-1])
}

// notTyped reports whether a value can't be a password someone typed:
// flags, status words and algorithm names, masks and redaction markers,
// slugs, CSS values, dates, addresses, URLs and paths, field names,
// placeholders, the field's own name, and code identifiers.
func (p *Profile) notTyped(t string) bool {
	lower := strings.ToLower(t)
	inner := strings.Trim(lower, "<>[]()")
	switch {
	case flagWords[lower] || statusWords[lower] || algoWords[lower] || redactWords[inner]:
		return true
	case strings.Trim(t, "*\xe2\x80\xa2xX") == "": // asterisks, bullets or x's
		return true
	case reSlug.MatchString(t) || reCSSValue.MatchString(t) || reDate.MatchString(t):
		return true
	case IsEmail(t) || emailList(t) != nil || urlLike(t):
		return true
	case fieldName(t) || rePlaceholder.MatchString(t) || reACFKey.MatchString(t) || p.echo(t) || reCode.MatchString(t):
		return true
	}
	return false
}

// charKinds counts the kinds of character in a value: lower case, upper
// case, digits and others.
func charKinds(t string) int {
	var lower, upper, digit, other bool
	for _, r := range t {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	return n
}

// maxPWMarks caps how many distinct one-kind tokens a profile tells apart.
const maxPWMarks = 512

// looksTyped reports whether a value looks like a password whatever it is
// stored under: six characters or more, a small letter and a digit among
// them. A ticket's code (X7K2-P9) has no small letter, and Premium no digit.
func looksTyped(t string) bool {
	return len(t) >= 6 && strings.ContainsFunc(t, unicode.IsLower) && strings.ContainsFunc(t, unicode.IsDigit) &&
		!reGroups.MatchString(t) && !rePeriod.MatchString(t)
}

// unwrapScalar returns the text a PHP-serialized switch, number or text
// holds, and any other value as it is.
func unwrapScalar(t string) string {
	if m := reSerialized.FindStringSubmatch(t); m != nil {
		return m[1] + m[2]
	}
	return t
}

// addPassword counts a value for password judgements.
func (p *Profile) addPassword(t string) {
	kind, format := p.pwClass(t)
	if (kind == pwToken || kind == pwDES || kind == pwShortHex) && looksTyped(t) {
		p.pwTyped++
	}
	mixed := 0
	if charKinds(t) >= 2 {
		mixed = 1
	}
	p.pw[kind][mixed]++
	if (kind == pwToken || kind == pwMode) && mixed == 0 {
		h := fnv.New64a()
		h.Write([]byte(t))
		k := h.Sum64()
		if p.pwMarks == nil {
			p.pwMarks = map[uint64]int{}
		}
		if _, ok := p.pwMarks[k]; ok || len(p.pwMarks) < maxPWMarks {
			p.pwMarks[k]++
		}
	}
	if format != "" {
		if p.HashFormats == nil {
			p.HashFormats = map[string]int{}
		}
		p.HashFormats[format]++
	}
}

// pwRepeats counts the copies beyond the first of one-kind tokens that
// repeat three or more times: marks such as LOCKED or ldap that stand in
// for a password, which people don't type alike that often.
func (p *Profile) pwRepeats() int {
	n := 0
	for _, c := range p.pwMarks {
		if c >= 3 {
			n += c - 1
		}
	}
	return n
}

// matchOrPass is MatchName, but in a name that ends in pass another kind's word
// decides only where the values don't look like passwords (passByValues):
// facebook_pass holds one, and no page's address.
func matchOrPass(tokens, ctx []string, tc, passTC typeClass, p *Profile) *NameMatch {
	nm := MatchName(tokens, ctx, tc)
	if nm == nil || nm.Category != model.CatSecret && nm.Category != model.CatPasswordHash {
		if pass := passByValues(tokens, ctx, passTC, p); pass != nil {
			return pass
		}
	}
	return nm
}

// passByValues matches a name that ends in pass where no password's rule knows
// it, as adherent.pass and phenix_pass: their tables don't say people, and a
// pass can be a ticket or a mountain's. So the values decide: at least a quarter
// of them must be hashes, or look typed as passwords. Of the passwords
// people choose, fewer than half have both a letter and a digit.
func passByValues(tokens, ctx []string, tc typeClass, p *Profile) *NameMatch {
	i := len(tokens)
	for i > 0 && (isDigits(tokens[i-1]) || passTail[tokens[i-1]]) {
		i--
	}
	if i == 0 || tokens[i-1] != "pass" || tc&(tStr|tBin) == 0 || p == nil ||
		anyIn(tokens, globalExclude) || anyIn(tokens, passNotWords) || anyIn(tokens, passOther) || anyIn(ctx, ticketWords) {
		return nil
	}
	n := p.pwTyped
	for _, k := range []pwKind{pwNamed, pwHexDigest, pwB64Digest, pwOther} {
		n += p.pw[k][0] + p.pw[k][1]
	}
	if ratio(n, p.NonEmpty) < 0.25 {
		return nil
	}
	return &NameMatch{Category: model.CatPasswordHash, Words: "pass", Password: true}
}

// Words that say whose password a name holds. A service word makes it a
// credential for another system, which can't log in with a hash; a name
// made only of password, people and login words is a user's own.
var (
	pwServiceWords = words("smtp mail email imap pop ftp sftp ssh db database datasource proxy api ldap")
	pwOwnWords     = words("password passwords pass passwort kennwort contrasena contrase\u00f1a senha haslo has\u0142o motdepasse " +
		"wachtwoord hash hashed encrypted crypted account accounts login")
	pwLoginTable = words("account accounts login logins")
	pwTestWords  = words("sandbox test testmode demo")
)

type pwOwner int

const (
	pwOwn     pwOwner = iota // a user's own password
	pwService                // a credential for a server or an API
	pwOtherOwner
)

// passwordOwner says whose password a name holds. A service word counts in
// the name, the column or meta key, and the parent keys; in the table name
// only when no people or login word is there too, since mail and FTP
// servers keep their users' hashes in tables such as ftp_users.
func passwordOwner(tokens []string, st state) pwOwner {
	if anyIn(tokens, pwServiceWords) || anyIn(st.near, pwServiceWords) ||
		(anyIn(st.table, pwServiceWords) && !anyIn(st.table, peopleWords) && !anyIn(st.table, pwLoginTable)) {
		return pwService
	}
	for i := 0; i < len(tokens); i++ {
		// mot and de belong to a password's name only together with passe:
		// password_de is a German label's.
		if t := tokens[i:]; len(t) >= 3 && t[0] == "mot" && t[1] == "de" && t[2] == "passe" {
			i += 2
			continue
		}
		if t := tokens[i]; !pwOwnWords[t] && !peopleWords[t] && !isDigits(t) {
			return pwOtherOwner
		}
	}
	return pwOwn
}

// endsInPassword reports whether a name's last word says password, past a
// number or a word that says which account: acme_password, password_live,
// password2. forgot_password names what a form does.
func endsInPassword(tokens []string) bool {
	i := len(tokens) - 1
	for i > 0 && (isDigits(tokens[i]) || pwAccountWords[tokens[i]]) {
		i--
	}
	return i >= 0 && passwordWords(tokens[i:i+1]) && !anyIn(tokens[:i], pwFormWords)
}

// judgePassword judges a name that says a password is stored here, with no
// preset hint, from sampled values. Values typed as is make it critical:
// a password hash a copy must replace, in a user's own password column, or
// otherwise a secret. Without them, hashes back the name as before, and a
// service's credential is a secret. It reports false when today's checks
// for a secret's name should decide instead.
func judgePassword(f *model.Finding, nm *NameMatch, tokens []string, p *Profile, st state) bool {
	owner := passwordOwner(tokens, st)
	users := owner == pwOwn && !st.path && !st.setting // a column of users' own passwords
	one := p.NonEmpty == 1
	// count gives the values of a kind that could be typed: a single value
	// must mix two kinds of character, so a mode or a number is no password.
	count := func(k pwKind) int {
		if one {
			return p.pw[k][1]
		}
		return p.pw[k][0] + p.pw[k][1]
	}
	all := func(k pwKind) int { return p.pw[k][0] + p.pw[k][1] }

	plain := count(pwToken) + count(pwReversible)
	if anyIn(tokens, words("passphrase")) {
		plain += count(pwPhrase)
	}
	if p.NonEmpty >= 3 {
		plain += all(pwDigits)
	}
	support := all(pwNamed)
	shapes := map[string]int{}
	if owner == pwService {
		// An app can't log in to a server or an API with a hash.
		plain += count(pwHexDigest) + count(pwB64Digest) + count(pwDES) + count(pwOther) + count(pwShortHex)
	} else {
		support += all(pwHexDigest) + all(pwB64Digest) + all(pwOther)
		shapes["base64 digest"], shapes["other hash format"] = all(pwB64Digest), all(pwOther)
		if owner == pwOwn {
			support += all(pwShortHex)
			shapes["other hash format"] += all(pwShortHex)
		} else {
			plain += count(pwShortHex)
		}
		if des := all(pwDES); des > 0 {
			// A whole column of DES hashes, beside other hashes and values
			// no one types, such as the * or ! of a locked account.
			if p.NonEmpty >= 2 && des+support+all(pwNone) == p.NonEmpty {
				support += des
				shapes["DES crypt"] = des
			} else {
				plain += count(pwDES)
			}
		}
	}

	if all(pwMode)+all(pwNone) < p.NonEmpty {
		plain += all(pwMode) // beside a password or a hash, login is one too
	}
	// Beside hashes, a one-kind token repeated across rows is a mark that
	// stands in for a password (LOCKED, ldap). A path or a column without
	// hashes, such as a login log, can hold one person's password many times.
	if !one && !st.path && support > 0 {
		plain = max(plain-p.pwRepeats(), 0)
	}
	if (plain >= 2 && ratio(plain, p.NonEmpty) >= 0.05) || (one && plain == 1) {
		f.Sampled, f.Matched = p.NonEmpty, plain
		f.Confidence = model.ConfidenceHigh
		f.Severity = model.SeverityCritical
		if anyIn(tokens, pwTestWords) {
			f.Severity = model.SeverityHigh
		}
		f.Source += "+value"
		if support > 0 && nm.Category == model.CatPasswordHash {
			f.Reasons = append(f.Reasons, fmt.Sprintf("%d of %d sampled values match the password hash format", support, p.NonEmpty))
			addHashFormats(f, p, shapes)
		}
		f.Reasons = append(f.Reasons, fmt.Sprintf("%d of %d sampled values aren't password hashes: plain text or reversible encryption",
			plain, p.NonEmpty))
		if users && nm.Category == model.CatPasswordHash {
			f.Note = appendNote(f.Note, "a copy hands out working passwords; this column stores plain text, "+
				"so a staging password goes in as plain text too")
			return true
		}
		f.Category, f.Mask = model.CatSecret, model.CatSecret.Info().Mask
		f.Note = appendNote(f.Note, "a copy hands out working passwords")
		return true
	}

	if nm.Category != model.CatPasswordHash {
		return false // a secret's name: today's checks decide
	}
	f.Sampled, f.Matched = p.NonEmpty, support
	switch r := ratio(support, p.NonEmpty); {
	case r >= 0.5:
		f.Confidence = model.ConfidenceHigh
		f.Source += "+value"
	case support > 0:
		f.Confidence = model.ConfidenceMedium
		f.Source += "+value"
	case owner == pwService:
		// Like smtp_pass: a credential, whatever its encoding.
		f.Category, f.Mask = model.CatSecret, model.CatSecret.Info().Mask
		f.Severity = pickSeverity(nm.Severity, model.CatSecret)
		f.Matched = 0
		f.Confidence = model.ConfidenceMedium
		switch {
		case p.Flag == p.NonEmpty:
			f.Confidence = model.ConfidenceLow
			f.Note = appendNote(f.Note, "sampled values are all on/off flags")
		case labelLike(model.CatSecret, p):
			f.Confidence = model.ConfidenceLow
			f.Note = appendNote(f.Note, "sampled values look like field names, placeholders or flags")
		}
		return true
	case one && endsInPassword(tokens) && p.pw[pwToken][0]+all(pwDigits) == 1:
		// One value of one kind of character that isn't a mode's word or a
		// limit: a password if someone typed it, as sommerferien or 48151623.
		// Only where the name ends in a password's word, since PasswordStatus
		// and password_hash name something about one.
		if !users {
			f.Category, f.Mask = model.CatSecret, model.CatSecret.Info().Mask
		}
		f.Severity, f.Confidence = model.SeverityMedium, model.ConfidenceMedium
		f.Note = appendNote(f.Note, "one sampled value, a single word or number: a password if someone typed it")
	default:
		f.Confidence = model.ConfidenceLow
		f.Note = appendNote(f.Note, "sampled values don't match the password hash format")
	}
	if support > 0 {
		f.Reasons = append(f.Reasons, fmt.Sprintf("%d of %d sampled values match the password hash format", support, p.NonEmpty))
		addHashFormats(f, p, shapes)
	}
	return true
}

// addHashFormats lists the hash formats behind a password hash finding:
// the marked ones, and the hash shapes that count for its name. The names
// are fixed, so no value text reaches a report.
func addHashFormats(f *model.Finding, p *Profile, shapes map[string]int) {
	var fs []string
	for name, n := range p.HashFormats {
		fs = append(fs, fmt.Sprintf("%s %d", name, n))
	}
	for name, n := range shapes {
		if n > 0 {
			fs = append(fs, fmt.Sprintf("%s %d", name, n))
		}
	}
	if len(fs) == 0 {
		return
	}
	sort.Strings(fs)
	f.Reasons = append(f.Reasons, "hash formats: "+strings.Join(fs, ", "))
}
