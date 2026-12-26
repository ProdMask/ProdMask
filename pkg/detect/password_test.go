package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// fill repeats seed to exactly n characters, for hash-shaped test values.
func fill(seed string, n int) string { return strings.Repeat(seed, n/len(seed)+1)[:n] }

func bcryptValue(i int) string { return "$2y$10$" + fill(fmt.Sprintf("Kq%02dz./", i%100), 53) }

// desValue makes a DES crypt-shaped value: 13 characters of the crypt
// alphabet, from a fixed sequence.
func desValue(i int) string {
	const crypt = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 13)
	x := uint32(i)*2654435761 + 12345
	for j := range b {
		x = x*1103515245 + 12345
		b[j] = crypt[(x>>16)%64]
	}
	return string(b)
}

func hexValue(seed string, n int) string { return fill(seed, n) }

func setting(table, key string) Subject {
	return Subject{Table: table, Column: "option_value", MetaKey: key, Name: key, Context: Tokens(table),
		Sampled: true, Setting: true}
}

var typed = []string{"hunter22", "Summer2016", "qwerty12!", "Passw0rd99", "letmein77"}

type pwCase struct {
	name   string
	sub    Subject
	values []string
	cat    model.Category
	sev    model.Severity
	conf   model.Confidence
	mask   string
}

func checkPW(t *testing.T, cases []pwCase) {
	t.Helper()
	for _, c := range cases {
		fs := Analyze(c.sub, namedProfile(c.sub.Name, c.values...))
		f := find(fs, c.cat, "")
		if f == nil {
			t.Errorf("%s: no %s finding in %+v", c.name, c.cat, fs)
			continue
		}
		if f.Severity != c.sev || f.Confidence != c.conf || (c.mask != "" && f.Mask != c.mask) {
			t.Errorf("%s: got %s, %s confidence, mask %q (%q; %q); want %s, %s, %q",
				c.name, f.Severity, f.Confidence, f.Mask, f.Reasons, f.Note, c.sev, c.conf, c.mask)
		}
		for _, g := range fs {
			if g.Severity == model.SeverityCritical && c.sev != model.SeverityCritical {
				t.Errorf("%s: unexpected critical finding %+v", c.name, g)
			}
		}
	}
}

// Passwords stored as typed are critical: a password column keeps its
// staging password, anything else becomes a secret to empty.
func TestPasswordPlainText(t *testing.T) {
	mixed := append(repeat(7, bcryptValue(1)), typed[:3]...)
	checkPW(t, []pwCase{
		{"user column", subject("users", "password", "varchar"), typed,
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"hashes and plain text", subject("users", "password", "varchar"), mixed,
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"account column", subject("accounts", "account_password", "varchar"), typed[:3],
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"other words", subject("users", "new_password", "varchar"), typed[:3],
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"plain schemes", subject("users", "password", "varchar"), []string{"{PLAIN}hunter22", "{noop}Summer2016"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"one plain setting", setting("wp_options", "smtp_pass"), []string{"Xy9pQr2mWz"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"test mode", setting("wp_options", "sandbox_api_password"), []string{"Xy9pQr2mWz"},
			model.CatSecret, model.SeverityHigh, model.ConfidenceHigh, "null"},
		{"passphrase", setting("wallets", "wallet_passphrase"), []string{"correct horse battery staple"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"unpadded base64", setting("wp_options", "smtp_pass"), []string{strings.Repeat("Ab3+", 11)},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"one 13-character value among plain ones", subject("users", "password", "varchar"),
			[]string{typed[0], typed[1], "ab12CDef34GHi"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"dollar signs", subject("users", "password", "varchar"), []string{"my$secret$pass", "our$secret$pass"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
	})
	f := find(Analyze(subject("users", "password", "varchar"), namedProfile("password", typed...)), model.CatPasswordHash, "")
	if f == nil || !strings.Contains(f.Note, "plain text") || f.Matched != len(typed) ||
		!strings.Contains(strings.Join(f.Reasons, "; "), "5 of 5 sampled values aren't password hashes") {
		t.Errorf("user column: got %+v", f)
	}
	// Distinct typed passwords beside hashes are plain text, unlike a mark.
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, fmt.Sprintf("spring%04d", i))
	}
	checkPW(t, []pwCase{{"typed passwords among hashes", subject("users", "password", "varchar"),
		append(repeat(270, bcryptValue(5)), many...),
		model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"}})
	// Without hashes beside it, one person's password typed again and again
	// is still plain text: a login log, and a POST log's path.
	checkPW(t, []pwCase{{"a login log", subject("login_attempts", "password", "varchar"), repeat(40, "dragonfly"),
		model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, ""}})
	post := "a:2:{" + phpStr("username") + phpStr("admin") + phpStr("password") + phpStr("dragonfly") + "}"
	fs := Analyze(Subject{Table: "admin_login_logs", Column: "admin_post_details", Name: "admin_post_details",
		DataType: "text", Context: Tokens("admin_login_logs"), Sampled: true}, namedProfile("admin_post_details", repeat(40, post)...))
	if f := find(fs, model.CatSecret, "password"); f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("a POST log with one password: got %+v", fs)
	}
}

// Scheme prefixes are read once, so a value made of them can't slow a scan.
func TestPasswordSchemePrefixes(t *testing.T) {
	p := NewProfile()
	value := strings.Repeat("{PLAIN}", 64<<10/7) + "hunter22"
	start := time.Now()
	if k, _ := p.pwClass(value); k != pwToken {
		t.Errorf("got kind %d", k)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("classifying %d bytes took %v", len(value), d)
	}
}

// An app can't log in to a server or an API with a hash, so under a
// service's name a hash-shaped value is a credential.
func TestPasswordServices(t *testing.T) {
	brevo := "xsmtp" + "sib-" + hexValue("0a1b2c3d", 64) + "-" + fill("Qw3Er5", 16)
	checkPW(t, []pwCase{
		{"reversible scheme", Subject{Table: "config", Column: "VALUE", MetaKey: "spring.datasource.password",
			Name: "spring.datasource.password", Context: Tokens("config"), Sampled: true, Setting: true},
			[]string{"{cipher}" + fill("AQB9x", 60)}, model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"SMTP key", setting("wp_options", "smtp_password"), []string{brevo},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"hex password", setting("wp_options", "db_password"), []string{hexValue("a1b2c3", 24)},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"base64 password", setting("wp_options", "db_password"), []string{fill("Qk3x+9Zm", 43) + "="},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"Jasypt", setting("wp_options", "db_password"), []string{"ENC(" + fill("Qk3x9Zm", 32) + ")"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"DES shapes", subject("servers", "ftp_password", "varchar"), []string{"ab12CDef34GHi", "Zx9yW8vU7tS6r"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"server table", subject("smtp_servers", "password", "varchar"), repeat(3, hexValue("9f8e7d6c", 40)),
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		// Mail and FTP servers keep their users' hashes unmarked.
		{"FTP users", subject("ftp_users", "password", "varchar"), repeat(3, hexValue("5f4dcc3b", 32)),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"FTP users' pass", subject("ftp_users", "pass", "varchar"), repeat(3, hexValue("5f4dcc3b", 32)),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"email account password", setting("wp_options", "email_pass"), []string{"Xy9pQr2mWz"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"mail accounts", subject("smtp_accounts", "password", "varchar"), repeat(3, hexValue("5baa61e4", 40)),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		// No plain value: a service's password is a secret, encrypted or not.
		{"encrypted", setting("wp_options", "smtp_password"), []string{fill("eyJpdiI6", 200)},
			model.CatSecret, model.SeverityHigh, model.ConfidenceMedium, "null"},
	})
}

// A password's name in another language is judged as password is, and a
// system's pass as smtp_pass is.
func TestPasswordOtherNames(t *testing.T) {
	hashes := []string{bcryptValue(1), bcryptValue(2), bcryptValue(3)}
	checkPW(t, []pwCase{
		{"German users' hashes", subject("benutzer", "passwort", "varchar"), hashes,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"Portuguese users' MD5", subject("usuarios", "senha", "varchar"), repeat(3, hexValue("5f4dcc3b", 32)),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"French users' plain text", subject("utilisateurs", "mot_de_passe", "varchar"), typed,
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"a label's language", subject("accounts", "password_de", "varchar"), typed,
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a module's", setting("wp_options", "acme_passwort"), []string{"Xy9pQr2mWz"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a mode", setting("wp_options", "acme_passwort"), []string{"plain"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"a server's hex password", setting("wp_options", "smtp_passwort"), []string{hexValue("a1b2c3", 24)},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a system's", setting("core_config_data", "sms/general/pass"), []string{"Xy9pQr2mWz"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a system's, encrypted", setting("wp_options", "acme_soap_pass"), []string{fill("eyJpdiI6", 200)},
			model.CatSecret, model.SeverityHigh, model.ConfidenceMedium, "null"},
		{"partners' own hashes", subject("partners", "partner_pass", "varchar"), hashes,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"users' own hashes", subject("users", "auth_pass", "varchar"), hashes,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"mailboxes' own hashes", subject("mailboxes", "app_pass", "varchar"), hashes,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"users' own, typed", subject("users", "auth_pass", "varchar"), typed,
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
	})
}

// A name that ends in pass counts where the values are hashes or look typed,
// whatever its table is called: a pass can be a ticket or a test's result.
func TestPassByValues(t *testing.T) {
	md5s := []string{hexValue("5f4dcc3b", 32), hexValue("e10adc39", 32), hexValue("25d55ad2", 32)}
	checkPW(t, []pwCase{
		{"members", subject("adherent", "pass", "varchar"), typed,
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"weak ones", subject("adherent", "pass", "varchar"), []string{"tiger", "maria1980", "48151623", "sommer"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"one of six characters", subject("adherent", "pass", "varchar"), []string{"hund12"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"one as long as a DES hash", subject("adherent", "pass", "varchar"), []string{"sommer2024xyz"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"some beside bcrypt", subject("adherent", "pass", "varchar"), append(repeat(9, bcryptValue(1)), typed[:2]...),
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		{"members' hashes", subject("adherent", "pass", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"hashes of 16 digits", subject("adherent", "pass", "varchar"), []string{"a1b2c3d4e5f60718", "0f1e2d3c4b5a6978"},
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"a column named for its hashes", subject("adherent", "pass_crypted", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"the same in a users' table", subject("user", "pass_crypted", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"an old one", subject("admin", "prev_pass1", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"another", subject("admin", "pass_old", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"a column named for its hashes' kind", subject("adherent", "pass_md5", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"the same with another", subject("user", "pass_sha256", "varchar"), []string{hexValue("8d969eef", 64), hexValue("5994471a", 64)},
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"a partner's", subject("partners", "partner_pass", "varchar"), typed,
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a share's", subject("links", "share_pass", "varchar"), typed[:2],
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a module's", setting("wp_options", "acs_pass"), []string{"kQ7rT2vX"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		// Another word of the name says something else, and the values a password.
		{"a page's", setting("wp_options", "facebook_pass"), []string{"kQ7rT2vX"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a company's", subject("partners", "company_pass", "varchar"), typed,
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a website's hashes", subject("partners", "website_pass", "varchar"), md5s,
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"a phone line's", subject("partners", "landline_pass", "varchar"), typed,
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"an ID card's", setting("wp_options", "cnic_pass"), []string{"kQ7rT2vX"},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		{"a city's ticket", subject("tours", "city_pass", "varchar"), []string{"citycard24h", "citycard48h", "citycard72h"},
			model.CatCity, model.SeverityMedium, model.ConfidenceMedium, "fake_city"},
	})
	fs := Analyze(setting("wp_options", "acme_settings"), namedProfile("acme_settings", `{"user":"acme","pass":"kQ7rT2vX"}`))
	if f := find(fs, model.CatSecret, "pass"); f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("a pass in a setting's array: got %+v", fs)
	}

	for _, c := range []struct {
		sub    Subject
		values []string
	}{
		{subject("ski_prices", "pass", "varchar"), []string{"1-day-adult", "3-day-adult", "season-child"}},
		{subject("lifts", "pass", "varchar"), []string{"Premium", "Standard", "gold", "Season"}},
		{subject("routes", "pass", "varchar"), []string{"Col de Tende", "Furka", "Brenner"}},
		{subject("holders", "pass", "varchar"), []string{"X7K2P9", "Q1Z8R4", "M5N3T7"}},
		{subject("holders", "pass", "varchar"), []string{"9b2f7c1e-1a2b-4c3d-8e4f-5a6b7c8d9e0f"}},
		{subject("textures", "pass", "varchar"), []string{"gold.png", "main2.png"}},
		{subject("results", "pass", "varchar"), []string{"ok", "fail", "12 of 14", "98%", "1"}},
		{subject("phase", "pass", "varchar"), []string{"pass1", "pass2", "3"}},
		{subject("gyms", "pass", "varchar"), []string{"30Days", "12months"}},
		{subject("events", "partner_pass", "varchar"), []string{"X7K2P9", "Q1Z8R4", "M5N3T7"}},
		{subject("loyalty", "partner_pass", "varchar"), []string{"Gold", "Silver", "Bronze"}},
		{subject("orders", "payment_pass", "varchar"), []string{"authorised", "captured", "declined"}},
		{subject("players", "current_pass", "varchar"), []string{"level12", "level13"}},
		{subject("presets", "low_pass", "varchar"), []string{"cutoff800", "cutoff1200"}},
		{subject("tickets", "pass", "varchar"), []string{"a8f3k2m9", "b7d2k1x8"}},
		{subject("events", "pass", "varchar"), []string{"a8f3k2m9", "b7d2k1x8"}},
		{subject("adherent", "has_pass", "varchar"), []string{"kQ7rT2vX"}},
		{subject("adherent", "pass", "varchar"), []string{"hund1"}},
		{subject("holders", "pass", "varchar"), []string{"kQ7rT2vX", "gold", "silver", "bronze", "basic", "premium", "family", "student", "senior"}},
		{subject("results", "pass", "int"), []string{"48151623", "48151624"}},
		{setting("wp_options", "season_pass"), []string{"gold2026"}},
		{setting("wp_options", "acme_pass"), []string{"gold"}},
		{setting("wp_options", "acme_tests"), []string{`{"pass":14,"fail":2}`}},
		{setting("wp_options", "acme_tests"), []string{`{"pass":"38 of 40"}`}},
	} {
		if fs := Analyze(c.sub, namedProfile(c.sub.Name, c.values...)); len(fs) > 0 {
			t.Errorf("%s.%s = %q: got %+v", c.sub.Table, c.sub.Name, c.values, fs)
		}
	}
	// Without values the name alone says nothing.
	if fs := Analyze(subject("adherent", "pass", "varchar"), nil); len(fs) > 0 {
		t.Errorf("no values: got %+v", fs)
	}
}

// One value of one kind of character is a password if someone typed it. It
// makes a medium finding where the name ends in a password's word.
func TestLonePassword(t *testing.T) {
	var cases []pwCase
	add := func(cat model.Category, sev model.Severity, conf model.Confidence, mask string, names, values string) {
		for _, n := range strings.Fields(names) {
			for _, v := range strings.Fields(values) {
				cases = append(cases, pwCase{n + " = " + v, setting("wp_options", n), []string{v}, cat, sev, conf, mask})
			}
		}
	}
	add(model.CatSecret, model.SeverityMedium, model.ConfidenceMedium, "null",
		"acme_password acme_password_live acme_password2 acme_passwd acme_passwort password", "sommerferien 48151623 1234")
	// A mode, a type's name, a switch or a limit, in any letter case.
	add(model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, "",
		"acme_password", "required Required optional Default string random inherit modal md5 plain hidden none yes 1 12 123")
	add(model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, "",
		"acme_passwort", "Nein pflicht Pflicht obligatorio Requerida Obrigat\u00f3rio wymagane Obligatoire verplicht")
	// Names that say something about a password, or what a form does with one.
	add(model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, "",
		"PasswordStatus password_hash passwordUser acme_forgot_password acme_confirm_password acme_require_password", "sommerferien")
	add(model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null", "acme_password", "Sommerferien")
	checkPW(t, append(cases,
		pwCase{"a users' column", subject("users", "password", "varchar"), []string{"sommerferien"},
			model.CatPasswordHash, model.SeverityMedium, model.ConfidenceMedium, "staging_password"},
		pwCase{"a mode's word beside a password", subject("users", "password", "varchar"), []string{"login", "kQ7rT2vX"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		pwCase{"two beside hashes", subject("users", "password", "varchar"), []string{"login", "private", bcryptValue(1), bcryptValue(2), bcryptValue(3)},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		pwCase{"one repeated beside hashes", subject("users", "password", "varchar"), append(repeat(10, bcryptValue(1)), repeat(3, "login")...),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		pwCase{"two beside passphrases", subject("users", "password", "varchar"), []string{"login", "private", "correct horse battery", "three blind mice"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		pwCase{"two beside one that is a word", subject("users", "password", "varchar"), []string{"public", "Private", "admin"},
			model.CatPasswordHash, model.SeverityCritical, model.ConfidenceHigh, "staging_password"},
		pwCase{"one word beside a switch", subject("forms", "password", "varchar"), []string{"sommerferien", "1"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		pwCase{"modes in a column", subject("forms", "password", "varchar"), []string{"Required", "Optional", "Hidden"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		pwCase{"German modes in a column", subject("formulare", "passwort", "varchar"), []string{"Pflicht", "Optional", "Versteckt"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""}))

	module := func(value string) []model.Finding {
		return Analyze(setting("wp_options", "acme_settings"), namedProfile("acme_settings", value))
	}
	fs := module(`{"username":"acme","password":"sommerferien"}`)
	if f := find(fs, model.CatSecret, "password"); f == nil || f.Severity != model.SeverityMedium || f.Confidence != model.ConfidenceMedium {
		t.Errorf("a password in a setting's array: got %+v", fs)
	}
	// A form's label and a type's name are no values.
	for _, v := range []string{`{"password":"Password"}`, `{"password":"string"}`} {
		if fs := module(v); len(fs) > 0 {
			t.Errorf("%s: got %+v", v, fs)
		}
	}
}

// A key's name is a secret's whatever it holds, but for a switch. An
// app_pass is weighed as a password, as an app_password is.
func TestSecretKeyNames(t *testing.T) {
	arn := "arn:aws:kms:eu-central-1:111122223333:key/1234abcd"
	for _, c := range []struct {
		name, value string
		sev         model.Severity
	}{
		{"acme_encryption_key", "default", model.SeverityHigh},
		{"acme_encryption_key", arn, model.SeverityHigh},
		{"acme_encryption_key", "1", model.SeverityLow},
		{"acme_shared_key", "kQ7rT2vX", model.SeverityHigh},
		{"acme_passkey", "AB12-cd34", model.SeverityHigh},
		{"acme_pass_key", "AB12-cd34", model.SeverityHigh},
		{"acme_app_pass", "kQ7rT2vX", model.SeverityCritical},
		{"acme_app_password", "kQ7rT2vX", model.SeverityCritical},
	} {
		fs := Analyze(setting("wp_options", c.name), namedProfile(c.name, c.value))
		if f := find(fs, model.CatSecret, ""); f == nil || f.Severity != c.sev || (c.sev != model.SeverityLow) != (f.Confidence > model.ConfidenceLow) {
			t.Errorf("%s = %s: got %+v, want a %s secret", c.name, c.value, fs, c.sev)
		}
	}
}

// A shop may serialize every setting on its own: b:1; is a switch and
// s:4:"Auto"; a mode, not a password of two kinds of character.
func TestSerializedSettings(t *testing.T) {
	var cases []pwCase
	for name, v := range map[string]string{"accountPasswordCheck": "b:1;", "mailerPassword": "b:0;", "defaultPasswordEncoder": `s:4:"Auto";`,
		"acmePassword2": "d:0.5;", "acmePassword": "i:8;"} {
		cases = append(cases, pwCase{name + " = " + v, setting("s_core_config_elements", name), []string{v},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""})
	}
	checkPW(t, append(cases,
		pwCase{"a password", setting("s_core_config_elements", "mailerPassword"), []string{`s:8:"kQ7rT2vX";`},
			model.CatSecret, model.SeverityCritical, model.ConfidenceHigh, "null"},
		pwCase{"one word", setting("s_core_config_elements", "mailerPassword"), []string{`s:12:"sommerferien";`},
			model.CatSecret, model.SeverityMedium, model.ConfidenceMedium, "null"}))
	for _, f := range Analyze(setting("s_core_config_elements", "smtpPassword"), namedProfile("smtpPassword", `s:0:"";`)) {
		if f.Confidence > model.ConfidenceLow {
			t.Errorf("an empty password: got %+v", f)
		}
	}

	flag := Analyze(setting("s_core_config_elements", "requireToken"), namedProfile("requireToken", "b:1;"))
	if f := find(flag, model.CatSecret, ""); f == nil || f.Severity != model.SeverityLow {
		t.Errorf("a switch under a token's name: got %+v", flag)
	}
}

// Values that aren't typed passwords leave the finding as it was.
func TestPasswordNotPlain(t *testing.T) {
	checkPW(t, []pwCase{
		{"number setting", setting("wp_options", "smtp_pass"), []string{"20152016"},
			model.CatSecret, model.SeverityHigh, model.ConfidenceMedium, "null"},
		{"long encrypted value", setting("wp_options", "smtp_pass"), []string{fill("eyJpdiI6", 200)},
			model.CatSecret, model.SeverityHigh, model.ConfidenceMedium, "null"},
		{"one plain value among three", subject("users", "password", "varchar"), []string{bcryptValue(1), "hunter22", "!"},
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceMedium, "staging_password"},
		{"one plain value in 300", subject("users", "password", "varchar"), append(repeat(299, bcryptValue(2)), "hunter22"),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		// Marks that stand in for a password on some accounts.
		{"a repeated mark", subject("users", "password", "varchar"), append(repeat(270, bcryptValue(3)), repeat(30, "LOCKED")...),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"two repeated marks", subject("users", "password", "varchar"),
			append(append(repeat(270, bcryptValue(4)), repeat(15, "LOCKED")...), repeat(15, "ldap")...),
			model.CatPasswordHash, model.SeverityHigh, model.ConfidenceHigh, "staging_password"},
		{"redactions", subject("users", "password", "varchar"), []string{"REDACTED", "<redacted>", "XXXXXXXX"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		// A 13-character mask has a DES hash's length, not its mix.
		{"13-character masks", subject("users", "password", "varchar"), repeat(3, strings.Repeat("X", 13)),
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"13-character masks of a service", subject("servers", "ftp_password", "varchar"), repeat(3, strings.Repeat("X", 13)),
			model.CatSecret, model.SeverityHigh, model.ConfidenceMedium, "null"},
		{"pass or fail", subject("students", "pass", "varchar"), []string{"pass", "fail", "pass"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"two numbers", subject("users", "password", "varchar"), []string{"1234", "5678"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"Unix times", subject("users", "password_last_set", "varchar"), []string{"1700000000", "1700000500", "1700001000"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"ISO times", subject("users", "password_last_set", "varchar"),
			[]string{"2024-01-15T10:00:00Z", "2024-02-15T10:00:00Z", "2024-03-15T10:00:00Z"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"YYYYMMDD dates", subject("users", "password_last_set", "varchar"), []string{"20240115", "20240116", "20240117"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
		{"algorithm name", setting("wp_options", "admin_password"), []string{"sha256"},
			model.CatPasswordHash, model.SeverityLow, model.ConfidenceLow, ""},
	})
	// Names that describe passwords aren't judged as passwords at all.
	for _, c := range []struct{ key, value string }{
		{"password_type", "bcrypt"}, {"password_mode", "plain"}, {"password_rules", "alpha_num"},
		{"password_page", "set-password"}, {"password_timeout", "10800"}, {"password_field_color", "#cccccc"},
		{"password_selector", "#user_pass"}, {"password_width", "100%"}, {"password_set_by", "admin"},
	} {
		for _, f := range Analyze(setting("wp_options", c.key), namedProfile(c.key, c.value)) {
			if f.Category == model.CatPasswordHash || f.Severity == model.SeverityCritical {
				t.Errorf("%s: got %+v", c.key, f)
			}
		}
	}
	// A salt is a secret, not a password.
	if f := find(Analyze(subject("users", "password_salt", "varchar"), namedProfile("password_salt", typed...)),
		model.CatSecret, ""); f == nil || f.Severity == model.SeverityCritical {
		t.Errorf("password_salt: got %+v", f)
	}
}

// Hashes in formats the scanner knows, or in shapes it can't name, keep
// today's result: a password hash, with no plain values.
func TestPasswordHashFormats(t *testing.T) {
	sha := "$6$abcdefgh$" + fill("Qk3x9Zm.", 86)
	argon := "$argon2id$v=19$m=65536,t=4,p=1$" + fill("c2FsdHNh", 22) + "$" + fill("aGFzaGhh", 43)
	formats := map[string]string{
		"base64 MD5":     fill("Qk3x+9Zm", 22) + "==",
		"base64 SHA-1":   fill("Qk3x+9Zm", 27) + "=",
		"base64 SHA-256": fill("Qk3x+9Zm", 43) + "=",
		"base64 SHA-512": fill("Qk3x+9Zm", 86) + "==",
		"ASP.NET v2":     "A" + fill("Qk3x9Zm+", 65) + "==",
		"ASP.NET v3":     "AQAAAA" + fill("Qk3x9Zm+", 76) + "==",
		"MySQL":          "*" + strings.ToUpper(hexValue("a1b2c3d4", 40)),
		"MySQL old":      hexValue("6f8c1a2b", 16),
		"LDAP SSHA":      "{SSHA}" + fill("Qk3x9Zm+", 32),
		"Dovecot SHA512": "{SHA512-CRYPT}" + sha,
		"Dovecot bcrypt": "{BLF-CRYPT}" + bcryptValue(3),
		"Drupal 7":       "U$S$" + fill("Qk3x9Zm.", 52),
		"Nextcloud":      "1|" + bcryptValue(4),
		"Nextcloud v3":   "3|" + argon,
		"MediaWiki A":    ":A:" + hexValue("5f4dcc3b", 32),
		"MediaWiki B":    ":B:1a2b3c4d:" + hexValue("5f4dcc3b", 32),
		"htpasswd":       "$apr1$salt1234$" + fill("Qk3x9Zm.", 22),
		"phpBB":          "$CP$" + bcryptValue(5),
		"TYPO3":          "$pbkdf2-sha256$25000$" + fill("c2FsdHNh", 22) + "$" + fill("aGFzaGhh", 43),
		"Gitea":          hexValue("0f1e2d3c", 100),
		"Django":         "bcrypt_sha256$" + bcryptValue(6),
		"Werkzeug":       "pbkdf2:sha256:600000$saltsalt$" + hexValue("9f8e7d6c", 64),
		"Magento 1":      hexValue("5f4dcc3b", 32) + ":abcdefghij:0",
		"DES":            "ab12CDef34GHi",
	}
	for name, v := range formats {
		fs := Analyze(subject("users", "password", "varchar"), namedProfile("password", repeat(3, v)...))
		f := find(fs, model.CatPasswordHash, "")
		if f == nil || f.Confidence != model.ConfidenceHigh || f.Severity != model.SeverityHigh {
			t.Errorf("%s: got %+v", name, fs)
		}
	}
	// DES hashes left among bcrypt ones by a migration.
	f := find(Analyze(subject("users", "password", "varchar"),
		namedProfile("password", bcryptValue(1), bcryptValue(2), bcryptValue(3), "ab12CDef34GHi")), model.CatPasswordHash, "")
	if f == nil || f.Severity != model.SeverityHigh || f.Matched != 4 {
		t.Errorf("DES among bcrypt: got %+v", f)
	}
	// A whole column of DES hashes, some starting with / or . and a letter
	// like a path or a CSS class, beside the * and ! of locked accounts.
	var des []string
	for i := 0; i < 40; i++ {
		des = append(des, desValue(i))
	}
	des = append(des, "/"+desValue(40)[1:], "."+"k"+desValue(41)[2:], "./"+desValue(42)[2:], "*", "!")
	f = find(Analyze(subject("users", "password", "varchar"), namedProfile("password", des...)), model.CatPasswordHash, "")
	if f == nil || f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh || strings.Contains(f.Note, "plain text") {
		t.Errorf("DES column: got %+v", f)
	}
	// Dovecot's and OpenLDAP's {CRYPT}, with a DES hash or a lock mark.
	f = find(Analyze(subject("users", "password", "varchar"),
		namedProfile("password", "{CRYPT}"+desValue(1), "{CRYPT}"+desValue(2), "{CRYPT}!")), model.CatPasswordHash, "")
	if f == nil || f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
		t.Errorf("{CRYPT}: got %+v", f)
	}
	// The shapes are named in the reason, and no value text reaches it.
	f = find(Analyze(subject("users", "password", "varchar"), namedProfile("password", repeat(3, formats["base64 SHA-256"])...)),
		model.CatPasswordHash, "")
	if f == nil || !strings.Contains(strings.Join(f.Reasons, "; "), "hash formats: base64 digest 3") {
		t.Errorf("base64 reason: got %+v", f)
	}
	// 16 to 31 hex digits are a hash only for a user's own password.
	f = find(Analyze(subject("routers", "wifi_password", "varchar"), namedProfile("wifi_password", repeat(3, formats["MySQL old"])...)),
		model.CatSecret, "")
	if f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("short hex under another name: got %+v", f)
	}
	// Digests in columns no rule names stay unflagged.
	for _, col := range []string{"iv", "checksum", "etag", "content_md5", "file_sha256"} {
		for _, v := range []string{formats["base64 MD5"], hexValue("5f4dcc3b", 64)} {
			for _, g := range Analyze(subject("files", col, "varchar"), namedProfile(col, repeat(5, v)...)) {
				if g.Category == model.CatPasswordHash {
					t.Errorf("%s: got %+v", col, g)
				}
			}
		}
	}
}

// Passwords inside JSON and serialized values: a POST log, a settings blob.
func TestPasswordPaths(t *testing.T) {
	var rows []string
	for i := 0; i < 5; i++ {
		rows = append(rows, "a:4:{"+phpStr("username")+phpStr("admin")+
			phpStr("password")+phpStr(fmt.Sprintf("Secret%03d", i))+
			phpStr("newpass")+phpStr(fmt.Sprintf("Newpass%02d", i))+
			phpStr("set_password")+phpStr(fmt.Sprintf("Setpass%02d", i))+"}")
	}
	sub := Subject{Table: "admin_login_logs", Column: "admin_post_details", Name: "admin_post_details",
		DataType: "text", Context: Tokens("admin_login_logs"), Sampled: true}
	fs := Analyze(sub, namedProfile(sub.Name, rows...))
	for _, path := range []string{"password", "newpass", "set_password"} {
		if f := find(fs, model.CatSecret, path); f == nil || f.Severity != model.SeverityCritical || f.Mask != "null" {
			t.Errorf("POST log %s: got %+v", path, fs)
		}
	}
	// A settings blob: the service is named by a key above the password.
	blob := `{"smtp_settings":{"host":"smtp.mail.fixture.test","password":"` + hexValue("9f8e7d6c", 40) + `"}}`
	fs = Analyze(setting("wp_options", "swpsmtp_options"), namedProfile("swpsmtp_options", blob))
	if f := find(fs, model.CatSecret, "smtp_settings.password"); f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("settings blob: got %+v", fs)
	}
	// UpdraftPlus: only the option's own name says the password is FTP's.
	updraft := `{"settings":{"s-` + hexValue("9f8e7d6c", 16) + `":{"host":"ftp.fixture.test","pass":"Xy9pQr2mWz"}}}`
	fs = Analyze(setting("wp_options", "updraft_ftp"), namedProfile("updraft_ftp", updraft))
	if f := find(fs, model.CatSecret, "settings.*.pass"); f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("UpdraftPlus FTP password: got %+v", fs)
	}
	// A service named above a path in a user's settings: still a secret.
	prefs := `{"smtp":{"host":"smtp.fixture.test","pass":"Xy9pQr2mWz"}}`
	fs = Analyze(Subject{Table: "users", Column: "settings", Name: "settings", DataType: "text", Context: Tokens("users"),
		Sampled: true}, namedProfile("settings", prefs))
	if f := find(fs, model.CatSecret, "smtp.pass"); f == nil || f.Severity != model.SeverityCritical || f.Mask != "null" {
		t.Errorf("SMTP password in a user's settings: got %+v", fs)
	}
	// PayPal's NVP credentials, as WooCommerce and IP.Nexus keep them.
	paypal := "a:3:{" + phpStr("api_username") + phpStr("seller_api1.shop.fixture.test") +
		phpStr("api_password") + phpStr(strings.ToUpper(fill("qw3rt7yu1op2", 16))) + phpStr("api_signature") +
		phpStr(fill("Ab3dEf6hIj9k", 56)) + "}"
	fs = Analyze(setting("wp_options", "woocommerce_paypal_settings"), namedProfile("woocommerce_paypal_settings", paypal))
	if f := find(fs, model.CatSecret, "api_password"); f == nil || f.Severity != model.SeverityCritical {
		t.Errorf("api_password: got %+v", fs)
	}
	if f := find(fs, model.CatSecret, "api_signature"); f == nil || f.Confidence == model.ConfidenceLow {
		t.Errorf("api_signature: got %+v", fs)
	}
}
