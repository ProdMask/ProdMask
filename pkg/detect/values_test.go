package detect

import (
	"strings"
	"testing"
)

// The secret-looking strings below are built at run time so that no
// complete token appears in the repository.

func TestIsEmail(t *testing.T) {
	// A name such as the last one, a file's, has always read as one.
	for _, s := range []string{"jane.doe@mail.fixture.gr", "a+b@sub.domain.co.uk", "o'brien@shop.ie", "jane@mail.fixture.gr.sql"} {
		if !IsEmail(s) {
			t.Errorf("IsEmail(%q) = false", s)
		}
	}
	for _, s := range []string{"logo@2x.png", "not an email", "jane@localhost", "@example.com", "a@b"} {
		if IsEmail(s) {
			t.Errorf("IsEmail(%q) = true", s)
		}
	}
	if !reservedEmail("user1@example.com") || !reservedEmail("x@shop.test") || reservedEmail("x@fixture.gr") {
		t.Error("reservedEmail misjudged a domain")
	}
	for s, want := range map[string]bool{
		"please write to jane.doe@mail.fixture.gr today": true,
		"_jane.doe@mail.fixture.gr_":                     true,
		"jane.doe@mail.fixture.gr.pdf":                   true,
		"see logo@2x.png":                                false,
		"see vue@3.4.0.min.js":                           false,
		"logo@2x.png for jane@mail.fixture.gr":           true,
		"see htmx@latest.min.js":                         false,
		"backup@db.server.tar.gz":                        false,
		"react@latest.umd.js or app@next.esm.js":         false,
		"app@next.dist.css, dump@prod.db.sql.gz":         false,
	} {
		if containsEmail(s) != want {
			t.Errorf("containsEmail(%q) = %v", s, !want)
		}
	}
}

func TestPhoneShape(t *testing.T) {
	cases := []struct {
		in         string
		ok, strict bool
	}{
		{"+30 210 555 0123", true, true},
		{"(555) 010-1234", true, true},
		{"555-010-1234", true, true},
		{"+12025550123", true, true},
		{"5550101234", true, false},
		{"2024-01-15", false, false},
		{"1.234.567", false, false},
		{"192.168.100.200", false, false},
		{"+2024-01-15", false, false},
		{"+15.01.2024", false, false},
		{"+192.168.100.200", false, false},
		{"+33 6 12 34 56 78", true, true},
		{"12", false, false},
		{"call me", false, false},
	}
	for _, c := range cases {
		ok, strict := phoneShape(c.in)
		if ok != c.ok || strict != c.strict {
			t.Errorf("phoneShape(%q) = %v, %v; want %v, %v", c.in, ok, strict, c.ok, c.strict)
		}
	}
	for s, want := range map[string]bool{
		"Call +30 210 555 0123 after 5pm":      true,
		"Order 1234 shipped on 2024-01-15":     false,
		"Call +33 6 12 34 56 78 after 5pm":     true,
		"Call +14155550123 2024-01-02 at 5pm":  true,
		"From +30 210 555 0123 2024-01-02 5pm": true,
		"Born in 1950, died +15.1.2024 there":  false,
		"Added 2024-01-15 by +2024-01-15 here": false,
		"Blocked +10.1.20.30 at the firewall":  false,
		"ISBN +9783161484100 12345 is a book":  false,
		"Code +1234567 went out to the phone":  true,
		"Book +978-3-16-148410-0 is in print":  false,
		"Book +9783161484100 is in print now":  false,
		"Float 15059547p+71 3.55584e+28 here":  false,
	} {
		if containsPhone(s) != want {
			t.Errorf("containsPhone(%q) = %v", s, !want)
		}
	}
}

func TestIP(t *testing.T) {
	for _, s := range []string{"192.0.2.10", "2001:db8::1", "203.0.113.5, 10.0.0.1"} {
		if !isIP(s) {
			t.Errorf("isIP(%q) = false", s)
		}
	}
	for _, s := range []string{"1.2.3", "::", "01.2.3.4", "hello", "10.0.0.1, nope"} {
		if isIP(s) {
			t.Errorf("isIP(%q) = true", s)
		}
	}
	if !containsIP("blocked login from 198.51.100.7 at 10:00") {
		t.Error("containsIP missed an address")
	}
}

func TestIBAN(t *testing.T) {
	for _, s := range []string{"GB82 WEST 1234 5698 7654 32", "DE89370400440532013000"} {
		if !isIBAN(s) {
			t.Errorf("isIBAN(%q) = false", s)
		}
	}
	for _, s := range []string{"GB82 WEST 1234 5698 7654 33", "HELLO WORLD 123456", "1234567890123456"} {
		if isIBAN(s) {
			t.Errorf("isIBAN(%q) = true", s)
		}
	}
}

// luhnNumber completes a card number prefix with a valid check digit.
func luhnNumber(prefix string) string {
	for d := byte('0'); d <= '9'; d++ {
		s := prefix + string(d)
		if luhn([]byte(s)) {
			return s
		}
	}
	panic("unreachable")
}

func TestCardNumber(t *testing.T) {
	if ok, test := cardNumber("4242 4242 4242 4242"); !ok || !test {
		t.Errorf("Stripe test card: ok=%v test=%v", ok, test)
	}
	real := luhnNumber("491761234567890")
	if ok, test := cardNumber(real); !ok || test {
		t.Errorf("generated Visa number: ok=%v test=%v", ok, test)
	}
	for _, s := range []string{"4242 4242 4242 4241", "1234567812345670", "0000000000000000", "4242-4242"} {
		if ok, _ := cardNumber(s); ok {
			t.Errorf("cardNumber(%q) = true", s)
		}
	}
	if !containsCard("my card is " + real + " exp 12/29") {
		t.Error("containsCard missed a number in text")
	}
}

func TestPasswordHash(t *testing.T) {
	salt := strings.Repeat("aB3./", 11)[:53]
	cases := map[string]string{
		"$2y$10$" + salt:                   "bcrypt",
		"$wp$2y$10$" + salt:                "WordPress bcrypt",
		"$P$B" + strings.Repeat("x7Y", 10): "phpass",
		strings.Repeat("ab", 32) + ":" + strings.Repeat("Z", 32) + ":3_32_2_67108864": "Magento",
	}
	for in, want := range cases {
		if got := passwordHash(in); got != want {
			t.Errorf("passwordHash(%q) = %q, want %q", in, got, want)
		}
	}
	if passwordHash("correct horse battery staple and more") != "" {
		t.Error("prose taken for a hash")
	}
}

func TestEmailList(t *testing.T) {
	for _, s := range []string{"staff@mail.fixture.gr, owner@mail.fixture.gr", "a@mail.fixture.gr;b@mail.fixture.gr", "a@mail.fixture.gr b@mail.fixture.gr",
		"a@mail.fixture.gr\x0ab@mail.fixture.gr"} {
		if len(emailList(s)) != 2 {
			t.Errorf("emailList(%q) = %v", s, emailList(s))
		}
	}
	for _, s := range []string{"staff@mail.fixture.gr", "staff@mail.fixture.gr, not an address", "[_site_admin_email]"} {
		if emailList(s) != nil {
			t.Errorf("emailList(%q) = %v, want nil", s, emailList(s))
		}
	}
}

func TestLocalIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "0.0.0.0", "127.0.0.1, ::1"} {
		if !localIP(s) {
			t.Errorf("localIP(%q) = false", s)
		}
	}
	for _, s := range []string{"192.0.2.10", "127.0.0.1, 192.0.2.10", "2001:db8::1"} {
		if localIP(s) {
			t.Errorf("localIP(%q) = true", s)
		}
	}
}
