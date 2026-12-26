package config

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
)

func TestScalar(t *testing.T) {
	cases := map[string]string{
		"fake_email":                 "fake_email",
		"wp_users":                   "wp_users",
		"payment/braintree/password": "payment/braintree/password",
		"null":                       `"null"`,
		"Yes":                        `"Yes"`,
		"0123":                       `"0123"`,
		"1e5":                        `"1e5"`,
		"items[].email":              `"items[].email"`,
		"Gift message":               `"Gift message"`,
		`a "quoted" \ value`:         `"a \"quoted\" \\ value"`,
		"line\nbreak":                `"line\nbreak"`,
		"commentable_type = App\\X":  `"commentable_type = App\\X"`,
	}
	for in, want := range cases {
		if got := scalar(in); got != want {
			t.Errorf("scalar(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestWrite(t *testing.T) {
	res := &model.Result{
		Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC),
		Server:    model.ServerInfo{Flavor: "mariadb", Version: "11.8.9-MariaDB"},
		Platforms: []model.Platform{{Name: "wordpress"}},
		Tables: []model.TableSummary{
			{Name: "wp_usermeta", Kind: "key/value", KeyColumn: "meta_key", ValueColumn: "meta_value"},
			{Name: "wp_woocommerce_sessions", Action: "truncate", ActionReason: "carts of live visitors"},
		},
		Findings: []model.Finding{
			{Table: "wp_users", Column: "user_email", Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"},
			{Table: "wp_users", Column: "user_login", Category: model.CatUsername, Severity: model.SeverityMedium, Confidence: model.ConfidenceMedium, Mask: "fake_username"},
			{Table: "wp_users", Column: "user_login", Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"},
			{Table: "wp_users", Column: "notes", Category: model.CatFreeText, Severity: model.SeverityMedium, Confidence: model.ConfidenceLow, Mask: "redact"},
			{Table: "wp_usermeta", Column: "meta_value", MetaKey: "billing_phone", Category: model.CatPhone, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_phone"},
			{Table: "wp_usermeta", Column: "meta_value", MetaKey: "session_tokens", Path: "*.ip", Category: model.CatIPAddress, Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Mask: "fake_ip"},
		},
		Relationships: []model.Relationship{
			{ChildTable: "wp_postmeta", ChildColumns: []string{"post_id"}, ParentTable: "wp_posts", ParentColumns: []string{"ID"},
				Source: "preset:wordpress", Status: model.RelConfirmed, Checked: 10, Found: 10},
			{ChildTable: "orders", ChildColumns: []string{"user_id"}, ParentTable: "users", ParentColumns: []string{"id"},
				Source: "declared", Status: model.RelDeclared},
		},
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"version: 1\n",
		"      user_email: fake_email  # email address, high confidence\n",
		"      user_login: fake_email  # email address, high confidence; also username\n",
		"      # notes: redact",
		"    key_column: meta_key\n    value_column: meta_value\n",
		"      billing_phone: fake_phone",
		"      session_tokens:\n        paths:\n          \"*.ip\": fake_ip",
		"  wp_woocommerce_sessions:\n    action: truncate  # carts of live visitors\n",
		"  - from: wp_postmeta.post_id\n    to: wp_posts.ID\n    status: confirmed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "orders.user_id") {
		t.Error("declared foreign keys belong to the schema, not the config")
	}
}

// TestWriteFoundPasswords: what the scan finds under a module's password
// becomes a live rule.
func TestWriteFoundPasswords(t *testing.T) {
	res := &model.Result{Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)}
	keys := []string{"acme_password", "acme_soap_pass", "acme_passwort", "sms/general/pass", "acme_encryption_key", "acs_pass"}
	for _, key := range keys {
		p := detect.NewProfileNamed(key)
		v := "Xy9pQr2mWz"
		if key == "acme_password" {
			v = "sommerferien" // one word
		}
		p.Add(v)
		res.Findings = append(res.Findings, detect.Analyze(detect.Subject{Table: "core_config_data", Column: "value", MetaKey: key, Name: key,
			Context: detect.Tokens("core_config_data"), Sampled: true, Setting: true}, p)...)
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, key := range keys {
		if want := "\n      " + key + ": \"null\"  # secret, key or token, "; !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
}

// TestWriteSecretColumn: the rule of a JSON column named for its secrets
// stands above those of the fields inside it.
func TestWriteSecretColumn(t *testing.T) {
	p := detect.NewProfileNamed("credentials")
	p.Add(`{"password":"Xy9pQr2mWz","pin":"4815"}`)
	res := &model.Result{Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC),
		Findings: detect.Analyze(detect.Subject{Table: "acme_accounts", Column: "credentials", Name: "credentials", DataType: "json",
			Context: detect.Tokens("acme_accounts"), Sampled: true}, p)}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	want := `
      credentials:
        mask: "null"  # secret, key or token, medium confidence
        paths:
          password: "null"  # secret, key or token, high confidence`
	if !strings.Contains(out, want) {
		t.Errorf("config is missing %s\nin:\n%s", want, out)
	}
}

// fake_number is a strategy of its own, which the starter config writes for
// a number column whose category's fake isn't a number.
func TestWriteFakeNumber(t *testing.T) {
	if !slices.Contains(Strategies, "fake_number") {
		t.Fatalf("no fake_number among %v", Strategies)
	}
	res := &model.Result{Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		Findings: []model.Finding{{Table: "members", Column: "zip", Category: model.CatPostcode, Severity: model.SeverityMedium,
			Confidence: model.ConfidenceMedium, Mask: "fake_number", Note: "stored as a number, which a fake postcode wouldn't fit"}}}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"# Masking strategies: " + strings.Join(Strategies, ", ") + "\n",
		"\n      zip: fake_number  # postcode, medium confidence; stored as a number, which a fake postcode wouldn't fit\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
}

// TestWriteProChooses checks the lines of a short unique column whose rule
// prodmask Pro chooses: written commented out, its row rules too, with a
// comment that ends by saying to leave it so, after every note the scan
// added. Those words are the starter config's: the findings don't carry
// them. Rules the scan rewrote to hash because a fake couldn't fit, or kept
// too few values apart, stay live, with their notes.
func TestWriteProChooses(t *testing.T) {
	const leave = "prodmask Pro chooses the rule here: no rule this short keeps a unique column apart, " +
		"so Pro picks one and the copy keeps it unique; leave this line commented"
	const noFit = "hash, not fake_city, since the column holds 2 characters and fake_city needs 4"
	const tooFew = "hash, not fake_city, since this unique column needs more different values than fake_city makes"
	const noEmail = "hash, not fake_email, since the column holds 1 character and fake_email needs 13"
	const noPostcode = "hash, not fake_postcode, since the column holds 2 characters and fake_postcode needs 3"
	// The note the scan adds last, after the starter's fit pass, to a device
	// ID a relationship joins to another table's key.
	const reference = "a relationship joins this column to devices.id: it's likely a reference; " +
		"if devices.id holds the device IDs themselves, mask both the same way"
	city := func(table, column, mask, note string, pro bool, rows ...model.RowMask) model.Finding {
		return model.Finding{Table: table, Column: column, Category: model.CatCity, Severity: model.SeverityMedium,
			Confidence: model.ConfidenceHigh, Mask: mask, Note: note, ProChooses: pro, RowMasks: rows}
	}
	res := &model.Result{Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
		Findings: []model.Finding{
			city("codes", "code", "hash", noFit, true),
			city("towns", "short_code", "keep", "", true, model.RowMask{Where: "kind = 'b'", Mask: "hash", Note: noPostcode}),
			city("towns", "town_name", "hash", tooFew, false),
			city("rules", "rule_email", "hash", noEmail, false),
			{Table: "pushes", Column: "device", Category: model.CatDeviceID, Severity: model.SeverityLow,
				Confidence: model.ConfidenceLow, Mask: "hash", Note: reference, ProChooses: true},
		}}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"  codes:\n    columns:\n      # code: hash  # city, high confidence; " + noFit + "; " + leave + "\n",
		"      # short_code:\n" +
			"        # mask: keep  # city, high confidence; " + leave + "\n" +
			"        # rows:  # for the rows that match, these replace the mask above\n" +
			"          # - where: \"kind = 'b'\"\n" +
			"          #   mask: hash  # " + noPostcode + "\n",
		"\n      town_name: hash  # city, high confidence; " + tooFew + "\n",
		"\n      rule_email: hash  # city, high confidence; " + noEmail + "\n",
		"  pushes:\n    columns:\n      # device: hash  # device or hardware ID, low confidence; " + reference + "; " + leave + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
}

// TestWriteFormatSecrets: one key in one page, or one webhook in one widget, is
// a finding whose rule would empty that column, setting or path in every row, so
// its line is commented out, with words of its own on a path the scan cut. Any
// other reason for a rule there keeps its live line.
func TestWriteFormatSecrets(t *testing.T) {
	const itself = "prodmask Pro clears the secret itself; leave this line commented\n"
	const leave = "; the scan's paths end at this depth, so a rule would empty everything below it; " + itself
	const others = "; at least one value holds one, and a rule would change every value; " + itself
	const cut, above = "[].elements[].elements[].elements[].elements", "[].elements[].elements[].elements[]"
	at := func(table, path, source string, cat model.Category, sev model.Severity, mask string) model.Finding {
		return model.Finding{Table: table, Column: "layout", Path: path, Category: cat, Severity: sev,
			Confidence: model.ConfidenceHigh, Mask: mask, Source: source}
	}
	res := &model.Result{Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC),
		Findings: []model.Finding{
			at("pages", cut, "value", model.CatSecret, model.SeverityCritical, "null"),
			at("pages", above, "value", model.CatSecret, model.SeverityCritical, "null"),
			at("named", cut, "name+value", model.CatSecret, model.SeverityCritical, "null"),
			at("mails", cut, "value", model.CatEmail, model.SeverityHigh, "fake_email"),
			at("mails", cut, "value", model.CatSecret, model.SeverityCritical, "null"),
			at("alone", cut, "value", model.CatSecret, model.SeverityCritical, "null"),
			// Where page builders keep their pages.
			{Table: "wp_postmeta", Column: "meta_value", MetaKey: "_elementor_data", Path: cut, Category: model.CatSecret,
				Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh, Mask: "null", Source: "value"},
			// A map's key in one page, one in a setting, and one beside addresses.
			at("posts", "", "value", model.CatSecret, model.SeverityCritical, "null"),
			{Table: "wp_options", Column: "option_value", MetaKey: "widget_text", Category: model.CatSecret,
				Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh, Mask: "null", Source: "value"},
			at("logs", "", "value", model.CatEmail, model.SeverityHigh, "fake_email"),
			at("logs", "", "value", model.CatSecret, model.SeverityCritical, "null"),
			at("tokens", "", "name+value", model.CatSecret, model.SeverityCritical, "null"),
			at("payers", "", "value", model.CatPaymentToken, model.SeverityHigh, "null"),
		}}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	secret := model.CatSecret.Label() + ", high confidence"
	for _, want := range []string{
		"  pages:\n    columns:\n      layout:\n        paths:\n" +
			"          # \"" + above + "\": \"null\"  # " + secret + others +
			"          # \"" + cut + "\": \"null\"  # " + secret + leave,
		"  named:\n    columns:\n      layout:\n        paths:\n          \"" + cut + "\": \"null\"  # " + secret + "\n",
		"\n          \"" + cut + "\": fake_email  # email address, high confidence; also " + model.CatSecret.Label() + "\n",
		// prodmask Pro reads a paths: with nothing live under it as no rule.
		"  alone:\n    columns:\n      layout:\n        paths:\n          # \"" + cut + "\": \"null\"  # " + secret + leave,
		"      _elementor_data:\n        paths:\n          # \"" + cut + "\": \"null\"  # " + secret + leave,
		"  posts:\n    columns:\n      # layout: \"null\"  # " + secret + others,
		"      # widget_text: \"null\"  # " + secret + others,
		"  logs:\n    columns:\n      layout: fake_email  # email address, high confidence; also " + model.CatSecret.Label() + "\n",
		"  tokens:\n    columns:\n      layout: \"null\"  # " + secret + "\n",
		"  payers:\n    columns:\n      layout: \"null\"  # " + model.CatPaymentToken.Label() + ", high confidence\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
	if n, m := strings.Count(out, leave), strings.Count(out, others); n != 3 || m != 3 {
		t.Errorf("%d and %d lines tell the reader to leave them, not 3 and 3:\n%s", n, m, out)
	}
}

func TestWriteRowMasks(t *testing.T) {
	orders := model.RowMask{Where: "post_type IN ('shop_order', 'shop_order_refund')", Mask: "null", Note: "order keys"}
	res := &model.Result{
		Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC),
		Findings: []model.Finding{
			{Table: "wp_posts", Column: "post_password", Category: model.CatSecret, Severity: model.SeverityMedium,
				Confidence: model.ConfidenceHigh, Mask: "keep", RowMasks: []model.RowMask{orders}, Note: "post passwords"},
			// A more severe finding decides the column's mask; the row masks stay.
			{Table: "wp_posts", Column: "post_password", Category: model.CatEmail, Severity: model.SeverityHigh,
				Confidence: model.ConfidenceHigh, Mask: "fake_email", RowMasks: []model.RowMask{orders}},
			{Table: "wp_posts", Column: "post_excerpt", Category: model.CatFreeText, Severity: model.SeverityMedium,
				Confidence: model.ConfidenceLow, Mask: "redact", RowMasks: []model.RowMask{{Where: "post_type = 'shop_order'", Mask: "empty"}}},
			{Table: "wp_posts", Column: "post_title", Category: model.CatPersonName, Severity: model.SeverityMedium,
				Confidence: model.ConfidenceHigh, Mask: "fake_name", RowMasks: []model.RowMask{
					{Where: "post_type = 'b'", Mask: "null"}, {Where: "post_type = 'a'", Mask: "redact"}, {Where: "post_type = 'a'", Mask: "empty"}}},
		},
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"      post_password:\n" +
			"        mask: fake_email  # email address, high confidence; also secret, key or token\n" +
			"        rows:  # for the rows that match, these replace the mask above\n" +
			"          - where: \"post_type IN ('shop_order', 'shop_order_refund')\"\n" +
			"            mask: \"null\"  # order keys\n",
		// Weak matches stay commented out, with their row masks.
		"      # post_excerpt:\n" +
			"        # mask: redact  # free text with personal data, low confidence\n" +
			"        # rows:  # for the rows that match, these replace the mask above\n" +
			"          # - where: \"post_type = 'shop_order'\"\n" +
			"          #   mask: empty\n",
		// In a fixed order.
		"          - where: \"post_type = 'a'\"\n            mask: empty\n" +
			"          - where: \"post_type = 'a'\"\n            mask: redact\n" +
			"          - where: \"post_type = 'b'\"\n            mask: \"null\"\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "- where:"); n != 5 {
		t.Errorf("want each row mask once, got %d:\n%s", n, out)
	}
}

func TestWriteKeyPatterns(t *testing.T) {
	res := &model.Result{
		Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC),
		Tables: []model.TableSummary{
			{Name: "wp_options", Kind: "key/value", KeyColumn: "option_name", ValueColumn: "option_value"},
			{Name: "wp_usermeta", Kind: "key/value", KeyColumn: "meta_key", ValueColumn: "meta_value"},
		},
		Findings: []model.Finding{
			{Table: "wp_options", Column: "option_value", MetaKey: "um_cache_userdata_*", Keys: 541, Category: model.CatPasswordHash,
				Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "delete", Note: "a cache"},
			// A cache whose names also hold data gets no name: rule.
			{Table: "wp_options", Column: "option_name", MetaKey: "seen_*", KeyName: true, Keys: 3, Category: model.CatEmail,
				Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"},
			{Table: "wp_options", Column: "option_value", MetaKey: "seen_*", Keys: 3, Category: model.CatEmail,
				Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "delete"},
			{Table: "wp_usermeta", Column: "meta_key", MetaKey: "um_email_as_username_*", KeyName: true, Keys: 31,
				Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"},
			{Table: "wp_usermeta", Column: "meta_value", MetaKey: "um_email_as_username_*", Keys: 20, KeysPartial: true,
				Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"},
		},
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"# In keys and in path segments alike, * stands for one or more characters that vary",
		"plain-named keys beside them keep their own rules. Stored keys never contain *.",
		"      \"um_cache_userdata_*\": delete  # password hash, high confidence; 541 keys; a cache\n",
		"      \"seen_*\": delete  # email address, high confidence; 3 keys\n",
		"      \"um_email_as_username_*\":\n" +
			"        name: fake_email  # email address in the key name, high confidence; 31 keys\n" +
			"        mask: fake_email  # email address, high confidence; at least 20 keys\n",
		"    key_column: meta_key\n    value_column: meta_value\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "key_column: option_value") || strings.Contains(out, "value_column: meta_key") {
		t.Errorf("a key-name finding was taken for the value column:\n%s", out)
	}
}

// TestWriteAlike: between two findings that are alike, the category decides the
// mask, not the order they come in.
func TestWriteAlike(t *testing.T) {
	name := model.Finding{Table: "users", Column: "who", Category: model.CatPersonName, Severity: model.SeverityMedium,
		Confidence: model.ConfidenceMedium, Mask: "fake_name"}
	login := name
	login.Category, login.Mask = model.CatUsername, "fake_username"
	for _, found := range [][]model.Finding{{name, login}, {login, name}} {
		var b bytes.Buffer
		if err := Write(&b, &model.Result{Findings: found}); err != nil {
			t.Fatal(err)
		}
		if want := "      who: fake_name  # person name, medium confidence; also username\n"; !strings.Contains(b.String(), want) {
			t.Errorf("no line %q in\n%s", want, b.String())
		}
	}
	// The surer of two equally severe ones is written, whatever its category.
	login.Confidence = model.ConfidenceHigh
	for _, found := range [][]model.Finding{{name, login}, {login, name}} {
		var b bytes.Buffer
		if err := Write(&b, &model.Result{Findings: found}); err != nil {
			t.Fatal(err)
		}
		if want := "      who: fake_username  # username, high confidence; also person name\n"; !strings.Contains(b.String(), want) {
			t.Errorf("no line %q in\n%s", want, b.String())
		}
	}
}

func TestWriteWhereAndMixedColumns(t *testing.T) {
	res := &model.Result{
		Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC),
		Findings: []model.Finding{
			// Privacy requests among posts: rows only, never the column's mask.
			{Table: "wp_posts", Column: "post_title", Where: "post_type = 'user_request'", Category: model.CatEmail,
				Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email", Note: "privacy requests"},
			// A login column where a sixth of the values are addresses.
			{Table: "wp_users", Column: "user_login", Category: model.CatUsername, Severity: model.SeverityMedium,
				Confidence: model.ConfidenceMedium, Mask: "fake_username"},
			{Table: "wp_users", Column: "user_login", Category: model.CatEmail, Severity: model.SeverityHigh,
				Confidence: model.ConfidenceMedium, Mask: "fake_username", Note: "48 of 300 values are email addresses; keep them email-shaped when masking"},
		},
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	checkTables(t, out)
	for _, want := range []string{
		"      post_title:\n        rows:  # for the rows that match; the other rows keep their values\n" +
			"          - where: \"post_type = 'user_request'\"\n            mask: fake_email  # email address, high confidence; privacy requests\n",
		"      user_login: fake_username  # email address, medium confidence; also username; 48 of 300 values are email addresses",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "post_title: fake_email") || strings.Contains(out, "\n        mask: fake_email") {
		t.Errorf("a row finding set the column mask:\n%s", out)
	}
}

// checkTables checks the shape of a config's tables: section, as a YAML
// parser would read it: every line sits inside the section, every live
// table has a live line under it, and the section holds either live tables
// or {}.
func checkTables(t *testing.T, yml string) {
	t.Helper()
	_, section, ok := strings.Cut(yml, "\ntables:\n")
	if !ok {
		t.Fatalf("no tables: section in\n%s", yml)
	}
	section, _, _ = strings.Cut(section, "\n\n")
	lines := strings.Split(section, "\n")
	live, empty := 0, false
	for i, l := range lines {
		switch {
		case l == "":
			continue
		case !strings.HasPrefix(l, "  "):
			t.Errorf("line %q is outside the tables: section in YAML:\n%s", l, section)
			continue
		case strings.HasPrefix(l, "  {}"):
			empty = true
			continue
		case strings.HasPrefix(l, "   ") || strings.HasPrefix(l, "  #"):
			continue
		}
		// A live table name: the next live line must sit under it.
		live++
		next := ""
		for _, m := range lines[i+1:] {
			if !strings.HasPrefix(strings.TrimSpace(m), "#") {
				next = m
				break
			}
		}
		if !strings.HasPrefix(next, "    ") {
			t.Errorf("table %q is empty in YAML:\n%s", l, section)
		}
	}
	if (live == 0) != empty {
		t.Errorf("tables: holds %d live tables and {} %v in YAML:\n%s", live, empty, section)
	}
}

func TestWriteSuggestionsAndHiddenKeys(t *testing.T) {
	cache := model.TableSummary{Name: "content_cache_posts", PossibleAction: "truncate",
		PossibleActionReason: "looks like a cache: applications rebuild their caches"}
	write := func(res *model.Result) string {
		t.Helper()
		var b bytes.Buffer
		if err := Write(&b, res); err != nil {
			t.Fatal(err)
		}
		checkTables(t, b.String())
		return b.String()
	}
	// A cache that is all the config has: commented out, and tables: {}.
	yml := write(&model.Result{Database: "forum", Tables: []model.TableSummary{cache}})
	if !strings.Contains(yml, "\ntables:\n  {}  # delete this line when you uncomment a table\n"+
		"  # content_cache_posts:\n  #   action: truncate  # looks like a cache") {
		t.Errorf("cache-only config:\n%s", yml)
	}
	if !strings.Contains(yml, "# Lines starting with \"# \" are weak matches or suggestions") {
		t.Errorf("header:\n%s", yml)
	}
	// A cache with columns keeps its name and comments its suggestion.
	yml = write(&model.Result{Database: "forum", Tables: []model.TableSummary{cache}, Findings: []model.Finding{
		{Table: "content_cache_posts", Column: "cache_content", Category: model.CatFreeText, Severity: model.SeverityMedium,
			Confidence: model.ConfidenceMedium, Mask: "redact"}}})
	if !strings.Contains(yml, "\n  content_cache_posts:\n    # action: truncate  # looks like a cache") ||
		!strings.Contains(yml, "      cache_content: redact") {
		t.Errorf("cache with columns:\n%s", yml)
	}
	// Hidden keys: categories, a count and the columns, never a key.
	entries := model.TableSummary{Name: "form_entries", Kind: "key/value", KeyColumn: "field_key", ValueColumn: "field_value",
		HiddenKeys: 2}
	hidden := []model.Finding{
		{Table: "form_entries", Column: "field_value", MetaKey: "(key hidden)", Category: model.CatPhone,
			Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_phone"},
		{Table: "form_entries", Column: "field_value", MetaKey: "(key hidden)", Category: model.CatEmail,
			Severity: model.SeverityHigh, Confidence: model.ConfidenceMedium, Mask: "fake_email"},
	}
	yml = write(&model.Result{Database: "site", Tables: []model.TableSummary{entries}, Findings: hidden})
	want := "  # form_entries:\n  #   # 2 keys not shown hold: email address, phone number; the scan writes no rules for " +
		"keys it can't show, so prodmask Pro gives their values its defaults: replaced in customer rows, kept in published " +
		"content and settings except for the customer details it finds (key column field_key, value column field_value)\n"
	if !strings.Contains(yml, want) || strings.Contains(yml, "(key hidden)") {
		t.Errorf("hidden keys only:\n%s", yml)
	}
	// Beside shown keys, the note sits inside the live table.
	yml = write(&model.Result{Database: "site", Tables: []model.TableSummary{entries}, Findings: append(hidden,
		model.Finding{Table: "form_entries", Column: "field_value", MetaKey: "Phone number", Category: model.CatPhone,
			Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_phone"})})
	if !strings.Contains(yml, "\n  form_entries:\n    # 2 keys not shown hold:") || !strings.Contains(yml, "\"Phone number\": fake_phone") {
		t.Errorf("hidden keys beside shown ones:\n%s", yml)
	}
	// A column name with a line break stays inside the comment.
	odd := entries
	odd.KeyColumn = "field\nkey"
	yml = write(&model.Result{Database: "site", Tables: []model.TableSummary{odd}, Findings: hidden})
	if !strings.Contains(yml, "(key column field key, value column field_value)\n") {
		t.Errorf("odd column name:\n%s", yml)
	}
}

// TestStarterConfigHiddenNote checks that paths under keys that read as
// records about people get a note, never a rule: a rule would name them.
func TestStarterConfigHiddenNote(t *testing.T) {
	write := func(fs ...model.Finding) string {
		t.Helper()
		var b bytes.Buffer
		if err := Write(&b, &model.Result{Database: "shop", Findings: fs}); err != nil {
			t.Fatal(err)
		}
		yml := b.String()
		checkTables(t, yml)
		if strings.Contains(yml, "(key hidden)") {
			t.Errorf("the config names a hidden key's form:\n%s", yml)
		}
		return yml
	}
	at := func(table, column, key, path string, c model.Category) model.Finding {
		return model.Finding{Table: table, Column: column, MetaKey: key, Path: path, Category: c,
			Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Mask: "fake_email"}
	}
	note := func(n int, cats string) string {
		if n == 1 {
			return "1 path under keys that read as records about people holds: " + cats + "; the scan writes no rule for it, " +
				"since a rule would name the keys, so prodmask Pro gives its values its defaults: replaced in customer rows, " +
				"kept in published content and settings except for the customer details it finds"
		}
		return fmt.Sprint(n) + " paths under keys that read as records about people hold: " + cats + "; the scan writes " +
			"no rules for them, since a rule would name the keys, so prodmask Pro gives their values its defaults: " +
			"replaced in customer rows, kept in published content and settings except for the customer details it finds"
	}

	// Only hidden paths: the key gets the note on a comment line, and no rule,
	// beside a key the table keeps live.
	yml := write(at("wp_options", "option_value", "login_map", "(key hidden).email", model.CatEmail),
		at("wp_options", "option_value", "login_map", "(key hidden).phone", model.CatPhone),
		at("wp_options", "option_value", "admin_email", "", model.CatEmail))
	if !strings.Contains(yml, "\n  wp_options:\n") || !strings.Contains(yml, "\n      admin_email: fake_email") ||
		!strings.Contains(yml, "\n      # login_map:  # "+note(2, "email address, phone number")+"\n") ||
		strings.Contains(yml, "\n      login_map:") {
		t.Errorf("only hidden paths:\n%s", yml)
	}

	// Both: rules for the shown paths, then the note. Two kinds of data at
	// one hidden path count as one path.
	both := at("accounts", "settings", "", "logins.(key hidden).contact", model.CatEmail)
	other := both
	other.Category, other.Confidence = model.CatPhone, model.ConfidenceMedium
	yml = write(at("accounts", "settings", "", "smtp.password", model.CatSecret), both, other)
	if !strings.Contains(yml, "\n      settings:\n        paths:\n          smtp.password: fake_email  # ") ||
		!strings.Contains(yml, "\n        # "+note(1, "email address, phone number")+"\n") {
		t.Errorf("shown and hidden paths:\n%s", yml)
	}

	// Only notes: the table is a comment, and the config holds no live one.
	yml = write(at("form_cache", "payload", "", "(key hidden)[].email", model.CatEmail),
		at("form_cache", "payload", "", "(key hidden).city", model.CatCity))
	if !strings.Contains(yml, "\ntables:\n  {}  # delete this line when you uncomment a table\n  # form_cache:\n"+
		"  #   # payload:  # "+note(2, "city, email address")+"\n") {
		t.Errorf("only notes:\n%s", yml)
	}
}

// TestWriteTypeValues checks that a relationship's where line shows a
// polymorphic type value only when it reads as a class name: a URL that ends
// in a table's name is written as (type hidden), with a comment that says so.
func TestWriteTypeValues(t *testing.T) {
	canary := "Qz8" + "typeCanary"
	link := func(parent, typ string) model.Relationship {
		return model.Relationship{ChildTable: "comments", ChildColumns: []string{"commentable_id"}, ParentTable: parent,
			ParentColumns: []string{"id"}, Source: "polymorphic", Status: model.RelConfirmed, Checked: 3, Found: 3,
			TypeColumn: "commentable_type", TypeValue: typ}
	}
	res := &model.Result{
		Version: "test", Database: "shop", GeneratedAt: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC),
		Relationships: []model.Relationship{link("posts", `App\Models\Post`), link("users", "https://"+canary+".example/users")},
	}
	var b bytes.Buffer
	if err := Write(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, canary) {
		t.Errorf("the config shows the stored type value:\n%s", out)
	}
	// scalar quotes a value with spaces and doubles its backslashes.
	for _, want := range []string{
		"where: \"commentable_type = App\\\\Models\\\\Post\"\n",
		"where: \"commentable_type = (type hidden)\"  # the stored value isn't shown, as it doesn't read as a class name\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config is missing %q:\n%s", want, out)
		}
	}
}
