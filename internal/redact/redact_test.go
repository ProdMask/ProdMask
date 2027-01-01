package redact

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/fixture"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/scan"
)

// table builds a base table from "name type" pairs.
func table(name string, cols ...string) *model.Table {
	t := &model.Table{Name: name, Type: "BASE TABLE"}
	for i, c := range cols {
		n, typ, _ := strings.Cut(c, " ")
		t.Columns = append(t.Columns, &model.Column{Name: n, Position: i + 1, DataType: typ, ColumnType: typ})
	}
	return t
}

// harness is a Redactor over tables judged by the scan's own name rules
// (JudgeTable with no samples, so no database), plus findings a test adds
// as if the scan had sampled them.
type harness struct {
	r     *Redactor
	calls map[string]int
}

func newHarness(copy bool, extra []model.Finding, tables ...*model.Table) *harness {
	h := &harness{calls: map[string]int{}}
	schema := &model.Schema{Database: "shop", Tables: tables}
	src := Source{Schema: schema, Judge: func(ctx context.Context, t *model.Table) scan.TableVerdict {
		h.calls[t.Name]++
		v := scan.JudgeTable(ctx, nil, nil, t, scan.Options{})
		for _, f := range extra {
			if f.Table == t.Name {
				v.Findings = append(v.Findings, f)
			}
		}
		return v
	}}
	h.r = New(src, copy, make([]byte, 32))
	return h
}

func text(s string) Value { return Value{Bytes: []byte(s)} }

// run shows a result whose columns are "name TYPE" pairs.
func (h *harness) run(statement string, cols []string, rows ...[]Value) Shown {
	var cs []Column
	for _, c := range cols {
		n, typ, _ := strings.Cut(c, " ")
		cs = append(cs, Column{Name: n, Type: typ})
	}
	return h.r.Result(context.Background(), statement, cs, rows)
}

var tokenShape = regexp.MustCompile(`^\[([a-z_]+) [0-9a-f]{12}\]$`)

// kindOf is a shown value's token kind, or "" when it isn't one token.
func kindOf(v any) string {
	s, _ := v.(string)
	if m := tokenShape.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func hasNote(out Shown, want string) bool {
	for _, n := range out.Notes {
		if strings.Contains(n, want) {
			return true
		}
	}
	return false
}

var customers = func() *model.Table {
	return table("customers", "id int", "first_name varchar", "last_name varchar", "street_address varchar",
		"birth_date date", "city varchar", "status varchar")
}

// TestByName replaces columns whose names say what they hold, in kinds no
// span finder sees, and says so.
func TestByName(t *testing.T) {
	h := newHarness(false, nil, customers())
	out := h.run("SELECT c.first_name, c.street_address, c.birth_date, c.status FROM customers c",
		[]string{"c.first_name VARCHAR", "c.street_address VARCHAR", "c.birth_date DATE", "c.status VARCHAR"},
		[]Value{text("Ada"), text("12 Ermou"), text("1990-01-02"), text("active")})
	row := out.Rows[0]
	if kindOf(row[0]) != "person_name" || kindOf(row[1]) == "" || kindOf(row[2]) == "" || row[3] != "active" {
		t.Errorf("row: %v", row)
	}
	if !hasNote(out, "first_name: 1 value replaced (person_name, by name)") {
		t.Errorf("notes: %v", out.Notes)
	}
}

// TestTableVerdict replaces a one-row result's column by its table's verdict,
// made from values the scan sampled, in kinds no span finder sees.
func TestTableVerdict(t *testing.T) {
	h := newHarness(false, []model.Finding{
		{Table: "visits", Column: "ua", Category: model.CatUserAgent, Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Matched: 30},
		{Table: "visits", Column: "ref", Category: model.CatPaymentToken, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 12},
	}, table("visits", "id int", "ua varchar", "ref varchar"))
	out := h.run("SELECT v.ua, v.ref FROM visits v", []string{"v.ua VARCHAR", "v.ref VARCHAR"},
		[]Value{text("Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"), text("pi_3Qx7Lm2eZvKYlo2C")})
	if kindOf(out.Rows[0][0]) != "user_agent" || kindOf(out.Rows[0][1]) != "payment_token" {
		t.Errorf("row: %v", out.Rows[0])
	}
	if !hasNote(out, "ua: 1 value replaced (user_agent, by its values)") {
		t.Errorf("notes: %v", out.Notes)
	}
}

func TestRenamed(t *testing.T) {
	usermeta := table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext")
	h := newHarness(false, nil, customers(), usermeta)
	cases := []struct {
		stmt, col string
		value     string
		want      string // a token's kind, or withheld
	}{
		{"SELECT c.first_name AS label FROM customers c", "c.label VARCHAR", "Ada", "token"},
		{"SELECT c.city AS town FROM customers c", "c.town VARCHAR", "Athens", "token"},
		// A string against a number: a rename, not id's verdict, so it
		// takes the table's worst string verdict.
		{"SELECT c.last_name AS id FROM customers c", "c.id VARCHAR", "Lovelace", "token"},
		{"SELECT m.meta_value AS v FROM wp_usermeta m", "m.v LONGTEXT", "Ada", "withheld"},
	}
	for _, c := range cases {
		out := h.run(c.stmt, []string{c.col}, []Value{text(c.value)})
		got := out.Rows[0][0]
		switch {
		case c.want == "token" && kindOf(got) == "":
			t.Errorf("%s: %v", c.stmt, got)
		case c.want == "withheld" && got != Withheld:
			t.Errorf("%s: %v", c.stmt, got)
		}
		if c.want == "token" && !hasNote(out, "renamed: judged as its table's columns of this type") {
			t.Errorf("%s: notes %v", c.stmt, out.Notes)
		}
	}
	out := h.run("SELECT m.meta_key AS k, m.meta_value AS v FROM wp_usermeta m", []string{"m.k VARCHAR", "m.v LONGTEXT"},
		[]Value{text("billing_first_name"), text("Ada")})
	if out.Rows[0][0] != Withheld || out.Rows[0][1] != Withheld {
		t.Errorf("meta_key AS k, meta_value AS v: %v", out.Rows[0])
	}
}

// A table's number key is judged by its name, and so is the key renamed.
func TestNumberKey(t *testing.T) {
	subscribers := table("subscribers", "msisdn bigint", "visits int")
	subscribers.PrimaryKey = []string{"msisdn"}
	h := newHarness(false, nil, subscribers)
	for stmt, col := range map[string]string{
		"SELECT s.msisdn FROM subscribers s":      "s.msisdn BIGINT",
		"SELECT s.msisdn AS m FROM subscribers s": "s.m BIGINT",
	} {
		if got := h.run(stmt, []string{col}, []Value{text("306900000001")}).Rows[0][0]; kindOf(got) != "phone" {
			t.Errorf("%s: %v", stmt, got)
		}
	}
}

// A count under a phone's or an ID's name shows, and a column of that name
// stays replaced, whatever reads it.
func TestCounts(t *testing.T) {
	h := newHarness(false, nil, table("orders", "id int", "channel varchar"), table("calls", "id int", "phone int", "ssn bigint"))
	for _, c := range []struct{ stmt, col, value, want string }{
		{"SELECT COUNT(*) AS phone FROM orders o WHERE o.channel = 'phone'", "phone BIGINT", "42", ""},
		{"SELECT COUNT(o.id) AS ssn FROM orders o", "ssn BIGINT", "42", ""},
		{"SELECT c.phone FROM calls c", "c.phone INT", "2105550123", "phone"},
		{"SELECT x.phone FROM (SELECT c.phone FROM calls c) x", "x.phone INT", "2105550123", "phone"},
		{"SELECT MAX(c.ssn) AS ssn FROM calls c", "ssn BIGINT", "123456789", "national_id"},
	} {
		if got := h.run(c.stmt, []string{c.col}, []Value{text(c.value)}).Rows[0][0]; kindOf(got) != c.want || c.want == "" && got != c.value {
			t.Errorf("%s: %v", c.stmt, got)
		}
	}
}

func TestAttribution(t *testing.T) {
	orders := table("orders", "id int", "customer_id int", "status varchar")
	h := newHarness(false, nil, customers(), orders)
	cases := []struct{ stmt, col string }{
		// c is defined twice: the column can't be placed, so it's computed,
		// and customers.first_name is a candidate.
		{"SELECT c.first_name FROM customers c WHERE c.id IN (SELECT c.customer_id FROM orders c)", "c.first_name VARCHAR"},
		// A joined label matching no collected alias.
		{"SELECT first_name FROM customers", "x.first_name VARCHAR"},
		// A computed column over a table with flagged columns.
		{"SELECT CONCAT(first_name, '') AS first_name FROM customers", "first_name VARCHAR"},
	}
	for _, c := range cases {
		h.calls = map[string]int{}
		out := h.run(c.stmt, []string{c.col}, []Value{text("Ada")})
		if kindOf(out.Rows[0][0]) != "person_name" || !hasNote(out, "computed: judged by its name and values") {
			t.Errorf("%s: %v, notes %v", c.stmt, out.Rows[0], out.Notes)
		}
		if h.calls["customers"] != 1 {
			t.Errorf("%s: customers judged %d times, want once", c.stmt, h.calls["customers"])
		}
	}
}

// TestTableNamedTwice: a renamed column of a table that the statement names
// more than once takes the verdict of the column it was, and a harmless one
// keeps showing.
func TestTableNamedTwice(t *testing.T) {
	flagged := func(table, column string, c model.Category) model.Finding {
		return model.Finding{Table: table, Column: column, Category: c, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh}
	}
	h := newHarness(false, []model.Finding{
		flagged("customers", "surname", model.CatPersonName), flagged("customers", "mobile", model.CatPhone),
		flagged("address", "address", model.CatAddress),
	},
		table("customers", "id int", "surname varchar", "mobile varchar", "plan varchar"),
		table("orders", "id int", "customer_id int", "title varchar"),
		table("address", "id int", "address varchar", "district varchar"))
	const newest = " FROM customers WHERE id <= (SELECT MAX(id) FROM customers)"
	for _, c := range []struct{ kind, col, stmt string }{
		{"person_name", "customers.item", "SELECT surname AS item" + newest},
		{"person_name", "customers.item", "SELECT surname AS item FROM customers WHERE id <= (SELECT MAX(c.id) FROM customers c)"},
		{"person_name", "customers.surname", "SELECT surname FROM customers WHERE id <= (SELECT MAX(c.id) FROM customers c)"},
		{"phone", "customers.contact", "SELECT mobile AS contact FROM customers WHERE id <= (SELECT MAX(c.id) FROM customers c)"},
		{"person_name", "a.item", "SELECT a.surname AS item FROM customers a WHERE a.id <= (SELECT MAX(c.id) FROM customers c)"},
		{"person_name", "a.item", "SELECT a.surname AS item FROM customers a WHERE a.id <= (SELECT MAX(a.id) FROM customers a)"},
		{"person_name", "customers.item", "SELECT customers.surname AS item, (SELECT COUNT(*) FROM customers c WHERE c.plan = customers.plan) AS n FROM customers"},
		{"person_name", "customers.item", "SELECT customers.surname AS item, b.plan FROM customers JOIN customers b ON b.id = customers.id + 1"},
		{"person_name", "customers.item", "SELECT surname AS item FROM customers WHERE EXISTS (SELECT 1 FROM customers x WHERE x.plan = customers.plan AND x.id <> 0)"},
		{"person_name", "customers.item", "SELECT surname AS item FROM customers WHERE id IN (SELECT id FROM customers WHERE plan = 'pro')"},
		{"person_name", "customers.item", "SELECT surname AS item FROM Customers WHERE id IN (SELECT id FROM customers)"},
		{"person_name", "customers.item", "SELECT surname AS item FROM shop.customers WHERE id IN (SELECT id FROM customers)"},
		// Every way to write the new name, and one that another column has.
		{"person_name", "customers.item", "SELECT surname item" + newest},
		{"person_name", "customers.ITEM", "SELECT surname AS 'ITEM'" + newest},
		{"person_name", "customers.item", `SELECT DISTINCT (customers.surname) "item"` + newest},
		{"person_name", "customers.a.b", "SELECT surname AS 'a.b'" + newest},
		{"person_name", "customers.plan", "SELECT surname AS plan" + newest},
		// A label that the statement doesn't give: any column may be meant.
		{"person_name", "customers.other", "SELECT surname AS item" + newest},
		// A column that is called as its table is.
		{"address", "address.home", "SELECT address AS home FROM address"},
		// Two names for one label: either may be meant.
		{"person_name", "customers.item", "SELECT plan AS item FROM customers WHERE id IN (SELECT x.id FROM (SELECT id, surname AS item FROM customers) x)"},

		{"", "customers.item", "SELECT plan AS item" + newest},
		{"", "customers.plan", "SELECT plan" + newest},
		{"", "customers.item", "SELECT customers.plan AS item, (SELECT COUNT(*) FROM customers c WHERE c.plan = customers.plan) AS n FROM customers"},
		{"", "customers.item", "SELECT customers.plan AS item, b.id FROM customers JOIN customers b ON b.id = customers.id + 1"},
		{"", "customers.item", "SELECT plan AS item FROM customers WHERE EXISTS (SELECT 1 FROM customers x WHERE x.surname = customers.surname AND x.id <> 0)"},
		{"", "customers.item", "SELECT plan AS item, surname AS who" + newest},
		{"", "orders.item", "SELECT title AS item FROM orders WHERE id = (SELECT MAX(id) FROM orders)"},
		{"", "orders.item", "SELECT orders.title AS item FROM orders JOIN customers ON customers.id = orders.customer_id WHERE orders.id = (SELECT MAX(id) FROM orders)"},
		{"", "address.home", "SELECT district AS home FROM address WHERE address > ''"},
	} {
		out := h.run(c.stmt, []string{c.col + " VARCHAR"}, []Value{text("Quarrington")})
		if got := out.Rows[0][0]; kindOf(got) != c.kind || c.kind == "" && got != "Quarrington" {
			t.Errorf("%s: %v, want kind %q, notes %v", c.stmt, got, c.kind, out.Notes)
		}
	}
	if got := h.run("SELECT address.id AS n, address FROM address", []string{"address.n INT"}, []Value{text("42")}).Rows[0][0]; got != "42" {
		t.Errorf("an ID of a table that has a flagged column of its name: %v", got)
	}
}

func TestKeyValue(t *testing.T) {
	usermeta := table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext")
	postmeta := table("wp_postmeta", "meta_id int", "post_id int", "meta_key varchar", "meta_value longtext")
	h := newHarness(false, []model.Finding{{Table: "wp_usermeta", Column: "meta_value", MetaKey: "custom_x",
		Category: model.CatEmail, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Matched: 5}}, usermeta, postmeta)

	out := h.run("SELECT m.meta_key, m.meta_value FROM wp_usermeta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
		[]Value{text("billing_first_name"), text("Ada")}, []Value{text("session_count"), text("3")},
		[]Value{text("custom_x"), text("hello")})
	if kindOf(out.Rows[0][1]) != "person_name" || out.Rows[1][1] != "3" || kindOf(out.Rows[2][1]) != "email" {
		t.Errorf("with the key: %v", out.Rows)
	}
	if !hasNote(out, "by its row's key") {
		t.Errorf("notes: %v", out.Notes)
	}

	out = h.run("SELECT m.meta_value FROM wp_usermeta m", []string{"m.meta_value LONGTEXT"}, []Value{text("Ada")})
	if out.Rows[0][0] != Withheld || !hasNote(out, "select meta_key beside meta_value") {
		t.Errorf("without the key: %v, %v", out.Rows, out.Notes)
	}

	out = h.run("SELECT a.meta_key, a.meta_value, b.meta_key, b.meta_value FROM wp_usermeta a JOIN wp_postmeta b ON b.post_id = a.user_id",
		[]string{"a.meta_key VARCHAR", "a.meta_value LONGTEXT", "b.meta_key VARCHAR", "b.meta_value LONGTEXT"},
		[]Value{text("billing_first_name"), text("Ada"), text("_order_total"), text("12.50")})
	if kindOf(out.Rows[0][1]) != "person_name" || out.Rows[0][3] != "12.50" {
		t.Errorf("two key/value tables joined: %v", out.Rows[0])
	}
}

// TestSecretSettings: a module's password or key doesn't show, by its
// setting's name alone, nor does any part of a setting named for its secrets.
func TestSecretSettings(t *testing.T) {
	h := newHarness(false, nil, table("wp_options", "option_id int", "option_name varchar", "option_value longtext"),
		table("core_config_data", "config_id int", "path varchar", "value text"))
	const (
		options = "SELECT o.option_name, o.option_value FROM wp_options o"
		config  = "SELECT c.path, c.value FROM core_config_data c"
	)
	for _, c := range []struct{ stmt, name, value, kind string }{
		{options, "acme_soap_pass", "kQ7rT2vX", "secret"},
		{options, "acs_pass", "kQ7rT2vX", "secret"},
		{options, "acme_passwort", "kQ7rT2vX", "secret"},
		{options, "acme_encryption_key", "kQ7rT2vX", "secret"},
		{options, "acme_color", "kQ7rT2vX", ""},
		{options, "acme_credentials", `{"login":"ada@mail.fixture.gr","pin":"4815","mode":"live"}`, "secret"},
		{config, "sms/general/pass", "kQ7rT2vX", "secret"},
	} {
		cols := []string{"o.option_name VARCHAR", "o.option_value LONGTEXT"}
		if c.stmt == config {
			cols = []string{"c.path VARCHAR", "c.value TEXT"}
		}
		out := h.run(c.stmt, cols, []Value{text(c.name), text(c.value)})
		if got := out.Rows[0][1]; kindOf(got) != c.kind || (c.kind == "" && got != c.value) {
			t.Errorf("%s: shown as %v, want a value of kind %q", c.name, got, c.kind)
		}
	}
	// In an array, the setting's name says whose a bare pass is.
	out := h.run(options, []string{"o.option_name VARCHAR", "o.option_value LONGTEXT"},
		[]Value{text("acme_sms_settings"), text(`{"mode":"live","pass":"kQ7rT2vX"}`)})
	s, _ := out.Rows[0][1].(string)
	holds(t, "a setting's array", s, []string{"kQ7rT2vX"}, []string{`"mode":"live"`})
}

// TestKeyValueManyKinds: a setting whose value holds data of several kinds
// keeps none of it, though the finding on one of its paths is the strongest.
func TestKeyValueManyKinds(t *testing.T) {
	h := newHarness(false, nil, table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext"))
	for _, c := range []struct {
		value      string
		gone, kept []string
	}{
		{`{"members":{"admin":{"name":"Ada Lovelace"},"jsmith":{"city":"Athens"},"user_10234":{"city":"Patras"}}}`,
			[]string{"Ada Lovelace", "jsmith", "Athens", "user_10234", "Patras"}, []string{`{"members":{"admin":{"name":`}},
		{`{"customer":{"name":"Ada Lovelace"},"card":{"card_verification_code":"123"},"theme":"dark"}`,
			[]string{"Ada Lovelace", `"123"`}, []string{`"theme":"dark"`}},
	} {
		out := h.run("SELECT m.meta_key, m.meta_value FROM wp_usermeta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
			[]Value{text("custom_block"), text(c.value)})
		s, _ := out.Rows[0][1].(string)
		holds(t, "a setting", s, c.gone, c.kept)
	}
}

func TestStructured(t *testing.T) {
	h := newHarness(false, []model.Finding{
		{Table: "orders", Column: "attrs", Path: "billing.email", Category: model.CatEmail, Severity: model.SeverityHigh,
			Confidence: model.ConfidenceHigh, Matched: 5},
		{Table: "orders", Column: "attrs", Path: "total", Category: model.CatCardMeta, Severity: model.SeverityLow,
			Confidence: model.ConfidenceMedium, Matched: 5},
	}, table("orders", "id int", "attrs longtext"))
	secret := "sk_" + "live_" + strings.Repeat("Ab1", 8)
	out := h.run("SELECT o.attrs FROM orders o", []string{"o.attrs LONGTEXT"},
		[]Value{text(`{"billing":{"email":"zed@fixture-mail.gr","order_ref":"A-17"},"total":"12.50"}`)},
		[]Value{text(`{"first_name":"Ada"}`)},
		[]Value{text(`{"zed@fixture-mail.gr":1}`)},
		[]Value{text(`{"token":"` + secret + `"}`)},
		[]Value{text(`{"total":12.5}`)})
	v := func(i int) string { s, _ := out.Rows[i][0].(string); return s }
	if strings.Contains(v(0), "zed@") || !strings.Contains(v(0), `"order_ref":"A-17"`) || !strings.Contains(v(0), "[card_meta ") {
		t.Errorf("a flagged path: %s", v(0))
	}
	if strings.Contains(v(1), "Ada") || !strings.Contains(v(1), "[person_name ") {
		t.Errorf("a personal key: %s", v(1))
	}
	if strings.Contains(v(2), "zed@") {
		t.Errorf("a data key: %s", v(2))
	}
	if strings.Contains(v(3), secret) || !strings.Contains(v(3), "[secret ") {
		t.Errorf("a secret in a leaf: %s", v(3))
	}
	if strings.Contains(v(4), "12.5") || !strings.HasPrefix(v(4), `{"total":[card_meta `) {
		t.Errorf("a flagged number: %s", v(4))
	}
}

func TestSpans(t *testing.T) {
	h := newHarness(false, nil, table("logs", "id int", "line varchar"))
	card := fixture.Samples(3, 1)["card"][0] // Luhn-valid, not a published test card
	cases := []struct {
		line       string
		gone, kept string
	}{
		{"hash *2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19 end", "2470C0C0", "[password_hash "},
		{"write to zed@fixture-mail.gr", "zed@", "[email "},
		{"write to sean.o'zed@fixture-mail.gr", "sean", "write to [email "},
		{"write to sean.o&#039;zed@fixture-mail.gr", "sean", "write to [email "},
		{"write to ada@example.com", "", "ada@example.com"},
		{"card " + card + " here", card, "[card "},
		{"card 4242424242424242 here", "", "4242424242424242"},
		{"ip 10.20.30.40 here", "10.20.30.40", "[ip "},
		{"ip 192.0.2.10 here", "", "192.0.2.10"},
	}
	for _, c := range cases {
		got, plain := h.amongPlain(c.line)
		if !plain || c.gone != "" && strings.Contains(got, c.gone) || !strings.Contains(got, c.kept) {
			t.Errorf("%q shows as %q (plain rows as stored: %v)", c.line, got, plain)
		}
	}

	secret := "sk_" + "live_" + strings.Repeat("Ab1", 8)
	c := newHarness(true, nil, table("logs", "id int", "line varchar"))
	got, _ := c.amongPlain("zed@fixture-mail.gr " + secret)
	if !strings.Contains(got, "zed@fixture-mail.gr") || strings.Contains(got, secret) {
		t.Errorf("--copy's set: %s", got)
	}
}

func TestAccounts(t *testing.T) {
	h := newHarness(false, nil)
	out := h.run("SHOW CREATE VIEW v", []string{"View VARCHAR", "Create View VARCHAR"},
		[]Value{text("v"), text("CREATE ALGORITHM=UNDEFINED DEFINER=`root`@`localhost` SQL SECURITY DEFINER VIEW `v` AS select 1")})
	if s, _ := out.Rows[0][1].(string); !strings.Contains(s, "DEFINER=[account] SQL SECURITY") || strings.Contains(s, "root") {
		t.Errorf("DEFINER=: %s", s)
	}
	out = h.run("SHOW TRIGGERS", []string{"Trigger VARCHAR", "Definer VARCHAR"}, []Value{text("tr"), text("admin@10.0.0.%")})
	if out.Rows[0][1] != "[account]" {
		t.Errorf("the Definer column: %v", out.Rows[0])
	}
	out = h.run("SHOW CREATE TABLE f", []string{"Table VARCHAR", "Create Table VARCHAR"},
		[]Value{text("f"), text("CREATE TABLE `f` (`id` int) ENGINE=FEDERATED CONNECTION='mysql://app:pw@db.internal:3306/shop/t'")})
	if s, _ := out.Rows[0][1].(string); !strings.Contains(s, "CONNECTION='[redacted]'") || strings.Contains(s, "db.internal") {
		t.Errorf("CONNECTION=: %s", s)
	}
}

func TestTokens(t *testing.T) {
	h := newHarness(false, nil, customers(), table("files", "id int", "body blob"))
	out := h.run("SELECT c.first_name FROM customers c", []string{"c.first_name VARCHAR"},
		[]Value{text("Ada")}, []Value{text("Ada")}, []Value{text("Bo")})
	if out.Rows[0][0] != out.Rows[1][0] || out.Rows[0][0] == out.Rows[2][0] || kindOf(out.Rows[0][0]) == "" {
		t.Errorf("equal values, equal tokens: %v", out.Rows)
	}
	if h.r.Token("email", []byte("x")) == h.r.Token("person_name", []byte("x")) {
		t.Error("different kinds give the same token")
	}
	other := New(Source{}, false, []byte(strings.Repeat("k", 32)))
	if other.Token("email", []byte("x")) == h.r.Token("email", []byte("x")) {
		t.Error("two keys give the same token")
	}
	out = h.run("SELECT f.body FROM files f", []string{"f.body BLOB"},
		[]Value{{Bytes: []byte{1, 2, 3}}}, []Value{{Bytes: []byte{1, 2, 3}}})
	if s, _ := out.Rows[0][0].(string); !regexp.MustCompile(`^\[binary 3 bytes [0-9a-f]{12}\]$`).MatchString(s) || out.Rows[1][0] != s {
		t.Errorf("binary values: %v", out.Rows)
	}
}

func TestWithheld(t *testing.T) {
	h := newHarness(false, nil, table("logs", "id int", "line varchar"))
	deep := strings.Repeat("[", 600) + strings.Repeat("]", 600)
	out := h.run("SELECT l.line FROM logs l", []string{"l.line VARCHAR"},
		[]Value{{Withheld: 2 << 20}}, []Value{{Bytes: []byte{0xff, 0xfe, 'a'}}}, []Value{text(deep)}, []Value{{Null: true}})
	for i := range 3 {
		if out.Rows[i][0] != Withheld {
			t.Errorf("row %d: %v", i, out.Rows[i][0])
		}
	}
	if out.Rows[3][0] != nil || out.Withheld != 3 {
		t.Errorf("NULL: %v; withheld %d", out.Rows[3][0], out.Withheld)
	}
	for _, want := range []string{"withheld (over 1 MiB)", "withheld (not valid UTF-8)", "withheld (a structured value prodmask couldn't edit)"} {
		if !hasNote(out, want) {
			t.Errorf("notes lack %q: %v", want, out.Notes)
		}
	}
}

func TestErrorsAndWarnings(t *testing.T) {
	cases := []struct{ got, want string }{
		{ErrorWords(1146, "42S02", "Table 'shop.secret_t' doesn't exist", "SELECT 1"),
			"MySQL error 1146: a table the statement names doesn't exist; list_tables lists the tables"},
		{ErrorWords(1064, "42000", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'FRM t' at line 1", "SELECT * FRM t"),
			"MySQL error 1064: a syntax error near 'FRM t'"},
		{ErrorWords(1064, "42000", "You have an error in your SQL syntax; ... near 'Smith' at line 1", "SELECT 1"),
			"MySQL error 1064: a syntax error, message withheld"},
		{ErrorWords(1644, "45000", "customer Ada Lovelace is blocked", "SELECT shop.f()"), "MySQL error 1644 (45000), message withheld"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if w, ok := WarningWords("Warning", 1292, "Truncated incorrect DOUBLE value: 'Smith'", ""); !ok || w != "warning 1292, message withheld" {
		t.Errorf("1292: %q", w)
	}
	if _, ok := WarningWords("Note", 1003, "/* select#1 */ select 'Ada' AS `first_name`", ""); ok {
		t.Error("note 1003 isn't dropped")
	}
}

func TestCaps(t *testing.T) {
	h := newHarness(false, nil, table("logs", "id int", "line varchar"))
	got, plain := h.amongPlain(strings.Repeat("a", 990) + " zed@fixture-mail.gr " + strings.Repeat("b", 100))
	if want := strings.Repeat("a", 990) + " …(121 more characters)"; got != want || !plain {
		t.Errorf("the cut at 1,000 characters: %q", got)
	}
	var rows [][]Value
	for range 400 {
		rows = append(rows, []Value{text(strings.Repeat("c", 1000))})
	}
	out := h.run("SELECT l.line FROM logs l", []string{"l.line VARCHAR"}, rows...)
	if !out.Stopped || len(out.Rows) >= 400 || len(out.Rows) < 200 || !hasNote(out, "the result stopped at 256 KB") {
		t.Errorf("the 256 KB stop: %d rows, stopped %v", len(out.Rows), out.Stopped)
	}
}

// TestProperty writes each of the fixture's invented emails, phones, cards,
// IBANs and secrets into plain words, among plain rows, in a column the name
// rules don't flag: none comes back. A secret may flag the whole column by
// the result's own values; the others must be found as spans, with the
// plain rows shown as stored.
func TestProperty(t *testing.T) {
	h := newHarness(false, nil, table("logs", "id int", "line varchar"))
	for kind, values := range fixture.Samples(42, 25) {
		for _, v := range values {
			got, plain := h.amongPlain("Please get back to me about order 42 at " + v + " today, thanks")
			if strings.Contains(got, v) {
				t.Errorf("%s %q came back: %q", kind, v, got)
			}
			if kind != "secret" && (!plain || !strings.HasPrefix(got, "Please get back to me about order 42 at [")) {
				t.Errorf("%s %q was replaced with the column, not as a span: %q", kind, v, got)
			}
		}
	}
}

// plainRows are rows of plain words, which no rule flags: a value planted
// among them is a small share of the result, as most data in free text is,
// so the result's own values don't flag the column and the spans must find
// it.
func plainRows(n int) [][]Value {
	var rows [][]Value
	for i := range n {
		rows = append(rows, []Value{text("The parcel arrived on time and the colour fits well, order " + strconv.Itoa(i))})
	}
	return rows
}

// amongPlain shows one value among plain rows, in a column the name rules
// don't flag, and returns how it shows and whether the plain rows show as
// stored.
func (h *harness) amongPlain(value string) (string, bool) {
	rows := append([][]Value{{text(value)}}, plainRows(40)...)
	out := h.run("SELECT l.line FROM logs l", []string{"l.line VARCHAR"}, rows...)
	s, _ := out.Rows[0][0].(string)
	plain, _ := out.Rows[1][0].(string)
	return s, strings.HasPrefix(plain, "The parcel arrived")
}

// TestReviewCases holds the review's cases: SHOW TRIGGERS' Definer column
// after a leading comment; a number and an array element under a key that
// says personal data; a column of a statement the alias collector can't
// read, judged as computed.
func TestReviewCases(t *testing.T) {
	h := newHarness(false, nil, customers(), table("orders", "id int", "attrs longtext"))
	for _, stmt := range []string{"-- triggers\nSHOW TRIGGERS", "/**/SHOW TRIGGERS", "(SHOW TRIGGERS)"} {
		out := h.run(stmt, []string{"Trigger VARCHAR", "Definer VARCHAR"}, []Value{text("tr"), text("root@localhost")})
		if stmt != "(SHOW TRIGGERS)" && out.Rows[0][1] != "[account]" {
			t.Errorf("%q: the Definer column shows %v", stmt, out.Rows[0][1])
		}
	}
	out := h.run("SELECT o.attrs FROM orders o", []string{"o.attrs LONGTEXT"},
		[]Value{text(`{"phone":4915123456789}`)}, []Value{text(`{"first_name":["Ada","Bo"],"total":"12.50"}`)})
	if s, _ := out.Rows[0][0].(string); strings.Contains(s, "4915123456789") || !strings.HasPrefix(s, `{"phone":[phone `) {
		t.Errorf("a number under phone: %s", s)
	}
	if s, _ := out.Rows[1][0].(string); strings.Contains(s, "Ada") || strings.Contains(s, "Bo\"") || !strings.Contains(s, "12.50") {
		t.Errorf("array elements under first_name: %s", s)
	}
	// customers' alias stands after FOR SYSTEM_TIME, where the collector
	// misses it, and the subquery's c is orders: the label is computed, not
	// tied to orders.
	out = h.run("SELECT c.first_name FROM customers FOR SYSTEM_TIME ALL c WHERE EXISTS (SELECT 1 FROM orders c)",
		[]string{"c.first_name VARCHAR"}, []Value{text("Ada")})
	if kindOf(out.Rows[0][0]) != "person_name" || !hasNote(out, "computed") {
		t.Errorf("FOR SYSTEM_TIME: %v, notes %v", out.Rows[0], out.Notes)
	}
}

// TestMetadata: a SHOW's or information_schema's result is shown with the
// span finders only, as list_tables and describe_table show names and
// comments, while an email in a comment is still replaced.
func TestMetadata(t *testing.T) {
	h := newHarness(false, nil, customers())
	out := h.run("SHOW TABLE STATUS", []string{"Name VARCHAR", "Comment VARCHAR"},
		[]Value{text("notes"), text("Notes left by the support team")}, []Value{text("customers"), text("ask ada@fixture-mail.gr")})
	if out.Rows[0][0] != "notes" || out.Rows[0][1] != "Notes left by the support team" || out.Rows[1][0] != "customers" {
		t.Errorf("SHOW TABLE STATUS: %v", out.Rows)
	}
	if s, _ := out.Rows[1][1].(string); strings.Contains(s, "ada@") {
		t.Errorf("an email in a comment: %v", out.Rows[1][1])
	}
	out = h.run("SELECT TABLE_NAME, COLUMN_NAME, COLUMN_COMMENT FROM information_schema.COLUMNS",
		[]string{"COLUMNS.TABLE_NAME VARCHAR", "COLUMNS.COLUMN_NAME VARCHAR", "COLUMNS.COLUMN_COMMENT VARCHAR"},
		[]Value{text("customers"), text("first_name"), text("Given name, as typed at sign-up")})
	if out.Rows[0][1] != "first_name" || out.Rows[0][2] != "Given name, as typed at sign-up" {
		t.Errorf("information_schema.COLUMNS: %v", out.Rows)
	}
}

// TestUnsampledNote: a table whose sample failed is named in a note.
func TestUnsampledNote(t *testing.T) {
	schema := &model.Schema{Database: "shop", Tables: []*model.Table{customers()}}
	r := New(Source{Schema: schema, Judge: func(ctx context.Context, t *model.Table) scan.TableVerdict {
		v := scan.JudgeTable(ctx, nil, nil, t, scan.Options{})
		v.SampleErr = errors.New("timed out")
		return v
	}}, false, make([]byte, 32))
	out := r.Result(context.Background(), "SELECT c.note FROM customers c", []Column{{Name: "c.note", Type: "VARCHAR"}}, [][]Value{{text("x")}})
	if !hasNote(out, "customers couldn't be sampled") {
		t.Errorf("no note for the table that couldn't be sampled: %v", out.Notes)
	}
}

// TestKeysWithoutCase: a row's key matches the scan's key, or a family's
// pattern, whatever its case, as the scan's own key matching does; and every
// family that matches counts, the worst winning.
func TestKeysWithoutCase(t *testing.T) {
	usermeta := table("wp_usermeta", "umeta_id int", "user_id int", "meta_key varchar", "meta_value longtext")
	h := newHarness(false, []model.Finding{
		{Table: "wp_usermeta", Column: "meta_value", MetaKey: "custom_x", Category: model.CatEmail, Severity: model.SeverityHigh,
			Confidence: model.ConfidenceHigh, Matched: 5},
		{Table: "wp_usermeta", Column: "meta_value", MetaKey: "acme_*", Category: model.CatCardMeta, Severity: model.SeverityLow,
			Confidence: model.ConfidenceMedium, Matched: 5},
		{Table: "wp_usermeta", Column: "meta_value", MetaKey: "*_contact", Category: model.CatPhone, Severity: model.SeverityHigh,
			Confidence: model.ConfidenceHigh, Matched: 5},
	}, usermeta)
	out := h.run("SELECT m.meta_key, m.meta_value FROM wp_usermeta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
		[]Value{text("Custom_X"), text("plain words")}, []Value{text("ACME_Contact"), text("more plain words")})
	if kindOf(out.Rows[0][1]) != "email" {
		t.Errorf("an exact key in another case: %v", out.Rows[0])
	}
	if kindOf(out.Rows[1][1]) != "phone" {
		t.Errorf("two families in another case, the worst winning: %v", out.Rows[1])
	}
}

// TestMetadataBackstop: a statement the alias walk takes as reading only
// information_schema, but which names one of the session's tables, isn't
// shown as metadata.
func TestMetadataBackstop(t *testing.T) {
	h := newHarness(false, nil, customers())
	for q, want := range map[string]bool{
		"SELECT TABLE_NAME, TABLE_COMMENT FROM information_schema.TABLES":     false,
		"SELECT ENGINE, customers.first_name FROM information_schema.ENGINES": true,
	} {
		if got := h.r.namesTable(dbconn.StatementAliases(q).Names); got != want {
			t.Errorf("%s: names a session table: %v, want %v", q, got, want)
		}
	}
}

// TestRedactHiddenPaths: where the scan shows keys as (key hidden), a row the
// mcp returns shows them as tokens, unique in their map, and their leaves are
// replaced through the shown paths. Labels, the keys a label holds, and PHP
// integer keys keep their names, keys elsewhere show as stored, a number at a
// path a finding stands for shows as a token, and a Pro copy's reply changes
// nothing.
func TestRedactHiddenPaths(t *testing.T) {
	at := func(table, key, path string, c model.Category, sev model.Severity) model.Finding {
		column := "doc"
		if key != "" {
			column = "meta_value"
		}
		return model.Finding{Table: table, Column: column, MetaKey: key, Path: path, Category: c, Severity: sev,
			Confidence: model.ConfidenceHigh, Matched: 2}
	}
	docs := func() *model.Table { return table("docs", "id int", "doc longtext") }
	meta := func() *model.Table {
		return table("app_meta", "meta_id int", "meta_key varchar", "meta_value longtext")
	}
	doc := func(h *harness, v string) string {
		out := h.run("SELECT d.doc FROM docs d", []string{"d.doc LONGTEXT"}, []Value{text(v)})
		s, _ := out.Rows[0][0].(string)
		return s
	}
	option := func(h *harness, key, v string) string {
		out := h.run("SELECT m.meta_key, m.meta_value FROM app_meta m", []string{"m.meta_key VARCHAR", "m.meta_value LONGTEXT"},
			[]Value{text(key), text(v)})
		s, _ := out.Rows[0][1].(string)
		return s
	}
	check := func(t *testing.T, s string, gone, kept []string) {
		t.Helper()
		for _, w := range gone {
			if strings.Contains(s, w) {
				t.Errorf("%q shows in %s", w, s)
			}
		}
		for _, w := range kept {
			if !strings.Contains(s, w) {
				t.Errorf("%q doesn't show in %s", w, s)
			}
		}
	}
	keyTokens := regexp.MustCompile(`"\[data_key [0-9a-f]{12}\]"`)
	phpS := func(s string) string { return "s:" + strconv.Itoa(len(s)) + `:"` + s + `";` }
	email := func(login string) string { return `{"email":"` + login + `@fixture-mail.gr"}` }
	pair := `"jsmith":` + email("jsmith") + `,"adoe":` + email("adoe")
	pairWords := []string{"jsmith", "adoe", "fixture-mail"} // what pair holds that must not show
	level := []model.Finding{at("docs", "", "(key hidden).email", model.CatEmail, model.SeverityHigh)}

	t.Run("a login-keyed map", func(t *testing.T) {
		v := `{"users":{"jsmith":{"who":"Ada Lovelace","email":"jsmith@fixture-mail.gr"},"adoe":{"who":"Bob Stone"},` +
			`"zed":{"who":"Cy Twombly","phone":"+30 210 555 0143"}},"settings":{"theme":"dark"}}`
		h := newHarness(false, []model.Finding{
			at("docs", "", "users.(key hidden).who", model.CatPersonName, model.SeverityMedium),
			at("docs", "", "users.(key hidden).email", model.CatEmail, model.SeverityHigh),
		}, docs())
		s := doc(h, v)
		// zed is a key outside the scan's sample: the shown path stands for it too.
		check(t, s, []string{"Ada", "Bob", "Cy Twombly", "jsmith", "adoe", "zed", "fixture-mail", "555 0143"},
			[]string{`{"users":{"[data_key `, `"who":"[person_name `, `"settings":{"theme":"dark"}}`})
		if got := keyTokens.FindAllString(s, -1); len(got) != 3 || got[0] == got[1] || got[1] == got[2] || got[0] == got[2] {
			t.Errorf("the logins' tokens %q, want three, unique, in %s", got, s)
		}
		if s := doc(newHarness(true, nil, docs()), v); s != v {
			t.Errorf("a Pro copy's reply changed the value: %s", s)
		}
	})

	pw := "Pw-" + "fixture-" + "93kq"
	smtp := `{"smtp":{"password":"` + pw + `"},"users":{` + pair + `}}`
	password := at("app_meta", "mail_settings", "smtp.password", model.CatSecret, model.SeverityCritical)
	for _, c := range []struct {
		name string
		more []model.Finding
	}{
		{"a password beside the map", []model.Finding{at("app_meta", "mail_settings", "users.(key hidden).email", model.CatEmail, model.SeverityHigh)}},
		{"the level from a family", []model.Finding{at("app_meta", "mail_*", "users.(key hidden).email", model.CatEmail, model.SeverityHigh)}},
		{"the level from the result's values", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(false, append([]model.Finding{password}, c.more...), meta())
			check(t, option(h, "mail_settings", smtp), append([]string{pw}, pairWords...),
				[]string{`{"smtp":{"password":"[secret `, `"users":{"[data_key `})
		})
	}

	t.Run("PHP integer keys beside the logins", func(t *testing.T) {
		v := "a:3:{i:0;" + phpS("head") + phpS("jsmith") + "a:1:{" + phpS("email") + phpS("jsmith@fixture-mail.gr") + "}" +
			phpS("adoe") + "a:1:{" + phpS("email") + phpS("adoe@fixture-mail.gr") + "}}"
		check(t, doc(newHarness(false, level, docs()), v), pairWords, []string{`a:3:{i:0;s:4:"head";s:23:"[data_key `})
	})
	t.Run("a PHP private property", func(t *testing.T) {
		v := `O:8:"stdClass":2:{` + phpS("\x00*\x00jsmith") + `O:8:"stdClass":1:{` + phpS("email") + phpS("jsmith@fixture-mail.gr") +
			"}" + phpS("adoe") + `O:8:"stdClass":1:{` + phpS("email") + phpS("adoe@fixture-mail.gr") + "}}"
		check(t, doc(newHarness(false, level, docs()), v), pairWords, []string{`O:8:"stdClass":2:{s:23:"[data_key `})
	})
	t.Run("an odd-character key", func(t *testing.T) {
		v := `{` + pair + `,"John Smith":` + email("john") + `}`
		h := newHarness(false, append(level, at("docs", "", "*.email", model.CatEmail, model.SeverityHigh)), docs())
		check(t, doc(h, v), append([]string{"John", "Smith"}, pairWords...), []string{`"[data_key `})
	})
	t.Run("a label", func(t *testing.T) {
		v := `{` + pair + `,"billing":` + email("shop") + `}`
		h := newHarness(false, append(level, at("docs", "", "billing.email", model.CatEmail, model.SeverityHigh)), docs())
		check(t, doc(h, v), pairWords, []string{`"billing":{"email":"[email `})
	})
	t.Run("a label's records", func(t *testing.T) {
		v := `{"billing":{"acme":` + email("acme") + `},"jsmith":{"iphone":` + email("jsmith") + `},"adoe":{"laptop":` + email("adoe") + `}}`
		h := newHarness(false, []model.Finding{
			at("docs", "", "(key hidden).(key hidden).email", model.CatEmail, model.SeverityHigh),
			at("docs", "", "billing.acme.email", model.CatEmail, model.SeverityHigh),
		}, docs())
		check(t, doc(h, v), append([]string{"iphone", "laptop"}, pairWords...), []string{`"billing":{"acme":{"email":"[email `})
	})

	// A number at a path a finding stands for is a token, as at a flagged raw
	// path. Through a hidden key the mcp can't tell a key the scan sampled
	// from one it didn't, so that holds for every key at the level.
	field := func(name, login string) string { return `{"` + name + `":"` + login + `@fixture-mail.gr"}` }
	bare := regexp.MustCompile(`:\[[a-z]+ [0-9a-f]{12}\][,}]`)
	for _, c := range []struct {
		name, number string
		found        []model.Finding
		v            string
	}{
		{"a number at a sampled key", "302105550143", []model.Finding{at("docs", "", "(key hidden).contact", model.CatEmail, model.SeverityMedium)},
			`{"jsmith":{"contact":302105550143},"adoe":` + field("contact", "adoe") + `}`},
		{"a number beside the scalars", `"version":2`, []model.Finding{
			at("docs", "", "(key hidden)", model.CatEmail, model.SeverityMedium),
			at("docs", "", "(key hidden).email", model.CatEmail, model.SeverityHigh),
		}, `{"jsmith":"jsmith@fixture-mail.gr","adoe":` + email("adoe") + `,"bob":` + email("bob") + `,"version":2}`},
		{"a number under a sibling", `"ref":5`, []model.Finding{at("docs", "", "(key hidden).ref", model.CatEmail, model.SeverityHigh)},
			`{"jsmith":` + field("ref", "jsmith") + `,"adoe":` + field("ref", "adoe") + `,"counter":{"ref":5}}`},
		{"a number where a phone can be", "302105550143", []model.Finding{
			at("docs", "", "(key hidden)", model.CatPhone, model.SeverityMedium),
			at("docs", "", "(key hidden).phone", model.CatPhone, model.SeverityHigh),
		}, `{"jsmith":302105550143,"adoe":{"phone":"+30 210 555 0143"},"bob":{"phone":"+30 210 555 0144"}}`},
		{"a number at a raw path", "302105550143", []model.Finding{at("docs", "", "jsmith.contact", model.CatEmail, model.SeverityMedium)},
			`{"jsmith":{"contact":302105550143}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if s := doc(newHarness(false, c.found, docs()), c.v); strings.Contains(s, c.number) || !bare.MatchString(s) {
				t.Errorf("the number %s shows in %s", c.number, s)
			}
		})
	}
	t.Run("a number in an option", func(t *testing.T) {
		h := newHarness(false, []model.Finding{
			at("app_meta", "contacts", "(key hidden)", model.CatEmail, model.SeverityHigh),
			at("app_meta", "contacts", "(key hidden)", model.CatPhone, model.SeverityHigh),
			at("app_meta", "contacts", "(key hidden).email", model.CatEmail, model.SeverityHigh),
		}, meta())
		v := `{"jsmith":302105550143,"cara":"cara@fixture-mail.gr","adoe":` + email("adoe") + `,"bob":` + email("bob") + `}`
		if s := option(h, "contacts", v); strings.Contains(s, "302105550143") || !bare.MatchString(s) {
			t.Errorf("the number shows in %s", s)
		}
	})
}

// TestUnreadTable: when the statement reads a table the schema doesn't
// hold, or holds without columns, every column not tied to a known table is
// withheld, and what isn't a table of the schema's leaves the result as it
// was.
func TestUnreadTable(t *testing.T) {
	summary := table("customer_summary", "id int", "status varchar")
	summary.Type = "VIEW"
	bare := table("partners")
	bare.Type = "VIEW"
	tables := []*model.Table{customers(), summary, bare, table("a", "id int"), table("imports")}
	h := newHarness(false, nil, tables...)
	one := func(sql, name, typ, value, want string) form { return form{sql, []cell{{name, typ, value, want}}} }
	for _, f := range []form{
		// A table the schema doesn't hold, and one it holds without columns.
		one("SELECT n.first_name AS a FROM newcomers n", "n.a", "VARCHAR", "Ada", unreadNote),
		one("SELECT UPPER(first_name) AS a FROM newcomers", "a", "VARCHAR", "ADA", unreadNote),
		one("SELECT i.first_name AS a FROM imports i", "i.a", "VARCHAR", "Ada", unreadNote),
		one("SELECT UPPER(first_name) AS a FROM Imports", "a", "VARCHAR", "ADA", unreadNote),
		one("SELECT COUNT(*) AS n FROM newcomers", "n", "BIGINT", "31", unreadNote),
		one("SELECT UPPER(x.f) AS a FROM customers c JOIN (SELECT first_name AS f FROM newcomers) x ON 1=1", "a", "VARCHAR", "ADA", unreadNote),
		// A column of a known table is judged as it was beside one.
		{"SELECT c.status, c.first_name, s.status, p.topic, n.colour FROM customers c, customer_summary s, partners p, newcomers n",
			[]cell{{"c.status", "VARCHAR", "active", ""}, {"c.first_name", "VARCHAR", "Ada", "person_name"},
				{"s.status", "VARCHAR", "active", ""}, {"p.topic", "VARCHAR", "blue", unreadNote}, {"n.colour", "VARCHAR", "blue", unreadNote}}},
		// A CTE that reads the table without columns it's named like.
		one("WITH imports AS (SELECT first_name AS a FROM imports) SELECT imports.a FROM imports", "imports.a", "VARCHAR", "Ada", unreadNote),

		// What the schema doesn't list, or needs no columns.
		one("SELECT s.status AS a FROM customer_summary s", "s.a", "VARCHAR", "active", ""),
		one("SELECT p.topic FROM partners p", "p.topic", "VARCHAR", "blue", ""),
		one("WITH w AS (SELECT status AS a FROM customers) SELECT w.a FROM w", "w.a", "VARCHAR", "active", ""),
		one("WITH W AS (SELECT 'blue' AS a) SELECT MAX(a) AS b FROM w", "b", "VARCHAR", "blue", ""),
		one("SELECT x.a FROM (SELECT status AS a FROM customers) x", "x.a", "VARCHAR", "active", ""),
		{"SELECT t.TABLE_ROWS, c.status FROM customers c JOIN information_schema.TABLES t ON t.TABLE_NAME = c.status",
			[]cell{{"t.TABLE_ROWS", "UNSIGNED BIGINT", "31", ""}, {"c.status", "VARCHAR", "active", ""}}},
		one("SELECT seq_1_to_3.seq FROM seq_1_to_3", "seq_1_to_3.seq", "UNSIGNED BIGINT", "2", ""),
		one("SELECT s.seq AS a FROM SEQ_1_to_30_STEP_5 s", "s.a", "UNSIGNED BIGINT", "6", ""),
		one("SELECT 1 FROM DUAL", "1", "BIGINT", "1", ""),
		one("SELECT (SELECT COUNT(*) FROM a) AS x FROM DUAL", "x", "BIGINT", "31", ""),
		one("SELECT NTH_VALUE(x, 2) FROM FIRST OVER (ORDER BY x) AS n FROM (SELECT status AS x FROM customers) c", "n", "VARCHAR", "active", ""),
		one("SHOW COLUMNS FROM newcomers", "Field", "VARCHAR", "first_name", ""),
		one("EXPLAIN SELECT n.first_name FROM newcomers n", "select_type", "VARCHAR", "SIMPLE", ""),
		one("DESC SELECT n.first_name FROM newcomers n", "select_type", "VARCHAR", "SIMPLE", ""),
		one("DESCRIBE SELECT n.first_name FROM newcomers n", "select_type", "VARCHAR", "SIMPLE", ""),
		one("DESCRIBE newcomers", "Field", "VARCHAR", "first_name", ""),
	} {
		h.check(t, f)
	}
	// A name that only begins like a sequence table's is a table's.
	h.check(t, one("SELECT s.a FROM seq_1_to_3_names s", "s.a", "VARCHAR", "Ada", unreadNote))
	newHarness(true, nil, tables...).check(t, one("SELECT n.first_name AS a FROM newcomers n", "n.a", "VARCHAR", "Ada", ""))
}
