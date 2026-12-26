package preset

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// answer is what a fakeServer gives a statement that holds text: its rows, or
// its error.
type answer struct {
	text string
	rows [][]string
	err  error
}

// fakeServer is a driver that answers the checks' statements by their text,
// so they run without a database. The first answer that fits is given. A
// statement with none gets no rows, or a count of 0.
type fakeServer struct {
	answers []answer
	// settings are the rows of the key/value tables that a read of named keys
	// finds, as "table/key" and the value.
	settings map[string]string
	failing  int      // the number of the one statement that fails, from 1
	partway  bool     // whether it gives its rows first
	sent     []string // each statement, with its arguments after it
}

func (s *fakeServer) Connect(context.Context) (driver.Conn, error) { return fakeConn{s}, nil }
func (s *fakeServer) Driver() driver.Driver                        { return nil }

type fakeConn struct{ s *fakeServer }

func (fakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fake: nothing is prepared")
}
func (fakeConn) Close() error              { return nil }
func (fakeConn) Begin() (driver.Tx, error) { return nil, errors.New("fake: no transactions") }

// keyRead is a read of named keys, as options sends it.
var keyRead = regexp.MustCompile("FROM `([a-z0-9_]+)` WHERE `[a-z_]+` IN \\(\\?")

func (c fakeConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	sent := q
	for _, a := range args {
		sent += fmt.Sprintf(" %v", a.Value)
	}
	c.s.sent = append(c.s.sent, sent)
	rows, err := c.s.answer(q, args)
	if c.s.failing != len(c.s.sent) {
		return &fakeRows{rows: rows}, err
	}
	if !c.s.partway {
		return nil, errTimedOut
	}
	return &fakeRows{rows: rows, end: errTimedOut}, nil
}

// answer gives a statement its rows, or its error.
func (s *fakeServer) answer(q string, args []driver.NamedValue) (rows [][]string, err error) {
	if m := keyRead.FindStringSubmatch(q); m != nil {
		for _, a := range args {
			if v, ok := s.settings[m[1]+"/"+a.Value.(string)]; ok {
				rows = append(rows, []string{a.Value.(string), v})
			}
		}
		return rows, nil
	}
	for _, a := range s.answers {
		if strings.Contains(q, a.text) {
			return a.rows, a.err
		}
	}
	if strings.HasPrefix(q, "SELECT COUNT(") {
		return [][]string{{"0"}}, nil
	}
	return nil, nil
}

type fakeRows struct {
	rows [][]string
	i    int
	end  error // what comes after the last row, if not the end
}

func (r *fakeRows) Columns() []string {
	if len(r.rows) == 0 {
		return []string{"x"}
	}
	return make([]string, len(r.rows[0]))
}

// Close reads to the end, as the real driver does.
func (r *fakeRows) Close() error { return r.end }

func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i == len(r.rows) {
		return cmp.Or(r.end, io.EOF)
	}
	for i, v := range r.rows[r.i] {
		dest[i] = v
	}
	r.i++
	return nil
}

// errTimedOut is a statement MySQL's time limit stopped.
var errTimedOut = &mysql.MySQLError{Number: 3024, Message: "Query execution was interrupted"}

// detectOn runs every check on a schema, over a server that answers as told.
func detectOn(t *testing.T, s *model.Schema, answers ...answer) *Result {
	t.Helper()
	db := sql.OpenDB(&fakeServer{answers: answers})
	defer db.Close()
	return Detect(context.Background(), db, s, "auto", time.Minute)
}

// effects lists the side effects of one table, each as its severity, label and
// item.
func effects(r *Result, table string) []string {
	var out []string
	for _, se := range r.SideEffects {
		if se.Table == table {
			out = append(out, strings.TrimSpace(se.Severity.String()+" "+se.Label+" "+se.Item))
		}
	}
	return out
}

// TestRenewals checks that scheduled renewal payments are found on their own:
// behind ten more common hooks, and when either of the other two reads of the
// waiting actions fails.
func TestRenewals(t *testing.T) {
	const table = "wp_actionscheduler_actions"
	tables := map[string][]string{table: {"action_id", "hook", "status"}, "wp_wc_orders": {"id"}}
	wpTables("wp_", tables)
	schema := schemaOf(tables)
	var common [][]string
	for _, hook := range strings.Fields("sync_a sync_b sync_c sync_d sync_e sync_f sync_g sync_h sync_i sync_j") {
		common = append(common, []string{hook, "50"})
	}
	const (
		renewal = "woocommerce_scheduled_subscription_payment"
		retry   = "woocommerce_scheduled_subscription_payment_retry"
	)
	// In a fixed order, so a report has them in the same places every time.
	renewals := answer{text: "GROUP BY hook ORDER BY hook LIMIT", rows: [][]string{{renewal, "7"}, {retry, "2"}}}
	top := answer{text: "ORDER BY COUNT(*) DESC", rows: common}
	total := answer{text: "SELECT COUNT(*) FROM `" + table + "`", rows: [][]string{{"509"}}}
	fail := func(a answer) answer { return answer{text: a.text, err: errTimedOut} }
	found := []string{"critical charge customers " + renewal, "critical charge customers " + retry}
	const waiting = "medium run scheduled actions"
	for _, c := range []struct {
		name     string
		answers  []answer
		effects  []string
		warnings []string
	}{
		{"behind ten more common hooks", []answer{renewals, top, total}, append(slices.Clone(found), waiting), nil},
		{"no total", []answer{renewals, top, fail(total)}, found, []string{"could not count scheduled actions: timed out"}},
		{"no most common hooks", []answer{renewals, fail(top), total}, append(slices.Clone(found), waiting),
			[]string{"could not group scheduled actions: timed out"}},
		{"no renewals", []answer{fail(renewals), top, total}, []string{waiting},
			[]string{"could not count scheduled subscription payments: timed out"}},
	} {
		res := detectOn(t, schema, c.answers...)
		if got := effects(res, table); !slices.Equal(got, c.effects) {
			t.Errorf("%s: side effects %q, want %q", c.name, got, c.effects)
		}
		var warnings []string
		for _, w := range res.Warnings {
			if !strings.HasPrefix(w, "skipped ") {
				warnings = append(warnings, w)
			}
		}
		if !slices.Equal(warnings, c.warnings) {
			t.Errorf("%s: warnings %q, want %q", c.name, warnings, c.warnings)
		}
	}
	res := detectOn(t, schema, renewals, top, total)
	for _, se := range res.SideEffects {
		if se.Item == renewal && (se.Count != 7 || se.Summary != "7 subscription renewal payments are scheduled; staging would try to charge customers when they fall due") {
			t.Errorf("the renewals: %+v", se)
		}
	}
}

// TestGatewayOrder checks that a shop's live payment gateways are listed by the
// names of their settings, whatever order the server gives them in. The one in
// test mode isn't listed.
func TestGatewayOrder(t *testing.T) {
	tables := map[string][]string{"wp_wc_orders": {"id"}}
	wpTables("wp_", tables)
	const live = `{"enabled":"yes","testmode":"no"}`
	res := detectOn(t, schemaOf(tables), answer{text: "woocommerce-ppcp-settings", rows: [][]string{
		{"woocommerce_stripe_settings", live}, {"woocommerce_klarna_settings", `{"enabled":"yes","testmode":"yes"}`},
		{"woocommerce-ppcp-settings", live}, {"woocommerce_braintree_settings", live}}})
	var got []string
	for _, se := range res.SideEffects {
		if se.Label == "take live payments" {
			got = append(got, se.Item)
		}
	}
	want := []string{"woocommerce-ppcp-settings", "woocommerce_braintree_settings", "woocommerce_stripe_settings"}
	if !slices.Equal(got, want) {
		t.Errorf("live gateways %q, want %q", got, want)
	}
}

// TestMagentoScopes checks that a payment method is judged scope by scope, with
// what each scope inherits, whatever order the settings come in.
func TestMagentoScopes(t *testing.T) {
	schema := schemaOf(map[string][]string{
		"core_config_data": {"config_id", "scope", "scope_id", "path", "value"},
		"eav_attribute":    {"attribute_id"},
		"sales_order":      {"entity_id"},
	})
	set := func(scope, id, setting, value string) []string {
		return []string{"payment/card/" + setting, value, scope, id}
	}
	for _, c := range []struct {
		name string
		rows [][]string
		live bool
	}{
		{"live at the default scope, sandbox at a website", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "0"), set("websites", "1", "sandbox_flag", "1")}, true},
		{"sandbox at the default scope, live at a website", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "1"), set("websites", "1", "sandbox_flag", "0")}, true},
		{"one website in sandbox, one live", [][]string{
			set("websites", "1", "active", "1"), set("websites", "1", "sandbox_flag", "1"),
			set("websites", "2", "active", "1"), set("websites", "2", "sandbox_flag", "0")}, true},
		{"off but live at the default scope, on in sandbox at a website", [][]string{
			set("default", "0", "active", "0"), set("default", "0", "environment", "production"),
			set("websites", "1", "active", "1"), set("websites", "1", "environment", "sandbox")}, false},
		{"on at a website, live at a store view", [][]string{
			set("websites", "1", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"live at a website, on at a store view", [][]string{
			set("websites", "1", "sandbox_flag", "0"), set("stores", "1", "active", "1")}, true},
		{"on at the default scope, live at a store view", [][]string{
			set("default", "0", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"sandbox at the default scope, live at a store view", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		// The store view may belong to another website than the one in sandbox.
		{"off but live at the default scope, in sandbox at a website, on at a store view", [][]string{
			set("default", "0", "active", "0"), set("default", "0", "sandbox_flag", "0"),
			set("websites", "1", "sandbox_flag", "1"), set("stores", "1", "active", "1")}, true},
		{"live at the default scope alone", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "0")}, true},
		{"live at a website alone", [][]string{
			set("websites", "1", "active", "1"), set("websites", "1", "sandbox_flag", "0")}, true},
		{"live at a store view alone", [][]string{
			set("stores", "1", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"live at a scope of another name alone", [][]string{
			set("groups", "1", "active", "1"), set("groups", "1", "sandbox_flag", "0")}, true},
	} {
		want := []string{}
		if c.live {
			want = append(want, "payment/card")
		}
		backwards := slices.Clone(c.rows)
		slices.Reverse(backwards)
		for order, rows := range map[string][][]string{"in order": c.rows, "backwards": backwards} {
			got := []string{}
			for _, se := range detectOn(t, schema, answer{text: "path LIKE 'payment/%'", rows: rows}).SideEffects {
				if se.Label == "take live payments" {
					got = append(got, se.Item)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s, rows %s: live methods %q, want %q", c.name, order, got, want)
			}
		}
	}
}

// TestFailedReads fails each statement the checks send, one at a time, on
// databases that give every side effect there is. What the failure loses is
// never above the severity the read says it could hide, and critical where a
// key to look up is lost, since its value could be a live secret. The warnings
// keep their words.
func TestFailedReads(t *testing.T) {
	type read struct {
		text    string // in the statement, or in its arguments
		hides   model.Severity
		warning string
	}
	const (
		none, medium   = model.SeverityNone, model.SeverityMedium
		high, critical = model.SeverityHigh, model.SeverityCritical
		options        = "could not read settings from wp_options: timed out"
		network        = "could not read settings from wp_sitemeta: timed out"
	)
	for _, c := range []struct {
		name     string
		tables   map[string][]string
		settings map[string]string
		answers  []answer
		effects  int
		reads    []read
	}{
		// Only an option's version says that WooCommerce is there.
		{"WordPress", map[string][]string{
			"wp_options":                 {"option_name", "option_value"},
			"wp_posts":                   {"post_type", "post_status", "post_title", "ID"},
			"wp_postmeta":                {"post_id", "meta_key", "meta_value"},
			"wp_sitemeta":                {"meta_key", "meta_value"},
			"wp_wc_webhooks":             {"status"},
			"wp_actionscheduler_actions": {"hook", "status"},
		}, map[string]string{
			"wp_options/woocommerce_version":      "9.4.0",
			"wp_options/wp_mail_smtp":             `{"mail":{"mailer":"smtp"}}`,
			"wp_options/cron":                     `{"1700000000":{"updraft_backup":{"a1":{"schedule":"daily"}}},"version":2}`,
			"wp_options/ops_recipient":            "ops@fixture-store.gr",
			"wp_options/jetpack_private_options":  `{"blog_token":"x"}`,
			"wp_sitemeta/updraft_service":         "s3",
			"wp_sitemeta/active_sitewide_plugins": "woocommerce-shipping/woocommerce-shipping.php",
			"wp_sitemeta/fluentmail-settings":     `{"connections":"smtp"}`,
		}, []answer{
			{text: "woocommerce-ppcp-settings", rows: [][]string{{"woocommerce_stripe_settings", `{"enabled":"yes","testmode":"no"}`}}},
			{text: "FROM `wp_wc_webhooks`", rows: [][]string{{"2"}}},
			{text: "hook LIKE", rows: [][]string{{"woocommerce_scheduled_subscription_payment", "7"}}},
			{text: "SELECT COUNT(*) FROM `wp_actionscheduler_actions`", rows: [][]string{{"9"}}},
			{text: "SELECT option_name FROM", rows: [][]string{{"ops_recipient"}}},
			{text: "wpcf7_contact_form", rows: [][]string{{"3"}}},
			{text: "LIMIT 50", rows: [][]string{{"woocommerce_wc_memberships_ending_settings", `{"enabled":"yes"}`}}},
		}, 13, []read{
			{"db_version", critical, options},
			{"FROM `wp_options` WHERE `option_name` IN (?,?,?,?,?,?,?) wp_mail_smtp", critical, options},
			{"woocommerce-ppcp-data-common", high, options},
			{"OR option_value LIKE '%key%' OR option_value LIKE '%secret%' OR option_value LIKE '%token%' OR option_value LIKE '%pass%') ORDER BY", critical,
				"could not read WooCommerce payment settings: timed out"},
			{"FROM `wp_wc_webhooks`", high, "could not count webhooks: timed out"},
			{"hook LIKE", critical, "could not count scheduled subscription payments: timed out"},
			{"SELECT COUNT(*) FROM `wp_actionscheduler_actions`", medium, "could not count scheduled actions: timed out"},
			{"ORDER BY COUNT(*) DESC, hook LIMIT 10", none, "could not group scheduled actions: timed out"},
			{") cron ", high, options},
			{"FROM `wp_sitemeta` WHERE `meta_key` IN (?) updraft_service", high, network},
			{"woocommerce_new_order_settings", none, options}, // each email is on unless a setting turns it off
			{"%recipient%", medium, "could not read the recipient settings of wp_options"},
			{"ops_recipient", medium, options},
			{"wpcf7_contact_form", medium, "could not count the Contact Form 7 forms of wp_posts"},
			{"!_memberships!_", high, "could not read the WooCommerce Memberships emails of wp_options"},
			{"active_sitewide_plugins", high, network},
			{"jetpack_private_options", high, options},
			{"FROM `wp_sitemeta` WHERE `meta_key` IN (?,?,?,?,?,?,?) wp_mail_smtp", critical, network},
		}},
		{"Magento", map[string][]string{
			"core_config_data":        {"path", "value", "scope", "scope_id"},
			"eav_attribute":           {"attribute_id", "attribute_code", "entity_type_id"},
			"eav_entity_type":         {"entity_type_id", "entity_type_code"},
			"customer_entity_varchar": {"attribute_id", "value"},
			"sales_order":             {"entity_id", "send_email", "email_sent"},
			"sales_invoice":           {"entity_id", "send_email", "email_sent"},
			"store":                   {"store_id"},
			"cron_schedule":           {"job_code", "status"},
		}, nil, []answer{
			{text: "attribute_code", rows: [][]string{{"5", "firstname"}}},
			{text: "path LIKE 'payment/%'", rows: [][]string{{"payment/card/active", "1", "default", "0"}, {"payment/card/sandbox_flag", "0", "default", "0"}}},
			{text: "send_email = 1", rows: [][]string{{"4"}}},
			{text: "SELECT COUNT(*) FROM `cron_schedule`", rows: [][]string{{"6"}}},
		}, 5, []read{
			{"FROM `store`", none, ""},
			{"attribute_code", critical, "could not read Magento attribute codes: timed out"},
			{"OR path IN ('paypal/wpp/sandbox_flag', 'payment/mollie_general/enabled', 'payment/mollie_general/type', 'buckaroo_magento2/account/active') LIMIT", high,
				"could not read Magento payment settings: timed out"},
			{"WHERE path = ? system/smtp/disable", medium, "could not read Magento's email setting: timed out"},
			{"FROM `sales_order` WHERE send_email = 1", high, "could not count queued order emails: timed out"},
			{"FROM `sales_invoice` WHERE send_email = 1", high, "could not count queued invoice emails: timed out"},
			{"SELECT COUNT(*) FROM `cron_schedule`", medium, "could not count pending cron jobs: timed out"},
			{"ORDER BY COUNT(*) DESC, job_code LIMIT 5", none, ""},
		}},
		{"Laravel", map[string][]string{"migrations": {"migration", "batch"}, "jobs": {"queue", "payload"}}, nil, []answer{
			{text: "SELECT COUNT(*) FROM `jobs`", rows: [][]string{{"8"}}},
		}, 1, []read{
			{"FROM `migrations`", none, ""},
			{"SELECT COUNT(*) FROM `jobs`", medium, "could not count queued jobs: timed out"},
			{"ORDER BY COUNT(*) DESC, queue LIMIT 5", none, ""},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			schema := schemaOf(c.tables)
			for _, tab := range schema.Tables {
				for _, col := range tab.Columns {
					tab.Indexes = append(tab.Indexes, model.Index{Name: col.Name, Columns: []string{col.Name}, SubParts: []int{0}, Type: "BTREE"})
				}
			}
			detect := func(failing int, partway bool) (*Result, []string) {
				server := &fakeServer{answers: c.answers, settings: c.settings, failing: failing, partway: partway}
				db := sql.OpenDB(server)
				defer db.Close()
				return Detect(context.Background(), db, schema, "auto", time.Minute), server.sent
			}
			whole, sent := detect(0, false)
			if len(whole.SideEffects) != c.effects || len(whole.Warnings) > 0 || len(whole.Unfinished) > 0 {
				t.Fatalf("with every read: %d side effects, want %d, warnings %q and unfinished %v", len(whole.SideEffects), c.effects, whole.Warnings, whole.Unfinished)
			}
			if len(sent) != len(c.reads) {
				t.Fatalf("%d statements sent, want %d:\n%s", len(sent), len(c.reads), strings.Join(sent, "\n"))
			}
			for i, r := range c.reads {
				if !strings.Contains(sent[i], r.text) {
					t.Fatalf("statement %d doesn't hold %q: %s", i+1, r.text, sent[i])
				}
				var warnings []string
				if r.warning != "" {
					warnings = []string{r.warning}
				}
				var unfinished []model.Unfinished
				if r.hides != none {
					unfinished = []model.Unfinished{{What: "platform read", CouldHide: r.hides, Why: "timed out"}}
				}
				for _, partway := range []bool{false, true} {
					res, _ := detect(i+1, partway)
					name := fmt.Sprintf("%q fails, after its rows %t", r.text, partway)
					if !slices.Equal(res.Warnings, warnings) {
						t.Errorf("%s: warnings %q, want %q", name, res.Warnings, warnings)
					}
					if !slices.Equal(res.Unfinished, unfinished) {
						t.Errorf("%s: unfinished %v, want %v", name, res.Unfinished, unfinished)
					}
					for _, se := range whole.SideEffects {
						if !slices.ContainsFunc(res.SideEffects, func(o model.SideEffect) bool {
							return o.Severity == se.Severity && o.Label == se.Label && o.Table == se.Table && o.Item == se.Item
						}) && se.Severity > r.hides {
							t.Errorf("%s: %q, a %s side effect, is lost, and the read says it could hide %s", name, se.Label, se.Severity, r.hides)
						}
					}
					if key := lostKey(whole, res); key != "" && r.hides != critical {
						t.Errorf("%s: the key %s is lost, and the read says it could hide %s", name, key, r.hides)
					}
				}
			}
		})
	}
}

// TestRecipientCount checks that the count of recipient settings says "at
// least" when a site's names fill the read, whatever the next site has, and
// not when they are one short of it.
func TestRecipientCount(t *testing.T) {
	tables := map[string][]string{}
	wpTables("wp_", tables)
	wpTables("wp_2_", tables)
	schema := schemaOf(tables)
	for _, tab := range schema.Tables {
		tab.Indexes = append(tab.Indexes, model.Index{Name: "option_name", Columns: []string{"option_name"}, SubParts: []int{0}, Type: "BTREE"})
	}
	for first, want := range map[int]string{
		499: "500 plugin settings on 2 sites send",
		500: "at least 501 plugin settings on 2 sites send",
	} {
		server := &fakeServer{settings: map[string]string{}}
		for table, n := range map[string]int{"wp_options": first, "wp_2_options": 1} {
			names := answer{text: "SELECT option_name FROM `" + table + "`"}
			for i := range n {
				name := fmt.Sprintf("plugin_%03d_recipient", i)
				names.rows = append(names.rows, []string{name})
				server.settings[table+"/"+name] = "ops@fixture-store.gr"
			}
			server.answers = append(server.answers, names)
		}
		db := sql.OpenDB(server)
		defer db.Close()
		var got []string
		for _, se := range Detect(context.Background(), db, schema, "auto", time.Minute).SideEffects {
			got = append(got, se.Summary)
		}
		if len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("%d names at the first site: %q, want %q", first, got, want)
		}
	}
}

// lostKey returns a key that one result has the scan look up, or names, and the
// other doesn't.
func lostKey(whole, res *Result) string {
	for table, m := range whole.Meta {
		other := res.Meta[table]
		if other == nil {
			return table
		}
		for _, k := range m.Probe {
			if !slices.Contains(other.Probe, k) {
				return table + "/" + k
			}
		}
		if m.Label != nil && m.Label("5") != other.Label("5") {
			return table + "/5"
		}
	}
	return ""
}

// TestTooManySettings checks that settings past the most a check reads aren't
// passed as if they had been read. WooCommerce's read takes those that name a
// mode first, so what is left behind them can't be a live gateway.
func TestTooManySettings(t *testing.T) {
	shop := map[string][]string{"wp_wc_orders": {"id"}}
	wpTables("wp_", shop)
	const (
		methods = "read only the first 100,000 payment settings of core_config_data, so a live payment method can be missing from this report"
		modes   = "read only the first 2,000 WooCommerce settings of wp_options that name a mode, so a live payment gateway can be missing from this report"
		keys    = "read only the first 2,000 WooCommerce settings of wp_options that name a mode or hold a key, so a service with a key and no mode can be missing from this report"
	)
	carrier := func(mode string) []string { return []string{"woocommerce_carrier_settings", `{"enabled":"no"}`, mode} }
	for _, c := range []struct {
		name      string
		tables    map[string][]string
		text      string // in the statement
		rows      int
		row, last []string
		want      string
		hides     model.Severity // for the gate
	}{
		{"Magento, as many as are read", magentoShop("", map[string][]string{}), "LIMIT 100001", 100000, []string{"payment/card/active", "0", "stores", "1"}, nil, "", 0},
		{"Magento, one more", magentoShop("", map[string][]string{}), "LIMIT 100001", 100001, []string{"payment/card/active", "0", "stores", "1"}, nil, methods, model.SeverityHigh},
		{"WooCommerce, as many as are read", shop, "DESC, option_name LIMIT 2001", 2000, carrier("1"), nil, "", 0},
		{"WooCommerce, one more", shop, "DESC, option_name LIMIT 2001", 2001, carrier("1"), nil, modes, model.SeverityCritical},
		{"WooCommerce, one more that names no mode", shop, "DESC, option_name LIMIT 2001", 2001, carrier("1"), carrier("0"), keys, model.SeverityNone},
	} {
		rows := slices.Repeat([][]string{c.row}, c.rows)
		if c.last != nil {
			rows[c.rows-1] = c.last
		}
		res := detectOn(t, schemaOf(c.tables), answer{text: c.text, rows: rows})
		var warnings []string
		for _, w := range res.Warnings {
			if strings.HasPrefix(w, "read only") {
				warnings = append(warnings, w)
			}
		}
		var want []string
		var unfinished []model.Unfinished
		if c.want != "" {
			want = []string{c.want}
		}
		if c.hides > model.SeverityNone {
			unfinished = []model.Unfinished{{What: "platform read", CouldHide: c.hides, Why: "too many rows"}}
		}
		if !slices.Equal(warnings, want) || !slices.Equal(res.Unfinished, unfinished) {
			t.Errorf("%s: warnings %q and unfinished %v, want %q and %v", c.name, warnings, res.Unfinished, want, unfinished)
		}
	}
}

// TestWithoutIndexes checks a WordPress whose tables lost their indexes, as a
// bad import leaves them. The options are read all the same. A count of the
// Contact Form 7 forms would read all of two big tables, so it's skipped, with a
// warning, and counts for the gate.
func TestWithoutIndexes(t *testing.T) {
	schema := schemaOf(map[string][]string{
		"wp_options":  {"option_name", "option_value"},
		"wp_posts":    {"ID", "post_type", "post_status", "post_title"},
		"wp_postmeta": {"post_id", "meta_key", "meta_value"},
	})
	server := &fakeServer{
		settings: map[string]string{"wp_options/woocommerce_version": "9.4.0", "wp_options/ops_recipient": "ops@fixture-store.gr"},
		answers: []answer{
			{text: "SELECT option_name FROM", rows: [][]string{{"ops_recipient"}}},
			{text: "LIMIT 50", rows: [][]string{{"woocommerce_wc_memberships_ending_settings", `{"enabled":"yes"}`}}},
		},
	}
	db := sql.OpenDB(server)
	defer db.Close()
	res := Detect(context.Background(), db, schema, "auto", time.Minute)
	if got, want := effects(res, "wp_options"), []string{"high email members", "medium email store staff woocommerce_new_order_settings", "medium email staff"}; !slices.Equal(got, want) {
		t.Errorf("side effects %q, want %q", got, want)
	}
	if want := []string{"skipped the Contact Form 7 check of wp_posts: no index on post_type or on post_id of wp_postmeta"}; !slices.Equal(res.Warnings, want) {
		t.Errorf("warnings %q, want %q", res.Warnings, want)
	}
	if want := []model.Unfinished{{What: "platform read", CouldHide: model.SeverityMedium, Why: "no index"}}; !slices.Equal(res.Unfinished, want) {
		t.Errorf("unfinished %v, want %v", res.Unfinished, want)
	}

	// The warning names the index to make.
	posts, meta := schema.Table("wp_posts"), schema.Table("wp_postmeta")
	types := []model.Index{{Name: "type_status", Columns: []string{"post_type"}}}
	ids := []model.Index{{Name: "post_id", Columns: []string{"post_id"}}}
	for _, c := range []struct {
		posts, meta []model.Index
		want        []string
	}{
		{types, nil, []string{"skipped the Contact Form 7 check of wp_posts: no index on post_id of wp_postmeta"}},
		{nil, ids, []string{"skipped the Contact Form 7 check of wp_posts: no index on post_type"}},
		{types, ids, nil},
	} {
		posts.Indexes, meta.Indexes = c.posts, c.meta
		if got := Detect(context.Background(), db, schema, "auto", time.Minute).Warnings; !slices.Equal(got, c.want) {
			t.Errorf("warnings %q, want %q", got, c.want)
		}
	}
}
