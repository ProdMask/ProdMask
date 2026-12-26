package preset

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// cronOption is a cron option as WordPress writes it: its events, and then its
// version.
func cronOption(events ...string) string {
	return fmt.Sprintf("a:%d:{", len(events)+1) + strings.Join(events, "") + `s:7:"version";i:2;}`
}

// cronEvent is one event of it. args are serialized.
func cronEvent(at int, hook, args string) string {
	return fmt.Sprintf(`i:%d;a:1:{s:%d:"%s";a:1:{s:32:"40cd750bba9870f18aada2478b24840a";a:3:{s:8:"schedule";s:5:"daily";s:4:"args";%ss:8:"interval";i:86400;}}}`,
		at, len(hook), hook, args)
}

// TestLongCron checks a cron option that a read cuts, and one with more values
// than the parser walks: the server is then asked for the hooks the check
// names, wherever they stand, and the count of events says "at least".
func TestLongCron(t *testing.T) {
	tables := map[string][]string{}
	wpTables("wp_", tables)
	schema := schemaOf(tables)
	const asks = "WHERE option_name = 'cron'"
	many := make([]string, 1000)
	for i := range many {
		many[i] = cronEvent(1700000000+60*i, "fixture_cleanup", "a:0:{}")
	}
	var numbers strings.Builder
	for i := range 5200 {
		fmt.Fprintf(&numbers, "i:%d;i:7;", i)
	}
	backup := cronEvent(1800000000, "updraft_backup", "a:0:{}")
	summaries := cronEvent(1690000000, "wpforms_email_summaries_cron", "a:0:{}")
	cut := cronOption(append(slices.Clone(many), backup)...)[:65535]
	full := cronOption(cronEvent(1700000000, "fixture_sync", "a:1:{i:0;a:5200:{"+numbers.String()+"}}"), backup)
	if len(full) >= 65535 {
		t.Fatalf("an option of %d characters is cut", len(full))
	}
	found := func(hooks string) answer { return answer{text: asks, rows: [][]string{strings.Fields(hooks)}} }
	for _, c := range []struct {
		name, cron string
		answers    []answer
		asked      bool
		lead       string // the start of the events' own line
		backups    bool
		warnings   []string
		unfinished []model.Unfinished
	}{
		{"a short one", cronOption(many[0], backup), nil, false, "2 WP-Cron events would run on staging, including UpdraftPlus backups", true, nil, nil},
		{"no events", cronOption(), nil, false, "", false, nil, nil},
		{"cut, with backups later", cut, []answer{found("1 0 0 0 0 0")}, true, "at least ", true, nil, nil},
		{"cut, with nothing later", cut, []answer{found("0 0 0 0 0 0")}, true, "at least ", false, nil, nil},
		{"more values than the parser walks", full, []answer{found("1 0 0 0 0 0")}, true,
			"at least 1 WP-Cron event would run on staging, including UpdraftPlus backups", true, nil, nil},
		{"tracking later, which is off", cut, []answer{found("0 0 0 1 0 0")}, true, "at least ", false, nil, nil},
		{"a failed search", cronOption(append([]string{summaries}, many...)...)[:65535], []answer{{text: asks, err: errTimedOut}}, true, "at least ", false,
			[]string{"could not look through the scheduled events of wp_options: timed out"},
			[]model.Unfinished{{What: "platform read", CouldHide: model.SeverityHigh, Why: "timed out"}}},
	} {
		server := &fakeServer{answers: c.answers, settings: map[string]string{"wp_options/cron": c.cron, "wp_options/updraft_service": "s3"}}
		db := sql.OpenDB(server)
		res := Detect(context.Background(), db, schema, "auto", time.Minute)
		db.Close()
		// An underscore in a hook's name stands for itself.
		if asked := slices.ContainsFunc(server.sent, func(q string) bool { return strings.Contains(q, asks) && strings.Contains(q, ` %"updraft!_backup% `) }); asked != c.asked {
			t.Errorf("%s: asks the server for the hooks: %t, want %t", c.name, asked, c.asked)
		}
		lead, backups := "", false
		for _, se := range res.SideEffects {
			if se.Kind == "scheduled_jobs" {
				lead = se.Lead
			}
			backups = backups || se.Label == "upload backups" && se.Severity == model.SeverityHigh
		}
		if !strings.HasPrefix(lead, c.lead) || (c.lead == "") != (lead == "") || backups != c.backups {
			t.Errorf("%s: %q and backups %t, want %q and %t", c.name, lead, backups, c.lead, c.backups)
		}
		if strings.Contains(lead, "WooCommerce usage tracking") {
			t.Errorf("%s: names tracking, which is off: %q", c.name, lead)
		}
		if c.warnings != nil && !strings.Contains(lead, "WPForms email summaries") {
			t.Errorf("%s: loses a hook the events name: %q", c.name, lead)
		}
		var warnings []string
		for _, w := range res.Warnings {
			if !strings.HasPrefix(w, "skipped ") {
				warnings = append(warnings, w)
			}
		}
		if !slices.Equal(warnings, c.warnings) || !slices.Equal(res.Unfinished, c.unfinished) {
			t.Errorf("%s: warnings %q and unfinished %v, want %q and %v", c.name, warnings, res.Unfinished, c.warnings, c.unfinished)
		}
	}
}

// TestWooAccounts checks the gateways that keep their mode outside
// woocommerce_<gateway>_settings: each is named where the shop is connected to a
// live account, and nowhere else. The keys it stores are looked up in any case.
func TestWooAccounts(t *testing.T) {
	const (
		paypal = "woocommerce-ppcp-data-common"
		square = "wc_square_settings"
		tokens = "wc_square_access_tokens"
		mollie = "mollie-payments-for-woocommerce_live_api_key"
		test   = "mollie-payments-for-woocommerce_test_mode_enabled"
	)
	tables := map[string][]string{}
	wpTables("wp_", tables)
	schema := schemaOf(tables)
	for _, c := range []struct {
		name     string
		settings map[string]string
		want     string
	}{
		{"none", nil, ""},
		{"PayPal, live", map[string]string{paypal: `a:2:{s:18:"merchant_connected";b:1;s:16:"sandbox_merchant";b:0;}`}, "PayPal Payments " + paypal},
		{"PayPal, live, as JSON", map[string]string{paypal: `{"merchant_connected":true,"sandbox_merchant":false}`}, "PayPal Payments " + paypal},
		{"PayPal, in sandbox", map[string]string{paypal: `a:2:{s:18:"merchant_connected";b:1;s:16:"sandbox_merchant";b:1;}`}, ""},
		{"PayPal, not connected", map[string]string{paypal: `a:2:{s:18:"merchant_connected";b:0;s:16:"sandbox_merchant";b:0;}`}, ""},
		{"PayPal, disconnected by a copy", map[string]string{paypal: `a:2:{s:18:"merchant_connected";s:0:"";s:16:"sandbox_merchant";b:0;}`}, ""},
		{"Square, live", map[string]string{tokens: `a:1:{s:10:"production";s:1:"x";}`, square: `a:1:{s:14:"enable_sandbox";s:2:"no";}`}, "Square " + square},
		{"Square, live by default", map[string]string{tokens: `a:1:{s:10:"production";s:1:"x";}`}, "Square " + square},
		{"Square, with a sandbox token alone", map[string]string{tokens: `a:1:{s:7:"sandbox";s:1:"x";}`, square: `a:1:{s:14:"enable_sandbox";s:2:"no";}`}, ""},
		{"Square, in sandbox", map[string]string{tokens: `a:1:{s:7:"sandbox";s:1:"x";}`, square: `a:1:{s:14:"enable_sandbox";s:3:"yes";}`}, ""},
		{"Square, in sandbox, with its live token kept", map[string]string{tokens: `a:2:{s:10:"production";s:1:"x";s:7:"sandbox";s:1:"x";}`, square: `a:1:{s:14:"enable_sandbox";s:3:"yes";}`}, ""},
		{"Square, no token", map[string]string{tokens: `a:1:{s:10:"production";s:0:"";}`, square: `a:1:{s:14:"enable_sandbox";s:2:"no";}`}, ""},
		{"Mollie, live", map[string]string{mollie: "live_x", test: "no"}, "Mollie " + mollie},
		{"Mollie, live by default", map[string]string{mollie: "live_x"}, "Mollie " + mollie},
		{"Mollie, in test mode", map[string]string{mollie: "live_x", test: "yes"}, ""},
		{"Mollie, with another word for a key", map[string]string{mollie: "none"}, ""},
		{"Mollie, no live key", map[string]string{test: "no"}, ""},
	} {
		server := &fakeServer{settings: map[string]string{"wp_options/woocommerce_version": "9.4.0"}}
		for k, v := range c.settings {
			server.settings["wp_options/"+k] = v
		}
		db := sql.OpenDB(server)
		res := Detect(context.Background(), db, schema, "auto", time.Minute)
		db.Close()
		var got []string
		for _, se := range res.SideEffects {
			if se.Kind == "payments" {
				name, ok := strings.CutSuffix(se.Lead, " is connected in live mode")
				if !ok || se.Severity != model.SeverityHigh || se.Table != "wp_options" {
					t.Errorf("%s: %+v", c.name, se)
				}
				got = append(got, name+" "+se.Item)
			}
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		for _, keys := range []string{paypal, tokens, mollie} {
			if probed, stored := slices.Contains(res.Meta["wp_options"].Probe, keys), c.settings[keys] != ""; probed != stored {
				t.Errorf("%s: %s is looked up for secrets: %v, want %v", c.name, keys, probed, stored)
			}
		}
	}
}

// TestWooGateways checks the gateways that keep their settings in
// woocommerce_<gateway>_settings: those that are on in live mode, those that hold
// a key where nothing the scan knows names a mode, which a warning names once for
// all the sites, and PayPal's settings of before its plugin moved to new ones.
func TestWooGateways(t *testing.T) {
	const (
		old, common = "woocommerce-ppcp-settings", "wp_options/woocommerce-ppcp-data-common"
		moved       = "wp_options/woocommerce_ppcp-settings-migration-is-done"
		live        = `{"enabled":"1","sandbox_on":"","client_id":"x"}`
		unknown     = "could not tell whether these WooCommerce services that hold keys are live, since no setting the scan knows names their mode: "
		rest        = ". --fail-on doesn't count them. In a copy, switch off any that could do something real, such as take a payment"
	)
	tables := map[string][]string{}
	wpTables("wp_", tables)
	wpTables("wp_2_", tables)
	schema := schemaOf(tables)
	for _, name := range []string{"wp_options", "wp_2_options"} {
		tab := schema.Table(name)
		tab.Indexes = append(tab.Indexes, model.Index{Name: "option_name", Columns: []string{"option_name"}, SubParts: []int{0}, Type: "BTREE"})
	}
	for _, c := range []struct {
		name     string
		rows     [][]string        // what the statement for gateways gives, at each site
		settings map[string]string // other options
		live     string
		warning  string // between unknown and rest
	}{
		{"on, live", [][]string{{"woocommerce_stripe_settings", `{"enabled":"yes","testmode":"no","secret_key":"x"}`}}, nil, "woocommerce_stripe_settings", ""},
		{"on, in test mode", [][]string{{"woocommerce_stripe_settings", `{"enabled":"yes","testmode":"yes","secret_key":"x"}`}}, nil, "", ""},
		{"on, with a key and no mode", [][]string{{"woocommerce_razorpay_settings", `{"enabled":"yes","title":"Cards","key_id":"fixture-id","key_secret":"fixture-secret"}`}}, nil, "", "razorpay"},
		{"the same, off", [][]string{{"woocommerce_razorpay_settings", `{"enabled":"no","key_id":"fixture-id","key_secret":"fixture-secret"}`}}, nil, "", ""},
		{"on, with its key left empty", [][]string{{"woocommerce_razorpay_settings", `{"enabled":"yes","key_id":"","key_secret":""}`}}, nil, "", ""},
		{"no key and no mode", [][]string{{"woocommerce_bacs_settings", `{"enabled":"yes","title":"Bank transfer","keywords":"by bank or in cash","save_token":"no"}`}}, nil, "", ""},
		{"a key, and no switch", [][]string{{"woocommerce_maxmind_geolocation_settings", `{"license_key":"fixture-licence"}`}}, nil, "", ""},
		{"two, in any order", [][]string{{"woocommerce_razorpay_settings", `{"enabled":"yes","key_secret":"fixture-secret"}`}, {"woocommerce_fedex_settings", `{"enabled":"yes","api":{"apiPassword":"fixture-password"}}`}},
			nil, "", "fedex and razorpay"},
		{"PayPal before its move, live", [][]string{{old, live}}, nil, old, ""},
		{"PayPal's old settings after the move, in sandbox", [][]string{{old, live}}, map[string]string{common: `{"merchant_connected":true,"sandbox_merchant":true}`}, "", ""},
		{"PayPal's old settings after the move, live", [][]string{{old, live}}, map[string]string{common: `{"merchant_connected":true,"sandbox_merchant":false}`},
			"woocommerce-ppcp-data-common", ""},
		{"PayPal's old settings after the move, disconnected", [][]string{{old, live}}, map[string]string{common: `{"merchant_connected":false}`, moved: "1"}, "", ""},
		{"PayPal's old settings after the move, with a key and no mode", [][]string{{old, `{"enabled":"1","client_secret":"fixture-secret"}`}},
			map[string]string{common: `{"merchant_connected":true,"sandbox_merchant":true}`}, "", ""},
		{"PayPal's new settings, not in use yet", [][]string{{old, live}}, map[string]string{common: `{"merchant_connected":false}`}, old, ""},
		{"another gateway beside PayPal's old settings", [][]string{{"woocommerce_stripe_settings", `{"enabled":"yes","testmode":"no"}`}, {old, live}},
			map[string]string{common: `{"merchant_connected":true,"sandbox_merchant":true}`}, "woocommerce_stripe_settings", ""},
	} {
		settings := map[string]string{"wp_options/woocommerce_version": "9.4.0", "wp_2_options/woocommerce_version": "9.4.0"}
		for k, v := range c.settings {
			settings[k] = v
			settings[strings.Replace(k, "wp_", "wp_2_", 1)] = v
		}
		db := sql.OpenDB(&fakeServer{settings: settings, answers: []answer{{text: "OR option_name = 'woocommerce-ppcp-settings'", rows: c.rows}}})
		res := Detect(context.Background(), db, schema, "auto", time.Minute)
		db.Close()
		for _, table := range []string{"wp_options", "wp_2_options"} {
			var got []string
			for _, se := range res.SideEffects {
				if se.Kind == "payments" && se.Table == table {
					got = append(got, se.Item)
				}
			}
			if strings.Join(got, ", ") != c.live {
				t.Errorf("%s: live at %s %q, want %q", c.name, table, got, c.live)
			}
			probed := slices.Contains(res.Meta[table].Probe, c.rows[0][0])
			if want := c.live != "" || c.warning != "" || c.name == "on, in test mode" || c.rows[0][0] == old; probed != want {
				t.Errorf("%s: its keys at %s get checked for secrets: %t, want %t", c.name, table, probed, want)
			}
		}
		var want []string
		if c.warning != "" {
			want = []string{unknown + c.warning + rest}
		}
		if !slices.Equal(res.Warnings, want) {
			t.Errorf("%s: warnings %q, want %q", c.name, res.Warnings, want)
		}
	}
}

// TestWooEmails checks what the report says of WooCommerce's own emails, each of
// which is on until a setting turns it off.
func TestWooEmails(t *testing.T) {
	tables := map[string][]string{}
	wpTables("wp_", tables)
	wpTables("wp_2_", tables)
	schema := schemaOf(tables)
	staff := []string{"woocommerce_new_order_settings", "woocommerce_cancelled_order_settings", "woocommerce_failed_order_settings"}
	customers := []string{"woocommerce_customer_on_hold_order_settings", "woocommerce_customer_processing_order_settings",
		"woocommerce_customer_completed_order_settings", "woocommerce_customer_refunded_order_settings"}
	for _, c := range []struct {
		name string
		off  [2][]string // at each site
		want string
	}{
		{"none turned off", [2][]string{}, "WooCommerce emails store staff about new, cancelled and failed orders on 2 sites, and customers about their own; staging would email them too"},
		{"one to staff turned off at one site", [2][]string{staff[1:], staff}, "WooCommerce emails store staff about new orders, and customers about their own; staging would email them too"},
		{"those to customers turned off", [2][]string{customers, append(slices.Clone(staff[:2]), customers...)},
			"WooCommerce emails store staff about new, cancelled and failed orders on 2 sites; staging would email them too"},
		{"those to customers turned off at one site", [2][]string{nil, customers}, "WooCommerce emails store staff about new, cancelled and failed orders on 2 sites, and customers about their own; staging would email them too"},
		{"all but one to customers turned off", [2][]string{customers[:3], staff}, "WooCommerce emails store staff about new, cancelled and failed orders, and customers about their own; staging would email them too"},
		// Pro turns off the ones to staff, and gives the customers made-up addresses.
		{"those to staff turned off", [2][]string{staff, staff}, ""},
	} {
		settings := map[string]string{"wp_options/woocommerce_version": "9.4.0", "wp_2_options/woocommerce_version": "9.4.0"}
		for i, p := range []string{"wp_options/", "wp_2_options/"} {
			for _, o := range c.off[i] {
				settings[p+o] = `{"enabled":"no"}`
			}
		}
		db := sql.OpenDB(&fakeServer{settings: settings})
		res := Detect(context.Background(), db, schema, "auto", time.Minute)
		db.Close()
		got := ""
		for _, se := range res.SideEffects {
			if se.Label == "email store staff" {
				got = se.Summary
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
