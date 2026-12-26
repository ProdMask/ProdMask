package cli

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// magentoTables returns the statements that make the tables of a small Magento
// shop under a prefix.
func magentoTables(prefix string) []string {
	return []string{
		"CREATE TABLE " + prefix + "core_config_data (config_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, scope VARCHAR(8) NOT NULL DEFAULT 'default', " +
			"scope_id INT NOT NULL DEFAULT 0, path VARCHAR(255) NOT NULL, value TEXT, UNIQUE KEY scope_path (scope, scope_id, path))",
		"CREATE TABLE " + prefix + "eav_attribute (attribute_id INT NOT NULL PRIMARY KEY)",
		"CREATE TABLE " + prefix + "sales_order (entity_id INT NOT NULL PRIMARY KEY)",
	}
}

// phpArray serializes pairs of a key and a value, already serialized, as PHP does.
func phpArray(pairs ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "a:%d:{", len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		fmt.Fprintf(&b, `s:%d:"%s";%s`, len(pairs[i]), pairs[i], pairs[i+1])
	}
	return b.String() + "}"
}

// cronEvent is one event of WordPress's cron option.
func cronEvent(at int, hook, args string) string {
	return fmt.Sprintf(`i:%d;a:1:{s:%d:"%s";a:1:{s:32:"40cd750bba9870f18aada2478b24840a";a:3:{s:8:"schedule";s:5:"daily";s:4:"args";%ss:8:"interval";i:86400;}}}`,
		at, len(hook), hook, args)
}

// TestScanFindsWhatStandsElsewhere scans databases with one live thing that
// stands where the platform checks didn't look: late in WordPress's cron
// option, or in another setting than the payment method's own.
func TestScanFindsWhatStandsElsewhere(t *testing.T) {
	const options = "INSERT INTO wp_options (option_name, option_value) VALUES "
	config := func(prefix string, pairs ...string) string {
		var rows []string
		for i := 0; i < len(pairs); i += 2 {
			rows = append(rows, "('"+pairs[i]+"', '"+pairs[i+1]+"')")
		}
		return "INSERT INTO " + prefix + "core_config_data (path, value) VALUES " + strings.Join(rows, ", ")
	}
	cron := func(events ...string) string {
		return options + "('updraft_service', 's3'), ('cron', '" + fmt.Sprintf("a:%d:{", len(events)+1) + strings.Join(events, "") + `s:7:"version";i:2;}')`
	}
	var many []string
	for i := range 1000 {
		many = append(many, cronEvent(1700000000+60*i, "fixture_cleanup", "a:0:{}"))
	}
	var numbers strings.Builder
	for i := range 5200 {
		fmt.Fprintf(&numbers, "i:%d;i:7;", i)
	}
	backup := cronEvent(1800000000, "updraft_backup", "a:0:{}")
	backups := effect{Label: "upload backups", Item: "updraft_service", Severity: "high"}
	pays := func(item string) effect { return effect{Label: "take live payments", Item: item, Severity: "high"} }
	for _, c := range []struct {
		name       string
		statements []string
		want       effect
	}{
		{"long_cron", append(shopTables(), cron(append(slices.Clone(many), backup)...)), backups},
		{"many_arguments", append(shopTables(), cron(cronEvent(1700000000, "fixture_sync", "a:1:{i:0;a:5200:{"+numbers.String()+"}}"), backup)), backups},
		{"paypal_express", append(magentoTables(""), config("", "payment/paypal_express/active", "1", "paypal/wpp/sandbox_flag", "0")), pays("payment/paypal_express")},
		{"paypal_no_flag", append(magentoTables(""), config("", "payment/payflowpro/active", "1")), pays("payment/payflowpro")},
		{"adyen", append(magentoTables(""), config("", "payment/adyen_cc/active", "1", "payment/adyen_abstract/demo_mode", "0")), pays("payment/adyen_abstract")},
		{"mollie", append(magentoTables(""), config("", "payment/mollie_general/enabled", "1", "payment/mollie_general/type", "live")), pays("payment/mollie_general")},
		{"queued_invoice", append(magentoTables(""),
			"CREATE TABLE sales_invoice (entity_id INT NOT NULL PRIMARY KEY, send_email SMALLINT, email_sent SMALLINT)",
			"INSERT INTO sales_invoice VALUES (1, 1, NULL), (2, 1, 1), (3, 0, NULL)"), effect{Label: "email customers", Severity: "high", Count: 1}},
		{"mail_at_a_store", append(magentoTables(""), config("", "system/smtp/disable", "1"),
			"INSERT INTO core_config_data (scope, scope_id, path, value) VALUES ('stores', 1, 'system/smtp/disable', '0')"),
			effect{Label: "send email", Item: "system/smtp/disable", Severity: "medium"}},
		{"buckaroo", append(magentoTables(""), config("", "buckaroo_magento2/account/active", "1", "payment/buckaroo_magento2_ideal/active", "2")), pays("payment/buckaroo_magento2_ideal")},
		{"on_as_2", append(magentoTables(""), config("", "payment/zz_card/active", "2", "payment/zz_card/sandbox_flag", "0")), pays("payment/zz_card")},
		{"woo_paypal", append(shopTables(), options+"('woocommerce_ppcp-gateway_settings', '"+phpArray("enabled", `s:3:"yes";`)+"'), "+
			"('woocommerce-ppcp-data-common', '"+phpArray("merchant_connected", "b:1;", "sandbox_merchant", "b:0;", "client_secret", `s:0:"";`)+"')"),
			pays("woocommerce-ppcp-data-common")},
		{"woo_square", append(shopTables(), options+"('wc_square_settings', '"+phpArray("enable_sandbox", `s:2:"no";`)+"'), "+
			"('wc_square_access_tokens', '"+phpArray("production", `s:1:"x";`)+"')"), pays("wc_square_settings")},
		{"woo_mollie", append(shopTables(), options+"('mollie-payments-for-woocommerce_test_mode_enabled', 'no'), "+
			"('mollie-payments-for-woocommerce_live_api_key', 'live_fixture')"), pays("mollie-payments-for-woocommerce_live_api_key")},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := makeDatabase(t, "prodmask_cli_fixture_else_"+c.name, c.statements...)
			code, res, said := scanJSON(t, dsn, "--fail-on", c.want.Severity)
			if code != ExitFindings || !slices.Contains(res.SideEffects, c.want) {
				t.Errorf("status %d, want %d and %+v among %+v\n%s", code, ExitFindings, c.want, res.SideEffects, said)
			}
		})
	}
}

// TestScanSaysWhatItCannotTell scans databases where a payment service is on and
// nothing the scan knows names its mode, where PayPal is in sandbox, by the settings
// its plugin uses today or by Magento's shared one, and where a second Magento shop
// stands beside the first. The report's warnings say so. The gate counts only the
// second shop, since nothing looked at its settings, and the services' keys, which
// are findings themselves.
func TestScanSaysWhatItCannotTell(t *testing.T) {
	const options = "INSERT INTO wp_options (option_name, option_value) VALUES "
	var many []string // more settings that name a mode than one read takes
	for i := range 2100 {
		many = append(many, fmt.Sprintf("('woocommerce_carrier_%d_settings', '%s')", i, phpArray("enabled", `s:3:"yes";`, "test_mode", `s:3:"yes";`)))
	}
	unknown := func(what, names string) string {
		return "could not tell whether these " + what + " are live, since no setting the scan knows names their mode: " + names +
			". --fail-on doesn't count them. In a copy, switch off any that could do something real, such as take a payment"
	}
	for _, c := range []struct {
		name       string
		statements []string
		code       int
		want       []string
	}{
		{"woo_no_mode", append(shopTables(), options+"('woocommerce_razorpay_settings', '"+phpArray("enabled", `s:3:"yes";`, "key_secret", `s:14:"fixture-secret";`)+"'), "+
			"('woocommerce_new_order_settings', '"+phpArray("enabled", `s:2:"no";`)+"')"), ExitFindings, []string{unknown("WooCommerce services that hold keys", "razorpay")}},
		{"woo_password_or_token", append(shopTables(), options+"('woocommerce_zz_pay_settings', '"+phpArray("enabled", `s:3:"yes";`, "apiPassword", `s:14:"fixture-secret";`)+"'), "+
			"('woocommerce_zz_till_settings', '"+phpArray("enabled", `s:3:"yes";`, "access_token", `s:14:"fixture-secret";`)+"')"),
			ExitFindings, []string{unknown("WooCommerce services that hold keys", "zz_pay and zz_till")}},
		{"woo_too_many", append(shopTables(), options+strings.Join(many, ", ")), ExitError,
			[]string{"read only the first 2,000 WooCommerce settings of wp_options that name a mode, so a live payment gateway can be missing from this report"}},
		{"magento_paypal_sandbox", append(magentoTables(""),
			"INSERT INTO core_config_data (path, value) VALUES ('payment/paypal_express/active', '1'), ('paypal/wpp/sandbox_flag', '1')"), ExitOK, nil},
		{"woo_paypal_moved", append(shopTables(), options+"('woocommerce-ppcp-settings', '"+phpArray("enabled", "b:1;", "sandbox_on", "b:0;")+"'), "+
			"('woocommerce-ppcp-data-common', '"+phpArray("merchant_connected", "b:1;", "sandbox_merchant", "b:1;")+"')"), ExitOK, nil},
		{"magento_two_shops", append(append(magentoTables("a_"), magentoTables("b_")...),
			"INSERT INTO a_core_config_data (path, value) VALUES ('payment/klarna_kp/active', '1')",
			"INSERT INTO b_core_config_data (path, value) VALUES ('payment/zz_card/active', '1'), ('payment/zz_card/sandbox_flag', '0')"), ExitError,
			[]string{"this database holds 2 Magento shops, and the checks made for Magento cover only the one of a_core_config_data, not b_core_config_data",
				unknown("Magento payment methods", "klarna_kp")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := makeDatabase(t, "prodmask_cli_fixture_tell_"+c.name, c.statements...)
			code, res, said := scanJSON(t, dsn, "--fail-on", "high")
			var warnings []string
			for _, w := range res.Warnings {
				if !strings.Contains(w, "user can change") { // the tests' own login
					warnings = append(warnings, w)
				}
			}
			if code != c.code || !slices.Equal(warnings, c.want) || slices.ContainsFunc(res.SideEffects, func(e effect) bool { return e.Label == "take live payments" }) {
				t.Errorf("status %d, want %d, with warnings\n%q, want\n%q, and side effects %+v\n%s", code, c.code, warnings, c.want, res.SideEffects, said)
			}
		})
	}
}

// TestScanWithoutIndexes scans a shop whose tables lost their indexes, as a bad
// import leaves them. Its settings are read all the same. The checks that would
// read all of its posts are left out, and count for a gate they could matter to.
func TestScanWithoutIndexes(t *testing.T) {
	dsn := makeDatabase(t, "prodmask_cli_fixture_no_index", append(shopTables(),
		"ALTER TABLE wp_options DROP INDEX option_name", "ALTER TABLE wp_posts DROP INDEX type_status", "ALTER TABLE wp_postmeta DROP INDEX post_id")...)
	check := func(failOn string, want int, says string) scanned {
		t.Helper()
		code, res, said := scanJSON(t, dsn, "--fail-on", failOn)
		if code != want || said != says {
			t.Errorf("--fail-on %s: status %d, want %d, and it says\n%swant\n%s", failOn, code, want, said, says)
		}
		for _, w := range []string{"skipped the Contact Form 7 check of wp_posts: no index on post_type or on post_id of wp_postmeta",
			"skipped the rows where post_type = 'user_request' in wp_posts: no index on post_type"} {
			if !slices.Contains(res.Warnings, w) {
				t.Errorf("--fail-on %s: warnings %q, want %q among them", failOn, res.Warnings, w)
			}
		}
		return res
	}
	check("critical", ExitOK, "")
	check("high", ExitError, "prodmask: 1 platform read couldn't be finished (1 no index), so the --fail-on high gate fails. The report's warnings name it. Where an index is missing, the warning says on which column.\n")

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO wp_options (option_name, option_value) VALUES ('ops_recipient', 'ops@fixture-store.gr')"); err != nil {
		t.Fatal(err)
	}
	if res := check("critical", ExitOK, ""); !slices.Contains(res.SideEffects, effect{"email staff", "", "medium", 1}) {
		t.Errorf("side effects %+v, want the recipient's among them", res.SideEffects)
	}
}

// TestScanLinksWithinASite scans a network whose second site has a plugin's
// table, and two Magento shops with the same extension. The numbers in it exist
// at both, so only the names tell whose rows it means.
func TestScanLinksWithinASite(t *testing.T) {
	const three = " VALUES (1), (2), (3)"
	site := func(p string) []string {
		return []string{"CREATE TABLE " + p + "options (option_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, option_name VARCHAR(191) NOT NULL UNIQUE, option_value LONGTEXT NOT NULL)",
			"CREATE TABLE " + p + "posts (ID INT NOT NULL AUTO_INCREMENT PRIMARY KEY, post_type VARCHAR(20))", "INSERT INTO " + p + "posts (ID)" + three,
			"CREATE TABLE " + p + "postmeta (meta_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, post_id INT NOT NULL, meta_key VARCHAR(191), meta_value LONGTEXT)",
			"CREATE TABLE " + p + "seo_links (id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, post_id INT NOT NULL)", "INSERT INTO " + p + "seo_links (post_id)" + three}
	}
	shop := func(p string) []string {
		return append(magentoTables(p), "CREATE TABLE "+p+"customer_entity (entity_id INT NOT NULL PRIMARY KEY)", "INSERT INTO "+p+"customer_entity"+three,
			"CREATE TABLE "+p+"loyalty (id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, customer_id INT NOT NULL)", "INSERT INTO "+p+"loyalty (customer_id)"+three)
	}
	for _, c := range []struct {
		name       string
		statements []string
		want       []string
	}{
		{"network", append(site("wp_"), site("wp_2_")...), []string{"wp_2_seo_links.post_id to wp_2_posts", "wp_seo_links.post_id to wp_posts"}},
		{"shops", append(shop("a_"), shop("b_")...), []string{"a_loyalty.customer_id to a_customer_entity", "b_loyalty.customer_id to b_customer_entity"}},
		{"old_copy", append(shop(""), shop("old_")...), []string{"loyalty.customer_id to customer_entity", "old_loyalty.customer_id to old_customer_entity"}},
	} {
		var links []string
		for _, l := range linksOf(t, makeDatabase(t, "prodmask_cli_fixture_links_"+c.name, c.statements...)) {
			if strings.Contains(l, "_links.") || strings.Contains(l, "loyalty.") {
				links = append(links, strings.TrimSuffix(l, ", confirmed"))
			}
		}
		if !slices.Equal(links, c.want) {
			t.Errorf("%s: links %q, want %q", c.name, links, c.want)
		}
	}
}

// linksOf scans a database, and returns the links in its report.
func linksOf(t *testing.T, dsn string) []string {
	t.Helper()
	code, stdout, stderr := run(New("1.2.3"), "scan", "--dsn", dsn, "--format", "json")
	var res struct {
		Relationships []struct {
			ChildTable   string   `json:"child_table"`
			ChildColumns []string `json:"child_columns"`
			ParentTable  string   `json:"parent_table"`
			Status       string
		}
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || code != ExitOK {
		t.Fatalf("status %d, %v\n%s", code, err, stderr)
	}
	var links []string
	for _, r := range res.Relationships {
		links = append(links, r.ChildTable+"."+strings.Join(r.ChildColumns, "+")+" to "+r.ParentTable+", "+r.Status)
	}
	return links
}

// TestScanReadsAnAppsOwnTables scans a Laravel app that has a job board, a
// timetable of sessions and spatie's roles. Only a table with the columns of
// Laravel's own is emptied in the copy or counted as a queue, and a role is
// linked to its user through a key of three columns.
func TestScanReadsAnAppsOwnTables(t *testing.T) {
	dsn := makeDatabase(t, "prodmask_cli_fixture_own_tables",
		"CREATE TABLE migrations (id INT NOT NULL PRIMARY KEY, migration VARCHAR(255) NOT NULL, batch INT NOT NULL)",
		"CREATE TABLE users (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, email VARCHAR(255) NOT NULL)",
		"INSERT INTO users (email) VALUES ('one@fixture.example'), ('two@fixture.example')",
		"CREATE TABLE jobs (id INT NOT NULL PRIMARY KEY, title VARCHAR(200) NOT NULL, queue VARCHAR(40) NOT NULL)",
		"INSERT INTO jobs VALUES (1, 'Baker', 'spring'), (2, 'Cook', 'spring')",
		"CREATE TABLE sessions (id INT NOT NULL PRIMARY KEY, title VARCHAR(200) NOT NULL, starts_at DATETIME NOT NULL)",
		"INSERT INTO sessions VALUES (1, 'First lesson', '2026-10-01 18:00:00')",
		"CREATE TABLE failed_jobs (id INT NOT NULL PRIMARY KEY, connection TEXT NOT NULL, queue TEXT NOT NULL, payload LONGTEXT NOT NULL)",
		"CREATE TABLE model_has_roles (role_id BIGINT UNSIGNED NOT NULL, model_type VARCHAR(191) NOT NULL, model_id BIGINT UNSIGNED NOT NULL, "+
			"PRIMARY KEY (role_id, model_id, model_type))",
		`INSERT INTO model_has_roles VALUES (1, 'App\\Models\\User', 1), (2, 'App\\Models\\User', 2)`)
	code, stdout, stderr := run(New("1.2.3"), "scan", "--dsn", dsn, "--format", "json")
	var res struct {
		Tables []struct {
			Name   string
			Action string `json:"suggested_action"`
		}
		SideEffects []effect `json:"side_effects"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || code != ExitOK {
		t.Fatalf("status %d, %v\n%s", code, err, stderr)
	}
	for _, table := range res.Tables {
		if want := map[string]string{"failed_jobs": "truncate"}[table.Name]; table.Action != want {
			t.Errorf("%s: action %q, want %q", table.Name, table.Action, want)
		}
	}
	if len(res.SideEffects) > 0 {
		t.Errorf("side effects %+v, want none", res.SideEffects)
	}
	if links, want := linksOf(t, dsn), []string{"model_has_roles.model_id to users, confirmed"}; !slices.Equal(links, want) {
		t.Errorf("relationships %q, want %q", links, want)
	}
}
