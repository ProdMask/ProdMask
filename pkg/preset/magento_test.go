package preset

import (
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// magentoShop adds the tables that say Magento, under a prefix.
func magentoShop(prefix string, into map[string][]string) map[string][]string {
	into[prefix+"core_config_data"] = []string{"config_id", "scope", "scope_id", "path", "value"}
	into[prefix+"eav_attribute"] = []string{"attribute_id"}
	into[prefix+"sales_order"] = []string{"entity_id", "customer_id", "send_email", "email_sent"}
	return into
}

// configRows reads rows of core_config_data from "path=value", with the scope in
// front where it isn't the default one: "websites/2:path=value".
func configRows(settings string) [][]string {
	var rows [][]string
	for _, s := range strings.Fields(settings) {
		scope, id := "default", "0"
		if at, rest, ok := strings.Cut(s, ":"); ok {
			scope, id, _ = strings.Cut(at, "/")
			s = rest
		}
		path, value, _ := strings.Cut(s, "=")
		rows = append(rows, []string{path, value, scope, id})
	}
	return rows
}

// TestPaymentModes checks which payment methods are named as live, and which as
// methods whose mode the scan can't tell, for the ways the modules keep it: in
// the method's own group, in PayPal's shared flag, in one group for the module,
// or nowhere the scan knows.
func TestPaymentModes(t *testing.T) {
	schema := schemaOf(magentoShop("", map[string][]string{}))
	const (
		unknown = "could not tell whether these Magento payment methods are live, since no setting the scan knows names their mode: "
		rest    = ". --fail-on doesn't count them. In a copy, switch off any that could do something real, such as take a payment"
	)
	for _, c := range []struct {
		name, settings string
		live           []string
		warning        string // between unknown and rest
	}{
		// PayPal's flags have no default, and Magento takes a missing one as live.
		{"PayPal Express, no flag", "payment/paypal_express/active=1", []string{"paypal_express"}, ""},
		{"PayPal Express, live", "payment/paypal_express/active=1 paypal/wpp/sandbox_flag=0", []string{"paypal_express"}, ""},
		{"PayPal Express, in sandbox", "payment/paypal_express/active=1 paypal/wpp/sandbox_flag=1", nil, ""},
		{"PayPal Express, off", "payment/paypal_express/active=0 paypal/wpp/sandbox_flag=0", nil, ""},
		{"a flag Magento doesn't read", "payment/paypal_express/active=1 payment/paypal_express/sandbox_flag=1", []string{"paypal_express"}, ""},
		{"in sandbox, but live at one website", "payment/paypal_express/active=1 paypal/wpp/sandbox_flag=1 websites/2:paypal/wpp/sandbox_flag=0", []string{"paypal_express"}, ""},
		{"in sandbox at one website alone", "payment/paypal_express/active=1 websites/2:paypal/wpp/sandbox_flag=1", []string{"paypal_express"}, ""},
		{"on at one website, in sandbox there", "websites/2:payment/paypal_express/active=1 websites/2:paypal/wpp/sandbox_flag=1", nil, ""},
		// The server finds a path in any letter case.
		{"paths in other letters", "PAYMENT/Upper/Active=1 PAYMENT/Upper/sandbox_flag=0 payment/PayPal_Express/Active=1 PayPal/WPP/sandbox_flag=1 " +
			"Payment/Mollie_general/enabled=1 payment/mollie_general/Type=test payment/Adyen_CC/active=1 payment/adyen_abstract/Demo_Mode=0", []string{"adyen_abstract", "upper"}, ""},
		{"the other methods of that flag", "payment/wps_express/active=1 payment/hosted_pro/active=1", []string{"hosted_pro", "wps_express"}, ""},
		// Magento's admin writes a row for the agreements with every PayPal page it saves.
		{"no PayPal, but its settings saved once", "payment/paypal_express/active=0 payment/paypal_billing_agreement/active=1 paypal/wpp/sandbox_flag=0", nil, ""},
		{"Payflow Pro", "payment/payflowpro/active=1", []string{"payflowpro"}, ""},
		{"Payments Pro by Payflow Pro's flag", "payment/paypal_payment_pro/active=1 payment/payflowpro/sandbox_flag=1", nil, ""},
		{"Payflow Link and Advanced", "payment/payflow_link/active=1 payment/payflow_advanced/active=1", []string{"payflow_advanced", "payflow_link"}, ""},
		{"Payflow Link and Advanced, in sandbox", "payment/payflow_link/active=1 payment/payflow_link/sandbox_flag=1 payment/payflow_advanced/active=1 payment/payflow_advanced/sandbox_flag=1", nil, ""},
		{"cards saved with a method in sandbox", "payment/payflowpro/active=1 payment/payflowpro/sandbox_flag=1 payment/payflowpro_cc_vault/active=1", nil, ""},
		{"buttons beside another method", "payment/payflow_express/active=1 payment/paypal_express_bml/active=1", nil, ""},
		// One mode for a module. Each of these starts in test mode, but where no
		// row says so, a file of the shop's can say live.
		{"Adyen, with no mode", "payment/adyen_cc/active=1", nil, "adyen_cc"},
		{"Adyen, in test mode", "payment/adyen_cc/active=1 payment/adyen_abstract/demo_mode=1", nil, ""},
		{"Adyen, live", "payment/adyen_cc/active=1 payment/adyen_ideal/active=1 payment/adyen_cc_vault/active=1 payment/adyen_abstract/demo_mode=0",
			[]string{"adyen_abstract"}, ""},
		{"Adyen, live with one method of two on", "payment/adyen_cc/active=1 payment/adyen_ideal/active=0 payment/adyen_abstract/demo_mode=0", []string{"adyen_abstract"}, ""},
		{"Adyen, live with every method off", "payment/adyen_cc/active=0 payment/adyen_abstract/demo_mode=0", nil, ""},
		{"Adyen, live at one website where a method is on", "payment/adyen_abstract/demo_mode=1 websites/1:payment/adyen_abstract/demo_mode=0 websites/1:payment/adyen_cc/active=1",
			[]string{"adyen_abstract"}, ""},
		{"Mollie, with no mode", "payment/mollie_general/enabled=1", nil, "mollie_general"},
		{"Mollie, in test mode", "payment/mollie_general/enabled=1 payment/mollie_general/type=test", nil, ""},
		{"Mollie, live", "payment/mollie_general/enabled=1 payment/mollie_general/type=live", []string{"mollie_general"}, ""},
		{"Mollie, live with one method off", "payment/mollie_general/enabled=1 payment/mollie_general/type=live payment/mollie_methods_ideal/active=0", []string{"mollie_general"}, ""},
		{"Mollie, live but switched off", "payment/mollie_general/enabled=0 payment/mollie_general/type=live payment/mollie_methods_ideal/active=1", nil, ""},
		{"Braintree, with no mode", "payment/braintree/active=1 payment/braintree_paypal/active=1", nil, "braintree and braintree_paypal"},
		{"Braintree, in sandbox", "payment/braintree/active=1 payment/braintree/environment=sandbox payment/braintree_paypal/active=1", nil, ""},
		{"Braintree, live", "payment/braintree/active=1 payment/braintree/environment=production payment/braintree_paypal/active=1", []string{"braintree"}, ""},
		{"Braintree, live for PayPal alone", "payment/braintree/active=0 payment/braintree/environment=production payment/braintree_paypal/active=1", []string{"braintree"}, ""},
		{"Stripe, live", "payment/stripe_payments/active=1 payment/stripe_payments_basic/stripe_mode=live", []string{"stripe_payments_basic"}, ""},
		{"Stripe, in test mode", "payment/stripe_payments/active=1 payment/stripe_payments_basic/stripe_mode=test", nil, ""},
		{"Stripe, with no mode", "payment/stripe_payments/active=1", nil, "stripe_payments"},
		{"Stripe, with a mode at one website alone", "payment/stripe_payments/active=1 websites/2:payment/stripe_payments_basic/stripe_mode=test", nil, "stripe_payments"},
		// A module's method can name a mode of its own beside the module's.
		{"a method's own mode, live", "payment/adyen_pay/active=1 payment/adyen_pay/sandbox=0", []string{"adyen_pay"}, ""},
		{"a method's own live mode, beside its module's test mode", "payment/adyen_pay/active=1 payment/adyen_pay/sandbox=0 payment/adyen_abstract/demo_mode=1", []string{"adyen_pay"}, ""},
		{"a method's own mode, test", "payment/adyen/active=1 payment/adyen/demo_mode=yes payment/stripe_payments/active=1 payment/stripe_payments/mode=test", nil, ""},
		{"a method's own mode at one website alone", "payment/adyen_pay/active=1 websites/2:payment/adyen_pay/demo_mode=1", nil, "adyen_pay"},
		{"a method's own test mode, left from before its module went live",
			"payment/stripe_payments/active=1 payment/stripe_payments/stripe_mode=test payment/stripe_payments_basic/stripe_mode=live", []string{"stripe_payments_basic"}, ""},
		{"a module's test mode at the website that turns a method on", "websites/2:payment/adyen_cc/active=1 websites/2:payment/adyen_abstract/demo_mode=1", nil, ""},
		// A store view can belong to any website, so it's judged over each.
		{"a module live at a website, and a method on in a store view", "stores/3:payment/adyen_x/active=1 websites/1:payment/adyen_abstract/demo_mode=0",
			[]string{"adyen_abstract"}, ""},
		{"a module live in one store view, and a method on in another with no mode",
			"stores/3:payment/adyen_x/active=1 stores/4:payment/adyen_y/active=1 stores/4:payment/adyen_abstract/demo_mode=0", []string{"adyen_abstract"}, "adyen_x"},
		// The method's own group, as before.
		{"another method, live", "payment/card/active=1 payment/card/sandbox_flag=0", []string{"card"}, ""},
		{"another method, in sandbox", "payment/card/active=1 payment/card/sandbox_flag=1", nil, ""},
		// Magento takes any number but 0 as on.
		{"on as 2, live", "payment/card/active=2 payment/card/sandbox_flag=0", []string{"card"}, ""},
		{"on as 2, with no mode", "payment/card/active=2", nil, "card"},
		// Buckaroo's methods keep their mode in the switch: 1 is test, and 2 live. Its account starts switched off.
		{"Buckaroo, live", "buckaroo_magento2/account/active=1 payment/buckaroo_magento2_ideal/active=2", []string{"buckaroo_magento2_ideal"}, ""},
		{"Buckaroo, in test mode", "buckaroo_magento2/account/active=1 payment/buckaroo_magento2_ideal/active=1", nil, ""},
		{"Buckaroo, off", "buckaroo_magento2/account/active=1 payment/buckaroo_magento2_ideal/active=0", nil, ""},
		{"Buckaroo, in test mode but live at one website", "buckaroo_magento2/account/active=1 payment/buckaroo_magento2_ideal/active=1 websites/2:payment/buckaroo_magento2_ideal/active=2", []string{"buckaroo_magento2_ideal"}, ""},
		{"Buckaroo, live, with its account off", "buckaroo_magento2/account/active=0 payment/buckaroo_magento2_ideal/active=2", nil, ""},
		{"Buckaroo, live, with its account never switched on", "payment/buckaroo_magento2_ideal/active=2", nil, ""},
		{"Buckaroo, live, with its account on at one website", "websites/2:buckaroo_magento2/account/active=1 payment/buckaroo_magento2_ideal/active=2", []string{"buckaroo_magento2_ideal"}, ""},
		{"Buckaroo's account alone", "buckaroo_magento2/account/active=1", nil, ""},
		// No mode the scan knows.
		{"no mode", "payment/klarna_kp/active=1", nil, "klarna_kp"},
		{"a mode of other words", "payment/card/active=1 payment/card/mode=redirect", nil, "card"},
		{"no mode, off", "payment/klarna_kp/active=0 payment/klarna_pay/active= payment/klarna_now/active=false", nil, ""},
		{"a mode at one website alone", "payment/card/active=1 websites/1:payment/card/sandbox_flag=1", nil, "card"},
		{"more than five", "payment/a/active=1 payment/b/active=1 payment/c/active=1 payment/d/active=1 payment/e/active=1 payment/f/active=1 payment/g/active=1",
			nil, "a, b, c, d, e and 2 more"},
		{"six", "payment/a/active=1 payment/b/active=1 payment/c/active=1 payment/d/active=1 payment/e/active=1 payment/f/active=1",
			nil, "a, b, c, d, e and 1 more"},
		// Nothing to be live.
		{"offline methods", "payment/checkmo/active=1 payment/free/active=1 payment/banktransfer/active=1 payment/cashondelivery/active=1 payment/purchaseorder/active=1 payment/companycredit/active=1",
			nil, ""},
	} {
		res := detectOn(t, schema, answer{text: "path LIKE 'payment/%'", rows: configRows(c.settings)})
		var live, warnings, want []string
		for _, se := range res.SideEffects {
			if se.Kind == "payments" {
				live = append(live, strings.TrimPrefix(se.Item, "payment/"))
			}
		}
		if !slices.Equal(live, c.live) {
			t.Errorf("%s: live %q, want %q", c.name, live, c.live)
		}
		for _, w := range res.Warnings {
			if !strings.HasPrefix(w, "skipped ") {
				warnings = append(warnings, w)
			}
		}
		if c.warning != "" {
			want = []string{unknown + c.warning + rest}
		}
		if !slices.Equal(warnings, want) {
			t.Errorf("%s: warnings %q, want %q", c.name, warnings, want)
		}
	}
}

// TestMagentoMail checks the mail switch at every scope, and the queued mails of
// each kind that Magento's cron sends.
func TestMagentoMail(t *testing.T) {
	tables := magentoShop("", map[string][]string{})
	for _, name := range []string{"sales_invoice", "sales_shipment", "sales_creditmemo"} {
		tables[name] = []string{"entity_id", "send_email", "email_sent"}
	}
	schema := schemaOf(tables)
	const (
		on    = "Email sending is on (system/smtp/disable is not set)"
		there = "Email sending is on for some websites or store views (system/smtp/disable is 0 there)"
	)
	for _, c := range []struct {
		name string
		rows [][]string // value and scope
		lead string
	}{
		{"never set", nil, on},
		{"on", [][]string{{"0", "default"}}, on},
		{"off", [][]string{{"1", "default"}}, ""},
		{"off at a website alone", [][]string{{"1", "websites"}}, on},
		{"off, and on at a store view", [][]string{{"1", "default"}, {"0", "stores"}}, there},
		{"off, on at a website, and off at its store view", [][]string{{"1", "default"}, {"0", "websites"}, {"1", "stores"}}, there},
		{"off everywhere", [][]string{{"1", "default"}, {"1", "websites"}, {"1", "stores"}}, ""},
		{"on at a store view alone", [][]string{{"0", "stores"}}, on},
	} {
		lead := ""
		for _, se := range detectOn(t, schema, answer{text: "FROM `core_config_data` WHERE path = ?", rows: c.rows}).SideEffects {
			if se.Item == "system/smtp/disable" {
				lead = se.Lead
			}
		}
		if lead != c.lead {
			t.Errorf("%s: %q, want %q", c.name, lead, c.lead)
		}
	}
	res := detectOn(t, schema, answer{text: "FROM `core_config_data` WHERE path = ?", err: errTimedOut})
	if slices.ContainsFunc(res.SideEffects, func(se model.SideEffect) bool { return se.Item == "system/smtp/disable" }) ||
		!slices.Contains(res.Warnings, "could not read Magento's email setting: timed out") {
		t.Errorf("a failed read of the switch: side effects %+v and warnings %q", res.SideEffects, res.Warnings)
	}
	queued := func(table, n string) answer {
		return answer{text: "FROM `" + table + "` WHERE send_email = 1 AND email_sent IS NULL", rows: [][]string{{n}}}
	}
	var got []string
	for _, se := range detectOn(t, schema, queued("sales_order", "4"), queued("sales_invoice", "3"), queued("sales_shipment", "2"), queued("sales_creditmemo", "1")).SideEffects {
		if se.Label == "email customers" {
			got = append(got, se.Table+": "+se.Lead+" "+se.Fix)
		}
	}
	// The text for orders is a released one, by which other tools find the check.
	const (
		sends  = " emails are queued; with asynchronous sending, staging cron would send them to customers Set send_email = 0 on unsent "
		orders = sends + "orders in the copy"
		others = sends + "invoices, shipments and credit memos in the copy"
	)
	if want := []string{"sales_order: 4 order" + orders, "sales_invoice: 3 invoice" + others, "sales_shipment: 2 shipment" + others,
		"sales_creditmemo: 1 credit memo email is queued; with asynchronous sending, staging cron would send it to the customer Set send_email = 0 on unsent invoices, shipments and credit memos in the copy"}; !slices.Equal(got, want) {
		t.Errorf("queued mails %q, want %q", got, want)
	}
}

// TestPaymentLeads checks that a live PayPal method is named with the setting that
// puts it in sandbox: it can stand elsewhere, and have no row at all.
func TestPaymentLeads(t *testing.T) {
	res := detectOn(t, schemaOf(magentoShop("", map[string][]string{})), answer{text: "path LIKE 'payment/%'",
		rows: configRows("payment/paypal_express/active=1 payment/payflowpro/active=1 payment/card/active=1 payment/card/sandbox_flag=0")})
	var got []string
	for _, se := range res.SideEffects {
		if se.Kind == "payments" {
			got = append(got, se.Lead)
		}
	}
	if want := []string{`Payment method "card" is active in live mode`,
		`Payment method "payflowpro" is active in live mode (payment/payflowpro/sandbox_flag isn't 1)`,
		`Payment method "paypal_express" is active in live mode (paypal/wpp/sandbox_flag isn't 1)`}; !slices.Equal(got, want) {
		t.Errorf("leads %q, want %q", got, want)
	}
}

// TestPaymentModesInAnyOrder checks that the answer doesn't depend on the order
// in which Go walks a map: one module, live in some scopes and unknown in others.
func TestPaymentModesInAnyOrder(t *testing.T) {
	rows := configRows("stores/3:payment/adyen_x/active=1 stores/4:payment/adyen_y/active=1 stores/4:payment/adyen_abstract/demo_mode=0")
	for range 200 {
		live, unknown := liveMethods(rows)
		if !slices.Equal(live, []string{"adyen_abstract"}) || !slices.Equal(unknown, []string{"adyen_x"}) {
			t.Fatalf("live %q and unknown %q, want adyen_abstract and adyen_x", live, unknown)
		}
	}
}

// TestManyMagentoShops checks that the warning names five of the other shops
// and counts the rest.
func TestManyMagentoShops(t *testing.T) {
	tables := magentoShop("", map[string][]string{})
	for _, p := range []string{"a_", "b_", "c_", "d_", "e_", "f_", "g_"} {
		magentoShop(p, tables)
	}
	res := detectOn(t, schemaOf(tables), answer{text: "scope_id FROM", rows: nil})
	want := []string{"this database holds 8 Magento shops, and the checks made for Magento cover only the one of core_config_data, not a_core_config_data, " +
		"b_core_config_data, c_core_config_data, d_core_config_data, e_core_config_data and 2 more"}
	if !slices.Equal(res.Warnings, want) {
		t.Errorf("warnings %q, want %q", res.Warnings, want)
	}
}

// TestSecondMagentoShop checks that one shop of a database is judged, and that a
// warning names the others. It's the one with the shortest prefix, or none: a
// backup of a shop mostly stands under a longer one.
func TestSecondMagentoShop(t *testing.T) {
	for _, c := range []struct{ shop, other string }{{"", "old_"}, {"", "bak_"}, {"", "bak_20241103_"}, {"mage_", "backup_"}, {"mage_", "a_mage_"}, {"a_", "b_"}} {
		config, copied := c.shop+"core_config_data", c.other+"core_config_data"
		res := detectOn(t, schemaOf(magentoShop(c.other, magentoShop(c.shop, map[string][]string{}))),
			answer{text: "scope_id FROM `" + config + "`", rows: configRows("payment/card/active=1 payment/card/sandbox_flag=0")})
		if got, want := effects(res, config), []string{"high take live payments payment/card", "medium send email system/smtp/disable"}; !slices.Equal(got, want) {
			t.Errorf("%s beside %s: side effects %q, want %q", config, copied, got, want)
		}
		if want := []string{"this database holds 2 Magento shops, and the checks made for Magento cover only the one of " + config + ", not " + copied}; !slices.Equal(res.Warnings, want) {
			t.Errorf("warnings %q, want %q", res.Warnings, want)
		}
		if want := []model.Unfinished{{What: "other Magento shops", CouldHide: model.SeverityCritical, Why: "only one is checked"}}; len(res.Platforms) != 1 ||
			res.Platforms[0].Prefix != c.shop || !slices.Equal(res.Unfinished, want) {
			t.Errorf("%s beside %s: platforms %v and unfinished %v", config, copied, res.Platforms, res.Unfinished)
		}
		// The links of both go by their prefixes, and nothing else does by the other's.
		if judged := strings.Join(res.Prefixes, " "); judged != c.shop || !slices.Equal(res.OtherPrefixes, []string{c.other}) {
			t.Errorf("%s beside %s: prefixes %q and others %q", config, copied, res.Prefixes, res.OtherPrefixes)
		}
	}
}
