package preset

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/sample"
)

const mg = "magento2"

// magento handles Magento 2 and Adobe Commerce, with or without a table
// prefix. Of several shops in one database it handles the one with the shortest
// prefix, since a backup mostly stands under a longer one, and names the others
// in a warning.
func (e *env) magento() bool {
	var shops []string
	for _, t := range e.schema.Tables {
		if !strings.HasSuffix(t.Name, "core_config_data") || t.Column("path") == nil || t.Column("value") == nil {
			continue
		}
		p := strings.TrimSuffix(t.Name, "core_config_data")
		if e.has(p+"eav_attribute") && (e.has(p+"sales_order") || e.has(p+"customer_entity")) {
			shops = append(shops, t.Name)
		}
	}
	if len(shops) == 0 {
		return false
	}
	slices.SortStableFunc(shops, func(a, b string) int { return len(a) - len(b) })
	if len(shops) > 1 {
		e.warn(fmt.Sprintf("this database holds %d Magento shops, and the checks made for Magento cover only the one of %s, not %s",
			len(shops), shops[0], firstFive(shops[1:])))
		e.res.Unfinished = append(e.res.Unfinished, model.Unfinished{What: model.OtherShops, CouldHide: model.SeverityCritical, Why: model.OneShop})
	}
	p := strings.TrimSuffix(shops[0], "core_config_data")
	if p != "" {
		e.res.Prefixes = append(e.res.Prefixes, p)
	}
	for _, other := range shops[1:] {
		e.res.OtherPrefixes = append(e.res.OtherPrefixes, strings.TrimSuffix(other, "core_config_data"))
	}
	pl := model.Platform{Name: mg, Label: "Magento 2", Prefix: p}
	if e.off == nil && e.has(p+"store", "store_id") {
		if n, err := e.count(model.SeverityNone, "SELECT COUNT(*) FROM "+sample.QuoteIdent(p+"store")+" WHERE store_id > 0"); err == nil {
			pl.Details = append(pl.Details, fmt.Sprintf("%d store views", n))
		}
	}
	e.res.Platforms = append(e.res.Platforms, pl)

	e.column(p+"customer_grid_flat", "billing_full", hint(mg, model.CatAddress, "full billing address"))
	e.column(p+"customer_grid_flat", "shipping_full", hint(mg, model.CatAddress, "full shipping address"))
	e.column(p+"customer_entity", "confirmation", &detect.Hint{Category: model.CatSecret, Severity: model.SeverityLow,
		Source: "preset:" + mg, Note: "email confirmation key"})
	e.column(p+"sales_order", "protect_code", &detect.Hint{Category: model.CatSecret, Severity: model.SeverityMedium,
		Source: "preset:" + mg, Note: "lets guests look up the order"})
	for _, t := range []string{"sales_order_payment", "quote_payment"} {
		e.column(p+t, "cc_number_enc", &detect.Hint{Category: model.CatCardNumber, Severity: model.SeverityHigh,
			Source: "preset:" + mg, Note: "encrypted with the store's crypt key; anyone with app/etc/env.php can decrypt it"})
		e.column(p+t, "echeck_account_name", hint(mg, model.CatPersonName, "bank account holder"))
	}
	e.column(p+"newsletter_subscriber", "subscriber_confirm_code", &detect.Hint{Category: model.CatSecret,
		Severity: model.SeverityLow, Source: "preset:" + mg, Note: "newsletter confirmation code"})
	e.column(p+"review_detail", "detail", hint(mg, model.CatFreeText, "review text"))
	e.column(p+"oauth_token", "verifier", hint(mg, model.CatSecret, ""))
	e.column(p+"vault_payment_token", "gateway_token", hint(mg, model.CatPaymentToken, "saved card at the payment gateway"))

	e.meta(p+"core_config_data", &MetaTable{Key: "path", Value: "value", Platform: mg, HintFor: magentoConfigHint, Primary: true})
	labels := e.eavLabels(p)
	for _, entity := range []string{"customer_entity", "customer_address_entity"} {
		for _, typ := range []string{"varchar", "int", "text", "datetime", "decimal"} {
			e.meta(p+entity+"_"+typ, &MetaTable{Key: "attribute_id", Value: "value", Platform: mg, Label: labels, Primary: true})
		}
	}

	for t, why := range map[string]string{
		"customer_visitor":              "visitor sessions",
		"persistent_session":            "'remember me' sessions",
		"session":                       "PHP sessions stored in the database",
		"admin_user_session":            "admin sessions",
		"oauth_token":                   "integration access tokens",
		"oauth_nonce":                   "OAuth nonces",
		"password_reset_request_event":  "password reset requests",
		"login_as_customer":             "login-as-customer secrets",
		"report_event":                  "customer browsing events",
		"report_viewed_product_index":   "products customers viewed",
		"report_compared_product_index": "products customers compared",
		"search_query":                  "search terms typed by visitors",
		"cron_schedule":                 "pending cron jobs would run on staging",
		"queue_message":                 "queued messages would be processed on staging",
		"queue_message_status":          "queued messages would be processed on staging",
	} {
		e.action(p+t, "truncate", why)
	}

	customers := p + "customer_entity"
	e.rel(mg, p+"sales_order", "customer_id", customers, "entity_id")
	e.rel(mg, p+"sales_order", "quote_id", p+"quote", "entity_id")
	e.rel(mg, p+"sales_order_grid", "customer_id", customers, "entity_id")
	e.rel(mg, p+"sales_order_address", "customer_id", customers, "entity_id")
	e.rel(mg, p+"sales_order_address", "customer_address_id", p+"customer_address_entity", "entity_id")
	e.rel(mg, p+"quote", "customer_id", customers, "entity_id")
	e.rel(mg, p+"newsletter_subscriber", "customer_id", customers, "entity_id")
	e.rel(mg, p+"review_detail", "customer_id", customers, "entity_id")
	e.rel(mg, p+"vault_payment_token", "customer_id", customers, "entity_id")
	e.rel(mg, p+"customer_grid_flat", "entity_id", customers, "entity_id")

	e.online(func() { e.magentoPayments(p) })
	e.online(func() { e.magentoEmail(p) })
	e.online(func() { e.magentoCron(p) })
	return true
}

var reMagentoSecretPath = regexp.MustCompile(`(?i)(?:^|[/_])(?:api_?key|apikey|api_?secret|secret|secret_?key|private_?key|` +
	`password|passwd|access_?token|token|merchant_?key|signature|client_?secret|webhook_?secret|license_?key|encryption_?key)$`)

func magentoConfigHint(path string) *detect.Hint {
	if reMagentoSecretPath.MatchString(path) {
		return &detect.Hint{Category: model.CatSecret, Source: "preset:" + mg,
			Note: "Magento encrypts most stored credentials with the crypt key in app/etc/env.php, which a copy usually shares"}
	}
	return nil
}

// eavLabels maps customer and address attribute IDs to attribute codes, so
// the value tables can be judged by name like ordinary columns.
func (e *env) eavLabels(p string) func(string) string {
	labels := map[string]string{}
	attrs, types := p+"eav_attribute", p+"eav_entity_type"
	if e.has(attrs, "attribute_id", "attribute_code", "entity_type_id") && e.has(types, "entity_type_id", "entity_type_code") {
		rows, err := e.eavRows(model.SeverityCritical, attrs, types, "SELECT a.attribute_id, a.attribute_code FROM "+sample.QuoteIdent(attrs)+" a JOIN "+
			sample.QuoteIdent(types)+" t ON t.entity_type_id = a.entity_type_id "+
			"WHERE t.entity_type_code IN ('customer', 'customer_address')")
		if err != nil {
			e.warn(fmt.Sprintf("could not read Magento attribute codes: %s", dbconn.ErrorText(err)))
		}
		for _, r := range rows {
			labels[r[0]] = Safe(r[1])
		}
	}
	return func(id string) string {
		if l, ok := labels[id]; ok {
			return l
		}
		return "attribute_" + Safe(id)
	}
}

func (e *env) magentoPayments(p string) {
	const most = 100000 // Adyen alone has some 140 methods, each with a switch in every scope that sets them
	cfg := p + "core_config_data"
	rows, err := e.rows(model.SeverityHigh, "SELECT path, value, scope, scope_id FROM "+sample.QuoteIdent(cfg)+
		" WHERE (path LIKE 'payment/%' AND (path LIKE '%/active' OR "+holdsLiveWord("path")+
		")) OR path IN ('"+paypalFlag+"', '"+mollieSwitch+"', '"+mollieMode+"', '"+buckarooSwitch+"') LIMIT "+strconv.Itoa(most+1))
	if err != nil {
		e.warn(fmt.Sprintf("could not read Magento payment settings: %s", dbconn.ErrorText(err)))
		return
	}
	if len(rows) > most {
		e.tooMany(model.SeverityHigh, "100,000 payment settings of "+cfg, "a live payment method")
	}
	live, unknown := liveMethods(rows)
	for _, m := range live {
		lead := fmt.Sprintf("Payment method %q is active in live mode", detect.ShowKey(m))
		if flag := paypalFlags[m]; flag != "" { // it can stand outside the method's group, or have no row
			lead += " (" + flag + " isn't 1)"
		}
		e.sideEffect(model.SideEffect{
			Platform: mg, Kind: "payments", Label: "take live payments", Table: cfg, Item: "payment/" + detect.ShowKey(m),
			Severity: model.SeverityHigh, Lead: lead, Summary: lead,
			Fix: "Switch it to sandbox or test mode and replace the live credentials in the copy",
		})
	}
	e.warnModes("Magento payment methods", unknown)
}

// warnModes names services that are on, and could be live, where no setting the
// scan knows names their mode.
func (e *env) warnModes(what string, names []string) {
	if len(names) == 0 {
		return
	}
	shown := make([]string, len(names))
	for i, n := range names {
		shown[i] = detect.ShowKey(n)
	}
	e.warn(fmt.Sprintf("could not tell whether these %s are live, since no setting the scan knows names their mode: %s. "+
		"--fail-on doesn't count them. In a copy, switch off any that could do something real, such as take a payment", what, firstFive(shown)))
}

// firstFive joins the first five names, and counts the rest.
func firstFive(names []string) string {
	if len(names) > 5 {
		names = append(slices.Clone(names[:5]), fmt.Sprintf("%d more", len(names)-5))
	}
	return joinAnd(names)
}

func (e *env) magentoEmail(p string) {
	cfg := p + "core_config_data"
	rows, err := e.rows(model.SeverityMedium, "SELECT value, scope FROM "+sample.QuoteIdent(cfg)+" WHERE path = ?", "system/smtp/disable")
	if err != nil {
		e.warn(fmt.Sprintf("could not read Magento's email setting: %s", dbconn.ErrorText(err)))
	}
	disabled, onAgain := false, false // at the default scope, and at another
	for _, r := range rows {
		if r[1] == "default" {
			disabled = yes(r[0])
		} else {
			onAgain = onAgain || !yes(r[0])
		}
	}
	if err == nil && (!disabled || onAgain) {
		lead := "Email sending is on (system/smtp/disable is not set)"
		if disabled {
			lead = "Email sending is on for some websites or store views (system/smtp/disable is 0 there)"
		}
		e.sideEffect(model.SideEffect{
			Platform: mg, Kind: "email", Label: "send email", Table: cfg, Item: "system/smtp/disable",
			Severity: model.SeverityMedium, Lead: lead, Summary: lead,
			Fix: "Set system/smtp/disable to 1 in the copy, or route mail to a catcher such as Mailpit",
		})
	}
	if n, lead := e.queuedMails(p+"sales_order", "order"); n > 0 {
		e.sideEffect(model.SideEffect{
			Platform: mg, Kind: "email", Label: "email customers", Table: p + "sales_order", Severity: model.SeverityHigh,
			Count: n, Lead: lead, Summary: lead,
			Fix: "Set send_email = 0 on unsent orders in the copy",
		})
	}
	for _, q := range [][2]string{{"sales_invoice", "invoice"}, {"sales_shipment", "shipment"}, {"sales_creditmemo", "credit memo"}} {
		if n, lead := e.queuedMails(p+q[0], q[1]); n > 0 {
			e.sideEffect(model.SideEffect{
				Platform: mg, Kind: "email", Label: "email customers", Table: p + q[0], Severity: model.SeverityHigh,
				Count: n, Lead: lead, Summary: lead,
				Fix: "Set send_email = 0 on unsent invoices, shipments and credit memos in the copy",
			})
		}
	}
}

// queuedMails counts the emails that a table of orders, invoices, shipments or
// credit memos still has to send, and says so in a whole sentence, since "with
// asynchronous sending" says when they go.
func (e *env) queuedMails(table, mail string) (int64, string) {
	if !e.has(table, "send_email", "email_sent") {
		return 0, ""
	}
	n, err := e.count(model.SeverityHigh, "SELECT COUNT(*) FROM "+sample.QuoteIdent(table)+" WHERE send_email = 1 AND email_sent IS NULL")
	if err != nil {
		e.warn(fmt.Sprintf("could not count queued %s emails: %s", mail, dbconn.ErrorText(err)))
		return 0, ""
	}
	if n == 1 {
		return n, "1 " + mail + " email is queued; with asynchronous sending, staging cron would send it to the customer"
	}
	return n, fmt.Sprintf("%d %s emails are queued; with asynchronous sending, staging cron would send them to customers", n, mail)
}

func (e *env) magentoCron(p string) {
	t := p + "cron_schedule"
	if !e.has(t, "job_code", "status") {
		return
	}
	q := sample.QuoteIdent(t)
	total, err := e.count(model.SeverityMedium, "SELECT COUNT(*) FROM "+q+" WHERE status = 'pending'")
	if err != nil {
		e.warn(fmt.Sprintf("could not count pending cron jobs: %s", dbconn.ErrorText(err)))
	}
	if err != nil || total == 0 {
		return
	}
	rows, _ := e.rows(model.SeverityNone, "SELECT job_code, COUNT(*) FROM "+q+" WHERE status = 'pending' GROUP BY job_code ORDER BY COUNT(*) DESC, job_code LIMIT 5")
	lead := fmt.Sprintf("%d pending cron jobs would run on staging", total)
	rest := fmt.Sprintf(" (most common: %s)", topCounts(rows, 3))
	e.sideEffect(model.SideEffect{
		Platform: mg, Kind: "scheduled_jobs", Label: "run cron jobs", Table: t, Severity: model.SeverityMedium,
		Count: total, Lead: lead, Summary: lead + rest,
		Fix: "Empty cron_schedule in the copy and keep cron off until the copy is checked",
	})
}

// Settings that say how a payment method runs from outside its own group, or
// under names of their own.
const (
	paypalFlag     = "paypal/wpp/sandbox_flag"
	payflowFlag    = "payment/payflowpro/sandbox_flag"
	mollieSwitch   = "payment/mollie_general/enabled"
	mollieMode     = "payment/mollie_general/type"
	buckarooSwitch = "buckaroo_magento2/account/active"
)

// paypalFlags names the setting that puts each of PayPal's methods in sandbox,
// the only mode Magento reads for them.
var paypalFlags = map[string]string{
	"paypal_express": paypalFlag, "wps_express": paypalFlag, "hosted_pro": paypalFlag,
	"payflowpro": payflowFlag, "paypal_payment_pro": payflowFlag,
	"payflow_link": "payment/payflow_link/sandbox_flag", "payflow_advanced": "payment/payflow_advanced/sandbox_flag",
}

// startsOff are the settings that count as off where no row sets them: those
// flags, so that PayPal is live, and Buckaroo's account. They stand here as rows
// of the default scope, which the database's own replace. Another module's
// missing mode stands for no mode: the module may start in test mode, but then a
// file of the shop's, or its environment, can say live.
var startsOff = func() (rows [][]string) {
	for _, path := range append(slices.Compact(slices.Sorted(maps.Values(paypalFlags))), buckarooSwitch) {
		rows = append(rows, []string{path, "0", "default", "0"})
	}
	return rows
}()

// sharedModes names the group in which a payment module keeps one mode, or one
// switch, for all its methods, by the first word of their codes.
var sharedModes = map[string]string{
	"adyen":     "adyen_abstract",            // its demo_mode
	"braintree": "braintree",                 // its environment
	"stripe":    "stripe_payments_basic",     // its stripe_mode
	"buckaroo":  "buckaroo_magento2_account", // whether the account is on: each method has its own mode
}

// reNoMode matches the methods with no mode to ask for: Magento's offline ones,
// and those that work only beside another method, which has it: saved cards,
// PayPal's extra buttons, and its billing agreements, which Magento turns on by
// itself, also in a shop without PayPal.
var reNoMode = regexp.MustCompile(`^(?:free|checkmo|banktransfer|cashondelivery|purchaseorder|companycredit|` +
	`payflow_express|paypal_billing_agreement|.+_(?:vault|bml))$`)

// methodSetting is what a row of core_config_data sets for a payment method.
type methodSetting struct{ method, key string }

// methodSettings says which settings of which payment methods a path holds, in
// any letter case, as the server finds them.
func methodSettings(path string) []methodSetting {
	path = strings.ToLower(path)
	switch path {
	case mollieSwitch: // Mollie's methods are on by default, and this one setting turns them all off
		return []methodSetting{{"mollie_general", "active"}}
	case mollieMode:
		return []methodSetting{{"mollie_general", "mode"}}
	case buckarooSwitch:
		return []methodSetting{{"buckaroo_magento2_account", "enabled"}}
	}
	var out []methodSetting
	for method, flag := range paypalFlags {
		if path == flag {
			out = append(out, methodSetting{method, "sandbox_flag"})
		}
	}
	parts := strings.SplitN(path, "/", 3)
	if len(parts) != 3 || parts[0] != "payment" || reNoMode.MatchString(parts[1]) {
		return out
	}
	method, key := parts[1], parts[2]
	if strings.HasPrefix(method, "mollie_") || paypalFlags[method] != "" && key != "active" {
		return out // their modules read no mode there
	}
	return append(out, methodSetting{method, key})
}

// sharedMode names the group in which a method's module keeps one mode for all
// its methods, or nothing if it has none, or if the method is that group.
func sharedMode(method string) string {
	module, _, _ := strings.Cut(method, "_")
	if group := sharedModes[module]; group != method {
		return group
	}
	return ""
}

// ownMode is liveMode for a payment method's own settings. Buckaroo's methods
// have their mode in the switch itself: 1 is test, and any other that's on live.
func ownMode(method string, own map[string]string) (live, known bool) {
	if strings.HasPrefix(method, "buckaroo_magento2_") {
		return strings.TrimSpace(own["active"]) != "1", true
	}
	return liveMode(own)
}

// scopeSettings are a payment method's settings in one scope: its own, and those
// of the group that sharedMode names.
type scopeSettings struct{ own, module map[string]string }

// over lays a scope's settings over the ones it inherits.
func (s scopeSettings) over(inherited scopeSettings) scopeSettings {
	out := scopeSettings{maps.Clone(inherited.own), maps.Clone(inherited.module)}
	maps.Copy(out.own, s.own)
	maps.Copy(out.module, s.module)
	return out
}

// liveMethods names, in order, the payment methods that are active in live mode
// in some scope, and those that are active in one where nothing names their
// mode, from rows of path, value, scope and scope_id. A method is live by a mode
// of its own, or by its module's, and then the module's group is named, since
// the mode is set there. One that is live in some scope isn't unknown in another.
//
// Each scope that sets anything of a method is judged by itself, with what it
// inherits: a website from the default scope, and a store view from the default
// scope and from its website. The rows don't say which website that is, or
// whether it sets the method at all, so a store view is judged over the default
// scope alone and over each website that sets the method. A scope of another
// name counts as a store view.
func liveMethods(rows [][]string) (live, unknown []string) {
	type scopes struct {
		def              scopeSettings
		websites, stores map[string]scopeSettings
	}
	empty := func() scopeSettings { return scopeSettings{map[string]string{}, map[string]string{}} }
	methods := map[string]*scopes{}
	in := func(method string, row []string) scopeSettings {
		m := methods[method]
		if m == nil {
			m = &scopes{empty(), map[string]scopeSettings{}, map[string]scopeSettings{}}
			methods[method] = m
		}
		if row[2] == "default" {
			return m.def
		}
		of, id := m.stores, row[2]+"/"+row[3]
		if row[2] == "websites" {
			of = m.websites
		}
		if _, ok := of[id]; !ok {
			of[id] = empty()
		}
		return of[id]
	}
	rows = append(slices.Clone(startsOff), rows...)
	for _, r := range rows {
		for _, s := range methodSettings(r[0]) {
			in(s.method, r).own[s.key] = r[1]
		}
	}
	byModule := map[string][]string{} // the methods that go by each group's mode
	for name := range methods {
		if group := sharedMode(name); group != "" {
			byModule[group] = append(byModule[group], name)
		}
	}
	for _, r := range rows {
		for _, s := range methodSettings(r[0]) {
			for _, name := range byModule[s.method] {
				in(name, r).module[s.key] = r[1]
			}
		}
	}

	found, modeless := map[string]bool{}, map[string]bool{}
	for name, m := range methods {
		anywhere := false
		judge := func(s scopeSettings) {
			if v, ok := s.module["enabled"]; off(s.own["active"]) || ok && off(v) {
				return
			}
			byOwn, ownKnown := ownMode(name, s.own)
			shared, sharedKnown := liveMode(s.module)
			if byOwn {
				found[name] = true
			}
			if shared {
				found[sharedMode(name)] = true
			}
			anywhere = anywhere || byOwn || shared
			if !ownKnown && !sharedKnown {
				modeless[name] = true
			}
		}
		// Hundreds of store views mostly set the same, so each kind is judged once.
		// Where they all differ, the work grows with the websites times the store views.
		parents, stores := map[string]scopeSettings{"": m.def}, map[string]scopeSettings{}
		for _, own := range m.websites {
			s := own.over(m.def)
			parents[fmt.Sprint(s)] = s
		}
		for _, own := range m.stores {
			stores[fmt.Sprint(own)] = own
		}
		for _, parent := range parents {
			judge(parent)
			for _, own := range stores {
				judge(own.over(parent))
			}
		}
		if anywhere {
			delete(modeless, name)
		}
	}
	return slices.Sorted(maps.Keys(found)), slices.Sorted(maps.Keys(modeless))
}

// off reports whether a payment method's active setting is off. Magento takes
// every other number as on: some modules save 2 for live, beside 1 for test.
func off(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "no", "false", "off":
		return true
	}
	return false
}
