package preset

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/sample"
)

const (
	wp = "wordpress"
	wc = "woocommerce"
)

// wooOrderTypes are the post types of orders stored as posts: orders,
// refunds, HPOS placeholders and WooCommerce Subscriptions subscriptions.
var wooOrderTypes = []string{"shop_order", "shop_order_refund", "shop_order_placehold", "shop_subscription"}

// postPasswordHint describes wp_posts.post_password: posts and pages keep
// their passwords, but orders stored as posts (by the legacy store, or in
// HPOS compatibility mode) keep their order key there. The rows rule comes
// with every WordPress site, because it matches nothing where there are no
// orders, and a site scanned without the WooCommerce preset may have them.
func postPasswordHint(sev model.Severity, platform, note string) *detect.Hint {
	return &detect.Hint{Category: model.CatSecret, Severity: sev, Mask: "keep", Source: "preset:" + platform, Note: note,
		Rows: []model.RowMask{
			{Where: "post_type IN ('" + strings.Join(wooOrderTypes, "', '") + "')", Mask: "null",
				Note: "WooCommerce order keys; anyone with one in a link can view the order"},
			{Where: privacyRequests, Mask: "null",
				Note: "the hashed confirmation key of a privacy request"},
		}}
}

// privacyRequests selects the personal data export and erasure requests
// among WordPress posts. They hold the requester's email address in the
// title, and a hashed confirmation key in post_password.
const privacyRequests = "post_type = 'user_request'"

// The keys and salts WordPress signs login cookies and nonces with, when
// wp-config.php doesn't define them; secret_key is the fallback of them all.
var wordpressSalts = []string{"secret_key", "auth_key", "auth_salt", "secure_auth_key", "secure_auth_salt",
	"logged_in_key", "logged_in_salt", "nonce_key", "nonce_salt"}

// transientHint suggests deleting WordPress transients: cached data that
// WordPress and plugins rebuild.
func transientHint(key string) *detect.Hint {
	if strings.HasPrefix(key, "_transient_") || strings.HasPrefix(key, "_site_transient_") {
		return &detect.Hint{Delete: true, Source: "preset:" + wp, Note: "a transient: cached data WordPress rebuilds"}
	}
	return nil
}

// umCache is Ultimate Member's cache of each user's profile.
var umCache = detect.FamilyRule{Prefix: "um_cache_userdata_", Hint: &detect.Hint{Delete: true, Source: "preset:" + wp,
	Note: "Ultimate Member's per-user profile cache, password hash included; the plugin rebuilds it"}}

// wordpressPrefixes finds the table prefix of every WordPress site in the
// database: wp_ for a single site, wp_ plus wp_2_, wp_3_ ... for multisite.
func wordpressPrefixes(s *model.Schema) []string {
	var out []string
	for _, t := range s.Tables {
		if !strings.HasSuffix(t.Name, "options") || t.Column("option_name") == nil || t.Column("option_value") == nil {
			continue
		}
		p := strings.TrimSuffix(t.Name, "options")
		if s.Table(p+"posts") != nil && s.Table(p+"postmeta") != nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// wordpress handles WordPress and, when woo is set, WooCommerce. It reports
// whether each was found.
func (e *env) wordpress(woo bool) (bool, bool) {
	prefixes := wordpressPrefixes(e.schema)
	if len(prefixes) == 0 {
		return false, false
	}
	base := prefixes[0]
	for _, p := range prefixes {
		if e.has(p + "users") {
			base = p
			break
		}
	}
	e.res.Prefixes = append(e.res.Prefixes, prefixes...)

	baseOpts := e.siteOptions(base)
	pl := model.Platform{Name: wp, Label: "WordPress", Prefix: base}
	if v := baseOpts["db_version"]; v != "" {
		pl.Details = append(pl.Details, "db_version "+Safe(v))
	}
	if len(prefixes) > 1 {
		pl.Details = append(pl.Details, fmt.Sprintf("multisite, %d sites", len(prefixes)))
	}
	e.res.Platforms = append(e.res.Platforms, pl)

	e.wordpressUsers(base)
	e.wordpressNetwork(base)
	foundWoo := false
	var shops []string
	for _, p := range prefixes {
		opts := baseOpts
		if p != base {
			opts = e.siteOptions(p)
		}
		e.wordpressSite(p, base)
		if woo && (e.has(p+"woocommerce_order_items") || e.has(p+"wc_orders") || opts["woocommerce_version"] != "") {
			e.woocommerce(p, base, opts)
			foundWoo = true
			shops = append(shops, p)
		}
	}
	e.online(func() { e.wordpressEffects(prefixes, base, shops) })
	return true, foundWoo
}

// wordpressNetwork describes wp_sitemeta, where a multisite network keeps
// its own settings: the salts wp_salt() reads with get_site_option, and the
// settings of network-activated plugins.
func (e *env) wordpressNetwork(b string) {
	hints := map[string]*detect.Hint{}
	for _, k := range wordpressSalts {
		hints[k] = saltHint()
	}
	e.meta(b+"sitemeta", &MetaTable{
		Key: "meta_key", Value: "meta_value", Platform: wp, Keys: hints, Probe: append([]string(nil), wordpressSalts...),
		HintFor: transientHint, Settings: true, Primary: true,
	})
}

func saltHint() *detect.Hint {
	return &detect.Hint{Category: model.CatSecret, Source: "preset:" + wp,
		Note: "authentication key or salt; a copy that keeps it trusts production login cookies"}
}

func (e *env) siteOptions(p string) map[string]string {
	return e.options(model.SeverityCritical, p+"options", "option_name", "option_value", []string{
		"db_version", "woocommerce_version", "woocommerce_custom_orders_table_enabled",
	})
}

func metaHint(platform string, cat model.Category, note string) *detect.Hint {
	return &detect.Hint{Category: cat, Note: note, Source: "preset:" + platform}
}

func (e *env) wordpressUsers(b string) {
	users, usermeta := b+"users", b+"usermeta"
	e.column(users, "user_activation_key", hint(wp, model.CatSecret, "password reset key"))
	e.meta(usermeta, &MetaTable{
		Key: "meta_key", Value: "meta_value", Platform: wp,
		Keys: map[string]*detect.Hint{
			"session_tokens": {Category: model.CatSecret, Mask: "delete", Source: "preset:" + wp,
				Note: "login sessions, with IP addresses and user agents"},
			"community-events-location": metaHint(wp, model.CatGeo, "IP address and city saved by the dashboard events widget"),
			"description":               metaHint(wp, model.CatFreeText, "user biography"),
			"_application_passwords":    {Category: model.CatPasswordHash, Mask: "delete", Source: "preset:" + wp, Note: "application password hashes"},
		},
		Probe: []string{"first_name", "last_name", "nickname", "description", "session_tokens",
			"billing_email", "billing_phone", "billing_address_1", "shipping_address_1"},
		Primary: true,
	})
	e.rel(wp, usermeta, "user_id", users, "ID")
}

func (e *env) wordpressSite(p, b string) {
	users := b + "users"
	posts, postmeta, comments, commentmeta := p+"posts", p+"postmeta", p+"comments", p+"commentmeta"
	options := p + "options"

	e.column(posts, "post_password", postPasswordHint(model.SeverityLow, wp, "WordPress stores post passwords in plain text"))
	e.column(comments, "comment_agent", hint(wp, model.CatUserAgent, ""))
	e.res.RowSubjects = append(e.res.RowSubjects, RowSubject{
		Table: posts, Column: "post_title", Where: privacyRequests, IndexColumn: "post_type",
		Hint: metaHint(wp, model.CatEmail, "privacy requests keep the requester's email address in the title"),
	})

	main := p == b
	e.meta(postmeta, &MetaTable{
		Key: "meta_key", Value: "meta_value", Platform: wp,
		Keys: map[string]*detect.Hint{
			"_order_key": {Category: model.CatSecret, Severity: model.SeverityMedium, Source: "preset:" + wc,
				Note: "anyone with this key in a link can view the order"},
		},
		// bbPress replies, coupon restrictions and Contact Form 7 mail settings.
		Probe:   []string{"_bbp_author_ip", "customer_email", "_mail"},
		Primary: main,
	})
	e.meta(commentmeta, &MetaTable{Key: "meta_key", Value: "meta_value", Platform: wp, Primary: main})

	optionKeys := map[string]*detect.Hint{
		"admin_email":      metaHint(wp, model.CatEmail, "site administrator"),
		"new_admin_email":  metaHint(wp, model.CatEmail, "site administrator"),
		"mailserver_login": metaHint(wp, model.CatEmail, "post-by-email mailbox"),
		"mailserver_pass":  metaHint(wp, model.CatSecret, "post-by-email mailbox password"),
		"recovery_keys":    metaHint(wp, model.CatSecret, "recovery mode keys"),
		"wp_mail_smtp_mail_key": metaHint(wp, model.CatSecret,
			"WP Mail SMTP's key; it decrypts the SMTP password it stores"),
	}
	for _, k := range wordpressSalts {
		optionKeys[k] = saltHint()
	}
	e.meta(options, &MetaTable{
		Key: "option_name", Value: "option_value", Platform: wp, Keys: optionKeys,
		Probe:    append([]string{"admin_email", "mailserver_pass", "wp_mail_smtp_mail_key"}, wordpressSalts...),
		HintFor:  transientHint,
		Families: []detect.FamilyRule{umCache},
		Settings: true, Primary: main,
	})

	e.rel(wp, postmeta, "post_id", posts, "ID")
	e.rel(wp, posts, "post_author", users, "ID")
	e.rel(wp, posts, "post_parent", posts, "ID")
	e.rel(wp, comments, "comment_post_ID", posts, "ID")
	e.rel(wp, comments, "user_id", users, "ID")
	e.rel(wp, comments, "comment_parent", comments, "comment_ID")
	e.rel(wp, commentmeta, "comment_id", comments, "comment_ID")
	e.rel(wp, p+"term_relationships", "object_id", posts, "ID")
	e.rel(wp, p+"term_relationships", "term_taxonomy_id", p+"term_taxonomy", "term_taxonomy_id")
	e.rel(wp, p+"term_taxonomy", "term_id", p+"terms", "term_id")
	e.rel(wp, p+"termmeta", "term_id", p+"terms", "term_id")
	e.rel(wp, p+"links", "link_owner", users, "ID")

	e.online(func() { e.wordpressMail(p) })
}

// Mail plugins whose settings mean the site sends email through a service.
var mailPlugins = []struct{ option, label string }{
	{"wp_mail_smtp", "WP Mail SMTP"},
	{"postman_options", "Post SMTP"},
	{"fluentmail-settings", "FluentSMTP"},
	{"swpsmtp_options", "Easy WP SMTP"},
	{"easy_wp_smtp", "Easy WP SMTP"},
	{"mailgun", "Mailgun for WordPress"},
	{"sendgrid_api_key", "SendGrid"},
}

func (e *env) wordpressMail(p string) {
	keys := make([]string, len(mailPlugins))
	for i, m := range mailPlugins {
		keys[i] = m.option
	}
	opts := e.options(model.SeverityCritical, p+"options", "option_name", "option_value", keys)
	for _, m := range mailPlugins {
		raw, ok := opts[m.option]
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		detail := ""
		if mailer := detect.Flatten(raw)["mail.mailer"]; mailer != "" {
			detail = " (mailer: " + Safe(mailer) + ")"
		}
		lead := "Outgoing email is sent through " + m.label + detail
		e.sideEffect(model.SideEffect{
			Platform: wp, Kind: "email", Label: "send email", Table: p + "options", Item: m.option,
			Severity: model.SeverityHigh, Lead: lead, Summary: lead,
			Fix: "Point the mailer at a mail catcher such as Mailpit, or turn it off, in the copy",
		})
		if meta := e.res.Meta[p+"options"]; meta != nil {
			meta.Probe = append(meta.Probe, m.option)
		}
	}
}

func (e *env) woocommerce(p, b string, opts map[string]string) {
	users := b + "users"
	pl := model.Platform{Name: wc, Label: "WooCommerce", Prefix: p}
	if v := opts["woocommerce_version"]; v != "" {
		pl.Version = Safe(v)
	}
	hpos := opts["woocommerce_custom_orders_table_enabled"] == "yes" && e.has(p+"wc_orders")
	switch {
	case hpos:
		pl.Details = append(pl.Details, "orders in HPOS tables")
	case e.has(p + "wc_orders"):
		pl.Details = append(pl.Details, "orders stored as posts (HPOS tables exist but are not in use)")
	default:
		pl.Details = append(pl.Details, "orders stored as posts")
	}
	e.res.Platforms = append(e.res.Platforms, pl)

	orderKey := &detect.Hint{Category: model.CatSecret, Severity: model.SeverityMedium, Source: "preset:" + wc,
		Note: "anyone with this key in a link can view the order"}
	// On a shop the column holds order keys, as sensitive as _order_key.
	e.column(p+"posts", "post_password", postPasswordHint(model.SeverityMedium, wc,
		"WordPress post passwords in plain text, and the key of each order stored as a post"))
	e.column(p+"wc_order_addresses", "state", hint(wc, model.CatRegion, ""))
	e.column(p+"wc_customer_lookup", "state", hint(wc, model.CatRegion, ""))
	e.column(p+"wc_order_operational_data", "order_key", orderKey)
	e.column(p+"woocommerce_downloadable_product_permissions", "order_key", orderKey)
	e.column(p+"woocommerce_sessions", "session_value", hint(wc, model.CatSessionData, "carts and checkout details of visitors"))
	e.column(p+"woocommerce_api_keys", "consumer_key", hint(wc, model.CatSecret, "hashed REST API key"))
	e.column(p+"woocommerce_api_keys", "consumer_secret", hint(wc, model.CatSecret, "REST API secret"))
	e.column(p+"woocommerce_api_keys", "truncated_key", &detect.Hint{Ignore: true})
	e.column(p+"woocommerce_payment_tokens", "token", hint(wc, model.CatPaymentToken, "saved payment method at the gateway"))
	// Admin notes are named by their slug, such as wc-admin-new-sales-record.
	e.column(p+"wc_admin_notes", "name", &detect.Hint{Ignore: true})
	e.column(p+"wc_admin_note_actions", "name", &detect.Hint{Ignore: true})

	addressIndex := &detect.Hint{Category: model.CatAddress, Mask: "null", Source: "preset:" + wc,
		Note: "search index of the full address, email and phone; WooCommerce rebuilds it"}
	orderMeta := map[string]*detect.Hint{"_order_key": orderKey,
		"_billing_address_index": addressIndex, "_shipping_address_index": addressIndex}
	if meta := e.res.Meta[p+"postmeta"]; meta != nil {
		for k, h := range orderMeta {
			meta.Keys[k] = h
		}
	}
	orderProbe := []string{"_billing_email", "_billing_phone", "_billing_first_name", "_billing_last_name",
		"_billing_address_1", "_billing_postcode", "_shipping_address_1", "_customer_ip_address",
		"_customer_user_agent", "_billing_address_index", "_shipping_address_index", "_stripe_customer_id"}
	if meta := e.res.Meta[p+"postmeta"]; meta != nil && !hpos {
		meta.Probe = append(meta.Probe, orderProbe...)
	}
	main := p == b
	e.meta(p+"wc_orders_meta", &MetaTable{Key: "meta_key", Value: "meta_value", Platform: wc, Keys: orderMeta,
		Probe: []string{"_billing_address_index", "_shipping_address_index", "_stripe_customer_id"}, Primary: main})
	e.meta(p+"woocommerce_order_itemmeta", &MetaTable{Key: "meta_key", Value: "meta_value", Platform: wc, Primary: main})
	cardMeta := metaHint(wc, model.CatCardMeta, "")
	e.meta(p+"woocommerce_payment_tokenmeta", &MetaTable{Key: "meta_key", Value: "meta_value", Platform: wc, Primary: main,
		Keys: map[string]*detect.Hint{"last4": cardMeta, "expiry_year": cardMeta, "expiry_month": cardMeta, "card_type": cardMeta}})

	e.action(p+"woocommerce_sessions", "truncate", "carts and checkout details of live visitors")
	e.action(p+"woocommerce_api_keys", "truncate", "REST API credentials of the live store")
	e.action(p+"woocommerce_log", "truncate", "log messages often quote customer data")
	e.action(p+"actionscheduler_logs", "truncate", "background job logs")

	orders, ordersPK := p+"posts", "ID"
	if hpos {
		orders, ordersPK = p+"wc_orders", "id"
	}
	e.rel(wc, p+"wc_orders", "customer_id", users, "ID")
	e.rel(wc, p+"wc_orders", "parent_order_id", p+"wc_orders", "id")
	e.rel(wc, p+"wc_order_addresses", "order_id", p+"wc_orders", "id")
	e.rel(wc, p+"wc_orders_meta", "order_id", p+"wc_orders", "id")
	e.rel(wc, p+"wc_order_operational_data", "order_id", p+"wc_orders", "id")
	e.rel(wc, p+"woocommerce_order_items", "order_id", orders, ordersPK)
	e.rel(wc, p+"woocommerce_order_itemmeta", "order_item_id", p+"woocommerce_order_items", "order_item_id")
	e.rel(wc, p+"wc_customer_lookup", "user_id", users, "ID")
	e.rel(wc, p+"wc_order_stats", "order_id", orders, ordersPK)
	e.rel(wc, p+"wc_order_stats", "customer_id", p+"wc_customer_lookup", "customer_id")
	e.rel(wc, p+"wc_order_product_lookup", "order_id", orders, ordersPK)
	e.rel(wc, p+"wc_order_product_lookup", "customer_id", p+"wc_customer_lookup", "customer_id")
	e.rel(wc, p+"woocommerce_payment_tokens", "user_id", users, "ID")
	e.rel(wc, p+"woocommerce_payment_tokenmeta", "payment_token_id", p+"woocommerce_payment_tokens", "token_id")
	e.rel(wc, p+"woocommerce_downloadable_product_permissions", "order_id", orders, ordersPK)
	e.rel(wc, p+"woocommerce_downloadable_product_permissions", "user_id", users, "ID")
	e.rel(wc, p+"woocommerce_api_keys", "user_id", users, "ID")
	e.rel(wc, p+"wc_webhooks", "user_id", users, "ID")
	e.rel(wc, p+"actionscheduler_actions", "group_id", p+"actionscheduler_groups", "group_id")
	e.rel(wc, p+"actionscheduler_logs", "action_id", p+"actionscheduler_actions", "action_id")

	e.online(func() { e.wooGateways(p, e.wooAccounts(p)) })
	e.online(func() { e.wooWebhooks(p) })
	e.online(func() { e.actionScheduler(p) })
}

func yes(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "1", "true", "on":
		return true
	}
	return false
}

// wooGateways finds the payment gateways that are on in live mode, by their
// woocommerce_<gateway>_settings, and keeps those with a key and no mode for a
// warning. moved is wooAccounts'.
func (e *env) wooGateways(p string, moved bool) {
	opts := p + "options"
	if !e.has(opts, "option_name", "option_value") {
		return
	}
	// Those that name a mode come first: a shop can have hundreds that hold only a
	// key, such as a carrier's for every shipping zone.
	const most = 2000
	mode := "(" + holdsLiveWord("option_value") + ")"
	rows, err := e.rows(model.SeverityCritical, "SELECT option_name, LEFT(option_value, 65535), "+mode+" FROM "+sample.QuoteIdent(opts)+
		" WHERE (option_name LIKE ? ESCAPE '!' OR option_name = 'woocommerce-ppcp-settings') AND ("+mode+
		" OR option_value LIKE '%key%' OR option_value LIKE '%secret%' OR option_value LIKE '%token%' OR option_value LIKE '%pass%')"+
		" ORDER BY "+mode+" DESC, option_name LIMIT "+strconv.Itoa(most+1),
		"woocommerce!_%!_settings")
	switch {
	case len(rows) <= most:
	case rows[most][2] == "1":
		e.tooMany(model.SeverityCritical, "2,000 WooCommerce settings of "+opts+" that name a mode", "a live payment gateway")
	default: // what is left names no mode, so none of it can be a live gateway
		e.tooMany(model.SeverityNone, "2,000 WooCommerce settings of "+opts+" that name a mode or hold a key", "a service with a key and no mode")
	}
	if err != nil {
		e.warn(fmt.Sprintf("could not read WooCommerce payment settings: %s", dbconn.ErrorText(err)))
		return
	}
	// Listed by name: the server gives them in any order.
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	for _, r := range rows {
		name, kv := r[0], detect.Flatten(r[1])
		live, known := liveMode(kv)
		on, named := kv["enabled"]
		if named && !yes(on) || !known && (!named || !holdsKey(kv)) {
			continue
		}
		if meta := e.res.Meta[opts]; meta != nil {
			meta.Probe = append(meta.Probe, name) // so its keys get checked for secrets
		}
		if moved && name == "woocommerce-ppcp-settings" {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "woocommerce_"), "_settings")
		if !known {
			e.modeless = append(e.modeless, id)
		}
		if !live {
			continue
		}
		lead := fmt.Sprintf("Payment gateway %q is enabled in live mode", detect.ShowKey(id))
		e.sideEffect(model.SideEffect{
			Platform: wc, Kind: "payments", Label: "take live payments", Table: opts, Item: detect.ShowKey(name),
			Severity: model.SeverityHigh, Lead: lead, Summary: lead,
			Fix: "Switch the gateway to test or sandbox mode and remove the live keys in the copy",
		})
	}
}

// keyWords are the words in the names of settings that hold a credential.
var keyWords = []string{"key", "secret", "token", "pass", "password", "passphrase"}

// holdsKey reports whether a service's settings hold a credential, going by
// their names. A yes or a number under such a name isn't one.
func holdsKey(kv map[string]string) bool {
	for path, v := range kv {
		if len(v) >= 8 && slices.ContainsFunc(detect.NameWords(path[strings.LastIndexByte(path, '.')+1:]), func(w string) bool {
			return slices.Contains(keyWords, w)
		}) {
			return true
		}
	}
	return false
}

// wooAccounts finds the gateways that keep their mode outside
// woocommerce_<gateway>_settings, by the live account a shop is connected to. It
// reports whether PayPal Payments has moved to the settings read here: then
// woocommerce-ppcp-settings holds the mode of before, which the plugin no longer
// goes by.
func (e *env) wooAccounts(p string) (moved bool) {
	const (
		paypal       = "woocommerce-ppcp-data-common"
		paypalMoved  = "woocommerce_ppcp-settings-migration-is-done"
		square       = "wc_square_settings"
		squareTokens = "wc_square_access_tokens"
		mollie       = "mollie-payments-for-woocommerce_live_api_key"
		mollieTest   = "mollie-payments-for-woocommerce_test_mode_enabled"
	)
	opts := e.options(model.SeverityHigh, p+"options", "option_name", "option_value", []string{paypal, paypalMoved, square, squareTokens, mollie, mollieTest})
	merchant := detect.Flatten(opts[paypal])
	connected := yes(merchant["merchant_connected"])
	for _, g := range []struct {
		name, item, keys string // the setting that names it, and the one that holds its keys
		live             bool
	}{
		{"PayPal Payments", paypal, paypal, connected && !yes(merchant["sandbox_merchant"])},
		{"Square", square, squareTokens, detect.Flatten(opts[squareTokens])["production"] != "" && !yes(detect.Flatten(opts[square])["enable_sandbox"])},
		{"Mollie", mollie, mollie, strings.HasPrefix(opts[mollie], "live_") && !yes(opts[mollieTest])},
	} {
		if meta := e.res.Meta[p+"options"]; meta != nil && opts[g.keys] != "" {
			meta.Probe = append(meta.Probe, g.keys) // so they get checked for secrets
		}
		if !g.live {
			continue
		}
		lead := g.name + " is connected in live mode"
		e.sideEffect(model.SideEffect{
			Platform: wc, Kind: "payments", Label: "take live payments", Table: p + "options", Item: g.item,
			Severity: model.SeverityHigh, Lead: lead, Summary: lead,
			Fix: "Disconnect it in the copy, or connect it to a sandbox account",
		})
	}
	return connected || yes(opts[paypalMoved])
}

func (e *env) wooWebhooks(p string) {
	t := p + "wc_webhooks"
	if !e.has(t, "status") {
		return
	}
	n, err := e.count(model.SeverityHigh, "SELECT COUNT(*) FROM "+sample.QuoteIdent(t)+" WHERE status = 'active'")
	if err != nil {
		e.warn(fmt.Sprintf("could not count webhooks: %s", dbconn.ErrorText(err)))
		return
	}
	if n > 0 {
		lead := fmt.Sprintf("%d active webhooks would send order and customer data from staging to their delivery URLs", n)
		e.sideEffect(model.SideEffect{
			Platform: wc, Kind: "webhooks", Label: "post to webhooks", Table: t, Severity: model.SeverityHigh,
			Count: n, Lead: lead, Summary: lead,
			Fix: "Set status to 'disabled' (or delete the rows) in the copy",
		})
	}
}

func (e *env) actionScheduler(p string) {
	t := p + "actionscheduler_actions"
	if !e.has(t, "hook", "status") {
		return
	}
	q := sample.QuoteIdent(t)
	rows, err := e.rows(model.SeverityCritical, "SELECT hook, COUNT(*) FROM "+q+" WHERE status = 'pending' AND hook LIKE ? ESCAPE '!'"+
		" GROUP BY hook ORDER BY hook LIMIT 100", "%scheduled!_subscription!_payment%")
	if err != nil {
		e.warn(fmt.Sprintf("could not count scheduled subscription payments: %s", dbconn.ErrorText(err)))
	}
	for _, r := range rows { // each is a finding, so the limit hides none
		lead := fmt.Sprintf("%s subscription renewal payments are scheduled", r[1])
		rest := "; staging would try to charge customers when they fall due"
		e.sideEffect(model.SideEffect{
			Platform: wc, Kind: "payments", Label: "charge customers", Table: t, Item: detect.ShowKey(r[0]),
			Severity: model.SeverityCritical, Count: parseCount(r[1]), Lead: lead, Summary: lead + rest,
			Fix: "Cancel these actions in the copy, or make sure WooCommerce Subscriptions starts in staging mode",
		})
	}
	total, err := e.count(model.SeverityMedium, "SELECT COUNT(*) FROM "+q+" WHERE status = 'pending'")
	if err != nil {
		e.warn(fmt.Sprintf("could not count scheduled actions: %s", dbconn.ErrorText(err)))
		return
	}
	if total == 0 {
		return
	}
	rows, err = e.rows(model.SeverityNone, "SELECT hook, COUNT(*) FROM "+q+" WHERE status = 'pending' GROUP BY hook ORDER BY COUNT(*) DESC, hook LIMIT 10")
	if err != nil {
		e.warn(fmt.Sprintf("could not group scheduled actions: %s", dbconn.ErrorText(err)))
	}
	lead := fmt.Sprintf("%d pending scheduled actions would run on staging", total)
	rest := fmt.Sprintf(" (most common: %s)", topCounts(rows, 3)) // ten hooks can leave out the renewals
	e.sideEffect(model.SideEffect{
		Platform: wc, Kind: "scheduled_jobs", Label: "run scheduled actions", Table: t, Severity: model.SeverityMedium,
		Count: total, Lead: lead, Summary: lead + rest,
		Fix: "Cancel pending actions in the copy, or turn off WP-Cron and Action Scheduler there",
	})
}

func parseCount(s string) int64 {
	var n int64
	fmt.Sscan(s, &n)
	return n
}
