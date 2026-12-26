package detect

import (
	"cmp"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

func TestTokens(t *testing.T) {
	cases := map[string][]string{
		"customerEmail":     {"customer", "email"},
		"billing_address_1": {"billing", "address", "1"},
		"IPAddress":         {"ip", "address"},
		"comment_author_IP": {"comment", "author", "ip"},
		"x-forwarded-for":   {"x", "forwarded", "for"},
		"cc_last4":          {"cc", "last", "4"},
		"firstname":         {"first", "name"},
		"user_pass":         {"user", "pass"},
		"ID":                {"id"},
		"post_ID":           {"post", "id"},
		"_billing_email":    {"billing", "email"},
		"HTTPUserAgent":     {"http", "user", "agent"},
	}
	for in, want := range cases {
		if got := Tokens(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Tokens(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchName(t *testing.T) {
	cases := []struct {
		table, column, dataType string
		want                    model.Category
	}{
		// WordPress
		{"wp_users", "user_email", "varchar", model.CatEmail},
		{"wp_users", "user_pass", "varchar", model.CatPasswordHash},
		{"wp_users", "user_login", "varchar", model.CatUsername},
		{"wp_users", "user_nicename", "varchar", model.CatUsername},
		{"wp_users", "display_name", "varchar", model.CatPersonName},
		{"wp_users", "user_url", "varchar", model.CatWebsite},
		{"wp_users", "user_activation_key", "varchar", model.CatSecret},
		{"wp_users", "user_registered", "datetime", ""},
		{"wp_users", "user_status", "int", ""},
		{"wp_users", "ID", "bigint", ""},
		{"wp_comments", "comment_author", "tinytext", model.CatPersonName},
		{"wp_comments", "comment_author_email", "varchar", model.CatEmail},
		{"wp_comments", "comment_author_IP", "varchar", model.CatIPAddress},
		{"wp_comments", "comment_author_url", "varchar", model.CatWebsite},
		{"wp_comments", "comment_post_ID", "bigint", ""},
		{"wp_comments", "comment_count", "bigint", ""},
		{"wp_comments", "comment_content", "text", model.CatFreeText},
		{"wp_comments", "comment_approved", "varchar", ""},
		{"wp_comments", "comment_karma", "int", ""},
		{"wp_posts", "post_author", "bigint", ""},
		{"wp_posts", "post_title", "text", ""},
		// Meta keys are judged as text.
		{"wp_postmeta", "_billing_phone", "", model.CatPhone},
		{"wp_postmeta", "_billing_first_name", "", model.CatPersonName},
		{"wp_postmeta", "_customer_ip_address", "", model.CatIPAddress},
		{"wp_postmeta", "_customer_user_agent", "", model.CatUserAgent},
		{"wp_postmeta", "_billing_address_index", "", model.CatAddress},
		{"wp_postmeta", "_stripe_customer_id", "", model.CatPaymentToken},
		{"wp_postmeta", "_transaction_id", "", ""},
		{"wp_usermeta", "session_tokens", "", model.CatSecret},
		{"wp_usermeta", "billing_state", "", model.CatRegion},
		{"wp_usermeta", "billing_company", "", model.CatCompany},
		{"wp_usermeta", "nickname", "", model.CatPersonName},
		{"wp_options", "mailserver_pass", "", model.CatSecret},
		// Magento 2
		{"customer_entity", "firstname", "varchar", model.CatPersonName},
		{"customer_entity", "dob", "date", model.CatDateOfBirth},
		{"customer_entity", "taxvat", "varchar", model.CatNationalID},
		{"customer_entity", "gender", "int", model.CatGender},
		{"customer_entity", "password_hash", "varchar", model.CatPasswordHash},
		{"customer_entity", "rp_token", "varchar", model.CatSecret},
		{"customer_entity", "rp_token_created_at", "datetime", ""},
		{"customer_entity", "default_billing", "int", ""},
		{"customer_entity", "failures_num", "smallint", ""},
		{"customer_address_entity", "street", "text", model.CatAddress},
		{"customer_address_entity", "telephone", "varchar", model.CatPhone},
		{"customer_address_entity", "fax", "varchar", model.CatPhone},
		{"customer_address_entity", "postcode", "varchar", model.CatPostcode},
		{"customer_address_entity", "country_id", "varchar", model.CatCountry},
		{"customer_address_entity", "region", "varchar", model.CatRegion},
		{"customer_address_entity", "region_id", "int", ""},
		{"customer_address_entity", "vat_id", "varchar", model.CatNationalID},
		{"customer_address_entity", "vat_is_valid", "int", ""},
		{"customer_address_entity", "vat_request_id", "varchar", ""},
		{"sales_order", "remote_ip", "varchar", model.CatIPAddress},
		{"sales_order", "x_forwarded_for", "varchar", model.CatIPAddress},
		{"sales_order", "customer_note", "text", model.CatFreeText},
		{"sales_order", "customer_note_notify", "smallint", ""},
		{"sales_order", "customer_id", "int", ""},
		{"sales_order", "state", "varchar", ""},
		{"sales_order", "increment_id", "varchar", ""},
		{"sales_order_tax", "tax_id", "int", ""},
		{"sales_order_payment", "cc_last_4", "varchar", model.CatCardMeta},
		{"sales_order_payment", "cc_owner", "varchar", model.CatPersonName},
		{"sales_order_payment", "cc_exp_month", "varchar", model.CatCardMeta},
		{"customer_grid_flat", "name", "text", model.CatPersonName},
		// Laravel
		{"users", "name", "varchar", model.CatPersonName},
		{"users", "email", "varchar", model.CatEmail},
		{"users", "email_verified_at", "timestamp", ""},
		{"users", "remember_token", "varchar", model.CatSecret},
		{"users", "two_factor_secret", "text", model.CatSecret},
		{"users", "two_factor_recovery_codes", "text", model.CatSecret},
		{"users", "two_factor_confirmed_at", "timestamp", ""},
		{"users", "stripe_id", "varchar", model.CatPaymentToken},
		{"users", "pm_last_four", "varchar", model.CatCardMeta},
		{"sessions", "ip_address", "varchar", model.CatIPAddress},
		{"sessions", "user_agent", "text", model.CatUserAgent},
		{"sessions", "last_activity", "int", ""},
		{"personal_access_tokens", "token", "varchar", model.CatSecret},
		{"personal_access_tokens", "tokenable_type", "varchar", ""},
		{"configuration", "PASSWORD_RESET_TOKEN_MINUTES_VALID", "", ""},
		{"wp_options", "opening_hours_api_key", "", model.CatSecret},
		{"wp_options", "acme_30_days_license_key", "", model.CatSecret},
		{"settings", "api_key_days", "", ""},
		// Generic
		{"products", "name", "varchar", ""},
		{"settings", "email_enabled", "tinyint", ""},
		{"users", "email_hash", "varchar", ""},
		{"users", "mobile", "tinyint", ""},
		{"orders", "zip", "varchar", model.CatPostcode},
		{"backups", "zip_file", "varchar", ""},
		{"stores", "lat", "decimal", model.CatGeo},
		{"orders", "phone_country_code", "varchar", ""},
		{"payments", "iban", "varchar", model.CatBankAccount},
		{"payments", "cvv", "varchar", model.CatCardMeta},
		{"payments", "card_number", "varchar", model.CatCardNumber},
		{"tickets", "message", "text", model.CatFreeText},
		{"geo", "geo_country", "varchar", model.CatCountry},
		{"accounts", "last_login", "datetime", ""},
		{"accounts", "login", "varchar", model.CatUsername},
		{"subscribers", "address_id", "int", ""},
		{"servers", "mac_address", "varchar", ""},
		{"smtp", "smtp_password", "varchar", model.CatPasswordHash},
		// Settings whose names say more than they hold.
		{"wp_usermeta", "default_password_nag", "", ""},
		{"wp_options", "woocommerce_registration_generate_password", "", ""},
		{"wp_options", "woocommerce_myaccount_lost_password_endpoint", "", ""},
		{"wp_options", "woocommerce_myaccount_edit_address_endpoint", "", ""},
		{"wp_options", "woocommerce_email_background_color", "", ""},
		{"rank_math_analytics_objects", "mobile_pagescore", "varchar", ""},
		{"rank_math_analytics_objects", "mobile_interactive", "double", ""},
		{"um_role", "_um_after_login", "", ""},
		{"um_options", "login_align", "", ""},
		{"um_options", "login_primary_btn_word", "", ""},
		{"wp_options", "smtp_login", "", model.CatUsername},
		{"wp_options", "smtp_login_2", "", model.CatUsername},
		{"users", "generated_password", "varchar", model.CatPasswordHash},
		// Notification recipients are email addresses.
		{"wp_options", "fixture_admin_recipient", "", model.CatEmail},
		{"settings", "recipients", "varchar", model.CatEmail},
		{"orders", "recipient_name", "varchar", model.CatPersonName},
		{"gifts", "recipient_message", "text", model.CatFreeText},
		// Passwords named pass: a person's, a service's, or no password.
		{"admin", "pass", "varchar", model.CatPasswordHash},
		{"client", "pass", "varchar", model.CatPasswordHash},
		{"settings", "admin_pass", "varchar", model.CatPasswordHash},
		{"servers", "ftppass", "varchar", model.CatSecret},
		{"servers", "sshpass", "varchar", model.CatSecret},
		{"servers", "db_pass", "varchar", model.CatSecret},
		{"games", "battle_pass", "varchar", ""},
		{"games", "season_pass", "varchar", ""},
		{"games", "boarding_pass", "varchar", ""},
		{"games", "day_pass", "varchar", ""},
		{"games", "test_pass", "varchar", ""},
		{"players", "current_pass", "varchar", ""},
		{"users", "new_pass", "varchar", model.CatPasswordHash},
		// pass at the end of a name that is a system's, one a module signs in
		// to, with a number or an account's word after it.
		{"wp_options", "soap_pass", "", model.CatSecret},
		{"wp_options", "rest_pass", "", model.CatSecret},
		{"wp_options", "ldap_pass", "", model.CatSecret},
		{"wp_options", "partner_pass", "", model.CatSecret},
		{"wp_options", "gateway_pass", "", model.CatSecret},
		{"wp_options", "auth_pass", "", model.CatSecret},
		{"wp_options", "mysql_pass", "", model.CatSecret},
		{"wp_options", "acme_erp_pass", "", model.CatSecret},
		{"wp_options", "soap_pass_live", "", model.CatSecret},
		{"wp_options", "soap_pass2", "", model.CatSecret},
		{"wp_options", "default_ldap_pass", "", model.CatSecret},
		{"wp_options", "guest_soap_pass", "", model.CatSecret},
		{"carriers", "ws_pass", "varchar", model.CatSecret},
		{"stores", "sms_provider_pass", "varchar", model.CatSecret},
		{"core_config_data", "erp/general/soap_pass", "", model.CatSecret},
		// In a table of settings a module's or a provider's name may stand
		// between. In another table it says what kind of pass it is.
		{"core_config_data", "sms/general/pass", "", model.CatSecret},
		{"core_config_data", "sms/acme/pass", "", model.CatSecret},
		{"core_config_data", "carriers/acme/pass", "", model.CatSecret},
		{"core_config_data", "payment/acme/pass", "", model.CatSecret},
		{"stores", "ldap_bind_pass", "varchar", model.CatSecret},
		{"stores", "smtp_relay_pass", "varchar", model.CatSecret},
		{"stores", "gateway_merchant_pass", "varchar", model.CatSecret},
		{"wp_options", "db_master_pass", "", model.CatSecret},
		{"stores", "db_master_pass", "varchar", ""},
		// So there an import's, a test's and a ticket's pass count too.
		{"wp_options", "erp_import_pass", "", model.CatSecret},
		{"wp_options", "acme_api_test_pass", "", model.CatSecret},
		{"wp_options", "partner_gold_pass", "", model.CatSecret},
		// Tickets, steps and results, behind a system's word or without one.
		{"deliveries", "sms_delivery_pass", "varchar", ""},
		{"visitors", "partner_vip_pass", "varchar", ""},
		{"events", "partner_pass", "varchar", ""},
		{"loyalty", "partner_pass", "varchar", ""},
		{"orders", "museum_partner_pass", "varchar", ""},
		{"orders", "payment_pass", "varchar", ""},
		{"erp", "partner_server_pass", "varchar", model.CatSecret},
		{"wp_options", "acme_payment_pass", "", model.CatSecret},
		{"mail_log", "mail_dkim_pass", "varchar", ""},
		{"mail_log", "mail_spf_pass", "varchar", ""},
		{"jobs", "db_cleanup_pass", "varchar", ""},
		{"imports", "erp_sync_pass", "varchar", ""},
		{"imports", "api_import_pass", "varchar", ""},
		{"api_monitor", "acme_api_test_pass", "varchar", ""},
		{"wp_options", "mail_dkim_pass", "", ""},
		{"wp_options", "partner_vip_pass", "", ""},
		{"wp_options", "smtp_last_pass", "", ""},
		{"wp_options", "api_event_pass", "", ""},
		{"core_config_data", "partner/tickets/vip_pass", "", ""},
		{"wp_options", "pass", "", ""},
		{"wp_options", "pass_live", "", ""},
		{"wp_options", "smspass", "", ""},
		{"wp_options", "second_pass", "", ""},
		{"wp_options", "hit_for_pass", "", ""},
		{"wp_options", "auto_pass", "", ""},
		{"wp_options", "audit_pass", "", ""},
		{"wp_options", "default_pass", "", ""},
		{"wp_options", "waf_bypass", "", ""},
		{"wp_options", "compass", "", ""},
		{"wp_options", "soap_pass_through", "", ""},
		{"wp_options", "soap_pass_rate", "", ""},
		// The word for a password in German, Spanish, Portuguese, Polish,
		// French and Dutch, and settings that only speak of one.
		{"benutzer", "passwort", "varchar", model.CatPasswordHash},
		{"users", "kennwort", "varchar", model.CatPasswordHash},
		{"usuarios", "contrasena", "varchar", model.CatPasswordHash},
		{"usuarios", "contrase\u00f1a", "varchar", model.CatPasswordHash},
		{"usuarios", "senha", "varchar", model.CatPasswordHash},
		{"uzytkownicy", "haslo", "varchar", model.CatPasswordHash},
		{"uzytkownicy", "has\u0142o", "varchar", model.CatPasswordHash},
		{"utilisateurs", "mot_de_passe", "varchar", model.CatPasswordHash},
		{"utilisateurs", "motdepasse", "varchar", model.CatPasswordHash},
		{"gebruikers", "wachtwoord", "varchar", model.CatPasswordHash},
		{"kunden", "passwort_hash", "varchar", model.CatPasswordHash},
		{"wp_posts", "seite_passwort", "varchar", model.CatPasswordHash},
		{"wp_options", "senha_smtp", "", model.CatPasswordHash},
		{"wp_options", "acme_passwort_laenge", "", ""},
		{"wp_options", "passwort_l\u00e4nge", "", ""},
		{"wp_options", "passwort_staerke", "", ""},
		{"wp_options", "passwort_vergessen_seite", "", ""},
		{"wp_options", "passwort_seite", "", ""},
		{"wp_options", "kennwort_ablauf", "", ""},
		{"wp_options", "contrasena_olvidada_url", "", ""},
		{"wp_options", "recordar_contrasena", "", ""},
		{"wp_options", "senha_tamanho_minimo", "", ""},
		{"wp_options", "esqueci_senha", "", ""},
		{"wp_options", "haslo_dlugosc", "", ""},
		{"wp_options", "mot_de_passe_oublie", "", ""},
		{"wp_options", "acme_senha_esquecida", "", ""},
		{"wp_options", "wachtwoord_vergeten_pagina", "", ""},
		{"benutzer", "passwort_geaendert", "varchar", ""},
		// Keys that say in their name that they are secret.
		{"wp_options", "encryption_key", "", model.CatSecret},
		{"wp_options", "acme_data_at_rest_encryption_key", "", model.CatSecret},
		{"wp_options", "encryptionKey", "", model.CatSecret},
		{"core_config_data", "acme/security/encryption_key", "", model.CatSecret},
		{"stores", "shared_key", "varchar", model.CatSecret},
		{"vpn_peers", "pre_shared_key", "varchar", model.CatSecret},
		{"users", "passkey", "varchar", model.CatSecret},
		{"wp_options", "acme_pass_key", "", model.CatSecret},
		{"mailboxes", "app_pass", "varchar", model.CatSecret},
		{"wp_options", "encryption_key_version", "", ""},
		{"wp_options", "encryption_key_id", "", ""},
		{"wp_options", "public_encryption_key", "", ""},
		{"wp_options", "shared_key_type", "", ""},
		{"wp_options", "enable_passkey", "", ""},
		{"wp_options", "passkey_count", "", ""},
		{"wp_options", "season_pass_key", "", ""},
		{"lifts", "ski_pass_key", "varchar", ""},
		{"wp_options", "in_app_pass", "", ""},
		{"tickets", "app_pass", "varchar", ""},
		// Words that say too little: a public key, a file, a field to hash by.
		{"wp_options", "signing_key", "", ""},
		{"wp_options", "hash_key", "", ""},
		{"wp_options", "key", "", ""},
		{"wp_options", "pin", "", ""},
		{"wp_options", "auth", "", ""},
		// Names that describe passwords rather than hold one.
		{"settings", "password_type", "varchar", ""},
		{"settings", "password_mode", "varchar", ""},
		{"settings", "password_rules", "varchar", ""},
		{"settings", "password_page", "varchar", ""},
		{"settings", "password_timeout", "int", ""},
		{"settings", "password_field_color", "varchar", ""},
		{"users", "password_set_by", "varchar", ""},
		{"users", "password_salt", "varchar", model.CatSecret},
		{"users", "password_iv", "varchar", ""},
		{"users", "password_last_set", "varchar", model.CatPasswordHash},
		{"users", "set_password", "varchar", model.CatPasswordHash},
		// Login keys, signatures, Twitter's abbreviations, BYOND's ckey.
		{"members", "member_login_key", "varchar", model.CatSecret},
		{"core_sys_cp_sessions", "session_member_login_key", "varchar", model.CatSecret},
		{"mybb_users", "loginkey", "varchar", model.CatSecret},
		{"settings", "api_signature", "", model.CatSecret},
		{"core_sys_conf_settings", "shoutbox_twitter_ckey", "", model.CatSecret},
		{"core_sys_conf_settings", "shoutbox_twitter_csecret", "", model.CatSecret},
		{"core_sys_conf_settings", "shoutbox_twitter_asecret", "", model.CatSecret},
		{"core_sys_conf_settings", "shoutbox_twitter_atoken", "", model.CatSecret},
		{"player", "ckey", "varchar", ""},
		{"ban", "ckey", "varchar", ""},
		// Run-together IPs, and network addresses that aren't streets.
		{"mybb_users", "regip", "varbinary", model.CatIPAddress},
		{"mybb_users", "lastip", "varbinary", model.CatIPAddress},
		{"flows", "src_addr", "varchar", model.CatIPAddress},
		{"flows", "srcaddr", "varchar", model.CatIPAddress},
		{"flows", "clientaddr", "varchar", model.CatIPAddress},
		{"bot_visits", "request_addr", "text", ""},
		// Address parts, and the name on an address.
		{"addresses", "street_name", "varchar", model.CatAddress},
		{"addresses", "street_code", "varchar", model.CatAddress},
		{"paypal_ipn", "address_street", "", model.CatAddress},
		{"paypal_ipn", "address_city", "", model.CatCity},
		{"paypal_ipn", "address_state", "", model.CatRegion},
		{"paypal_ipn", "address_zip", "", model.CatPostcode},
		{"paypal_ipn", "address_country", "", model.CatCountry},
		{"paypal_ipn", "address_country_code", "", model.CatCountry},
		{"paypal_ipn", "address_name", "", model.CatPersonName},
		{"paypal_ipn", "address_status", "", ""},
		{"addresses", "address_name", "varchar", ""},
		{"orders", "shipping_address_name", "varchar", model.CatPersonName},
		// Group, role and product names aren't people's.
		{"admin_group", "name", "varchar", ""},
		{"ab_customer_groups", "name", "varchar", ""},
		{"ab_user_groups", "name", "varchar", ""},
		{"user_roles", "name", "varchar", ""},
		{"user_products", "name", "varchar", ""},
		{"team_members", "name", "varchar", model.CatPersonName},
		{"members", "name", "varchar", model.CatPersonName},
		// Names, handles and birthdays the rules missed.
		{"members", "members_seo_name", "varchar", model.CatUsername},
		{"nexus_packages", "p_seo_name", "varchar", ""},
		{"core_sys_conf_settings", "username_characters", "", ""},
		{"members", "first_login", "varchar", ""},
		{"game_logs", "summonername", "varchar", model.CatUsername},
		{"stats", "player_name", "varchar", model.CatUsername},
		{"members", "bday_day", "int", model.CatDateOfBirth},
		{"members", "bday_month", "int", model.CatDateOfBirth},
		{"members", "bday_year", "int", model.CatDateOfBirth},
		{"members", "birth_month", "int", model.CatDateOfBirth},
		{"user__field_birthday", "field_birthday_value", "varchar", model.CatDateOfBirth},
		// Settings about birthdays, a loyalty plugin's or a form's.
		{"settings", "birthday_points", "", ""},
		{"settings", "birthday_reward", "", ""},
		{"settings", "birthday_message", "", model.CatFreeText},
		{"settings", "dob_min_year", "", ""},
		{"settings", "max_birth_year", "int", ""},
		{"competitions", "min_birth_year", "year", ""},
		{"competitions", "birth_year_max", "year", ""},
		{"offers", "birth_day_points", "date", ""},
		{"offers", "rewards_birth", "date", model.CatDateOfBirth},
		{"settings", "birthday_format", "", ""},
		{"settings", "birthday_label", "", ""},
		{"usermeta", "wc_points_rewards_birthday", "", model.CatDateOfBirth},
		{"usermeta", "rewards_birthday", "", model.CatDateOfBirth},
		{"usermeta", "loyalty_points_dob", "", model.CatDateOfBirth},
		{"usermeta", "bonus_card_birth_date", "", model.CatDateOfBirth},
		{"gifts", "message_recipient_dob", "", model.CatDateOfBirth},
		// Device and hardware IDs; a bare device_id points at a devices table.
		{"members", "hwid", "text", model.CatDeviceID},
		{"activations", "hwid", "varchar", model.CatDeviceID},
		{"members", "hwid_updated_date", "datetime", ""},
		{"jobs", "machine_id", "varchar", model.CatDeviceID},
		{"phones", "imei", "bigint", model.CatDeviceID},
		{"devices", "device_id", "varchar", ""},
		// Messages between people, and text that isn't one.
		{"message_topics", "mt_title", "varchar", model.CatFreeText},
		{"inline_notifications", "notify_text", "text", model.CatFreeText},
		{"message_posts", "msg_post", "mediumtext", model.CatFreeText},
		{"mybb_privatemessages", "subject", "varchar", model.CatFreeText},
		{"phpbb_privmsgs", "message_subject", "varchar", model.CatFreeText},
		{"pmtext", "title", "varchar", model.CatFreeText},
		{"profile_portal", "signature", "text", model.CatFreeText},
		{"wp_pm_tasks", "title", "varchar", ""},
		{"email_templates", "subject", "varchar", ""},
		{"bulk_mail", "mail_subject", "varchar", ""},
		{"message_translations", "text", "text", ""},
		{"logs", "msg", "text", ""},
		{"logs", "error_msg", "text", ""},
		{"gf_form_meta", "notifications", "longtext", ""},
		{"adminnotification_inbox", "title", "varchar", ""},
		{"ab_ant_messages", "title", "varchar", ""},
		// Company settings that aren't company names.
		{"setting", "company_privacy_policy", "", ""},
		{"setting", "company_tos", "", ""},
		{"setting", "company_signature", "", model.CatFreeText},
		{"setting", "company_note", "", model.CatFreeText},
		{"setting", "company_name", "", model.CatCompany},
		// Words that describe a password rule a name out only after it.
		{"node__field_wifi_password", "field_wifi_password_value", "varchar", model.CatPasswordHash},
		{"wp_posts", "page_password", "varchar", model.CatPasswordHash},
		{"settings", "password_field_class", "varchar", ""},
		{"settings", "password_page", "varchar", ""},
		// An email account's password; a mail or FTP server's users' hashes.
		{"settings", "emailpass", "varchar", model.CatSecret},
		{"settings", "email_pass", "varchar", model.CatSecret},
		{"ftp_users", "pass", "varchar", model.CatPasswordHash},
		{"proxy_accounts", "pass", "varchar", model.CatPasswordHash},
		{"smtp_logins", "pass", "varchar", model.CatPasswordHash},
		{"smtp_servers", "pass", "varchar", model.CatSecret},
		// A message's type, status and key, and the types, statuses and
		// categories of tickets, aren't messages.
		{"messages", "content_type", "varchar", ""},
		{"chat_messages", "post_status", "varchar", ""},
		{"message_posts", "msg_post_key", "varchar", ""},
		{"ticket_types", "title", "varchar", ""},
		{"ticket_statuses", "title", "varchar", ""},
		{"notification_types", "title", "varchar", ""},
		{"ticket_categories", "title", "varchar", ""},
		{"ticket_priorities", "title", "varchar", ""},
		{"chat_rooms", "title", "varchar", ""},
		{"message_folders", "title", "varchar", ""},
		{"tickets", "title", "varchar", model.CatFreeText},
		{"room_messages", "text", "text", model.CatFreeText},
		// Webhook names, and Paddle Classic's and PHP's credentials, come
		// after every other rule, so names those know keep their category.
		{"integrations", "discord_webhook", "varchar", model.CatSecret},
		{"integrations", "slack_webhook_url", "varchar", model.CatSecret},
		{"integrations", "webhook_url", "varchar", model.CatSecret},
		{"paddle_settings", "vendor_auth_code", "varchar", model.CatSecret},
		{"integrations", "webhook_id", "varchar", ""},
		{"integrations", "webhook_status", "varchar", ""},
		{"integrations", "webhook_events", "varchar", ""},
		{"integrations", "use_webhook", "varchar", ""},
		{"integrations", "webhook_key", "varchar", ""},
		{"orders", "auth_code", "varchar", ""},
		{"payments", "transaction_auth_code", "varchar", ""},
		{"paddle_settings", "vendor_auth_code_old", "varchar", ""},
		{"integrations", "email_webhook", "varchar", model.CatEmail},
		{"integrations", "phone_webhook", "varchar", model.CatPhone},
		{"integrations", "company_webhook", "varchar", model.CatCompany},
		{"integrations", "message_webhook", "varchar", model.CatFreeText},
		{"integrations", "ip_webhook", "varchar", model.CatIPAddress},
		{"integrations", "client_ip_hook_url", "varchar", model.CatIPAddress},
	}
	for _, c := range cases {
		tc := tStr
		if c.dataType != "" {
			tc = classOf(c.dataType)
		}
		var got model.Category
		if m := MatchName(NameWords(c.column), Tokens(c.table), tc); m != nil {
			got = m.Category
		}
		if got != c.want {
			t.Errorf("%s.%s (%s): got %q, want %q", c.table, c.column, c.dataType, got, c.want)
		}
	}
	// Phones and national IDs under names that don't say so, and names that
	// hold the same words and are something else, or say too little.
	for want, columns := range map[model.Category]string{
		model.CatPhone: "contact_no contact_number contact_num cell_number mob_no ph_num landline land_line gsm user_gsm gsm_number " +
			"viber contact_viber viber_2 viber_no contactno mobileno cellno telno mobno phno aadhaar_mobile " +
			"company_contact_no contact_person_cell_no billing_address_landline contact_no_2 contact_no_home landline_office",
		model.CatNationalID: "aadhaar aadhar_no adhaar adhar cnic dni curp cuil cedula personnummer fodselsnummer tckn kimlik emirates_id " +
			"iqama civil_id nric nic_no nid_number id_no idno national_identity account_holder_cnic cnic_father nid_number_nominee " +
			"name_as_per_cnic",
		model.CatSecret:     "viber_webhook gsm_webhook landline_webhook viber_token contact_number_token",
		model.CatUsername:   "viber_username",
		model.CatCardNumber: "pan",
		// Another kind's word behind the new ones says what the column holds.
		model.CatFreeText: "contact_note contact_no_note cell_number_remarks cnic_notes message_viber",
		model.CatAddress: "cnic_address aadhaar_card_address nric_address landline_address " +
			"address_as_per_cnic address_on_aadhaar address_as_in_nric address_from_aadhaar address_for_contact_no " +
			"address_of_cnic address_by_cnic address_via_cnic address_with_cnic",
		model.CatPersonName: "cnic_full_name dni_first_name contact_no_contact_person first_name_as_per_aadhaar",
		model.CatCity:       "cedula_city contact_no_city",
		model.CatCompany:    "contact_no_company",
		"": "contact cell mob ph nic nid cell_node viber_name viber_user gsm_operator gsm_signal contact_no_verified cell_no_type " +
			"verified_contact_no status_cnic order_id_no emp_id_no item_idno cnic_type nic_no_status rfc cpr voter_id tin ein rut cuit",
	} {
		for _, column := range strings.Fields(columns) {
			var got model.Category
			if m := MatchName(NameWords(column), Tokens("customers"), tStr); m != nil {
				got = m.Category
			}
			if got != want {
				t.Errorf("%s: got %q, want %q", column, got, want)
			}
		}
	}
}

// Paths are named in the context of the table, the column or meta key
// holding them, and the keys above them.
func TestMatchNameInContext(t *testing.T) {
	cases := []struct {
		name, ctx string
		want      model.Category
	}{
		// WP Mail SMTP's smtp.pass and UpdraftPlus's FTP settings.
		{"pass", "wp options wp mail smtp smtp", model.CatSecret},
		{"pass", "wp options updraft ftp settings", model.CatSecret},
		// PHP_AUTH_PW in a logged $_SERVER array.
		{"PHP_AUTH_PW", "request logs server vars", model.CatSecret},
		// POST data in an admin login log.
		{"newpass", "admin login logs admin post details post", model.CatPasswordHash},
		{"currentpass", "admin login logs admin post details post", model.CatPasswordHash},
		// IPN data in a log column, and in a table named with one run-together word.
		{"address_name", "logs ipn data", model.CatPersonName},
		{"address_name", "paypalsales data", model.CatPersonName},
		{"address_name", "addresses data", ""},
		// WooCommerce's remote specs: plugin and action names aren't people's,
		// although the option's own name says admin.
		{"name", "wp options transient woocommerce admin remote free extensions specs en us plugins", ""},
		{"name", "wp options transient woocommerce admin remote inbox notifications specs en us install actions", ""},
		{"title", "wp options transient woocommerce admin remote inbox notifications specs en us", ""},
		// IPB's cached app menu: the shoutbox's menu titles aren't messages.
		{"title", "cache store app menu cache shoutbox items", ""},
		// The head noun of the context decides what a bare name names.
		{"name", "app data user groups", ""},
		{"name", "app data group owner", model.CatPersonName},
		{"name", "contact submissions data fields", model.CatPersonName},
		{"name", "customer attributes", model.CatPersonName},
		{"name", "orders shipping address", model.CatPersonName},
		// A company's or a store's name isn't a person's, even under a customer.
		{"name", "orders customer company", ""},
		{"name", "orders customer store", ""},
		// A service named above a user's settings: people come first by
		// name, and the values decide.
		{"pass", "users settings smtp", model.CatPasswordHash},
		// A bare pass is a system's where what stands above it names one, and
		// its settings or its connection.
		{"pass", "acme sms settings", model.CatSecret},
		{"pass", "gateway settings", model.CatSecret},
		{"pass", "wp options acme sms", model.CatSecret},
		{"pass", "wp options acme sms settings", model.CatSecret},
		{"pass", "wp options acme payment", model.CatSecret},
		{"pass", "core config data acme erp settings", model.CatSecret},
		{"pass", "acme carriers settings", model.CatSecret},
		{"pass", "sms gateway", model.CatSecret},
		{"pass", "sms gateways", model.CatSecret},
		{"pass", "erp connections", model.CatSecret},
		{"pass", "mail relays", model.CatSecret},
		{"pass", "courier services", model.CatSecret},
		{"pass_live", "sms gateways", model.CatSecret},
		{"pass2", "erp connections", model.CatSecret},
		{"soap_pass", "acme erp settings", model.CatSecret},
		// A server that keeps names in lower case makes appSetting appsetting.
		{"pass", "appsetting acme sms", model.CatSecret},
		{"sms/acme/pass", "appsetting", model.CatSecret},
		{"acme_payment_pass", "siteconfig", model.CatSecret},
		{"acme_payment_pass", "uploadoptions", model.CatSecret},
		{"acme_payment_pass", "petadoptions", ""},
		{"partner_pass", "customerpreferences", ""},
		// As before: a service's word above is enough for the services the
		// rules knew, and a client's or an account's is a person's.
		{"pass", "ftp servers", model.CatSecret},
		{"pass", "ftp", model.CatSecret},
		{"pass", "db checks", model.CatSecret},
		{"pass", "api clients", model.CatPasswordHash},
		{"pass", "mail accounts", model.CatPasswordHash},
		// A campaign's settings may hold its gateway's password, or which pass
		// it is.
		{"pass", "sms campaigns settings", model.CatSecret},
		// Tickets, results and steps.
		{"pass", "partner events options", ""},
		{"pass", "gateway events", ""},
		{"pass_live", "gateway events", ""},
		{"pass", "sms campaigns", ""},
		{"pass", "api test results", ""},
		{"pass", "wp options acme api tests", ""},
		{"pass", "wp options acme rest api check", ""},
		{"pass", "wp options acme auth log", ""},
		{"pass", "wp options acme gateway health", ""},
		{"pass", "wp options acme sms report", ""},
		{"pass", "wp options acme partner tickets", ""},
		{"pass", "wp options acme api status", ""},
		{"pass", "wp options acme sms history", ""},
		{"pass", "wp options acme auth audit", ""},
		{"db_monitor_pass", "wp options", model.CatSecret},
		{"pass", "wp options acme museum", ""},
		{"pass", "wp options acme settings", ""},
		{"pass", "shop", ""},
		{"event_pass", "partner events", ""},
		{"vip_pass", "partner events", ""},
		{"vip_pass", "partner accounts", ""},
		{"event_pass", "api clients", ""},
		{"visitor_pass", "parking api", ""},
		{"day_pass", "wp options acme museum", ""},
		{"last_pass", "wp options acme mail log", ""},
		{"last_pass", "sms gateways", ""},
		{"test_pass", "sms gateways", ""},
		{"last_pass", "rest monitor", ""},
		{"dkim_pass", "email auth results", ""},
		{"spf_pass", "email auth results", ""},
		{"dmarc_pass", "mail checks", ""},
	}
	for _, c := range cases {
		var got model.Category
		if m := MatchName(NameWords(c.name), strings.Fields(c.ctx), tStr|tJSON); m != nil {
			got = m.Category
		}
		if got != c.want {
			t.Errorf("%s in %q: got %q, want %q", c.name, c.ctx, got, c.want)
		}
	}
	// The message rule marks its matches; password names are marked too.
	if m := MatchName(NameWords("mt_title"), Tokens("message_topics"), tStr); m == nil || !m.Messages {
		t.Errorf("mt_title: got %+v, want a message match", m)
	}
	for _, name := range []string{"user_pass", "smtp_pass", "wallet_passphrase", "adminpass", "soap_pass", "acme_passwort", "mot_de_passe"} {
		if m := MatchName(NameWords(name), nil, tStr); m == nil || !m.Password {
			t.Errorf("%s: got %+v, want a password match", name, m)
		}
	}
	if m := MatchName(NameWords("api_key"), nil, tStr); m == nil || m.Password {
		t.Errorf("api_key: got %+v, want a secret that isn't a password", m)
	}
}

func TestCVVSeverity(t *testing.T) {
	m := MatchName(Tokens("cvv"), nil, tStr)
	if m == nil || m.Severity != model.SeverityHigh || m.Note == "" {
		t.Fatalf("cvv: got %+v, want high severity with a note", m)
	}
}

// TestSecurityCodes: a card's security code is emptied. What a check of it
// answered is one of the card's other details, which are kept; and so is
// card_code, which names other cards' codes too, with the note.
func TestSecurityCodes(t *testing.T) {
	const code, detail, other = "high null, note true", "low keep, note false", "high keep, note true"
	codes := func(n int, more ...string) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%03d", 100+i))
		}
		return append(out, more...)
	}
	mixed := [][]string{nil, codes(3), codes(299, "12345"), codes(299, "4111111111111111"), {"3f9a1c2b7d4e8a01", "8b2e4f6a1c3d9b02"}}
	for _, c := range []struct {
		names  string     // varchar columns, or as a type after a colon says
		values [][]string // each is tried alone; nil is not sampled
		want   string
	}{
		{"payments.cvv payments.cvv2 payments.cvc payments.card_cvv payments.cc_cvv payments.card_security_code payments.ccv " +
			"payments.card_verification_value payments.card_verification_code payments.card_verification_number payments.cvv_encrypted " +
			"payments.cc_security_code members.cvv quote_payment.cc_cid_enc payments.cc_cid payments.card_cvn " +
			"payments.card_ccv payments.ccv2 payments.ccv_code payments.ccv_number payments.ccv_no payments.ccv_enc payments.ccv_encrypted", mixed, code},
		{"payments.cvv:smallint payments.cc_cid:int", [][]string{nil, {"123", "7"}, {"7", "45"}, {"0", "0", "0"}}, code},
		{"payments.cvv_status payments.cvc_result payments.cvv2_match payments.cvv_response payments.cvc_check payments.cvv_present " +
			"payments.cvv_mismatch payments.cvv_error payments.cvv_tries payments.cvv_message payments.require_cvv " +
			"payments.cvv_state payments.cvv_type payments.cvv_date payments.cvv_avs payments.cvv_verify payments.cvv_verification " +
			"payments.cvv_validation payments.cvv_text payments.cvv_score payments.cvv_ok payments.cvv_pass " +
			"payments.cvv_fail payments.cvv_resp payments.cvv_retries payments.cvv_optional payments.skip_cvv " +
			"payments.card_security_code_status payments.card_verification_code_result sales_order_payment.cc_cid_status " +
			"payments.cc_last_4 payments.card_type payments.cc_exp_month", [][]string{nil}, detail},
		{"payments.cvv payments.cc_cid_enc", [][]string{{"M", "N", "P"}, {"1", "0", "1"}, {"12", "7", "30"}}, detail},
		{"payments.cvv:smallint payments.cc_cid:int", [][]string{{"1", "0", "1"}}, detail},
		{"payments.cvv:tinyint payments.card_verification_code:tinyint", [][]string{nil, {"1", "0", "1"}, {"0", "1", "2"}, {"0", "0"}}, detail},
		{"payments.card_code orders.gift_card_code customers.card_code", append(mixed, []string{"VIP2024", "GOLD123"}), other},
	} {
		for _, n := range strings.Fields(c.names) {
			for _, values := range c.values {
				n, dataType, _ := strings.Cut(n, ":")
				table, column, _ := strings.Cut(n, ".")
				sub := Subject{Table: table, Column: column, Name: column, DataType: cmp.Or(dataType, "varchar"), Context: Tokens(table), Sampled: values != nil}
				var p *Profile
				if values != nil {
					p = NewProfileNamed(column)
					for _, v := range values {
						p.Add(v)
					}
				}
				got := "nothing"
				if fs := Analyze(sub, p); len(fs) == 1 && fs[0].Category == model.CatCardMeta && fs[0].Confidence > model.ConfidenceLow {
					got = fmt.Sprintf("%v %s, note %v", fs[0].Severity, fs[0].Mask, strings.Contains(fs[0].Note, "PCI DSS"))
				}
				if got != c.want {
					t.Errorf("%s with %d values: %s, want %s", n, len(values), got, c.want)
				}
			}
		}
	}
	// CCV is a payment company too, so what follows its name speaks for itself.
	for name, want := range map[string]string{"ccv_customer_name": "person_name", "ccv_city": "city", "ccv_customer_email": "email",
		"ccv_api_key": "secret", "ccv_status": "", "ccv_check": "", "require_ccv": ""} {
		got := ""
		if m := MatchName(NameWords(name), Tokens("payments"), tStr); m != nil {
			got = string(m.Category)
		}
		if got != want {
			t.Errorf("%s reads as %q, not %q", name, got, want)
		}
	}
	// A key such as maria cid must not read as a label.
	for _, w := range []string{"ccv", "cid", "cvn"} {
		if KnownWord(w) {
			t.Errorf("the key guard knows %q", w)
		}
	}
}

// The last two rules: webhook names are medium, PHP_AUTH_PW is judged as a
// password, and their words stay out of the rule words.
func TestWebhookAndCredentialNames(t *testing.T) {
	if m := MatchName(NameWords("discord_webhook"), Tokens("integrations"), tStr); m == nil || m.Severity != model.SeverityMedium || m.Password {
		t.Errorf("discord_webhook: %+v", m)
	}
	if m := MatchName(NameWords("vendor_auth_code"), Tokens("paddle"), tStr); m == nil || m.Severity != model.SeverityNone || m.Password {
		t.Errorf("vendor_auth_code: %+v", m)
	}
	if m := MatchName(NameWords("PHP_AUTH_PW"), Tokens("request logs"), tStr|tJSON); m == nil || !m.Password {
		t.Errorf("PHP_AUTH_PW: %+v", m)
	}
	for _, w := range []string{"webhooks", "urls", "uri", "hook", "vendor", "pw"} {
		if ruleWords[w] {
			t.Errorf("%q joined the rule words", w)
		}
	}
}

// A key such as maria viber must not read as a label, so the key guard doesn't
// know these words.
func TestNewWordsStayApart(t *testing.T) {
	for _, w := range strings.Fields("mob ph gsm viber landline nic nid dni curp cnic") {
		if KnownWord(w) {
			t.Errorf("the key guard knows %q", w)
		}
	}
}

// TestNewRulesKeepOut: the words of the rules for a system's pass, for a
// password in other languages and for keys don't join those that split
// run-together names, guard keys and read labels. pass, app and key were
// among the rule words before.
func TestNewRulesKeepOut(t *testing.T) {
	for _, w := range strings.Fields("live prod production test sandbox passwort kennwort contrasena contrase\u00f1a senha haslo has\u0142o " +
		"mot de passe motdepasse wachtwoord encryption shared passkey") {
		if ruleWords[w] || fieldWords[w] || labelWords[w] {
			t.Errorf("%q joined the words of the rules, the fields or the labels", w)
		}
	}
	for _, n := range strings.Fields("demot detest livetest prodsandbox motdepasse passelive smspass soappass livepass testpass sandboxmode sharedkey encryptionkey") {
		if got := NameWords(n); len(got) != 1 {
			t.Errorf("%s: split into %q", n, got)
		}
	}
}

// TestNumberColumns: national IDs in an INT or a BIGINT, and phone numbers in
// an INT, are found by the words that can't name a reference, a count, an
// amount or a flag there. The values settle what a name can't.
func TestNumberColumns(t *testing.T) {
	find := func(column, dataType string, values ...string) []model.Finding {
		sub := Subject{Table: "customers", Column: column, Name: column, DataType: dataType, Context: Tokens("customers"), Sampled: len(values) > 0}
		var p *Profile
		if len(values) > 0 {
			p = NewProfileNamed(column)
			for _, v := range values {
				p.Add(v)
			}
		}
		return Analyze(sub, p)
	}
	for _, c := range []struct {
		columns  string
		cat      model.Category
		mask     string
		on, none string // types it's found on, and not
	}{
		{"ssn customer_ssn social_security social_security_number ssn_number nin afm amka cpf cnpj pesel bsn " +
			"ssn_no national_id national_id_no nic_no nid_number aadhaar cnic_no dni cedula emirates_id", model.CatNationalID, "fake_number",
			"int integer bigint", "tinyint smallint mediumint decimal"},
		{"id_no national_identity", model.CatNationalID, "hash", "varchar", "int bigint decimal"},
		{"phone telephone phone_number telephone_number mobile_number phone_no telephone_no mobile_no cell_phone msisdn home_phone phone1 phone_2 " +
			"contact_no contact_num cell_number mob_no ph_no landline landline_no gsm_no viber_number contactno " +
			"phone_num tel_no fax_no whatsapp_number", model.CatPhone, "fake_phone",
			"int integer bigint decimal", "tinyint smallint mediumint"},
		{"mobile tel fax gsm viber", model.CatPhone, "fake_phone", "bigint decimal", "tinyint smallint mediumint int"},
	} {
		for _, column := range strings.Fields(c.columns) {
			for _, typ := range strings.Fields(c.on) {
				if fs := find(column, typ); len(fs) != 1 || fs[0].Category != c.cat || fs[0].Mask != c.mask || fs[0].Confidence != model.ConfidenceMedium {
					t.Errorf("%s %s: %+v, want %s with %s", column, typ, fs, c.cat, c.mask)
				}
			}
			for _, typ := range strings.Fields(c.none) {
				if fs := find(column, typ); len(fs) != 0 {
					t.Errorf("%s %s: %+v, want nothing", column, typ, fs)
				}
			}
		}
	}
	// References, amounts, counts and flags; and UK numbers, which have letters.
	for _, column := range strings.Fields("tax_id vat_id vat tax_number id_number ssn_id ssn_hash social_security_wages social_security_tax " +
		"national_insurance national_insurance_contribution nino phone_id phone_type phone_verified phone_count phone_calls phone_orders " +
		"verified_phone verified_ssn contact_no_calls nic_no_order") {
		if fs := find(column, "int"); len(fs) != 0 {
			t.Errorf("%s int: %+v, want nothing", column, fs)
		}
	}
	for _, c := range []struct {
		column string
		values []string
		sure   bool
	}{
		{"phone", []string{"2101234567", "2109876543", "2105550123"}, true},
		{"ssn", []string{"900112345", "900198765"}, true},
		{"phone", []string{"1", "2", "3"}, false},
		{"phone", []string{"0", "1", "1"}, false},
		{"contact_num", []string{"3", "12", "40"}, false},
		{"cell_number", []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}, false},
		{"ssn", []string{"0", "1", "1"}, false},
		{"bsn", []string{"17", "18", "21"}, false},
		{"bsn", []string{"4001", "4002", "4005"}, false},       // references
		{"social_security", []string{"15500", "22310"}, false}, // amounts
		{"ssn", []string{"123456", "123457"}, false},
		{"ssn", []string{"1234567", "123456"}, true},           // one starts with two zeros
		{"pesel", []string{"2110112345", "90011212345"}, true}, // one starts with a zero
		{"social_security", []string{"900112345", "10112345"}, true},
	} {
		fs := find(c.column, "int", c.values...)
		if len(fs) != 1 || (fs[0].Confidence > model.ConfidenceLow) != c.sure {
			t.Errorf("%s INT holding %v: %+v, want sure %v", c.column, c.values, fs, c.sure)
		}
	}
}
