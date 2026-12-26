package scan_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Queues, cron jobs and scheduled actions with equal counts are listed by name.
// The tables have no index, which could give the names in order: the server
// meets them as inserted, in a mixed order, since a sort can turn equal rows
// round. There are more names than each read takes, and the one with the
// highest count still comes first.
func TestEqualCounts(t *testing.T) {
	admin, adminCfg := testServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	conn, err := admin.Conn(ctx) // one connection, for USE
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const database = "prodmask_fixture_ties"
	var rows []string
	add := func(name string, n int) {
		for range n {
			rows = append(rows, fmt.Sprintf("('%s', 'pending')", name))
		}
	}
	for _, c := range "gkadiflchejb" {
		add(string(c)+"_job", 2)
	}
	add("z_job", 3)
	for _, s := range []string{
		"DROP DATABASE IF EXISTS " + database,
		"CREATE DATABASE " + database + " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
		"USE " + database,
		// WordPress with WooCommerce, Magento and Laravel, as far as a scan needs to see them.
		"CREATE TABLE wp_options (option_name varchar(191), option_value longtext)",
		"CREATE TABLE wp_posts (ID int)",
		"CREATE TABLE wp_postmeta (meta_id int)",
		"CREATE TABLE wp_woocommerce_order_items (order_item_id int)",
		"CREATE TABLE core_config_data (path varchar(255), value text, scope varchar(8), scope_id int)",
		"CREATE TABLE eav_attribute (attribute_id int)",
		"CREATE TABLE sales_order (entity_id int)",
		"CREATE TABLE migrations (migration varchar(255), batch int)",
		// The three lists.
		"CREATE TABLE wp_actionscheduler_actions (hook varchar(191), status varchar(20))",
		"CREATE TABLE cron_schedule (job_code varchar(255), status varchar(7))",
		"CREATE TABLE jobs (queue varchar(255), status varchar(20), payload longtext)",
		"INSERT INTO wp_actionscheduler_actions VALUES " + strings.Join(rows, ", "),
		"INSERT INTO cron_schedule VALUES " + strings.Join(rows, ", "),
		"INSERT INTO jobs (queue, status) VALUES " + strings.Join(rows, ", "),
	} {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			t.Fatalf("build the tables: %v", err)
		}
	}

	res := runScan(ctx, t, openScan(ctx, t, adminCfg, database), "auto")
	got := map[string]string{}
	for _, s := range res.SideEffects {
		if s.Kind == "queued_jobs" || s.Kind == "scheduled_jobs" {
			got[s.Table] = s.Summary
		}
	}
	const list = "z_job (3), a_job (2), b_job (2))"
	for table, want := range map[string]string{
		"wp_actionscheduler_actions": "(most common: " + list,
		"cron_schedule":              "(most common: " + list,
		"jobs":                       "(queues: " + list,
	} {
		if !strings.HasSuffix(got[table], want) {
			t.Errorf("%s: %q, want it to end in %q", table, got[table], want)
		}
	}
}
