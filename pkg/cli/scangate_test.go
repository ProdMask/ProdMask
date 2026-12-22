package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
)

// makeDatabase makes a database for one test, runs the test's statements in it,
// and returns its DSN. It drops the database when the test ends.
func makeDatabase(t *testing.T, database string, statements ...string) (dsn string) {
	t.Helper()
	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal("PRODMASK_TEST_DSN doesn't parse")
	}
	t.Setenv("PRODMASK_PASSWORD", "")
	cfg.DBName = ""
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+database); err != nil {
			t.Errorf("DROP DATABASE: %v", err)
		}
		db.Close()
	})
	statements = append([]string{"DROP DATABASE IF EXISTS " + database, "CREATE DATABASE " + database + " CHARACTER SET utf8mb4",
		"USE " + database}, statements...)
	for _, q := range statements {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatalf("%.200s: %v", q, err)
		}
	}
	cfg = cfg.Clone()
	cfg.DBName = database
	return cfg.FormatDSN()
}

// shopTables makes a WooCommerce shop with no orders and no settings.
func shopTables() []string {
	return []string{
		"CREATE TABLE wp_options (option_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, option_name VARCHAR(191) NOT NULL UNIQUE, option_value LONGTEXT NOT NULL)",
		"CREATE TABLE wp_posts (ID INT NOT NULL PRIMARY KEY, post_type VARCHAR(20) NOT NULL, post_status VARCHAR(20) NOT NULL, post_title TEXT NOT NULL, KEY type_status (post_type, post_status))",
		"CREATE TABLE wp_postmeta (meta_id INT NOT NULL PRIMARY KEY, post_id INT NOT NULL, meta_key VARCHAR(191), meta_value LONGTEXT, KEY post_id (post_id), KEY meta_key (meta_key))",
		"CREATE TABLE wp_wc_orders (id INT NOT NULL PRIMARY KEY)",
	}
}

// scanned is the part of a scan's JSON report these tests read.
type scanned struct {
	Warnings    []string
	SideEffects []effect `json:"side_effects"`
}

type effect struct {
	Label, Item, Severity string
	Count                 int64
}

// scanJSON runs scan with a JSON report, and returns its status, the report and
// what it says on standard error once it has connected.
func scanJSON(t *testing.T, dsn string, flags ...string) (code int, res scanned, said string) {
	t.Helper()
	code, stdout, stderr := run(New("1.2.3"), append([]string{"scan", "--dsn", dsn, "--format", "json"}, flags...)...)
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("scan %v: status %d, no JSON report: %v\n%s", flags, code, err, stderr)
	}
	_, said, _ = strings.Cut(stderr, "(read-only)...\n")
	return code, res, said
}

// TestScanFindsRenewals scans a shop where eleven other hooks have more waiting
// actions than the scheduled renewal payments. Payments already made don't count.
func TestScanFindsRenewals(t *testing.T) {
	const renewal = "woocommerce_scheduled_subscription_payment"
	rows := []string{"('" + renewal + "', 'pending')", "('" + renewal + "', 'complete')", "('" + renewal + "_retry', 'complete')"}
	for i := range 11 {
		row := fmt.Sprintf("('shop_sync_%02d', 'pending')", i)
		rows = append(rows, row, row)
	}
	dsn := makeDatabase(t, "prodmask_cli_fixture_gate_renewals", append(shopTables(),
		"CREATE TABLE wp_actionscheduler_actions (action_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, hook VARCHAR(191) NOT NULL, status VARCHAR(20) NOT NULL)",
		"INSERT INTO wp_actionscheduler_actions (hook, status) VALUES "+strings.Join(rows, ", "))...)

	code, res, said := scanJSON(t, dsn, "--fail-on", "critical")
	if code != ExitFindings || said != "prodmask: found critical-severity items (--fail-on critical)\n" {
		t.Errorf("scan --fail-on critical: status %d\n%s", code, said)
	}
	payments := slices.DeleteFunc(res.SideEffects, func(e effect) bool { return e.Label != "charge customers" })
	if want := []effect{{"charge customers", renewal, "critical", 1}}; !slices.Equal(payments, want) {
		t.Errorf("renewal payments %+v, want %+v", payments, want)
	}
	if code, _, said := scanJSON(t, dsn); code != ExitOK || said != "" {
		t.Errorf("scan with no gate: status %d\n%s", code, said)
	}
}
