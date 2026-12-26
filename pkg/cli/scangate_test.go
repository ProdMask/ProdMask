package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
	"github.com/ProdMask/ProdMask/pkg/model"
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

// TestScanFindsCrowdedOutSettings scans databases where more other settings than
// one read takes, stored first, have names like the one that matters.
func TestScanFindsCrowdedOutSettings(t *testing.T) {
	var shipping, carriers, titles, recipients []string
	for i := range 2100 {
		shipping = append(shipping, fmt.Sprintf(`('woocommerce_flat_rate_%d_settings', 'a:2:{s:5:"title";s:9:"Flat rate";s:4:"cost";s:1:"5";}')`, i+1))
		carriers = append(carriers, fmt.Sprintf(`('woocommerce_carrier_%[1]d_settings', 'a:2:{s:7:"enabled";s:3:"yes";s:7:"api_key";s:17:"invented-key-%04[1]d";}')`, i+1))
	}
	for i := range 100100 {
		titles = append(titles, fmt.Sprintf("('payment/method_%06d/title', 'Pay later')", i))
	}
	for i := range 60 {
		recipients = append(recipients, fmt.Sprintf("('plugin_%02d_recipient', 'shop-team')", i))
	}
	const (
		options = "INSERT INTO wp_options (option_name, option_value) VALUES "
		config  = "INSERT INTO core_config_data (path, value) VALUES "
		site    = "INSERT INTO core_config_data (scope, scope_id, path, value) VALUES "
	)
	for _, c := range []struct {
		name, failOn string
		statements   []string
		want         []effect
	}{
		{"gateway", "high", append(shopTables(), options+strings.Join(shipping, ", "),
			options+`('woocommerce_stripe_settings', 'a:2:{s:7:"enabled";s:3:"yes";s:8:"testmode";s:2:"no";}')`),
			[]effect{{Label: "take live payments", Item: "woocommerce_stripe_settings", Severity: "high"}}},
		{"gateway_keys", "high", append(shopTables(), options+strings.Join(carriers, ", "),
			options+`('woocommerce_stripe_settings', 'a:2:{s:7:"enabled";s:3:"yes";s:8:"testmode";s:2:"no";}')`),
			[]effect{{Label: "take live payments", Item: "woocommerce_stripe_settings", Severity: "high"}}},
		{"magento", "high", []string{
			"CREATE TABLE core_config_data (config_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, scope VARCHAR(8) NOT NULL DEFAULT 'default', " +
				"scope_id INT NOT NULL DEFAULT 0, path VARCHAR(255) NOT NULL, value TEXT, UNIQUE KEY scope_path (scope, scope_id, path))",
			"CREATE TABLE eav_attribute (attribute_id INT NOT NULL PRIMARY KEY)",
			"CREATE TABLE sales_order (entity_id INT NOT NULL PRIMARY KEY)",
			config + strings.Join(titles, ", "),
			config + "('payment/zz_card/active', '1'), ('payment/zz_card/sandbox_flag', '0')",
			// Live at one website, which takes "active" from the default scope.
			config + "('payment/zz_site/active', '1'), ('payment/zz_site/sandbox_flag', '1')",
			site + "('websites', 1, 'payment/zz_site/sandbox_flag', '0')"},
			[]effect{{Label: "take live payments", Item: "payment/zz_card", Severity: "high"},
				{Label: "take live payments", Item: "payment/zz_site", Severity: "high"}}},
		{"recipient", "medium", append(shopTables(), options+strings.Join(recipients, ", "),
			options+"('zz_recipient', 'manager@fixture-store.gr')"),
			[]effect{{Label: "email staff", Severity: "medium", Count: 1}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := makeDatabase(t, "prodmask_cli_fixture_gate_"+c.name, c.statements...)
			code, res, said := scanJSON(t, dsn, "--fail-on", c.failOn)
			if code != ExitFindings {
				t.Errorf("status %d\n%s", code, said)
			}
			for _, want := range c.want {
				if !slices.Contains(res.SideEffects, want) {
					t.Errorf("no %+v among %+v", want, res.SideEffects)
				}
			}
		})
	}
}

// TestScanDumpOfTwoShops scans a dump of a Magento shop and an older copy of it.
// Only one gets the checks made for Magento, so every gate fails, until it's told
// of the other.
func TestScanDumpOfTwoShops(t *testing.T) {
	var sql strings.Builder
	for _, prefix := range []string{"", "old_"} {
		for _, create := range magentoTables(prefix) {
			sql.WriteString(create + ";\n")
		}
	}
	path := writeDump(t, dumpHead+sql.String()+"INSERT INTO sales_order VALUES (1);\n")
	const says = "prodmask: this database holds more than one Magento shop, and only one got the checks made for Magento, so the check at --fail-on "
	for _, c := range []struct {
		flags []string
		code  int
		said  string
	}{
		{[]string{"--fail-on", "high"}, ExitError, says + "high is incomplete and the gate fails: see the report. If the others are only old copies, add --fail-except \"other Magento shops\".\n"},
		{[]string{"--fail-on", "high", "--fail-except", "other Magento shops"}, ExitOK, says + "high covers only that one in full: see the report.\n"},
		{[]string{"--fail-on", "critical"}, ExitError, says + "critical is incomplete and the gate fails: see the report. If the others are only old copies, add --fail-except \"other Magento shops\".\n"},
	} {
		code, stdout, stderr := scanDump(t, append([]string{"--dump", path}, c.flags...)...)
		if code != c.code || stderr != c.said || !strings.Contains(strings.Join(strings.Fields(stdout), " "), "cover only the one of core_config_data, not old_core_config_data") {
			t.Errorf("%q: status %d, want %d, and it says\n%swant\n%s\n%s", c.flags, code, c.code, stderr, c.said, stdout)
		}
	}
}

// TestScanDumpNothingToJudge scans dumps that hold no table to judge, which a
// gate fails, and two that do.
func TestScanDumpNothingToJudge(t *testing.T) {
	const (
		noTables  = "prodmask: the dump holds no tables of this database, so the --fail-on high gate fails.\n"
		onlyViews = "prodmask: the dump holds only views of this database, and a scan doesn't read views, so the --fail-on high gate fails.\n"
	)
	for _, c := range []struct{ name, sql, said string }{
		{"no tables", "", noTables},
		{"routines only", "DELIMITER ;;\nCREATE PROCEDURE `tidy`() BEGIN SELECT 1; END ;;\nDELIMITER ;\n", noTables},
		{"views only", "/*!50001 CREATE VIEW `latest` AS SELECT 1 AS `id`*/;\n", onlyViews},
		{"rows with no CREATE TABLE", "INSERT INTO `things` (`id`, `note`) VALUES (1,'x');\n", ""},
		{"a table", "CREATE TABLE `things` (`id` int NOT NULL, `note` varchar(100), PRIMARY KEY (`id`));\nINSERT INTO `things` VALUES (1,'x');\n", ""},
	} {
		path := writeDump(t, dumpHead+c.sql)
		for _, flags := range [][]string{nil, {"--no-samples"}} {
			want := ExitOK
			if c.said != "" {
				want = ExitError
			}
			code, stdout, stderr := scanDump(t, append([]string{"--dump", path, "--fail-on", "high"}, flags...)...)
			if code != want || stderr != c.said {
				t.Errorf("%s, %v, with the gate: status %d, want %d, and standard error %q", c.name, flags, code, want, stderr)
			}
			code, plain, stderr := scanDump(t, append([]string{"--dump", path}, flags...)...)
			if code != ExitOK || stderr != "" {
				t.Errorf("%s, %v, with no gate: status %d, and standard error %q", c.name, flags, code, stderr)
			}
			if normalise(plain) != normalise(stdout) {
				t.Errorf("%s, %v: the gate changes the report:\n%s\nwithout:\n%s", c.name, flags, stdout, plain)
			}
		}
	}
}

// TestScanNothingToJudge scans a database with no tables, and one with a view
// alone. The scan can look at neither, so a gate fails.
func TestScanNothingToJudge(t *testing.T) {
	for _, c := range []struct {
		name, said string
		statements []string
	}{
		{"empty", "prodmask: no tables were listed, so the --fail-on low gate fails: the database is empty, or the login can't see its tables.\n", nil},
		{"view", "prodmask: only views were listed, and a scan doesn't read views, so the --fail-on low gate fails.\n",
			[]string{"CREATE VIEW latest AS SELECT 1 AS id, 'x' AS email"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := makeDatabase(t, "prodmask_cli_fixture_gate_"+c.name, c.statements...)
			for _, flags := range [][]string{nil, {"--no-samples"}} {
				if code, _, said := scanJSON(t, dsn, append([]string{"--fail-on", "low"}, flags...)...); code != ExitError || said != c.said {
					t.Errorf("%v with the gate: status %d, and it says %q", flags, code, said)
				}
				if code, _, said := scanJSON(t, dsn, flags...); code != ExitOK || said != "" {
					t.Errorf("%v with no gate: status %d, and it says %q", flags, code, said)
				}
			}
		})
	}
}

// TestScanFailedPlatformRead scans a shop where one platform read fails and
// every other read works: its webhooks table is a view, which the server lists
// and can't read. It could hide a high finding, and no critical one.
func TestScanFailedPlatformRead(t *testing.T) {
	const database = "prodmask_cli_fixture_gate_webhooks"
	dsn := makeDatabase(t, database, append(shopTables(),
		"CREATE TABLE pair (n INT NOT NULL PRIMARY KEY, status VARCHAR(20) NOT NULL)",
		"INSERT INTO pair VALUES (1, 'active'), (2, 'active')",
		"CREATE VIEW wp_wc_webhooks AS SELECT n AS webhook_id, status FROM pair WHERE n = (SELECT n FROM pair)")...)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'wp_wc_webhooks'", database).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the server lists %d columns of the view, want 2: %v", n, err)
	}
	const tooManyRows = 1242
	var my *mysql.MySQLError
	if err := db.QueryRow("SELECT COUNT(*) FROM wp_wc_webhooks WHERE status = 'active'").Scan(&n); !errors.As(err, &my) || my.Number != tooManyRows {
		t.Fatalf("reading the view gives %v, want error %d", err, tooManyRows)
	}

	const warning = "could not count webhooks: MySQL error 1242"
	for _, c := range []struct {
		failOn, said string
		code         int
	}{
		{"high", "prodmask: 1 platform read couldn't be finished (1 MySQL error 1242), so the --fail-on high gate fails. The report's warnings name it.\n", ExitError},
		{"critical", "", ExitOK},
		{"none", "", ExitOK},
	} {
		code, res, said := scanJSON(t, dsn, "--fail-on", c.failOn)
		if code != c.code || said != c.said {
			t.Errorf("scan --fail-on %s: status %d, and it says %q", c.failOn, code, said)
		}
		if !slices.Contains(res.Warnings, warning) {
			t.Errorf("scan --fail-on %s: no %q among %q", c.failOn, warning, res.Warnings)
		}
	}
}

// TestScanStatus checks each rule of the gate, in its order, with its exact
// words. They name nothing from the database.
func TestScanStatus(t *testing.T) {
	const canary = "zq7canary_people"
	listed := func(kinds ...string) (out []model.TableSummary) {
		for _, k := range kinds {
			out = append(out, model.TableSummary{Name: canary, Kind: k, Error: "timed out"})
		}
		return out
	}
	found := func(s model.Severity) model.Summary { return model.Summary{Highest: s} }
	table := func(why string) model.Unfinished {
		return model.Unfinished{What: model.UnfinishedTable, CouldHide: model.SeverityCritical, Why: why}
	}
	read := func(hides model.Severity, why string) model.Unfinished {
		return model.Unfinished{What: model.UnfinishedRead, CouldHide: hides, Why: why}
	}
	const low, high, medium, critical, none = model.SeverityLow, model.SeverityHigh, model.SeverityMedium, model.SeverityCritical, model.SeverityNone
	const longer = " If reads time out, try a longer --timeout."
	unread := &model.DumpInfo{Unread: 1, UnreadList: []model.DumpUnread{{Database: "shop"}}}
	rest := model.Unfinished{What: "the rest of the database", CouldHide: critical, Why: "no right"}
	unasked := model.Unfinished{What: "the rest of the database", CouldHide: critical, Why: "timed out"}
	partly := model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{rest}}
	shops := model.Unfinished{What: "other Magento shops", CouldHide: critical, Why: "only one is checked"}
	const twoShops = "prodmask: this database holds more than one Magento shop, and only one got the checks made for Magento, so the check at --fail-on high "
	for _, c := range []struct {
		name   string
		res    model.Result
		failOn model.Severity
		code   int
		said   string
	}{
		{"no gate, no tables", model.Result{}, none, ExitOK, ""},
		{"no gate, unread tables", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{table("timed out")}, Summary: found(critical)},
			none, ExitOK, ""},
		{"a finding at the threshold", model.Result{Tables: listed("table"), Summary: found(high)}, high, ExitFindings,
			"prodmask: found high-severity items (--fail-on high)\n"},
		{"a finding above it, beside unread tables", model.Result{Tables: listed("table"), Summary: found(critical),
			Unfinished: []model.Unfinished{table("timed out")}}, medium, ExitFindings, "prodmask: found critical-severity items (--fail-on medium)\n"},
		{"a finding below it", model.Result{Tables: listed("table"), Summary: found(medium)}, high, ExitOK, ""},
		{"no tables", model.Result{}, high, ExitError,
			"prodmask: no tables were listed, so the --fail-on high gate fails: the database is empty, or the login can't see its tables.\n"},
		{"a sequence alone", model.Result{Tables: listed("sequence")}, high, ExitError,
			"prodmask: no tables were listed, so the --fail-on high gate fails: the database is empty, or the login can't see its tables.\n"},
		{"only views", model.Result{Tables: listed("view", "view")}, high, ExitError,
			"prodmask: only views were listed, and a scan doesn't read views, so the --fail-on high gate fails.\n"},
		{"only views, and a read that failed", model.Result{Tables: listed("view"), Unfinished: []model.Unfinished{read(high, "timed out")}}, high, ExitError,
			"prodmask: only views were listed, and a scan doesn't read views, so the --fail-on high gate fails.\n"},
		{"a view beside a table", model.Result{Tables: listed("view", "table")}, high, ExitOK, ""},
		{"a key/value table alone", model.Result{Tables: listed("key/value")}, high, ExitOK, ""},
		{"tables and reads", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{table("no columns listed"), table("timed out"),
			read(high, "timed out"), read(critical, "timed out"), read(high, "timed out")}}, high, ExitError,
			"prodmask: 2 tables and 3 platform reads couldn't be finished (4 timed out, 1 no columns listed), " +
				"so the --fail-on high gate fails. The report's warnings name them." + longer + "\n"},
		{"only those at the threshold count", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{read(medium, "timed out"),
			read(high, "MySQL error 1146"), read(high, "MySQL error 1142")}}, high, ExitError,
			"prodmask: 2 platform reads couldn't be finished (1 MySQL error 1142, 1 MySQL error 1146), " +
				"so the --fail-on high gate fails. The report's warnings name them.\n"},
		{"a read below the threshold", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{read(high, "timed out")}}, critical, ExitOK, ""},
		{"a check with no index", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{read(high, "no index")}}, high, ExitError,
			"prodmask: 1 platform read couldn't be finished (1 no index), so the --fail-on high gate fails. The report's warnings name it. " +
				"Where an index is missing, the warning says on which column.\n"},
		{"one table", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{table("timed out")}}, critical, ExitError,
			"prodmask: 1 table couldn't be finished (1 timed out), so the --fail-on critical gate fails. The report's warnings name it." + longer + "\n"},
		{"no gate, a login that isn't allowed to read it all", partly, none, ExitOK, ""},
		{"a login that isn't allowed to read it all", partly, critical, ExitError,
			"prodmask: the login isn't allowed to read the whole database, so the check at --fail-on critical can be incomplete and the gate fails: see the report. " +
				"For a login limited on purpose, add --fail-except \"the rest of the database\".\n"},
		{"a login the server couldn't be asked about", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{unasked}}, low, ExitError,
			"prodmask: couldn't ask whether the login is allowed to read the whole database (timed out), so the check at --fail-on low can be incomplete and the gate fails: see the report. " +
				"Run it again. If that doesn't help, --fail-except \"the rest of the database\" accepts it.\n"},
		{"the same beside a read that failed", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{rest, read(high, "timed out")}}, high, ExitError,
			"prodmask: 1 platform read couldn't be finished (1 timed out), so the --fail-on high gate fails. The report's warnings name it." + longer + "\n"},
		{"a dump with no tables", model.Result{Dump: unread}, high, ExitError,
			"prodmask: the dump holds no tables of this database, so the --fail-on high gate fails.\n"},
		{"a dump with only views", model.Result{Dump: &model.DumpInfo{}, Tables: listed("view")}, high, ExitError,
			"prodmask: the dump holds only views of this database, and a scan doesn't read views, so the --fail-on high gate fails.\n"},
		{"a dump's unread statement", model.Result{Database: "shop", Dump: unread, Tables: listed("table")}, high, ExitError,
			"prodmask: 1 statement of the dump wasn't read, so the check at --fail-on high is incomplete and the gate fails: see the report.\n"},
		{"an unread statement of another database", model.Result{Database: "blog", Dump: unread, Tables: listed("table")}, high, ExitOK, ""},
		{"a dump that looks cut short", model.Result{Dump: &model.DumpInfo{CutShort: true}, Tables: listed("table")}, high, ExitError,
			"prodmask: the dump looks cut short, so the check at --fail-on high is incomplete and the gate fails: see the report. For a file cut on purpose, such as one piece of a split dump, add --fail-except \"the rest of the dump\".\n"},
		{"the same with no tables", model.Result{Dump: &model.DumpInfo{CutShort: true}}, high, ExitError,
			"prodmask: the dump holds no tables of this database, so the --fail-on high gate fails.\n"},
		{"two Magento shops", model.Result{Tables: listed("table"), Unfinished: []model.Unfinished{shops}}, high, ExitError,
			twoShops + "is incomplete and the gate fails: see the report. If the others are only old copies, add --fail-except \"other Magento shops\".\n"},
		{"two Magento shops, and a finding", model.Result{Tables: listed("table"), Summary: found(high), Unfinished: []model.Unfinished{shops}}, high, ExitFindings,
			"prodmask: found high-severity items (--fail-on high)\n"},
		{"two Magento shops in a dump", model.Result{Dump: &model.DumpInfo{}, Tables: listed("table"), Unfinished: []model.Unfinished{shops}}, high, ExitError,
			twoShops + "is incomplete and the gate fails: see the report. If the others are only old copies, add --fail-except \"other Magento shops\".\n"},
	} {
		var b strings.Builder
		if code := scanStatus(&b, &c.res, c.failOn, c.failOn.String(), nil); code != c.code || b.String() != c.said {
			t.Errorf("%s: status %d, want %d, and it says\n%swant\n%s", c.name, code, c.code, b.String(), c.said)
		}
	}

	// --fail-except accepts what it names, in any case, and nothing else.
	const (
		restOf  = "prodmask: the login isn't allowed to read the whole database, so the check at --fail-on high covers only what it may read: see the report.\n"
		oneShop = twoShops + "covers only that one in full: see the report.\n"
		cut     = "prodmask: the dump looks cut short, so the check at --fail-on high covers only what the file holds: see the report.\n"
	)
	for _, c := range []struct {
		name       string
		unfinished []model.Unfinished
		dump       *model.DumpInfo
		except     []string
		code       int
		said       string
	}{
		{"the rest of the database", []model.Unfinished{rest}, nil, []string{"The Rest of the Database"}, ExitOK, restOf},
		{"the other shops", []model.Unfinished{shops}, nil, []string{"Other Magento shops"}, ExitOK, oneShop},
		{"both", []model.Unfinished{rest, shops}, nil, []string{"other Magento shops", "the rest of the database"}, ExitOK, restOf + oneShop},
		{"a cut dump and its shops", []model.Unfinished{shops}, &model.DumpInfo{CutShort: true}, []string{"the rest of the dump", "other Magento shops"}, ExitOK, oneShop + cut},
		{"the rest, beside other shops", []model.Unfinished{rest, shops}, nil, []string{"the rest of the database"}, ExitError, ""},
		{"the shops, with a login limited too", []model.Unfinished{rest, shops}, nil, []string{"other Magento shops"}, ExitError, ""},
		{"the shops of a cut dump", []model.Unfinished{shops}, &model.DumpInfo{CutShort: true}, []string{"other Magento shops"}, ExitError, ""},
		{"a cut dump, with two shops", []model.Unfinished{shops}, &model.DumpInfo{CutShort: true}, []string{"the rest of the dump"}, ExitError, ""},
		{"all of it, beside a table that wasn't read", []model.Unfinished{rest, shops, table("timed out")}, nil, []string{"the rest of the database", "other Magento shops"}, ExitError, ""},
	} {
		var b strings.Builder
		res := model.Result{Tables: listed("table"), Unfinished: c.unfinished, Dump: c.dump}
		if code := scanStatus(&b, &res, high, "high", c.except); code != c.code || c.said != "" && b.String() != c.said {
			t.Errorf("--fail-except for %s: status %d, want %d, and it says\n%swant\n%s", c.name, code, c.code, b.String(), c.said)
		}
	}
}
