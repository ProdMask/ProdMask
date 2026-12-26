package cli

import (
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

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
