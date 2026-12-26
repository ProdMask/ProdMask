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
