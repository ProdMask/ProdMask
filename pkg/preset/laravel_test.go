package preset

import (
	"maps"
	"slices"
	"testing"
)

// TestLaravelsOwnTables checks that sessions, jobs, failed_jobs and cache are
// taken for Laravel's by their columns, since an app may use these names for
// data of its own: such a table is neither emptied nor counted as a queue. A
// payload or a cached value gets its hint whoever made the table.
func TestLaravelsOwnTables(t *testing.T) {
	count := answer{text: "SELECT COUNT(*) FROM `jobs`", rows: [][]string{{"8"}}}
	for _, c := range []struct {
		name    string
		tables  map[string][]string
		emptied []string
		hints   []string // tables with a hint for one of their columns
		effects []string
	}{
		{"Laravel's", map[string][]string{
			"sessions":    {"id", "user_id", "ip_address", "user_agent", "payload", "last_activity"},
			"jobs":        {"id", "queue", "payload", "attempts", "reserved_at", "available_at", "created_at"},
			"failed_jobs": {"id", "uuid", "connection", "queue", "payload", "exception", "failed_at"},
			"cache":       {"key", "value", "expiration"},
			"cache_locks": {"key", "owner", "expiration"},
		}, []string{"cache", "cache_locks", "failed_jobs", "jobs", "sessions"}, []string{"cache", "sessions"}, []string{"medium run queued jobs"}},
		{"the app's", map[string][]string{
			"sessions":    {"id", "trainer_id", "starts_at", "payload"},
			"jobs":        {"id", "title", "salary", "queue"},
			"failed_jobs": {"id", "customer_id", "reason"},
			"cache":       {"id", "value"},
		}, nil, []string{"cache", "sessions"}, nil},
	} {
		c.tables["migrations"] = []string{"id", "migration", "batch"}
		res := detectOn(t, schemaOf(c.tables), count)
		if got := slices.Sorted(maps.Keys(res.Actions)); !slices.Equal(got, c.emptied) {
			t.Errorf("%s: tables to empty %q, want %q", c.name, got, c.emptied)
		}
		if got := slices.Sorted(maps.Keys(res.Columns)); !slices.Equal(got, c.hints) {
			t.Errorf("%s: tables with hints %q, want %q", c.name, got, c.hints)
		}
		if got := effects(res, "jobs"); !slices.Equal(got, c.effects) {
			t.Errorf("%s: side effects %q, want %q", c.name, got, c.effects)
		}
	}
	// One column short of Laravel's, whichever it is, a table is the app's.
	for table, columns := range map[string][]string{
		"sessions": {"payload", "last_activity"}, "jobs": {"queue", "payload"}, "failed_jobs": {"connection", "queue", "payload"}, "cache": {"key", "value"},
	} {
		for i, missing := range columns {
			res := detectOn(t, schemaOf(map[string][]string{
				"migrations": {"id", "migration", "batch"}, table: append([]string{"id"}, slices.Delete(slices.Clone(columns), i, i+1)...),
			}), count)
			if len(res.Actions) > 0 || len(effects(res, table)) > 0 {
				t.Errorf("%s without %s: tables to empty %v and side effects %q, want none", table, missing, res.Actions, effects(res, table))
			}
		}
	}
}
