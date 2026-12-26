package preset

import (
	"fmt"

	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/sample"
)

const lv = "laravel"

// laravelColumns are columns that some of Laravel's own tables always have. An
// app may use these tables' names for data of its own, such as a job board's
// jobs or a gym's sessions.
var laravelColumns = map[string][]string{
	"sessions": {"payload", "last_activity"}, "jobs": {"queue", "payload"}, "cache": {"key", "value"},
	"failed_jobs": {"connection", "queue", "payload"},
}

// laravel handles Laravel applications, recognised by their migrations
// table, including the tables of first-party packages (Cashier, Passport,
// Sanctum, Telescope, Pulse).
func (e *env) laravel() bool {
	if !e.has("migrations", "migration", "batch") {
		return false
	}
	pl := model.Platform{Name: lv, Label: "Laravel"}
	if n, err := e.countOnline(model.SeverityNone, "SELECT COUNT(*) FROM `migrations`"); err == nil {
		pl.Details = append(pl.Details, fmt.Sprintf("%d migrations", n))
	}
	e.res.Platforms = append(e.res.Platforms, pl)

	e.column("sessions", "payload", hint(lv, model.CatSessionData, "serialized session data"))
	e.column("cache", "value", hint(lv, model.CatSessionData, "cached application data"))
	e.column("subscriptions", "stripe_id", hint(lv, model.CatPaymentToken, "Stripe subscription ID"))
	e.column("oauth_clients", "secret", hint(lv, model.CatSecret, "OAuth client secret"))

	for t, why := range map[string]string{
		"sessions":               "active login sessions",
		"password_reset_tokens":  "password reset tokens",
		"password_resets":        "password reset tokens",
		"personal_access_tokens": "API tokens of real users",
		"jobs":                   "queued jobs would run when a queue worker starts on staging",
		"failed_jobs":            "failed job payloads and stack traces often hold personal data",
		"cache":                  "cached data from production",
		"cache_locks":            "cache locks",
		"telescope_entries":      "Telescope debug records include request payloads",
		"telescope_entries_tags": "Telescope debug records",
		"telescope_monitoring":   "Telescope debug records",
		"pulse_entries":          "Pulse monitoring records",
		"pulse_values":           "Pulse monitoring records",
		"pulse_aggregates":       "Pulse monitoring records",
		"oauth_access_tokens":    "OAuth access tokens",
		"oauth_refresh_tokens":   "OAuth refresh tokens",
		"oauth_auth_codes":       "OAuth authorisation codes",
	} {
		if e.has(t, laravelColumns[t]...) {
			e.action(t, "truncate", why)
		}
	}

	if e.off == nil && e.has("jobs", laravelColumns["jobs"]...) {
		total, err := e.count(model.SeverityMedium, "SELECT COUNT(*) FROM `jobs`")
		if err != nil {
			e.warn(fmt.Sprintf("could not count queued jobs: %s", dbconn.ErrorText(err)))
		} else if total > 0 {
			rows, _ := e.rows(model.SeverityNone, "SELECT queue, COUNT(*) FROM "+sample.QuoteIdent("jobs")+" GROUP BY queue ORDER BY COUNT(*) DESC, queue LIMIT 5")
			lead := fmt.Sprintf("%d queued jobs would run when a queue worker starts on staging", total)
			rest := fmt.Sprintf(" (queues: %s)", topCounts(rows, 3))
			e.sideEffect(model.SideEffect{
				Platform: lv, Kind: "queued_jobs", Label: "run queued jobs", Table: "jobs", Severity: model.SeverityMedium,
				Count: total, Lead: lead, Summary: lead + rest,
				Fix: "Empty the jobs table in the copy",
			})
		}
	}
	return true
}
