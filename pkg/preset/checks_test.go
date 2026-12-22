package preset

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// answer is what a fakeServer gives a statement that holds text: its rows, or
// its error.
type answer struct {
	text string
	rows [][]string
	err  error
}

// fakeServer is a driver that answers the checks' statements by their text,
// so they run without a database. The first answer that fits is given. A
// statement with none gets no rows, or a count of 0.
type fakeServer struct {
	answers []answer
	sent    []string
}

func (s *fakeServer) Connect(context.Context) (driver.Conn, error) { return fakeConn{s}, nil }
func (s *fakeServer) Driver() driver.Driver                        { return nil }

type fakeConn struct{ s *fakeServer }

func (fakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fake: nothing is prepared")
}
func (fakeConn) Close() error              { return nil }
func (fakeConn) Begin() (driver.Tx, error) { return nil, errors.New("fake: no transactions") }

func (c fakeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.s.sent = append(c.s.sent, q)
	for _, a := range c.s.answers {
		if strings.Contains(q, a.text) {
			return &fakeRows{rows: a.rows}, a.err
		}
	}
	if strings.HasPrefix(q, "SELECT COUNT(") {
		return &fakeRows{rows: [][]string{{"0"}}}, nil
	}
	return &fakeRows{}, nil
}

type fakeRows struct {
	rows [][]string
	i    int
}

func (r *fakeRows) Columns() []string {
	if len(r.rows) == 0 {
		return []string{"x"}
	}
	return make([]string, len(r.rows[0]))
}

func (r *fakeRows) Close() error { return nil }

func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i == len(r.rows) {
		return io.EOF
	}
	for i, v := range r.rows[r.i] {
		dest[i] = v
	}
	r.i++
	return nil
}

// errTimedOut is a statement MySQL's time limit stopped.
var errTimedOut = &mysql.MySQLError{Number: 3024, Message: "Query execution was interrupted"}

// detectOn runs every check on a schema, over a server that answers as told.
func detectOn(t *testing.T, s *model.Schema, answers ...answer) *Result {
	t.Helper()
	db := sql.OpenDB(&fakeServer{answers: answers})
	defer db.Close()
	return Detect(context.Background(), db, s, "auto", time.Minute)
}

// effects lists the side effects of one table, each as its severity, label and
// item.
func effects(r *Result, table string) []string {
	var out []string
	for _, se := range r.SideEffects {
		if se.Table == table {
			out = append(out, strings.TrimSpace(se.Severity.String()+" "+se.Label+" "+se.Item))
		}
	}
	return out
}

// TestRenewals checks that scheduled renewal payments are found on their own:
// behind ten more common hooks, and when either of the other two reads of the
// waiting actions fails.
func TestRenewals(t *testing.T) {
	const table = "wp_actionscheduler_actions"
	tables := map[string][]string{table: {"action_id", "hook", "status"}, "wp_wc_orders": {"id"}}
	wpTables("wp_", tables)
	schema := schemaOf(tables)
	var common [][]string
	for _, hook := range strings.Fields("sync_a sync_b sync_c sync_d sync_e sync_f sync_g sync_h sync_i sync_j") {
		common = append(common, []string{hook, "50"})
	}
	const (
		renewal = "woocommerce_scheduled_subscription_payment"
		retry   = "woocommerce_scheduled_subscription_payment_retry"
	)
	// In a fixed order, so a report has them in the same places every time.
	renewals := answer{text: "GROUP BY hook ORDER BY hook LIMIT", rows: [][]string{{renewal, "7"}, {retry, "2"}}}
	top := answer{text: "ORDER BY COUNT(*) DESC", rows: common}
	total := answer{text: "SELECT COUNT(*) FROM `" + table + "`", rows: [][]string{{"509"}}}
	fail := func(a answer) answer { return answer{text: a.text, err: errTimedOut} }
	found := []string{"critical charge customers " + renewal, "critical charge customers " + retry}
	const waiting = "medium run scheduled actions"
	for _, c := range []struct {
		name     string
		answers  []answer
		effects  []string
		warnings []string
	}{
		{"behind ten more common hooks", []answer{renewals, top, total}, append(slices.Clone(found), waiting), nil},
		{"no total", []answer{renewals, top, fail(total)}, found, []string{"could not count scheduled actions: timed out"}},
		{"no most common hooks", []answer{renewals, fail(top), total}, append(slices.Clone(found), waiting),
			[]string{"could not group scheduled actions: timed out"}},
		{"no renewals", []answer{fail(renewals), top, total}, []string{waiting},
			[]string{"could not count scheduled subscription payments: timed out"}},
	} {
		res := detectOn(t, schema, c.answers...)
		if got := effects(res, table); !slices.Equal(got, c.effects) {
			t.Errorf("%s: side effects %q, want %q", c.name, got, c.effects)
		}
		var warnings []string
		for _, w := range res.Warnings {
			if !strings.HasPrefix(w, "skipped ") {
				warnings = append(warnings, w)
			}
		}
		if !slices.Equal(warnings, c.warnings) {
			t.Errorf("%s: warnings %q, want %q", c.name, warnings, c.warnings)
		}
	}
	res := detectOn(t, schema, renewals, top, total)
	for _, se := range res.SideEffects {
		if se.Item == renewal && (se.Count != 7 || se.Summary != "7 subscription renewal payments are scheduled; staging would try to charge customers when they fall due") {
			t.Errorf("the renewals: %+v", se)
		}
	}
}

// TestMagentoScopes checks that a payment method is judged scope by scope, with
// what each scope inherits, whatever order the settings come in.
func TestMagentoScopes(t *testing.T) {
	schema := schemaOf(map[string][]string{
		"core_config_data": {"config_id", "scope", "scope_id", "path", "value"},
		"eav_attribute":    {"attribute_id"},
		"sales_order":      {"entity_id"},
	})
	set := func(scope, id, setting, value string) []string {
		return []string{"payment/card/" + setting, value, scope, id}
	}
	for _, c := range []struct {
		name string
		rows [][]string
		live bool
	}{
		{"live at the default scope, sandbox at a website", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "0"), set("websites", "1", "sandbox_flag", "1")}, true},
		{"sandbox at the default scope, live at a website", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "1"), set("websites", "1", "sandbox_flag", "0")}, true},
		{"one website in sandbox, one live", [][]string{
			set("websites", "1", "active", "1"), set("websites", "1", "sandbox_flag", "1"),
			set("websites", "2", "active", "1"), set("websites", "2", "sandbox_flag", "0")}, true},
		{"off but live at the default scope, on in sandbox at a website", [][]string{
			set("default", "0", "active", "0"), set("default", "0", "environment", "production"),
			set("websites", "1", "active", "1"), set("websites", "1", "environment", "sandbox")}, false},
		{"on at a website, live at a store view", [][]string{
			set("websites", "1", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"live at a website, on at a store view", [][]string{
			set("websites", "1", "sandbox_flag", "0"), set("stores", "1", "active", "1")}, true},
		{"on at the default scope, live at a store view", [][]string{
			set("default", "0", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"live at the default scope alone", [][]string{
			set("default", "0", "active", "1"), set("default", "0", "sandbox_flag", "0")}, true},
		{"live at a website alone", [][]string{
			set("websites", "1", "active", "1"), set("websites", "1", "sandbox_flag", "0")}, true},
		{"live at a store view alone", [][]string{
			set("stores", "1", "active", "1"), set("stores", "1", "sandbox_flag", "0")}, true},
		{"live at a scope of another name alone", [][]string{
			set("groups", "1", "active", "1"), set("groups", "1", "sandbox_flag", "0")}, true},
	} {
		want := []string{}
		if c.live {
			want = append(want, "payment/card")
		}
		backwards := slices.Clone(c.rows)
		slices.Reverse(backwards)
		for order, rows := range map[string][][]string{"in order": c.rows, "backwards": backwards} {
			got := []string{}
			for _, se := range detectOn(t, schema, answer{text: "path LIKE 'payment/%'", rows: rows}).SideEffects {
				if se.Label == "take live payments" {
					got = append(got, se.Item)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s, rows %s: live methods %q, want %q", c.name, order, got, want)
			}
		}
	}
}
