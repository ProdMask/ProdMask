package infer

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
	"github.com/ProdMask/ProdMask/pkg/sample"
)

// table makes a table whose columns are integers, or text where the name ends
// in _type.
func table(name string, key []string, columns ...string) *model.Table {
	t := &model.Table{Name: name, Type: "BASE TABLE", PrimaryKey: key}
	for _, c := range columns {
		col := &model.Column{Name: c, DataType: "bigint", ColumnType: "bigint unsigned"}
		if len(c) > 5 && c[len(c)-5:] == "_type" {
			col = &model.Column{Name: c, DataType: "varchar", ColumnType: "varchar(255)", MaxLength: 255}
		}
		t.Columns = append(t.Columns, col)
	}
	return t
}

// TestTypedLinks checks which tables link rows by a type and an ID: the ID may
// be a part of the primary key, as in the tables of the roles packages, but not
// all of it.
func TestTypedLinks(t *testing.T) {
	users := table("users", []string{"id"}, "id")
	for _, c := range []struct {
		name  string
		table *model.Table
		want  []string
	}{
		{"spatie's roles", table("model_has_roles", []string{"role_id", "model_id", "model_type"}, "role_id", "model_type", "model_id"),
			[]string{"model_id where model_type = App\\Models\\User"}},
		{"spatie's roles with teams", table("model_has_roles", []string{"team_id", "role_id", "model_id", "model_type"}, "team_id", "role_id", "model_type", "model_id"),
			[]string{"model_id where model_type = App\\Models\\User"}},
		{"Laratrust's roles", table("role_user", []string{"user_id", "role_id", "user_type"}, "role_id", "user_id", "user_type"),
			[]string{"user_id", "user_id where user_type = App\\Models\\User"}},
		{"a key of its own", table("comments", []string{"id"}, "id", "commentable_type", "commentable_id"),
			[]string{"commentable_id where commentable_type = App\\Models\\User"}},
		{"no key", table("comments", nil, "commentable_type", "commentable_id"),
			[]string{"commentable_id where commentable_type = App\\Models\\User"}},
		{"the ID is the key", table("wp_comments", []string{"comment_id"}, "comment_id", "comment_type"), nil},
		{"the ID is the key, in other letters", table("wp_comments", []string{"COMMENT_ID"}, "comment_ID", "comment_type"), nil},
	} {
		ids := NewIDValues()
		s := &sample.Sample{Columns: c.table.Columns}
		row := make([]sql.NullString, len(c.table.Columns))
		for i, col := range c.table.Columns {
			row[i] = sql.NullString{String: "7", Valid: true}
			if col.DataType == "varchar" {
				row[i].String = "App\\Models\\User"
			}
		}
		s.Rows = append(s.Rows, row)
		ids.Collect(c.table, s)
		in := &Inferrer{Schema: &model.Schema{Tables: []*model.Table{users, c.table}}, IDs: ids}
		var got []string
		for _, r := range in.Relationships() {
			link := r.ChildColumns[0]
			if r.TypeValue != "" {
				link += " where " + r.TypeColumn + " = " + r.TypeValue
			}
			if r.ParentTable == "users" {
				got = append(got, link)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: links to users %q, want %q", c.name, got, c.want)
		}
	}
}

// TestLinksOfOneSite checks that a guessed link stays in its site or shop where
// a database holds several, each under a prefix of its own. Only a table that
// the site itself lacks, such as a network's users, is looked for elsewhere.
func TestLinksOfOneSite(t *testing.T) {
	id := []string{"id"}
	for _, c := range []struct {
		name     string
		prefixes []string
		others   []string // of other shops
		tables   []*model.Table
		want     []string
	}{
		{"the sites of a network", []string{"wp_", "wp_2_"}, nil, []*model.Table{
			table("wp_posts", id, "id"), table("wp_users", id, "id"), table("wp_seo", id, "id", "post_id", "user_id"),
			table("wp_2_posts", id, "id"), table("wp_2_seo", id, "id", "post_id", "user_id"),
		}, []string{"wp_seo.post_id to wp_posts", "wp_seo.user_id to wp_users", "wp_2_seo.post_id to wp_2_posts", "wp_2_seo.user_id to wp_users"}},
		{"a network beside an app with like names", []string{"wp_", "wp_2_"}, nil, []*model.Table{
			table("post", id, "id"), table("users", id, "id"), table("wp_posts", id, "id"), table("wp_users", id, "id"),
			table("wp_log", id, "id", "post_id", "user_id"), table("wp_2_posts", id, "id"), table("wp_2_log", id, "id", "post_id", "user_id"),
		}, []string{"wp_log.post_id to wp_posts", "wp_log.user_id to wp_users", "wp_2_log.post_id to wp_2_posts", "wp_2_log.user_id to wp_users"}},
		{"numbers from elsewhere, in columns named after their own table", []string{"wp_", "wp_2_"}, nil, []*model.Table{
			table("wp_orders", id, "id", "order_id"), table("wp_2_orders", id, "id", "order_id"),
			table("wp_notes", id, "id", "order_id"), table("wp_2_notes", id, "id", "order_id"),
		}, []string{"wp_notes.order_id to wp_orders", "wp_2_notes.order_id to wp_2_orders"}},
		{"tables that only another site has", []string{"wp_", "wp_2_", "wp_3_"}, nil, []*model.Table{
			table("wp_users", id, "id"), table("wp_log", id, "id", "booking_id"),
			table("wp_2_log", id, "id", "booking_id", "user_id"), table("wp_3_bookings", id, "id"),
		}, []string{"wp_2_log.user_id to wp_users"}},
		{"two shops", []string{"a_"}, []string{"b_"}, []*model.Table{
			table("a_customer_entity", id, "id"), table("a_quote", id, "id", "customer_id"),
			table("b_customer_entity", id, "id"), table("b_quote", id, "id", "customer_id"),
		}, []string{"a_quote.customer_id to a_customer_entity", "b_quote.customer_id to b_customer_entity"}},
		{"a shop and its old copy", nil, []string{"old_"}, []*model.Table{
			table("customer_entity", id, "id"), table("quote", id, "id", "customer_id"),
			table("old_customer_entity", id, "id"), table("old_quote", id, "id", "customer_id"),
		}, []string{"quote.customer_id to customer_entity", "old_quote.customer_id to old_customer_entity"}},
		{"tables that only one of two shops has", nil, []string{"old_"}, []*model.Table{
			table("bonus", id, "id"), table("loyalty", id, "id", "reward_id", "bonus_id"),
			table("old_reward", id, "id"), table("old_loyalty", id, "id", "reward_id", "bonus_id"),
		}, []string{"loyalty.bonus_id to bonus", "old_loyalty.reward_id to old_reward"}},
		{"tables that only one of two shops with like prefixes has", []string{"m_"}, []string{"m_old_"}, []*model.Table{
			table("m_bonus", id, "id"), table("m_loyalty", id, "id", "reward_id", "bonus_id"),
			table("m_old_reward", id, "id"), table("m_old_loyalty", id, "id", "reward_id", "bonus_id"),
		}, []string{"m_loyalty.bonus_id to m_bonus", "m_old_loyalty.reward_id to m_old_reward"}},
		{"tables named after a role", []string{"wp_", "wp_2_"}, nil, []*model.Table{
			table("wp_users", id, "id"), table("wp_authors", id, "id", "author_id"), table("wp_2_authors", id, "id", "author_id"),
			table("wp_reviewers", id, "id"), table("wp_2_post_reviewers", id, "id", "post_reviewer_id"),
		}, []string{"wp_authors.author_id to wp_users", "wp_2_authors.author_id to wp_users", "wp_2_post_reviewers.post_reviewer_id to wp_reviewers"}},
		{"a site beside another app", []string{"wp_"}, nil, []*model.Table{
			table("posts", id, "id"), table("seo", id, "id", "post_id"),
			table("wp_posts", id, "id"), table("wp_seo", id, "id", "post_id", "postable_type", "postable_id"),
		}, []string{"seo.post_id to posts", "wp_seo.post_id to wp_posts", "wp_seo.postable_id to wp_posts"}},
		{"a link by type, beside another app's table of the usual name", []string{"wp_"}, nil, []*model.Table{
			table("posts", id, "id"), table("wp_post", id, "id"), table("wp_seo", id, "id", "postable_type", "postable_id"),
		}, []string{"wp_seo.postable_id to wp_post"}},
		{"a link by type in a later site", []string{"wp_", "wp_2_"}, nil, []*model.Table{
			table("wp_posts", id, "id"), table("wp_2_posts", id, "id"), table("wp_2_seo", id, "id", "postable_type", "postable_id"),
		}, []string{"wp_2_seo.postable_id to wp_2_posts"}},
		{"a table without a prefix, made for a site", []string{"wp_"}, nil, []*model.Table{
			table("wp_posts", id, "id"), table("import_log", id, "id", "post_id"),
		}, []string{"import_log.post_id to wp_posts"}},
	} {
		ids := NewIDValues()
		set := newSet()
		set.add("7")
		for _, seo := range []string{"wp_seo", "wp_2_seo"} {
			ids.morph[seo] = map[string]map[string]*valueSet{"postable_id": {"App\\Models\\Post": set}}
		}
		in := &Inferrer{Schema: &model.Schema{Tables: c.tables}, IDs: ids, Prefixes: c.prefixes, OtherPrefixes: c.others}
		var got []string
		for _, r := range in.Relationships() {
			got = append(got, r.ChildTable+"."+r.ChildColumns[0]+" to "+r.ParentTable)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: links %q, want %q", c.name, got, c.want)
		}
	}
}
