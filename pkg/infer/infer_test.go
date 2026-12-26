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
