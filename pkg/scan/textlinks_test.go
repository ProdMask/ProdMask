package scan

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/config"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/model"
)

// TestMatchTextLinks: the text columns a declared foreign key joins take one
// mask where the starter config would write two, and are left alone where one
// mask serves them.
func TestMatchTextLinks(t *testing.T) {
	kinds := map[string]model.Finding{
		"secret":   {Category: model.CatSecret, Severity: model.SeverityHigh, Mask: "null"},
		"format":   {Category: model.CatSecret, Severity: model.SeverityHigh, Mask: "null", Source: "value"}, // by its format alone
		"email":    {Category: model.CatEmail, Severity: model.SeverityHigh, Mask: "fake_email"},
		"username": {Category: model.CatUsername, Severity: model.SeverityMedium, Mask: "fake_username"},
		"name":     {Category: model.CatPersonName, Severity: model.SeverityMedium, Mask: "fake_name"},
		"city":     {Category: model.CatCity, Severity: model.SeverityMedium, Mask: "fake_city"},
		"country":  {Category: model.CatCountry, Severity: model.SeverityLow, Mask: "keep"},
		"password": {Category: model.CatPasswordHash, Severity: model.SeverityHigh, Mask: "staging_password"},
		"some": {Category: model.CatUsername, Severity: model.SeverityMedium, Mask: "fake_username",
			RowMasks: []model.RowMask{{Where: "kind = 1", Mask: "null"}}},
	}
	// The column that the note at calls.token names, where there are two it
	// could.
	named := map[string]string{
		"a key at a chain, whose middle has the mask of its child":  "clients.token",
		"a key between a column that takes NULL and one that can't": "clients.token",
		"a key at the child of two that can't be emptied":           "bots.token",
	}
	for _, c := range []struct {
		name  string
		links string // child -> parent, a ~> for one that's only confirmed by the values, and "by" its type column
		types string // table.column=key, =unique, =filled for NOT NULL alone, =narrow for 12 characters, =code for a CHAR(2) key, =bytekey or =bytes and a width for a VARBINARY, =fixedkey or =fixed and a width for a BINARY, =made for a generated one, or =gone for one the scan doesn't have; a VARCHAR that takes NULL otherwise
		found string // table.column=kind, a - for a weak one, and @ with what it's about where that isn't the whole value
		want  string // column mask, of every finding, sorted; a # for a line the starter leaves to Pro, a - for a weak one, a ! for another that it comments out
	}{
		{"a key at both ends", "calls.token -> clients.token", "clients.token=key", "calls.token=secret clients.token=secret",
			"calls.token hash, clients.token hash"},
		{"a key by its name at the parent, by its format alone at the child", "calls.token -> clients.token", "clients.token=key",
			"calls.token=format clients.token=secret", "calls.token hash, clients.token hash"},
		{"a key by its name at the child, by its format alone at the parent", "calls.token -> clients.token", "clients.token=unique",
			"calls.token=secret clients.token=format", "calls.token null, clients.token null"},
		{"a key by its format alone at both ends", "calls.token -> clients.token", "clients.token=key", "calls.token=format clients.token=format",
			"calls.token hash!, clients.token hash!"},
		{"other masks for some rows, and a key by its format alone", "users.login -> clients.token", "clients.token=key",
			"users.login=some clients.token=format", "clients.token hash!, users.login fake_username"},
		{"other masks for some rows, and a key by its format alone that takes NULL", "users.login -> clients.token", "clients.token=unique",
			"users.login=some clients.token=format", "clients.token null!, users.login fake_username"},
		{"addresses at both ends, with a key among them at one", "calls.token -> clients.token", "clients.token=key",
			"calls.token=email calls.token=format clients.token=email", "calls.token fake_email, calls.token null!, clients.token fake_email"},
		{"a key at the child, whose parent can't be emptied", "calls.token -> clients.token", "clients.token=key", "calls.token=secret",
			"calls.token hash"},
		{"a key at both ends, which both take NULL", "calls.token -> clients.token", "clients.token=unique", "calls.token=secret clients.token=secret",
			"calls.token null, clients.token null"},
		{"a key at both ends, where the child can't be NULL", "calls.token -> clients.token", "calls.token=filled clients.token=unique",
			"calls.token=secret clients.token=secret", "calls.token hash, clients.token hash"},
		{"a key at both children of a table", "calls.token -> clients.token; apps.token -> clients.token", "clients.token=key",
			"calls.token=secret apps.token=secret clients.token=secret", "apps.token hash, calls.token hash, clients.token hash"},
		{"a key at a chain, whose middle has the mask of its child", "apps.token -> calls.token; calls.token -> clients.token", "calls.token=unique clients.token=key",
			"apps.token=secret calls.token=secret clients.token=secret", "apps.token hash, calls.token hash, clients.token hash"},
		{"a key between a column that takes NULL and one that can't", "apps.token -> calls.token; calls.token -> clients.token", "calls.token=unique clients.token=key",
			"calls.token=secret", "calls.token hash"},
		{"a key at the child of two that can't be emptied", "calls.token -> clients.token; calls.token -> bots.token", "clients.token=key bots.token=key",
			"calls.token=secret", "calls.token hash"},
		{"a password at both ends, neither of them unique", "sessions.password -> users.password", "users.password=filled",
			"sessions.password=password users.password=password", "sessions.password staging_password, users.password staging_password"},
		{"a password at the child, whose unique parent can't take one for all", "sessions.password -> tokens.password", "tokens.password=unique", "sessions.password=password",
			"sessions.password hash"},
		{"a key at the child, whose parent takes NULL", "calls.token -> clients.token", "clients.token=unique", "calls.token=secret",
			"calls.token null"},
		{"a key at both ends, in bytes", "calls.token -> clients.token", "calls.token=bytes120 clients.token=bytekey", "calls.token=secret clients.token=secret",
			"calls.token hash, clients.token hash"},
		{"a key at both ends, in bytes that both hold a whole hash", "calls.token -> clients.token", "calls.token=bytes64 clients.token=bytekey",
			"calls.token=secret clients.token=secret", "calls.token hash, clients.token hash"},
		{"a key at both ends, in bytes that hold two lengths of a hash", "calls.token -> clients.token", "calls.token=bytes63 clients.token=bytekey",
			"calls.token=secret clients.token=secret", "calls.token null, clients.token hash"},
		{"a key at both ends, in a BINARY that holds a whole hash and no more", "calls.token -> clients.token", "calls.token=fixed64 clients.token=bytekey",
			"calls.token=secret clients.token=secret", "calls.token hash, clients.token hash"},
		{"a key at both ends, in a BINARY that zeros fill up behind a hash", "calls.token -> clients.token", "calls.token=fixed120 clients.token=bytekey",
			"calls.token=secret clients.token=secret", "calls.token null, clients.token hash"},
		{"a key at both ends, in two such BINARYs of one width", "calls.token -> clients.token", "calls.token=fixed120 clients.token=fixedkey",
			"calls.token=secret clients.token=secret", "calls.token hash, clients.token hash"},
		{"a key in bytes, one of whose children is as wide", "calls.token -> clients.token; apps.token -> clients.token", "calls.token=bytes32 apps.token=bytes120 clients.token=bytekey",
			"calls.token=secret apps.token=secret clients.token=secret", "apps.token hash, calls.token null, clients.token hash"},
		{"a city at both ends, which the unique one can't take", "shops.town -> towns.name", "towns.name=key", "shops.town=city towns.name=city",
			"shops.town hash, towns.name hash"},
		{"a city at the child, which the unique parent can't take", "shops.town -> towns.name", "towns.name=key", "shops.town=city",
			"shops.town hash"},
		{"a city at both ends, neither unique", "shops.town -> towns.name", "", "shops.town=city towns.name=city",
			"shops.town fake_city, towns.name fake_city"},
		{"an email address at the parent, which a narrow child can't take", "visits.who -> users.email", "users.email=key visits.who=narrow", "users.email=email",
			"users.email hash"},
		{"an email address at both ends", "visits.email -> users.email", "users.email=key", "visits.email=email users.email=email",
			"users.email fake_email, visits.email fake_email"},
		{"an email address at one end", "visits.who -> users.email", "users.email=key", "users.email=email", "users.email fake_email"},
		{"an email address and a key", "visits.token -> users.email", "users.email=key", "visits.token=secret users.email=email",
			"users.email hash, visits.token hash"},
		{"a login that holds email addresses", "visits.email -> users.login", "users.login=key", "users.login=username users.login=email visits.email=email",
			"users.login fake_email, users.login fake_username, visits.email fake_email"},
		{"usernames that hold email addresses", "visits.username -> users.username", "users.username=key",
			"visits.username=email visits.username=username users.username=username users.username=email",
			"users.username fake_email, users.username fake_username, visits.username fake_email, visits.username fake_username"},
		{"a login that holds email addresses, and a key", "visits.token -> users.login", "users.login=key", "users.login=username users.login=email visits.token=secret",
			"users.login hash, users.login hash, visits.token hash"},
		{"two findings the starter ranks alike", "visits.who -> users.who", "users.who=key", "users.who=username users.who=name visits.who=name",
			"users.who fake_name, users.who fake_username, visits.who fake_name"},
		{"a country at both ends", "customers.country -> countries.code", "countries.code=code", "customers.country=country countries.code=country",
			"countries.code keep, customers.country keep"},
		{"a country at the child", "customers.country -> countries.code", "countries.code=code", "customers.country=country",
			"countries.code keep, customers.country keep"},
		{"a country at the parent", "customers.country -> countries.code", "countries.code=code", "countries.code=country",
			"countries.code keep, customers.country keep"},
		{"a country at one child of two", "customers.country -> lands.code; parcels.dest -> lands.code", "lands.code=code", "customers.country=country",
			"customers.country keep, lands.code keep, parcels.dest keep"},
		{"a country at both children of a table with no finding", "customers.country -> lands.code; parcels.dest -> lands.code", "lands.code=code",
			"customers.country=country parcels.dest=country", "customers.country keep, lands.code keep, parcels.dest keep"},
		{"a country, whose parent has a weak finding", "customers.country -> countries.name", "countries.name=key", "customers.country=country countries.name=name-",
			"countries.name fake_name-, countries.name keep, customers.country keep"},
		{"a country and a key", "calls.token -> countries.name", "countries.name=key", "calls.token=secret countries.name=country",
			"calls.token hash, countries.name hash"},
		{"a country and a key, in a column no hash keeps apart", "calls.token -> countries.code", "countries.code=code", "calls.token=secret countries.code=country",
			"calls.token hash, countries.code hash#"},
		{"a city and a country, beside a column with no finding", "people.birthplace -> countries.name; parcels.dest -> countries.name", "countries.name=key",
			"people.birthplace=city countries.name=country", "countries.name hash, people.birthplace hash"},
		{"a line left to Pro, which is a hash too", "users.login -> logins.code", "logins.code=code", "users.login=username logins.code=username",
			"logins.code hash#, users.login hash"},
		{"other masks for some rows", "users.login -> clients.token", "clients.token=key", "users.login=some clients.token=secret",
			"clients.token hash, users.login fake_username"},
		{"a chain", "a.email -> b.code; b.code -> c.token", "b.code=key c.token=key", "a.email=email c.token=secret", "a.email hash, c.token hash"},
		{"two groups that a third link joins", "a.email -> b.code; c.code -> d.token; b.code -> c.code", "b.code=key c.code=key d.token=key",
			"a.email=email d.token=secret", "a.email hash, d.token hash"},
		{"a country in two groups that a third link joins", "a.country -> b.code; c.code -> d.code; b.code -> c.code", "",
			"a.country=country", "a.country keep, b.code keep, c.code keep, d.code keep"},
		{"a column that points at itself", "calls.token -> calls.token", "calls.token=filled", "calls.token=secret", "calls.token null"},
		{"a weak finding", "calls.token -> clients.token", "clients.token=key", "calls.token=secret-", "calls.token null-"},
		{"a finding of some rows", "calls.token -> clients.token", "clients.token=key", "calls.token=secret@rows clients.token=secret", "calls.token null, clients.token hash"},
		{"a finding inside a value", "calls.token -> clients.token", "clients.token=key", "calls.token=secret@path clients.token=secret", "calls.token null, clients.token hash"},
		{"a finding of one key", "calls.token -> clients.token", "clients.token=key", "calls.token=secret@key clients.token=secret", "calls.token null, clients.token hash"},
		{"a finding of a key's name", "calls.token -> clients.token", "clients.token=key", "calls.token=secret@name clients.token=secret", "calls.token null, clients.token hash"},
		{"a link the values confirm", "calls.token ~> clients.token", "clients.token=key", "calls.token=secret clients.token=secret",
			"calls.token null, clients.token hash"},
		{"a link that a type column decides", "calls.token by kind -> clients.token", "clients.token=key", "calls.token=secret clients.token=secret",
			"calls.token null, clients.token hash"},
		{"a link of two columns", "calls.token,shop -> clients.token,shop", "clients.token=key", "calls.token=secret clients.token=secret",
			"calls.token null, clients.token hash"},
		{"a mask between two others", "calls.who -> members.who; visits.who -> members.who", "members.who=filled", "calls.who=username members.who=email visits.who=username",
			"calls.who hash, members.who hash, visits.who hash"},
		{"a link to a column the scan doesn't have", "calls.token -> clients.token", "clients.token=gone", "calls.token=secret", "calls.token null"},
		{"a link to a table the scan doesn't have", "calls.token -> clients.token", "clients=gone", "calls.token=secret", "calls.token null"},
		{"a column the server computes", "calls.token -> clients.token", "clients.token=made", "calls.token=secret clients.token=email",
			"calls.token null, clients.token fake_email"},
	} {
		match := func(t *testing.T, links, found []string) []model.Finding {
			schema, res := &model.Schema{}, &model.Result{}
			types := map[string]string{}
			for _, s := range strings.Fields(c.types) {
				at, typ, _ := strings.Cut(s, "=")
				types[at] = typ
			}
			// end adds an end of a link to the schema.
			end := func(s string) (string, []string) {
				name, list, _ := strings.Cut(s, ".")
				if types[name] == "gone" {
					return name, strings.Split(list, ",")
				}
				i := slices.IndexFunc(schema.Tables, func(tb *model.Table) bool { return tb.Name == name })
				if i < 0 {
					i, schema.Tables = len(schema.Tables), append(schema.Tables, &model.Table{Name: name, Type: "BASE TABLE"})
				}
				table, columns := schema.Tables[i], strings.Split(list, ",")
				for _, column := range columns {
					if types[name+"."+column] == "gone" || slices.ContainsFunc(table.Columns, func(c *model.Column) bool { return c.Name == column }) {
						continue
					}
					cl := &model.Column{Name: column, DataType: "varchar", MaxLength: 120, Nullable: true}
					typ := types[name+"."+column]
					for word, dt := range map[string]string{"bytes": "varbinary", "fixed": "binary"} {
						if n, ok := strings.CutPrefix(typ, word); ok && n != "key" {
							cl.DataType = dt
							cl.MaxLength, _ = strconv.ParseInt(n, 10, 64)
						}
					}
					switch typ {
					case "key":
						cl.Nullable, table.PrimaryKey = false, []string{column}
					case "filled":
						cl.Nullable = false
					case "narrow":
						cl.MaxLength = 12
					case "code":
						cl.DataType, cl.MaxLength, cl.Nullable, table.PrimaryKey = "char", 2, false, []string{column}
					case "bytekey":
						cl.DataType, cl.Nullable, table.PrimaryKey = "varbinary", false, []string{column}
					case "fixedkey":
						cl.DataType, cl.Nullable, table.PrimaryKey = "binary", false, []string{column}
					case "unique":
						table.Indexes = append(table.Indexes, model.Index{Name: "u", Unique: true, Columns: []string{column}, SubParts: []int{0}})
					case "made":
						cl.Extra = "STORED GENERATED"
					}
					table.Columns = append(table.Columns, cl)
				}
				return name, columns
			}
			for _, s := range links {
				status, arrow := model.RelDeclared, " -> "
				if strings.Contains(s, " ~> ") {
					status, arrow = model.RelConfirmed, " ~> "
				}
				child, parent, _ := strings.Cut(s, arrow)
				child, by, _ := strings.Cut(child, " by ")
				r := model.Relationship{Status: status, TypeColumn: by}
				r.ChildTable, r.ChildColumns = end(child)
				r.ParentTable, r.ParentColumns = end(parent)
				res.Relationships = append(res.Relationships, r)
			}
			// Each table's own judgement comes first, as in a scan.
			for _, tb := range schema.Tables {
				var own []model.Finding
				for _, s := range found {
					at, kind, _ := strings.Cut(s, "=")
					kind, about, _ := strings.Cut(kind, "@")
					f := kinds[strings.TrimSuffix(kind, "-")]
					f.Table, f.Column, _ = strings.Cut(at, ".")
					switch about {
					case "rows":
						f.Where = "kind = 1"
					case "path":
						f.Path = "auth.token"
					case "key":
						f.MetaKey = "token"
					case "name":
						f.KeyName = true
					}
					f.Confidence, f.Sampled, f.Matched, f.Reasons = model.ConfidenceMedium, 10, 8, []string{"its own"}
					if strings.HasSuffix(kind, "-") {
						f.Confidence = model.ConfidenceLow
					}
					if f.Table == tb.Name {
						own = append(own, f)
					}
				}
				hashUnique(tb, own)
				fitFakes(tb, own)
				res.Findings = append(res.Findings, own...)
				res.Tables = append(res.Tables, model.TableSummary{Name: tb.Name, Findings: confident(own, tb.Name)})
			}
			before := slices.Clone(res.Findings)
			sorted := slices.Clone(before)
			detect.SortFindings(sorted)
			was := starterLines(t, &model.Result{Findings: sorted}) // the masks before the step
			matchTextLinks(res, schema)

			var got []string
			for i, f := range res.Findings {
				s := fmt.Sprintf("%s.%s %s", f.Table, f.Column, f.Mask)
				if f.ProChooses {
					s += "#"
				}
				if f.Confidence == model.ConfidenceLow {
					s += "-"
				} else if !f.ProChooses && !config.Live(f) {
					s += "!"
				}
				got = append(got, s)
				// What's new names the column whose finding it takes, and what
				// changed one that a foreign key joins it to, with another mask
				// where there is one.
				if i >= len(before) {
					from := slices.IndexFunc(before, func(b model.Finding) bool {
						return slices.Equal(f.Reasons, []string{"foreign keys join it to " + b.Table + "." + b.Column})
					})
					if from < 0 || before[from].Mask != "keep" || !strings.HasPrefix(f.Note, "kept like "+before[from].Table+"."+before[from].Column+",") {
						t.Errorf("%s doesn't say whose finding it takes: %q, %q", s, f.Reasons, f.Note)
					}
					if f.Sampled != 0 || f.Matched != 0 {
						t.Errorf("%s takes the counts of another column's sample: %d, %d", s, f.Sampled, f.Matched)
					}
					if like := before[max(from, 0)]; f.Severity != like.Severity || f.Confidence != like.Confidence || f.Category != like.Category {
						t.Errorf("%s is %v, %v, %v, not as the finding it takes: %v, %v, %v", s, f.Category, f.Severity, f.Confidence, like.Category, like.Severity, like.Confidence)
					}
					continue
				}
				same := before[i]
				same.Mask, same.Note, same.ProChooses, same.Joined = f.Mask, f.Note, f.ProChooses, f.Joined
				if !reflect.DeepEqual(f, same) {
					t.Errorf("%s changed more than its mask: %+v, was %+v", s, f, before[i])
				}
				if f.Mask == before[i].Mask {
					if f.Note != before[i].Note {
						t.Errorf("%s keeps its mask and gets the note %q", s, f.Note)
					}
					continue
				}
				at := f.Table + "." + f.Column
				var ends, others []string
				for _, l := range links {
					a, b, _ := strings.Cut(l, " -> ")
					if b == at {
						a, b = b, a
					}
					if a != at {
						continue
					}
					ends = append(ends, b)
					if was[b] != "" && was[b] != was[at] {
						others = append(others, b)
					}
				}
				if others != nil {
					ends = others
				}
				if n := named[c.name]; n != "" && at == "calls.token" {
					ends = []string{n}
				}
				if _, to, ok := strings.Cut(f.Note, "not "+before[i].Mask+", since a foreign key joins this column to "); !ok ||
					!slices.ContainsFunc(ends, func(o string) bool { return strings.HasPrefix(to, o+",") }) {
					t.Errorf("%s doesn't say which of %v it's joined to: %q", s, ends, f.Note)
				}
			}
			slices.Sort(got)
			if g := strings.Join(got, ", "); g != c.want {
				t.Errorf("got  %s\nwant %s", g, c.want)
			}
			for _, ts := range res.Tables {
				if n := confident(res.Findings, ts.Name); ts.Findings != n {
					t.Errorf("%s counts %d findings, not %d", ts.Name, ts.Findings, n)
				}
			}

			// Whatever the masks are, the starter config writes one at both ends.
			detect.SortFindings(res.Findings)
			lines := starterLines(t, res)
			for _, l := range links {
				child, parent, ok := strings.Cut(l, " -> ")
				if a, b := lines[child], lines[parent]; ok && !strings.ContainsAny(l, ", ~") && a != "" && b != "" && a != b {
					t.Errorf("the starter config writes %s: %s and %s: %s", child, a, parent, b)
				}
			}
			return res.Findings
		}
		links, found := strings.Split(c.links, "; "), strings.Fields(c.found)
		var one []model.Finding
		t.Run(c.name, func(t *testing.T) { one = match(t, links, found) })
		slices.Reverse(links)
		slices.Reverse(found)
		t.Run(c.name+", the other way round", func(t *testing.T) {
			if other := match(t, links, found); !reflect.DeepEqual(other, one) {
				t.Errorf("the order of the links and findings changes the result:\n%+v\n%+v", one, other)
			}
		})
	}
}

// confident counts a table's findings, but for the weak ones, as its summary does.
func confident(findings []model.Finding, table string) (n int) {
	for _, f := range findings {
		if f.Table == table && f.Confidence > model.ConfidenceLow {
			n++
		}
	}
	return n
}

// starterLines are the masks of the starter config's live column lines, by
// table.column.
func starterLines(t *testing.T, res *model.Result) map[string]string {
	t.Helper()
	var b bytes.Buffer
	if err := config.Write(&b, res); err != nil {
		t.Fatal(err)
	}
	lines, table := map[string]string{}, ""
	for _, l := range strings.Split(b.String(), "\n") {
		indent := len(l) - len(strings.TrimLeft(l, " "))
		name, rest, ok := strings.Cut(strings.TrimSpace(l), ":")
		switch {
		case !ok || strings.HasPrefix(name, "#"):
		case indent == 2:
			table = name
		case indent == 6:
			mask, _, _ := strings.Cut(rest, "#")
			lines[table+"."+name] = strings.TrimSpace(mask)
		}
	}
	return lines
}

// TestDumpTextLinks: a scan writes one mask at both ends of a foreign key
// between two columns of text, or of bytes that hold the same length of a hash.
// Each pair of tables is a child and its parent.
func TestDumpTextLinks(t *testing.T) {
	country := strings.Fields("GR DE FR IT ES PT NL BE AT CH")
	key := func(i int) string { return fmt.Sprintf("sk_"+"live_"+"4eC39HqLyjWDarjtT1zdp7%02d", i) }
	for _, c := range []struct {
		child, parent string // column and type
		values        func(i int) string
		want          string // the starter config's masks at the child and at the parent
	}{
		{"token varchar(120)", "token varchar(120)", key, "hash hash"},
		{"client varchar(120)", "token varchar(120)", key, "hash hash"},
		{"client varchar(120)", "ref varchar(120)", key, " "}, // both only by their format, so both are comments
		{"api_token varbinary(64)", "api_token varbinary(64)", key, "hash hash"},
		{"api_token varbinary(32)", "api_token varbinary(64)", key, `"null" hash`},
		{"user_email varchar(190)", "login varchar(190)", func(i int) string { return fmt.Sprintf("user%d.name%d@mailbox%d.net", i, i*7, i%5) }, "fake_email fake_email"},
		{"country_code char(2)", "code char(2)", func(i int) string { return country[i] }, "keep keep"},
	} {
		cn, ct, _ := strings.Cut(c.child, " ")
		pn, pt, _ := strings.Cut(c.parent, " ")
		var pv, cv []string
		for i := range 10 {
			pv = append(pv, "('"+c.values(i)+"','x')")
			cv = append(cv, fmt.Sprintf("(%d,'%s')", i+1, c.values(i)))
		}
		res, _ := scanDump(t, "CREATE TABLE `parent` (`"+pn+"` "+pt+" NOT NULL, `label` varchar(20), PRIMARY KEY (`"+pn+"`));\n"+
			"INSERT INTO `parent` VALUES "+strings.Join(pv, ",")+";\n"+
			"CREATE TABLE `child` (`n` int NOT NULL, `"+cn+"` "+ct+" DEFAULT NULL, PRIMARY KEY (`n`), KEY `k` (`"+cn+"`), "+
			"CONSTRAINT `fk` FOREIGN KEY (`"+cn+"`) REFERENCES `parent` (`"+pn+"`));\n"+
			"INSERT INTO `child` VALUES "+strings.Join(cv, ",")+";\n", nil)
		lines := starterLines(t, res)
		if got := lines["child."+cn] + " " + lines["parent."+pn]; got != c.want {
			t.Errorf("%s -> %s: the starter config writes %q, want %q", c.child, c.parent, got, c.want)
		}
	}
}
