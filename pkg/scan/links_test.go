package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// TestMatchNumberLinks: both ends of a link between two number columns take one
// rule, and a reference to an ID takes none.
func TestMatchNumberLinks(t *testing.T) {
	kinds := map[string]model.Finding{
		"phone":   {Category: model.CatPhone, Severity: model.SeverityHigh, Mask: "fake_phone"},
		"cpf":     {Category: model.CatNationalID, Severity: model.SeverityHigh, Mask: "fake_number"},
		"account": {Category: model.CatBankAccount, Severity: model.SeverityHigh, Mask: "fake_number"},
		"card":    {Category: model.CatCardNumber, Severity: model.SeverityCritical, Mask: "test_card"},
		"born":    {Category: model.CatDateOfBirth, Severity: model.SeverityHigh, Mask: "null"},
		"expiry":  {Category: model.CatCardMeta, Severity: model.SeverityLow, Mask: "keep"},
	}
	for _, c := range []struct {
		name  string
		links string // child -> parent, a ~> for one that's only likely, and "by" its type column; bigint columns, or as types says
		types string // table.column=varchar, or =auto
		found string // table.column=kind, a ! for one whose values match, a - for a weak one, an @ for one of some rows only
		want  string // column mask confidence, of every finding, sorted; a ? for one that's likely a reference
	}{
		{"the parent's key isn't found", "calls.msisdn -> subscribers.number", "", "calls.msisdn=phone",
			"calls.msisdn fake_phone medium, subscribers.number fake_phone medium"},
		{"the child's name says nothing", "calls.subscriber -> subscribers.msisdn", "", "subscribers.msisdn=phone!",
			"calls.subscriber fake_phone high, subscribers.msisdn fake_phone high"},
		{"a child named an ID holds its parent's data", "calls.phone_id -> phones.phone", "", "phones.phone=phone",
			"calls.phone_id fake_phone medium, phones.phone fake_phone medium"},
		{"two children, one of them found", "calls.msisdn -> subscribers.number; bills.subscriber -> subscribers.number", "", "calls.msisdn=phone",
			"bills.subscriber fake_phone medium, calls.msisdn fake_phone medium, subscribers.number fake_phone medium"},
		{"a reference to an ID", "transfers.account -> accounts.id", "", "transfers.account=account", "transfers.account fake_number low?"},
		{"a reference to an ID of two words", "calls.account -> cards.subscriber_id", "", "calls.account=account", "calls.account fake_number low?"},
		{"a reference to a key the server fills", "calls.phone -> phones.number", "phones.number=auto", "calls.phone=phone!", "calls.phone fake_phone low"},
		{"a reference to an ID and to a column that isn't one", "transfers.account -> accounts.id; transfers.account -> books.number", "", "transfers.account=account",
			"accounts.id fake_number medium, books.number fake_number medium, transfers.account fake_number medium"},
		{"references along a chain", "transfers.account -> accounts.number; accounts.number -> books.id", "", "transfers.account=account",
			"transfers.account fake_number low?"},
		{"an ID that is the phone, as the values say", "calls.phone -> subscribers.id", "", "calls.phone=phone!",
			"calls.phone fake_phone high, subscribers.id fake_phone high"},
		{"an ID that is the national ID, as the name says", "visits.cpf -> persons.id", "", "visits.cpf=cpf",
			"persons.id fake_number medium, visits.cpf fake_number medium"},
		{"a chain", "b.number -> c.ref; a.cpf -> b.number", "", "a.cpf=cpf",
			"a.cpf fake_number medium, b.number fake_number medium, c.ref fake_number medium"},
		{"a key named an ID that holds its parent's data", "calls.phone -> cards.subscriber_id; cards.subscriber_id -> subscribers.msisdn", "", "subscribers.msisdn=phone",
			"calls.phone fake_phone medium, cards.subscriber_id fake_phone medium, subscribers.msisdn fake_phone medium"},
		{"an ID that a sure child and an unsure one point at", "bills.account -> subscribers.id; calls.phone -> subscribers.id", "", "bills.account=account calls.phone=phone!",
			"bills.account fake_phone high, calls.phone fake_phone high, subscribers.id fake_phone high"},
		{"an ID with a finding of its own", "calls.phone -> cards.subscriber_id", "", "cards.subscriber_id=phone",
			"calls.phone fake_phone medium, cards.subscriber_id fake_phone medium"},
		{"two parents, two masks", "calls.phone -> subscribers.msisdn; calls.phone -> bills.account", "", "bills.account=account subscribers.msisdn=phone",
			"bills.account fake_number medium, calls.phone fake_number medium, subscribers.msisdn fake_number medium"},
		{"two parents, one mask worse to lose", "calls.phone -> bills.account; calls.phone -> cards.number", "", "bills.account=account cards.number=card",
			"bills.account test_card medium, calls.phone test_card medium, cards.number test_card medium"},
		{"two findings on one column", "cards.account -> books.number", "", "cards.account=account cards.account=card",
			"books.number test_card medium, cards.account fake_number medium, cards.account test_card medium"},
		{"two keys that point at each other", "a.msisdn -> b.number; b.number -> a.msisdn", "", "a.msisdn=phone",
			"a.msisdn fake_phone medium, b.number fake_phone medium"},
		{"two masks: the parent's", "calls.account -> subscribers.msisdn", "", "calls.account=account subscribers.msisdn=phone",
			"calls.account fake_phone medium, subscribers.msisdn fake_phone medium"},
		{"both ends already the same", "calls.phone -> subscribers.phone", "", "calls.phone=phone! subscribers.phone=phone",
			"calls.phone fake_phone high, subscribers.phone fake_phone medium"},
		{"an emptied child points at nothing", "customers.birth_date -> dates.day", "", "customers.birth_date=born", "customers.birth_date null medium"},
		{"an emptied child beside a replaced one", "calls.phone -> days.day; customers.birth_date -> days.day", "", "calls.phone=phone customers.birth_date=born",
			"calls.phone fake_phone medium, customers.birth_date null medium, days.day fake_phone medium"},
		{"an emptied child of an ID", "customers.birth_date -> dates.id", "", "customers.birth_date=born", "customers.birth_date null medium"},
		{"an emptied parent", "calls.phone -> people.birth_date", "", "calls.phone=phone people.birth_date=born",
			"calls.phone fake_phone medium, people.birth_date null medium"},
		{"two kept ends", "cards.exp_year -> years.year", "", "cards.exp_year=expiry", "cards.exp_year keep medium"},
		{"text at one end", "calls.msisdn -> subscribers.number", "subscribers.number=varchar", "calls.msisdn=phone", "calls.msisdn fake_phone medium"},
		{"nothing found", "calls.a -> subscribers.b", "", "", ""},
		{"a weak finding", "calls.phone -> subscribers.number", "", "calls.phone=phone-", "calls.phone fake_phone low"},
		{"a finding of some rows", "calls.phone -> subscribers.number", "", "calls.phone=phone@", "calls.phone fake_phone medium"},
		{"a link that a type column decides", "calls.msisdn by kind -> subscribers.number", "", "calls.msisdn=phone", "calls.msisdn fake_phone medium"},
		{"a link of two columns", "calls.msisdn,region -> subscribers.number,region", "", "calls.msisdn=phone",
			"calls.msisdn fake_phone medium, subscribers.number fake_phone medium"},
		{"a link of two columns, whose second holds the data", "visits.clinic,patient -> patients.clinic,bsn", "", "patients.bsn=cpf",
			"patients.bsn fake_number medium, visits.patient fake_number medium"},
		{"a link of two columns, the first of them text", "visits.clinic,patient -> patients.clinic,bsn", "visits.clinic=varchar patients.clinic=varchar", "patients.bsn=cpf",
			"patients.bsn fake_number medium, visits.patient fake_number medium"},
		{"a link of three columns, whose last holds the data", "visits.clinic,ward,patient -> patients.clinic,ward,bsn", "", "patients.bsn=cpf",
			"patients.bsn fake_number medium, visits.patient fake_number medium"},
		{"a link of two columns, whose second the server fills", "calls.shop,phone -> phones.shop,number", "phones.number=auto", "calls.phone=phone!",
			"calls.phone fake_phone low"},
		{"a link of two columns into its own table, one of them the same column", "transfers.account -> ledgers.book_id; ledgers.book_id,parent -> ledgers.book_id,seq",
			"", "transfers.account=account", "transfers.account fake_number low?"},
		{"a reference to an ID that a link joins to itself", "transfers.account -> ledgers.book_id; ledgers.book_id -> ledgers.book_id",
			"", "transfers.account=account", "transfers.account fake_number low?"},
		{"a reference to an ID, and by a link of two columns to one that isn't", "transfers.account -> accounts.id; transfers.branch,account -> books.branch,number",
			"", "transfers.account=account", "accounts.id fake_number medium, books.number fake_number medium, transfers.account fake_number medium"},
		{"a link that isn't confirmed", "calls.msisdn ~> subscribers.number", "", "calls.msisdn=phone", "calls.msisdn fake_phone medium"},
	} {
		match := func(t *testing.T, links []string) {
			schema, res := &model.Schema{}, &model.Result{}
			types := map[string]string{}
			for _, s := range strings.Fields(c.types) {
				at, typ, _ := strings.Cut(s, "=")
				types[at] = typ
			}
			end := func(at string) (string, []string) {
				name, list, _ := strings.Cut(at, ".")
				columns := strings.Split(list, ",")
				i := slices.IndexFunc(schema.Tables, func(t *model.Table) bool { return t.Name == name })
				if i < 0 {
					i, schema.Tables = len(schema.Tables), append(schema.Tables, &model.Table{Name: name})
				}
				table := schema.Tables[i]
				for _, column := range columns {
					if slices.ContainsFunc(table.Columns, func(c *model.Column) bool { return c.Name == column }) {
						continue
					}
					cl := col(column, "bigint")
					switch types[name+"."+column] {
					case "varchar":
						cl.DataType = "varchar"
					case "auto":
						cl.Extra = "auto_increment"
					}
					table.Columns = append(table.Columns, cl)
				}
				return name, columns
			}
			for _, s := range links {
				status, arrow := model.RelDeclared, " -> "
				if strings.Contains(s, " ~> ") {
					status, arrow = model.RelLikely, " ~> "
				}
				child, parent, _ := strings.Cut(s, arrow)
				child, by, _ := strings.Cut(child, " by ")
				r := model.Relationship{Status: status, TypeColumn: by}
				r.ChildTable, r.ChildColumns = end(child)
				r.ParentTable, r.ParentColumns = end(parent)
				res.Relationships = append(res.Relationships, r)
			}
			for _, s := range strings.Fields(c.found) {
				at, kind, _ := strings.Cut(s, "=")
				f := kinds[strings.TrimRight(kind, "!-@")]
				f.Table, f.Column, _ = strings.Cut(at, ".")
				f.Confidence, f.Sampled, f.Matched, f.Note = model.ConfidenceMedium, 10, 8, "of its own sample"
				switch kind[len(kind)-1] {
				case '!':
					f.Confidence = model.ConfidenceHigh
				case '-':
					f.Confidence = model.ConfidenceLow
				case '@':
					f.Where = "kind = 1"
				}
				res.Findings = append(res.Findings, f)
			}
			count := func(table string) (n int) {
				for _, f := range res.Findings {
					if f.Table == table && f.Confidence > model.ConfidenceLow {
						n++
					}
				}
				return n
			}
			for _, tb := range schema.Tables {
				res.Tables = append(res.Tables, model.TableSummary{Name: tb.Name, Findings: count(tb.Name)})
			}
			matchNumberLinks(res, schema)
			var got []string
			for _, f := range res.Findings {
				s := fmt.Sprintf("%s.%s %s %s", f.Table, f.Column, f.Mask, f.Confidence)
				if strings.Contains(f.Note, "it's likely a reference") {
					s += "?"
				}
				got = append(got, s)
				if joined := strings.HasPrefix(strings.Join(f.Reasons, ""), "relationships join it to "); joined && (f.Sampled != 0 || f.Matched != 0 || f.Note != "") {
					t.Errorf("%s.%s takes what's said of another column's sample: %d, %d, %q", f.Table, f.Column, f.Sampled, f.Matched, f.Note)
				}
			}
			slices.Sort(got)
			if g := strings.Join(got, ", "); g != c.want {
				t.Errorf("got  %s\nwant %s", g, c.want)
			}
			for _, ts := range res.Tables {
				if n := count(ts.Name); ts.Findings != n {
					t.Errorf("%s counts %d findings, not %d", ts.Name, ts.Findings, n)
				}
			}
		}
		links := strings.Split(c.links, "; ")
		t.Run(c.name, func(t *testing.T) { match(t, links) })
		slices.Reverse(links)
		t.Run(c.name+", the links reversed", func(t *testing.T) { match(t, links) })
	}
}

// TestDumpNumberLinks: a scan finds both ends of a link between two number
// columns, or neither. Each pair of tables is a child and its parent.
func TestDumpNumberLinks(t *testing.T) {
	phones := func(i int) string { return fmt.Sprint(306900000100 + i) }
	ids := func(i int) string { return fmt.Sprint(11144477700 + i) }
	small := func(i int) string { return fmt.Sprint(1 + i) }
	for _, c := range []struct {
		child, parent string // column type
		values        func(i int) string
		want          string
	}{
		{"msisdn bigint", "msisdn bigint", phones, "child.msisdn fake_phone, parent.msisdn fake_phone"},
		{"subscriber bigint", "msisdn bigint", phones, "child.subscriber fake_phone, parent.msisdn fake_phone"},
		{"msisdn bigint", "id bigint", phones, "child.msisdn fake_phone, parent.id fake_phone"},
		{"cpf bigint", "number bigint", ids, "child.cpf fake_number, parent.number fake_number"},
		{"cpf bigint", "id bigint", ids, "child.cpf fake_number, parent.id fake_number"},
		{"account_number bigint", "id bigint AUTO_INCREMENT", ids, ""},
		{"account_number bigint", "id bigint", ids, ""},
		{"postcode int", "postcode int", func(i int) string { return fmt.Sprint(15400 + i) }, "child.postcode fake_number, parent.postcode fake_number"},
		{"phone_id int", "id int AUTO_INCREMENT", small, ""},
		{"birth_date int", "day int", func(i int) string { return fmt.Sprint(19850301 + i) }, "child.birth_date null"},
	} {
		column := func(s string) string { return "`" + strings.Replace(s, " ", "` ", 1) }
		cn, pn := strings.Fields(c.child)[0], strings.Fields(c.parent)[0]
		var pv, cv []string
		for i := range 10 {
			pv = append(pv, "("+c.values(i)+",'x')")
			cv = append(cv, fmt.Sprintf("(%d,%s)", i+1, c.values(i)))
		}
		res, _ := scanDump(t, "CREATE TABLE `parent` ("+column(c.parent)+", `note` varchar(20), PRIMARY KEY (`"+pn+"`));\n"+
			"INSERT INTO `parent` VALUES "+strings.Join(pv, ",")+";\n"+
			"CREATE TABLE `child` (`n` int NOT NULL, "+column(c.child)+", PRIMARY KEY (`n`), KEY `k` (`"+cn+"`), "+
			"CONSTRAINT `fk` FOREIGN KEY (`"+cn+"`) REFERENCES `parent` (`"+pn+"`));\n"+
			"INSERT INTO `child` VALUES "+strings.Join(cv, ",")+";\n", nil)
		var got []string
		for _, f := range res.Findings {
			if f.Confidence > model.ConfidenceLow {
				got = append(got, f.Table+"."+f.Column+" "+f.Mask)
				if n := strings.Count(f.Note, sameNumbers); f.Table == "parent" && n != 1 {
					t.Errorf("%s -> %s: the parent's note says %d times that other columns need its mask: %q", c.child, c.parent, n, f.Note)
				}
			}
		}
		slices.Sort(got)
		if g := strings.Join(got, ", "); g != c.want {
			t.Errorf("%s -> %s: found %q, want %q", c.child, c.parent, g, c.want)
		}
	}
}

// TestDumpNumberPairs: a foreign key of two columns joins the second pair too,
// though the child's name says nothing.
func TestDumpNumberPairs(t *testing.T) {
	var patients, visits []string
	for i := range 10 {
		patients = append(patients, fmt.Sprintf("(%d,%d,'x')", 1+i%2, 11144477700+i))
		visits = append(visits, fmt.Sprintf("(%d,%d,%d)", i+1, 1+i%2, 11144477700+i))
	}
	res, _ := scanDump(t, "CREATE TABLE `patients` (`clinic` int NOT NULL, `cpf` bigint NOT NULL, `note` varchar(20), PRIMARY KEY (`clinic`,`cpf`));\n"+
		"INSERT INTO `patients` VALUES "+strings.Join(patients, ",")+";\n"+
		"CREATE TABLE `visits` (`n` int NOT NULL, `clinic` int, `patient` bigint, PRIMARY KEY (`n`), KEY `k` (`clinic`,`patient`), "+
		"CONSTRAINT `fk` FOREIGN KEY (`clinic`, `patient`) REFERENCES `patients` (`clinic`, `cpf`));\n"+
		"INSERT INTO `visits` VALUES "+strings.Join(visits, ",")+";\n", nil)
	var got []string
	for _, f := range res.Findings {
		if f.Confidence > model.ConfidenceLow {
			got = append(got, f.Table+"."+f.Column+" "+f.Mask)
		}
	}
	slices.Sort(got)
	if g := strings.Join(got, ", "); g != "patients.cpf fake_number, visits.patient fake_number" {
		t.Errorf("found %q", g)
	}
}
