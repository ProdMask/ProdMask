// Package model holds the types shared by the scanner, the detectors and the
// report writers.
package model

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Severity ranks how much harm a finding could do in a non-production copy.
type Severity int

const (
	SeverityNone Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"none", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// MarshalText encodes the severity by name in JSON output.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity accepts none, low, medium, high or critical.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(strings.TrimSpace(s), n) {
			return Severity(i), nil
		}
	}
	return SeverityNone, fmt.Errorf("unknown severity %q (want none, low, medium, high or critical)", s)
}

// Confidence says how sure the scanner is that a finding is real.
type Confidence int

const (
	ConfidenceLow Confidence = iota + 1
	ConfidenceMedium
	ConfidenceHigh
)

func (c Confidence) String() string {
	switch c {
	case ConfidenceLow:
		return "low"
	case ConfidenceMedium:
		return "medium"
	case ConfidenceHigh:
		return "high"
	}
	return fmt.Sprintf("confidence(%d)", int(c))
}

// MarshalText encodes the confidence by name in JSON output.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Category is the kind of sensitive data a finding is about.
type Category string

const (
	CatEmail        Category = "email"
	CatPhone        Category = "phone"
	CatPersonName   Category = "person_name"
	CatUsername     Category = "username"
	CatAddress      Category = "address"
	CatPostcode     Category = "postcode"
	CatCity         Category = "city"
	CatRegion       Category = "region"
	CatCountry      Category = "country"
	CatDateOfBirth  Category = "date_of_birth"
	CatGender       Category = "gender"
	CatCompany      Category = "company"
	CatNationalID   Category = "national_id"
	CatBankAccount  Category = "bank_account"
	CatCardNumber   Category = "card_number"
	CatCardMeta     Category = "card_meta"
	CatPaymentToken Category = "payment_token"
	CatPasswordHash Category = "password_hash"
	CatSecret       Category = "secret"
	CatIPAddress    Category = "ip_address"
	CatUserAgent    Category = "user_agent"
	CatGeo          Category = "geo_location"
	CatWebsite      Category = "website"
	CatSessionData  Category = "session_data"
	CatFreeText     Category = "free_text"
	CatDeviceID     Category = "device_id"
)

// CategoryInfo describes a category: a label for people, the default
// severity and the masking strategy a starter config suggests.
type CategoryInfo struct {
	Label    string
	Severity Severity
	Mask     string
}

var categoryInfo = map[Category]CategoryInfo{
	CatEmail:        {"email address", SeverityHigh, "fake_email"},
	CatPhone:        {"phone number", SeverityHigh, "fake_phone"},
	CatPersonName:   {"person name", SeverityMedium, "fake_name"},
	CatUsername:     {"username", SeverityMedium, "fake_username"},
	CatAddress:      {"street address", SeverityHigh, "fake_street"},
	CatPostcode:     {"postcode", SeverityMedium, "fake_postcode"},
	CatCity:         {"city", SeverityMedium, "fake_city"},
	CatRegion:       {"region or state", SeverityLow, "keep"},
	CatCountry:      {"country", SeverityLow, "keep"},
	CatDateOfBirth:  {"date of birth", SeverityHigh, "fake_date"},
	CatGender:       {"gender", SeverityLow, "keep"},
	CatCompany:      {"company name", SeverityLow, "fake_company"},
	CatNationalID:   {"national or tax ID", SeverityHigh, "hash"},
	CatBankAccount:  {"bank account or IBAN", SeverityHigh, "fake_iban"},
	CatCardNumber:   {"payment card number", SeverityCritical, "test_card"},
	CatCardMeta:     {"card details", SeverityLow, "keep"},
	CatPaymentToken: {"payment token or ID", SeverityHigh, "null"},
	CatPasswordHash: {"password hash", SeverityHigh, "staging_password"},
	CatSecret:       {"secret, key or token", SeverityHigh, "null"},
	CatIPAddress:    {"IP address", SeverityMedium, "fake_ip"},
	CatUserAgent:    {"user agent", SeverityMedium, "fake_user_agent"},
	CatGeo:          {"geolocation", SeverityMedium, "null"},
	CatWebsite:      {"personal website", SeverityLow, "null"},
	CatSessionData:  {"session data", SeverityMedium, "null"},
	CatFreeText:     {"free text with personal data", SeverityMedium, "redact"},
	CatDeviceID:     {"device or hardware ID", SeverityMedium, "hash"},
}

// Info returns the description of a category.
func (c Category) Info() CategoryInfo {
	if info, ok := categoryInfo[c]; ok {
		return info
	}
	return CategoryInfo{Label: string(c), Severity: SeverityMedium, Mask: "null"}
}

// Label is the human-readable name of the category.
func (c Category) Label() string { return c.Info().Label }

// Finding is one column, meta key or JSON path that holds sensitive data.
type Finding struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	// MetaKey is a key of a key/value table, or a pattern such as
	// um_cache_userdata_* where * stands for the part that varies between
	// keys. The varying part may itself be data, so it is never shown.
	MetaKey string `json:"meta_key,omitempty"`
	// KeyName marks a finding about the key names themselves: Column is
	// the key column, and the part of the names matched by * holds data.
	KeyName bool `json:"key_name,omitempty"`
	// Keys is how many keys a pattern stands for; KeysPartial says the
	// count is a lower bound because the keys were sampled, not listed.
	Keys        int    `json:"keys,omitempty"`
	KeysPartial bool   `json:"keys_partial,omitempty"`
	Path        string `json:"path,omitempty"`
	// Where, when set, limits the finding to the rows that match it, such
	// as the privacy requests among WordPress posts.
	Where      string     `json:"where,omitempty"`
	Category   Category   `json:"category"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Sampled    int        `json:"sampled"`
	Matched    int        `json:"matched"`
	Reasons    []string   `json:"reasons"`
	Mask       string     `json:"suggested_mask"`
	RowMasks   []RowMask  `json:"suggested_row_masks,omitempty"`
	Source     string     `json:"source"`
	Note       string     `json:"note,omitempty"`
	// ProChooses marks a finding on a unique column so short that no rule
	// keeps its values apart: the starter config writes its line commented
	// out, and prodmask Pro chooses the rule. It isn't in the JSON report.
	ProChooses bool `json:"-"`
	// Joined marks the finding that decides the mask of a column which a
	// foreign key joins to one whose line in the starter config is live. Then
	// its own line is live too: a rule at one end alone leaves no row of one
	// matching a row of the other. It isn't in the JSON report.
	Joined bool `json:"-"`
}

// RowMask suggests a different mask for some rows of a column, such as the
// orders among WordPress posts. For the rows that match Where, it replaces
// the finding's own suggestion.
type RowMask struct {
	Where string `json:"where"` // e.g. post_type IN ('shop_order', 'shop_order_refund')
	Mask  string `json:"mask"`
	Note  string `json:"note,omitempty"`
}

// KeyCount renders how many keys a pattern stands for: "1,541 keys", or
// "at least 20 keys" when the keys were sampled rather than listed.
func (f Finding) KeyCount() string {
	n := fmt.Sprint(f.Keys)
	for i := len(n) - 3; i > 0; i -= 3 {
		n = n[:i] + "," + n[i:]
	}
	s := n + " keys"
	if f.Keys == 1 {
		s = "1 key"
	}
	if f.KeysPartial {
		s = "at least " + s
	}
	return s
}

// Location renders where a finding is, e.g. wp_usermeta.meta_value[billing_phone].
func (f Finding) Location() string {
	s := f.Table + "." + f.Column
	if f.MetaKey != "" {
		s += "[" + f.MetaKey + "]"
	}
	if f.Path != "" {
		s += " → " + f.Path
	}
	if f.Where != "" {
		s += " where " + f.Where
	}
	return s
}

// SideEffect is something a plain copy would let staging do to real people:
// send them email, charge their cards, call their webhooks.
type SideEffect struct {
	Platform string `json:"platform"`
	Kind     string `json:"kind"`
	// Label says in a few words what staging would do, such as "send email":
	// the terminal report leads the side effect's row with it.
	Label    string   `json:"label"`
	Table    string   `json:"table"`
	Item     string   `json:"item,omitempty"`
	Severity Severity `json:"severity"`
	Summary  string   `json:"summary"`
	// Lead is the start of Summary that the terminal report shows; the rest
	// is in --verbose and the other outputs, which show Summary whole. It is
	// never written to the JSON report.
	Lead  string `json:"-"`
	Count int64  `json:"count,omitempty"`
	Fix   string `json:"fix"`
}

// Relationship links a child column to a parent key. Declared relationships
// come from foreign keys; the others are inferred and checked against data.
type Relationship struct {
	ChildTable    string   `json:"child_table"`
	ChildColumns  []string `json:"child_columns"`
	ParentTable   string   `json:"parent_table"`
	ParentColumns []string `json:"parent_columns"`
	Source        string   `json:"source"`
	Status        string   `json:"status"`
	Checked       int      `json:"checked,omitempty"`
	Found         int      `json:"found,omitempty"`
	TypeColumn    string   `json:"type_column,omitempty"`
	TypeValue     string   `json:"type_value,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// Relationship statuses.
const (
	RelDeclared   = "declared"
	RelConfirmed  = "confirmed"
	RelLikely     = "likely"
	RelWeak       = "weak"
	RelUnverified = "unverified"
)

// Key identifies a relationship regardless of where it came from.
func (r Relationship) Key() string {
	return r.ChildTable + "(" + strings.Join(r.ChildColumns, ",") + ")->" +
		r.ParentTable + "(" + strings.Join(r.ParentColumns, ",") + ")|" + r.TypeValue
}

// Schema is what the scanner knows about one database.
type Schema struct {
	Database string
	Tables   []*Table
	byName   map[string]*Table
}

// Table looks a table up by name.
func (s *Schema) Table(name string) *Table {
	if s.byName == nil {
		s.byName = make(map[string]*Table, len(s.Tables))
		for _, t := range s.Tables {
			s.byName[t.Name] = t
		}
	}
	return s.byName[name]
}

// Table is one table or view.
type Table struct {
	Name         string
	Type         string // BASE TABLE, VIEW, SYSTEM VERSIONED, SEQUENCE
	Engine       string
	RowsEstimate int64
	DataBytes    int64
	Comment      string
	Columns      []*Column
	PrimaryKey   []string
	Indexes      []Index
	ForeignKeys  []ForeignKey
	byName       map[string]*Column
}

// IsView reports whether the table is a view.
func (t *Table) IsView() bool { return t.Type == "VIEW" }

// IsData reports whether the table holds rows the scanner can sample.
func (t *Table) IsData() bool {
	return t.Type == "BASE TABLE" || t.Type == "SYSTEM VERSIONED"
}

// Column looks a column up by name, ignoring case.
func (t *Table) Column(name string) *Column {
	if t.byName == nil {
		t.byName = make(map[string]*Column, len(t.Columns))
		for _, c := range t.Columns {
			t.byName[strings.ToLower(c.Name)] = c
		}
	}
	return t.byName[strings.ToLower(name)]
}

// SinglePK returns the primary key column when the key has exactly one column.
func (t *Table) SinglePK() *Column {
	if len(t.PrimaryKey) != 1 {
		return nil
	}
	return t.Column(t.PrimaryKey[0])
}

// HasIndexOn reports whether some index starts with the given column.
func (t *Table) HasIndexOn(column string) bool {
	return t.KeyIndex(column).Found
}

// IndexUse says how a column can be looked up through the table's indexes.
type IndexUse struct {
	Found  bool // some index starts with the column
	Full   bool // one of them indexes the whole column, not a prefix of it
	Unique bool // a unique index covers exactly this column, in full
}

// KeyIndex describes the indexes that start with a column.
func (t *Table) KeyIndex(column string) IndexUse {
	var u IndexUse
	for _, ix := range t.Indexes {
		if len(ix.Columns) == 0 || !strings.EqualFold(ix.Columns[0], column) {
			continue
		}
		if ix.Type == "FULLTEXT" || ix.Type == "SPATIAL" {
			continue // no help for = or LIKE 'prefix%'
		}
		u.Found = true
		full := len(ix.SubParts) == 0 || ix.SubParts[0] == 0
		if full {
			u.Full = true
			if ix.Unique && len(ix.Columns) == 1 {
				u.Unique = true
			}
		}
	}
	return u
}

// Column is one column of a table.
type Column struct {
	Name       string
	Position   int
	DataType   string // lower case, e.g. varchar, bigint, longtext
	ColumnType string // full type, e.g. "bigint(20) unsigned"
	Nullable   bool
	// MaxLength is how many characters a string column holds, or bytes for a
	// binary one (CHARACTER_MAXIMUM_LENGTH). OctetLength is how many bytes
	// it holds (CHARACTER_OCTET_LENGTH). Both are 0 for numbers, dates and
	// other types that aren't strings; ENUM and SET columns have them.
	MaxLength   int64
	OctetLength int64
	// Charset and Collation are a string column's character set and
	// collation, such as utf8mb4 and utf8mb4_unicode_520_ci, ENUM and SET
	// columns included. They are empty for other types, binary strings
	// included.
	Charset   string
	Collation string
	Key       string // PRI, UNI, MUL
	Extra     string // auto_increment, VIRTUAL GENERATED, ...
	Comment   string
}

// AutoIncrement reports whether the column is filled by the server.
func (c *Column) AutoIncrement() bool {
	return strings.Contains(strings.ToLower(c.Extra), "auto_increment")
}

// Index is one index of a table.
type Index struct {
	Name    string
	Unique  bool
	Type    string // BTREE, HASH, FULLTEXT or SPATIAL (information_schema INDEX_TYPE)
	Columns []string
	// SubParts holds, per column, the length of an indexed prefix, or 0
	// when the whole column is indexed (information_schema SUB_PART).
	SubParts []int
}

// ForeignKey is one declared foreign key.
type ForeignKey struct {
	Name       string
	Columns    []string
	RefSchema  string
	RefTable   string
	RefColumns []string
}

// ServerInfo describes the database server that was scanned.
type ServerInfo struct {
	Flavor  string `json:"flavor"`
	Version string `json:"version"`
	Address string `json:"address"`
	User    string `json:"user"`
}

// Platform is an application the scanner recognised, such as WordPress.
type Platform struct {
	Name    string   `json:"name"`
	Label   string   `json:"label"`
	Version string   `json:"version,omitempty"`
	Prefix  string   `json:"table_prefix,omitempty"`
	Details []string `json:"details,omitempty"`
}

// TableSummary is what the report says about one table.
type TableSummary struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	RowsEstimate int64    `json:"rows_estimate"`
	RowsSampled  int      `json:"rows_sampled"`
	Findings     int      `json:"findings"`
	Highest      Severity `json:"highest_severity"`
	KeyColumn    string   `json:"key_column,omitempty"`
	ValueColumn  string   `json:"value_column,omitempty"`
	Keys         int      `json:"keys,omitempty"` // distinct keys read in a key/value table
	// HiddenKeys counts the keys with confident findings that reports show
	// as "(key hidden)": their names may hold data, so no rule names them.
	HiddenKeys   int    `json:"hidden_keys,omitempty"`
	Action       string `json:"suggested_action,omitempty"`
	ActionReason string `json:"action_reason,omitempty"`
	// PossibleAction is weaker than Action: a guess, such as emptying a
	// table that looks like a cache, which the user should confirm. Tools
	// that act on suggested_action never see it.
	PossibleAction       string `json:"possible_action,omitempty"`
	PossibleActionReason string `json:"possible_action_reason,omitempty"`
	Error                string `json:"error,omitempty"`
	// ReadFailed says a statement reading this key/value table's keys failed, or
	// wasn't sent for lack of an index, so some keys may have gone unjudged. The
	// warnings say which.
	ReadFailed bool `json:"read_failed,omitempty"`
}

// ScanOptions records the settings a scan ran with.
type ScanOptions struct {
	SampleRows     int     `json:"sample_rows"`
	MetaSampleRows int     `json:"meta_sample_rows"`
	KeySampleRows  int     `json:"key_sample_rows"`
	Samples        bool    `json:"samples"`
	Preset         string  `json:"preset"`
	TimeoutSeconds float64 `json:"statement_timeout_seconds"`
}

// Summary holds the headline numbers of a scan.
type Summary struct {
	Tables             int            `json:"tables"`
	TablesSampled      int            `json:"tables_sampled"`
	Views              int            `json:"views"`
	RowsSampled        int64          `json:"rows_sampled"`
	TablesWithFindings int            `json:"tables_with_findings"`
	Findings           int            `json:"findings"`
	BySeverity         map[string]int `json:"by_severity"`
	ByCategory         map[string]int `json:"by_category"`
	Highest            Severity       `json:"highest_severity"`
	SideEffects        int            `json:"side_effects"`
	Relationships      int            `json:"relationships"`
	InferredConfirmed  int            `json:"inferred_relationships_confirmed"`
	DurationMillis     int64          `json:"duration_ms"`
}

// Result is the full outcome of a scan.
type Result struct {
	Tool          string         `json:"tool"`
	Version       string         `json:"version"`
	Edition       string         `json:"edition,omitempty"` // "Pro" in a Pro build; empty, and left out, in the free build
	GeneratedAt   time.Time      `json:"generated_at"`
	Server        ServerInfo     `json:"server"`
	Database      string         `json:"database"`
	Platforms     []Platform     `json:"platforms"`
	Options       ScanOptions    `json:"options"`
	Summary       Summary        `json:"summary"`
	Tables        []TableSummary `json:"tables"`
	Findings      []Finding      `json:"findings"`
	SideEffects   []SideEffect   `json:"side_effects"`
	Relationships []Relationship `json:"relationships"`
	Warnings      []string       `json:"warnings"`
	// Unfinished lists what the scan couldn't read, for a gate to judge by what
	// it could hide. It holds no names: Warnings has them.
	Unfinished []Unfinished `json:"unfinished,omitempty"`
	// Dump is set when the scan read a dump file, not a database.
	Dump *DumpInfo `json:"dump,omitempty"`
}

// The kinds of read a scan can leave unfinished.
const (
	UnfinishedTable = "table"
	UnfinishedRead  = "platform read"
)

// OtherShops is what a scan leaves out when a database holds several Magento
// shops, since the checks made for Magento cover one. scan's --fail-except
// accepts these words.
const OtherShops = "other Magento shops"

// Unfinished is one table or platform read that a scan couldn't finish.
type Unfinished struct {
	What string `json:"what"` // UnfinishedTable, UnfinishedRead, RestOfDatabase or OtherShops
	// CouldHide is the highest severity of what the read could have found. A
	// table can hold anything, so it is critical for one.
	CouldHide Severity `json:"could_hide"`
	Why       string   `json:"why"` // from a closed list, such as "timed out"
}

// Why something was left unread, where no statement failed.
const (
	NoIndex = "no index"      // it would have read a whole big table
	NoRight = "no right"      // the login's
	TooMany = "too many rows" // more than one read takes
	OneShop = "only one is checked"
)

// PartOfDatabase says why a scan may not have seen all of the database, or
// nothing when it did, and whether the login was denied it.
func PartOfDatabase(unfinished []Unfinished) (why string, denied bool) {
	i := slices.IndexFunc(unfinished, func(u Unfinished) bool { return u.What == RestOfDatabase })
	switch {
	case i < 0:
		return "", false
	case unfinished[i].Why == NoRight:
		return "the login isn't allowed to read the whole database", true
	}
	return "couldn't ask whether the login is allowed to read the whole database (" + unfinished[i].Why + ")", false
}

// DumpInfo describes the dump file a scan read. It holds counts, kinds and
// reasons from closed lists, line numbers and names the reader parsed as
// names; nothing else comes from the file.
type DumpInfo struct {
	File        string         `json:"file"` // the file's base name
	Compression string         `json:"compression"`
	Bytes       int64          `json:"bytes"` // bytes of SQL read
	Producer    string         `json:"producer,omitempty"`
	Statements  int            `json:"statements"`
	ByKind      map[string]int `json:"statements_by_kind"`
	Rows        int64          `json:"rows"`
	// Defaults counts the values of rows the server fills that were read as
	// NULL: a DEFAULT keyword for a column with no literal default, and a
	// column left out or given DEFAULT whose default is an expression, or
	// which is generated.
	Defaults int64 `json:"defaults_without_literal"`
	Unread   int   `json:"unread"` // every unread statement; UnreadList holds the first 100
	// UnreadList is the first 100 unread statements.
	UnreadList []DumpUnread `json:"unread_list,omitempty"`
	// Databases lists the databases with a parsed table, when there are
	// several.
	Databases []string `json:"databases,omitempty"`
	// Judged says which rows were judged, as the report's closing line does;
	// SampleRows is its limit in numbers.
	Judged     string `json:"judged"`
	SampleRows int    `json:"sample_rows"`
	// NotChecked names what a scan of a dump doesn't check, from a fixed
	// list: side_effects, the live settings and queues a server holds.
	NotChecked []string `json:"not_checked,omitempty"`
	// Bodies counts the stored programs and views the file creates, whose
	// bodies aren't judged.
	Bodies DumpBodies `json:"bodies_not_judged"`
	// Users counts the statements that can set a password, whose clauses
	// aren't judged: CREATE and ALTER USER, GRANT ... IDENTIFIED BY and SET
	// PASSWORD.
	Users int `json:"user_statements"`
	// CutShort says that the dump looks cut short: an inference from how the
	// file ends, never a certainty.
	CutShort bool `json:"cut_short,omitempty"`
}

// DumpBodies counts the bodies of a dump file that aren't judged, each view
// once.
type DumpBodies struct {
	Triggers int `json:"triggers"`
	Routines int `json:"routines"` // procedures and functions
	Events   int `json:"events"`
	Views    int `json:"views"`
}

// DumpBodiesOf counts the bodies from a read's statements by kind and its
// views.
func DumpBodiesOf(byKind map[string]int, views int) DumpBodies {
	return DumpBodies{
		Triggers: byKind["CREATE TRIGGER"],
		Routines: byKind["CREATE PROCEDURE"] + byKind["CREATE FUNCTION"],
		Events:   byKind["CREATE EVENT"],
		Views:    views,
	}
}

// DumpUnread is one statement of a dump file that was not read. Database and
// Table are set only when the table has a parsed structure or fully read rows.
type DumpUnread struct {
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
	Reason   string `json:"reason"`
	Database string `json:"database,omitempty"`
	Table    string `json:"table,omitempty"`
	// ToEnd marks the entry that stands for the rest of the file, from Line.
	ToEnd bool `json:"to_end,omitempty"`
}
