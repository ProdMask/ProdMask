package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ProdMask/ProdMask/internal/testdb"
	"github.com/ProdMask/ProdMask/pkg/config"
	"github.com/ProdMask/ProdMask/pkg/dbconn"
	"github.com/ProdMask/ProdMask/pkg/detect"
	"github.com/ProdMask/ProdMask/pkg/fixture"
	"github.com/ProdMask/ProdMask/pkg/leak"
	"github.com/ProdMask/ProdMask/pkg/report"
	"github.com/ProdMask/ProdMask/pkg/scan"
)

// TestHiddenCanaryEverywhere builds the WordPress fixture, whose staff
// directory option keys a map by made-up logins, and finds no login in any
// output: the scan's findings, reports, starter config and warnings,
// leak-check hash's file and warnings, and the mcp's describe_table and
// query replies. The canary's record is cut by the scan's read after its
// phone, and an SMTP password, the option's strongest finding, sits outside
// the hidden level.
func TestHiddenCanaryEverywhere(t *testing.T) {
	const canary = "hidcanary5v"
	logins := []string{canary, "kzeller", "mvarga", "tlindqvist"}
	password := "Fx" + "smtp-" + "7Kq2" + "wP9z"
	phones := []string{"+30 210 555 0143", "+30 210 555 0187"}

	cfg, err := mysql.ParseDSN(testdb.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName, cfg.MultiStatements = "", true
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	builder := sql.OpenDB(connector)
	defer builder.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	const database = "prodmask_fixture_hidden"
	if err := fixture.Build(ctx, builder, "wordpress", database, fixture.Options{Canary: canary}); err != nil {
		t.Fatalf("build: %v", err)
	}
	defer builder.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+database)
	dbCfg := cfg.Clone()
	dbCfg.MultiStatements, dbCfg.DBName = false, database
	sess, err := dbconn.Open(ctx, dbCfg, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	res, err := scan.Run(ctx, sess, scan.Options{SampleRows: scan.DefaultSampleRows, MetaSampleRows: scan.DefaultMetaSampleRows,
		Samples: true, Preset: "auto", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// The option's findings: the password, and a shown path for the keys'
	// emails and one for their phones, mvarga's and the canary's, which
	// the scan read before the cut.
	reasons := map[string]string{}
	for _, f := range res.Findings {
		if f.Table == "wp_options" && f.MetaKey == fixture.StaffDirectoryOption {
			reasons[f.Path] = f.Reasons[len(f.Reasons)-1]
		}
	}
	hidden := "staff." + detect.HiddenKey
	want := map[string]string{
		hidden + ".email": "found under 3 keys that read as records about people",
		hidden + ".phone": "found under 2 keys that read as records about people",
	}
	if _, ok := reasons["smtp.password"]; !ok || len(reasons) != len(want)+1 {
		t.Errorf("the option's findings: %v", reasons)
	}
	for path, reason := range want {
		if got := reasons[path]; got != reason {
			t.Errorf("%s's last reason: %q, want %q", path, got, reason)
		}
	}

	var text, md, js, yml bytes.Buffer
	if err := report.Text(&text, res, report.TextOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if err := report.Markdown(&md, res); err != nil {
		t.Fatal(err)
	}
	if err := report.JSON(&js, res); err != nil {
		t.Fatal(err)
	}
	if err := config.Write(&yml, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js.String(), hidden+".phone") {
		t.Errorf("the JSON report lacks %s.phone", hidden)
	}
	if strings.Contains(yml.String(), detect.HiddenKey) {
		t.Errorf("the starter config holds a shown path, which no rule can match")
	}

	key, err := leak.ParseKey([]byte(hex.EncodeToString(bytes.Repeat([]byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe}, 4))))
	if err != nil {
		t.Fatal(err)
	}
	file, warnings, err := leak.Hash(ctx, sess, key, leak.HashOptions{Preset: "auto", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var hashed bytes.Buffer
	if err := file.Write(&hashed); err != nil {
		t.Fatal(err)
	}

	c := startClient(t, Options{Config: dbCfg, AllowWrite: true, MaxRows: 1000})
	desc, isErr := c.tool("describe_table", map[string]any{"table": "wp_options"})
	if isErr {
		t.Fatalf("describe_table: %s", desc)
	}
	reply, isErr := c.tool("query", map[string]any{"sql": "SELECT * FROM wp_options WHERE option_name = '" + fixture.StaffDirectoryOption + "'"})
	if isErr {
		t.Fatalf("query: %s", reply)
	}
	// The reply's value is cut inside the canary's CSS, past the map's four
	// keys, each a token of its own.
	if !strings.Contains(reply, `s:5:\"staff\";a:4:{`) {
		t.Fatalf("the reply doesn't reach the map: %s", reply)
	}
	tokens := slices.Compact(slices.Sorted(slices.Values(regexp.MustCompile(`\[data_key [0-9a-f]{12}\]`).FindAllString(reply, -1))))
	if len(tokens) != len(logins) {
		t.Errorf("the reply holds %d key tokens, want %d: %s", len(tokens), len(logins), reply)
	}
	for _, phone := range phones {
		if strings.Contains(reply, phone) {
			t.Errorf("the query reply holds the phone %s", phone)
		}
	}

	outputs := map[string]string{
		"scan's findings":          fmt.Sprintf("%+v", res.Findings),
		"scan's warnings":          strings.Join(res.Warnings, "\n"),
		"text report":              text.String(),
		"Markdown report":          md.String(),
		"JSON report":              js.String(),
		"starter config":           yml.String(),
		"leak-check hash file":     hashed.String(),
		"leak-check hash warnings": strings.Join(warnings, "\n"),
		"describe_table reply":     desc,
		"query reply":              reply,
	}
	for name, out := range outputs {
		for _, login := range logins {
			if strings.Contains(out, login) {
				t.Errorf("the %s names the login %s", name, login)
			}
		}
		if strings.Contains(out, password) {
			t.Errorf("the %s holds the SMTP password", name)
		}
	}
}
