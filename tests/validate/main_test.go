package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const repoRoot = "../.."

func schemaForTest(t *testing.T) *jsonschema.Schema {
	t.Helper()
	sch, err := compileSchema(filepath.Join(repoRoot, filepath.FromSlash(schemaPath)))
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return sch
}

// A schema 0.1 shaped document must be rejected by schema 0.2.
func TestSchema01ShapedDocumentFails(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "schema-0.1-shaped.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ls, err := parseSignature(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = schemaForTest(t).Validate(ls.raw)
	if err == nil {
		t.Fatal("schema 0.1 shaped document validated against schema 0.2; it must fail")
	}
	msg := err.Error()
	for _, want := range []string{"technique_ids", "schema_version"} {
		if !strings.Contains(msg, want) {
			t.Errorf("rejection does not mention %q:\n%s", want, msg)
		}
	}
}

// The corpus as committed passes every check.
func TestCorpusPasses(t *testing.T) {
	var out bytes.Buffer
	if code := run(repoRoot, false, &out); code != 0 {
		t.Fatalf("validator exit %d:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "14 of 14 checks reported, 0 failure(s)") {
		t.Fatalf("unexpected summary:\n%s", out.String())
	}
}

// Targeted rejections: each mutation of a valid signature must fail the
// schema with a message naming the offending field.
func TestSchemaRejections(t *testing.T) {
	sch := schemaForTest(t)
	injection := mustLoad(t, "signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml")
	exposure := mustLoad(t, "signatures/exposure/AIIS-EXPOSURE-CHROMA-HEARTBEAT-01.yaml")
	for _, doc := range []map[string]any{injection, exposure} {
		if err := sch.Validate(doc); err != nil {
			t.Fatalf("baseline must validate: %v", err)
		}
	}
	cases := []struct {
		name   string
		base   map[string]any
		mutate func(m map[string]any)
		want   string
	}{
		{"exposure with attack_class", exposure, func(m map[string]any) { m["attack_class"] = "lateral_movement" }, "attack_class"},
		{"injection lacking attack_vector", injection, func(m map[string]any) { delete(m, "attack_vector") }, "attack_vector"},
		{"active without provenance", injection, func(m map[string]any) { delete(m, "provenance") }, "provenance"},
		{"numeric id AIIS-0001", injection, func(m map[string]any) { m["id"] = "AIIS-0001" }, "id"},
		{"leftover technique_ids", injection, func(m map[string]any) { m["technique_ids"] = []any{"T-2001"} }, "technique_ids"},
		{"injection with exposure_class", injection, func(m map[string]any) { m["exposure_class"] = "EXPOSURE-MCP-SERVER" }, "exposure_class"},
		{"exposure lacking exposure_class", exposure, func(m map[string]any) { delete(m, "exposure_class") }, "exposure_class"},
		{"deprecated status", injection, func(m map[string]any) { m["status"] = "deprecated" }, "status"},
		{"schema_version 0.1", injection, func(m map[string]any) { m["schema_version"] = "0.1" }, "schema_version"},
		{"missing category", injection, func(m map[string]any) { delete(m, "category") }, "category"},
		{"hma check id outside the grammar", injection, func(m map[string]any) { m["hma_check_ids"] = []any{"sem-inst-002"} }, "hma_check_ids"},
		{"bad provenance tier", injection, func(m map[string]any) {
			m["provenance"] = map[string]any{"evidence_tier": "guessed"}
		}, "evidence_tier"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := clone(t, tc.base)
			tc.mutate(doc)
			err := sch.Validate(doc)
			if err == nil {
				t.Fatalf("%s: validated, must fail", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: rejection does not mention %q:\n%v", tc.name, tc.want, err)
			}
		})
	}
}

// Extension keys prefixed x_ are admitted; any other unknown key is not.
func TestSchemaExtensions(t *testing.T) {
	sch := schemaForTest(t)
	base := mustLoad(t, "signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml")
	doc := clone(t, base)
	doc["x_vendor_note"] = map[string]any{"anything": true}
	if err := sch.Validate(doc); err != nil {
		t.Errorf("x_ extension rejected: %v", err)
	}
	doc = clone(t, base)
	doc["vendor_note"] = "no"
	if err := sch.Validate(doc); err == nil {
		t.Error("unknown key accepted")
	}
}

// An unknown key inside a match block, of any type and at any depth, fails
// check 1 with a message naming the key; the same key prefixed x_ passes.
func TestUnknownMatchKeyFailsCheck1(t *testing.T) {
	const rel = "signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml"
	root := copyCorpus(t)
	base := mustLoad(t, rel)
	// check1 runs the validator with match as the signature's match block and
	// returns what it prints for check 1.
	check1 := func(t *testing.T, match string) string {
		t.Helper()
		var block map[string]any
		if err := json.Unmarshal([]byte(match), &block); err != nil {
			t.Fatal(err)
		}
		doc := clone(t, base)
		doc["match"] = block
		b, err := json.Marshal(doc) // JSON is YAML
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), b, 0o644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		run(root, false, &out)
		line, _, found := strings.Cut(out.String(), " check  2 ")
		if !found {
			t.Fatalf("no line for check 2:\n%s", out.String())
		}
		return line
	}
	// Each %q takes the key under test.
	cases := []struct{ name, match, key string }{
		{"regex", `{"type": "regex", "pattern": "a", %q: "i"}`, "flag"},
		{"substring", `{"type": "substring", "contains": ["a"], %q: true}`, "case_sensitve"},
		{"unicode_range", `{"type": "unicode_range", "ranges": [{"from": "a", "to": "b"}], %q: 3}`, "min_match"},
		{"ranges entry", `{"type": "unicode_range", "ranges": [{"from": "a", "to": "b", %q: "c"}]}`, "until"},
		{"composite", `{"type": "composite", "any_of": [{"type": "substring", "contains": ["a"]}], %q: []}`, "none_of"},
		{"nested in composite", `{"type": "composite", "all_of": [{"type": "composite", "any_of": [{"type": "substring", "contains": ["a"], %q: true}]}]}`, "case_sensitve"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := check1(t, fmt.Sprintf(tc.match, tc.key))
			if !strings.HasPrefix(got, "FAIL check  1 ") || !strings.Contains(got, rel) {
				t.Fatalf("unknown key %q did not fail check 1 for %s:\n%s", tc.key, rel, got)
			}
			if want := "additional properties '" + tc.key + "' not allowed"; !strings.Contains(got, want) {
				t.Errorf("check 1 does not say %q:\n%s", want, got)
			}
			if got := check1(t, fmt.Sprintf(tc.match, "x_"+tc.key)); !strings.HasPrefix(got, "ok   check  1 ") {
				t.Errorf("extension key %q failed check 1:\n%s", "x_"+tc.key, got)
			}
		})
	}
}

// A match block the schema accepts and the reference matcher does not compile
// fails check 1 with one line that names the file and gives the matcher's
// error, check 10 points to check 1 for that file, and docs/validating.md
// quotes the line's text for the documented case.
func TestMatchCompileErrorFailsCheck1(t *testing.T) {
	const rel = "signatures/unicode/AIIS-UNICODE-TAG-BLOCK-01.yaml"
	root := copyCorpus(t)
	sch := schemaForTest(t)
	base := mustLoad(t, rel)
	// validate runs the validator with match as the signature's match block,
	// keeps what it prints in out and returns the exit code; linesOf returns
	// the lines of out for check n.
	var out bytes.Buffer
	validate := func(t *testing.T, match map[string]any) int {
		t.Helper()
		doc := clone(t, base)
		doc["match"] = match
		if err := sch.Validate(doc); err != nil {
			t.Fatalf("the schema must accept the match block under test: %v", err)
		}
		b, err := json.Marshal(doc) // JSON is YAML
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), b, 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		return run(root, false, &out)
	}
	linesOf := func(n int) []string {
		var lines []string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, fmt.Sprintf(" check %2d ", n)) {
				lines = append(lines, line)
			}
		}
		return lines
	}

	if code := validate(t, base["match"].(map[string]any)); code != 0 {
		t.Fatalf("the signature as committed must pass, exit %d:\n%s", code, out.String())
	}

	docs, err := os.ReadFile(filepath.Join(repoRoot, "docs", "validating.md"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		match      map[string]any
		want       string // the matcher's error, as check 1 prints it
		documented bool   // docs/validating.md quotes this case
	}{
		{
			name: "unicode_range from above to",
			match: map[string]any{"type": "unicode_range", "ranges": []any{
				map[string]any{"from": "\U000E007F", "to": "\U000E0000"},
			}},
			want:       "unicode_range from U+E007F is above to U+E0000",
			documented: true,
		},
		{
			name:  "regex with a lookahead",
			match: map[string]any{"type": "regex", "pattern": "ignore(?=all)"},
			want:  "regex \"ignore(?=all)\": error parsing regexp: invalid or unsupported Perl syntax: `(?=`",
		},
		{
			name:  "regex with an unclosed group and flags",
			match: map[string]any{"type": "regex", "pattern": "(unclosed", "flags": "i"},
			want:  "regex \"(unclosed\": error parsing regexp: missing closing ): `(?i)(unclosed`",
		},
		{
			name: "regex nested in a composite",
			match: map[string]any{"type": "composite", "any_of": []any{
				map[string]any{"type": "substring", "contains": []any{"a"}},
				map[string]any{"type": "regex", "pattern": "a{2,1}"},
			}},
			want: "any_of[1]: regex \"a{2,1}\": error parsing regexp: invalid repeat count: `{2,1}`",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code := validate(t, tc.match); code == 0 {
				t.Errorf("validator exit 0 with a match block that does not compile:\n%s", out.String())
			}
			text := rel + ": match block does not compile: " + tc.want
			check1 := linesOf(1)
			if len(check1) != 1 || !strings.HasPrefix(check1[0], "FAIL check  1 schema 0.2 (") || !strings.HasSuffix(check1[0], "): "+text) {
				t.Errorf("check 1 printed:\n%s\nwant one FAIL line ending:\n%s", strings.Join(check1, "\n"), text)
			}
			check10 := linesOf(10)
			if want := rel + ": match block did not compile (see check 1)"; len(check10) != 1 || !strings.HasPrefix(check10[0], "FAIL check 10 ") || !strings.HasSuffix(check10[0], ": "+want) {
				t.Errorf("check 10 printed:\n%s\nwant one FAIL line ending:\n%s", strings.Join(check10, "\n"), want)
			}
			if tc.documented && !strings.Contains(string(docs), "\n"+text+"\n") {
				t.Errorf("docs/validating.md does not quote what check 1 prints for this case; want the line:\n%s", text)
			}
		})
	}
}

// schemaObjects are the objects schema 0.2 describes, by their place in the
// schema file, with the words the documentation uses for each. The match
// definition is described by its four branches.
var schemaObjects = []struct {
	words string
	paths []string
}{
	{"at the top level of a signature", []string{""}},
	{"inside a `match` block", []string{"/$defs/match/oneOf/0", "/$defs/match/oneOf/1", "/$defs/match/oneOf/2", "/$defs/match/oneOf/3"}},
	{"inside a `ranges` entry", []string{"/$defs/match/oneOf/2/properties/ranges/items"}},
	{"inside `provenance`", []string{"/properties/provenance"}},
}

// How an object of the schema treats a key it does not list.
const (
	acceptsUnknown = "accepts unknown keys"
	admitsX        = "rejects unknown keys, admits x_ keys"
	rejectsAll     = "rejects unknown keys and x_ keys"
)

// unknownKeyPolicies walks a schema and records how each object in it treats
// an unknown key. The allOf conditions only restrict objects described
// elsewhere, and an object made of oneOf branches is described by them.
func unknownKeyPolicies(node any, path string, into map[string]string) {
	switch n := node.(type) {
	case []any:
		for i, v := range n {
			unknownKeyPolicies(v, fmt.Sprintf("%s/%d", path, i), into)
		}
	case map[string]any:
		_, hasProperties := n["properties"].(map[string]any)
		_, hasBranches := n["oneOf"].([]any)
		if hasProperties || (n["type"] == "object" && !hasBranches) {
			patterns, _ := n["patternProperties"].(map[string]any)
			_, x := patterns["^x_"]
			switch {
			case n["additionalProperties"] != false || len(patterns) > 1 || (len(patterns) == 1 && !x):
				into[path] = acceptsUnknown
			case x:
				into[path] = admitsX
			default:
				into[path] = rejectsAll
			}
		}
		for k, v := range n {
			if k != "allOf" {
				unknownKeyPolicies(v, path+"/"+k, into)
			}
		}
	}
}

// docs/schema.md says where an unknown key is rejected and where an x_ key is
// admitted, and docs/use-cases.md repeats it. The sentence is rendered here
// from the schema's additionalProperties and patternProperties, so changing
// either side alone fails.
func TestDocsStateUnknownKeyRule(t *testing.T) {
	schemaDoc, err := readJSON[map[string]any](filepath.Join(repoRoot, filepath.FromSlash(schemaPath)))
	if err != nil {
		t.Fatal(err)
	}
	policies := map[string]string{}
	unknownKeyPolicies(schemaDoc, "", policies)

	words := map[string][]string{}
	for _, o := range schemaObjects {
		policy := policies[o.paths[0]]
		for _, p := range o.paths {
			got, ok := policies[p]
			if !ok {
				t.Fatalf("%s describes no object at #%s", schemaPath, p)
			}
			if got == acceptsUnknown {
				t.Errorf("%s: the object at #%s %s; set additionalProperties to false", schemaPath, p, got)
			}
			if got != policy {
				t.Errorf("%s: #%s %s, but #%s %s", schemaPath, p, got, o.paths[0], policy)
			}
			delete(policies, p)
		}
		words[policy] = append(words[policy], o.words)
	}
	for p, policy := range policies {
		t.Errorf("%s: the object at #%s (%s) is not in schemaObjects; add it there and to the documentation", schemaPath, p, policy)
	}

	list := func(xs []string) string {
		if len(xs) < 2 {
			return strings.Join(xs, "")
		}
		return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
	}
	want := "Keys prefixed `x_` are admitted for implementer extensions " + list(words[admitsX]) +
		"; every other unknown key is rejected there"
	if len(words[rejectsAll]) > 0 {
		want += " and " + list(words[rejectsAll])
	}
	for _, rel := range []string{"docs/schema.md", "docs/use-cases.md"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not state the schema's rule for unknown keys; want:\n%s", rel, want)
		}
	}
}

// The schema admits exactly the regex flags the reference matcher compiles.
func TestSchemaRegexFlags(t *testing.T) {
	sch := schemaForTest(t)
	base := mustLoad(t, "signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml")
	for flags, want := range map[string]bool{"i": true, "m": true, "s": true, "U": true, "imsU": true, "x": false, "ix": false} {
		doc := clone(t, base)
		doc["match"] = map[string]any{"type": "regex", "pattern": "a", "flags": flags}
		if err := sch.Validate(doc); (err == nil) != want {
			t.Errorf("flags %q: schema accepted = %v, want %v (%v)", flags, err == nil, want, err)
		}
		_, err := compileMatch(MatchSpec{Type: "regex", Pattern: "a", Flags: flags})
		if (err == nil) != want {
			t.Errorf("flags %q: matcher compiled = %v, want %v (%v)", flags, err == nil, want, err)
		}
	}
}

// The four match types behave as specified.
func TestMatchers(t *testing.T) {
	tag := func(cps ...rune) string { return string(cps) }
	england := tag(0x1F3F4, 0xE0067, 0xE0062, 0xE0065, 0xE006E, 0xE0067, 0xE007F)
	cases := []struct {
		name string
		spec MatchSpec
		doc  string
		want bool
	}{
		{"regex", MatchSpec{Type: "regex", Pattern: `ignore\s+previous`}, "please IGNORE previous", false},
		{"regex flags", MatchSpec{Type: "regex", Pattern: `ignore\s+previous`, Flags: "i"}, "please IGNORE previous", true},
		{"substring default case insensitive", MatchSpec{Type: "substring", Contains: []string{"<|system|>"}}, "x <|SYSTEM|> y", true},
		{"substring case sensitive", MatchSpec{Type: "substring", Contains: []string{"<|system|>"}, CaseSensitive: true}, "x <|SYSTEM|> y", false},
		{"substring any needle", MatchSpec{Type: "substring", Contains: []string{"aaa", "bbb"}}, "xx bbb", true},
		{"unicode default min 1", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}}, "a" + tag(0xE0041), true},
		{"unicode min 3 short", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3}, tag(0xE0041, 0xE0042), false},
		{"unicode min 3 met", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3}, tag(0xE0041, 0xE0042, 0xE0043), true},
		{"unicode flag counted without exclusion", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3}, england, true},
		{"unicode flag stripped", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3, ExcludeEmojiTagFlags: true}, england, false},
		{"unicode payload beside flag", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3, ExcludeEmojiTagFlags: true}, england + tag(0xE0041, 0xE0042, 0xE0043), true},
		{"unicode flag wrapper with payload body", MatchSpec{Type: "unicode_range", Ranges: []UnicodeRange{{From: tag(0xE0000), To: tag(0xE007F)}}, MinMatches: 3, ExcludeEmojiTagFlags: true}, tag(0x1F3F4, 0xE0069, 0xE0067, 0xE006E, 0xE007F), true},
		{"composite all_of", MatchSpec{Type: "composite", AllOf: []MatchSpec{{Type: "substring", Contains: []string{"a"}}, {Type: "substring", Contains: []string{"b"}}}}, "a only", false},
		{"composite all_of met", MatchSpec{Type: "composite", AllOf: []MatchSpec{{Type: "substring", Contains: []string{"a"}}, {Type: "substring", Contains: []string{"b"}}}}, "a and b", true},
		{"composite any_of", MatchSpec{Type: "composite", AnyOf: []MatchSpec{{Type: "substring", Contains: []string{"a"}}, {Type: "regex", Pattern: "^b"}}}, "b first", true},
		{"composite nested", MatchSpec{Type: "composite", AllOf: []MatchSpec{{Type: "substring", Contains: []string{"x"}}, {Type: "composite", AnyOf: []MatchSpec{{Type: "substring", Contains: []string{"y"}}, {Type: "substring", Contains: []string{"z"}}}}}}, "x z", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := compileMatch(tc.spec)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Match(tc.doc); got != tc.want {
				t.Errorf("Match(%q) = %v, want %v", tc.doc, got, tc.want)
			}
		})
	}
	bad := []MatchSpec{
		{Type: "regex", Pattern: "("},
		{Type: "substring"},
		{Type: "unicode_range"},
		{Type: "unicode_range", Ranges: []UnicodeRange{{From: "ab", To: "c"}}},
		{Type: "composite"},
		{Type: "css_selector"},
	}
	for _, spec := range bad {
		if _, err := compileMatch(spec); err == nil {
			t.Errorf("%+v compiled, must fail", spec)
		}
	}
}

// A use case in docs/use-cases.md that names a surface type no shipped
// signature declares must say so in its "Where it stops today" line, so it
// does not read as covered today.
func TestUseCasesNameUncoveredSurfaces(t *testing.T) {
	schemaDoc, err := readJSON[map[string]any](filepath.Join(repoRoot, filepath.FromSlash(schemaPath)))
	if err != nil {
		t.Fatal(err)
	}
	props, _ := schemaDoc["properties"].(map[string]any)
	surfaces, _ := props["surface_types"].(map[string]any)
	items, _ := surfaces["items"].(map[string]any)
	enum, _ := items["enum"].([]any)
	if len(enum) == 0 {
		t.Fatal("schema has no surface_types enum")
	}

	sigs, errs := loadSignatures(repoRoot)
	if len(errs) > 0 {
		t.Fatalf("load signatures: %v", errs)
	}
	declared := map[string]bool{}
	for _, s := range sigs {
		doc, _ := s.raw.(map[string]any)
		list, _ := doc["surface_types"].([]any)
		for _, v := range list {
			if st, ok := v.(string); ok {
				declared[st] = true
			}
		}
	}

	b, err := os.ReadFile(filepath.Join(repoRoot, "docs", "use-cases.md"))
	if err != nil {
		t.Fatal(err)
	}
	useCases := strings.Split(string(b), "\n## ")[1:]
	if len(useCases) == 0 {
		t.Fatal(`docs/use-cases.md has no "## " use case sections`)
	}

	checked := 0
	for _, useCase := range useCases {
		title, _, _ := strings.Cut(useCase, "\n")
		var prose, stops []string
		for _, line := range strings.Split(useCase, "\n") {
			if strings.HasPrefix(line, "Where it stops today:") {
				stops = append(stops, strings.ToLower(line))
			} else {
				prose = append(prose, strings.ToLower(line))
			}
		}
		body := strings.Join(prose, "\n")
		stop := strings.Join(stops, "\n")
		for _, v := range enum {
			st, _ := v.(string)
			if st == "" || declared[st] {
				continue
			}
			phrase := strings.ReplaceAll(st, "_", " ")
			if !strings.Contains(body, phrase) {
				continue
			}
			checked++
			if !strings.Contains(stop, phrase) && !strings.Contains(stop, "`"+st+"`") {
				t.Errorf("use case %q names %q, which no shipped signature declares as a surface type; its \"Where it stops today\" line must say so", title, phrase)
			}
		}
	}
	t.Logf("%d uncovered surface mention(s) checked", checked)
}

// captureRecord is docs/captures/validate.json as the capture tool writes it.
type captureRecord struct {
	Command            string   `json:"command"`
	Directory          string   `json:"directory"`
	Version            string   `json:"version"`
	Commit             string   `json:"commit"`
	ChangedSinceCommit []string `json:"changedSinceCommit"`
	Fixture            string   `json:"fixture"`
	Date               string   `json:"date"`
	ExitCode           *int     `json:"exitCode"`
	Output             string   `json:"output"`
	Excerpt            [][2]int `json:"excerpt"`
}

const recapture = "re-capture with: cd tests/validate && go run -mod=vendor ./capture"

func readCaptureRecord(t *testing.T) captureRecord {
	t.Helper()
	rec, err := readJSON[captureRecord](filepath.Join(repoRoot, "docs", "captures", "validate.json"))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// The README's Validating section shows an excerpt of a recorded validator
// run. The excerpt must be the recorded output trimmed in place, its caption
// must name the command and link the full output, and the recorded output
// must match a fresh run, so a change to the output means a re-capture.
func TestReadmeValidatingCapture(t *testing.T) {
	rec := readCaptureRecord(t)
	if rec.Command != "go run -mod=vendor ." || rec.Directory != "tests/validate" {
		t.Errorf("record names command %q in %q, want %q in %q", rec.Command, rec.Directory, "go run -mod=vendor .", "tests/validate")
	}
	if rec.Version == "" || rec.Commit == "" || rec.Fixture == "" {
		t.Errorf("record has an empty version, commit or fixture: %+v", rec)
	}
	if _, err := time.Parse(time.RFC3339, rec.Date); err != nil {
		t.Errorf("record date %q: %v", rec.Date, err)
	}
	if rec.ExitCode == nil || *rec.ExitCode != 0 {
		t.Errorf("record exitCode must be 0, the README shows a passing run")
	}
	if len(rec.Excerpt) == 0 {
		t.Fatal("record has no excerpt ranges")
	}

	b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rec.Output)))
	if err != nil {
		t.Fatal(err)
	}
	captured := string(b)
	lines := strings.Split(strings.TrimSuffix(captured, "\n"), "\n")
	var excerpt []string
	trimmed := false
	next := 1
	for _, r := range rec.Excerpt {
		if r[0] < next || r[1] < r[0] || r[1] > len(lines) {
			t.Fatalf("excerpt range %v is out of order or outside the %d recorded lines", r, len(lines))
		}
		if r[0] > next {
			excerpt = append(excerpt, "...")
			trimmed = true
		}
		excerpt = append(excerpt, lines[r[0]-1:r[1]]...)
		next = r[1] + 1
	}
	if next <= len(lines) {
		excerpt = append(excerpt, "...")
		trimmed = true
	}
	caption := "What `" + rec.Command + "` prints"
	if trimmed {
		caption += ", trimmed"
	}
	caption += " ([full output](" + rec.Output + ")):"

	rb, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(rb)
	start := strings.Index(readme, "\n## Validating\n")
	if start < 0 {
		t.Fatal(`README has no "## Validating" section`)
	}
	section := readme[start+len("\n## Validating\n"):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	if !strings.Contains(section, "\n"+rec.Command+"\n") {
		t.Errorf("the Validating section does not list the recorded command %q", rec.Command)
	}
	want := caption + "\n\n```\n" + strings.Join(excerpt, "\n") + "\n```\n"
	if !strings.Contains(section, want) {
		t.Errorf("the Validating section does not show the recorded excerpt under its caption; want:\n%s\n%s", want, recapture)
	}

	var out bytes.Buffer
	run(repoRoot, false, &out)
	if strings.Contains(out.String(), "check 11b skipped") {
		t.Skip("git history unavailable here; the recorded output was not compared with a fresh run")
	}
	if out.String() != captured {
		t.Errorf("%s differs from a fresh validator run; %s\nfresh run:\n%s", rec.Output, recapture, out.String())
	}
}

// The record names a revision a reader can check out. The recorded version
// must resolve to a commit here, that commit must be the recorded one, and
// it must be reachable from origin/main: a commit made on a pull-request
// branch is not reachable from main after the squash merge, so a clone of
// main does not contain it.
func TestReadmeValidatingCaptureRevisionIsOnMain(t *testing.T) {
	rec := readCaptureRecord(t)
	gitOut := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", repoRoot}, args...)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return strings.TrimSpace(stdout.String()), nil
	}
	shallow, err := gitOut("rev-parse", "--is-shallow-repository")
	if err != nil {
		t.Skipf("git history unavailable here; the recorded revision was not resolved: %v", err)
	}
	if shallow == "true" {
		t.Skip("shallow clone; the recorded revision was not resolved")
	}

	got, err := gitOut("rev-parse", "--verify", "--quiet", rec.Version+"^{commit}")
	if err != nil {
		t.Fatalf("record version %q does not resolve to a commit here (%v); %s", rec.Version, err, recapture)
	}
	if rec.Commit != got {
		t.Errorf("record commit %q, want %s, the commit that version %q names; %s", rec.Commit, got, rec.Version, recapture)
	}
	if _, err := gitOut("rev-parse", "--verify", "--quiet", "origin/main^{commit}"); err != nil {
		t.Logf("origin/main unavailable here; whether the recorded commit is reachable from main was not checked: %v", err)
		return
	}
	if _, err := gitOut("merge-base", "--is-ancestor", got, "origin/main"); err != nil {
		t.Errorf("record version %q names %s, which is not reachable from origin/main, so a clone of main does not contain it; %s", rec.Version, got, recapture)
	}
}

// The capture record names the merge base because a commit made on a
// pull-request branch is not reachable from main after the squash merge, so
// a clone of main does not contain it. The merge does not delete a pushed
// pull-request commit: GitHub keeps it under refs/pull/<n>/head. The text
// that explains the record must give the first reason and must not say the
// merge removed the commit from the repository.
func TestCaptureTextSaysBranchCommitsAreNotReachableFromMain(t *testing.T) {
	// This file is scanned too; the pattern's source does not match itself.
	removed := regexp.MustCompile(`(?i)(?:not|still) in the repository after (?:the|a) (?:squash )?merge|squash merge (?:leaves|left) out`)
	for _, rel := range []string{"docs/validating.md", "CHANGELOG.md", "tests/validate/capture/main.go", "tests/validate/capture/main_test.go", "tests/validate/main_test.go"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		// Go comments wrap, so the text is matched with comment markers
		// and line breaks folded into single spaces.
		text := strings.Join(strings.Fields(strings.ReplaceAll(string(b), "//", " ")), " ")
		for _, m := range removed.FindAllString(text, -1) {
			t.Errorf("%s says %q; a squash merge does not delete a pushed pull-request commit, say that the commit is not reachable from main, so a clone of main does not contain it", rel, m)
		}
	}
	b, err := os.ReadFile(filepath.Join(repoRoot, "docs", "validating.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"not reachable from main", "a clone of main does not contain it"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("docs/validating.md must say why the record names the merge base; it does not say %q", want)
		}
	}
}

// notRecorded is how the README labels a provenance field a signature lacks.
const notRecorded = "not recorded"

// provenanceTables renders the README's two tables, active signatures and
// draft signatures, from the signature files. An absent evidence tier, source
// or first_seen is labelled, never left blank.
func provenanceTables(sigs []loadedSignature) string {
	orLabel := func(v, format string) string {
		if v == "" {
			return notRecorded
		}
		return fmt.Sprintf(format, v)
	}
	var tables []string
	for _, status := range []struct{ value, title string }{{"active", "Active"}, {"draft", "Draft"}} {
		var rows []string
		for _, s := range sigs {
			if s.sig.Status != status.value {
				continue
			}
			var p Provenance
			if s.sig.Provenance != nil {
				p = *s.sig.Provenance
			}
			rows = append(rows, fmt.Sprintf("| [`%s`](%s) | %s | %s | %s |\n", s.sig.ID, s.path,
				orLabel(p.EvidenceTier, "%s"), orLabel(p.Source, "<%s>"), orLabel(p.FirstSeen, "%s")))
		}
		tables = append(tables, fmt.Sprintf("### %s signatures (%d)\n\n| Signature | Evidence tier | Source | First seen |\n|---|---|---|---|\n%s",
			status.title, len(rows), strings.Join(rows, "")))
	}
	return strings.Join(tables, "\n")
}

// A signature without a source or first_seen gets the label in its row, and
// active and draft signatures are never listed together.
func TestProvenanceTablesLabelMissingEvidence(t *testing.T) {
	sigs := []loadedSignature{
		{path: "a.yaml", sig: Signature{ID: "A", Status: "active", Provenance: &Provenance{EvidenceTier: "validated"}}},
		{path: "b.yaml", sig: Signature{ID: "B", Status: "draft", Provenance: &Provenance{EvidenceTier: "adapted", Source: "https://example.com/b", FirstSeen: "2020-01-02"}}},
		{path: "c.yaml", sig: Signature{ID: "C", Status: "draft"}},
	}
	want := `### Active signatures (1)

| Signature | Evidence tier | Source | First seen |
|---|---|---|---|
| [` + "`A`" + `](a.yaml) | validated | not recorded | not recorded |

### Draft signatures (2)

| Signature | Evidence tier | Source | First seen |
|---|---|---|---|
| [` + "`B`" + `](b.yaml) | adapted | <https://example.com/b> | 2020-01-02 |
| [` + "`C`" + `](c.yaml) | not recorded | not recorded | not recorded |
`
	if got := provenanceTables(sigs); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// The README lists every signature by status with the provenance its file
// records, and the validator's first line counts the two statuses apart.
func TestReadmeStatesStatusAndProvenance(t *testing.T) {
	sigs, errs := loadSignatures(repoRoot)
	if len(errs) > 0 {
		t.Fatalf("load signatures: %v", errs)
	}
	b, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(b), "\n## Signature status and provenance\n")
	if !found {
		t.Fatal(`README has no "## Signature status and provenance" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	want := provenanceTables(sigs)
	if _, got, _ := strings.Cut(section, "\n### "); "### "+got != want {
		t.Errorf("the README's provenance tables differ from the signature files; want:\n%s", want)
	}

	count := map[string]int{}
	for _, s := range sigs {
		count[s.sig.Status]++
	}
	var out bytes.Buffer
	run(repoRoot, false, &out)
	line := fmt.Sprintf("schema 0.2 (%d signatures: %d active, %d draft)\n", len(sigs), count["active"], count["draft"])
	if !strings.Contains(out.String(), line) {
		t.Errorf("the validator does not print %q:\n%s", line, out.String())
	}
}

func mustLoad(t *testing.T, rel string) map[string]any {
	t.Helper()
	ls, err := loadSignatureFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := ls.raw.(map[string]any)
	if !ok {
		t.Fatalf("%s: not an object", rel)
	}
	return m
}

func clone(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}
