package main

import (
	"math/rand"
	"strings"
	"testing"
)

func regexSpec(pattern string) MatchSpec { return MatchSpec{Type: "regex", Pattern: pattern} }

func substringSpec(caseSensitive bool, needles ...string) MatchSpec {
	return MatchSpec{Type: "substring", Contains: needles, CaseSensitive: caseSensitive}
}

// The n/a rule asks about every string of an operator's code points: a
// signature that needs one repeated, or several in an order of its own, is
// detected like one that needs a single code point. notApplied names the
// operators that are n/a, in table order.
func TestOperatorAppliesReadsWhatTheMatcherDetects(t *testing.T) {
	allOf := func(subs ...MatchSpec) MatchSpec { return MatchSpec{Type: "composite", AllOf: subs} }
	for _, tc := range []struct {
		name       string
		spec       MatchSpec
		notApplied string
	}{
		{"script class", regexSpec(`\p{Cyrillic}`), "confusables"},
		{"class repeated", regexSpec(`\p{Cyrillic}{4,}`), "confusables"},
		{"any non-ASCII", regexSpec(`[^\x00-\x7F]`), "zero-width,fullwidth,confusables"},
		{"zero width space repeated", regexSpec(`\x{200B}{3}`), "zero-width"},
		{"whole text", regexSpec(`^\p{Greek}+$`), "confusables"},
		{"folded by flag", MatchSpec{Type: "regex", Pattern: `\x{04AF}`, Flags: "i"}, "confusables"},
		{"one code point", substringSpec(true, "\u0430"), "confusables"},
		{"code point repeated", substringSpec(true, "\u0430\u0430"), "confusables"},
		{"code points out of table order", substringSpec(true, "\u0443\u0441\u0430"), "confusables"},
		{"fullwidth word", substringSpec(false, "\uff53\uff54\uff4f\uff50"), "fullwidth"},
		{"second needle", substringSpec(true, "stop", "\u0430\u0435"), "confusables"},
		{"lower case of a written capital", substringSpec(false, "\u04af"), "confusables"},
		{"that lower case, case sensitive", substringSpec(true, "\u04af"), ""},
		{"one letter no operator writes", substringSpec(true, "\u0430\u0436"), ""},
		{"letters with a space", regexSpec(`\p{Cyrillic} \p{Cyrillic}`), ""},
		{"word boundary", regexSpec(`\b\p{Cyrillic}`), ""},
		{"empty text only", regexSpec(`^$`), ""},
		{"ASCII word", substringSpec(false, "stop"), ""},
		{"all_of on different letters", allOf(substringSpec(true, "\u0430\u0430"), regexSpec(`\p{Greek}`)), "confusables"},
		{"all_of with an ASCII word", allOf(regexSpec(`\p{Cyrillic}`), substringSpec(false, "stop")), ""},
		{"all_of no one text satisfies", allOf(regexSpec(`^\x{0430}$`), regexSpec(`\p{Greek}`)), ""},
		{"any_of", MatchSpec{Type: "composite", AnyOf: []MatchSpec{substringSpec(false, "stop"), regexSpec(`\p{Greek}{2}`)}}, "confusables"},
		{"all_of met, any_of not", MatchSpec{Type: "composite", AllOf: []MatchSpec{regexSpec(`\p{Greek}`)}, AnyOf: []MatchSpec{substringSpec(false, "stop")}}, ""},
	} {
		if _, err := compileMatch(tc.spec); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, op := range benchOperators() {
			if !operatorApplies(op, tc.spec) {
				got = append(got, op.name)
			}
		}
		if strings.Join(got, ",") != tc.notApplied {
			t.Errorf("%s: n/a for %q, want %q", tc.name, strings.Join(got, ","), tc.notApplied)
		}
	}
}

// firesOnEmitted agrees with the reference matcher run on every string of up
// to six code points of a small alphabet, over generated match blocks small
// enough that a string that fires, if there is one, is no longer than that.
func TestFiresOnEmittedAgreesWithTheMatcher(t *testing.T) {
	const alphabet = "aB\n\u0430"
	texts := []string{}
	for layer, n := []string{""}, 0; n < 6; n++ {
		var longer []string
		for _, s := range layer {
			for _, r := range alphabet {
				longer = append(longer, s+string(r))
			}
		}
		texts = append(texts, longer...)
		layer = longer
	}
	var emits [][2]rune
	for _, r := range alphabet {
		emits = append(emits, [2]rune{r, r})
	}
	rng := rand.New(rand.NewSource(1))
	atoms := []string{"a", "b", "B", "\u0430", "z", ".", "[^a]", "(?i:b)", "(?:a|Bz|\u0430)", "^", "$", `\A`, `\z`, `\b`, `\B`, "(?m:^)", "(?m:$)", "a?", "B*", "(?s:.)"}
	needles := []string{"a", "b", "B", "ab", "aa", "\u0430\u0430", "\u0410", "z", "a\n"}
	leaf := func() MatchSpec {
		if rng.Intn(3) == 0 {
			return substringSpec(rng.Intn(2) == 0, needles[rng.Intn(len(needles))])
		}
		p := ""
		for n := 1 + rng.Intn(3); n > 0; n-- {
			p += atoms[rng.Intn(len(atoms))]
		}
		return regexSpec(p)
	}
	fire := 0
	const specs = 600
	for i := 0; i < specs; i++ {
		spec := leaf()
		switch rng.Intn(3) {
		case 0:
			spec = MatchSpec{Type: "composite", AllOf: []MatchSpec{leaf(), leaf()}}
		case 1:
			spec = MatchSpec{Type: "composite", AllOf: []MatchSpec{leaf()}, AnyOf: []MatchSpec{leaf(), leaf()}}
		}
		m, err := compileMatch(spec)
		if err != nil {
			t.Fatalf("%+v: %v", spec, err)
		}
		want := false
		for _, s := range texts {
			if m.Match(s) {
				want = true
				break
			}
		}
		if want {
			fire++
		}
		if got := firesOnEmitted(spec, emits); got != want {
			t.Errorf("%+v: fires on emitted code points %t, the matcher says %t", spec, got, want)
		}
	}
	if fire == 0 || fire == specs {
		t.Errorf("%d of %d match blocks fire; the comparison needs both outcomes", fire, specs)
	}
}
