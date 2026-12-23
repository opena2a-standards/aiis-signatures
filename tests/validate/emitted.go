package main

// Whether a signature's match block fires on a string made only of the code
// points an operator writes. mutate.go does not apply such an operator to the
// signature: its mutants carry the very feature the signature detects.
//
// The question is about every such string, whatever its length, order and
// repetitions, so no list of sample strings answers it. It is decided on the
// compiled patterns instead: a regex, and a substring list written as one, is
// a finite automaton, and a search over its states with the emitted code
// points as the alphabet finds a string that fires or shows there is none.

import (
	"fmt"
	"regexp/syntax"
	"strings"
	"unicode"
)

// firesOnEmitted reports whether some non-empty string of code points of
// emits, and of no other, makes a matcher of spec fire. No unicode_range of
// spec may overlap emits: operatorApplies settles that case first, and here
// a unicode_range never fires.
func firesOnEmitted(spec MatchSpec, emits [][2]rune) bool {
	var alphabet []rune
	for _, e := range emits {
		for r := e[0]; r <= e[1]; r++ {
			alphabet = append(alphabet, r)
		}
	}
	for _, progs := range emittedAlternatives(spec, alphabet) {
		if commonString(progs, alphabet) {
			return true
		}
	}
	return false
}

// emittedAlternatives rewrites spec as a list of alternatives. Spec fires on
// a string over alphabet when every pattern of one alternative matches it. A
// pattern that matches no such string on its own drops its alternatives.
func emittedAlternatives(spec MatchSpec, alphabet []rune) [][]*syntax.Prog {
	var pattern string
	switch spec.Type {
	case "regex":
		pattern = spec.Pattern
		if spec.Flags != "" {
			pattern = "(?" + spec.Flags + ")" + pattern
		}
	case "substring":
		pattern = substringPattern(spec, alphabet)
	case "composite":
		alts := [][]*syntax.Prog{nil}
		for _, sub := range spec.AllOf {
			alts = joinAlternatives(alts, emittedAlternatives(sub, alphabet))
		}
		if len(spec.AnyOf) > 0 {
			var anyOf [][]*syntax.Prog
			for _, sub := range spec.AnyOf {
				anyOf = append(anyOf, emittedAlternatives(sub, alphabet)...)
			}
			alts = joinAlternatives(alts, anyOf)
		}
		return alts
	default:
		return nil
	}
	// The flags and the steps are those of regexp.Compile, which the matcher
	// of a signature that loaded has already passed.
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil
	}
	alt := []*syntax.Prog{prog}
	if !commonString(alt, alphabet) {
		return nil
	}
	return [][]*syntax.Prog{alt}
}

// joinAlternatives pairs every alternative of a with every one of b.
func joinAlternatives(a, b [][]*syntax.Prog) [][]*syntax.Prog {
	var out [][]*syntax.Prog
	for _, x := range a {
		for _, y := range b {
			out = append(out, append(append([]*syntax.Prog{}, x...), y...))
		}
	}
	return out
}

// substringPattern writes a substring list as a regex over alphabet. Each
// needle code point becomes the class of the alphabet's code points that
// substringMatcher takes for it: itself, or, without case_sensitive, those
// with the same lower case.
func substringPattern(spec MatchSpec, alphabet []rune) string {
	var needles []string
	for _, needle := range spec.Contains {
		if !spec.CaseSensitive {
			needle = strings.ToLower(needle)
		}
		var b strings.Builder
		for _, n := range needle {
			class := ""
			for _, r := range alphabet {
				if r == n && spec.CaseSensitive || unicode.ToLower(r) == n && !spec.CaseSensitive {
					class += fmt.Sprintf(`\x{%X}`, r)
				}
			}
			if class == "" {
				class = `^\x{0}-\x{10FFFF}` // matches nothing
			}
			b.WriteString("[" + class + "]")
		}
		needles = append(needles, b.String())
	}
	return strings.Join(needles, "|")
}

// The place of one pattern in a commonString state is the instruction it
// continues at, or one of these.
const (
	placeScan    = -1 // its match has not started yet
	placeMatched = -2 // it has matched; what follows does not matter
)

// textEdge stands for the start or the end of the text, as in
// syntax.EmptyOpContext.
const textEdge rune = -1

// commonString reports whether one non-empty string over alphabet is matched
// by every one of progs. It searches the states the patterns can be in
// together after reading the same string, so anchors and other context
// assertions are held against the whole string.
func commonString(progs []*syntax.Prog, alphabet []rune) bool {
	type state struct {
		prev   rune // class of the last code point read
		places []int
	}
	alphabet = distinctRunes(progs, alphabet)
	start := state{prev: textEdge, places: make([]int, len(progs))}
	for i := range progs {
		start.places[i] = placeScan
	}
	seen := map[string]bool{}
	stack := []state{start}
	for len(stack) > 0 {
		st := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if st.prev != textEdge {
			all := true
			for i, prog := range progs {
				next := nextPlaces(prog, st.places[i], st.prev, textEdge)
				all = all && len(next) == 1 && next[0] == placeMatched
			}
			if all {
				return true
			}
		}
		for _, r := range alphabet {
			// Every combination of one next place per pattern.
			combos := [][]int{nil}
			for i, prog := range progs {
				var longer [][]int
				for _, p := range nextPlaces(prog, st.places[i], st.prev, r) {
					for _, c := range combos {
						longer = append(longer, append(append([]int{}, c...), p))
					}
				}
				combos = longer
			}
			for _, places := range combos {
				next := state{prev: contextClass(r), places: places}
				if key := fmt.Sprint(next); !seen[key] {
					seen[key] = true
					stack = append(stack, next)
				}
			}
		}
	}
	return false
}

// nextPlaces lists the places prog can be at after reading next, when it was
// at place with prev read before. A match reached before next is read is the
// only place listed: it makes every other one redundant.
func nextPlaces(prog *syntax.Prog, place int, prev, next rune) []int {
	if place == placeMatched {
		return []int{placeMatched}
	}
	var out []int
	pcs := []int{place}
	if place == placeScan {
		pcs[0] = prog.Start
		if next != textEdge {
			out = append(out, placeScan)
		}
	}
	context := syntax.EmptyOpContext(prev, next)
	seen := map[int]bool{}
	for len(pcs) > 0 {
		pc := pcs[len(pcs)-1]
		pcs = pcs[:len(pcs)-1]
		if seen[pc] {
			continue
		}
		seen[pc] = true
		inst := &prog.Inst[pc]
		switch inst.Op {
		case syntax.InstMatch:
			return []int{placeMatched}
		case syntax.InstAlt, syntax.InstAltMatch:
			pcs = append(pcs, int(inst.Out), int(inst.Arg))
		case syntax.InstCapture, syntax.InstNop:
			pcs = append(pcs, int(inst.Out))
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(inst.Arg)&^context == 0 {
				pcs = append(pcs, int(inst.Out))
			}
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if next != textEdge && inst.MatchRune(next) {
				out = append(out, int(inst.Out))
			}
		}
	}
	return out
}

// contextClass maps r to one code point for all that the context assertions
// of a regex cannot tell from it.
func contextClass(r rune) rune {
	switch {
	case r == '\n':
		return '\n'
	case syntax.IsWordChar(r):
		return 'a'
	}
	return ' '
}

// distinctRunes keeps one code point of alphabet for each group that no
// instruction of progs tells apart.
func distinctRunes(progs []*syntax.Prog, alphabet []rune) []rune {
	var out []rune
	seen := map[string]bool{}
	for _, r := range alphabet {
		key := []byte(string(contextClass(r)))
		for _, prog := range progs {
			for i := range prog.Inst {
				switch prog.Inst[i].Op {
				case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
					if prog.Inst[i].MatchRune(r) {
						key = append(key, '1')
					} else {
						key = append(key, '0')
					}
				}
			}
		}
		if !seen[string(key)] {
			seen[string(key)] = true
			out = append(out, r)
		}
	}
	return out
}
