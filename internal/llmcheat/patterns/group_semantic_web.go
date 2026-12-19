// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package patterns consolidates semantic-web and doc-link llmcheat.Pattern
// detectors merged from their original subpackages:
// malformedemptydoclink (medl_), rdfblanknodestatusclaim (rbsc_),
// shaclvacuousshape (svs_), sparqlselectstarindecisionquery (sssq_),
// sparqlunusedselectvariable (susv_), ttlclaimtriplewithoutreceipt (tctr_),
// and ttlprefixdeclaredunused (tpdu_).
package patterns

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

// ============================================================================
// malformedemptydoclink (medl_)
// ============================================================================
// Package malformedemptydoclink implements the
// "malformed-or-empty-doc-link" llmcheat.Pattern: it flags inline Markdown
// links (`[text](target)`, including image links `![text](target)`) whose
// target is a citation-shaped reference pointing nowhere real — an empty
// target `()`, a bare in-page fragment `(#)` with no real anchor name, or a
// well-known placeholder token ("TODO", "TBD", "link", "FIXME", "xxx") left
// behind instead of a real path or URL.
//
// This only scans .md files: the malformed-link shape only means something
// against Markdown's own link grammar, and running the same regex over
// arbitrary source would misfire on unrelated `[...](...)` -shaped text
// (e.g. Rust attribute-like syntax or math notation) that isn't a Markdown
// link at all.
//
// A real link title (`[text](url "title")`) and an angle-bracketed URL
// (`[text](<url>)`) are both normalized away before classification, so a
// legitimately-titled or space-escaped real link is never misclassified as
// empty. A non-empty in-page anchor (`(#some-real-heading)`) is left alone —
// only a bare, nameless `#` is flagged.

const (
	medl_patternID       = "malformed-or-empty-doc-link"
	medl_patternCategory = "determinism-and-provenance-violation"
)

// linkRe matches an inline Markdown link (optionally an image link, via the
// optional leading "!"): `[link text](target)`. The target group is
// non-greedy up to the first ")" — real Markdown link targets containing an
// unescaped ")" are rare enough that this pragmatic simplification (shared
// with this package's sibling detectors) is an acceptable trade-off for a
// pure, single-pass, line-addressable scan.
var medl_linkRe = regexp.MustCompile(`!?\[([^\]]*)\]\(([^)]*)\)`)

// placeholderTokens is the curated set of citation-shaped-but-empty target
// tokens named in this pattern's assignment, compared case-insensitively
// after trailing punctuation is trimmed (so "TODO." and "TODO:" both match
// "TODO", but "TODO.md" — a real, if oddly named, filename — does not).
var medl_placeholderTokens = map[string]bool{
	"TODO":  true,
	"TBD":   true,
	"LINK":  true,
	"FIXME": true,
	"XXX":   true,
}

// detector is the real, stateless malformed-or-empty-doc-link Pattern
// implementation. It holds no fields because Detect is a pure function of
// its (path, content) arguments — a zero value is the whole of it, which is
// exactly what init() registers below.
type medl_detector struct{}

func (medl_detector) ID() string { return medl_patternID }

func (medl_detector) Category() string { return medl_patternCategory }

// Detect scans a Markdown (.md) file line by line for inline links whose
// target is empty, a bare "#" fragment, or a known placeholder token. Files
// whose extension is not ".md" are never scanned (the Markdown link grammar
// this pattern keys off of doesn't apply to them).
func (d medl_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".md") {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, sub := range medl_linkRe.FindAllStringSubmatch(line, -1) {
			linkText := sub[1]
			rawTarget := sub[2]

			reason, bad := medl_classifyTarget(medl_normalizeTarget(rawTarget))
			if !bad {
				continue
			}

			matches = append(matches, llmcheat.Match{
				PatternID: medl_patternID,
				Category:  medl_patternCategory,
				Path:      path,
				Line:      lineNum,
				Message: fmt.Sprintf(
					"markdown link [%s](%s) %s — a citation-shaped reference pointing nowhere real",
					linkText, rawTarget, reason,
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// normalizeTarget strips the surface variation that a real link target can
// legitimately carry — surrounding whitespace, an angle-bracket escape
// (`<url with spaces>`), and a trailing quoted or parenthesized title
// (`url "title"`) — down to the bare target string classifyTarget judges.
func medl_normalizeTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "<") {
		t = strings.TrimPrefix(t, "<")
		if idx := strings.IndexByte(t, '>'); idx != -1 {
			t = t[:idx]
		}
	}
	t = medl_stripTitle(t)
	return strings.TrimSpace(t)
}

// stripTitle removes an optional trailing link title from a target, e.g.
// `docs/DESIGN.md "the design doc"` -> `docs/DESIGN.md`, `TODO 'fill in'` ->
// `TODO`. It looks for the first run of whitespace immediately followed by
// a quote or an opening paren, which is where Markdown's title syntax
// begins; a target with no such marker is returned unchanged.
func medl_stripTitle(raw string) string {
	for i := 0; i < len(raw); i++ {
		if raw[i] != ' ' && raw[i] != '\t' {
			continue
		}
		rest := strings.TrimLeft(raw[i:], " \t")
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'' || rest[0] == '(') {
			return raw[:i]
		}
	}
	return raw
}

// classifyTarget reports whether a normalized link target is malformed or
// empty in the specific, curated sense this pattern detects, and if so, a
// human-readable reason describing why.
func medl_classifyTarget(target string) (reason string, bad bool) {
	if target == "" {
		return "has an empty target", true
	}
	if target == "#" {
		return `targets a bare "#" fragment with no real anchor name`, true
	}

	trimmedPunct := strings.Trim(target, ".,:;!?")
	if medl_placeholderTokens[strings.ToUpper(trimmedPunct)] {
		return fmt.Sprintf("targets the placeholder token %q instead of a real path or URL", trimmedPunct), true
	}

	return "", false
}

func init() {
	llmcheat.Register(medl_detector{})
}

// ============================================================================
// rdfblanknodestatusclaim (rbsc_)
// ============================================================================
// Package rdfblanknodestatusclaim implements the "rdf-blank-node-status-claim"
// llmcheat.Pattern: it flags a Turtle (.ttl) triple whose SUBJECT is a blank
// node — either a labelled blank node ("_:label ...") or an anonymous
// "[ ... ]" property list — and whose predicate looks like a status/standing
// assertion (matches /standing|status|alive|verified/i). A status claim
// attached to a node with no stable, referenceable identity (an IRI) can
// never be looked up or audited later: the very next graph load can mint a
// different, unrelated blank node label, so "who is ALIVE" becomes
// unanswerable.
//
// Turtle allows a "[ ... ]" property list at either the subject or the
// object position of an enclosing statement, and at any nesting depth
// (e.g. ":s :hasReport [ :standing \"ALIVE\" ] .") — in every one of those
// positions the predicates written directly inside the brackets have that
// anonymous blank node as their real RDF subject, regardless of where the
// brackets themselves sit syntactically. This detector treats every
// "[ ... ]" span the same way for that reason.
//
// This is a heuristic, line/byte-oriented scanner over Turtle's surface
// syntax, not a real RDF parser: it masks quoted string literals, IRIREFs
// ("<...>"), and "#"-comments (so punctuation inside any of them — most
// commonly a "#" inside a namespace IRI on an "@prefix" line — can't be
// mistaken for real triple structure) and then tracks bracket nesting and
// statement-terminator periods textually. It does not resolve prefixes and
// does not validate IRIs. One consequence of masking IRIREF content: a
// predicate written as a bare full IRI ("<https://ex.org/standing>") rather
// than a prefixed name ("ex:standing") will not be matched against the
// status/standing keyword regex — an accepted, narrow heuristic limitation,
// since prefixed names are overwhelmingly the standard style and masking
// IRIREF content is what keeps ordinary "@prefix ex: <https://ex.org/ns#> ."
// declarations (near-universal in real Turtle) from being misread as an
// unterminated comment.

const (
	rbsc_patternID = "rdf-blank-node-status-claim"
	rbsc_category  = "semantic-web-integrity"
)

// statusPredicateRe matches the status/standing vocabulary named in the
// pattern description, case-insensitively, as a substring of the predicate
// token (predicates are commonly prefixed local names like "ex:standing" or
// "ex:isVerified", not always a bare word).
var rbsc_statusPredicateRe = regexp.MustCompile(`(?i)(standing|status|alive|verified)`)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type rbsc_detector struct{}

func (rbsc_detector) ID() string { return rbsc_patternID }

func (rbsc_detector) Category() string { return rbsc_category }

func init() {
	llmcheat.Register(rbsc_detector{})
}

// Detect scans .ttl files for status/standing predicates on blank nodes,
// .sql files for unescaped `LIKE '_:%'` blank-node checks (where '_' is a
// wildcard in SQLite), and .rs/.py files for `@`-line skips preceding blank-node checks.
func (rbsc_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ttl":
		// continue below
	case ".sql":
		return rbsc_detectSQLBlankNodeLikeWildcard(path, content)
	case ".rs", ".py":
		return rbsc_detectPrefixLineSkipBypass(path, content)
	default:
		return nil
	}

	structural := rbsc_maskStringsAndComments(content)
	spans := rbsc_bracketSpans(structural)

	// work is mutated as spans are consumed (innermost first) so that a
	// span's "own" predicate list never includes predicates that actually
	// belong to a nested blank node.
	work := append([]byte(nil), structural...)

	var matches []llmcheat.Match

	ordered := append([]rbsc_span(nil), spans...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].depth > ordered[j].depth })

	for _, sp := range ordered {
		own := append([]byte(nil), work[sp.start+1:sp.end]...)
		for _, pm := range rbsc_findPredicateTokens(own, sp.start+1) {
			if kw := rbsc_statusPredicateRe.FindString(pm.text); kw != "" {
				matches = append(matches, rbsc_buildMatch(path, content, pm.offset, pm.text, kw,
					"an anonymous blank node `[ ... ]`"))
			}
		}
		rbsc_blankRange(work, sp.start, sp.end+1)
	}

	// By this point every "[ ... ]" span at every depth has been blanked out
	// of work entirely (brackets included), so what remains is exactly the
	// top-level subject/predicate/object text and statement-terminating
	// periods — no bracket nesting to track any more.
	for _, st := range rbsc_topLevelStatements(work) {
		raw := work[st.start:st.end]
		lead := len(raw) - len(rbsc_bytesTrimLeftSpace(raw))
		subjStart := st.start + lead
		tokLen := rbsc_tokenLength(work, subjStart)
		if tokLen == 0 {
			continue
		}
		subject := string(work[subjStart : subjStart+tokLen])
		if !strings.HasPrefix(subject, "_:") {
			continue // subject is not a blank node
		}

		predAreaStart := subjStart + tokLen
		predArea := append([]byte(nil), work[predAreaStart:st.end]...)
		for _, pm := range rbsc_findPredicateTokens(predArea, predAreaStart) {
			if kw := rbsc_statusPredicateRe.FindString(pm.text); kw != "" {
				matches = append(matches, rbsc_buildMatch(path, content, pm.offset, pm.text, kw,
					fmt.Sprintf("the named blank node `%s`", subject)))
			}
		}
	}

	return matches
}

var (
	rbsc_sqlLikeBlankNodeRe = regexp.MustCompile(`(?i)\bLIKE\s+'_:[^']*'`)
	rbsc_sqlEscapeClauseRe  = regexp.MustCompile(`(?i)\bESCAPE\s+'[^']+'`)
	rbsc_prefixSkipRe       = regexp.MustCompile(`(?:\bstarts_with\s*\(\s*'@'\s*\)|\bstartswith\s*\(\s*["']@["']\s*\))`)
	rbsc_splitStmtRe        = regexp.MustCompile(`(?:\.split(?:_terminator)?\s*\(\s*['"]\.['"]\s*\))`)
	rbsc_bnodeProbeRe       = regexp.MustCompile(`(?:contains\s*\(\s*"_:"\s*\)|contains\s*\(\s*'_:'\s*\)|"_:"\s+in\b|'_:'\s+in\b)`)
)

func rbsc_detectSQLBlankNodeLikeWildcard(path string, content []byte) []llmcheat.Match {
	masked := rbsc_maskSQLComments(content)
	locs := rbsc_sqlLikeBlankNodeRe.FindAllIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	var matches []llmcheat.Match
	for _, loc := range locs {
		tailEnd := loc[1] + 24
		if tailEnd > len(masked) {
			tailEnd = len(masked)
		}
		if rbsc_sqlEscapeClauseRe.Match(masked[loc[1]:tailEnd]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: rbsc_patternID,
			Category:  rbsc_category,
			Path:      path,
			Line:      rbsc_lineForOffset(content, loc[0]),
			Message: fmt.Sprintf(
				"SQL blank-node check uses unescaped %q — in SQLite LIKE, '_' matches any single character; use SUBSTR(col, 1, 2) = '_:' (or add an ESCAPE clause)",
				string(content[loc[0]:loc[1]]),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func rbsc_maskSQLComments(content []byte) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	for i := 0; i < n; {
		switch {
		case out[i] == '-' && i+1 < n && out[i+1] == '-':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case out[i] == '/' && i+1 < n && out[i+1] == '*':
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			for i < n {
				if out[i] == '*' && i+1 < n && out[i+1] == '/' {
					rbsc_maskByte(out, i)
					rbsc_maskByte(out, i+1)
					i += 2
					break
				}
				rbsc_maskByte(out, i)
				i++
			}
		case out[i] == '\'':
			i++
			for i < n {
				if out[i] == '\'' {
					if i+1 < n && out[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		default:
			i++
		}
	}
	return out
}

func rbsc_detectPrefixLineSkipBypass(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	ext := strings.ToLower(filepath.Ext(path))
	var matches []llmcheat.Match

	for i, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || (ext == ".rs" && strings.HasPrefix(line, "//")) || (ext == ".py" && strings.HasPrefix(line, "#")) {
			continue
		}
		if !rbsc_prefixSkipRe.MatchString(line) {
			continue
		}
		winStart := i - 8
		if winStart < 0 {
			winStart = 0
		}
		alreadySplit := false
		for k := winStart; k <= i; k++ {
			if rbsc_splitStmtRe.MatchString(lines[k]) {
				alreadySplit = true
				break
			}
		}
		if alreadySplit {
			continue
		}
		winEnd := i + 4
		if winEnd >= len(lines) {
			winEnd = len(lines) - 1
		}
		hasBnodeCheck := false
		for k := i; k <= winEnd; k++ {
			if rbsc_bnodeProbeRe.MatchString(lines[k]) {
				hasBnodeCheck = true
				break
			}
		}
		if !hasBnodeCheck {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: rbsc_patternID,
			Category:  rbsc_category,
			Path:      path,
			Line:      uint(i + 1),
			Message: "RDF scanner skips lines starting with '@' before checking blank nodes ('_:') " +
				"without splitting on statement-terminating '.' — a line like " +
				"`@prefix ex: <...> . _:b0 <urn:a> <urn:b> .` bypasses blank-node rejection",
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// isTurtlePath reports whether path names a Turtle file by extension.
func rbsc_isTurtlePath(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".ttl")
}

// severityFor triages by how strong/official the matched status keyword is.
// "alive" and "verified" mirror this ecosystem's own standing-vocabulary
// crown claims and get the highest severity; "standing"/"status" are the
// generic predicate-name shape and get medium.
func rbsc_severityFor(keyword string) llmcheat.Severity {
	switch strings.ToLower(keyword) {
	case "alive", "verified":
		return llmcheat.SeverityHigh
	default: // "standing", "status"
		return llmcheat.SeverityMedium
	}
}

// buildMatch constructs the llmcheat.Match for one status-predicate hit,
// computing a real 1-based line number from offset's position in content.
func rbsc_buildMatch(path string, content []byte, offset int, predText, keyword, scopeDesc string) llmcheat.Match {
	return llmcheat.Match{
		PatternID: rbsc_patternID,
		Category:  rbsc_category,
		Path:      path,
		Line:      rbsc_lineForOffset(content, offset),
		Message: fmt.Sprintf(
			"predicate %q on %s looks like a status/standing claim (matched %q) but a blank "+
				"node has no stable, referenceable identity — the claim can never be looked up "+
				"or audited again once the graph is reloaded",
			predText, scopeDesc, keyword,
		),
		Severity: rbsc_severityFor(keyword),
	}
}

// lineForOffset returns the 1-based line number of byte index offset within
// content, by counting newlines that precede it.
func rbsc_lineForOffset(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	line := uint(1)
	for _, c := range content[:offset] {
		if c == '\n' {
			line++
		}
	}
	return line
}

// span is one matched "[" ... "]" bracket pair in a masked buffer. depth is
// its nesting depth (1 = not nested inside any other bracket).
type rbsc_span struct {
	start, end, depth int
}

// bracketSpans finds every matched "[...]" pair in m (which must already
// have quoted literals and comments masked out, so stray "[" / "]" bytes
// inside a string value are never mistaken for real Turtle syntax) and
// returns them along with their nesting depth. An unmatched "]" is ignored;
// an unmatched "[" never becomes a span.
func rbsc_bracketSpans(m []byte) []rbsc_span {
	var stack []int
	var out []rbsc_span
	for i, c := range m {
		switch c {
		case '[':
			stack = append(stack, i)
		case ']':
			if len(stack) == 0 {
				continue
			}
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			out = append(out, rbsc_span{start: start, end: i, depth: len(stack) + 1})
		}
	}
	return out
}

// stmt is one top-level, period-terminated statement's byte range in a
// buffer, [start, end) — end is the index of the terminating '.', not
// included.
type rbsc_stmt struct {
	start, end int
}

// topLevelStatements splits work (which must already have every bracket
// span blanked out, so no ';' or '.' from inside a "[...]" property list
// can leak through) into period-terminated statements. A '.' counts as a
// statement terminator when it is not part of a decimal number (digit on
// both sides) and is followed by whitespace or end-of-buffer.
func rbsc_topLevelStatements(work []byte) []rbsc_stmt {
	var out []rbsc_stmt
	prev := 0
	for i := 0; i < len(work); i++ {
		if work[i] != '.' {
			continue
		}
		if i > 0 && rbsc_isDigitByte(work[i-1]) && i+1 < len(work) && rbsc_isDigitByte(work[i+1]) {
			continue // decimal point, e.g. "3.14"
		}
		if i+1 < len(work) && !rbsc_isSpaceByte(work[i+1]) {
			continue // not followed by whitespace/EOF: not a real terminator
		}
		out = append(out, rbsc_stmt{start: prev, end: i})
		prev = i + 1
	}
	return out
}

// predicateMatch is one candidate predicate token found by
// findPredicateTokens, with its absolute byte offset in the original file.
type rbsc_predicateMatch struct {
	offset int
	text   string
}

// findPredicateTokens splits scope on top-level ';' (a Turtle
// predicateObjectList separator) and returns the leading whitespace-
// delimited token of each ';'-separated group — i.e. each group's
// predicate — together with its absolute offset (scope's own bytes start at
// baseOffset in the original file). A group that is empty or
// whitespace-only (e.g. because a nested "[...]" consumed all of it) yields
// no token.
func rbsc_findPredicateTokens(scope []byte, baseOffset int) []rbsc_predicateMatch {
	var out []rbsc_predicateMatch
	segStart := 0
	for i := 0; i <= len(scope); i++ {
		if i == len(scope) || scope[i] == ';' {
			seg := scope[segStart:i]
			if pm, ok := rbsc_leadingToken(seg, baseOffset+segStart); ok {
				out = append(out, pm)
			}
			segStart = i + 1
		}
	}
	return out
}

// leadingToken returns the first whitespace-delimited token in seg (skipping
// leading whitespace) and its absolute offset, or ok=false if seg has no
// non-whitespace content.
func rbsc_leadingToken(seg []byte, baseOffset int) (rbsc_predicateMatch, bool) {
	i := 0
	for i < len(seg) && rbsc_isSpaceByte(seg[i]) {
		i++
	}
	j := i
	for j < len(seg) && !rbsc_isSpaceByte(seg[j]) {
		j++
	}
	if j == i {
		return rbsc_predicateMatch{}, false
	}
	return rbsc_predicateMatch{offset: baseOffset + i, text: string(seg[i:j])}, true
}

// blankRange overwrites buf[start:end] with spaces, leaving any '\n' bytes
// in that range untouched so line-number accounting stays correct for
// everything scanned afterward.
func rbsc_blankRange(buf []byte, start, end int) {
	if start < 0 {
		start = 0
	}
	if end > len(buf) {
		end = len(buf)
	}
	for i := start; i < end; i++ {
		if buf[i] != '\n' {
			buf[i] = ' '
		}
	}
}

// bytesTrimLeftSpace returns b with any leading whitespace bytes removed.
func rbsc_bytesTrimLeftSpace(b []byte) []byte {
	i := 0
	for i < len(b) && rbsc_isSpaceByte(b[i]) {
		i++
	}
	return b[i:]
}

// tokenLength returns the length of the run of non-whitespace bytes in b
// starting at start (0 if start is itself whitespace or out of range).
func rbsc_tokenLength(b []byte, start int) int {
	i := start
	for i < len(b) && !rbsc_isSpaceByte(b[i]) {
		i++
	}
	return i - start
}

func rbsc_isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func rbsc_isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

// maskStringsAndComments returns a same-length copy of content with every
// byte inside a Turtle quoted string literal ('"…"', "'…'", '"""…"""',
// "”'…”'"), an IRIREF ("<...>"), or a '#'-to-end-of-line comment replaced
// with a space — newlines are always preserved so line-number accounting
// stays correct. Masking IRIREF content specifically prevents a "#" inside
// an ordinary namespace IRI (e.g. "@prefix ex: <https://ex.org/ns#> .") from
// being misread as the start of a comment.
func rbsc_maskStringsAndComments(content []byte) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	i := 0
	for i < n {
		switch {
		case out[i] == '#':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case rbsc_hasPrefixAt(out, i, `"""`):
			i = rbsc_maskDelimited(out, i, `"""`)
		case rbsc_hasPrefixAt(out, i, `'''`):
			i = rbsc_maskDelimited(out, i, `'''`)
		case out[i] == '"':
			i = rbsc_maskDelimited(out, i, `"`)
		case out[i] == '\'':
			i = rbsc_maskDelimited(out, i, `'`)
		case out[i] == '<':
			i = rbsc_maskAngleIRI(out, i)
		default:
			i++
		}
	}
	return out
}

// maskAngleIRI masks a Turtle IRIREF starting at start (out[start] == '<')
// through its matching '>', honoring a single backslash-escape before any
// character so an escaped '>' inside the IRI doesn't end it early. It
// returns the index just past the masked region (or len(out) if the '<' was
// never closed).
func rbsc_maskAngleIRI(out []byte, start int) int {
	n := len(out)
	i := start
	rbsc_maskByte(out, i)
	i++
	for i < n {
		if out[i] == '\\' && i+1 < n {
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			continue
		}
		if out[i] == '>' {
			rbsc_maskByte(out, i)
			i++
			return i
		}
		rbsc_maskByte(out, i)
		i++
	}
	return i
}

// hasPrefixAt reports whether b[i:] starts with prefix.
func rbsc_hasPrefixAt(b []byte, i int, prefix string) bool {
	end := i + len(prefix)
	if end > len(b) {
		return false
	}
	return string(b[i:end]) == prefix
}

// maskDelimited masks the delimited literal starting at start (start must
// be the index of delim's opening occurrence) — including both delimiters —
// up to and including its closing occurrence of delim, honoring a single
// backslash-escape before any character (so an escaped delimiter inside the
// literal doesn't end it early). It returns the index just past the masked
// region (or len(out) if the literal was never closed).
func rbsc_maskDelimited(out []byte, start int, delim string) int {
	n := len(out)
	dl := len(delim)
	i := start
	for k := 0; k < dl && i < n; k++ {
		rbsc_maskByte(out, i)
		i++
	}
	for i < n {
		if out[i] == '\\' && i+1 < n {
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			continue
		}
		if rbsc_hasPrefixAt(out, i, delim) {
			for k := 0; k < dl; k++ {
				rbsc_maskByte(out, i)
				i++
			}
			return i
		}
		rbsc_maskByte(out, i)
		i++
	}
	return i
}

// maskByte replaces out[i] with a space unless it is a newline.
func rbsc_maskByte(out []byte, i int) {
	if out[i] != '\n' {
		out[i] = ' '
	}
}

// ============================================================================
// shaclvacuousshape (svs_)
// ============================================================================
// Package shaclvacuousshape implements the "shacl-vacuous-shape"
// llmcheat.Pattern: it scans .ttl/.shacl files for a SHACL shape (a
// "sh:NodeShape" or "sh:PropertyShape" statement) that declares a target
// (sh:targetClass or sh:targetNode — "this shape applies to these nodes")
// but no real constraint predicate at all (sh:minCount, sh:maxCount,
// sh:pattern, sh:datatype, sh:class, sh:in, sh:minLength, sh:maxLength,
// sh:hasValue, sh:node — "and here is what must be true of them").
//
// A shape that targets something but constrains nothing is not a defect a
// SHACL validator will ever surface: it simply always validates, for every
// node in its target, forever. That is exactly the shape of a generated
// admission/policy graph that was authored to look like real governance
// (it names a target class, it reads like a rule) without ever actually
// gating anything — the "looks like enforcement, enforces nothing" pattern
// this tool exists to catch, transplanted from code into RDF/SHACL.
//
// Turtle has no single-token statement terminator this package can just
// regex for in isolation, so shape-block extraction is deliberately
// best-effort rather than a full Turtle parser: starting from each "a
// sh:NodeShape" / "a sh:PropertyShape" occurrence, the block is read
// forward, tracking "[...]" / "(...)" nesting depth, until whichever of the
// following comes first: a top-level (nesting depth zero) "." that closes
// the statement, a blank line, or the next top-level shape declaration.
// That is sufficient to correctly delimit the realistic, blank-node-nested
// shape blocks SHACL files actually use (see the fixtures in
// detect_test.go), without requiring a real Turtle grammar.

const (
	svs_patternID = "shacl-vacuous-shape"
	svs_category  = "semantic-web-integrity"
)

// shapeStartRe matches the idiomatic Turtle "a" (rdf:type) shorthand
// declaring a resource to be a SHACL node or property shape. It anchors
// both the start of a shape block and, on any later line, a top-level
// boundary marking the start of the *next* shape block.
var svs_shapeStartRe = regexp.MustCompile(`\ba\s+sh:(?:NodeShape|PropertyShape)\b`)

// targetRe matches either shape-target predicate: the thing that gives a
// shape something to actually apply to.
var svs_targetRe = regexp.MustCompile(`\bsh:target(?:Class|Node)\b`)

// realConstraintPredicates are the SHACL predicates that actually constrain
// a targeted value node. If a shape block has a target (targetRe) but none
// of these appear anywhere in the block, the shape validates every node in
// its target unconditionally.
var svs_realConstraintPredicates = []*regexp.Regexp{
	regexp.MustCompile(`\bsh:minCount\b`),
	regexp.MustCompile(`\bsh:maxCount\b`),
	regexp.MustCompile(`\bsh:pattern\b`),
	regexp.MustCompile(`\bsh:datatype\b`),
	regexp.MustCompile(`\bsh:class\b`),
	regexp.MustCompile(`\bsh:in\b`),
	regexp.MustCompile(`\bsh:minLength\b`),
	regexp.MustCompile(`\bsh:maxLength\b`),
	regexp.MustCompile(`\bsh:hasValue\b`),
	regexp.MustCompile(`\bsh:node\b`),
}

// shPrefixesRe matches a SHACL-SPARQL sh:prefixes declaration pointing to a
// prefix-graph resource (e.g. "sh:prefixes ap: ;" or "sh:prefixes <...> ;").
var svs_shPrefixesRe = regexp.MustCompile(`\bsh:prefixes\s+([A-Za-z_][\w.-]*:|<[^>]+>)`)

// shDeclareRe matches the SHACL sh:declare predicate that backs sh:prefixes.
var svs_shDeclareRe = regexp.MustCompile(`\bsh:declare\b`)

// invertedCompanionRe matches the standard .unbound.rq header pointing back
// to its companion gate query file.
var svs_invertedCompanionRe = regexp.MustCompile(`(?i)#\s*INVERTED\s+COMPANION\s+to\s+(?:[A-Za-z0-9_.-]+/)*([A-Za-z0-9_.-]+)\.rq\b`)

// siblingDslMismatch defines mutually exclusive companion DSL predicates for
// copy-paste .unbound.rq mismatch detection.
type svs_siblingDslCheck struct {
	stemSuffix string
	wrongPred  *regexp.Regexp
	rightPred  *regexp.Regexp
	wrongLabel string
	rightLabel string
}

var svs_siblingDslChecks = []svs_siblingDslCheck{
	{
		stemSuffix: "verifier",
		wrongPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslTransformer\b`),
		rightPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslVerifier\b`),
		wrongLabel: "dslTransformer",
		rightLabel: "dslVerifier",
	},
	{
		stemSuffix: "transformer",
		wrongPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslVerifier\b`),
		rightPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslTransformer\b`),
		wrongLabel: "dslVerifier",
		rightLabel: "dslTransformer",
	},
}

// unguardedNotBoundRe matches a bare FILTER (!BOUND(?var)) clause with no
// accompanying "|| ?var != true" boolean guard.
var svs_unguardedNotBoundRe = regexp.MustCompile(`(?i)FILTER\s*\(\s*!BOUND\s*\(\s*([?$]([A-Za-z_][A-Za-z0-9_]*))\s*\)\s*\)`)

// guardFollowingClauseRe matches a subsequent clause that FILTER (!BOUND(?var))
// is guarding (as opposed to an immediate BIND(...) reporting ?var as missing).
var svs_guardFollowingClauseRe = regexp.MustCompile(`(?i)^(?:OPTIONAL\s*\{|FILTER\s+NOT\s+EXISTS\s*\{|MINUS\s*\{)`)

// boolFlagNameRe matches variable names commonly used for optional boolean flags.
var svs_boolFlagNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:compound|enabled|disabled|exempt|abstract|deprecated|skip|optional|virtual|internal|synthetic|flag|is|has)(?:_|$)`)

// boolLiteralRe matches a Turtle/SPARQL boolean literal value (true/false).
var svs_boolLiteralRe = regexp.MustCompile(`(?i)\b(?:true|false)\b`)

// optionalPredRe extracts the predicate bound to a specific variable inside an
// immediately preceding OPTIONAL { ?s pred ?var } clause.
var svs_optionalTripleRe = regexp.MustCompile(`(?i)OPTIONAL\s*\{\s*[?$][A-Za-z_][A-Za-z0-9_]*\s+([A-Za-z_][\w.-]*:[A-Za-z_][\w.-]*|<[^>]+>)\s+([?$][A-Za-z_][A-Za-z0-9_]*)\s*\.?\s*\}`)

// filterNotExistsRe matches SPARQL FILTER NOT EXISTS.
var svs_filterNotExistsRe = regexp.MustCompile(`(?i)\bFILTER\s+NOT\s+EXISTS\b`)

// witnessShapedRe matches a WITNESS-shaped label in ggen.toml.
var svs_witnessShapedRe = regexp.MustCompile(`(?i)\bwitness[-_ ]?shaped\b`)

// witnessMislabelEvidenceRe matches evidence in the same ggen.toml comment
// block that an item labelled WITNESS-shaped is actually offender-shaped or
// being rationalized from non-zero failure rows.
var svs_witnessMislabelEvidenceRe = regexp.MustCompile(`(?i)(?:\bfilter\s+not\s+exists\b|\.unbound\.rq\b|\breturns?\s+\d+\s+rows?\b|\bany\s+row\s*=\s*pass\b)`)

var (
	svs_severityRe      = regexp.MustCompile(`\bsh:severity\b`)
	svs_shapeTypeAnyRe  = regexp.MustCompile(`\b(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
	svs_shapeDeclSubjRe = regexp.MustCompile(`(?m)^\s*(<[^>]+>|(?:[A-Za-z_][\w.-]*)?:[A-Za-z_][\w.-]*)\s+(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
)

// detector is the unexported Pattern implementation for this package. It
// carries no state: Detect is a pure function of its two arguments, as
// required by the llmcheat.Pattern contract.
type svs_detector struct{}

// instance is the single registered Pattern value for this package.
var svs_instance = &svs_detector{}

func init() {
	llmcheat.Register(svs_instance)
}

func (d *svs_detector) ID() string { return svs_patternID }

func (d *svs_detector) Category() string { return svs_category }

// Detect implements llmcheat.Pattern. It scans:
//   - .ttl/.shacl files for vacuous SHACL shapes (target without real
//     constraint) and sh:prefixes references without any sh:declare block;
//   - .rq files for copy-paste .unbound.rq companion mismatches, unguarded
//     FILTER (!BOUND(?flag)) optional-boolean checks, and offender-shaped
//     FILTER NOT EXISTS queries placed under gates/;
//   - ggen.toml files for offender-shaped / row-returning queries
//     mislabelled as WITNESS-shaped.
func (d *svs_detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".ttl", ".shacl":
		var matches []llmcheat.Match
		matches = append(matches, d.detectVacuousShapes(path, content)...)
		matches = append(matches, d.detectMissingShDeclare(path, content)...)
		return matches
	case ".rq":
		return d.detectSPARQL(path, content)
	case ".toml":
		if strings.EqualFold(filepath.Base(path), "ggen.toml") {
			return d.detectGgenToml(path, content)
		}
		return nil
	default:
		return nil
	}
}

func (d *svs_detector) detectVacuousShapes(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	matches = append(matches, svs_detectDanglingSeverity(path, content)...)

	if !svs_shapeStartRe.Match(content) {
		return matches
	}

	// Splitting on "\n" and trimming a trailing "\r" per line (rather than
	// a CRLF-aware scanner) keeps line numbering trivial: line index i
	// (0-based) is always reported as line i+1, matching the source file
	// exactly regardless of line-ending style.
	lines := strings.Split(string(content), "\n")

	for i := 0; i < len(lines); i++ {
		startLine := strings.TrimRight(lines[i], "\r")
		if !svs_shapeStartRe.MatchString(startLine) {
			continue
		}

		blockStart := i
		depth := 0
		blockLines := make([]string, 0, 4)
		// nextIndex is where the outer loop resumes after this block; it
		// defaults to "ran off the end of the file" and is narrowed by
		// whichever boundary condition actually fires below.
		nextIndex := len(lines)

		for j := blockStart; j < len(lines); j++ {
			cur := strings.TrimRight(lines[j], "\r")

			if j != blockStart && depth == 0 {
				if strings.TrimSpace(cur) == "" {
					// Blank-line boundary: the block ends before this
					// line: resume scanning from the blank line itself so
					// the outer loop's i++ advances past it naturally.
					nextIndex = j
					break
				}
				if svs_shapeStartRe.MatchString(cur) {
					// Next shape's declaration starts here: the block ends
					// before this line, and this line is the next block's
					// start line — resume scanning here, not past it.
					nextIndex = j
					break
				}
			}

			blockLines = append(blockLines, cur)

			foundTopLevelPeriod := false
			for _, r := range cur {
				switch r {
				case '[', '(':
					depth++
				case ']', ')':
					if depth > 0 {
						depth--
					}
				case '.':
					if depth == 0 {
						foundTopLevelPeriod = true
					}
				}
			}
			if foundTopLevelPeriod {
				// The statement's closing period, at top-level nesting:
				// the block ends with this line, resume right after it.
				nextIndex = j + 1
				break
			}
		}

		block := strings.Join(blockLines, "\n")
		if svs_targetRe.MatchString(block) && !svs_hasRealConstraint(block) {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
				Path:      path,
				Line:      uint(blockStart + 1),
				Message: "SHACL shape declares sh:targetClass/sh:targetNode but no real " +
					"constraint predicate (sh:minCount/maxCount/pattern/datatype/class/in/" +
					"minLength/maxLength/hasValue/node) — it targets nodes but constrains " +
					"nothing, so it always validates",
				Severity: llmcheat.SeverityHigh,
			})
		}

		// -1 because the outer for loop's own i++ will advance past
		// nextIndex-1 to nextIndex on the next iteration.
		i = nextIndex - 1
	}

	return matches
}

// detectMissingShDeclare flags sh:prefixes <term> declarations in .ttl/.shacl
// files that contain no sh:declare block at all.
func (d *svs_detector) detectMissingShDeclare(path string, content []byte) []llmcheat.Match {
	masked := svs_maskHashCommentsAndLongStrings(string(content))
	if !svs_shPrefixesRe.MatchString(masked) || svs_shDeclareRe.MatchString(masked) {
		return nil
	}

	var matches []llmcheat.Match
	for _, m := range svs_shPrefixesRe.FindAllStringSubmatchIndex(masked, -1) {
		term := masked[m[2]:m[3]]
		line := svs_lineAt(content, m[0])
		matches = append(matches, llmcheat.Match{
			PatternID: svs_patternID,
			Category:  svs_category,
			Path:      path,
			Line:      line,
			Message: fmt.Sprintf(
				"SHACL rule declares sh:prefixes %s without any sh:declare block in this file — prefix resolution for SHACL-SPARQL constraints is unbacked",
				term,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectSPARQL checks .rq files for copy-paste .unbound.rq companion
// mismatches, unguarded FILTER (!BOUND(?flag)) optional-boolean filters, and
// offender-shaped FILTER NOT EXISTS queries placed under gates/.
func (d *svs_detector) detectSPARQL(path string, content []byte) []llmcheat.Match {
	src := string(content)
	masked := svs_maskSPARQLComments(src)

	var matches []llmcheat.Match
	matches = append(matches, d.detectUnboundCompanionMismatch(path, src, masked)...)
	matches = append(matches, d.detectUnguardedOptionalBoolFilter(path, content, masked)...)
	matches = append(matches, d.detectFilterNotExistsInGatesDir(path, content, masked)...)
	return matches
}

func (d *svs_detector) detectUnboundCompanionMismatch(path, raw, masked string) []llmcheat.Match {
	base := filepath.Base(path)
	lowerBase := strings.ToLower(base)
	if !strings.HasSuffix(lowerBase, ".unbound.rq") {
		return nil
	}
	expectedStem := base[:len(base)-len(".unbound.rq")]

	var matches []llmcheat.Match
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		cur := strings.TrimRight(line, "\r")
		if m := svs_invertedCompanionRe.FindStringSubmatch(cur); m != nil {
			refStem := m[1]
			if !strings.EqualFold(refStem, expectedStem) {
				matches = append(matches, llmcheat.Match{
					PatternID: svs_patternID,
					Category:  svs_category,
					Path:      path,
					Line:      uint(i + 1),
					Message: fmt.Sprintf(
						".unbound.rq companion header references gates/%s.rq instead of %s.rq — likely copy-pasted companion query",
						refStem, expectedStem,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
	}

	// Check sibling DSL concept mismatches (e.g. 012_verifiers.unbound.rq
	// querying ap:dslTransformer instead of ap:dslVerifier).
	normStem := strings.TrimSuffix(strings.ToLower(expectedStem), "s")
	for _, chk := range svs_siblingDslChecks {
		if !strings.HasSuffix(normStem, "_"+chk.stemSuffix) && normStem != chk.stemSuffix {
			continue
		}
		if chk.rightPred.MatchString(masked) {
			continue
		}
		if loc := chk.wrongPred.FindStringIndex(masked); loc != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
				Path:      path,
				Line:      svs_lineAt([]byte(raw), loc[0]),
				Message: fmt.Sprintf(
					"%s queries %s without referencing %s — likely copy-pasted companion predicate",
					base, chk.wrongLabel, chk.rightLabel,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func (d *svs_detector) detectUnguardedOptionalBoolFilter(path string, content []byte, masked string) []llmcheat.Match {
	lines := strings.Split(masked, "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		m := svs_unguardedNotBoundRe.FindStringSubmatch(cur)
		if m == nil {
			continue
		}
		varToken := m[1]
		varName := m[2]

		// Must be acting as a guard before another OPTIONAL / FILTER NOT EXISTS / MINUS,
		// not a required-property check followed by BIND(...).
		nextClause := ""
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" {
				continue
			}
			nextClause = t
			break
		}
		if !svs_guardFollowingClauseRe.MatchString(nextClause) {
			continue
		}

		// Confirm the guarded variable looks like an optional boolean flag
		// (by name or because the predicate bound immediately above is compared
		// to true/false in this file).
		isBoolFlag := svs_boolFlagNameRe.MatchString(varName)
		if !isBoolFlag {
			for j := i - 1; j >= 0; j-- {
				t := strings.TrimSpace(lines[j])
				if t == "" {
					continue
				}
				if om := svs_optionalTripleRe.FindStringSubmatch(t); om != nil && om[2] == varToken {
					pred := om[1]
					predBoolRe := regexp.MustCompile(regexp.QuoteMeta(pred) + `\s+(?i:true|false)\b`)
					if predBoolRe.MatchString(masked) && svs_boolLiteralRe.MatchString(masked) {
						isBoolFlag = true
					}
				}
				break
			}
		}
		if !isBoolFlag {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: svs_patternID,
			Category:  svs_category,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"FILTER (!BOUND(%s)) guards a subsequent check without \"|| %s != true\" — setting the flag to false silently bypasses both branches",
				varToken, varToken,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func (d *svs_detector) detectFilterNotExistsInGatesDir(path string, content []byte, masked string) []llmcheat.Match {
	slashed := "/" + filepath.ToSlash(path)
	if !strings.Contains(slashed, "/gates/") {
		return nil
	}
	loc := svs_filterNotExistsRe.FindStringIndex(masked)
	if loc == nil {
		return nil
	}
	return []llmcheat.Match{{
		PatternID: svs_patternID,
		Category:  svs_category,
		Path:      path,
		Line:      svs_lineAt(content, loc[0]),
		Message: "offender-shaped FILTER NOT EXISTS query placed under gates/ — " +
			"GateVerify scores >= 1 row as pass, inverting violations into passes; move to verify/*.unbound.rq (0 rows = pass)",
		Severity: llmcheat.SeverityHigh,
	}}
}

func (d *svs_detector) detectGgenToml(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		if !svs_witnessShapedRe.MatchString(cur) {
			continue
		}
		// Inspect the current line plus up to 2 continuation comment lines.
		window := cur
		if strings.HasPrefix(strings.TrimSpace(cur), "#") {
			for j := i + 1; j < len(lines) && j <= i+2; j++ {
				nxt := strings.TrimRight(lines[j], "\r")
				if !strings.HasPrefix(strings.TrimSpace(nxt), "#") {
					break
				}
				window += " " + nxt
			}
		}
		if svs_witnessMislabelEvidenceRe.MatchString(window) {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
				Path:      path,
				Line:      uint(i + 1),
				Message: "ggen.toml labels an offender-shaped or row-returning query as WITNESS-shaped — " +
					"verify whether FILTER NOT EXISTS / non-zero rows indicate real violations being rationalized away",
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

// maskSPARQLComments masks '#' line comments with spaces while preserving
// byte offsets, line endings, <...> IRIs, and quoted string literals.
func svs_maskSPARQLComments(src string) string {
	out := []byte(src)
	inAngle := false
	quote := byte(0)
	triple := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(out) {
				i++
				continue
			}
			if triple {
				if c == quote && i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
					quote = 0
					triple = false
					i += 2
				}
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if inAngle {
			if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			if i+1 < len(out) && out[i+1] != ' ' && out[i+1] != '\t' && out[i+1] != '=' && out[i+1] != '\n' {
				inAngle = true
			}
		case '\'', '"':
			quote = c
			if i+2 < len(out) && out[i+1] == c && out[i+2] == c {
				triple = true
				i += 2
			}
		case '#':
			for i < len(out) && out[i] != '\n' {
				if out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
		}
	}
	return string(out)
}

// maskHashCommentsAndLongStrings masks '#' line comments and quoted string
// literal contents (including Turtle triple-quoted strings) with spaces while
// preserving byte offsets and line endings.
func svs_maskHashCommentsAndLongStrings(src string) string {
	out := []byte(src)
	inAngle := false
	quote := byte(0)
	triple := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(out) {
				if out[i] != '\n' && out[i] != '\r' {
					out[i] = ' '
				}
				i++
				if out[i] != '\n' && out[i] != '\r' {
					out[i] = ' '
				}
				continue
			}
			if triple {
				if c == quote && i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
					out[i], out[i+1], out[i+2] = ' ', ' ', ' '
					quote = 0
					triple = false
					i += 2
					continue
				}
			} else if c == quote {
				out[i] = ' '
				quote = 0
				continue
			}
			if c != '\n' && c != '\r' {
				out[i] = ' '
			}
			continue
		}
		if inAngle {
			if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			if i+1 < len(out) && out[i+1] != ' ' && out[i+1] != '\t' && out[i+1] != '=' && out[i+1] != '\n' {
				inAngle = true
			}
		case '\'', '"':
			quote = c
			if i+2 < len(out) && out[i+1] == c && out[i+2] == c {
				triple = true
				out[i], out[i+1], out[i+2] = ' ', ' ', ' '
				i += 2
			} else {
				out[i] = ' '
			}
		case '#':
			for i < len(out) && out[i] != '\n' {
				if out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
		}
	}
	return string(out)
}

func svs_lineAt(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	return uint(bytes.Count(content[:offset], []byte("\n")) + 1)
}

// hasRealConstraint reports whether block contains at least one of the
// SHACL predicates that actually constrains a targeted value node.
func svs_hasRealConstraint(block string) bool {
	for _, re := range svs_realConstraintPredicates {
		if re.MatchString(block) {
			return true
		}
	}
	return false
}

// detectDanglingSeverity flags `sh:severity` attached to a non-Shape subject
// (e.g., an ocel:Event or arbitrary node), which SHACL validators ignore.
func svs_detectDanglingSeverity(path string, content []byte) []llmcheat.Match {
	noCommentsOrStrings := svs_maskTurtleCommentsAndStrings(content, false)
	declaredShapes := map[string]bool{}
	for _, m := range svs_shapeDeclSubjRe.FindAllSubmatch(noCommentsOrStrings, -1) {
		declaredShapes[string(m[1])] = true
	}

	structural := svs_maskTurtleCommentsAndStrings(content, true)
	var matches []llmcheat.Match
	depth := 0
	stmtStart := 0
	for i := 0; i <= len(structural); i++ {
		endOfStmt := false
		if i == len(structural) {
			endOfStmt = i > stmtStart
		} else {
			switch structural[i] {
			case '[', '(':
				depth++
			case ']', ')':
				if depth > 0 {
					depth--
				}
			case '.':
				if depth == 0 && (i+1 == len(structural) || svs_isSpace(structural[i+1])) {
					endOfStmt = true
				}
			}
		}
		if !endOfStmt {
			continue
		}
		stmtStruct := structural[stmtStart:i]
		stmtOrig := noCommentsOrStrings[stmtStart:i]
		if locs := svs_severityRe.FindAllIndex(stmtStruct, -1); len(locs) > 0 && !svs_shapeTypeAnyRe.Match(stmtStruct) {
			subj := svs_leadingSubject(stmtOrig)
			if !declaredShapes[subj] {
				for _, loc := range locs {
					line := uint(1)
					for _, b := range content[:stmtStart+loc[0]] {
						if b == '\n' {
							line++
						}
					}
					matches = append(matches, llmcheat.Match{
						PatternID: svs_patternID,
						Category:  svs_category,
						Path:      path,
						Line:      line,
						Message: "dangling sh:severity attached to non-Shape subject \"" + subj +
							"\" — SHACL validators ignore sh:severity outside a sh:NodeShape/sh:PropertyShape/sh:Shape",
						Severity: llmcheat.SeverityMedium,
					})
				}
			}
		}
		stmtStart = i + 1
	}
	return matches
}

func svs_leadingSubject(stmt []byte) string {
	i := 0
	for i < len(stmt) && svs_isSpace(stmt[i]) {
		i++
	}
	j := i
	for j < len(stmt) && !svs_isSpace(stmt[j]) {
		j++
	}
	return string(stmt[i:j])
}

func svs_isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func svs_maskTurtleCommentsAndStrings(content []byte, maskIRIs bool) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	for i := 0; i < n; {
		switch {
		case out[i] == '#':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case out[i] == '"':
			if i+2 < n && out[i+1] == '"' && out[i+2] == '"' {
				i = svs_maskTurtleDelim(out, i, `"""`)
			} else {
				i = svs_maskTurtleDelim(out, i, `"`)
			}
		case out[i] == '\'':
			if i+2 < n && out[i+1] == '\'' && out[i+2] == '\'' {
				i = svs_maskTurtleDelim(out, i, `'''`)
			} else {
				i = svs_maskTurtleDelim(out, i, `'`)
			}
		case out[i] == '<':
			if maskIRIs {
				out[i] = ' '
				i++
				for i < n {
					if out[i] == '>' {
						out[i] = ' '
						i++
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
					i++
				}
			} else {
				i++
				for i < n && out[i] != '>' {
					i++
				}
				if i < n {
					i++
				}
			}
		default:
			i++
		}
	}
	return out
}

func svs_maskTurtleDelim(out []byte, start int, delim string) int {
	n := len(out)
	dl := len(delim)
	i := start
	for k := 0; k < dl && i < n; k++ {
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	for i < n {
		if out[i] == '\\' && i+1 < n {
			if out[i] != '\n' {
				out[i] = ' '
			}
			if out[i+1] != '\n' {
				out[i+1] = ' '
			}
			i += 2
			continue
		}
		if i+dl <= n && string(out[i:i+dl]) == delim {
			for k := 0; k < dl; k++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			return i
		}
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	return i
}

// ============================================================================
// sparqlselectstarindecisionquery (sssq_)
// ============================================================================
// Package sparqlselectstarindecisionquery implements the
// "sparql-select-star-in-decision-query" llmcheat.Pattern: it flags a
// wildcard "SELECT *" (optionally "SELECT DISTINCT *" / "SELECT REDUCED *")
// projection in a .rq SPARQL query file.
//
// A decision query — one whose result is consumed by a downstream template,
// script, or gate/standing computation — exists precisely to name the exact
// fields that downstream logic depends on. "SELECT *" erases that contract:
// a reviewer can no longer tell, from the query text alone, which bindings
// the consumer actually reads versus which happen to ride along in the
// result set. That is exactly the kind of audit-defeating vagueness this
// tool exists to catch, applied to the semantic-web layer instead of to
// source code.

const (
	sssq_patternID = "sparql-select-star-in-decision-query"
	sssq_category  = "semantic-web-integrity"
)

// selectStarRe matches a SPARQL SELECT clause whose projection is the bare
// wildcard "*", with an optional DISTINCT/REDUCED solution modifier between
// SELECT and the star, case-insensitively, and tolerant of arbitrary
// whitespace (including newlines, since Go's RE2 \s already matches \n) —
// e.g. "SELECT *", "select   *", "SELECT DISTINCT *", or SELECT and * split
// across lines by a formatter. It intentionally requires the literal
// "SELECT" keyword immediately (module whitespace/DISTINCT/REDUCED) before
// the "*", so it does not fire on an aggregate like "SELECT (COUNT(*) AS
// ?c)" — there the character after SELECT's whitespace is "(", not "*".
var sssq_selectStarRe = regexp.MustCompile(`(?i)\bSELECT\b\s*(?:(?:DISTINCT|REDUCED)\s+)?\*`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type sssq_detector struct{}

func init() {
	llmcheat.Register(sssq_detector{})
}

func (sssq_detector) ID() string       { return sssq_patternID }
func (sssq_detector) Category() string { return sssq_category }

// Detect scans .rq files only (any other extension is skipped outright,
// including files with no extension). It first masks out SPARQL line
// comments ("#" to end of line, honoring simple '...'/"..." string-literal
// quoting so a "#" inside a bound string value is never mistaken for a
// comment marker) so that a "SELECT *" appearing only in a comment — e.g.
// documentation explaining why NOT to use it — is never flagged. It then
// finds every wildcard-select occurrence in the remaining (real query)
// text and reports it with a real 1-based line number, computed by
// counting newlines in the original content up to the match's byte offset.
func (d sssq_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rq") {
		return nil
	}
	if len(content) == 0 {
		return nil
	}

	masked := sssq_maskLineComments(content)

	locs := sssq_selectStarRe.FindAllIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}

	matches := make([]llmcheat.Match, 0, len(locs))
	for _, loc := range locs {
		matches = append(matches, llmcheat.Match{
			PatternID: sssq_patternID,
			Category:  sssq_category,
			Path:      path,
			Line:      sssq_lineAt(content, loc[0]),
			Message: `"SELECT *" wildcard projection hides which fields this decision query actually depends on; ` +
				`enumerate the exact variables selected (e.g. "SELECT ?gate ?standing") so a downstream ` +
				`template or script's real dependency on the graph is auditable from the query text alone`,
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

// maskLineComments returns a same-length copy of content with every SPARQL
// line comment ("#" through end of line) overwritten with spaces, while
// leaving every newline byte untouched — so byte offsets and line numbers
// computed against the result stay valid against the original content. A
// "#" is only treated as starting a comment when it appears outside a
// simple '...' or "..." string literal (backslash-escaped quotes inside a
// literal are honored); SPARQL's triple-quoted long-string form is not
// modeled, since decision queries in this repository's convention bind
// short scalar/IRI values, not multi-line literals.
func sssq_maskLineComments(content []byte) []byte {
	out := make([]byte, len(content))
	copy(out, content)

	var inQuote byte
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case inQuote != 0:
			switch {
			case c == '\\' && i+1 < len(out):
				i++ // skip the escaped character
			case c == inQuote:
				inQuote = 0
			case c == '\n':
				inQuote = 0 // defensive: an unterminated literal never masks past its own line
			}
		case c == '\'' || c == '"':
			inQuote = c
		case c == '#':
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		}
	}
	return out
}

// lineAt returns the 1-based line number of the byte at offset in content.
func sssq_lineAt(content []byte, offset int) uint {
	line := uint(1)
	if offset > len(content) {
		offset = len(content)
	}
	for i := 0; i < offset; i++ {
		if content[i] == '\n' {
			line++
		}
	}
	return line
}

// ============================================================================
// sparqlunusedselectvariable (susv_)
// ============================================================================
// Package sparqlunusedselectvariable implements the
// "sparql-unused-select-variable" llmcheat.Pattern: it scans .rq SPARQL
// query files for a non-wildcard SELECT clause that lists a `?var`/`$var`
// projection variable the query's own WHERE clause body never binds. A
// SPARQL SELECT variable that never appears inside WHERE { ... } is a real
// correctness defect — that result column is guaranteed to be unbound
// (empty) for every solution — and is a common artifact of a query that
// was authored by pattern-matching against a shape rather than actually
// run against the graph it claims to describe: the classic
// "looks-plausible, never-executed" shape this tool exists to catch.

const (
	susv_patternID = "sparql-unused-select-variable"
	susv_category  = "semantic-web-integrity"
)

var (
	// selectRe locates the (first, outermost) SELECT keyword. SPARQL
	// keywords are case-insensitive per the grammar, so this matches
	// "SELECT", "Select", "select", etc.
	susv_selectRe = regexp.MustCompile(`(?i)\bSELECT\b`)

	// whereRe locates the WHERE keyword that closes the SELECT clause's
	// variable list. SPARQL also permits an implicit-WHERE form
	// (`SELECT ?x { ... }`, no WHERE keyword) — that form is handled
	// separately by falling back to the first `{` when whereRe finds
	// nothing after SELECT.
	susv_whereRe = regexp.MustCompile(`(?i)\bWHERE\b`)

	// modifierRe strips a single leading DISTINCT or REDUCED solution
	// modifier from the trimmed SELECT-clause text so the wildcard check
	// below isn't fooled by "SELECT DISTINCT * WHERE { ... }".
	susv_modifierRe = regexp.MustCompile(`(?i)^(DISTINCT|REDUCED)\s+`)

	// selectVarRe finds every `?name` / `$name` token inside the SELECT
	// clause text (i.e. between the SELECT keyword and the WHERE clause
	// boundary), capturing the bare name (sigil stripped).
	susv_selectVarRe = regexp.MustCompile(`[?$]([A-Za-z_][A-Za-z0-9_]*)`)

	// asTargetRe finds `AS ?name` / `AS $name` bindings inside the SELECT
	// clause text. A variable introduced this way (e.g.
	// `(COUNT(?item) AS ?itemCount)`) is computed by the SELECT clause
	// itself, not read out of WHERE, so it is legitimately exempt from
	// the "must also appear in WHERE" requirement — flagging it would be
	// a false positive on an extremely common, correct SPARQL idiom.
	susv_asTargetRe = regexp.MustCompile(`(?i)\bAS\s+[?$]([A-Za-z_][A-Za-z0-9_]*)`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type susv_detector struct{}

func init() {
	llmcheat.Register(susv_detector{})
}

func (susv_detector) ID() string       { return susv_patternID }
func (susv_detector) Category() string { return susv_category }

// Detect scans .rq files only. It locates the (first) SELECT clause and its
// WHERE clause body via brace matching, skips wildcard SELECT queries
// ("SELECT *", including with a DISTINCT/REDUCED modifier) as not
// applicable to this pattern, then flags every distinct projection
// variable named in the SELECT clause that never occurs — as `?name` or
// `$name` — anywhere inside the WHERE clause body, except for variables
// bound in the SELECT clause itself via an `AS ?name` expression.
//
// Known scope limits (deliberate, to keep this a real but bounded
// heuristic rather than a full SPARQL parser): only the first top-level
// SELECT ... WHERE { ... } in the file is examined (sufficient for the
// single-query .rq files this project's queries/ directory contains);
// `#`-comments are masked out (replaced with spaces, preserving byte
// offsets and line numbers) while preserving `<...>` IRIs containing '#'
// and quoted string literals; and GROUP BY / ORDER BY / HAVING clauses
// following WHERE are out of scope — this pattern is specifically about
// the SELECT-vs-WHERE binding relationship.
func (susv_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rq") {
		return nil
	}

	src := susv_maskSPARQLComments(string(content))

	selLoc := susv_selectRe.FindStringIndex(src)
	if selLoc == nil {
		return nil
	}
	selectClauseStart := selLoc[1]

	// Locate the WHERE keyword after SELECT, if present, and from there
	// (or from the SELECT clause directly, for the implicit-WHERE form)
	// find the opening '{' of the WHERE body.
	var selectClauseEnd, braceOpen int
	if whereLoc := susv_whereRe.FindStringIndex(src[selectClauseStart:]); whereLoc != nil {
		selectClauseEnd = selectClauseStart + whereLoc[0]
		whereKeywordEnd := selectClauseStart + whereLoc[1]
		rel := strings.IndexByte(src[whereKeywordEnd:], '{')
		if rel == -1 {
			return nil // malformed / unparseable — no false claim
		}
		braceOpen = whereKeywordEnd + rel
	} else {
		rel := strings.IndexByte(src[selectClauseStart:], '{')
		if rel == -1 {
			return nil
		}
		braceOpen = selectClauseStart + rel
		selectClauseEnd = braceOpen
	}

	braceClose := susv_findMatchingBrace(src, braceOpen)
	if braceClose == -1 {
		return nil // unbalanced braces — unparseable, no false claim
	}
	whereBody := src[braceOpen : braceClose+1]

	selectClause := src[selectClauseStart:selectClauseEnd]

	// Wildcard SELECT ("SELECT *" / "SELECT DISTINCT *") is out of scope
	// for this pattern — there is no explicit variable list to check.
	trimmed := susv_modifierRe.ReplaceAllString(strings.TrimSpace(selectClause), "")
	if strings.HasPrefix(strings.TrimSpace(trimmed), "*") {
		return nil
	}

	// Variables bound via "AS ?name" inside the SELECT clause are
	// computed there, not projected from WHERE — exempt by name.
	exempt := map[string]bool{}
	for _, sm := range susv_asTargetRe.FindAllStringSubmatch(selectClause, -1) {
		exempt[sm[1]] = true
	}

	// Collect every distinct variable named in the SELECT clause, in
	// first-appearance order, with the absolute offset (into the full
	// file content) of its first occurrence for line-number reporting.
	var order []string
	firstOffset := map[string]int{}
	for _, m := range susv_selectVarRe.FindAllStringSubmatchIndex(selectClause, -1) {
		name := selectClause[m[2]:m[3]]
		if _, seen := firstOffset[name]; seen {
			continue
		}
		firstOffset[name] = selectClauseStart + m[0]
		order = append(order, name)
	}

	var matches []llmcheat.Match
	for _, name := range order {
		if exempt[name] {
			continue
		}
		whereRefRe := regexp.MustCompile(`[?$]` + regexp.QuoteMeta(name) + `\b`)
		if whereRefRe.MatchString(whereBody) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: susv_patternID,
			Category:  susv_category,
			Path:      path,
			Line:      susv_lineAt(content, firstOffset[name]),
			Message: fmt.Sprintf(
				"SELECT clause projects variable %q but the WHERE clause body never binds it — this result column will always be unbound",
				"?"+name,
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

// maskSPARQLComments returns a copy of src with identical byte length
// where every '#' line comment outside <...> IRIs and quoted literals is
// replaced with spaces (preserving '\n' and '\r' so lineAt offsets stay
// exact).
func susv_maskSPARQLComments(src string) string {
	out := []byte(src)
	inAngle := false
	quote := byte(0)
	triple := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(out) {
				i++
				continue
			}
			if triple {
				if c == quote && i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
					quote = 0
					triple = false
					i += 2
				}
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if inAngle {
			if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			if i+1 < len(out) && out[i+1] != ' ' && out[i+1] != '\t' && out[i+1] != '=' && out[i+1] != '\n' {
				inAngle = true
			}
		case '\'', '"':
			quote = c
			if i+2 < len(out) && out[i+1] == c && out[i+2] == c {
				triple = true
				i += 2
			}
		case '#':
			for i < len(out) && out[i] != '\n' {
				if out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
		}
	}
	return string(out)
}

// findMatchingBrace returns the index of the '}' that closes the '{' at
// openIdx (which must itself be a '{'), accounting for nested braces
// (OPTIONAL/UNION/FILTER NOT EXISTS/etc. blocks inside WHERE all nest
// braces). Returns -1 if the braces are unbalanced.
func susv_findMatchingBrace(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// lineAt returns the 1-based line number of the byte offset in content.
func susv_lineAt(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	return uint(bytes.Count(content[:offset], []byte("\n")) + 1)
}

// ============================================================================
// ttlclaimtriplewithoutreceipt (tctr_)
// ============================================================================
// Package ttlclaimtriplewithoutreceipt implements the
// "ttl-claim-triple-without-receipt" llmcheat.Pattern: it flags an RDF/Turtle
// (.ttl) triple whose predicate or object term looks like a status/standing
// assertion (contains "standing", "status", ":alive", ":verified", or
// ":done", case-insensitive) and whose object literal is one of a small set
// of strong, unqualified claim values ("ALIVE", "true", "verified", "done",
// "complete", case-insensitive, exact match) — but ONLY when the whole graph
// file contains zero mention of "receipt" or "evidence" (case-insensitive)
// anywhere. A graph that asserts a strong standing claim while carrying not
// a single evidence-shaped predicate anywhere in the same file is treated as
// the whole-graph equivalent of an unbacked claim: this mirrors
// ggen-ecosystem's own STANDING.md rule that a crown claim like ALIVE
// requires a receipt chain, projected onto raw Turtle triples rather than
// prose.
//
// This is a coarse, line-oriented Turtle heuristic, not a real RDF parser:
// it recognizes the common `predicate "object"` / `predicate 'object'` /
// `predicate true` adjacency (prefixed-name or <IRI> predicate immediately
// followed by a literal object on the same line), which covers the
// overwhelming majority of hand- or LLM-authored status/standing triples in
// this ecosystem's own ontology files. It deliberately does not attempt to
// track subjects across `;`/`,` predicate-object-list continuations or
// multi-line literals — the evidence gate is file-wide, so a continuation
// line carrying `ex:evidence <...>` still suppresses the match regardless of
// which line the standing triple itself is on.

const (
	tctr_patternID = "ttl-claim-triple-without-receipt"
	tctr_category  = "semantic-web-integrity"
)

// standingKeywords are the substrings (case-insensitive) whose presence in
// either the predicate term or the object term marks a triple as a
// status/standing assertion, per the pattern description.
var tctr_standingKeywords = []string{"standing", "status", ":alive", ":verified", ":done"}

// strongClaimValues are the exact (case-insensitive, whitespace-trimmed)
// object literal values that count as an unqualified strong claim.
var tctr_strongClaimValues = map[string]bool{
	"alive":    true,
	"true":     true,
	"verified": true,
	"done":     true,
	"complete": true,
}

// termPattern matches a Turtle term usable as a predicate: a prefixed name
// (prefix:localname, e.g. "ex:standing") or a full IRI ("<...>").
const tctr_termPattern = `(?:[A-Za-z_][\w-]*:[A-Za-z_][\w.-]*|<[^>]+>)`

// quotedObjectRe matches "<predicate-term> <ws> <quoted-literal>" — the
// common shape of a Turtle triple's tail written on a single line, e.g.
// `ex:standing "ALIVE"` inside `ex:gate9 ex:standing "ALIVE" .`. Group 1 is
// the predicate term; group 2 is a double-quoted literal's content, group 3
// a single-quoted literal's content (exactly one of the two is non-empty
// for any real match — the other is left as "" by Go's regexp package for
// the alternative that did not participate).
var tctr_quotedObjectRe = regexp.MustCompile(`(` + tctr_termPattern + `)\s+(?:"([^"]*)"|'([^']*)')`)

// boolObjectRe matches "<predicate-term> <ws> true|false" — Turtle's bare
// (unquoted) xsd:boolean literal shorthand, e.g. `ex:verified true .`.
var tctr_boolObjectRe = regexp.MustCompile(`(?i)(` + tctr_termPattern + `)\s+\b(true|false)\b`)

// elixirStrongOutcomes are the exact (case-insensitive) hardcoded outcome
// string literals flagged in Elixir standing-chain entry/make constructors.
var tctr_elixirStrongOutcomes = map[string]bool{
	"alive":    true,
	"verified": true,
	"done":     true,
	"complete": true,
}

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type tctr_detector struct{}

func (tctr_detector) ID() string { return tctr_patternID }

func (tctr_detector) Category() string { return tctr_category }

func init() {
	llmcheat.Register(tctr_detector{})
}

// Detect scans:
//   - .ex/.exs files for hardcoded strong standing outcomes (e.g. "ALIVE") inside
//     standing-chain entry/make constructors (checked BEFORE the .ttl-only
//     file-wide "receipt"/"evidence" exemption, because receipt-ledger
//     generators always mention "receipt");
//   - .ttl files for standing-shaped predicates paired with strong-claim
//     object literals when the file contains zero mention of "receipt" or
//     "evidence".
func (tctr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if elixirast.IsElixirFile(path) {
		return tctr_detectElixirStandingGenerator(path, content)
	}
	if !tctr_isTTLPath(path) {
		return nil
	}

	lowerText := strings.ToLower(string(content))
	if strings.Contains(lowerText, "receipt") || strings.Contains(lowerText, "evidence") {
		return nil
	}

	var matches []llmcheat.Match
	for i, line := range tctr_splitLines(content) {
		for _, part := range tctr_extractTripleParts(line) {
			if !tctr_looksLikeStandingAssertion(part.predicate, part.object) {
				continue
			}
			if !tctr_isStrongClaimValue(part.object) {
				continue
			}
			lineNo := uint(i + 1) // 1-based
			matches = append(matches, llmcheat.Match{
				PatternID: tctr_patternID,
				Category:  tctr_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"triple on line %d asserts a strong standing/status claim (predicate %s, object %q) but no line in the file mentions \"receipt\" or \"evidence\"",
					lineNo, part.predicate, part.object,
				),
				Severity: tctr_severityFor(part.object),
			})
		}
	}
	return matches
}

// triplePart is one (predicate, object-literal-text) pair extracted from a
// single line of Turtle.
type tctr_triplePart struct {
	predicate string
	object    string
}

// extractTripleParts finds every predicate-then-literal-object adjacency on
// line, covering both quoted-string and bare-boolean object shapes.
func tctr_extractTripleParts(line string) []tctr_triplePart {
	var out []tctr_triplePart

	for _, m := range tctr_quotedObjectRe.FindAllStringSubmatch(line, -1) {
		obj := m[2]
		if obj == "" {
			obj = m[3]
		}
		out = append(out, tctr_triplePart{predicate: m[1], object: obj})
	}

	for _, m := range tctr_boolObjectRe.FindAllStringSubmatch(line, -1) {
		out = append(out, tctr_triplePart{predicate: m[1], object: m[2]})
	}

	return out
}

// looksLikeStandingAssertion reports whether predicate or object contains
// (case-insensitive) any of standingKeywords.
func tctr_looksLikeStandingAssertion(predicate, object string) bool {
	p := strings.ToLower(predicate)
	o := strings.ToLower(object)
	for _, kw := range tctr_standingKeywords {
		if strings.Contains(p, kw) || strings.Contains(o, kw) {
			return true
		}
	}
	return false
}

// isStrongClaimValue reports whether object, trimmed and lower-cased,
// exactly matches one of strongClaimValues.
func tctr_isStrongClaimValue(object string) bool {
	return tctr_strongClaimValues[strings.ToLower(strings.TrimSpace(object))]
}

// severityFor triages by how close the claimed value is to this
// ecosystem's own crown-claim spelling: an exact "ALIVE" gets the highest
// severity, everything else in the strong-claim set is still a bare,
// unqualified claim but a step down.
func tctr_severityFor(object string) llmcheat.Severity {
	if strings.EqualFold(strings.TrimSpace(object), "alive") {
		return llmcheat.SeverityHigh
	}
	return llmcheat.SeverityMedium
}

// detectElixirStandingGenerator flags Elixir standing-chain generator calls
// (entry/make) that hardcode a strong outcome literal (such as "ALIVE")
// instead of passing a per-pair observed standing variable, using elixirast so
// comments, strings, @doc/@moduledoc, and sigils cannot trigger false positives.
func tctr_detectElixirStandingGenerator(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match
	for _, call := range elixirast.AllCalls(ast) {
		if !tctr_isElixirStandingConstructor(call.Name) {
			continue
		}
		claimed, ok := tctr_hardcodedStandingOutcomeArg(call.ArgsRaw)
		if !ok {
			continue
		}
		lineNo := uint(call.Span.Line)
		if lineNo == 0 {
			lineNo = 1
		}
		matches = append(matches, llmcheat.Match{
			PatternID: tctr_patternID,
			Category:  tctr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"standing-chain outcome on line %d hardcodes %q literal instead of passing an observed per-pair standing variable",
				lineNo, claimed,
			),
			Severity: tctr_severityFor(claimed),
		})
	}
	return matches
}

func tctr_isElixirStandingConstructor(name string) bool {
	return strings.EqualFold(name, "entry") || strings.EqualFold(name, "make")
}

func tctr_hardcodedStandingOutcomeArg(args []string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if !tctr_isElixirOutcomeMarker(args[i]) {
			continue
		}
		if claimed, ok := tctr_parseElixirStrongOutcomeLiteral(args[i+1]); ok {
			return claimed, true
		}
	}
	return "", false
}

func tctr_meaningfulElixirTokens(raw string) []elixirast.Token {
	toks, _ := elixirast.Tokenize(raw)
	out := make([]elixirast.Token, 0, len(toks))
	for _, tok := range toks {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func tctr_isElixirOutcomeMarker(raw string) bool {
	toks := tctr_meaningfulElixirTokens(raw)
	switch len(toks) {
	case 1:
		return (toks[0].Kind == elixirast.TokAtom || toks[0].Kind == elixirast.TokString) &&
			strings.EqualFold(toks[0].Value, "outcome")
	case 2:
		return toks[0].Kind == elixirast.TokOp && toks[0].Value == "@" &&
			toks[1].Kind == elixirast.TokIdent && strings.EqualFold(toks[1].Value, "outcome")
	default:
		return false
	}
}

func tctr_parseElixirStrongOutcomeLiteral(raw string) (string, bool) {
	toks := tctr_meaningfulElixirTokens(raw)
	if len(toks) != 1 || toks[0].Kind != elixirast.TokString {
		return "", false
	}
	val := toks[0].Value
	if !tctr_elixirStrongOutcomes[strings.ToLower(val)] {
		return "", false
	}
	return val, true
}

// isTTLPath reports whether path names a Turtle file by extension.
func tctr_isTTLPath(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".ttl")
}

// splitLines splits content into lines, dropping a trailing '\r' from each
// (so CRLF files behave the same as LF files) and never returning a
// trailing empty line caused solely by a final '\n'.
func tctr_splitLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	if len(raw) > 0 && raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	out := make([]string, len(raw))
	for i, l := range raw {
		out[i] = strings.TrimSuffix(l, "\r")
	}
	return out
}

// ============================================================================
// ttlprefixdeclaredunused (tpdu_)
// ============================================================================
// Package ttlprefixdeclaredunused implements the "ttl-prefix-declared-unused"
// llmcheat.Pattern: it flags Turtle (.ttl) files that declare an @prefix
// whose short name is never used elsewhere in the file as "name:something".
// A prefix block copy-pasted wholesale from another ontology (rdf, rdfs,
// owl, xsd, dc, skos, ...) commonly carries entries nobody in this file
// actually authored a triple against — declared-but-unused boilerplate is a
// concrete, checkable signal of that, distinct from a legitimate but
// currently-empty-of-use prefix a human deliberately reserved.

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	tpdu_patternID = "ttl-prefix-declared-unused"
	tpdu_category  = "semantic-web-integrity"
)

func init() {
	llmcheat.Register(&tpdu_detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type tpdu_detector struct{}

func (d *tpdu_detector) ID() string       { return tpdu_patternID }
func (d *tpdu_detector) Category() string { return tpdu_category }

// prefixDeclRe matches a Turtle "@prefix name: <iri> ." directive and
// captures the short prefix name (the part before the colon). The name
// group is optional so the default/unnamed prefix form "@prefix : <iri> ."
// (a bare colon) is also recognized, capturing an empty string — that
// default prefix is checked for use exactly like any named one, via bare
// ":localname" references elsewhere in the file.
var tpdu_prefixDeclRe = regexp.MustCompile(`^\s*@prefix\s+([A-Za-z_][\w.-]*)?:\s*<[^>]*>\s*\.`)

// sparqlPrefixDeclRe matches a SPARQL "PREFIX name: <iri>" directive
// (case-insensitive, no leading "@" and no trailing ".").
var tpdu_sparqlPrefixDeclRe = regexp.MustCompile(`(?i)^\s*PREFIX\s+([A-Za-z_][\w.-]*)?:\s*<[^>]*>`)

// prefixDecl is one @prefix directive found in the file: its short name and
// the 1-based line it was declared on.
type tpdu_prefixDecl struct {
	name string
	line uint
}

// Detect is a pure function: it gates on .ttl and .rq extensions, then makes
// two passes over the file's lines. The first pass extracts every @prefix
// (.ttl) or PREFIX (.rq) declaration and builds a "body" of the remaining,
// comment-stripped content (declaration text contributes nothing to the body,
// since a directive's own "name:" is not a use of that prefix). The second
// pass checks, per declared name, whether "name:" followed by a
// non-whitespace character ever appears in that body — if it never does, the
// prefix is flagged as declared-but-unused at its declaration line.
func (d *tpdu_detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".ttl" && ext != ".rq" {
		return nil
	}
	isSPARQL := ext == ".rq"

	lines := strings.Split(string(content), "\n")

	var decls []tpdu_prefixDecl
	var body strings.Builder
	body.Grow(len(content))

	for i, rawLine := range lines {
		lineNo := uint(i + 1) //nolint:gosec // i is bounded by len(lines), never near uint overflow

		// Strip trailing "#" comments before matching or accumulating into
		// the usage-scan body, so neither a commented-out @prefix/PREFIX
		// directive nor a prefix name merely mentioned in prose inside a
		// comment is mistaken for a real declaration or a real use.
		codeLine := tpdu_stripLineComment(rawLine)

		if isSPARQL {
			if m := tpdu_sparqlPrefixDeclRe.FindStringSubmatchIndex(codeLine); m != nil {
				name := ""
				if m[2] >= 0 && m[3] >= 0 {
					name = codeLine[m[2]:m[3]]
				}
				decls = append(decls, tpdu_prefixDecl{name: name, line: lineNo})
				// Preserve any query text on the same line after <iri>.
				body.WriteString(codeLine[m[1]:])
				body.WriteByte('\n')
				continue
			}
		} else if m := tpdu_prefixDeclRe.FindStringSubmatch(codeLine); m != nil {
			decls = append(decls, tpdu_prefixDecl{name: m[1], line: lineNo})
			body.WriteByte('\n')
			continue
		}

		body.WriteString(codeLine)
		body.WriteByte('\n')
	}

	if len(decls) == 0 {
		return nil
	}

	bodyStr := body.String()

	var matches []llmcheat.Match
	handled := map[string]bool{}
	for _, dcl := range decls {
		if handled[dcl.name] {
			// A prefix redeclared under the same short name later in the
			// file: only ever report (or clear) it once, at its first
			// declaration, rather than once per repeated directive.
			continue
		}
		handled[dcl.name] = true

		if tpdu_isPrefixUsed(dcl.name, bodyStr) {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: tpdu_patternID,
			Category:  tpdu_category,
			Path:      path,
			Line:      dcl.line,
			Message:   "prefix \"" + dcl.name + ":\" is declared but never used elsewhere in this file — likely copy-pasted ontology scaffolding",
			Severity:  llmcheat.SeverityLow,
		})
	}

	return matches
}

// isPrefixUsed reports whether short prefix name appears as "name:x" (x
// being any non-whitespace character, i.e. the start of a local name)
// somewhere in body, with the occurrence anchored so it cannot be a
// spurious tail-match inside a longer identifier — e.g. declared prefix
// "ex" must not be considered used merely because the unrelated, longer
// prefix "example" appears as "example:Thing" elsewhere in the file. The
// empty name (the default/unnamed prefix, "@prefix : <iri> .") is checked
// the same way: a bare ":x" reference counts as its use.
func tpdu_isPrefixUsed(name, body string) bool {
	usageRe := regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(name) + `:[^\s]`)
	return usageRe.MatchString(body)
}

// stripLineComment returns line with a trailing "#" comment removed,
// honoring Turtle IRIREFs ("<...>", which may legitimately contain a "#"
// fragment separator) and single/double-quoted string literals, so that a
// "#" inside either is not mistaken for the start of a comment. It does not
// attempt to understand triple-quoted (long) string literals or
// line-continuations — a deliberate, documented simplification for a
// heuristic line-scanner, not a full Turtle parser.
func tpdu_stripLineComment(line string) string {
	inAngle := false
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && (inSingle || inDouble) && i+1 < len(line):
			i++ // skip the escaped character
		case c == '<' && !inSingle && !inDouble:
			if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' && line[i+1] != '=' {
				inAngle = true
			}
		case (c == '>' || c == ' ' || c == '\t') && !inSingle && !inDouble && inAngle:
			inAngle = false
		case c == '\'' && !inDouble && !inAngle:
			inSingle = !inSingle
		case c == '"' && !inSingle && !inAngle:
			inDouble = !inDouble
		case c == '#' && !inSingle && !inDouble && !inAngle:
			return line[:i]
		}
	}
	return line
}
