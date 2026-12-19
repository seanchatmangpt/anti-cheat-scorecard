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

// Package nondeterministicsourceindeterministicpath implements the
// "nondeterministic-source-in-deterministic-path" llmcheat.Pattern.
//
// It flags a real-time-or-random call — Go's time.Now(), JavaScript's
// Date.now() or a no-argument new Date(), Math.random(), Python's
// random.random(, Rust's rand::random( or an unseeded rand::thread_rng(), or
// Elixir clock/random calls (Clock.now(), DateTime.utc_now(),
// System.system_time(, etc.) — appearing inside the body of a function whose
// name OR whose immediately preceding doc comment contains "deterministic",
// "reproducible", "hash", or "digest".
//
// For Elixir source files (.ex/.exs), it additionally flags:
//   - :erlang.term_to_binary(...) calls missing the :deterministic option;
//   - unsorted MapSet.to_list() calls in canonical/digest/export/oracle paths;
//   - DateTime.shift_zone(..., "Etc/UTC") with a silent fallback returning the
//     original timestamp on error;
//   - content-addressed digests (:crypto.hash / Digest.hash) incorporating an
//     ambient Clock.now() / unwound_at timestamp without stripping it first. A function that promises determinism/reproducibility by name
// or by doc comment, yet reads the wall clock or a random source in its own
// body, cannot actually keep that promise: two runs of the same function
// over the same input will disagree, which is exactly the kind of silent,
// hard-to-notice provenance defect this category exists to catch.
//
// This is a content-only heuristic scanner, not a real parser for any of
// the four languages it covers, and it deliberately runs on any text
// content it is given rather than gating on filepath.Ext: the pattern's own
// contract lists call shapes from four different languages with no stated
// file-type restriction, so scoping by extension would silently drop real
// coverage for no benefit — a file with none of the recognized function
// shapes simply produces zero candidate regions and therefore zero matches,
// which is the right answer for an irrelevant file too.
//
// Function bodies are located by two simple, well-tested heuristics rather
// than a real AST:
//   - brace-delimited bodies (Go func, Rust fn, JS/TS function declarations
//     and same-line-brace arrow functions): find the function's first
//     opening brace, then track nesting depth until it returns to zero.
//   - indentation-delimited bodies (Python def): the body is every
//     subsequent line indented further than the def line, until a
//     non-blank line at or below that indentation ends it.
//
// A "declaration-only" signature (a Rust trait method or TS interface
// method ending in ';' with no '{' at all) is recognized and treated as
// having no body, rather than misreading the rest of the file as its body.
package nondeterministicsourceindeterministicpath

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID       = "nondeterministic-source-in-deterministic-path"
	patternCategory = "determinism-and-provenance-violation"
)

// keywordRe matches any of the four determinism-promising keywords named in
// the pattern's contract, case-insensitively, as a substring of a function
// name (e.g. "ComputeDeterministicHash") or anywhere in a preceding doc
// comment.
var keywordRe = regexp.MustCompile(`(?i:deterministic|reproducible|hash|digest)`)

// nondeterministicSourceRe matches any of the real-time-or-random call
// shapes named in the pattern's contract. `rand::thread_rng()` is matched
// unconditionally for "unseeded": thread_rng() is, by its own Rust API
// contract, always drawn from OS/thread entropy at call time — a genuinely
// seeded alternative uses a different call shape entirely (e.g.
// StdRng::seed_from_u64(...)), which this regex does not match.
var nondeterministicSourceRe = regexp.MustCompile(
	`time\.Now\(\)` +
		`|Date\.now\(\)` +
		`|new\s+Date\(\s*\)` +
		`|Math\.random\(\)` +
		`|random\.random\(` +
		`|rand::random\(` +
		`|rand::thread_rng\(\)`,
)

// commentLineRe matches a whole source line that is only a comment, in any
// of the four languages' single-line-comment styles: Go/Rust/JS "//" (and
// Rust's "///" doc-comment form, a superset of "//"), Python "#", or a
// continuation/opening line of a "/* ... */" block comment.
var commentLineRe = regexp.MustCompile(`^\s*(?://.*|#.*|/\*.*|\*.*)$`)

// funcHeader describes one recognized function-definition line shape across
// the four languages this pattern's contract names.
type funcHeader struct {
	re        *regexp.Regexp
	nameGroup int  // capture group index (in re's match) holding the function/method name
	indented  bool // true for Python's indentation-delimited body; false for a brace-delimited one
}

var funcHeaders = []funcHeader{
	// Go: func Name(...) ... { / func (recv Type) Name(...) ... {
	{
		re:        regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		nameGroup: 1,
	},
	// Rust: [pub[(...)]] [async] [unsafe] fn name(...) ... { or fn name<T>(...) -> T {
	{
		re:        regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]`),
		nameGroup: 1,
	},
	// JS/TS function declaration: [export] [default] [async] function[*] name(...) {
	{
		re:        regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`),
		nameGroup: 1,
	},
	// JS/TS arrow function bound to a name, with its body opened on the same line:
	// [export] const|let|var name[: Type] = [async] (...) [: Type] => {
	{
		re:        regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{`),
		nameGroup: 1,
	},
	// Python: [async] def name(...):
	{
		re:        regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		nameGroup: 2,
		indented:  true,
	},
}

// region is one located function body, in 1-based inclusive source lines.
type region struct {
	start, end int
}

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans path's content for functions whose name or immediately
// preceding doc comment promises determinism/reproducibility, then scans
// each such function's own body for a nondeterministic-source call. Line
// numbers are 1-based and computed from the actual scanned lines.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := splitLines(content)
	if elixirast.IsElixirFile(path) {
		return detectElixir(path, content, lines)
	}
	n := len(lines)

	var promising []region
	for i := 0; i < n; i++ {
		line := lines[i]
		for _, fh := range funcHeaders {
			m := fh.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}

			name := m[fh.nameGroup]
			doc := precedingDocComment(lines, i)
			if !keywordRe.MatchString(name) && !keywordRe.MatchString(doc) {
				// A recognized function header, but one that makes no
				// determinism/reproducibility promise: not in scope.
				break
			}

			var end int
			if fh.indented {
				end = indentedBodyEnd(lines, i, m[1])
			} else {
				end = braceBodyEnd(lines, i)
			}
			promising = append(promising, region{start: i + 1, end: end})
			break
		}
	}

	if len(promising) == 0 {
		return nil
	}

	var matches []llmcheat.Match
	seen := make(map[int]bool, len(promising))
	for _, r := range promising {
		for ln := r.start; ln <= r.end && ln <= n; ln++ {
			if seen[ln] {
				continue
			}
			line := lines[ln-1]
			loc := nondeterministicSourceRe.FindString(line)
			if loc == "" {
				continue
			}
			seen[ln] = true
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(ln),
				Message: fmt.Sprintf(
					"nondeterministic source %q found inside a function that promises determinism/reproducibility by name or doc comment: %s",
					loc, strings.TrimSpace(line),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// splitLines splits content into its individual lines with line-ending
// characters stripped, the same way bufio.Scanner's default line-splitter
// does, with a raised buffer so one unusually long source line can't cause
// a silent bufio.ErrTooLong scan failure that would make this detector
// miss real matches.
func splitLines(content []byte) []string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

// precedingDocComment walks backward from the line immediately above
// lines[headerIdx], collecting contiguous whole-comment-line text (per
// commentLineRe) until it hits the first line that is not a comment (a
// blank line included) — i.e. the doc comment immediately, contiguously
// preceding the function header, exactly the shape the pattern's own dirty
// example uses. Lines are returned in original top-to-bottom order.
func precedingDocComment(lines []string, headerIdx int) string {
	var parts []string
	for i := headerIdx - 1; i >= 0; i-- {
		if !commentLineRe.MatchString(lines[i]) {
			break
		}
		parts = append([]string{lines[i]}, parts...)
	}
	return strings.Join(parts, "\n")
}

// leadingWhitespaceLen returns the number of leading space/tab characters
// on line. Each tab counts as one column, a heuristic simplification that
// is exact for space-indented sources and still correct as a same-or-more
// / less comparison for consistently tab-indented ones.
func leadingWhitespaceLen(line string) int {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return i
}

// indentedBodyEnd returns the 1-based last line of a Python-style function
// whose def line is lines[headerIdx] with leading indentation indent: every
// following line indented further than indent is body; the first
// non-blank line at or below indent's depth (or end of file) closes it.
func indentedBodyEnd(lines []string, headerIdx int, indent string) int {
	baseIndent := len(indent)
	n := len(lines)
	end := headerIdx + 1 // 1-based; covers a def with no following body lines at all
	for i := headerIdx + 1; i < n; i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			end = i + 1
			continue
		}
		if leadingWhitespaceLen(line) > baseIndent {
			end = i + 1
			continue
		}
		break
	}
	return end
}

// braceBodyEnd returns the 1-based last line of a brace-delimited function
// whose header line is lines[headerIdx]: the line containing the brace that
// closes the header's own first opening brace, tracking nesting depth
// across lines. If the header is a declaration-only signature (no '{'
// before a terminating ';', e.g. a Rust trait method or TS interface
// method) or no opening brace is found within a small lookahead window, the
// region is conservatively just the header line itself — never the rest of
// the file.
func braceBodyEnd(lines []string, headerIdx int) int {
	n := len(lines)
	const maxHeaderLookahead = 20

	braceLine, braceCol := -1, -1
scanHeader:
	for i := headerIdx; i < n && i < headerIdx+maxHeaderLookahead; i++ {
		line := lines[i]
		for j := 0; j < len(line); j++ {
			switch line[j] {
			case '{':
				braceLine, braceCol = i, j
				break scanHeader
			case ';':
				return headerIdx + 1
			}
		}
	}
	if braceLine == -1 {
		return headerIdx + 1
	}

	depth := 0
	started := false
	for i := braceLine; i < n; i++ {
		line := lines[i]
		start := 0
		if i == braceLine {
			start = braceCol
		}
		for j := start; j < len(line); j++ {
			switch line[j] {
			case '{':
				depth++
				started = true
			case '}':
				depth--
				if started && depth == 0 {
					return i + 1
				}
			}
		}
	}
	return n
}

// ---- Elixir support (AST-backed via internal/llmcheat/elixirast) --------

var (
	elixirCanonicalFuncRe   = regexp.MustCompile(`(?i:canonical|deterministic|reproducible|hash|digest|export|oracle|pddl|transpil|serializ|encode)`)
	elixirCanonicalFileRe   = regexp.MustCompile(`(?i:transpiler|oracle|export|canonical|pddl)`)
	elixirReceiptFuncNameRe = regexp.MustCompile(`(?i:receipt|digest|hash)`)
	elixirIdentRe           = regexp.MustCompile(`^[a-z_][a-zA-Z0-9_]*$`)
)

type elixirFuncInfo struct {
	fn  elixirast.FuncDef
	doc string
}

func detectElixir(path string, content []byte, rawLines []string) []llmcheat.Match {
	src := string(content)
	ast := elixirast.Parse(path, src)
	tokens, _ := elixirast.Tokenize(src)
	allFuncs := elixirast.AllFuncs(ast)
	allCalls := elixirast.AllCalls(ast)
	allClauses := dedupeClauses(elixirast.AllClauses(ast, ""))
	docSpans := collectElixirDocAttrSpans(ast)

	n := len(rawLines)
	var matches []llmcheat.Match
	seen := make(map[int]bool)
	emit := func(lineNo int, msg string) {
		if seen[lineNo] || lineNo < 1 || lineNo > n {
			return
		}
		seen[lineNo] = true
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineNo),
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	funcInfos := collectElixirFuncInfos(ast, rawLines)
	funcDocBySpan := make(map[elixirast.Span]string, len(funcInfos))
	for _, info := range funcInfos {
		funcDocBySpan[info.fn.Span] = info.doc
	}

	enclosingFunc := func(sp elixirast.Span) *elixirast.FuncDef {
		var best *elixirast.FuncDef
		for i := range allFuncs {
			fn := &allFuncs[i]
			if !elixirSpanContains(fn.Span, sp) {
				continue
			}
			if best == nil || (fn.Span.EndByte-fn.Span.StartByte) < (best.Span.EndByte-best.Span.StartByte) {
				best = fn
			}
		}
		return best
	}

	// 1. Existing promise-vs-source rule for Elixir def/defp bodies.
	for i := range allFuncs {
		fn := &allFuncs[i]
		doc := funcDocBySpan[fn.Span]
		if !keywordRe.MatchString(fn.Name) && !keywordRe.MatchString(doc) {
			continue
		}
		for _, call := range fn.Calls {
			if !isElixirNondeterministicCall(call) {
				continue
			}
			ln := elixirSpanLine(call.Span)
			emit(ln, fmt.Sprintf(
				"nondeterministic source %q found inside Elixir function %q that promises determinism/reproducibility by name or doc comment: %s",
				elixirCallLabel(call), fn.Name, elixirLineText(rawLines, ln),
			))
		}
	}

	// Index calls by start byte for fast pipe/nesting lookups.
	callByStart := make(map[int][]elixirast.Call, len(allCalls))
	for _, c := range allCalls {
		callByStart[c.Span.StartByte] = append(callByStart[c.Span.StartByte], c)
	}

	// 2. :erlang.term_to_binary(...) without :deterministic option.
	for _, call := range allCalls {
		if call.Receiver != ":erlang" || call.Name != "term_to_binary" {
			continue
		}
		piped := elixirPrecededByPipe(tokens, call.Span.StartByte)
		args := call.ArgsRaw

		missing := false
		switch {
		case len(args) == 0:
			missing = true
		case piped && len(args) == 1:
			opt := strings.TrimSpace(args[0])
			if strings.HasPrefix(opt, "[") && !elixirHasDeterministicOpt(opt) {
				missing = true
			}
		case !piped && len(args) == 1:
			missing = true
		case !piped && len(args) >= 2:
			opt := strings.TrimSpace(args[1])
			if strings.HasPrefix(opt, "[") && !elixirHasDeterministicOpt(opt) {
				missing = true
			}
		}
		if missing {
			ln := elixirSpanLine(call.Span)
			emit(ln, fmt.Sprintf(
				":erlang.term_to_binary called without :deterministic option (map key order is non-deterministic in OTP): %s",
				elixirLineText(rawLines, ln),
			))
		}
	}

	// 3. Unsorted MapSet.to_list() in canonical/digest/export/oracle paths.
	fileIsCanonical := elixirCanonicalFileRe.MatchString(path)
	for _, call := range allCalls {
		if call.Receiver != "MapSet" || call.Name != "to_list" {
			continue
		}
		fn := enclosingFunc(call.Span)
		doc := ""
		if fn != nil {
			doc = funcDocBySpan[fn.Span]
		}
		inCanonical := fileIsCanonical || (fn != nil && (elixirCanonicalFuncRe.MatchString(fn.Name) || elixirCanonicalFuncRe.MatchString(doc)))
		if !inCanonical {
			continue
		}
		if elixirCallPreSorted(tokens, call, allCalls) {
			continue
		}
		if elixirCallPipeSorted(tokens, call, callByStart) {
			continue
		}
		ln := elixirSpanLine(call.Span)
		emit(ln, fmt.Sprintf(
			"unsorted MapSet.to_list() in canonical/digest/export/oracle path (add |> Enum.sort() for deterministic order): %s",
			elixirLineText(rawLines, ln),
		))
	}

	// 4. DateTime.shift_zone(..., "Etc/UTC") with silent error fallback returning original dt.
	for _, call := range allCalls {
		if call.Receiver != "DateTime" || call.Name != "shift_zone" {
			continue
		}
		piped := elixirPrecededByPipe(tokens, call.Span.StartByte)
		tzIdx := 1
		if piped {
			tzIdx = 0
		}
		if len(call.ArgsRaw) <= tzIdx || !elixirArgIsString(call.ArgsRaw[tzIdx], "Etc/UTC") {
			continue
		}
		callFn := enclosingFunc(call.Span)
		callLine := elixirSpanLine(call.Span)
		foundFallback := false
		for _, cl := range allClauses {
			if cl.Kind != "case" && cl.Kind != "else" {
				continue
			}
			if cl.Span.StartByte < call.Span.EndByte {
				continue
			}
			if elixirSpanLine(cl.Span) > callLine+8 {
				continue
			}
			if callFn != nil && !elixirSpanContains(callFn.Span, cl.Span) {
				continue
			}
			if elixirIsSilentShiftZoneFallback(cl) {
				foundFallback = true
				break
			}
		}
		if foundFallback {
			emit(callLine, fmt.Sprintf(
				"DateTime.shift_zone(..., \"Etc/UTC\") silently falls back to the unshifted timestamp on error: %s",
				elixirLineText(rawLines, callLine),
			))
		}
	}

	// 5. Content-addressed digest incorporating ambient Clock.now() / unwound_at.
	clockVars := make(map[string]bool)
	ambientCallsByStart := make(map[int]elixirast.Call)
	for _, call := range allCalls {
		if !isElixirAmbientClockCall(call) {
			continue
		}
		ambientCallsByStart[call.Span.StartByte] = call
		if lhs, ok := elixirAssignLHS(tokens, call.Span.StartByte); ok {
			clockVars[lhs] = true
		}
	}

	hasUnstrippedReceiptHasher := false
	for i := range allFuncs {
		fn := &allFuncs[i]
		if !elixirReceiptFuncNameRe.MatchString(fn.Name) {
			continue
		}
		var hashCalls []elixirast.Call
		for _, call := range fn.Calls {
			if (call.Receiver == ":crypto" || call.Receiver == "Digest") && call.Name == "hash" {
				hashCalls = append(hashCalls, call)
			}
		}
		if len(hashCalls) == 0 {
			continue
		}

		var hashedVars []string
		for _, call := range fn.Calls {
			if call.Receiver != ":erlang" || call.Name != "term_to_binary" {
				continue
			}
			inHash := false
			for _, hc := range hashCalls {
				if elixirSpanContains(hc.Span, call.Span) {
					inHash = true
					break
				}
			}
			if !inHash || len(call.ArgsRaw) == 0 {
				continue
			}
			arg0 := strings.TrimSpace(call.ArgsRaw[0])
			if elixirIdentRe.MatchString(arg0) {
				hashedVars = append(hashedVars, arg0)
			}
		}

		var stripCalls []elixirast.Call
		for _, call := range fn.Calls {
			if isElixirStripUnwoundAtCall(call) {
				stripCalls = append(stripCalls, call)
			}
		}

		stripsTarget := false
		if len(hashedVars) == 0 {
			stripsTarget = len(stripCalls) > 0
		} else {
			stripsTarget = true
			for _, hv := range hashedVars {
				if !elixirVarAssignContainsAnyCall(tokens, fn.Span, hv, stripCalls) {
					stripsTarget = false
					break
				}
			}
		}

		if !stripsTarget {
			hasUnstrippedReceiptHasher = true
			for ti := range tokens {
				tok := tokens[ti]
				if tok.Kind != elixirast.TokKwKey || tok.Value != "unwound_at" {
					continue
				}
				if !elixirSpanContains(fn.Span, tok.Span) || elixirInAnySpan(docSpans, tok.Span) {
					continue
				}
				ln := elixirSpanLine(tok.Span)
				emit(ln, fmt.Sprintf(
					"content-addressed digest in %q incorporates ambient unwound_at timestamp without stripping :unwound_at before hashing: %s",
					fn.Name, elixirLineText(rawLines, ln),
				))
			}
		}
	}

	if hasUnstrippedReceiptHasher {
		for ti := 0; ti < len(tokens); ti++ {
			tok := tokens[ti]
			if tok.Kind != elixirast.TokKwKey || tok.Value != "unwound_at" {
				continue
			}
			if elixirInAnySpan(docSpans, tok.Span) {
				continue
			}
			nextIdx := ti + 1
			if nextIdx >= len(tokens) {
				continue
			}
			next := tokens[nextIdx]
			if next.Kind == elixirast.TokIdent && clockVars[next.Value] {
				if isElixirValueEnd(tokens, nextIdx+1) {
					ln := elixirSpanLine(tok.Span)
					emit(ln, fmt.Sprintf(
						"ambient clock value %q passed as unwound_at into a digest/receipt builder that does not strip :unwound_at before hashing: %s",
						next.Value, elixirLineText(rawLines, ln),
					))
					continue
				}
			}
			if ac, ok := ambientCallsByStart[next.Span.StartByte]; ok {
				ln := elixirSpanLine(tok.Span)
				emit(ln, fmt.Sprintf(
					"ambient clock value %q passed as unwound_at into a digest/receipt builder that does not strip :unwound_at before hashing: %s",
					elixirCallLabel(ac)+"...", elixirLineText(rawLines, ln),
				))
			}
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].Line < matches[j].Line
	})
	return matches
}

func isElixirNondeterministicCall(c elixirast.Call) bool {
	if isElixirAmbientClockCall(c) {
		return true
	}
	switch c.Receiver {
	case "System":
		return c.Name == "monotonic_time" || c.Name == "unique_integer"
	case ":os":
		return c.Name == "system_time"
	case ":erlang":
		return c.Name == "system_time" || c.Name == "monotonic_time"
	case ":rand":
		return c.Name == "uniform"
	case ":crypto":
		return c.Name == "strong_rand_bytes"
	default:
		return false
	}
}

func isElixirAmbientClockCall(c elixirast.Call) bool {
	if (c.Receiver == "Clock" || strings.HasSuffix(c.Receiver, ".Clock")) && c.Name == "now" {
		return true
	}
	switch c.Receiver {
	case "DateTime", "NaiveDateTime":
		return c.Name == "utc_now"
	case "System":
		return c.Name == "system_time"
	default:
		return false
	}
}

func isElixirStripUnwoundAtCall(c elixirast.Call) bool {
	if c.Receiver != "Map" || (c.Name != "delete" && c.Name != "drop") {
		return false
	}
	for _, arg := range c.ArgsRaw {
		if elixirHasAtom(arg, "unwound_at") {
			return true
		}
	}
	return false
}

func isElixirOrderIndependentCall(c elixirast.Call, includeBoolPreds bool) bool {
	switch c.Receiver {
	case "Enum":
		switch c.Name {
		case "sort", "sort_by", "count", "sum", "min", "max":
			return true
		case "any?", "all?":
			return includeBoolPreds
		}
	case "MapSet":
		return c.Name == "new"
	case "":
		return c.Name == "strict_sort" || c.Name == "length"
	}
	return false
}

func elixirCallLabel(c elixirast.Call) string {
	if c.Receiver != "" {
		return c.Receiver + "." + c.Name + "("
	}
	return c.Name + "("
}

func elixirSpanLine(sp elixirast.Span) int {
	if sp.Line > 0 {
		return sp.Line
	}
	return 1
}

func elixirLineText(rawLines []string, lineNo int) string {
	if lineNo < 1 || lineNo > len(rawLines) {
		return ""
	}
	return strings.TrimSpace(rawLines[lineNo-1])
}

func elixirSpanContains(outer, inner elixirast.Span) bool {
	if outer.EndByte > outer.StartByte && inner.EndByte >= inner.StartByte {
		return inner.StartByte >= outer.StartByte && inner.EndByte <= outer.EndByte
	}
	return false
}

func elixirInAnySpan(spans []elixirast.Span, target elixirast.Span) bool {
	for _, sp := range spans {
		if elixirSpanContains(sp, target) {
			return true
		}
	}
	return false
}

func dedupeClauses(clauses []elixirast.Clause) []elixirast.Clause {
	seen := make(map[elixirast.Span]bool, len(clauses))
	out := make([]elixirast.Clause, 0, len(clauses))
	for _, cl := range clauses {
		if seen[cl.Span] {
			continue
		}
		seen[cl.Span] = true
		out = append(out, cl)
	}
	return out
}

func collectElixirDocAttrSpans(ast *elixirast.AST) []elixirast.Span {
	var spans []elixirast.Span
	add := func(attrs []elixirast.Attr) {
		for _, a := range attrs {
			switch a.Name {
			case "doc", "moduledoc", "typedoc", "shortdoc":
				spans = append(spans, a.Span)
			}
		}
	}
	add(ast.Attrs)
	for _, mod := range elixirast.AllModules(ast) {
		add(mod.Attrs)
	}
	return spans
}

func collectElixirFuncInfos(ast *elixirast.AST, rawLines []string) []elixirFuncInfo {
	var out []elixirFuncInfo
	collectScope := func(funcs []elixirast.FuncDef, attrs []elixirast.Attr) {
		for i, fn := range funcs {
			prevEnd := 0
			if i > 0 {
				prevEnd = funcs[i-1].Span.EndByte
			}
			var docParts []string
			for _, a := range attrs {
				if a.Name != "doc" {
					continue
				}
				if a.Span.StartByte >= prevEnd && a.Span.EndByte <= fn.Span.StartByte {
					docParts = append(docParts, a.RawValue)
				}
			}
			if comment := elixirPrecedingLineComments(rawLines, elixirSpanLine(fn.Span)-1); comment != "" {
				docParts = append(docParts, comment)
			}
			out = append(out, elixirFuncInfo{
				fn:  fn,
				doc: strings.Join(docParts, "\n"),
			})
		}
	}
	collectScope(ast.TopLevelFuncs, ast.Attrs)
	for _, mod := range elixirast.AllModules(ast) {
		collectScope(mod.Funcs, mod.Attrs)
	}
	return out
}

// elixirPrecedingLineComments collects contiguous # comments (skipping @spec/@impl
// lines between comment lines and def) immediately above rawLines[headerIdx].
func elixirPrecedingLineComments(rawLines []string, headerIdx int) string {
	var parts []string
	for i := headerIdx - 1; i >= 0 && i < len(rawLines); i-- {
		trimmed := strings.TrimSpace(rawLines[i])
		if strings.HasPrefix(trimmed, "#") {
			parts = append([]string{rawLines[i]}, parts...)
			continue
		}
		if strings.HasPrefix(trimmed, "@spec") || strings.HasPrefix(trimmed, "@impl") {
			continue
		}
		break
	}
	return strings.Join(parts, "\n")
}

func elixirHasDeterministicOpt(opt string) bool {
	return elixirHasAtom(opt, "deterministic")
}

func elixirHasAtom(expr, atomName string) bool {
	toks, _ := elixirast.Tokenize(expr)
	for _, tok := range toks {
		if tok.Kind == elixirast.TokAtom && tok.Value == atomName {
			return true
		}
	}
	return false
}

func elixirArgIsString(arg, want string) bool {
	toks, _ := elixirast.Tokenize(arg)
	var nonNL []elixirast.Token
	for _, tok := range toks {
		if tok.Kind == elixirast.TokEOF || tok.Kind == elixirast.TokNewline {
			continue
		}
		nonNL = append(nonNL, tok)
	}
	return len(nonNL) == 1 && nonNL[0].Kind == elixirast.TokString && nonNL[0].Value == want
}

func elixirTokenIndexAtOrAfter(tokens []elixirast.Token, byteOffset int) int {
	return sort.Search(len(tokens), func(i int) bool {
		return tokens[i].Span.StartByte >= byteOffset
	})
}

func elixirPrecededByPipe(tokens []elixirast.Token, startByte int) bool {
	idx := elixirTokenIndexAtOrAfter(tokens, startByte) - 1
	for idx >= 0 && tokens[idx].Kind == elixirast.TokNewline {
		idx--
	}
	return idx >= 0 && tokens[idx].Kind == elixirast.TokOp && tokens[idx].Value == "|>"
}

func elixirCallPreSorted(tokens []elixirast.Token, target elixirast.Call, allCalls []elixirast.Call) bool {
	idx := elixirTokenIndexAtOrAfter(tokens, target.Span.StartByte) - 1
	for idx >= 0 && tokens[idx].Kind == elixirast.TokNewline {
		idx--
	}
	if idx < 0 || tokens[idx].Kind != elixirast.TokLParen {
		return false
	}
	parenStart := tokens[idx].Span.StartByte
	for _, w := range allCalls {
		if !isElixirOrderIndependentCall(w, false) {
			continue
		}
		if w.Span.StartByte >= parenStart || w.Span.EndByte < target.Span.EndByte {
			continue
		}
		// Advance past w's dotted receiver/name tokens to verify tokens[idx] is w's own '('.
		wi := elixirTokenIndexAtOrAfter(tokens, w.Span.StartByte)
		for wi < len(tokens) {
			tk := tokens[wi].Kind
			if tk == elixirast.TokAlias || tk == elixirast.TokAtom || tk == elixirast.TokIdent ||
				tk == elixirast.TokKeyword || tk == elixirast.TokNewline ||
				(tk == elixirast.TokOp && tokens[wi].Value == ".") {
				wi++
				continue
			}
			break
		}
		if wi == idx {
			return true
		}
	}
	return false
}

func elixirCallPipeSorted(tokens []elixirast.Token, target elixirast.Call, callByStart map[int][]elixirast.Call) bool {
	curEnd := target.Span.EndByte
	for stage := 0; stage < 3; stage++ {
		idx := elixirTokenIndexAtOrAfter(tokens, curEnd)
		for idx < len(tokens) && tokens[idx].Kind == elixirast.TokNewline {
			idx++
		}
		if idx >= len(tokens) || tokens[idx].Kind != elixirast.TokOp || tokens[idx].Value != "|>" {
			return false
		}
		idx++
		for idx < len(tokens) && tokens[idx].Kind == elixirast.TokNewline {
			idx++
		}
		if idx >= len(tokens) {
			return false
		}
		nextCalls := callByStart[tokens[idx].Span.StartByte]
		if len(nextCalls) == 0 {
			return false
		}
		// Prefer the longest matching call starting at this token (e.g. Enum.sort).
		next := nextCalls[0]
		for _, c := range nextCalls[1:] {
			if c.Span.EndByte > next.Span.EndByte {
				next = c
			}
		}
		if isElixirOrderIndependentCall(next, true) {
			return true
		}
		curEnd = next.Span.EndByte
	}
	return false
}

func elixirIsSilentShiftZoneFallback(cl elixirast.Clause) bool {
	patToks, _ := elixirast.Tokenize(cl.Pattern)
	pat := stripTokenNoise(patToks)
	isErrPat := len(pat) == 1 && pat[0].Kind == elixirast.TokIdent && pat[0].Value == "_"
	if !isErrPat && len(pat) >= 4 &&
		pat[0].Kind == elixirast.TokLBrace &&
		pat[1].Kind == elixirast.TokAtom && pat[1].Value == "error" &&
		pat[2].Kind == elixirast.TokComma &&
		pat[len(pat)-1].Kind == elixirast.TokRBrace {
		isErrPat = true
	}
	if !isErrPat {
		return false
	}

	bodyToks, _ := elixirast.Tokenize(cl.BodyText)
	body := stripTokenNoise(bodyToks)
	var retIdent string
	switch {
	case len(body) == 1 && body[0].Kind == elixirast.TokIdent:
		retIdent = body[0].Value
	case len(body) == 5 &&
		body[0].Kind == elixirast.TokLBrace &&
		body[1].Kind == elixirast.TokAtom && body[1].Value == "ok" &&
		body[2].Kind == elixirast.TokComma &&
		body[3].Kind == elixirast.TokIdent &&
		body[4].Kind == elixirast.TokRBrace:
		retIdent = body[3].Value
	default:
		return false
	}
	switch retIdent {
	case "nil", "true", "false", "raise", "throw", "exit", "error":
		return false
	default:
		return true
	}
}

func stripTokenNoise(toks []elixirast.Token) []elixirast.Token {
	out := make([]elixirast.Token, 0, len(toks))
	for _, tok := range toks {
		if tok.Kind == elixirast.TokEOF || tok.Kind == elixirast.TokNewline {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func elixirAssignLHS(tokens []elixirast.Token, callStartByte int) (string, bool) {
	idx := elixirTokenIndexAtOrAfter(tokens, callStartByte)
	// Walk backward within the current statement to find a top-level '='.
	for i := idx - 1; i >= 0; i-- {
		tok := tokens[i]
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokSemi {
			break
		}
		if tok.Kind == elixirast.TokOp && tok.Value == "=" {
			if i-1 >= 0 && tokens[i-1].Kind == elixirast.TokIdent {
				return tokens[i-1].Value, true
			}
			return "", false
		}
	}
	return "", false
}

func elixirVarAssignContainsAnyCall(tokens []elixirast.Token, fnSpan elixirast.Span, varName string, calls []elixirast.Call) bool {
	if len(calls) == 0 {
		return false
	}
	startIdx := elixirTokenIndexAtOrAfter(tokens, fnSpan.StartByte)
	for i := startIdx; i < len(tokens) && tokens[i].Span.StartByte < fnSpan.EndByte; i++ {
		tok := tokens[i]
		if tok.Kind != elixirast.TokIdent || tok.Value != varName {
			continue
		}
		if i+1 >= len(tokens) || tokens[i+1].Kind != elixirast.TokOp || tokens[i+1].Value != "=" {
			continue
		}
		if i > 0 {
			prev := tokens[i-1]
			isStmtStart := prev.Kind == elixirast.TokNewline || prev.Kind == elixirast.TokSemi ||
				(prev.Kind == elixirast.TokKeyword && prev.Value == "do") ||
				(prev.Kind == elixirast.TokOp && prev.Value == "->")
			if !isStmtStart {
				continue
			}
		}
		// Walk RHS tokens until statement end at delimiter depth 0.
		rhsStart := tokens[i+1].Span.EndByte
		rhsEnd := rhsStart
		depth := 0
		for j := i + 2; j < len(tokens) && tokens[j].Span.StartByte < fnSpan.EndByte; j++ {
			t := tokens[j]
			if t.Kind == elixirast.TokEOF {
				break
			}
			if depth == 0 {
				if t.Kind == elixirast.TokNewline || t.Kind == elixirast.TokSemi ||
					(t.Kind == elixirast.TokKeyword && t.Value == "end") {
					break
				}
			}
			switch t.Kind {
			case elixirast.TokLParen, elixirast.TokLBracket, elixirast.TokLBrace:
				depth++
			case elixirast.TokRParen, elixirast.TokRBracket, elixirast.TokRBrace:
				if depth > 0 {
					depth--
				}
			}
			rhsEnd = t.Span.EndByte
		}
		for _, c := range calls {
			if c.Span.StartByte >= rhsStart && c.Span.EndByte <= rhsEnd {
				return true
			}
		}
	}
	return false
}

func isElixirValueEnd(tokens []elixirast.Token, idx int) bool {
	if idx >= len(tokens) {
		return true
	}
	switch tokens[idx].Kind {
	case elixirast.TokEOF, elixirast.TokNewline, elixirast.TokSemi, elixirast.TokComma,
		elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
		return true
	default:
		return false
	}
}

func init() {
	llmcheat.Register(detector{})
}
