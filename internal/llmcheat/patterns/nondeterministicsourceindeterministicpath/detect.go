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
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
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
	if isElixirFile(path) {
		return detectElixir(path, lines)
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

// ---- Elixir support -----------------------------------------------------

var (
	elixirFuncHeaderRe = regexp.MustCompile(`^(\s*)defp?\s+([a-z_][a-zA-Z0-9_?!]*)\s*(?:\(|,|do\b)`)
	elixirSourceRe     = regexp.MustCompile(
		`(?:[A-Z][A-Za-z0-9_.]*\.)?Clock\.now\(` +
			`|DateTime\.utc_now\(` +
			`|NaiveDateTime\.utc_now\(` +
			`|System\.(?:system_time|monotonic_time|unique_integer)\(` +
			`|:os\.system_time\(` +
			`|:erlang\.(?:system_time|monotonic_time)\(` +
			`|:rand\.uniform\(` +
			`|:crypto\.strong_rand_bytes\(`,
	)
	elixirDoKeywordRe       = regexp.MustCompile(`\bdo\b`)
	elixirBlockOpenRe       = regexp.MustCompile(`\b(?:do|fn)\b`)
	elixirBlockCloseRe      = regexp.MustCompile(`\bend\b`)
	elixirTermToBinaryRe    = regexp.MustCompile(`:erlang\.term_to_binary\(`)
	elixirDetOptRe          = regexp.MustCompile(`:deterministic(?:[^A-Za-z0-9_?!]|$)`)
	elixirMapSetToListRe    = regexp.MustCompile(`MapSet\.to_list\(`)
	elixirCanonicalFuncRe   = regexp.MustCompile(`(?i:canonical|deterministic|reproducible|hash|digest|export|oracle|pddl|transpil|serializ|encode)`)
	elixirCanonicalFileRe   = regexp.MustCompile(`(?i:transpiler|oracle|export|canonical|pddl)`)
	elixirPreSortedRe       = regexp.MustCompile(`(?:Enum\.sort(?:_by)?|strict_sort|length|Enum\.count|MapSet\.new|Enum\.sum|Enum\.min|Enum\.max)\(\s*$`)
	elixirPostSortedRe      = regexp.MustCompile(`\|>\s*(?:Enum\.sort(?:_by)?|strict_sort|length|Enum\.count|MapSet\.new|Enum\.sum|Enum\.min|Enum\.max|Enum\.any\?|Enum\.all\?)\b`)
	elixirShiftZoneRe       = regexp.MustCompile(`DateTime\.shift_zone\(`)
	elixirSilentFallbackRe  = regexp.MustCompile(`(?:\{:error\s*,\s*[^}]*\}|\b_)\s*->\s*(?:\{:ok\s*,\s*([a-z_][a-zA-Z0-9_]*)\s*\}|([a-z_][a-zA-Z0-9_]*))\s*(?:;|\bend\b|$)`)
	elixirClockAssignRe     = regexp.MustCompile(`^\s*([a-z_][a-zA-Z0-9_]*)\s*=\s*.*(?:(?:[A-Z][A-Za-z0-9_.]*\.)?Clock\.now\(|DateTime\.utc_now\(|NaiveDateTime\.utc_now\(|System\.system_time\()`)
	elixirHashCallRe        = regexp.MustCompile(`(?::crypto\.hash\(|Digest\.hash\()`)
	elixirHashTermVarRe     = regexp.MustCompile(`(?::crypto\.hash|Digest\.hash)\([^)]*:erlang\.term_to_binary\(\s*([a-z_][a-zA-Z0-9_]*)`)
	elixirStripUnwoundAtRe  = regexp.MustCompile(`Map\.(?:delete|drop)\([^)]*:unwound_at\b`)
	elixirUnwoundAtFieldRe  = regexp.MustCompile(`\bunwound_at:\s*([A-Za-z0-9_.:()]+)`)
	elixirReceiptFuncNameRe = regexp.MustCompile(`(?i:receipt|digest|hash)`)
)

func isElixirFile(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".ex") || strings.HasSuffix(lower, ".exs")
}

// elixirFunc describes one located Elixir def/defp block.
type elixirFunc struct {
	name  string
	doc   string
	start int // 1-based inclusive
	end   int // 1-based inclusive
}

// elixirCodeLines masks out Elixir heredoc lines (""" ... """) and strips
// inline # comments outside quoted strings, preserving 1:1 line numbering.
func elixirCodeLines(lines []string) []string {
	out := make([]string, len(lines))
	inHeredoc := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if inHeredoc {
			out[i] = ""
			if strings.HasSuffix(trimmed, `"""`) || trimmed == `"""` {
				inHeredoc = false
			}
			continue
		}
		if idx := strings.Index(line, `"""`); idx >= 0 {
			before := stripElixirComment(line[:idx])
			out[i] = before
			rest := line[idx+3:]
			if !strings.Contains(rest, `"""`) {
				inHeredoc = true
			}
			continue
		}
		out[i] = stripElixirComment(line)
	}
	return out
}

// stripElixirComment removes a trailing # comment that is outside single/double
// quoted string literals.
func stripElixirComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inDouble || inSingle) && c == '\\' {
			escaped = true
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inDouble && !inSingle && c == '#' {
			return line[:i]
		}
	}
	return line
}

// stripElixirStrings replaces contents of quoted strings with empty quotes so
// keyword counters (do/fn/end) do not react to words inside string literals.
func stripElixirStrings(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inDouble || inSingle) && c == '\\' {
			escaped = true
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if inDouble || inSingle {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// elixirPrecedingDoc collects contiguous #, @spec, @impl, and @doc annotations
// (including @doc """...""" heredoc blocks) directly preceding lines[headerIdx].
func elixirPrecedingDoc(lines []string, headerIdx int) string {
	var parts []string
	inHeredoc := false
	for i := headerIdx - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if inHeredoc {
			parts = append([]string{lines[i]}, parts...)
			if strings.HasPrefix(trimmed, "@doc") || strings.HasPrefix(trimmed, "@moduledoc") || strings.HasPrefix(trimmed, `"""`) {
				inHeredoc = false
			}
			continue
		}
		if trimmed == "" {
			if len(parts) > 0 && strings.HasPrefix(strings.TrimSpace(parts[0]), "@") {
				// Allow one blank line between @doc and @spec/@impl if already inside attr block.
				continue
			}
			break
		}
		if strings.HasSuffix(trimmed, `"""`) && !strings.HasPrefix(trimmed, "@doc") {
			parts = append([]string{lines[i]}, parts...)
			if strings.Count(trimmed, `"""`) == 1 {
				inHeredoc = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "@doc") ||
			strings.HasPrefix(trimmed, "@spec") ||
			strings.HasPrefix(trimmed, "@impl") {
			parts = append([]string{lines[i]}, parts...)
			continue
		}
		break
	}
	return strings.Join(parts, "\n")
}

func elixirDoBlockEnd(codeLines []string, doLine int) int {
	n := len(codeLines)
	depth := 0
	for i := doLine; i < n; i++ {
		s := stripElixirStrings(codeLines[i])
		// Count standalone `do` (not `do:`) and `fn` tokens as openers.
		for _, loc := range elixirBlockOpenRe.FindAllStringIndex(s, -1) {
			if s[loc[0]:loc[1]] == "do" && loc[1] < len(s) && s[loc[1]] == ':' {
				continue
			}
			depth++
		}
		for range elixirBlockCloseRe.FindAllStringIndex(s, -1) {
			depth--
			if depth <= 0 {
				return i + 1
			}
		}
	}
	return n
}

func parseElixirFuncs(rawLines, codeLines []string) []elixirFunc {
	var funcs []elixirFunc
	n := len(codeLines)
	for i := 0; i < n; i++ {
		m := elixirFuncHeaderRe.FindStringSubmatch(codeLines[i])
		if m == nil {
			continue
		}
		indent, name := m[1], m[2]
		doc := elixirPrecedingDoc(rawLines, i)

		// Detect keyword `do:` vs block `do` within a small lookahead window.
		end := -1
		for j := i; j < n && j < i+6; j++ {
			s := stripElixirStrings(codeLines[j])
			if strings.Contains(s, "do:") {
				end = indentedBodyEnd(codeLines, i, indent)
				break
			}
			hasDoBlock := false
			for _, loc := range elixirDoKeywordRe.FindAllStringIndex(s, -1) {
				if loc[1] < len(s) && s[loc[1]] == ':' {
					continue
				}
				hasDoBlock = true
				break
			}
			if hasDoBlock {
				end = elixirDoBlockEnd(codeLines, j)
				break
			}
		}
		if end == -1 {
			// Guard/header-only clause or single-line expression without body keyword.
			end = i + 1
		}
		funcs = append(funcs, elixirFunc{name: name, doc: doc, start: i + 1, end: end})
	}
	return funcs
}

// extractCallArgs extracts the balanced argument list starting at openIdx
// (which must point to '(' in lines[lineIdx]), joining up to maxLines
// continuation lines from codeLines. Returns (args, ok).
func extractCallArgs(codeLines []string, lineIdx, openIdx int) ([]string, bool) {
	if lineIdx >= len(codeLines) || openIdx >= len(codeLines[lineIdx]) || codeLines[lineIdx][openIdx] != '(' {
		return nil, false
	}
	const maxLookahead = 10
	depth := 0
	var argBuf strings.Builder
	var args []string
	inDouble := false
	inSingle := false
	escaped := false
	started := false

	for li := lineIdx; li < len(codeLines) && li < lineIdx+maxLookahead; li++ {
		line := codeLines[li]
		start := 0
		if li == lineIdx {
			start = openIdx
		}
		for ci := start; ci < len(line); ci++ {
			c := line[ci]
			if escaped {
				if started {
					argBuf.WriteByte(c)
				}
				escaped = false
				continue
			}
			if (inDouble || inSingle) && c == '\\' {
				if started {
					argBuf.WriteByte(c)
				}
				escaped = true
				continue
			}
			if !inSingle && c == '"' {
				inDouble = !inDouble
				if started {
					argBuf.WriteByte(c)
				}
				continue
			}
			if !inDouble && c == '\'' {
				inSingle = !inSingle
				if started {
					argBuf.WriteByte(c)
				}
				continue
			}
			if inDouble || inSingle {
				if started {
					argBuf.WriteByte(c)
				}
				continue
			}

			switch c {
			case '(', '[', '{':
				if !started && c == '(' {
					started = true
					depth = 1
					continue
				}
				depth++
				argBuf.WriteByte(c)
			case ')', ']', '}':
				depth--
				if depth == 0 && c == ')' {
					last := strings.TrimSpace(argBuf.String())
					if len(args) > 0 || last != "" {
						args = append(args, last)
					}
					return args, true
				}
				argBuf.WriteByte(c)
			case ',':
				if depth == 1 {
					args = append(args, strings.TrimSpace(argBuf.String()))
					argBuf.Reset()
				} else {
					argBuf.WriteByte(c)
				}
			default:
				argBuf.WriteByte(c)
			}
		}
		if started {
			argBuf.WriteByte(' ')
		}
	}
	return nil, false
}

func detectElixir(path string, rawLines []string) []llmcheat.Match {
	codeLines := elixirCodeLines(rawLines)
	funcs := parseElixirFuncs(rawLines, codeLines)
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

	// 1. Existing promise-vs-source rule for Elixir def/defp bodies.
	for _, fn := range funcs {
		if !keywordRe.MatchString(fn.name) && !keywordRe.MatchString(fn.doc) {
			continue
		}
		for ln := fn.start; ln <= fn.end && ln <= n; ln++ {
			if loc := elixirSourceRe.FindString(codeLines[ln-1]); loc != "" {
				emit(ln, fmt.Sprintf(
					"nondeterministic source %q found inside Elixir function %q that promises determinism/reproducibility by name or doc comment: %s",
					loc, fn.name, strings.TrimSpace(rawLines[ln-1]),
				))
			}
		}
	}

	// 2. :erlang.term_to_binary(...) without :deterministic option.
	for i, line := range codeLines {
		idxs := elixirTermToBinaryRe.FindAllStringIndex(line, -1)
		for _, idx := range idxs {
			openIdx := idx[1] - 1
			args, ok := extractCallArgs(codeLines, i, openIdx)
			if !ok {
				continue
			}
			before := strings.TrimSpace(line[:idx[0]])
			piped := strings.HasSuffix(before, "|>")

			missing := false
			switch {
			case len(args) == 0:
				missing = true
			case piped && len(args) == 1:
				opt := strings.TrimSpace(args[0])
				if strings.HasPrefix(opt, "[") && !elixirDetOptRe.MatchString(opt) {
					missing = true
				}
			case !piped && len(args) == 1:
				missing = true
			case !piped && len(args) >= 2:
				opt := strings.TrimSpace(args[1])
				if strings.HasPrefix(opt, "[") && !elixirDetOptRe.MatchString(opt) {
					missing = true
				}
			}
			if missing {
				emit(i+1, fmt.Sprintf(
					":erlang.term_to_binary called without :deterministic option (map key order is non-deterministic in OTP): %s",
					strings.TrimSpace(rawLines[i]),
				))
			}
		}
	}

	// 3. Unsorted MapSet.to_list() in canonical/digest/export/oracle paths.
	fileIsCanonical := elixirCanonicalFileRe.MatchString(path)
	funcAtLine := make([]*elixirFunc, n+1)
	for fi := range funcs {
		for ln := funcs[fi].start; ln <= funcs[fi].end && ln <= n; ln++ {
			funcAtLine[ln] = &funcs[fi]
		}
	}
	for i, line := range codeLines {
		idx := elixirMapSetToListRe.FindStringIndex(line)
		if idx == nil {
			continue
		}
		fn := funcAtLine[i+1]
		inCanonical := fileIsCanonical || (fn != nil && (elixirCanonicalFuncRe.MatchString(fn.name) || elixirCanonicalFuncRe.MatchString(fn.doc)))
		if !inCanonical {
			continue
		}
		if elixirPreSortedRe.MatchString(line[:idx[0]]) {
			continue
		}
		if elixirPipeChainSorted(codeLines, i, idx[1]) {
			continue
		}
		emit(i+1, fmt.Sprintf(
			"unsorted MapSet.to_list() in canonical/digest/export/oracle path (add |> Enum.sort() for deterministic order): %s",
			strings.TrimSpace(rawLines[i]),
		))
	}

	// 4. DateTime.shift_zone(..., "Etc/UTC") with silent error fallback returning original dt.
	for i, line := range codeLines {
		if !elixirShiftZoneRe.MatchString(line) {
			continue
		}
		callWindow := joinLinesWindow(codeLines, i, 3)
		if !strings.Contains(callWindow, `"Etc/UTC"`) {
			continue
		}
		// Inspect current line and next 8 lines for `{:error, _} -> dt` or `_ -> dt`.
		foundFallback := false
		for j := i; j < n && j <= i+8; j++ {
			fm := elixirSilentFallbackRe.FindStringSubmatch(codeLines[j])
			if fm != nil {
				retVar := fm[1]
				if retVar == "" {
					retVar = fm[2]
				}
				switch retVar {
				case "nil", "true", "false", "raise", "throw", "exit", "error":
				default:
					foundFallback = true
				}
			}
			if foundFallback {
				break
			}
			if j > i && strings.TrimSpace(codeLines[j]) == "end" {
				break
			}
		}
		if foundFallback {
			emit(i+1, fmt.Sprintf(
				"DateTime.shift_zone(..., \"Etc/UTC\") silently falls back to the unshifted timestamp on error: %s",
				strings.TrimSpace(rawLines[i]),
			))
		}
	}

	// 5. Content-addressed digest incorporating ambient Clock.now() / unwound_at.
	clockVars := make(map[string]bool)
	for _, line := range codeLines {
		if m := elixirClockAssignRe.FindStringSubmatch(line); m != nil {
			clockVars[m[1]] = true
		}
	}

	hasUnstrippedReceiptHasher := false
	for _, fn := range funcs {
		if !elixirReceiptFuncNameRe.MatchString(fn.name) {
			continue
		}
		hasHash := false
		stripsTarget := false
		var hashedVars []string
		for ln := fn.start; ln <= fn.end && ln <= n; ln++ {
			cl := codeLines[ln-1]
			if elixirHashCallRe.MatchString(cl) {
				hasHash = true
				if hm := elixirHashTermVarRe.FindStringSubmatch(cl); hm != nil {
					hashedVars = append(hashedVars, hm[1])
				}
			}
		}
		if !hasHash {
			continue
		}
		if len(hashedVars) == 0 {
			for ln := fn.start; ln <= fn.end && ln <= n; ln++ {
				if elixirStripUnwoundAtRe.MatchString(codeLines[ln-1]) {
					stripsTarget = true
					break
				}
			}
		} else {
			stripsTarget = true
			for _, hv := range hashedVars {
				if !varAssignmentStripsUnwoundAt(codeLines, fn.start, fn.end, hv) {
					stripsTarget = false
					break
				}
			}
		}
		if !stripsTarget {
			hasUnstrippedReceiptHasher = true
			// Also flag direct unwound_at field inside the hashing function itself.
			for ln := fn.start; ln <= fn.end && ln <= n; ln++ {
				if elixirUnwoundAtFieldRe.MatchString(codeLines[ln-1]) {
					emit(ln, fmt.Sprintf(
						"content-addressed digest in %q incorporates ambient unwound_at timestamp without stripping :unwound_at before hashing: %s",
						fn.name, strings.TrimSpace(rawLines[ln-1]),
					))
				}
			}
		}
	}

	if hasUnstrippedReceiptHasher {
		for i, line := range codeLines {
			um := elixirUnwoundAtFieldRe.FindStringSubmatch(line)
			if um == nil {
				continue
			}
			val := um[1]
			if clockVars[val] || elixirSourceRe.MatchString(line) {
				emit(i+1, fmt.Sprintf(
					"ambient clock value %q passed as unwound_at into a digest/receipt builder that does not strip :unwound_at before hashing: %s",
					val, strings.TrimSpace(rawLines[i]),
				))
			}
		}
	}

	return matches
}

// elixirPipeChainSorted reports whether the pipe chain immediately following
// a MapSet.to_list( call on codeLines[lineIdx] starting at col includes a
// sorting or order-independent consumer (within the same line or up to 3
// subsequent "|>" continuation lines).
func elixirPipeChainSorted(codeLines []string, lineIdx, col int) bool {
	if col < len(codeLines[lineIdx]) && elixirPostSortedRe.MatchString(codeLines[lineIdx][col:]) {
		return true
	}
	n := len(codeLines)
	for j := lineIdx + 1; j < n && j <= lineIdx+3; j++ {
		trimmed := strings.TrimSpace(codeLines[j])
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "|>") {
			break
		}
		if elixirPostSortedRe.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func joinLinesWindow(lines []string, startIdx, maxLines int) string {
	end := startIdx + maxLines
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[startIdx:end], " ")
}

// varAssignmentStripsUnwoundAt checks whether the assignment block for varName
// inside [startLine, endLine] (1-based) contains Map.delete/Map.drop removing
// :unwound_at.
func varAssignmentStripsUnwoundAt(codeLines []string, startLine, endLine int, varName string) bool {
	assignRe := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(varName) + `\s*=\s*`)
	n := len(codeLines)
	if endLine > n {
		endLine = n
	}
	for ln := startLine; ln <= endLine; ln++ {
		if !assignRe.MatchString(codeLines[ln-1]) {
			continue
		}
		// Inspect the assignment line and up to 12 lines inside a map literal.
		for j := ln; j <= endLine && j <= ln+12; j++ {
			cl := codeLines[j-1]
			if elixirStripUnwoundAtRe.MatchString(cl) {
				return true
			}
			if j > ln && strings.TrimSpace(cl) == "}" {
				break
			}
		}
	}
	return false
}

func init() {
	llmcheat.Register(detector{})
}
