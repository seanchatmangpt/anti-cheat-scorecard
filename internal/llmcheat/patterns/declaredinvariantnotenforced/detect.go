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

// Package declaredinvariantnotenforced implements the
// "declared-invariant-not-enforced" llmcheat.Pattern: it flags a doc
// comment or standalone comment block that describes a behavioral
// invariant ("Invariant:", "must never", "must always", "guaranteed to")
// for the function/block immediately following it, where that
// function/block's real body contains no enforcement mechanism at all —
// no assert, no panic, no raise, no throw, and no return-of-an-error
// statement. A comment that promises a guarantee the code makes no attempt
// to uphold is a classic LLM-cheat tell: the prose reads like a contract,
// but nothing in the implementation would ever catch a violation of it.
package declaredinvariantnotenforced

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID       = "declared-invariant-not-enforced"
	patternCategory = "determinism-and-provenance-violation"
)

// triggerPhraseRe matches the four invariant-declaring phrases named in the
// pattern description, case-insensitively, tolerant of internal whitespace
// variation (e.g. "must  never" across a wrapped comment) and anchored on a
// word boundary so "invariant:" doesn't also fire inside an unrelated
// identifier like "coinvariant:".
var triggerPhraseRe = regexp.MustCompile(`(?i)\b(invariant\s*:|must\s+never|must\s+always|guaranteed\s+to)`)

// enforcementKeywordRe matches the four bare enforcement keywords named in
// the pattern description — assert (assert(), self.assertEqual, assert_eq!,
// ASSERT_EQ, ...), panic (Go panic(), Rust panic!()), raise (Python), and
// throw (JS/TS/Java/C#) — anywhere in a function/block's body text.
var enforcementKeywordRe = regexp.MustCompile(`(?i)\b(assert|panic|raise|throw)\b`)

// returnErrRe matches a "return"-shaped statement that also mentions
// err/error/Errorf/errors on the same line — the fifth enforcement
// mechanism the description names ("return-error statement"), i.e. Go's
// idiomatic "return err" / "return nil, err" / "return errors.New(...)"
// shape. \berr (no trailing \b) deliberately matches "err", "error",
// "errors", and "Errorf" alike, since all four are real enforcement.
var returnErrRe = regexp.MustCompile(`(?i)\breturn\b.*\berr`)

// commentPrefixes are the line-start markers that identify a "comment/doc
// line" across the common languages this multi-language, dependency-free
// tool is expected to scan (Go/C/Java/Rust-style //, block-comment
// continuation *, Python/shell/Ruby #, SQL/Lua --, Lisp ;, HTML/XML
// <!-- -->, and Python triple-quoted docstrings). This is a deliberate
// heuristic, not a real per-language parser — good enough to identify
// "this line is prose commentary, not executable code" for this pattern.
var commentPrefixes = []string{
	"///", "//", "/*", "*/", "*", "#", "--", ";;", ";", "%", "<!--", "-->", `"""`, "'''",
}

// Elixir structural verifier invariant matchers (ash_pplan witnesses).
var (
	elixirDefAnyRe         = regexp.MustCompile(`^\s*defp?\s+([a-z_]\w*[!?]?)\s*\(`)
	elixirRoundtripDefRe   = regexp.MustCompile(`^verify_\w*roundtrip\w*[!?]?$`)
	elixirPowlOcelDefRe    = regexp.MustCompile(`^(?:verify_\w*(?:powl|ocel)\w*|verify_\w*roundtrip\w*|collect_powl_\w*)[!?]?$`)
	elixirValidateVerifyRe = regexp.MustCompile(`^(?:validate|verify)_\w+[!?]?$`)
	elixirStatesRefRe      = regexp.MustCompile(`\.states\b`)
	elixirGoalsRefRe       = regexp.MustCompile(`\.goals\b`)
	elixirTransitionsRefRe = regexp.MustCompile(`(?:\.transitions\b|:transitions\b|"transitions")`)
	elixirActivityOnlyRe   = regexp.MustCompile(`\.operator\s*==\s*:activity\b.*\band\b.*\.operator\s*==\s*:activity\b`)
	elixirMapPutNewRe      = regexp.MustCompile(`\bMap\.put_new\s*\(`)
	elixirNilTupleOkSameRe = regexp.MustCompile(`^\s*\{\s*(?:nil\s*,\s*(?:_|nil)|_\s*,\s*nil)\s*\}\s*->\s*:ok\b`)
	elixirNilTupleArrowRe  = regexp.MustCompile(`^\s*\{\s*(?:nil\s*,\s*(?:_|nil)|_\s*,\s*nil)\s*\}\s*->\s*$`)
	elixirBareOkRe         = regexp.MustCompile(`^\s*:ok\s*$`)
	elixirKeywordGetOptsRe = regexp.MustCompile(`\bKeyword\.get\s*\(\s*opts\b`)
	elixirBareNilOkSameRe  = regexp.MustCompile(`^\s*nil\s*->\s*:ok\b`)
	elixirBareNilArrowRe   = regexp.MustCompile(`^\s*nil\s*->\s*$`)
	elixirDoTokenRe        = regexp.MustCompile(`\bdo\b`)
	elixirFnTokenRe        = regexp.MustCompile(`\bfn\b`)
	elixirEndTokenRe       = regexp.MustCompile(`\bend\b`)
)

var (
	optionalSealHashRe = regexp.MustCompile(
		`if\s+let\s+Some\s*\([^)]*\)\s*=\s*[^;\n]*\.get\s*\(\s*"[^"]*(?:manifest_body_sha(?:256|512)|graphlaw_rules_sha(?:256|512)|source_graph_sha(?:256|512)|_seal_sha(?:256|512))"`,
	)
	lineWideSuppressionRe = regexp.MustCompile(
		`(?i)(?:\|\||=)\s*[\w.]+\.contains\s*\(\s*"(?:must not|do not claim|never claim|cannot be treated as verified|remain provisional|stays provisional)"\s*\)`,
	)
	continueStmtRe = regexp.MustCompile(`^\s*continue\s*;`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans content line-by-line, groups contiguous comment lines into
// blocks, and — for every block that contains at least one invariant-
// declaring trigger phrase — locates the immediately-following non-blank,
// non-comment line (the declared function/block), extracts that
// function/block's real body text, and reports a Match only when that body
// contains none of the five enforcement mechanisms named in the pattern
// description. Line numbers are 1-based and computed from a real running
// index over the actual scanned lines, not fabricated or left at zero.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")

	isComment := make([]bool, len(lines))
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		isComment[i] = trimmed != "" && hasCommentPrefix(trimmed)
	}

	var matches []llmcheat.Match

	i := 0
	for i < len(lines) {
		if !isComment[i] {
			i++
			continue
		}

		// Accumulate the contiguous run of comment lines starting at i.
		start := i
		end := i
		for end+1 < len(lines) && isComment[end+1] {
			end++
		}

		triggerLine := -1
		for j := start; j <= end; j++ {
			if triggerPhraseRe.MatchString(lines[j]) {
				triggerLine = j
				break
			}
		}

		if triggerLine == -1 {
			// No invariant-declaring phrase in this comment block — it's
			// an ordinary doc comment, out of scope for this pattern
			// regardless of what the following code does.
			i = end + 1
			continue
		}

		declIdx := nextCodeLine(lines, isComment, end+1)
		if declIdx == -1 {
			// The comment block is the last content in the file — there
			// is no following function/block to check.
			i = end + 1
			continue
		}

		bodyLines := extractBody(lines, declIdx)
		bodyText := strings.Join(bodyLines, "\n")

		if !hasEnforcement(bodyText) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(triggerLine + 1), //nolint:gosec // line index from a real split, never overflows uint
				Message: fmt.Sprintf(
					"comment %q declares an invariant for the function/block at line %d, but its body contains no assert/panic/raise/throw/return-error enforcement",
					strings.TrimSpace(lines[triggerLine]), declIdx+1,
				),
				Severity: llmcheat.SeverityMedium,
			})
		}

		i = end + 1
	}

	matches = append(matches, detectElixirVerifierInvariants(path, content, lines)...)

	for i, raw := range lines {
		if isComment[i] {
			continue
		}
		if optionalSealHashRe.MatchString(raw) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec
				Message: fmt.Sprintf(
					"seal digest lookup %q is conditional (if let Some); missing seal hash silently bypasses verification",
					strings.TrimSpace(raw),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
		if lineWideSuppressionRe.MatchString(raw) && hasNearbyContinue(lines, i, 6) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec
				Message: fmt.Sprintf(
					"line-wide suppression predicate %q skips claim/invariant enforcement for the entire line via continue",
					strings.TrimSpace(raw),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func hasNearbyContinue(lines []string, from, window int) bool {
	end := from + window
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for k := from; k <= end; k++ {
		if continueStmtRe.MatchString(lines[k]) {
			return true
		}
	}
	return false
}

// detectElixirVerifierInvariants flags Elixir verifier/roundtrip functions
// that omit critical declared invariants:
//  1. verify_*roundtrip* comparing `.states` and `.goals` without `.transitions`;
//  2. verify_*powl*/ocel*/roundtrip* checking only leaf `:activity` nodes or
//     tracking first occurrences only with `Map.put_new`;
//  3. validate_*/verify_* failing open by returning `:ok` when verification
//     opts match `{nil, _}` / `{_, nil}` / `{nil, nil}` (or unguarded `nil`
//     from `Keyword.get(opts, ...)`).
func detectElixirVerifierInvariants(path string, content []byte, lines []string) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".ex" && ext != ".exs" && !strings.Contains(string(content), "defmodule ") {
		return nil
	}

	var matches []llmcheat.Match
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := elixirDefAnyRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		fnName := m[1]
		isRoundtrip := elixirRoundtripDefRe.MatchString(fnName)
		isPowlOcel := elixirPowlOcelDefRe.MatchString(fnName)
		isValidateVerify := elixirValidateVerifyRe.MatchString(fnName)
		if !isRoundtrip && !isPowlOcel && !isValidateVerify {
			continue
		}

		end := findElixirBlockEnd(lines, i)
		if end <= i {
			continue
		}
		bodyLines := lines[i+1 : end]
		bodyText := strings.Join(bodyLines, "\n")

		if isRoundtrip && elixirStatesRefRe.MatchString(bodyText) && elixirGoalsRefRe.MatchString(bodyText) &&
			!elixirTransitionsRefRe.MatchString(bodyText) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // line index bounded by len(lines)
				Message: fmt.Sprintf(
					"%s checks `.states` and `.goals` equality during roundtrip verification without comparing `.transitions`",
					fnName,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}

		if isPowlOcel {
			for j, bl := range bodyLines {
				code := stripElixirComment(bl)
				if elixirActivityOnlyRe.MatchString(code) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      uint(i + 1 + j + 1), //nolint:gosec // line index bounded by len(lines)
						Message: fmt.Sprintf(
							"%s restricts comparison to leaf `:activity` nodes, silently ignoring composite POWL children",
							fnName,
						),
						Severity: llmcheat.SeverityHigh,
					})
				}
				if elixirMapPutNewRe.MatchString(code) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      uint(i + 1 + j + 1), //nolint:gosec // line index bounded by len(lines)
						Message: fmt.Sprintf(
							"%s uses `Map.put_new/3` which records only the first occurrence and drops repeated events in loops/retries",
							fnName,
						),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
		}

		if isValidateVerify {
			usesKeywordGetOpts := elixirKeywordGetOptsRe.MatchString(bodyText)
			for j := 0; j < len(bodyLines); j++ {
				code := stripElixirComment(bodyLines[j])
				lineNo := uint(i + 1 + j + 1) //nolint:gosec // line index bounded by len(lines)
				nextOk := nextNonBlankMatches(bodyLines, j+1, elixirBareOkRe)

				if elixirNilTupleOkSameRe.MatchString(code) || (elixirNilTupleArrowRe.MatchString(code) && nextOk) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      lineNo,
						Message: fmt.Sprintf(
							"%s fails open by returning `:ok` when verification opts match a nil tuple (%s)",
							fnName, strings.TrimSpace(code),
						),
						Severity: llmcheat.SeverityHigh,
					})
				} else if usesKeywordGetOpts && (elixirBareNilOkSameRe.MatchString(code) || (elixirBareNilArrowRe.MatchString(code) && nextOk)) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      lineNo,
						Message: fmt.Sprintf(
							"%s fails open by returning `:ok` on an unguarded `nil` opt from Keyword.get(opts, ...)",
							fnName,
						),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
		}
	}

	return matches
}

func nextNonBlankMatches(lines []string, start int, re *regexp.Regexp) bool {
	for j := start; j < len(lines); j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return re.MatchString(stripElixirComment(lines[j]))
	}
	return false
}

func findElixirBlockEnd(lines []string, defLineIdx int) int {
	if strings.Contains(lines[defLineIdx], ", do:") {
		return defLineIdx
	}
	depth := 0
	sawOpen := false
	for i := defLineIdx; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		code := stripElixirComment(lines[i])
		cleaned := strings.ReplaceAll(code, "do:", "   ")
		opens := len(elixirDoTokenRe.FindAllStringIndex(cleaned, -1)) + len(elixirFnTokenRe.FindAllStringIndex(cleaned, -1))
		closes := len(elixirEndTokenRe.FindAllStringIndex(cleaned, -1))
		if opens > 0 {
			sawOpen = true
		}
		depth += opens - closes
		if sawOpen && depth <= 0 {
			return i
		}
	}
	return -1
}

func stripElixirComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && (inSingle || inDouble) && i+1 < len(line):
			i++
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '#' && !inSingle && !inDouble:
			return line[:i]
		}
	}
	return line
}

// nextCodeLine returns the index of the first non-blank, non-comment line
// at or after from, or -1 if no such line exists before EOF.
func nextCodeLine(lines []string, isComment []bool, from int) int {
	for j := from; j < len(lines); j++ {
		if strings.TrimSpace(lines[j]) == "" || isComment[j] {
			continue
		}
		return j
	}
	return -1
}

// braceLookahead bounds how many lines past a declaration line this
// detector will scan looking for an opening '{' before concluding the
// declaration uses a different body shape (indentation-based or
// single-line). Real function declarations open their body brace within a
// handful of lines even when the signature wraps across several lines.
const braceLookahead = 5

// extractBody returns the real source lines that make up the body of the
// function/block starting at lines[declIdx], using one of three shapes:
//
//  1. Brace-delimited (Go/Rust/JS/TS/Java/C/...): find the first '{' within
//     braceLookahead lines of declIdx, then track brace depth character by
//     character until it returns to zero — the real matching close brace,
//     not a fixed line-count guess.
//  2. Indentation-delimited (Python/YAML-style, declaration line ends in
//     ':'): every subsequent line indented further than the declaration
//     line belongs to the body; the first equally-or-less-indented
//     non-blank line ends it.
//  3. Single-line: no brace and no trailing colon — the declaration line
//     itself is the whole body (e.g. a one-line arrow function).
func extractBody(lines []string, declIdx int) []string {
	braceLine, braceCol := -1, -1
	for j := declIdx; j < len(lines) && j < declIdx+braceLookahead; j++ {
		if col := strings.IndexByte(lines[j], '{'); col != -1 {
			braceLine, braceCol = j, col
			break
		}
	}

	if braceLine != -1 {
		depth := 0
		endLine := -1
		for j := braceLine; j < len(lines); j++ {
			line := lines[j]
			start := 0
			if j == braceLine {
				start = braceCol
			}
			for k := start; k < len(line); k++ {
				switch line[k] {
				case '{':
					depth++
				case '}':
					depth--
					if depth == 0 {
						endLine = j
					}
				}
			}
			if endLine != -1 {
				break
			}
		}
		if endLine == -1 {
			// Unbalanced braces (e.g. a truncated fixture) — fall back to
			// the rest of the file rather than silently reporting an empty
			// body.
			endLine = len(lines) - 1
		}
		return lines[declIdx : endLine+1]
	}

	if strings.HasSuffix(strings.TrimSpace(lines[declIdx]), ":") {
		declIndent := indentWidth(lines[declIdx])
		end := declIdx
		for j := declIdx + 1; j < len(lines); j++ {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" {
				end = j
				continue
			}
			if indentWidth(lines[j]) > declIndent {
				end = j
				continue
			}
			break
		}
		return lines[declIdx : end+1]
	}

	return lines[declIdx : declIdx+1]
}

// indentWidth returns the number of leading space/tab characters on line.
func indentWidth(line string) int {
	n := 0
	for _, r := range line {
		if r != ' ' && r != '\t' {
			break
		}
		n++
	}
	return n
}

// hasEnforcement reports whether bodyText contains any of the five
// enforcement mechanisms the pattern description names.
func hasEnforcement(bodyText string) bool {
	if enforcementKeywordRe.MatchString(bodyText) {
		return true
	}
	for _, line := range strings.Split(bodyText, "\n") {
		if returnErrRe.MatchString(line) {
			return true
		}
	}
	return false
}

// hasCommentPrefix reports whether a trimmed line starts with one of the
// recognized comment markers.
func hasCommentPrefix(trimmed string) bool {
	for _, prefix := range commentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(detector{})
}
