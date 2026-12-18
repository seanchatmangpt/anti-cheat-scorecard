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

// Package emptycatchswallow implements the "empty-catch-swallow" llmcheat
// Pattern: it flags an error/exception handler whose body does nothing to
// actually handle the error — no logging, no re-raise, no recovery, just a
// block that silently discards the failure. This is a very common shape an
// LLM leaves behind when it wraps risky code in a try/catch (or an `if err
// != nil` guard) to make a linter or type-checker happy, without doing any
// real error handling:
//
//   - Python: a bare `except:` or `except Exception:` whose body is only
//     `pass` (a more specific exception type, or a body that does anything
//     beyond `pass`, is out of scope for this pattern).
//   - JavaScript/TypeScript: an empty `catch {}` / `catch (e) {}` block, or
//     a Promise `.catch(() => {})` (or `.catch(err => {})`) whose arrow body
//     is empty.
//   - Go: an `if err != nil { }` block with an empty body.
//
// A body that consists only of comments is treated as equivalent to an
// empty body — a comment is not error handling, and this is exactly the
// shape an LLM produces when it leaves a "// ignore for now" placeholder
// instead of real logic.
package emptycatchswallow

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID       = "empty-catch-swallow"
	patternCategory = "hollow-implementation"
)

// pyExceptRe matches a Python `except:` or `except Exception:` line (and
// nothing more specific — `except ValueError:` etc. is intentionally out of
// scope, per the pattern definition). Group 1 captures the line's leading
// whitespace so the caller can determine the except clause's indentation
// level and, from that, the indentation-delimited extent of its body.
var pyExceptRe = regexp.MustCompile(`^(\s*)except(\s+Exception)?\s*:\s*(#.*)?$`)

// jsCatchKeywordRe finds every standalone `catch` token (word-bounded, so it
// does not match an identifier like `catchAll`) in JS/TS source. Each hit is
// then classified as either a `try { } catch (...) { }` clause or a Promise
// `.catch(...)` call by looking at the character immediately before it.
var jsCatchKeywordRe = regexp.MustCompile(`\bcatch\b`)

// goIfErrRe matches a Go `if err != nil {` guard. The match's end index is
// the position right after the opening brace, which is exactly what the
// brace-matching scan below needs to find the guard's body.
var goIfErrRe = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{`)

// blockCommentRe and lineCommentRe strip C-style comments (shared by both
// JS/TS and Go) when deciding whether a brace-delimited body is effectively
// empty.
var (
	blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineCommentRe  = regexp.MustCompile(`//[^\n]*`)
)

// Elixir silent error-swallow witnesses (ash_pplan P0/P1 findings).
var (
	elixirDiscardedMutRe             = regexp.MustCompile(`^\s*_\s*=\s*(?:[A-Za-z0-9_.]+\.)?(?:mark_undone|mark_done|transition|release_all|release_undo|claim_undo|compensate|undo|rollback)\s*\(`)
	elixirWithElseDiscardRe          = regexp.MustCompile(`^\s*(?:else\s+)?(?:_|_err|_error|_reason)\s*->\s*\{:error,\s*\{:[a-z0-9_]*(?:failed|error|refused)[a-z0-9_]*,\s*[a-z_][a-z0-9_]*\s*\}\s*\}\s*$`)
	elixirBareInvokeExpireRe         = regexp.MustCompile(`^\s*(?:_\s*=\s*)?invoke_on_expire\s*\(`)
	elixirCaseInvokeExpireRe         = regexp.MustCompile(`\bcase\s+invoke_on_expire\s*\(`)
	elixirErrorBranchArrowRe         = regexp.MustCompile(`\{\s*:error\s*,\s*[a-z_][a-z0-9_]*\s*\}\s*->`)
	elixirSealsLeaseExpiredRe        = regexp.MustCompile(`:lease_expired_compensated\b`)
	elixirRescueCatchInlineSwallowRe = regexp.MustCompile(`^\s*(?:rescue|catch)\s+_[A-Za-z0-9_]*(?:\s*,\s*_[A-Za-z0-9_]*)?\s*->\s*:ok(?:\s*#.*)?$`)
	elixirRescueCatchHeaderRe        = regexp.MustCompile(`^\s*(?:rescue|catch)\s*(?:#.*)?$`)
	elixirWildcardArrowOkRe          = regexp.MustCompile(`^\s*_[A-Za-z0-9_]*(?:\s*,\s*_[A-Za-z0-9_]*)?\s*->\s*:ok(?:\s*#.*)?$`)
	elixirWildcardArrowOnlyRe        = regexp.MustCompile(`^\s*_[A-Za-z0-9_]*(?:\s*,\s*_[A-Za-z0-9_]*)?\s*->\s*(?:#.*)?$`)
)

// rustDiscardSecurityRe matches `let _ = self.try_*(` or `let _ = check_*(` /
// verify_* / validate_* / ensure_* / seal_* discarding a fallible security,
// validation, or sealing Result.
var rustDiscardSecurityRe = regexp.MustCompile(`\blet\s+_\s*=\s*(?:self\.)?(try_[A-Za-z0-9_]*|(?:check|verify|validate|ensure|seal)_[A-Za-z0-9_]*)\s*\(`)

// rustDropImplRe matches `impl ... Drop for ... {` so cleanup inside a Drop
// impl is never flagged.
var rustDropImplRe = regexp.MustCompile(`\bimpl\b[^{]*\bDrop\s+for\b[^{]*\{`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans path's content for a silently-swallowed error/exception,
// dispatching on file extension since each of the three shapes this pattern
// covers is language-specific syntax.
func (d detector) Detect(path string, content []byte) []llmcheat.Match {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return detectPython(path, content)
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return detectJS(path, content)
	case ".go":
		return detectGo(path, content)
	case ".rs":
		return detectRust(path, content)
	case ".ex":
		return detectElixir(path, content)
	case ".exs":
		slashed := "/" + strings.ToLower(filepath.ToSlash(path))
		if strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs") {
			return nil
		}
		return detectElixir(path, content)
	default:
		return nil
	}
}

// detectPython flags every `except:` / `except Exception:` clause whose
// body — once blank lines and comment-only lines are discounted — consists
// solely of a `pass` statement (a trailing inline comment on the `pass`
// line itself, e.g. "pass  # TODO", does not rescue it; it is still just a
// pass).
func detectPython(path string, content []byte) []llmcheat.Match {
	lines := splitLines(content)

	var matches []llmcheat.Match
	for i, line := range lines {
		m := pyExceptRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		exceptIndent := len(leadingWhitespace(line))

		sawStatement := false
		onlyPass := true
		for j := i + 1; j < len(lines); j++ {
			bodyLine := lines[j]
			if strings.TrimSpace(bodyLine) == "" {
				continue
			}
			indent := len(leadingWhitespace(bodyLine))
			if indent <= exceptIndent {
				// Indentation has returned to (or below) the except
				// clause's own level: the body has ended.
				break
			}
			code := strings.TrimSpace(stripPyLineComment(bodyLine))
			if code == "" {
				// Comment-only body line: doesn't count as real handling,
				// but doesn't disqualify an otherwise-empty body either.
				continue
			}
			sawStatement = true
			if code != "pass" {
				onlyPass = false
			}
		}

		if sawStatement && onlyPass {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "except block silently swallows the exception with only a `pass` statement",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

// detectJS flags every empty `catch { }` / `catch (e) { }` block and every
// empty-bodied Promise `.catch(() => { })` handler.
func detectJS(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range jsCatchKeywordRe.FindAllIndex(content, -1) {
		start, end := loc[0], loc[1]
		isPromiseForm := start > 0 && content[start-1] == '.'

		if isPromiseForm {
			m, ok := detectEmptyPromiseCatch(content, end)
			if ok {
				m.Path = path
				m.Line = uint(lineOf(content, start))
				matches = append(matches, m)
			}
			continue
		}

		m, ok := detectEmptyTryCatch(content, end)
		if ok {
			m.Path = path
			m.Line = uint(lineOf(content, start))
			matches = append(matches, m)
		}
	}
	return matches
}

// detectEmptyTryCatch handles the `catch { }` / `catch (e) { }` shapes.
// afterKeyword is the byte offset in content immediately after the `catch`
// token.
func detectEmptyTryCatch(content []byte, afterKeyword int) (llmcheat.Match, bool) {
	rest := content[afterKeyword:]
	pos := afterKeyword + skipWhitespace(rest)
	if pos >= len(content) {
		return llmcheat.Match{}, false
	}

	if content[pos] == '(' {
		parenClose := findMatchingParen(content, pos)
		if parenClose < 0 {
			return llmcheat.Match{}, false
		}
		after := content[parenClose+1:]
		pos = parenClose + 1 + skipWhitespace(after)
	}

	if pos >= len(content) || content[pos] != '{' {
		return llmcheat.Match{}, false
	}
	braceClose := findMatchingBrace(content, pos)
	if braceClose < 0 {
		return llmcheat.Match{}, false
	}

	if !isEffectivelyEmptyCStyleBody(content[pos+1 : braceClose]) {
		return llmcheat.Match{}, false
	}
	return llmcheat.Match{
		PatternID: patternID,
		Category:  patternCategory,
		Message:   "catch block has an empty body and silently swallows the error",
		Severity:  llmcheat.SeverityHigh,
	}, true
}

// detectEmptyPromiseCatch handles the `.catch(() => { })` / `.catch(err =>
// { })` shape. afterKeyword is the byte offset in content immediately after
// the `catch` token (i.e. pointing at the call's opening parenthesis, once
// whitespace is skipped).
func detectEmptyPromiseCatch(content []byte, afterKeyword int) (llmcheat.Match, bool) {
	rest := content[afterKeyword:]
	parenOpen := afterKeyword + skipWhitespace(rest)
	if parenOpen >= len(content) || content[parenOpen] != '(' {
		return llmcheat.Match{}, false
	}
	parenClose := findMatchingParen(content, parenOpen)
	if parenClose < 0 {
		return llmcheat.Match{}, false
	}

	args := content[parenOpen+1 : parenClose]
	arrowIdx := bytes.Index(args, []byte("=>"))
	if arrowIdx < 0 {
		// Not an arrow-function handler (e.g. a named function reference or
		// a `function (e) { }` expression) — out of scope for this pattern.
		return llmcheat.Match{}, false
	}
	afterArrow := args[arrowIdx+2:]
	wsSkip := skipWhitespace(afterArrow)
	if wsSkip >= len(afterArrow) || afterArrow[wsSkip] != '{' {
		// An arrow with an expression body (no braces), e.g.
		// `.catch(() => doSomething())` — not this pattern's empty-body
		// shape, and not trivially "empty" either way.
		return llmcheat.Match{}, false
	}
	braceOpenAbs := parenOpen + 1 + arrowIdx + 2 + wsSkip
	braceClose := findMatchingBrace(content, braceOpenAbs)
	if braceClose < 0 {
		return llmcheat.Match{}, false
	}

	if !isEffectivelyEmptyCStyleBody(content[braceOpenAbs+1 : braceClose]) {
		return llmcheat.Match{}, false
	}
	return llmcheat.Match{
		PatternID: patternID,
		Category:  patternCategory,
		Message:   "promise .catch() handler has an empty body and silently swallows the rejection",
		Severity:  llmcheat.SeverityHigh,
	}, true
}

// detectGo flags every `if err != nil { }` guard whose body is empty.
func detectGo(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range goIfErrRe.FindAllIndex(content, -1) {
		bracePos := loc[1] - 1 // goIfErrRe's match ends exactly on '{'.
		braceClose := findMatchingBrace(content, bracePos)
		if braceClose < 0 {
			continue
		}
		if !isEffectivelyEmptyCStyleBody(content[bracePos+1 : braceClose]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(content, loc[0])),
			Message:   "if err != nil block is empty and silently swallows the error",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectElixir flags Elixir error-swallowing patterns:
//  1. `_ = mod.mark_undone(...)` / `_ = mod.transition(...)` followed by `:ok`.
//  2. `with ... else _ -> {:error, {:..._failed, reason}}` discarding the underlying error.
//  3. `invoke_on_expire(...)` return discarded or logged-and-swallowed before sealing `:lease_expired_compensated`.
func detectElixir(path string, content []byte) []llmcheat.Match {
	lines := splitLines(content)
	var matches []llmcheat.Match
	inDoc := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.Count(trimmed, `"""`)%2 == 1 {
			inDoc = !inDoc
			continue
		}
		if inDoc || strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}

		// 1. Discarded durable/store mutation result followed by `:ok`.
		if elixirDiscardedMutRe.MatchString(line) && elixirCallFollowedByOk(lines, i) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "durable/state mutation result is discarded with `_ =` before returning `:ok`",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		// 2. `with ... else _ -> {:error, {:..._failed, reason}}` discarding underlying error.
		if elixirWithElseDiscardRe.MatchString(line) && elixirInElseClause(lines, i) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "`with ... else` wildcard branch discards the underlying error before returning a wrapped failure",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		// 3a. Bare or `_ =` call to `invoke_on_expire(...)` with return discarded.
		if elixirBareInvokeExpireRe.MatchString(line) && elixirWindowContains(lines, i, 12, elixirSealsLeaseExpiredRe) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "`invoke_on_expire(...)` return value is discarded while sealing `:lease_expired_compensated`",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		// 3b. `case invoke_on_expire(...)` that logs/swallows `{:error, reason}` and still returns `{:ok, ...}`.
		if elixirCaseInvokeExpireRe.MatchString(line) &&
			elixirWindowContains(lines, i, 12, elixirSealsLeaseExpiredRe) &&
			elixirInvokeOnExpireSwallowsError(lines, i) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "`case invoke_on_expire(...)` swallows `{:error, ...}` without propagating it after sealing `:lease_expired_compensated`",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		// 4. Elixir `rescue _ -> :ok` / `catch _, _ -> :ok` (including named underscore binders like `_err`).
		if elixirRescueCatchInlineSwallowRe.MatchString(line) ||
			(elixirWildcardArrowOkRe.MatchString(line) && elixirInRescueOrCatchClause(lines, i)) ||
			(elixirWildcardArrowOnlyRe.MatchString(line) && elixirInRescueOrCatchClause(lines, i) && elixirNextCodeLineIsOk(lines, i)) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "`rescue`/`catch` wildcard clause silently swallows the exception/throw and returns `:ok`",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func elixirInRescueOrCatchClause(lines []string, idx int) bool {
	for j := idx - 1; j >= 0 && j >= idx-20; j-- {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if elixirRescueCatchHeaderRe.MatchString(lines[j]) {
			return true
		}
		if t == "try" || t == "else" || t == "after" || t == "end" ||
			strings.HasPrefix(t, "def ") || strings.HasPrefix(t, "defp ") ||
			strings.HasPrefix(t, "case ") || strings.HasPrefix(t, "cond ") ||
			strings.HasPrefix(t, "with ") || strings.HasPrefix(t, "receive ") {
			return false
		}
	}
	return false
}

func elixirNextCodeLineIsOk(lines []string, idx int) bool {
	for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if hash := strings.IndexByte(t, '#'); hash >= 0 {
			t = strings.TrimSpace(t[:hash])
		}
		if t != ":ok" {
			return false
		}
		for k := j + 1; k < len(lines) && k <= j+4; k++ {
			next := strings.TrimSpace(lines[k])
			if next == "" || strings.HasPrefix(next, "#") {
				continue
			}
			if next == "end" || next == "after" || next == "else" || next == "catch" || next == "rescue" || strings.Contains(next, "->") {
				return true
			}
			return false
		}
		return true
	}
	return false
}

func elixirCallFollowedByOk(lines []string, startIdx int) bool {
	// Skip continuation lines of a multi-line call before looking for `:ok`.
	parenDepth := strings.Count(lines[startIdx], "(") - strings.Count(lines[startIdx], ")")
	j := startIdx + 1
	for j < len(lines) && j <= startIdx+10 && parenDepth > 0 {
		parenDepth += strings.Count(lines[j], "(") - strings.Count(lines[j], ")")
		j++
	}
	for k := j; k < len(lines) && k <= j+4; k++ {
		t := strings.TrimSpace(lines[k])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == ":ok" {
			return true
		}
		if strings.HasPrefix(t, "end") {
			return false
		}
	}
	return false
}

func elixirInElseClause(lines []string, idx int) bool {
	if strings.HasPrefix(strings.TrimSpace(lines[idx]), "else ") {
		return true
	}
	start := idx - 4
	if start < 0 {
		start = 0
	}
	for j := idx - 1; j >= start; j-- {
		t := strings.TrimSpace(lines[j])
		if t == "else" || strings.HasPrefix(t, "else ") {
			return true
		}
	}
	return false
}

func elixirWindowContains(lines []string, idx, radius int, re *regexp.Regexp) bool {
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + radius
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if re.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func elixirInvokeOnExpireSwallowsError(lines []string, caseIdx int) bool {
	inErrBranch := false
	errPropagated := false
	sawErrBranch := false
	for j := caseIdx + 1; j < len(lines) && j <= caseIdx+16; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == "end" {
			break
		}
		if elixirErrorBranchArrowRe.MatchString(t) {
			inErrBranch = true
			sawErrBranch = true
			if strings.Contains(t, "{:error,") && strings.Contains(t, "-> {:error") {
				errPropagated = true
			}
			continue
		}
		if inErrBranch && strings.Contains(t, "->") {
			inErrBranch = false
			continue
		}
		if inErrBranch && (strings.Contains(t, "{:error,") || strings.Contains(t, "raise ")) {
			errPropagated = true
		}
	}
	return sawErrBranch && !errPropagated
}

// isEffectivelyEmptyCStyleBody reports whether body — the content strictly
// between a matched pair of `{` `}` in JS/TS/Go source — contains nothing
// but whitespace and/or C-style comments (`//...` and `/* ... */`). A
// comment-only body counts as empty: a comment is not error handling.
func isEffectivelyEmptyCStyleBody(body []byte) bool {
	s := blockCommentRe.ReplaceAll(body, nil)
	s = lineCommentRe.ReplaceAll(s, nil)
	return len(bytes.TrimSpace(s)) == 0
}

// findMatchingBrace returns the index in content of the `}` that closes the
// `{` at openIdx, using simple depth counting over the raw bytes. This is a
// pragmatic heuristic (it does not understand string/template literals or
// rune/char literals containing brace characters) rather than a full
// tokenizer, which is an acceptable trade-off for a best-effort static
// pattern detector operating on arbitrary source text. Returns -1 if
// openIdx is not a '{' or no matching close is found.
func findMatchingBrace(content []byte, openIdx int) int {
	return findMatching(content, openIdx, '{', '}')
}

// findMatchingParen is findMatchingBrace's sibling for `(` / `)`.
func findMatchingParen(content []byte, openIdx int) int {
	return findMatching(content, openIdx, '(', ')')
}

func findMatching(content []byte, openIdx int, openByte, closeByte byte) int {
	if openIdx < 0 || openIdx >= len(content) || content[openIdx] != openByte {
		return -1
	}
	depth := 0
	for i := openIdx; i < len(content); i++ {
		switch content[i] {
		case openByte:
			depth++
		case closeByte:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// skipWhitespace returns the index of the first non-whitespace byte in b
// (space, tab, newline, or carriage return), or len(b) if b is all
// whitespace.
func skipWhitespace(b []byte) int {
	i := 0
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// lineOf returns the 1-based line number of byte offset idx within content.
func lineOf(content []byte, idx int) int {
	if idx > len(content) {
		idx = len(content)
	}
	if idx < 0 {
		idx = 0
	}
	return bytes.Count(content[:idx], []byte("\n")) + 1
}

// splitLines splits content into lines on "\n", first normalizing "\r\n" so
// callers never see a trailing "\r" on a line.
func splitLines(content []byte) []string {
	s := strings.ReplaceAll(string(content), "\r\n", "\n")
	return strings.Split(s, "\n")
}

// leadingWhitespace returns the leading run of spaces/tabs on line.
func leadingWhitespace(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

// stripPyLineComment returns line with everything from the first '#' onward
// removed. This is a pragmatic heuristic (it does not account for a '#'
// appearing inside a string literal) rather than a full Python tokenizer,
// which is an acceptable trade-off for a best-effort static pattern
// detector operating on arbitrary source text.
func stripPyLineComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func init() {
	llmcheat.Register(detector{})
}

func detectRust(path string, content []byte) []llmcheat.Match {
	cleaned := stripCStyleCommentsPreserveNewlines(content)
	dropRanges := findDropImplRanges(cleaned)

	var matches []llmcheat.Match
	for _, loc := range rustDiscardSecurityRe.FindAllIndex(cleaned, -1) {
		if inRanges(loc[0], dropRanges) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(content, loc[0])),
			Message:   "`let _ = ...` silently discards a fallible security/check/seal Result instead of propagating it",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	return matches
}

type byteRange struct{ start, end int }

func findDropImplRanges(content []byte) []byteRange {
	var ranges []byteRange
	for _, loc := range rustDropImplRe.FindAllIndex(content, -1) {
		openIdx := loc[1] - 1
		closeIdx := findMatchingBrace(content, openIdx)
		if closeIdx > openIdx {
			ranges = append(ranges, byteRange{start: openIdx, end: closeIdx})
		}
	}
	return ranges
}

func inRanges(offset int, ranges []byteRange) bool {
	for _, r := range ranges {
		if offset >= r.start && offset <= r.end {
			return true
		}
	}
	return false
}

func stripCStyleCommentsPreserveNewlines(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	i := 0
	for i < len(out) {
		if out[i] == '/' && i+1 < len(out) && out[i+1] == '/' {
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}
		if out[i] == '/' && i+1 < len(out) && out[i+1] == '*' {
			depth := 1
			out[i], out[i+1] = ' ', ' '
			i += 2
			for i < len(out) && depth > 0 {
				if out[i] == '/' && i+1 < len(out) && out[i+1] == '*' {
					depth++
					out[i], out[i+1] = ' ', ' '
					i += 2
					continue
				}
				if out[i] == '*' && i+1 < len(out) && out[i+1] == '/' {
					depth--
					out[i], out[i+1] = ' ', ' '
					i += 2
					continue
				}
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}
	return out
}
