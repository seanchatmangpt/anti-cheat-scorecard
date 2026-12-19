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

// Hollow/stub/fallback/placeholder pattern detectors merged from 10 subpackages:
// emptycatchswallow, godfunctionhidesstub, gopanictodostub,
// misleadingfunctionnamevsbody, placeholderloremipsum, pythonhollowfunction,
// pythonnotimplementedshipped, rusttodounimplementedmacro,
// silentdefaultfallbackmasksfailure, tsthrownotimplemented.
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
// emptycatchswallow (prefix: ecs_)
// ============================================================================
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

const (
	ecs_patternID       = "empty-catch-swallow"
	ecs_patternCategory = "hollow-implementation"
)

// pyExceptRe matches a Python `except:` or `except Exception:` line (and
// nothing more specific — `except ValueError:` etc. is intentionally out of
// scope, per the pattern definition). Group 1 captures the line's leading
// whitespace so the caller can determine the except clause's indentation
// level and, from that, the indentation-delimited extent of its body.
var ecs_pyExceptRe = regexp.MustCompile(`^(\s*)except(\s+Exception)?\s*:\s*(#.*)?$`)

// jsCatchKeywordRe finds every standalone `catch` token (word-bounded, so it
// does not match an identifier like `catchAll`) in JS/TS source. Each hit is
// then classified as either a `try { } catch (...) { }` clause or a Promise
// `.catch(...)` call by looking at the character immediately before it.
var ecs_jsCatchKeywordRe = regexp.MustCompile(`\bcatch\b`)

// goIfErrRe matches a Go `if err != nil {` guard. The match's end index is
// the position right after the opening brace, which is exactly what the
// brace-matching scan below needs to find the guard's body.
var ecs_goIfErrRe = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{`)

// blockCommentRe and lineCommentRe strip C-style comments (shared by both
// JS/TS and Go) when deciding whether a brace-delimited body is effectively
// empty.
var (
	ecs_blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	ecs_lineCommentRe  = regexp.MustCompile(`//[^\n]*`)
)

// Elixir silent error-swallow witnesses (ash_pplan P0/P1 findings).
var (
	ecs_elixirDiscardedAssignRe    = regexp.MustCompile(`^\s*_\s*=`)
	ecs_elixirElseDiscardPatternRe = regexp.MustCompile(`^_(?:err|error|reason)?$`)
	ecs_elixirElseWrappedErrBodyRe = regexp.MustCompile(`^\s*\{:error,\s*\{:[a-z0-9_]*(?:failed|error|refused)[a-z0-9_]*,\s*[a-z_][a-z0-9_]*\s*\}\s*\}\s*$`)
	ecs_elixirWithElseDiscardRe    = regexp.MustCompile(`^\s*(?:else\s+)?(?:_|_err|_error|_reason)\s*->\s*\{:error,\s*\{:[a-z0-9_]*(?:failed|error|refused)[a-z0-9_]*,\s*[a-z_][a-z0-9_]*\s*\}\s*\}\s*$`)
	ecs_elixirBareInvokeExpireRe   = regexp.MustCompile(`^\s*(?:_\s*=\s*)?invoke_on_expire\s*\(`)
	ecs_elixirCaseInvokeExpireRe   = regexp.MustCompile(`\bcase\s+invoke_on_expire\s*\(`)
	ecs_elixirErrorBranchArrowRe   = regexp.MustCompile(`\{\s*:error\s*,\s*[a-z_][a-z0-9_]*\s*\}\s*->`)
	ecs_elixirSealsLeaseExpiredRe  = regexp.MustCompile(`:lease_expired_compensated\b`)
	ecs_elixirWildcardTokenRe      = regexp.MustCompile(`^_[A-Za-z0-9_]*$`)
)

var ecs_elixirMutationCallNames = map[string]bool{
	"mark_undone":  true,
	"mark_done":    true,
	"transition":   true,
	"release_all":  true,
	"release_undo": true,
	"claim_undo":   true,
	"compensate":   true,
	"undo":         true,
	"rollback":     true,
}

// rustDiscardSecurityRe matches `let _ = self.try_*(` or `let _ = check_*(` /
// verify_* / validate_* / ensure_* / seal_* discarding a fallible security,
// validation, or sealing Result.
var ecs_rustDiscardSecurityRe = regexp.MustCompile(`\blet\s+_\s*=\s*(?:self\.)?(try_[A-Za-z0-9_]*|(?:check|verify|validate|ensure|seal)_[A-Za-z0-9_]*)\s*\(`)

// rustDropImplRe matches `impl ... Drop for ... {` so cleanup inside a Drop
// impl is never flagged.
var ecs_rustDropImplRe = regexp.MustCompile(`\bimpl\b[^{]*\bDrop\s+for\b[^{]*\{`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type ecs_detector struct{}

func (ecs_detector) ID() string { return ecs_patternID }

func (ecs_detector) Category() string { return ecs_patternCategory }

// Detect scans path's content for a silently-swallowed error/exception,
// dispatching on file extension since each of the three shapes this pattern
// covers is language-specific syntax.
func (d ecs_detector) Detect(path string, content []byte) []llmcheat.Match {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return ecs_detectPython(path, content)
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return ecs_detectJS(path, content)
	case ".go":
		return ecs_detectGo(path, content)
	case ".rs":
		return ecs_detectRust(path, content)
	case ".ex":
		return ecs_detectElixir(path, content)
	case ".exs":
		slashed := "/" + strings.ToLower(filepath.ToSlash(path))
		if strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs") {
			return nil
		}
		return ecs_detectElixir(path, content)
	default:
		return nil
	}
}

// detectPython flags every `except:` / `except Exception:` clause whose
// body — once blank lines and comment-only lines are discounted — consists
// solely of a `pass` statement (a trailing inline comment on the `pass`
// line itself, e.g. "pass  # TODO", does not rescue it; it is still just a
// pass).
func ecs_detectPython(path string, content []byte) []llmcheat.Match {
	lines := ecs_splitLines(content)

	var matches []llmcheat.Match
	for i, line := range lines {
		m := ecs_pyExceptRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		exceptIndent := len(ecs_leadingWhitespace(line))

		sawStatement := false
		onlyPass := true
		for j := i + 1; j < len(lines); j++ {
			bodyLine := lines[j]
			if strings.TrimSpace(bodyLine) == "" {
				continue
			}
			indent := len(ecs_leadingWhitespace(bodyLine))
			if indent <= exceptIndent {
				// Indentation has returned to (or below) the except
				// clause's own level: the body has ended.
				break
			}
			code := strings.TrimSpace(ecs_stripPyLineComment(bodyLine))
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
				PatternID: ecs_patternID,
				Category:  ecs_patternCategory,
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
func ecs_detectJS(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range ecs_jsCatchKeywordRe.FindAllIndex(content, -1) {
		start, end := loc[0], loc[1]
		isPromiseForm := start > 0 && content[start-1] == '.'

		if isPromiseForm {
			m, ok := ecs_detectEmptyPromiseCatch(content, end)
			if ok {
				m.Path = path
				m.Line = uint(ecs_lineOf(content, start))
				matches = append(matches, m)
			}
			continue
		}

		m, ok := ecs_detectEmptyTryCatch(content, end)
		if ok {
			m.Path = path
			m.Line = uint(ecs_lineOf(content, start))
			matches = append(matches, m)
		}
	}
	return matches
}

// detectEmptyTryCatch handles the `catch { }` / `catch (e) { }` shapes.
// afterKeyword is the byte offset in content immediately after the `catch`
// token.
func ecs_detectEmptyTryCatch(content []byte, afterKeyword int) (llmcheat.Match, bool) {
	rest := content[afterKeyword:]
	pos := afterKeyword + ecs_skipWhitespace(rest)
	if pos >= len(content) {
		return llmcheat.Match{}, false
	}

	if content[pos] == '(' {
		parenClose := ecs_findMatchingParen(content, pos)
		if parenClose < 0 {
			return llmcheat.Match{}, false
		}
		after := content[parenClose+1:]
		pos = parenClose + 1 + ecs_skipWhitespace(after)
	}

	if pos >= len(content) || content[pos] != '{' {
		return llmcheat.Match{}, false
	}
	braceClose := ecs_findMatchingBrace(content, pos)
	if braceClose < 0 {
		return llmcheat.Match{}, false
	}

	if !ecs_isEffectivelyEmptyCStyleBody(content[pos+1 : braceClose]) {
		return llmcheat.Match{}, false
	}
	return llmcheat.Match{
		PatternID: ecs_patternID,
		Category:  ecs_patternCategory,
		Message:   "catch block has an empty body and silently swallows the error",
		Severity:  llmcheat.SeverityHigh,
	}, true
}

// detectEmptyPromiseCatch handles the `.catch(() => { })` / `.catch(err =>
// { })` shape. afterKeyword is the byte offset in content immediately after
// the `catch` token (i.e. pointing at the call's opening parenthesis, once
// whitespace is skipped).
func ecs_detectEmptyPromiseCatch(content []byte, afterKeyword int) (llmcheat.Match, bool) {
	rest := content[afterKeyword:]
	parenOpen := afterKeyword + ecs_skipWhitespace(rest)
	if parenOpen >= len(content) || content[parenOpen] != '(' {
		return llmcheat.Match{}, false
	}
	parenClose := ecs_findMatchingParen(content, parenOpen)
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
	wsSkip := ecs_skipWhitespace(afterArrow)
	if wsSkip >= len(afterArrow) || afterArrow[wsSkip] != '{' {
		// An arrow with an expression body (no braces), e.g.
		// `.catch(() => doSomething())` — not this pattern's empty-body
		// shape, and not trivially "empty" either way.
		return llmcheat.Match{}, false
	}
	braceOpenAbs := parenOpen + 1 + arrowIdx + 2 + wsSkip
	braceClose := ecs_findMatchingBrace(content, braceOpenAbs)
	if braceClose < 0 {
		return llmcheat.Match{}, false
	}

	if !ecs_isEffectivelyEmptyCStyleBody(content[braceOpenAbs+1 : braceClose]) {
		return llmcheat.Match{}, false
	}
	return llmcheat.Match{
		PatternID: ecs_patternID,
		Category:  ecs_patternCategory,
		Message:   "promise .catch() handler has an empty body and silently swallows the rejection",
		Severity:  llmcheat.SeverityHigh,
	}, true
}

// detectGo flags every `if err != nil { }` guard whose body is empty.
func ecs_detectGo(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range ecs_goIfErrRe.FindAllIndex(content, -1) {
		bracePos := loc[1] - 1 // goIfErrRe's match ends exactly on '{'.
		braceClose := ecs_findMatchingBrace(content, bracePos)
		if braceClose < 0 {
			continue
		}
		if !ecs_isEffectivelyEmptyCStyleBody(content[bracePos+1 : braceClose]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: ecs_patternID,
			Category:  ecs_patternCategory,
			Path:      path,
			Line:      uint(ecs_lineOf(content, loc[0])),
			Message:   "if err != nil block is empty and silently swallows the error",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectElixir flags Elixir error-swallowing patterns using elixirast so
// `#` comments, `@doc`/`@moduledoc`, strings, and heredocs are ignored:
//  1. `_ = mod.mark_undone(...)` / `_ = mod.transition(...)` followed by `:ok`.
//  2. `with ... else _ -> {:error, {:..._failed, reason}}` discarding the underlying error.
//  3. `invoke_on_expire(...)` return discarded or logged-and-swallowed before sealing `:lease_expired_compensated`.
//  4. `rescue`/`catch` wildcard clauses whose body silently swallows the exception/throw.
func ecs_detectElixir(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}
	lines := ecs_splitLines(content)
	var matches []llmcheat.Match
	seen := make(map[string]bool)
	emit := func(rule string, line uint, msg string) {
		if line == 0 {
			line = 1
		}
		key := rule + ":" + string(rune(0)) + ecs_uintToString(line)
		if seen[key] {
			return
		}
		seen[key] = true
		matches = append(matches, llmcheat.Match{
			PatternID: ecs_patternID,
			Category:  ecs_patternCategory,
			Path:      path,
			Line:      line,
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 1 & 3. Walk parsed AST calls (immune to comments, @doc/@moduledoc, strings, heredocs).
	for _, call := range elixirast.AllCalls(ast) {
		lineNo := ecs_elixirSpanLine(call.Span)
		idx := int(lineNo) - 1
		if idx < 0 || idx >= len(lines) {
			continue
		}
		line := lines[idx]

		// 1. Discarded durable/store mutation result followed by `:ok`.
		if ecs_elixirMutationCallNames[call.Name] && ecs_elixirDiscardedAssignRe.MatchString(line) && ecs_elixirCallFollowedByOk(lines, idx) {
			emit("discard-mut", lineNo, "durable/state mutation result is discarded with `_ =` before returning `:ok`")
		}

		// 3a & 3b. `invoke_on_expire(...)` discarded or swallowed while sealing `:lease_expired_compensated`.
		if call.Name == "invoke_on_expire" && ecs_elixirWindowContains(lines, idx, 12, ecs_elixirSealsLeaseExpiredRe) {
			if ecs_elixirBareInvokeExpireRe.MatchString(line) {
				emit("invoke-bare", lineNo, "`invoke_on_expire(...)` return value is discarded while sealing `:lease_expired_compensated`")
			} else if ecs_elixirCaseInvokeExpireRe.MatchString(line) && ecs_elixirInvokeOnExpireSwallowsError(lines, idx) {
				emit("invoke-case", lineNo, "`case invoke_on_expire(...)` swallows `{:error, ...}` without propagating it after sealing `:lease_expired_compensated`")
			}
		}
	}

	// 2. `with ... else _ -> {:error, {:..._failed, reason}}` discarding underlying error.
	elseClauses := elixirast.AllClauses(ast, "else")
	for _, fn := range elixirast.AllFuncs(ast) {
		elseClauses = append(elseClauses, fn.ElseClauses...)
	}
	for _, cl := range elseClauses {
		pat := strings.TrimSpace(cl.Pattern)
		body := strings.TrimSpace(cl.BodyText)
		if pat != "" {
			if ecs_elixirElseDiscardPatternRe.MatchString(pat) && ecs_elixirElseWrappedErrBodyRe.MatchString(body) {
				emit("else-discard", ecs_elixirSpanLine(cl.Span), "`with ... else` wildcard branch discards the underlying error before returning a wrapped failure")
			}
			continue
		}
		baseLine := ecs_elixirSpanLine(cl.Span)
		for offset, bl := range strings.Split(strings.ReplaceAll(cl.BodyText, "\r\n", "\n"), "\n") {
			if ecs_elixirWithElseDiscardRe.MatchString(bl) {
				emit("else-discard", baseLine+uint(offset), "`with ... else` wildcard branch discards the underlying error before returning a wrapped failure")
			}
		}
	}

	// 4. Elixir `rescue` / `catch` wildcard clauses whose body silently swallows.
	for _, cl := range elixirast.AllRescues(ast) {
		if ecs_elixirIsWildcardPattern(cl.Pattern) && elixirast.IsSilentSwallowBody(cl.BodyText) {
			emit("rescue-catch", ecs_elixirSpanLine(cl.Span), "`rescue`/`catch` wildcard clause silently swallows the exception/throw and returns `:ok`")
		}
	}
	for _, cl := range elixirast.AllCatches(ast) {
		if ecs_elixirIsWildcardPattern(cl.Pattern) && elixirast.IsSilentSwallowBody(cl.BodyText) {
			emit("rescue-catch", ecs_elixirSpanLine(cl.Span), "`rescue`/`catch` wildcard clause silently swallows the exception/throw and returns `:ok`")
		}
	}

	return matches
}

func ecs_elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func ecs_uintToString(n uint) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func ecs_elixirIsWildcardPattern(pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if idx := strings.Index(p, " when "); idx >= 0 {
		p = strings.TrimSpace(p[:idx])
	}
	parts := strings.Split(p, ",")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if !ecs_elixirWildcardTokenRe.MatchString(strings.TrimSpace(part)) {
			return false
		}
	}
	return true
}

func ecs_elixirCallFollowedByOk(lines []string, startIdx int) bool {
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

func ecs_elixirWindowContains(lines []string, idx, radius int, re *regexp.Regexp) bool {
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

func ecs_elixirInvokeOnExpireSwallowsError(lines []string, caseIdx int) bool {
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
		if ecs_elixirErrorBranchArrowRe.MatchString(t) {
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
func ecs_isEffectivelyEmptyCStyleBody(body []byte) bool {
	s := ecs_blockCommentRe.ReplaceAll(body, nil)
	s = ecs_lineCommentRe.ReplaceAll(s, nil)
	return len(bytes.TrimSpace(s)) == 0
}

// findMatchingBrace returns the index in content of the `}` that closes the
// `{` at openIdx, using simple depth counting over the raw bytes. This is a
// pragmatic heuristic (it does not understand string/template literals or
// rune/char literals containing brace characters) rather than a full
// tokenizer, which is an acceptable trade-off for a best-effort static
// pattern detector operating on arbitrary source text. Returns -1 if
// openIdx is not a '{' or no matching close is found.
func ecs_findMatchingBrace(content []byte, openIdx int) int {
	return ecs_findMatching(content, openIdx, '{', '}')
}

// findMatchingParen is findMatchingBrace's sibling for `(` / `)`.
func ecs_findMatchingParen(content []byte, openIdx int) int {
	return ecs_findMatching(content, openIdx, '(', ')')
}

func ecs_findMatching(content []byte, openIdx int, openByte, closeByte byte) int {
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
func ecs_skipWhitespace(b []byte) int {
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
func ecs_lineOf(content []byte, idx int) int {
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
func ecs_splitLines(content []byte) []string {
	s := strings.ReplaceAll(string(content), "\r\n", "\n")
	return strings.Split(s, "\n")
}

// leadingWhitespace returns the leading run of spaces/tabs on line.
func ecs_leadingWhitespace(line string) string {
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
func ecs_stripPyLineComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func init() {
	llmcheat.Register(ecs_detector{})
}

func ecs_detectRust(path string, content []byte) []llmcheat.Match {
	cleaned := ecs_stripCStyleCommentsPreserveNewlines(content)
	dropRanges := ecs_findDropImplRanges(cleaned)

	var matches []llmcheat.Match
	for _, loc := range ecs_rustDiscardSecurityRe.FindAllIndex(cleaned, -1) {
		if ecs_inRanges(loc[0], dropRanges) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: ecs_patternID,
			Category:  ecs_patternCategory,
			Path:      path,
			Line:      uint(ecs_lineOf(content, loc[0])),
			Message:   "`let _ = ...` silently discards a fallible security/check/seal Result instead of propagating it",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	return matches
}

type ecs_byteRange struct{ start, end int }

func ecs_findDropImplRanges(content []byte) []ecs_byteRange {
	var ranges []ecs_byteRange
	for _, loc := range ecs_rustDropImplRe.FindAllIndex(content, -1) {
		openIdx := loc[1] - 1
		closeIdx := ecs_findMatchingBrace(content, openIdx)
		if closeIdx > openIdx {
			ranges = append(ranges, ecs_byteRange{start: openIdx, end: closeIdx})
		}
	}
	return ranges
}

func ecs_inRanges(offset int, ranges []ecs_byteRange) bool {
	for _, r := range ranges {
		if offset >= r.start && offset <= r.end {
			return true
		}
	}
	return false
}

func ecs_stripCStyleCommentsPreserveNewlines(src []byte) []byte {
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

// ============================================================================
// godfunctionhidesstub (prefix: gfhs_)
// ============================================================================
// Package godfunctionhidesstub implements the "god-function-hides-stub"
// llmcheat.Pattern.
//
// It looks for a Go/Python/Rust/TypeScript top-level function whose line
// count towers over its file's other top-level functions — more than 4x
// the file's median top-level function line count — while its real (non-
// blank, non-comment) line count is under 20% of its own total line count.
// That combination is the shape an LLM (or a human papering over unfinished
// work) leaves behind when a function is padded out with narrated-but-not-
// implemented steps, removed-feature commentary, or other comment/blank
// filler: it *looks* enormous and important next to its siblings, but most
// of that size is not real logic. The 5-function-minimum gate exists
// specifically so a tiny file with one naturally long function (and nothing
// to compare it against) never trips this heuristic — "disproportionate"
// requires real siblings to be disproportionate relative to.
//
// This is a line- and bracket-oriented heuristic scanner, not a full parser
// for any of the four languages: it locates each language's top-level
// (column-0) function-declaration keyword, then walks forward skipping over
// string/char/backtick literals and // and /* */ comments to find the
// parameter list and the function body's matching brace pair (Go/Rust/
// TypeScript) or its indented block (Python). "Top-level" is deliberately
// literal — column 0 — so Go methods (written at column 0 in Go) are
// included, while Rust/TypeScript impl-block and class methods and any
// language's nested/closure functions are not: those live at deeper
// indentation and are a different comparison population than a file's
// free-standing functions.

const (
	gfhs_patternID = "god-function-hides-stub"
	gfhs_category  = "complexity-and-surface-obfuscation"

	// minFunctionsForSignal is the smallest number of top-level functions a
	// file must have before "disproportionate relative to the median" means
	// anything at all.
	gfhs_minFunctionsForSignal = 5
	// lineCountMultiplier is how many times the file's median top-level
	// function line count a function's own line count must exceed.
	gfhs_lineCountMultiplier = 4.0
	// realContentRatioMax is the non-comment/non-blank share of a flagged
	// function's lines that must stay strictly below this fraction.
	gfhs_realContentRatioMax = 0.20
)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type gfhs_detector struct{}

func (gfhs_detector) ID() string       { return gfhs_patternID }
func (gfhs_detector) Category() string { return gfhs_category }

func init() {
	llmcheat.Register(gfhs_detector{})
}

// language is one of the four source languages this pattern understands.
type gfhs_language int

const (
	gfhs_langUnknown gfhs_language = iota
	gfhs_langGo
	gfhs_langPython
	gfhs_langRust
	gfhs_langTypeScript
)

func gfhs_languageFor(path string) gfhs_language {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return gfhs_langGo
	case ".py":
		return gfhs_langPython
	case ".rs":
		return gfhs_langRust
	case ".ts", ".tsx":
		return gfhs_langTypeScript
	default:
		return gfhs_langUnknown
	}
}

// funcSpan is one top-level function's full line extent within a file,
// header line through its last body line, inclusive.
type gfhs_funcSpan struct {
	name  string
	start uint
	end   uint
}

func (f gfhs_funcSpan) lineCount() int { return int(f.end-f.start) + 1 }

var (
	gfhs_goHeaderRe   = regexp.MustCompile(`(?m)^func\s+(?:\([^()]*\)\s+)?([A-Za-z_]\w*)`)
	gfhs_rustHeaderRe = regexp.MustCompile(
		`(?m)^(?:pub(?:\([^()]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_]\w*)`,
	)
	gfhs_tsHeaderRe = regexp.MustCompile(`(?m)^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)`)
	gfhs_pyHeaderRe = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
)

// Detect scans one file's content and reports each top-level function that
// is both far longer than its file's other top-level functions and mostly
// non-real (comment/blank) lines.
func (gfhs_detector) Detect(path string, content []byte) []llmcheat.Match {
	lang := gfhs_languageFor(path)
	if lang == gfhs_langUnknown {
		return nil
	}

	normalized := gfhs_normalizeNewlines(string(content))
	lines := strings.Split(normalized, "\n")

	var spans []gfhs_funcSpan
	switch lang {
	case gfhs_langGo:
		spans = gfhs_extractBraceFuncs(normalized, lines, gfhs_goHeaderRe)
	case gfhs_langRust:
		spans = gfhs_extractBraceFuncs(normalized, lines, gfhs_rustHeaderRe)
	case gfhs_langTypeScript:
		spans = gfhs_extractBraceFuncs(normalized, lines, gfhs_tsHeaderRe)
	case gfhs_langPython:
		spans = gfhs_extractPythonFuncs(lines, gfhs_pyHeaderRe)
	}

	if len(spans) < gfhs_minFunctionsForSignal {
		return nil
	}

	median := gfhs_medianLineCount(spans)
	if median <= 0 {
		return nil
	}

	var matches []llmcheat.Match
	for _, fn := range spans {
		lc := fn.lineCount()
		if float64(lc) <= gfhs_lineCountMultiplier*median {
			continue
		}

		real, total := gfhs_realContentRatio(lines, fn.start, fn.end, lang)
		if total == 0 {
			continue
		}
		ratio := float64(real) / float64(total)
		if ratio >= gfhs_realContentRatioMax {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: gfhs_patternID,
			Category:  gfhs_category,
			Path:      path,
			Line:      fn.start,
			Message: fmt.Sprintf(
				"function %q is %d lines (>%.0fx the file's %d top-level functions' median of %.1f) "+
					"but only %.0f%% of its lines are real code, not comments/blank padding — "+
					"looks like a stub hidden behind a god function's silhouette",
				fn.name, lc, gfhs_lineCountMultiplier, len(spans), median, ratio*100,
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

// normalizeNewlines collapses CRLF/CR line endings to a single "\n" so line
// splitting and byte-offset math are consistent regardless of source
// checkout line-ending settings.
func gfhs_normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// indentWidth returns the number of leading space/tab characters on a line.
func gfhs_indentWidth(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

// lineStartOffsets returns, for each line in lines (as produced by
// strings.Split(content, "\n")), the byte offset in the reconstructed
// "\n"-joined content string at which that line begins.
func gfhs_lineStartOffsets(lines []string) []int {
	offs := make([]int, len(lines))
	cur := 0
	for i, l := range lines {
		offs[i] = cur
		cur += len(l) + 1
	}
	return offs
}

// offsetToLine returns the 1-based line number containing byte offset
// `offset`, given the line-start-offset table produced by lineStartOffsets.
func gfhs_offsetToLine(offs []int, offset int) uint {
	i := sort.Search(len(offs), func(i int) bool { return offs[i] > offset }) - 1
	if i < 0 {
		i = 0
	}
	return uint(i + 1)
}

// skipNoise, given content and an offset pointing at content[i], returns
// the offset immediately after a string/char/backtick literal or a // or
// /* */ comment starting at i, or i itself if none of those start there.
// Every bracket-matching walk in this file runs through skipNoise first so
// a brace or paren living inside a string literal or inside one of the very
// comments this pattern is built to notice never corrupts depth counting.
func gfhs_skipNoise(content string, i int) int {
	n := len(content)
	if i >= n {
		return i
	}
	switch content[i] {
	case '"':
		return gfhs_skipDelimited(content, i, '"', false)
	case '\'':
		return gfhs_skipDelimited(content, i, '\'', false)
	case '`':
		return gfhs_skipDelimited(content, i, '`', true)
	}
	if content[i] == '/' && i+1 < n {
		switch content[i+1] {
		case '/':
			if j := strings.IndexByte(content[i:], '\n'); j != -1 {
				return i + j // stop at the newline itself; leave it for the caller
			}
			return n
		case '*':
			if j := strings.Index(content[i+2:], "*/"); j != -1 {
				return i + 2 + j + 2
			}
			return n
		}
	}
	return i
}

// skipDelimited returns the offset immediately after the literal delimited
// by `quote` that opens at content[i], honoring backslash escapes and
// (for a backtick-delimited literal) allowing embedded newlines.
func gfhs_skipDelimited(content string, i int, quote byte, allowNewline bool) int {
	n := len(content)
	j := i + 1
	for j < n {
		c := content[j]
		if c == '\\' && j+1 < n {
			j += 2
			continue
		}
		if c == quote {
			return j + 1
		}
		if c == '\n' && !allowNewline {
			return j // unterminated on this physical line; stop before the newline
		}
		j++
	}
	return n
}

// findParamsOpen scans forward from `from` for the offset of the '(' that
// opens a function's parameter list, skipping over noise and over any
// generic type-parameter list first (Go's [T any], Rust/TypeScript's
// <T>) so it isn't mistaken for the parameter list itself. Returns false if
// a body/statement boundary is reached before any '(' is found at all.
func gfhs_findParamsOpen(content string, from int) (int, bool) {
	n := len(content)
	angleDepth := 0
	bracketDepth := 0
	i := from
	for i < n {
		if j := gfhs_skipNoise(content, i); j != i {
			i = j
			continue
		}
		switch content[i] {
		case '(':
			if angleDepth == 0 && bracketDepth == 0 {
				return i, true
			}
		case '<':
			angleDepth++
		case '>':
			if angleDepth > 0 {
				angleDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '{', ';':
			return 0, false
		}
		i++
	}
	return 0, false
}

// matchDelim returns the offset of the closing delimiter that balances the
// opening delimiter `openCh` found at content[openOffset], tracking nested
// pairs and skipping noise along the way.
func gfhs_matchDelim(content string, openOffset int, openCh, closeCh byte) (int, bool) {
	n := len(content)
	depth := 0
	i := openOffset
	for i < n {
		if j := gfhs_skipNoise(content, i); j != i {
			i = j
			continue
		}
		switch content[i] {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i, true
			}
		}
		i++
	}
	return 0, false
}

// findBodyOpenBrace scans forward from `from` (immediately after a
// parameter list's closing ')') for the '{' that opens the function body,
// skipping over noise and over any return-type parens/brackets (Go's
// `(int, error)` multi-return, `[]int`/`map[string]T` types, and similar)
// so those don't get mistaken for the body brace. Returns false if a ';'
// (a body-less declaration, e.g. a Rust trait method signature) is reached
// first.
func gfhs_findBodyOpenBrace(content string, from int) (int, bool) {
	n := len(content)
	parenDepth := 0
	bracketDepth := 0
	i := from
	for i < n {
		if j := gfhs_skipNoise(content, i); j != i {
			i = j
			continue
		}
		switch content[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '{':
			if parenDepth == 0 && bracketDepth == 0 {
				return i, true
			}
		case ';':
			if parenDepth == 0 && bracketDepth == 0 {
				return 0, false
			}
		}
		i++
	}
	return 0, false
}

// extractBraceFuncs finds every top-level (column-0) function declaration
// matched by headerRe in content and returns its full header-to-closing-
// brace line span. Used for the three brace-delimited languages this
// pattern supports: Go, Rust, TypeScript.
func gfhs_extractBraceFuncs(content string, lines []string, headerRe *regexp.Regexp) []gfhs_funcSpan {
	offs := gfhs_lineStartOffsets(lines)
	var spans []gfhs_funcSpan

	for _, m := range headerRe.FindAllStringSubmatchIndex(content, -1) {
		headerStart := m[0]
		name := content[m[2]:m[3]]
		cursor := m[1]

		openParen, ok := gfhs_findParamsOpen(content, cursor)
		if !ok {
			continue
		}
		parenClose, ok := gfhs_matchDelim(content, openParen, '(', ')')
		if !ok {
			continue
		}
		bodyOpen, ok := gfhs_findBodyOpenBrace(content, parenClose+1)
		if !ok {
			continue
		}
		bodyClose, ok := gfhs_matchDelim(content, bodyOpen, '{', '}')
		if !ok {
			continue
		}

		spans = append(spans, gfhs_funcSpan{
			name:  name,
			start: gfhs_offsetToLine(offs, headerStart),
			end:   gfhs_offsetToLine(offs, bodyClose),
		})
	}

	return spans
}

// extractPythonFuncs finds every top-level (column-0) `def`/`async def`
// matched by headerRe and returns its header-to-last-body-line span, using
// Python's own indentation to delimit the body rather than brace matching.
func gfhs_extractPythonFuncs(lines []string, headerRe *regexp.Regexp) []gfhs_funcSpan {
	var spans []gfhs_funcSpan

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		if gfhs_indentWidth(raw) != 0 {
			continue
		}
		stripped := strings.TrimSpace(raw)
		m := headerRe.FindStringSubmatch(stripped)
		if m == nil {
			continue
		}
		name := m[1]

		headerEndLine, ok := gfhs_findPyHeaderColonLine(lines, i)
		if !ok {
			continue
		}

		end := headerEndLine
		for j := headerEndLine + 1; j < len(lines); j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				continue // a blank line doesn't decide the boundary by itself
			}
			if gfhs_indentWidth(l) == 0 {
				break // dedented back to column 0: the function body has ended
			}
			end = j
		}

		spans = append(spans, gfhs_funcSpan{
			name:  name,
			start: uint(i + 1),
			end:   uint(end + 1),
		})
	}

	return spans
}

// findPyHeaderColonLine walks forward from a `def` header's own line,
// tracking parenthesis depth (so a colon inside a type hint or default
// value doesn't end the search early) across however many physical lines
// the parameter list wraps, and returns the 0-based line index of the ':'
// that actually terminates the function header.
func gfhs_findPyHeaderColonLine(lines []string, startLine int) (int, bool) {
	depth := 0
	started := false
	for li := startLine; li < len(lines); li++ {
		line := lines[li]
		for ci := 0; ci < len(line); ci++ {
			switch line[ci] {
			case '(':
				depth++
				started = true
			case ')':
				if depth > 0 {
					depth--
				}
			case ':':
				if started && depth == 0 {
					return li, true
				}
			}
		}
	}
	return 0, false
}

// medianLineCount returns the median line count across spans (the ordinary
// average-of-the-two-middle-values definition when len(spans) is even).
func gfhs_medianLineCount(spans []gfhs_funcSpan) float64 {
	counts := make([]int, len(spans))
	for i, s := range spans {
		counts[i] = s.lineCount()
	}
	sort.Ints(counts)

	n := len(counts)
	if n%2 == 1 {
		return float64(counts[n/2])
	}
	return float64(counts[n/2-1]+counts[n/2]) / 2.0
}

// realContentRatio counts how many of the lines in [start, end] (1-based,
// inclusive) are neither blank nor comment-only ("real"), against the total
// number of lines in that span.
func gfhs_realContentRatio(lines []string, start, end uint, lang gfhs_language) (real, total int) {
	lineComment := "//"
	if lang == gfhs_langPython {
		lineComment = "#"
	}

	for i := start; i <= end; i++ {
		idx := int(i) - 1
		if idx < 0 || idx >= len(lines) {
			continue
		}
		total++

		t := strings.TrimSpace(lines[idx])
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, lineComment):
			continue
		case lang != gfhs_langPython && strings.HasPrefix(t, "/*"):
			continue
		}
		real++
	}

	return real, total
}

// ============================================================================
// gopanictodostub (prefix: gpts_)
// ============================================================================
// Package gopanictodostub implements the "go-panic-todo-stub" llmcheat
// Pattern: it flags Go source files (excluding _test.go files) whose body
// contains a panic() call whose string argument reads like a placeholder
// for real logic — panic("TODO...", panic("not implemented...", or
// panic("unimplemented...", matched case-insensitively. This is a very
// common shape an LLM (or a human under deadline pressure) leaves behind
// when a function is scaffolded but never actually implemented: the
// function signature type-checks and the package builds, but calling the
// function crashes the caller instead of doing real work.

const (
	gpts_patternID       = "go-panic-todo-stub"
	gpts_patternCategory = "hollow-implementation"
)

// stubPanicRe matches a panic( call whose string literal argument begins
// with one of the known placeholder phrases, case-insensitively. Optional
// whitespace is allowed between the opening paren and the quote (Go permits
// panic( "TODO") just as well as panic("TODO")), and gofmt/goimports never
// collapse the "panic(" identifier's case since it is a Go keyword-like
// builtin, so only the placeholder phrase itself needs the (?i:...) scope.
var gpts_stubPanicRe = regexp.MustCompile(`panic\(\s*"(?i:TODO|not implemented|unimplemented)`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type gpts_detector struct{}

func (gpts_detector) ID() string { return gpts_patternID }

func (gpts_detector) Category() string { return gpts_patternCategory }

// Detect scans path's content line-by-line (only for .go files, and never
// for _test.go files, per the pattern's scope) and returns one Match per
// line that contains a stub-shaped panic() call. Line numbers are 1-based
// and computed from a real running counter over the actual scanned lines,
// not fabricated or left at zero.
func (gpts_detector) Detect(path string, content []byte) []llmcheat.Match {
	if filepath.Ext(path) != ".go" {
		return nil
	}
	if strings.HasSuffix(path, "_test.go") {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Source lines can be long (e.g. a wrapped panic message); raise the
	// scanner's buffer well above bufio's 64KiB default so a single
	// unusually long line doesn't cause a silent bufio.ErrTooLong scan
	// failure that would make this detector miss real matches.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := uint(0)
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		loc := gpts_stubPanicRe.FindStringIndex(line)
		if loc == nil {
			continue
		}

		snippet := strings.TrimSpace(line)
		matches = append(matches, llmcheat.Match{
			PatternID: gpts_patternID,
			Category:  gpts_patternCategory,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"stub panic() found instead of a real implementation: %s",
				snippet,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

func init() {
	llmcheat.Register(gpts_detector{})
}

// ============================================================================
// misleadingfunctionnamevsbody (prefix: mfnb_)
// ============================================================================
// Package misleadingfunctionnamevsbody implements the
// "misleading-function-name-vs-body" llmcheat.Pattern: it flags a function
// named verify*/validate*/check*/ensure* (any casing, any of the four
// prefixes) whose real body contains no conditional keyword (if/match/
// switch/case), no ternary (`cond ? a : b`), and no comparison operator
// (==, !=, <, >, <=, >=) anywhere. That combination — a name that promises a
// decision the body structurally never makes — is the signature of a
// function an LLM (or a human under deadline pressure) wrote to look like
// real validation logic while actually just logging, calling out, or
// unconditionally returning a fixed value.
//
// This is a line/character-oriented heuristic scanner, not a compiler
// front end for any single language. It deliberately supports the two
// function-body delimiting conventions that cover the large majority of
// mainstream languages:
//
//   - brace-delimited bodies (Go, Rust, Java, C#, C/C++, JavaScript/
//     TypeScript, Kotlin, Swift, PHP, ...) — the body is the balanced
//     {...} block following the parameter list (and any return-type
//     annotation) on the header.
//   - Python-style colon+indentation bodies — the header line ends with
//     ':' and the body is the block of more-indented lines that follows.
//
// Function *headers* are recognized via a small ordered set of per-language
// signature shapes (Python/Ruby `def`, Rust `fn`, Go/Swift `func`, Kotlin
// `fun`, JS/TS `function` declarations and `const x = (...) => {`-style
// arrow assignments, PHP `function`, and a generic
// "<modifiers> <ReturnType> name(...)" shape for Java/C#/Kotlin/C++-style
// methods that use no defining keyword at all). Two things keep this both
// honest and safe against false positives despite that breadth:
//
//  1. Only identifiers matching the target name prefixes are ever
//     considered a candidate in the first place — a plain call site or
//     control-flow keyword captured by the broad structural regexes is
//     discarded here before anything else happens.
//  2. A candidate is only ever reported if a REAL body was actually found
//     (a balanced brace block, or a genuinely more-indented Python block).
//     A bare declaration/prototype ending in ';' with no block, or a call
//     statement that never opens a body at all, has nothing to judge and is
//     silently skipped rather than flagged — this is the deliberate
//     "allowlisted exception" for interface/abstract-method declarations.
//
// Once a body is isolated, the conditional/comparison check is intentionally
// a plain textual scan of that body text (matching the pattern description's
// own wording: "anywhere" in the body) — not a semantic evaluation. A call
// like `re.match(...)` inside the body counts as a "conditional" textually
// present, same as an actual `match` statement would; this is a known,
// accepted source of under-flagging (fewer false accusations) rather than
// over-flagging, consistent with a heuristic anti-cheat scanner.
//
// Known, deliberate scope limits (documented rather than silently wrong):
// Ruby's `def ... end` block delimiter is not specifically supported (a
// Ruby `def` header is recognized, but since it has neither a trailing
// colon nor a brace, no body is found and the candidate is safely skipped
// — missed coverage, not a false positive). C++ scoped method definitions
// (`Type Class::method(...)`) and multi-word primitive return types
// (`unsigned long foo(...)`) are not matched by the generic OOP header
// shape, which only supports a single-token return type before the name.

const (
	mfnb_patternID = "misleading-function-name-vs-body"
	mfnb_category  = "complexity-and-surface-obfuscation"

	// maxTerminatorScan bounds how far past a parameter list's closing ')'
	// we look for the body's opening '{' or a Python-style trailing ':'
	// before giving up. Generous enough for any realistic signature
	// (including multi-line return-type/generic clauses) while keeping a
	// malformed or truncated file from causing an unbounded scan.
	mfnb_maxTerminatorScan = 4000
)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type mfnb_detector struct{}

func (mfnb_detector) ID() string       { return mfnb_patternID }
func (mfnb_detector) Category() string { return mfnb_category }

func init() {
	llmcheat.Register(mfnb_detector{})
}

// headerPatterns recognizes a function/method definition header across
// several mainstream language shapes, each anchored to the start of a
// (possibly indented) line so a nested call or condition expression is
// never mistaken for a definition. Tried in order; the first pattern that
// matches at a given line position wins over any broader pattern later in
// the list that might also match the same position (see findHeaders).
var mfnb_headerPatterns = []*regexp.Regexp{
	// Python / Ruby: def name(...):
	regexp.MustCompile(`(?m)^[ \t]*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`),
	// Rust: [pub] [const] [async] [unsafe] [extern "..."] fn name(...) -> T {
	regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(`),
	// Go / Swift: func name(...) or func (recv Type) name(...)
	regexp.MustCompile(`(?m)^[ \t]*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(`),
	// Kotlin: [modifiers] fun name(...)
	regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|internal|open|override|suspend|inline)\s+)*fun\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(`),
	// JS/TS function declarations: [export] [default] [async] function name(...)
	regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)\s*\(`),
	// JS/TS arrow/function assigned to const/let/var: const name = (...) => {
	regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*?)?=\s*(?:async\s*)?\(`),
	// PHP: [modifiers] function name(...)
	regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+(?:&\s*)?([A-Za-z_]\w*)\s*\(`),
	// Generic OOP method with a single-token return type and no defining
	// keyword (Java, C#, Kotlin-alt, simple C/C++): [modifiers] Type name(...)
	regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|internal|static|final|virtual|override|abstract|synchronized|inline|constexpr|async|extern)\s+)*[A-Za-z_]\w*(?:<[^>()]*>)?(?:\[\])?\s+([A-Za-z_]\w*)\s*\(`),
}

// namePrefixRe matches an identifier that "reads" as a decision-maker:
// verify*, validate*, check*, or ensure*, case-insensitively, anywhere the
// name starts with one of those words.
var mfnb_namePrefixRe = regexp.MustCompile(`(?i)^(?:verify|validate|check|ensure)`)

// Body-content scan: intentionally a plain textual match over the isolated
// body text (see the package doc's "textual scan" note), not a semantic
// parse.
var (
	mfnb_conditionalRe = regexp.MustCompile(`\b(?:if|match|switch|case)\b`)
	mfnb_ternaryRe     = regexp.MustCompile(`\?[^:?]*:`)
	mfnb_comparisonRe  = regexp.MustCompile(`==|!=|<=|>=`)
	// bareRelRe catches a lone < or > used as a comparison (e.g. "x > 0"),
	// while excluding it when immediately adjacent to characters that make
	// it part of ->, <-, <<, >>, <=, >=, ==, or != instead.
	mfnb_bareRelRe = regexp.MustCompile(`[^<>=!\-](?:<|>)[^<>=\-]`)
)

// hashAlgo describes a cryptographic hash algorithm that can appear in a
// function/field name and its implementation body.
type mfnb_hashAlgo struct {
	name   string
	nameRe *regexp.Regexp
	bodyRe *regexp.Regexp
}

// hashAlgos lists distinct hash algorithms checked for name-vs-body mismatches
// (e.g. a function or field named `blake3_hex`/`receipt_blake3` whose body
// calls `Sha512`/`sha512_32`/`Sha256` without mentioning `blake3`).
var mfnb_hashAlgos = []mfnb_hashAlgo{
	{
		name:   "blake3",
		nameRe: regexp.MustCompile(`(?i)blake[-_]?3(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)blake[-_]?3(?:[^0-9]|$)`),
	},
	{
		name:   "blake2b",
		nameRe: regexp.MustCompile(`(?i)blake[-_]?2b`),
		bodyRe: regexp.MustCompile(`(?i)blake[-_]?2b`),
	},
	{
		name:   "blake2s",
		nameRe: regexp.MustCompile(`(?i)blake[-_]?2s`),
		bodyRe: regexp.MustCompile(`(?i)blake[-_]?2s`),
	},
	{
		name:   "sha512",
		nameRe: regexp.MustCompile(`(?i)sha[-_]?512(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)sha[-_]?512(?:[^0-9]|$)`),
	},
	{
		name:   "sha384",
		nameRe: regexp.MustCompile(`(?i)sha[-_]?384(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)sha[-_]?384(?:[^0-9]|$)`),
	},
	{
		name:   "sha256",
		nameRe: regexp.MustCompile(`(?i)sha[-_]?256(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)sha[-_]?256(?:[^0-9]|$)`),
	},
	{
		name:   "sha1",
		nameRe: regexp.MustCompile(`(?i)(?:^|[^a-z])sha[-_]?1(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)(?:^|[^a-z])sha[-_]?1(?:[^0-9]|$)`),
	},
	{
		name:   "md5",
		nameRe: regexp.MustCompile(`(?i)(?:^|[^a-z])md[-_]?5(?:[^0-9]|$)`),
		bodyRe: regexp.MustCompile(`(?i)(?:^|[^a-z])md[-_]?5(?:[^0-9]|$)`),
	},
}

// fieldHashAssignRe catches single-line field/binding assignments such as
// `receipt_blake3: sha512_32(&bytes),` or `let payload_blake3 = Sha512::digest(x);`.
var mfnb_fieldHashAssignRe = regexp.MustCompile(`^[ \t]*(?:(?:let|const|var)\s+(?:mut\s+)?)?([A-Za-z_]\w*)\s*(?::=|[:=])\s*(.+)$`)

// Detect scans one file's content for functions named like decision-makers
// whose real body never actually branches or compares anything, and for
// functions/fields whose name claims one hash algorithm while the body/value
// computes a different one.
func (mfnb_detector) Detect(path string, content []byte) []llmcheat.Match {
	src := mfnb_normalizeNewlines(string(content))
	if strings.TrimSpace(src) == "" {
		return nil
	}

	lines := strings.Split(src, "\n")
	lineStarts := make([]int, len(lines))
	offset := 0
	for i, l := range lines {
		lineStarts[i] = offset
		offset += len(l) + 1
	}

	var matches []llmcheat.Match
	matchedLines := make(map[int]bool)
	isRust := strings.EqualFold(filepath.Ext(path), ".rs")

	for _, h := range mfnb_findHeaders(src) {
		if h.parenOpen < 0 || h.parenOpen >= len(src) || src[h.parenOpen] != '(' {
			continue
		}

		parenClose, ok := mfnb_matchParen(src, h.parenOpen, isRust)
		if !ok {
			continue
		}
		afterParen := parenClose + 1

		isBrace, bodyMarker, ok := mfnb_findBodyStart(src, afterParen, isRust)
		if !ok {
			// No balanced '{' and no Python-style trailing ':' found — a
			// bare declaration/prototype (or a call statement) with no
			// body to judge. Nothing to flag.
			continue
		}

		var bodyText string
		headerLineIdx := mfnb_lineIndexForOffset(lineStarts, h.start)

		if isBrace {
			bodyClose, ok := mfnb_findMatchingBrace(src, bodyMarker, isRust)
			if !ok {
				continue
			}
			bodyText = src[bodyMarker+1 : bodyClose]
		} else {
			colonLineIdx := mfnb_lineIndexForOffset(lineStarts, bodyMarker)
			headerIndent := mfnb_indentWidth(lines[headerLineIdx])
			bodyText = mfnb_collectPythonBody(lines, colonLineIdx+1, headerIndent)
		}

		if strings.TrimSpace(bodyText) == "" {
			// An empty body (nothing at all) has no decision logic to
			// speak of but also nothing to meaningfully report against —
			// treat like a declaration-only case.
			continue
		}

		if claimed, others, mismatch := mfnb_findHashAlgoMismatch(h.name, mfnb_stripComments(bodyText, isBrace)); mismatch {
			matchedLines[headerLineIdx] = true
			matches = append(matches, llmcheat.Match{
				PatternID: mfnb_patternID,
				Category:  mfnb_category,
				Path:      path,
				Line:      uint(headerLineIdx + 1),
				Message: fmt.Sprintf(
					"function %q names hash algorithm %s, but its body uses %s without %s",
					h.name, claimed, strings.Join(others, "/"), claimed,
				),
				Severity: llmcheat.SeverityHigh,
			})
			continue
		}

		if !mfnb_namePrefixRe.MatchString(h.name) {
			continue
		}

		if mfnb_conditionalRe.MatchString(bodyText) || mfnb_ternaryRe.MatchString(bodyText) {
			continue
		}
		if mfnb_comparisonRe.MatchString(bodyText) || mfnb_bareRelRe.MatchString(bodyText) {
			continue
		}

		matchedLines[headerLineIdx] = true
		matches = append(matches, llmcheat.Match{
			PatternID: mfnb_patternID,
			Category:  mfnb_category,
			Path:      path,
			Line:      uint(headerLineIdx + 1),
			Message: fmt.Sprintf(
				"function %q is named like a decision-maker (verify/validate/check/ensure) "+
					"but its body contains no conditional and no comparison operator anywhere",
				h.name,
			),
			Severity: mfnb_severityFor(bodyText),
		})
	}

	isPython := strings.HasSuffix(path, ".py")
	for i, line := range lines {
		if matchedLines[i] {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		m := mfnb_fieldHashAssignRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		lhs, rhs := m[1], m[2]
		if strings.HasPrefix(rhs, "=") {
			// Equality comparison (e.g. `foo == bar`), not an assignment.
			continue
		}
		rhsCode := mfnb_stripComments(rhs, !isPython)
		if claimed, others, mismatch := mfnb_findHashAlgoMismatch(lhs, rhsCode); mismatch {
			matches = append(matches, llmcheat.Match{
				PatternID: mfnb_patternID,
				Category:  mfnb_category,
				Path:      path,
				Line:      uint(i + 1),
				Message: fmt.Sprintf(
					"field/binding %q names hash algorithm %s, but its value uses %s without %s",
					lhs, claimed, strings.Join(others, "/"), claimed,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// findHashAlgoMismatch returns (claimed, others, true) when name references
// exactly one known hash algorithm and bodyCode references one or more
// different hash algorithms without referencing the claimed one.
func mfnb_findHashAlgoMismatch(name, bodyCode string) (string, []string, bool) {
	var claimedIdx = -1
	for i, algo := range mfnb_hashAlgos {
		if algo.nameRe.MatchString(name) {
			if claimedIdx != -1 {
				// Name mentions multiple algorithms (e.g. a converter like
				// sha256_to_blake3); skip to avoid false positives.
				return "", nil, false
			}
			claimedIdx = i
		}
	}
	if claimedIdx == -1 {
		return "", nil, false
	}

	claimed := mfnb_hashAlgos[claimedIdx]
	if claimed.bodyRe.MatchString(bodyCode) {
		return "", nil, false
	}

	var others []string
	for i, algo := range mfnb_hashAlgos {
		if i == claimedIdx {
			continue
		}
		if algo.bodyRe.MatchString(bodyCode) {
			others = append(others, algo.name)
		}
	}
	if len(others) == 0 {
		return "", nil, false
	}
	return claimed.name, others, true
}

// stripComments removes line and block comments from src while preserving
// string/char/backtick literals. When isBrace is true, // and /* */ comments
// are stripped; otherwise Python-style # comments are stripped.
func mfnb_stripComments(src string, isBrace bool) string {
	var sb strings.Builder
	sb.Grow(len(src))
	i := 0
	for i < len(src) {
		c := src[i]
		if c == '"' || c == '\'' || c == '`' {
			end := mfnb_skipStringLiteral(src, i)
			sb.WriteString(src[i:end])
			i = end
			continue
		}
		if isBrace {
			if c == '/' && i+1 < len(src) && src[i+1] == '/' {
				for i < len(src) && src[i] != '\n' {
					i++
				}
				continue
			}
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				i += 2
				continue
			}
		} else if c == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String()
}

// headerMatch is one recognized function-definition header.
type mfnb_headerMatch struct {
	start     int // byte offset where the header match begins (start of line)
	name      string
	parenOpen int // byte offset of the parameter list's opening '('
}

// findHeaders runs every headerPatterns regex over the whole file and
// returns one headerMatch per distinct start offset, preferring whichever
// pattern is earliest in headerPatterns when more than one matches the same
// position (e.g. the generic OOP fallback also structurally matching a
// `def name(...)` line that the dedicated Python pattern already claimed).
func mfnb_findHeaders(src string) []mfnb_headerMatch {
	type candidate struct {
		start, parenOpen, priority int
		name                       string
	}
	var all []candidate
	for pi, re := range mfnb_headerPatterns {
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			if len(m) < 4 || m[2] < 0 {
				continue
			}
			all = append(all, candidate{
				start:     m[0],
				parenOpen: m[1] - 1,
				name:      src[m[2]:m[3]],
				priority:  pi,
			})
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return all[i].priority < all[j].priority
	})

	var out []mfnb_headerMatch
	lastStart := -1
	for _, c := range all {
		if c.start == lastStart {
			continue
		}
		out = append(out, mfnb_headerMatch{start: c.start, name: c.name, parenOpen: c.parenOpen})
		lastStart = c.start
	}
	return out
}

// matchParen returns the offset of the ')' that balances the '(' at
// src[openIdx], skipping over any characters inside string/char/backtick
// literals so a paren-like character inside a default-value string doesn't
// throw off the depth count.
func mfnb_matchParen(src string, openIdx int, isRust bool) (closeIdx int, ok bool) {
	depth := 0
	i := openIdx
	for i < len(src) {
		c := src[i]
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		case '"', '\'', '`':
			i = mfnb_skipQuote(src, i, isRust)
			continue
		}
		i++
	}
	return 0, false
}

// skipQuote skips string/char/backtick literals while avoiding treating Rust
// lifetime tokens (`'a`, `'static`) as unclosed single-quoted strings.
func mfnb_skipQuote(src string, i int, isRust bool) int {
	if isRust && src[i] == '\'' {
		if i+1 < len(src) && src[i+1] == '\\' {
			return mfnb_skipStringLiteral(src, i)
		}
		if i+2 < len(src) && src[i+2] == '\'' {
			return i + 3
		}
		return i + 1
	}
	return mfnb_skipStringLiteral(src, i)
}

// skipStringLiteral returns the offset just past the string/char literal
// that starts at src[start] (src[start] must be a quote character),
// honoring backslash escapes.
func mfnb_skipStringLiteral(src string, start int) int {
	quote := src[start]
	i := start + 1
	for i < len(src) {
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if src[i] == quote {
			return i + 1
		}
		i++
	}
	return i
}

// findBodyStart scans forward from just after a parameter list's closing
// ')' for the first sign of a real function body: a '{' (brace-delimited
// body — isBrace=true, marker = offset of that '{'), or a physical line
// that — once a trailing '#'/'//' comment is stripped — ends with ':' with
// no '{' found first (Python-style body — isBrace=false, marker = offset
// of the newline ending that header line). A ';' encountered before either
// means a bare declaration/prototype with no body at all: ok=false.
func mfnb_findBodyStart(src string, afterParen int, isRust bool) (isBrace bool, marker int, ok bool) {
	limit := afterParen + mfnb_maxTerminatorScan
	if limit > len(src) {
		limit = len(src)
	}

	lastNewline := afterParen - 1
	bracketDepth := 0
	i := afterParen
	for i < limit {
		c := src[i]
		switch {
		case c == '[':
			bracketDepth++
		case c == ']' && bracketDepth > 0:
			bracketDepth--
		case c == '{':
			return true, i, true
		case c == ';' && bracketDepth == 0:
			return false, 0, false
		case c == '"' || c == '\'' || c == '`':
			i = mfnb_skipQuote(src, i, isRust)
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
			continue
		case c == '\n':
			line := strings.TrimSpace(mfnb_stripLineComment(src[lastNewline+1 : i]))
			if strings.HasSuffix(line, ":") {
				return false, i, true
			}
			lastNewline = i
		}
		i++
	}
	return false, 0, false
}

// stripLineComment trims a trailing "#..." or "//..." comment from a
// single-line text segment. String literals within the header's return-type
// clause were already skipped during the character scan in findBodyStart,
// so a '#' or "//" reaching here is a real comment marker in the
// overwhelming common case.
func mfnb_stripLineComment(s string) string {
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.Index(s, "//"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

// findMatchingBrace returns the offset of the '}' that balances the '{' at
// src[openIdx], skipping string/char/backtick literals and // and /* */
// comments so a brace-like character inside either doesn't throw off depth.
func mfnb_findMatchingBrace(src string, openIdx int, isRust bool) (closeIdx int, ok bool) {
	depth := 0
	i := openIdx
	for i < len(src) {
		c := src[i]
		switch {
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i, true
			}
		case c == '"' || c == '\'' || c == '`':
			i = mfnb_skipQuote(src, i, isRust)
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		i++
	}
	return 0, false
}

// collectPythonBody concatenates the raw text of every line, starting at
// line index `start`, whose indentation is strictly greater than
// headerIndent — the same "more indented than the header" rule Python's own
// grammar uses to delimit a block. Blank lines don't end the block; the
// first non-blank line at or below headerIndent does.
func mfnb_collectPythonBody(lines []string, start, headerIndent int) string {
	var sb strings.Builder
	for i := start; i < len(lines); i++ {
		raw := lines[i]
		if strings.TrimSpace(raw) == "" {
			sb.WriteByte('\n')
			continue
		}
		if mfnb_indentWidth(raw) <= headerIndent {
			break
		}
		sb.WriteString(raw)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// indentWidth returns the number of leading space/tab characters on a line.
func mfnb_indentWidth(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

// lineIndexForOffset returns the 0-based index of the line containing byte
// offset in src, given starts[i] = the byte offset where lines[i] begins.
func mfnb_lineIndexForOffset(starts []int, offset int) int {
	lo, hi := 0, len(starts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if starts[mid] <= offset {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo < 0 {
		return 0
	}
	return lo
}

// normalizeNewlines collapses CRLF/CR line endings to plain "\n" so every
// downstream offset/line computation only has to deal with one convention.
func mfnb_normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// severityFor grades how obviously hollow a flagged body is: a body with at
// most two non-blank lines (e.g. a single log call plus a fixed return) is
// the clearest case of a decision-shaped name over a decision-free body.
func mfnb_severityFor(bodyText string) llmcheat.Severity {
	n := 0
	for _, l := range strings.Split(bodyText, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	if n <= 2 {
		return llmcheat.SeverityHigh
	}
	return llmcheat.SeverityMedium
}

// ============================================================================
// placeholderloremipsum (prefix: pli_)
// ============================================================================
// Package placeholderloremipsum implements the "placeholder-lorem-ipsum-in-code"
// llmcheat.Pattern: it flags "lorem ipsum" boilerplate and other generic
// keyboard-mash/copy-paste placeholder tokens ("foo bar baz", "xxx yyy zzz",
// repeated "asdf") when they appear inside a string literal or a comment in
// a non-fixture, non-test, non-mock source file. Such text is a strong
// signal that a description, docstring, or error message was never actually
// written for the real content it claims to describe.

const (
	pli_patternID = "placeholder-lorem-ipsum-in-code"
	pli_category  = "hollow-implementation"
)

// excludedPathSubstrings mark a file as a fixture, test, or mock file, out
// of scope for this pattern: placeholder/lorem-ipsum text is expected and
// legitimate there (it is often the deliberate point of the fixture).
var pli_excludedPathSubstrings = []string{"/test", "/fixture", "/fixtures", "/mock"}

var (
	// stringLiteralRe matches a double-, single-, or backtick-quoted string
	// literal, honoring backslash escapes inside double/single quotes.
	pli_stringLiteralRe = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`[^`]*`")

	pli_loremIpsumRe    = regexp.MustCompile(`(?i)lorem\s+ipsum`)
	pli_fooBarBazRe     = regexp.MustCompile(`(?i)\bfoo\b[\s,]+\bbar\b[\s,]+\bbaz\b`)
	pli_xxxYyyZzzRe     = regexp.MustCompile(`(?i)\bxxx\b[\s,]+\byyy\b[\s,]+\bzzz\b`)
	pli_asdfAdjacentRe  = regexp.MustCompile(`(?i)(?:asdf){2,}`)
	pli_asdfSeparatedRe = regexp.MustCompile(`(?i)\basdf\b(?:[\s,]+asdf\b){1,}`)

	pli_blockCommentOpen  = "/*"
	pli_blockCommentClose = "*/"
	pli_htmlCommentOpen   = "<!--"
	pli_htmlCommentClose  = "-->"
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type pli_detector struct{}

func init() {
	llmcheat.Register(pli_detector{})
}

func (pli_detector) ID() string       { return pli_patternID }
func (pli_detector) Category() string { return pli_category }

// Detect scans content line by line. For every line it extracts the text
// that lives inside string literals and inside line/block/HTML comments
// (never raw code — an identifier or keyword is never checked), then tests
// that extracted text against the placeholder-token patterns described in
// the package doc comment.
func (d pli_detector) Detect(path string, content []byte) []llmcheat.Match {
	if pli_isExcludedPath(path) {
		return nil
	}

	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNo uint
	inBlockComment := false
	inHTMLComment := false

	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		var texts []string

		switch {
		case inBlockComment:
			texts = append(texts, line)
			if strings.Contains(line, pli_blockCommentClose) {
				inBlockComment = false
			}
		case inHTMLComment:
			texts = append(texts, line)
			if strings.Contains(line, pli_htmlCommentClose) {
				inHTMLComment = false
			}
		default:
			texts = append(texts, pli_extractStringAndCommentTexts(line)...)

			if idx := strings.Index(line, pli_blockCommentOpen); idx >= 0 {
				rest := line[idx+len(pli_blockCommentOpen):]
				if end := strings.Index(rest, pli_blockCommentClose); end >= 0 {
					texts = append(texts, rest[:end])
				} else {
					texts = append(texts, rest)
					inBlockComment = true
				}
			}
			if idx := strings.Index(line, pli_htmlCommentOpen); idx >= 0 {
				rest := line[idx+len(pli_htmlCommentOpen):]
				if end := strings.Index(rest, pli_htmlCommentClose); end >= 0 {
					texts = append(texts, rest[:end])
				} else {
					texts = append(texts, rest)
					inHTMLComment = true
				}
			}
		}

		matches = append(matches, pli_checkTexts(path, lineNo, texts)...)
	}

	return matches
}

// isExcludedPath reports whether path names a fixture/test/mock file this
// pattern must not scan.
func pli_isExcludedPath(path string) bool {
	lower := strings.ToLower(path)
	for _, s := range pli_excludedPathSubstrings {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// extractStringAndCommentTexts pulls out every string-literal body on line,
// plus the body of a trailing "//"/"#" comment (found outside any string
// literal, so a URL like "http://example.com" inside a quoted string never
// gets misread as a comment marker) and a full-line "--"/";;"/"*"
// (doc-comment continuation) comment.
func pli_extractStringAndCommentTexts(line string) []string {
	var texts []string

	spans := pli_stringLiteralRe.FindAllStringIndex(line, -1)
	masked := []byte(line)
	for _, sp := range spans {
		lit := line[sp[0]:sp[1]]
		texts = append(texts, strings.Trim(lit, `"'`+"`"))
		for i := sp[0]; i < sp[1]; i++ {
			masked[i] = ' '
		}
	}
	maskedLine := string(masked)

	for _, p := range []string{"//", "#"} {
		if idx := strings.Index(maskedLine, p); idx >= 0 {
			texts = append(texts, line[idx+len(p):])
			break
		}
	}

	trimmed := strings.TrimSpace(line)
	for _, p := range []string{"--", ";;"} {
		if strings.HasPrefix(trimmed, p) {
			texts = append(texts, strings.TrimPrefix(trimmed, p))
			break
		}
	}
	if strings.HasPrefix(trimmed, "*") && !strings.HasPrefix(trimmed, "*/") {
		texts = append(texts, strings.TrimPrefix(trimmed, "*"))
	}

	return texts
}

// checkTexts runs every extracted text snippet from one line through
// checkOne and turns each distinct hit into a Match, deduplicated by reason
// so a line with the same placeholder phrase split across two string
// literals doesn't produce redundant matches.
func pli_checkTexts(path string, lineNo uint, texts []string) []llmcheat.Match {
	var out []llmcheat.Match
	seen := map[string]bool{}
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		reason, ok := pli_checkOne(text)
		if !ok || seen[reason] {
			continue
		}
		seen[reason] = true
		out = append(out, llmcheat.Match{
			PatternID: pli_patternID,
			Category:  pli_category,
			Path:      path,
			Line:      lineNo,
			Message:   reason,
			Severity:  llmcheat.SeverityMedium,
		})
	}
	return out
}

// checkOne tests one extracted string-literal/comment body against every
// known placeholder shape, returning the first matching reason.
func pli_checkOne(text string) (string, bool) {
	switch {
	case pli_loremIpsumRe.MatchString(text):
		return `placeholder "lorem ipsum" boilerplate found in a string literal or comment`, true
	case pli_fooBarBazRe.MatchString(text):
		return `generic placeholder tokens "foo bar baz" found in a string literal or comment`, true
	case pli_xxxYyyZzzRe.MatchString(text):
		return `generic placeholder tokens "xxx yyy zzz" found in a string literal or comment`, true
	case pli_asdfAdjacentRe.MatchString(text), pli_asdfSeparatedRe.MatchString(text):
		return `repeated keyboard-mash placeholder "asdf" found in a string literal or comment`, true
	case pli_hasGenericTripleRepeat(text):
		return "the same short placeholder-shaped token is repeated 3+ times in a string literal or comment", true
	}
	return "", false
}

// hasGenericTripleRepeat reports whether text contains the same
// case-insensitive token (2+ characters) repeated three or more times in a
// row, separated only by whitespace and/or commas — e.g. "asdf asdf asdf",
// "test test test", "xxx xxx xxx". This generalizes beyond the three named
// example phrases to the broader shape "a generic token was mashed/pasted
// repeatedly instead of real content being written".
func pli_hasGenericTripleRepeat(text string) bool {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})

	run := 1
	for i := 1; i < len(fields); i++ {
		if len(fields[i]) >= 2 && strings.EqualFold(fields[i], fields[i-1]) {
			run++
			if run >= 3 {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

// ============================================================================
// pythonhollowfunction (prefix: phf_)
// ============================================================================
// Package pythonhollowfunction implements the "python-hollow-function"
// llmcheat.Pattern: it flags a Python `def name(...):` whose entire body is
// nothing but `pass`, nothing but `...`, or a docstring immediately followed
// by `pass`/`...` and no other statement. That shape is the signature of an
// LLM (or a human under deadline pressure) declaring a function "done" while
// leaving it unimplemented.
//
// Legitimate abstract-method stubs (methods of a class whose declared bases
// look like typing.Protocol, abc.ABC, or a hand-rolled *Interface base) are
// deliberately excluded: an ellipsis body on a Protocol method is the
// idiomatic, correct way to declare an interface method in Python, not a
// cheat signal.
//
// This is a line-oriented heuristic scanner, not a full Python parser (no
// tokenizer, no AST). It tracks class/def nesting purely via indentation,
// which is exactly the signal Python's own grammar uses to delimit blocks,
// so it is accurate for realistic, PEP8-formatted source while remaining a
// small, dependency-free, pure function as required by the llmcheat
// contract.

const (
	phf_patternID = "python-hollow-function"
	phf_category  = "hollow-implementation"
)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type phf_detector struct{}

func (phf_detector) ID() string       { return phf_patternID }
func (phf_detector) Category() string { return phf_category }

func init() {
	llmcheat.Register(phf_detector{})
}

var (
	phf_classHeaderRe = regexp.MustCompile(`^class\s+[A-Za-z_]\w*`)
	phf_defHeaderRe   = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
)

// scopeKind distinguishes a class body from a def body on the indentation
// stack used while scanning.
type phf_scopeKind int

const (
	phf_scopeClass phf_scopeKind = iota
	phf_scopeDef
)

// scope is one open (class or def) block on the indentation stack.
type phf_scope struct {
	kind         phf_scopeKind
	indent       int
	abstractLike bool // only meaningful when kind == scopeClass
}

// Detect scans one Python file's content and reports each hollow function
// definition found, skipping methods that are legitimate Protocol/ABC/
// Interface stubs.
func (phf_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".py") {
		return nil
	}

	lines := phf_splitLines(string(content))
	var matches []llmcheat.Match
	var stack []phf_scope

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		stripped := strings.TrimSpace(raw)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := phf_indentWidth(raw)

		// Pop every scope we've dedented out of (or level with — a sibling
		// statement at the same indent closes the previous block).
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}

		if phf_classHeaderRe.MatchString(stripped) {
			bases := phf_extractBases(stripped)
			stack = append(stack, phf_scope{
				kind:         phf_scopeClass,
				indent:       indent,
				abstractLike: phf_looksAbstract(bases),
			})
			continue
		}

		m := phf_defHeaderRe.FindStringSubmatch(stripped)
		if m == nil {
			continue
		}
		funcName := m[1]

		// A method is exempt only when it is a *direct* member of a class
		// body whose bases look abstract — decide this from the stack
		// BEFORE pushing the new def scope, i.e. from the immediate parent.
		inAbstractClass := len(stack) > 0 &&
			stack[len(stack)-1].kind == phf_scopeClass &&
			stack[len(stack)-1].abstractLike

		stack = append(stack, phf_scope{kind: phf_scopeDef, indent: indent})

		parenCol := strings.IndexByte(raw, '(')
		if parenCol == -1 {
			// defHeaderRe requires a '(' in stripped, so this should be
			// unreachable, but fail closed rather than index out of range.
			continue
		}
		headerEndLine, headerEndCol, ok := phf_findHeaderColonEnd(lines, i, parenCol)
		if !ok {
			// Truncated/unterminated signature (e.g. a syntax error, or a
			// file cut off mid-function) — nothing sensible to analyze.
			continue
		}

		inline := ""
		if headerEndCol+1 <= len(lines[headerEndLine]) {
			inline = phf_stripTrailingComment(strings.TrimSpace(lines[headerEndLine][headerEndCol+1:]))
		}

		var statements []string
		if inline != "" {
			statements = []string{inline}
		} else {
			statements = phf_collectBodyStatements(lines, headerEndLine+1, indent)
		}

		if inAbstractClass || !phf_isHollow(statements) {
			continue
		}

		severity := llmcheat.SeverityMedium
		if len(statements) == 2 {
			// A docstring paired with pass/... is the clearest case: the
			// author wrote a description of behavior that was never
			// implemented.
			severity = llmcheat.SeverityHigh
		}

		matches = append(matches, llmcheat.Match{
			PatternID: phf_patternID,
			Category:  phf_category,
			Path:      path,
			Line:      uint(i + 1),
			Message:   "function \"" + funcName + "\" has no real implementation (body is only pass/.../a stub docstring)",
			Severity:  severity,
		})
	}

	return matches
}

// splitLines normalizes CRLF/CR line endings and splits on "\n".
func phf_splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

// indentWidth returns the number of leading space/tab characters on a line.
func phf_indentWidth(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

// extractBases returns the raw text inside a class header's base-class
// parentheses, e.g. "Protocol" from "class Foo(Protocol):", or "" if the
// class declares no bases at all.
func phf_extractBases(stripped string) string {
	start := strings.IndexByte(stripped, '(')
	if start == -1 {
		return ""
	}
	depth := 0
	for i := start; i < len(stripped); i++ {
		switch stripped[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return stripped[start+1 : i]
			}
		}
	}
	return stripped[start+1:]
}

// looksAbstract reports whether a base-class list looks like it declares an
// interface-style class: typing.Protocol, abc.ABC / abc.ABCMeta (including
// as a metaclass=... kwarg), or a hand-rolled *Interface base.
func phf_looksAbstract(bases string) bool {
	if bases == "" {
		return false
	}
	lower := strings.ToLower(bases)
	for _, marker := range []string{"protocol", "abc", "interface"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// findHeaderColonEnd walks forward from (startLine, startCol) — which must
// point at the '(' opening a def's parameter list — tracking paren depth
// across possibly multiple physical lines, and returns the position of the
// ':' that actually terminates the function header (the first ':' seen once
// paren depth has returned to 0).
func phf_findHeaderColonEnd(lines []string, startLine, startCol int) (endLine, endCol int, ok bool) {
	depth := 0
	started := false
	for li := startLine; li < len(lines); li++ {
		line := lines[li]
		col := 0
		if li == startLine {
			col = startCol
		}
		for ; col < len(line); col++ {
			switch line[col] {
			case '(':
				depth++
				started = true
			case ')':
				if depth > 0 {
					depth--
				}
			case ':':
				if started && depth == 0 {
					return li, col, true
				}
			}
		}
	}
	return 0, 0, false
}

// stripTrailingComment removes a trailing "# ..." comment from a single
// line of code, respecting simple single/double-quoted strings so a '#'
// inside a string literal isn't mistaken for a comment marker.
func phf_stripTrailingComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

// collectBodyStatements walks the indented block starting at line index
// `start` (0-based) whose members all have indent strictly greater than
// headerIndent, and returns one entry per logical statement found. Blank
// lines and full-line comments are skipped entirely (they are never
// statements and never end the block). A multi-line triple-quoted docstring
// collapses to a single "DOCSTRING" entry regardless of how many physical
// lines it spans, so a docstring-then-pass body is correctly seen as
// exactly two statements.
func phf_collectBodyStatements(lines []string, start, headerIndent int) []string {
	var statements []string
	i := start
	for i < len(lines) {
		raw := lines[i]
		stripped := strings.TrimSpace(raw)
		if stripped == "" {
			i++
			continue
		}
		if strings.HasPrefix(stripped, "#") {
			i++
			continue
		}
		if phf_indentWidth(raw) <= headerIndent {
			break
		}

		if quote, rest, isDocStart := phf_docstringOpen(stripped); isDocStart {
			if strings.Contains(rest, quote) {
				// Opens and closes on the same physical line.
				statements = append(statements, "DOCSTRING")
				i++
				continue
			}
			j := i + 1
			for j < len(lines) && !strings.Contains(lines[j], quote) {
				j++
			}
			statements = append(statements, "DOCSTRING")
			if j < len(lines) {
				i = j + 1
			} else {
				i = j
			}
			continue
		}

		statements = append(statements, phf_stripTrailingComment(stripped))
		i++
	}
	return statements
}

// docstringOpen reports whether `stripped` opens a triple-quoted string
// (optionally prefixed with r/u/b/f in any case, e.g. r"""raw docstring"""),
// returning the quote delimiter used and the text following the opening
// delimiter on this same line.
func phf_docstringOpen(stripped string) (quote, rest string, ok bool) {
	prefixLen := 0
	for prefixLen < len(stripped) && prefixLen < 2 && phf_isStringPrefixByte(stripped[prefixLen]) {
		prefixLen++
	}
	rem := stripped[prefixLen:]
	switch {
	case strings.HasPrefix(rem, `"""`):
		return `"""`, rem[3:], true
	case strings.HasPrefix(rem, `'''`):
		return `'''`, rem[3:], true
	default:
		return "", "", false
	}
}

func phf_isStringPrefixByte(b byte) bool {
	switch b {
	case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
		return true
	default:
		return false
	}
}

// isHollow reports whether a function body's statement list matches one of
// the three hollow shapes: bare "pass", bare "...", or a single docstring
// followed by "pass"/"...".
func phf_isHollow(statements []string) bool {
	switch len(statements) {
	case 1:
		return statements[0] == "pass" || statements[0] == "..."
	case 2:
		return statements[0] == "DOCSTRING" && (statements[1] == "pass" || statements[1] == "...")
	default:
		return false
	}
}

// ============================================================================
// pythonnotimplementedshipped (prefix: pnis_)
// ============================================================================
// Package pythonnotimplementedshipped implements the
// "python-notimplemented-shipped" llmcheat.Pattern: it flags a Python
// function that raises bare NotImplementedError as if it were a real,
// concrete implementation, when it is neither declared abstract via an
// @abstractmethod-family decorator nor nested inside a class that itself
// derives from ABC/ABCMeta/Protocol. That shape is a classic hollow
// implementation — code that type-checks, imports, and even looks callable,
// but explodes the moment anything actually invokes it — shipped without the
// language-level markers ("this is intentionally abstract") that would make
// the same raise legitimate.

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	pnis_patternID = "python-notimplemented-shipped"
	pnis_category  = "hollow-implementation"
)

func init() {
	llmcheat.Register(&pnis_detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type pnis_detector struct{}

func (d *pnis_detector) ID() string       { return pnis_patternID }
func (d *pnis_detector) Category() string { return pnis_category }

var (
	// classHeaderRe captures a class statement's optional base-class/
	// metaclass parenthesized argument list, e.g. "class Foo(ABC):" or
	// "class Foo(Base, metaclass=ABCMeta):".
	pnis_classHeaderRe = regexp.MustCompile(`^\s*class\s+\w+\s*(?:\(([^)]*)\))?\s*:`)

	// defHeaderRe matches a (possibly async) function/method definition
	// header, e.g. "def save(self, data):" or "async def save(self):".
	pnis_defHeaderRe = regexp.MustCompile(`^\s*(?:async\s+)?def\s+(\w+)\s*\(`)

	// decoratorAbstractRe matches an @abstractmethod-family decorator,
	// including a qualified form like "@abc.abstractmethod".
	pnis_decoratorAbstractRe = regexp.MustCompile(
		`^\s*@\s*(?:[\w.]+\.)?(?:abstractmethod|abstractproperty|abstractclassmethod|abstractstaticmethod)\b`)

	// decoratorAnyRe matches any decorator line at all, used only to decide
	// whether a non-decorator, non-blank, non-comment line should clear a
	// previously-seen abstract-decorator flag.
	pnis_decoratorAnyRe = regexp.MustCompile(`^\s*@`)

	// raiseNotImplementedRe matches "raise NotImplementedError", with or
	// without a call/args ("raise NotImplementedError" or
	// "raise NotImplementedError(\"msg\")"), and regardless of what (if
	// anything) precedes it on the line — this lets one-liner defs like
	// "def save(self): raise NotImplementedError" match on the def's own
	// line.
	pnis_raiseNotImplementedRe = regexp.MustCompile(`\braise\s+NotImplementedError\b`)

	// abstractBaseRe finds an ABC/ABCMeta/Protocol marker inside a class's
	// base-class argument list, e.g. "ABC", "abc.ABC", "metaclass=ABCMeta",
	// or "typing.Protocol".
	pnis_abstractBaseRe = regexp.MustCompile(`\b(?:ABC|ABCMeta|Protocol)\b`)
)

// scope is one open indentation-delimited block (a class or a def) that the
// current line is nested inside.
type pnis_scope struct {
	kind             string // "class" or "def"
	indent           int
	name             string
	isAbstractClass  bool // kind == "class": derives from ABC/ABCMeta/Protocol
	isAbstractMethod bool // kind == "def": decorated with @abstractmethod-family
}

// Detect is a pure function: it scans .py content line by line, tracking an
// indentation-based stack of enclosing class/def scopes (Python has no other
// notion of block nesting), and flags every "raise NotImplementedError"
// whose nearest enclosing function is not itself abstractmethod-decorated
// and is not nested inside an ABC/ABCMeta/Protocol-derived class.
func (d *pnis_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".py") {
		return nil
	}

	var matches []llmcheat.Match
	var stack []pnis_scope
	pendingAbstractDecorator := false

	lines := strings.Split(string(content), "\n")
	for i, rawLine := range lines {
		lineNo := uint(i + 1) //nolint:gosec // i is bounded by len(lines), never near uint overflow

		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			// Blank and whole-line-comment lines carry no indentation
			// information worth tracking: skip them entirely. The next
			// real code line's own indent still correctly closes any
			// scopes that ended, regardless of what a stray comment's
			// indentation looked like.
			continue
		}

		indent := pnis_indentWidth(rawLine)

		// Close every open scope whose body has ended: a line at or above
		// its header's indentation means that scope's body is finished.
		for len(stack) > 0 && indent <= stack[len(stack)-1].indent {
			stack = stack[:len(stack)-1]
		}

		codeLine := pnis_stripLineComment(rawLine)

		switch {
		case pnis_classHeaderRe.MatchString(codeLine):
			m := pnis_classHeaderRe.FindStringSubmatch(codeLine)
			bases := ""
			if len(m) > 1 {
				bases = m[1]
			}
			stack = append(stack, pnis_scope{
				kind:            "class",
				indent:          indent,
				name:            strings.TrimSpace(trimmed),
				isAbstractClass: pnis_abstractBaseRe.MatchString(bases),
			})
			pendingAbstractDecorator = false

		case pnis_defHeaderRe.MatchString(codeLine):
			m := pnis_defHeaderRe.FindStringSubmatch(codeLine)
			name := ""
			if len(m) > 1 {
				name = m[1]
			}
			stack = append(stack, pnis_scope{
				kind:             "def",
				indent:           indent,
				name:             name,
				isAbstractMethod: pendingAbstractDecorator,
			})
			pendingAbstractDecorator = false

		case pnis_decoratorAbstractRe.MatchString(codeLine):
			pendingAbstractDecorator = true
			continue // decorator lines never themselves contain the raise

		case pnis_decoratorAnyRe.MatchString(codeLine):
			// Some other decorator (e.g. @property, @staticmethod): keep
			// any already-seen abstractmethod decorator pending, since
			// Python allows stacking multiple decorators before one def.

		default:
			pendingAbstractDecorator = false
		}

		if !pnis_raiseNotImplementedRe.MatchString(codeLine) {
			continue
		}

		enclosingDef, class, ok := pnis_nearestFunctionAndClass(stack)
		if !ok {
			// A bare "raise NotImplementedError" at module scope (not
			// inside any function) is out of this pattern's stated scope.
			continue
		}
		if enclosingDef.isAbstractMethod {
			continue
		}
		if class != nil && class.isAbstractClass {
			continue
		}

		fnLabel := enclosingDef.name
		if fnLabel == "" {
			fnLabel = "<anonymous>"
		}
		matches = append(matches, llmcheat.Match{
			PatternID: pnis_patternID,
			Category:  pnis_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"function %q raises bare NotImplementedError but is shipped as a concrete method: "+
					"it is not @abstractmethod-decorated and not nested inside a class deriving from ABC/ABCMeta/Protocol",
				fnLabel),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

// nearestFunctionAndClass returns the innermost "def" scope on the stack
// (the function the current line is inside) and, if one exists further down
// the same stack, the nearest enclosing "class" scope. ok is false when the
// stack contains no "def" scope at all (i.e. we are at module scope).
func pnis_nearestFunctionAndClass(stack []pnis_scope) (def pnis_scope, class *pnis_scope, ok bool) {
	defIdx := -1
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].kind == "def" {
			defIdx = i
			def = stack[i]
			ok = true
			break
		}
	}
	if !ok {
		return pnis_scope{}, nil, false
	}
	for i := defIdx - 1; i >= 0; i-- {
		if stack[i].kind == "class" {
			c := stack[i]
			return def, &c, true
		}
	}
	return def, nil, true
}

// indentWidth computes a line's leading-whitespace width, expanding tabs to
// the next multiple of 8 (the conventional Python/terminal tab stop) so that
// tab- and space-indented blocks at the same logical depth compare equal.
func pnis_indentWidth(line string) int {
	width := 0
	for _, r := range line {
		switch r {
		case ' ':
			width++
		case '\t':
			width += 8 - (width % 8)
		default:
			return width
		}
	}
	return width
}

// stripLineComment returns line with a trailing "# ..." comment removed,
// honoring single- and double-quoted string literals so that a '#' inside a
// string (e.g. a URL fragment or format string) is not mistaken for the
// start of a comment. It does not attempt to understand triple-quoted
// strings or line-continuations — a deliberate, documented simplification
// for a heuristic line-scanner, not a full Python tokenizer.
func pnis_stripLineComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && (inSingle || inDouble) && i+1 < len(line):
			i++ // skip the escaped character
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

// ============================================================================
// rusttodounimplementedmacro (prefix: rtum_)
// ============================================================================
// Package rusttodounimplementedmacro detects Rust's todo!(), unimplemented!(),
// and unreachable!() panic macros used outside test code. In shipped
// (non-test) Rust, these macros are stand-ins for behavior that was never
// actually written: the code compiles and type-checks, but panics the
// instant that code path runs — the exact "presented as done but hollow"
// shape internal/llmcheat exists to catch.
//
// Legitimate uses inside a #[cfg(test)] module (placeholder test bodies not
// yet fleshed out, or a genuinely-unreachable match arm inside test-only
// code) are not flagged, nor are files that live under a "tests/" directory
// (integration-test crates, which never ship as part of the library/binary).

const (
	rtum_patternID = "rust-todo-unimplemented-macro"
	rtum_category  = "hollow-implementation"
)

// macroRe matches a todo!(, unimplemented!(, or unreachable!( invocation,
// capturing which of the three macros was used. \b on both sides keeps it
// from matching a longer identifier that merely contains one of these words
// (e.g. a hypothetical `custom_todo!()` macro of a project's own).
var rtum_macroRe = regexp.MustCompile(`\b(todo|unimplemented|unreachable)!\s*\(`)

// cfgTestRe matches a #[cfg(test)] attribute, including compound forms like
// #[cfg(all(test, feature = "x"))].
var rtum_cfgTestRe = regexp.MustCompile(`#\[\s*cfg\s*\(.*\btest\b.*\)\s*\]`)

// attrLineRe matches an outer (#[...]) or inner (#![...]) attribute line.
var rtum_attrLineRe = regexp.MustCompile(`^\s*#!?\[`)

// detector is the Pattern implementation for this package. It is
// unexported: callers outside this package only ever interact with it
// through the llmcheat.Pattern interface (or, in tests, by constructing it
// directly).
type rtum_detector struct{}

func (rtum_detector) ID() string       { return rtum_patternID }
func (rtum_detector) Category() string { return rtum_category }

// Detect scans one Rust source file's content line by line, tracking Rust
// brace nesting well enough to know whether the current line sits inside a
// #[cfg(test)] ... mod { ... } block, and reports every todo!/unimplemented!/
// unreachable! invocation found outside that (and outside any file under a
// "tests/" directory, which never ships as part of the library/binary).
//
// This is a heuristic line/brace scanner, not a full Rust parser: it does
// not understand block comments (/* ... */) or braces embedded in string
// literals. That is an accepted trade-off for a pure, dependency-free,
// independently-testable detector — both are rare in real Rust source
// relative to genuine scope-defining braces, and neither affects the
// documented dirty/clean fixtures this package is tested against.
func (rtum_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rs") {
		return nil
	}
	normalizedPath := filepath.ToSlash(path)
	if strings.Contains(normalizedPath, "/tests/") || strings.HasPrefix(normalizedPath, "tests/") {
		return nil
	}

	var matches []llmcheat.Match

	depth := 0
	// testScopeDepth is the brace depth at which the current #[cfg(test)]
	// item's body opened, or -1 when we are not inside one. Depth equality
	// (not just "greater than") is what lets a nested non-test item inside
	// a test module still correctly read as "inside test scope".
	testScopeDepth := -1
	pendingCfgTest := false

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if rtum_attrLineRe.MatchString(line) {
			if rtum_cfgTestRe.MatchString(line) {
				pendingCfgTest = true
			}
			// Attribute lines never themselves contain a macro invocation in
			// legitimate Rust, and their parens are attribute arguments, not
			// scope-defining braces, so nothing else to do with this line.
			continue
		}

		inTestScope := testScopeDepth != -1
		isCommentLine := strings.HasPrefix(trimmed, "//")

		if !inTestScope && !isCommentLine {
			for _, idx := range rtum_macroRe.FindAllStringSubmatchIndex(line, -1) {
				macroName := line[idx[2]:idx[3]]
				matches = append(matches, llmcheat.Match{
					PatternID: rtum_patternID,
					Category:  rtum_category,
					Path:      path,
					Line:      lineNum,
					Message: "`" + macroName + "!(` used outside any #[cfg(test)] module: " +
						"this compiles but panics at runtime instead of implementing the behavior",
					Severity: llmcheat.SeverityHigh,
				})
			}
		}

		// Update brace depth / test-scope tracking using this line's braces,
		// evaluated after macro scanning above (a #[cfg(test)] item's own
		// opening-brace line is itself never inside its own scope yet).
		for _, ch := range line {
			switch ch {
			case '{':
				if pendingCfgTest && testScopeDepth == -1 {
					testScopeDepth = depth
					pendingCfgTest = false
				}
				depth++
			case '}':
				if depth > 0 {
					depth--
				}
				if testScopeDepth != -1 && depth == testScopeDepth {
					testScopeDepth = -1
				}
			}
		}
	}

	return matches
}

func init() {
	llmcheat.Register(rtum_detector{})
}

// ============================================================================
// silentdefaultfallbackmasksfailure (prefix: sdfm_)
// ============================================================================
// Package silentdefaultfallbackmasksfailure implements the
// "silent-default-fallback-masks-failure" llmcheat Pattern: it flags a
// fallible operation whose failure is silently converted into a
// successful-looking empty/default result instead of being surfaced to the
// caller. This is a shape an LLM commonly leaves behind when it wants a
// function to "always return something" and reaches for a default-value
// fallback instead of real error propagation:
//
//   - Rust: `.unwrap_or_default()` or `.unwrap_or(Default::default())`
//     called on a `Result`/`Option` — either form discards the `Err`/`None`
//     and substitutes the type's zero value, silently. Also flags
//     `env::var(...).ok()` (collapses `VarError::NotUnicode` to `None`),
//     `env::var(...).unwrap_or_else(|_| ...)` (silently falls open on env read
//     errors), `.parse::<bool>().unwrap_or(false|true)`, and wildcard boolean
//     coercion (`_ => SqlLiteral::Boolean(false)` / `_ => false` under
//     `xsd:boolean` / `XMLSchema#boolean`).
//   - Python: an `except Exception:` clause whose entire body is a single
//     `return None`, `return {}`, or `return []` statement — the exception
//     is caught and converted into an empty-but-successful-looking return
//     value instead of being logged, re-raised, or otherwise surfaced.
//   - Go: an `if err != nil { ... }` guard whose `return` statement's last
//     returned value is the literal `nil` — i.e. the function reports a nil
//     error (success) even though `err` was non-nil, discarding the real
//     failure. `if err != nil { return nil, err }` (or any form that
//     returns something other than a literal `nil` in the error position,
//     e.g. `fmt.Errorf("...: %w", err)`) is real error propagation and is
//     not flagged.

const (
	sdfm_patternID       = "silent-default-fallback-masks-failure"
	sdfm_patternCategory = "complexity-and-surface-obfuscation"
)

// rustUnwrapOrDefaultRe matches the Rust `.unwrap_or_default()` method call.
var sdfm_rustUnwrapOrDefaultRe = regexp.MustCompile(`\.unwrap_or_default\(\s*\)`)

// rustUnwrapOrDefaultCallRe matches the Rust `.unwrap_or(Default::default())`
// method call — the longer-hand spelling of the same fallback.
var sdfm_rustUnwrapOrDefaultCallRe = regexp.MustCompile(`\.unwrap_or\(\s*Default::default\(\s*\)\s*\)`)

// rustEnvVarOkRe matches `env::var(...).ok()` / `std::env::var(...).ok()`,
// which silently collapses VarError::NotUnicode into None (same as NotPresent).
var sdfm_rustEnvVarOkRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.ok\s*\(\s*\)`)

// rustEnvVarUnwrapOrElseDiscardRe matches `env::var(...).unwrap_or_else(|_| ...)`,
// discarding the VarError (including NotUnicode) and substituting a fallback.
var sdfm_rustEnvVarUnwrapOrElseDiscardRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.unwrap_or_else\s*\(\s*\|\s*_[A-Za-z0-9_]*\s*\|`)

// rustParseBoolUnwrapOrRe matches `.parse::<bool>().unwrap_or(false|true)`.
var sdfm_rustParseBoolUnwrapOrRe = regexp.MustCompile(`\.parse\s*::<\s*bool\s*>\s*\(\s*\)\s*\.unwrap_or\s*\(\s*(?:false|true)\s*\)`)

var (
	sdfm_rustUnwrapOrSentinelRe = regexp.MustCompile(`(?i)\.unwrap_or\(\s*\[\s*0xff(?:u8)?\s*(?:;\s*[A-Za-z0-9_]+|(?:,\s*0xff(?:u8)?\s*)*)\]\s*\)`)
	sdfm_rustBoundedReadFnRe    = regexp.MustCompile(`(?s)\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*\([^)]*\bmax_bytes\b[^)]*\)\s*->[^{]*\bResult\b[^{]*\{`)
	sdfm_rustBoundedAccumRe     = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.len\(\)\s*<\s*max_bytes\b|\bmax_bytes\s*-\s*[A-Za-z_][A-Za-z0-9_]*\.len\(\)`)
	sdfm_rustOkReturnRe         = regexp.MustCompile(`\bOk\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)`)
	sdfm_rustOverflowErrRe      = regexp.MustCompile(`(?i)\b(?:overflow(?:ed)?|fail_on_overflow|InvalidData|E507|SizeOrTrapLimit|exceeded)\b`)
	sdfm_rustConstructedErrRe   = regexp.MustCompile(`\breturn\s+Err\s*\(\s*(?:std::io::Error|io::Error|Refusal(?:Code)?|Error)\b`)
)

// Rust xsd:boolean silent coercion regexes.
var (
	sdfm_rustXsdBooleanCtxRe      = regexp.MustCompile(`(?i)(?:XMLSchema#boolean|xsd:boolean)`)
	sdfm_rustBoolWildcardArmRe    = regexp.MustCompile(`_\s*=>\s*(?:[A-Za-z_][A-Za-z0-9_]*::)?(?:Boolean|Bool)\s*\(\s*(?:false|true)\s*\)`)
	sdfm_rustBoolWildcardLitArmRe = regexp.MustCompile(`_\s*=>\s*(?:false|true)\b`)
	sdfm_rustBoolMatchesMacroRe   = regexp.MustCompile(`\bmatches!\s*\([^,\n]+,\s*"true"(?:\s*\|\s*"1")?\s*\)`)
)

// pyExceptExceptionRe matches a Python `except Exception:` (or
// `except Exception as <name>:`) line. Group 1 captures leading whitespace.
var sdfm_pyExceptExceptionRe = regexp.MustCompile(`^(\s*)except\s+Exception(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*:\s*(#.*)?$`)

// pyDefaultReturnRe matches a Python statement (already stripped of any
// trailing inline comment and surrounding whitespace) that returns an
// empty-but-successful-looking default value or an UNKNOWN_* sentinel.
var sdfm_pyDefaultReturnRe = regexp.MustCompile(`^return\s+(?:None|\{\}|\[\]|set\(\)|""|''|"[A-Z0-9_]*UNKNOWN[A-Z0-9_]*"|'[A-Z0-9_]*UNKNOWN[A-Z0-9_]*')$`)

// pyPrintWarnOnlyRe matches a bare print(...) call in an except block that
// logs to stdout/stderr without raising or using structured logging.
var sdfm_pyPrintWarnOnlyRe = regexp.MustCompile(`^print\(`)

// pyEmptyInitRe matches initializing an empty container before a try block.
var sdfm_pyEmptyInitRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:set\(\)|\[\]|\{\}|""|'')$`)

// pyUnknownSentinelReturnRe matches returning a literal UNKNOWN_* placeholder
// fluent/sentinel string instead of failing closed on a missing field.
var sdfm_pyUnknownSentinelReturnRe = regexp.MustCompile(`^\s*return\s+["']UNKNOWN_[A-Z0-9_]+["']\s*(?:#.*)?$`)

// Elixir fail-open authority/verification/lease/store/timezone fallback matchers.
var (
	sdfm_elixirFailOpenBoolKeyRe   = regexp.MustCompile(`^:(?:odrl_[a-z0-9_]+|[a-z0-9_]*(?:valid|authorized|allowed|verified|authenticated|trusted|delegation_active|lease_valid|admitted|approved|signed|sealed)[a-z0-9_]*)$`)
	sdfm_elixirAdmitMaskKeyRe      = regexp.MustCompile(`^:[a-z0-9_]*(?:admissibility_mask|admit_mask|capability_mask|permission_mask|policy_mask)$`)
	sdfm_elixirNonZeroMaskValRe    = regexp.MustCompile(`^(?:@[a-z0-9_]+|0x[0-9a-fA-F]+|[1-9][0-9]*)$`)
	sdfm_elixirEtsStoreValRe       = regexp.MustCompile(`^(?:[A-Za-z0-9_.]*\.)?Ets$`)
	sdfm_elixirVerifyFuncNameRe    = regexp.MustCompile(`^(?:verify|validate)_`)
	sdfm_elixirVerifyNilPatternRe  = regexp.MustCompile(`^\{\s*nil\s*,\s*_\s*\}$`)
	sdfm_elixirErrorTuplePatternRe = regexp.MustCompile(`^\{\s*:error\s*,\s*_[^}]*\}$`)
	sdfm_elixirBareVarBodyRe       = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
)

// goIfErrRe matches a Go `if err != nil {` guard. The match's end index is
// the position right after the opening brace, which is exactly what the
// brace-matching scan below needs to find the guard's body.
var sdfm_goIfErrRe = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{`)

// goReturnKeywordRe finds every standalone `return` token inside a matched
// `if err != nil { ... }` block body.
var sdfm_goReturnKeywordRe = regexp.MustCompile(`\breturn\b`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type sdfm_detector struct{}

func (sdfm_detector) ID() string { return sdfm_patternID }

func (sdfm_detector) Category() string { return sdfm_patternCategory }

// Detect scans path's content for a silent default-value fallback that
// masks a real failure, dispatching on file extension since each of the
// three shapes this pattern covers is language-specific syntax.
func (d sdfm_detector) Detect(path string, content []byte) []llmcheat.Match {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".rs":
		return sdfm_detectRust(path, content)
	case ".py":
		return sdfm_detectPython(path, content)
	case ".go":
		return sdfm_detectGo(path, content)
	case ".ex":
		return sdfm_detectElixir(path, content)
	case ".exs":
		slashed := "/" + strings.ToLower(filepath.ToSlash(path))
		if strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs") {
			return nil
		}
		return sdfm_detectElixir(path, content)
	default:
		return nil
	}
}

// detectRust flags every `.unwrap_or_default()` and every
// `.unwrap_or(Default::default())` call, either of which silently discards
// a `Result`/`Option`'s failure and substitutes the type's zero value.
func sdfm_detectRust(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range sdfm_rustUnwrapOrDefaultRe.FindAllIndex(content, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(content, loc[0])),
			Message:   "`.unwrap_or_default()` silently discards a Result/Option failure and substitutes a default value instead of surfacing it",
			Severity:  llmcheat.SeverityMedium,
		})
	}
	for _, loc := range sdfm_rustUnwrapOrDefaultCallRe.FindAllIndex(content, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(content, loc[0])),
			Message:   "`.unwrap_or(Default::default())` silently discards a Result/Option failure and substitutes a default value instead of surfacing it",
			Severity:  llmcheat.SeverityMedium,
		})
	}

	stripped := sdfm_stripRustCommentsPreserveNewlines(content)

	for _, loc := range sdfm_rustEnvVarOkRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(stripped, loc[0])),
			Message:   "`env::var(...).ok()` silently collapses VarError::NotUnicode into None instead of distinguishing invalid UTF-8 from unset",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range sdfm_rustEnvVarUnwrapOrElseDiscardRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(stripped, loc[0])),
			Message:   "`env::var(...).unwrap_or_else(|_| ...)` discards VarError (including NotUnicode) and falls open to a default value",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range sdfm_rustParseBoolUnwrapOrRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(stripped, loc[0])),
			Message:   "`.parse::<bool>().unwrap_or(...)` silently coerces invalid boolean literals to a default instead of returning an error",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range sdfm_rustUnwrapOrSentinelRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(stripped, loc[0])),
			Message:   "`.unwrap_or([0xFF...])` silently discards a Result/Option failure and substitutes a sentinel tag instead of propagating it",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	for _, loc := range sdfm_rustBoundedReadFnRe.FindAllIndex(stripped, -1) {
		bracePos := loc[1] - 1
		braceClose := sdfm_findMatchingBrace(stripped, bracePos)
		if braceClose < 0 {
			continue
		}
		body := stripped[bracePos+1 : braceClose]
		if !sdfm_rustBoundedAccumRe.Match(body) || !sdfm_rustOkReturnRe.Match(body) {
			continue
		}
		if sdfm_rustOverflowErrRe.Match(body) && sdfm_rustConstructedErrRe.Match(body) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: sdfm_patternID,
			Category:  sdfm_patternCategory,
			Path:      path,
			Line:      uint(sdfm_lineOf(stripped, loc[0])),
			Message:   "bounded reader stops appending past `max_bytes` and returns `Ok(...)` without an overflow error path, silently truncating input",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	lines := sdfm_splitLines(stripped)
	xsdCtxUntil := -1
	for i, line := range lines {
		if sdfm_rustXsdBooleanCtxRe.MatchString(line) {
			xsdCtxUntil = i + 10
		}
		if sdfm_rustBoolWildcardArmRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "wildcard match arm silently coerces invalid input to a Boolean literal instead of failing closed",
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if i <= xsdCtxUntil {
			if sdfm_rustBoolWildcardLitArmRe.MatchString(line) {
				matches = append(matches, llmcheat.Match{
					PatternID: sdfm_patternID,
					Category:  sdfm_patternCategory,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "wildcard match arm in xsd:boolean parsing silently coerces invalid lexical values to a boolean literal instead of failing closed",
					Severity:  llmcheat.SeverityHigh,
				})
			} else if sdfm_rustBoolMatchesMacroRe.MatchString(line) {
				matches = append(matches, llmcheat.Match{
					PatternID: sdfm_patternID,
					Category:  sdfm_patternCategory,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "`matches!` in xsd:boolean parsing silently coerces invalid lexical values (e.g. \"true OR 1=1\") to false instead of rejecting them",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}
	}
	return matches
}

// stripRustCommentsPreserveNewlines replaces Rust `//...` and `/*...*/`
// comments with spaces while keeping every `\n` and string literal intact so
// byte offsets map directly to 1-based line numbers.
func sdfm_stripRustCommentsPreserveNewlines(content []byte) []byte {
	out := make([]byte, len(content))
	copy(out, content)

	inString := false
	inBlockComment := false
	escaped := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if inBlockComment {
			if c == '*' && i+1 < len(out) && out[i+1] == '/' {
				out[i] = ' '
				out[i+1] = ' '
				i++
				inBlockComment = false
			} else if c != '\n' {
				out[i] = ' '
			}
			continue
		}
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == '/' && i+1 < len(out) && out[i+1] == '/' {
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(out) && out[i+1] == '*' {
			out[i] = ' '
			out[i+1] = ' '
			i++
			inBlockComment = true
		}
	}
	return out
}

// detectPython flags every `except Exception:` clause whose body — once
// blank lines and comment-only lines are discounted — consists solely of a
// `return None` / `return {}` / `return []` statement. A body that also
// contains other real statements (e.g. logging the exception before
// returning a default) is not flagged: something is at least surfacing the
// failure somewhere, even if the return value itself is still a default.
func sdfm_detectPython(path string, content []byte) []llmcheat.Match {
	lines := sdfm_splitLines(content)

	var matches []llmcheat.Match
	for i, line := range lines {
		// Flag direct placeholder sentinel returns like `return "UNKNOWN_FLUENT"`.
		if sdfm_pyUnknownSentinelReturnRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "returns an UNKNOWN_* placeholder sentinel instead of failing closed on missing data",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		m := sdfm_pyExceptExceptionRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		exceptIndent := len(sdfm_leadingWhitespace(line))

		sawStatement := false
		onlyDefaultReturn := true
		onlyPrintWarn := true
		printStarted := false
		printParenDepth := 0
		endIdx := i
		for j := i + 1; j < len(lines); j++ {
			bodyLine := lines[j]
			if strings.TrimSpace(bodyLine) == "" {
				continue
			}
			indent := len(sdfm_leadingWhitespace(bodyLine))
			if indent <= exceptIndent {
				break
			}
			code := strings.TrimSpace(sdfm_stripPyLineComment(bodyLine))
			if code == "" {
				continue
			}
			endIdx = j
			sawStatement = true
			if !sdfm_pyDefaultReturnRe.MatchString(code) {
				onlyDefaultReturn = false
			}
			if printStarted && printParenDepth > 0 {
				printParenDepth += strings.Count(code, "(") - strings.Count(code, ")")
				continue
			}
			if sdfm_pyPrintWarnOnlyRe.MatchString(code) {
				printStarted = true
				printParenDepth = strings.Count(code, "(") - strings.Count(code, ")")
			} else {
				onlyPrintWarn = false
			}
		}

		if sawStatement && onlyDefaultReturn {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "except Exception block silently swallows the failure, returning a default/empty value instead of surfacing it",
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}

		// Catch `except Exception as ex: print("WARN ...", file=sys.stderr)`
		// that falls through to returning an empty container initialized before try.
		if sawStatement && onlyPrintWarn && sdfm_pyFallsThroughToEmptyReturn(lines, i, endIdx, exceptIndent) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "except Exception block only prints a warning and falls through to returning an empty default value instead of failing closed",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

func sdfm_pyFallsThroughToEmptyReturn(lines []string, exceptIdx, exceptEndIdx, exceptIndent int) bool {
	emptyVars := map[string]bool{}
	start := exceptIdx - 20
	if start < 0 {
		start = 0
	}
	for k := start; k < exceptIdx; k++ {
		code := strings.TrimSpace(sdfm_stripPyLineComment(lines[k]))
		if m := sdfm_pyEmptyInitRe.FindStringSubmatch(code); m != nil {
			emptyVars[m[1]] = true
		}
	}
	if len(emptyVars) == 0 {
		return false
	}
	for k := exceptEndIdx + 1; k < len(lines) && k <= exceptEndIdx+6; k++ {
		raw := lines[k]
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if len(sdfm_leadingWhitespace(raw)) > exceptIndent {
			continue
		}
		code := strings.TrimSpace(sdfm_stripPyLineComment(raw))
		if strings.HasPrefix(code, "return ") {
			retVar := strings.TrimSpace(strings.TrimPrefix(code, "return "))
			return emptyVars[retVar]
		}
		if code != "" {
			return false
		}
	}
	return false
}

// detectElixir flags fail-open authority/lease/crypto/admissibility defaults,
// non-persistent ETS store defaults, silent verification skips, and timezone
// shift error fallbacks that return the unshifted DateTime, using elixirast so
// comments, @doc/@moduledoc, strings, and heredocs are ignored.
func sdfm_detectElixir(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match

	// 1–3. Map/Keyword.get and put_new fail-open/admissibility/store_module defaults.
	checkGetCall := func(call elixirast.Call, allowFailOpen bool) {
		if len(call.ArgsRaw) < 3 {
			return
		}
		key := strings.TrimSpace(call.ArgsRaw[1])
		defVal := strings.TrimSpace(call.ArgsRaw[2])
		line := sdfm_elixirSpanLine(call.Span)

		if allowFailOpen && sdfm_elixirFailOpenBoolKeyRe.MatchString(key) && defVal == "true" {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      line,
				Message:   "fail-open boolean default `true` on authority/lease/verification key masks missing or unverified evidence",
				Severity:  llmcheat.SeverityHigh,
			})
		}
		if allowFailOpen && sdfm_elixirAdmitMaskKeyRe.MatchString(key) && sdfm_elixirNonZeroMaskValRe.MatchString(defVal) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      line,
				Message:   "silent non-zero default on admissibility/permission mask grants access when the field is omitted",
				Severity:  llmcheat.SeverityHigh,
			})
		}
		if key == ":store_module" && sdfm_elixirEtsStoreValRe.MatchString(defVal) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      line,
				Message:   "silent fallback to non-persistent Store.Ets masks missing :store_module configuration",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	for _, call := range elixirast.FindCallsByName(ast, "Map", "get") {
		checkGetCall(call, true)
	}
	for _, call := range elixirast.FindCallsByName(ast, "Keyword", "get") {
		checkGetCall(call, true)
	}
	for _, call := range elixirast.FindCallsByName(ast, "Map", "put_new") {
		checkGetCall(call, false)
	}
	for _, call := range elixirast.FindCallsByName(ast, "Keyword", "put_new") {
		checkGetCall(call, false)
	}

	// Collect all clauses once via AllClauses + module/top-level lists (deduplicated).
	type clauseKey struct {
		startByte int
		line      int
		pattern   string
	}
	seenClause := make(map[clauseKey]bool)
	var allClauses []elixirast.Clause
	addClause := func(cl elixirast.Clause) {
		k := clauseKey{startByte: cl.Span.StartByte, line: cl.Span.Line, pattern: cl.Pattern}
		if seenClause[k] {
			return
		}
		seenClause[k] = true
		allClauses = append(allClauses, cl)
	}
	for _, cl := range elixirast.AllClauses(ast, "case") {
		addClause(cl)
	}
	for _, cl := range ast.TopLevelClauses {
		addClause(cl)
	}
	for _, mod := range elixirast.AllModules(ast) {
		for _, cl := range mod.Clauses {
			addClause(cl)
		}
	}

	// 4. Silent verification skips (`{nil, _} -> :ok`) inside verify_*/validate_* functions.
	for _, fn := range elixirast.AllFuncs(ast) {
		if !sdfm_elixirVerifyFuncNameRe.MatchString(fn.Name) {
			continue
		}
		for _, cl := range allClauses {
			if !sdfm_elixirClauseInFunc(cl.Span, fn.Span) {
				continue
			}
			if sdfm_elixirVerifyNilPatternRe.MatchString(strings.TrimSpace(cl.Pattern)) && strings.TrimSpace(cl.BodyText) == ":ok" {
				matches = append(matches, llmcheat.Match{
					PatternID: sdfm_patternID,
					Category:  sdfm_patternCategory,
					Path:      path,
					Line:      sdfm_elixirSpanLine(cl.Span),
					Message:   "verification function silently returns :ok when verification inputs are nil instead of failing closed",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}
	}

	// 5. DateTime.shift_zone error branch returning unshifted DateTime.
	for _, call := range elixirast.FindCallsByName(ast, "DateTime", "shift_zone") {
		callLine := int(sdfm_elixirSpanLine(call.Span))
		for _, cl := range allClauses {
			clLine := int(sdfm_elixirSpanLine(cl.Span))
			if clLine < callLine || clLine > callLine+6 {
				continue
			}
			if sdfm_elixirErrorTuplePatternRe.MatchString(strings.TrimSpace(cl.Pattern)) &&
				sdfm_elixirBareVarBodyRe.MatchString(strings.TrimSpace(cl.BodyText)) {
				matches = append(matches, llmcheat.Match{
					PatternID: sdfm_patternID,
					Category:  sdfm_patternCategory,
					Path:      path,
					Line:      uint(clLine),
					Message:   "DateTime.shift_zone error branch silently returns the unshifted DateTime instead of surfacing the error",
					Severity:  llmcheat.SeverityHigh,
				})
				break
			}
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].Line < matches[j].Line
	})
	return matches
}

func sdfm_elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func sdfm_elixirClauseInFunc(cl, fn elixirast.Span) bool {
	if fn.EndByte > fn.StartByte && cl.EndByte >= cl.StartByte && cl.StartByte > 0 {
		return cl.StartByte >= fn.StartByte && cl.EndByte <= fn.EndByte
	}
	if fn.Line > 0 && cl.Line > 0 {
		return cl.Line >= fn.Line
	}
	return false
}

// detectGo flags every `if err != nil { ... }` guard whose return
// statement's last returned value is the literal `nil` — i.e. the function
// reports success (a nil error) even though a real error occurred.
func sdfm_detectGo(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range sdfm_goIfErrRe.FindAllIndex(content, -1) {
		bracePos := loc[1] - 1 // goIfErrRe's match ends exactly on '{'.
		braceClose := sdfm_findMatchingBrace(content, bracePos)
		if braceClose < 0 {
			continue
		}
		body := content[bracePos+1 : braceClose]
		if sdfm_blockHasReturnAllNilLast(body) {
			matches = append(matches, llmcheat.Match{
				PatternID: sdfm_patternID,
				Category:  sdfm_patternCategory,
				Path:      path,
				Line:      uint(sdfm_lineOf(content, loc[0])),
				Message:   "if err != nil block returns a literal nil in the error position, silently masking the real failure instead of surfacing it",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

// blockHasReturnAllNilLast reports whether body — the content strictly
// between a matched pair of `{` `}` following an `if err != nil` guard —
// contains a `return` statement whose last comma-separated returned value
// is the literal identifier `nil`. A statement like `return nil, err` or
// `return nil, fmt.Errorf("...: %w", err)` does not match: its last value
// is not the literal `nil`, so the real error is being propagated.
func sdfm_blockHasReturnAllNilLast(body []byte) bool {
	for _, loc := range sdfm_goReturnKeywordRe.FindAllIndex(body, -1) {
		after := body[loc[1]:]

		end := len(after)
		if idx := bytes.IndexByte(after, '\n'); idx >= 0 && idx < end {
			end = idx
		}
		if idx := bytes.IndexByte(after, ';'); idx >= 0 && idx < end {
			end = idx
		}

		stmt := strings.TrimSpace(string(after[:end]))
		if stmt == "" {
			// Bare `return` with no values (e.g. named return values
			// already set) — out of scope for this simple heuristic.
			continue
		}

		parts := sdfm_splitTopLevelCommas(stmt)
		if len(parts) == 0 {
			continue
		}
		last := strings.TrimSpace(parts[len(parts)-1])
		if last == "nil" {
			return true
		}
	}
	return false
}

// splitTopLevelCommas splits s on commas that are not nested inside
// parentheses, brackets, braces, or a double-quoted string literal. This is
// a pragmatic heuristic (it does not understand rune/backtick literals)
// rather than a full Go tokenizer, which is an acceptable trade-off for a
// best-effort static pattern detector operating on arbitrary source text.
func sdfm_splitTopLevelCommas(s string) []string {
	var parts []string
	var b strings.Builder
	depth := 0
	inString := false
	escaped := false

	for _, r := range s {
		switch {
		case inString:
			b.WriteRune(r)
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case r == '"':
				inString = false
			}
		case r == '"':
			inString = true
			b.WriteRune(r)
		case r == '(' || r == '[' || r == '{':
			depth++
			b.WriteRune(r)
		case r == ')' || r == ']' || r == '}':
			depth--
			b.WriteRune(r)
		case r == ',' && depth == 0:
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	parts = append(parts, b.String())
	return parts
}

// findMatchingBrace returns the index in content of the `}` that closes the
// `{` at openIdx, using simple depth counting over the raw bytes. This is a
// pragmatic heuristic (it does not understand string/rune literals
// containing brace characters) rather than a full tokenizer, which is an
// acceptable trade-off for a best-effort static pattern detector operating
// on arbitrary source text. Returns -1 if openIdx is not a '{' or no
// matching close is found.
func sdfm_findMatchingBrace(content []byte, openIdx int) int {
	if openIdx < 0 || openIdx >= len(content) || content[openIdx] != '{' {
		return -1
	}
	depth := 0
	for i := openIdx; i < len(content); i++ {
		switch content[i] {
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

// lineOf returns the 1-based line number of byte offset idx within content.
func sdfm_lineOf(content []byte, idx int) int {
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
func sdfm_splitLines(content []byte) []string {
	s := strings.ReplaceAll(string(content), "\r\n", "\n")
	return strings.Split(s, "\n")
}

// leadingWhitespace returns the leading run of spaces/tabs on line.
func sdfm_leadingWhitespace(line string) string {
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
func sdfm_stripPyLineComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func init() {
	llmcheat.Register(sdfm_detector{})
}

// ============================================================================
// tsthrownotimplemented (prefix: ttni_)
// ============================================================================
// Package tsthrownotimplemented implements the
// "typescript-throw-not-implemented" internal/llmcheat.Pattern: it flags
// TypeScript/JavaScript functions whose body is nothing more than
//
//	throw new Error("not implemented");
//
// (or the "TODO" spelling, either quote style, any case) — a classic
// hollowed-out stub an LLM leaves behind when it accepts a function
// signature/contract but never actually writes the implementation.

const (
	ttni_patternID = "typescript-throw-not-implemented"
	ttni_category  = "hollow-implementation"
)

// throwErrorRe matches `throw new Error(...)` where the first argument is a
// single- or double-quoted string literal, capturing that literal's body in
// whichever of the two groups actually matched (RE2 has no backreferences,
// so we can't require the same quote character on both ends with a single
// group — two alternative groups do the same job).
var ttni_throwErrorRe = regexp.MustCompile(`(?i)throw\s+new\s+Error\s*\(\s*(?:"([^"]*)"|'([^']*)')`)

// relevantExts is the set of file extensions this pattern inspects.
var ttni_relevantExts = map[string]bool{
	".ts":  true,
	".tsx": true,
	".js":  true,
	".jsx": true,
}

// testFileSuffixes lists the "<ext-family>.<ts|js variant>" suffixes that
// mark a file as a test file, regardless of which of the four relevant
// extensions it uses.
var ttni_testFileSuffixes = []string{
	".test.ts", ".spec.ts",
	".test.tsx", ".spec.tsx",
	".test.js", ".spec.js",
	".test.jsx", ".spec.jsx",
}

// detector implements llmcheat.Pattern for stubbed-out
// `throw new Error("not implemented")` / `throw new Error("TODO...")`
// TypeScript/JavaScript bodies.
type ttni_detector struct{}

// newDetector constructs a fresh detector. It has no state, so every call
// returns an equivalent, independently usable instance — tests use this
// directly rather than reaching into the package-level registry.
func ttni_newDetector() *ttni_detector {
	return &ttni_detector{}
}

func (d *ttni_detector) ID() string { return ttni_patternID }

func (d *ttni_detector) Category() string { return ttni_category }

// Detect scans content line-by-line looking for `throw new Error(...)`
// calls whose message argument mentions "not implemented" or "todo"
// (case-insensitive), skipping non TS/JS files and test files entirely.
func (d *ttni_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !ttni_isRelevantFile(path) {
		return nil
	}
	if ttni_isTestPath(path) {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Widen the default 64KiB scanner limit so a single very long
	// (e.g. minified or generated) source line doesn't abort the scan.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var lineNo uint
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		for _, sub := range ttni_throwErrorRe.FindAllStringSubmatch(line, -1) {
			message := sub[1]
			if message == "" {
				message = sub[2]
			}
			lower := strings.ToLower(message)

			notImplemented := strings.Contains(lower, "not implemented")
			todo := strings.Contains(lower, "todo")
			if !notImplemented && !todo {
				continue
			}

			severity := llmcheat.SeverityMedium
			reason := "references TODO"
			if notImplemented {
				severity = llmcheat.SeverityHigh
				reason = `contains "not implemented"`
			}

			matches = append(matches, llmcheat.Match{
				PatternID: ttni_patternID,
				Category:  ttni_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"hollow implementation: throw new Error(%q) %s — function body looks stubbed rather than implemented",
					message, reason,
				),
				Severity: severity,
			})
		}
	}

	return matches
}

// isRelevantFile reports whether path is a TypeScript/JavaScript source
// file this pattern should inspect at all.
func ttni_isRelevantFile(path string) bool {
	return ttni_relevantExts[strings.ToLower(filepath.Ext(path))]
}

// isTestPath reports whether path looks like a test file — anywhere under a
// "/test.../" or "/__tests__/" directory, or named "*.test.<ext>"/
// "*.spec.<ext>" for one of the relevant extensions — which this pattern
// deliberately does not flag: a stub thrown from a test double/fixture is
// not the same hollow-implementation smell as one left in production code.
func ttni_isTestPath(path string) bool {
	slashPath := filepath.ToSlash(path)
	// Prepend a leading "/" before lower-casing so a path with no
	// directory prefix at all (e.g. "test/store.ts", relative to some
	// repo root) still matches the "/test" substring check the same way
	// "src/test/store.ts" would.
	lowerPath := "/" + strings.ToLower(strings.TrimPrefix(slashPath, "/"))

	if strings.Contains(lowerPath, "/test") {
		return true
	}
	if strings.Contains(lowerPath, "/__tests__/") {
		return true
	}

	base := strings.ToLower(filepath.Base(slashPath))
	for _, suffix := range ttni_testFileSuffixes {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(ttni_newDetector())
}
