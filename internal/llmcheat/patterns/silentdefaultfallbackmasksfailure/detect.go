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
package silentdefaultfallbackmasksfailure

import (
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID       = "silent-default-fallback-masks-failure"
	patternCategory = "complexity-and-surface-obfuscation"
)

// rustUnwrapOrDefaultRe matches the Rust `.unwrap_or_default()` method call.
var rustUnwrapOrDefaultRe = regexp.MustCompile(`\.unwrap_or_default\(\s*\)`)

// rustUnwrapOrDefaultCallRe matches the Rust `.unwrap_or(Default::default())`
// method call — the longer-hand spelling of the same fallback.
var rustUnwrapOrDefaultCallRe = regexp.MustCompile(`\.unwrap_or\(\s*Default::default\(\s*\)\s*\)`)

// rustEnvVarOkRe matches `env::var(...).ok()` / `std::env::var(...).ok()`,
// which silently collapses VarError::NotUnicode into None (same as NotPresent).
var rustEnvVarOkRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.ok\s*\(\s*\)`)

// rustEnvVarUnwrapOrElseDiscardRe matches `env::var(...).unwrap_or_else(|_| ...)`,
// discarding the VarError (including NotUnicode) and substituting a fallback.
var rustEnvVarUnwrapOrElseDiscardRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.unwrap_or_else\s*\(\s*\|\s*_[A-Za-z0-9_]*\s*\|`)

// rustParseBoolUnwrapOrRe matches `.parse::<bool>().unwrap_or(false|true)`.
var rustParseBoolUnwrapOrRe = regexp.MustCompile(`\.parse\s*::<\s*bool\s*>\s*\(\s*\)\s*\.unwrap_or\s*\(\s*(?:false|true)\s*\)`)

var (
	rustUnwrapOrSentinelRe = regexp.MustCompile(`(?i)\.unwrap_or\(\s*\[\s*0xff(?:u8)?\s*(?:;\s*[A-Za-z0-9_]+|(?:,\s*0xff(?:u8)?\s*)*)\]\s*\)`)
	rustBoundedReadFnRe    = regexp.MustCompile(`(?s)\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*\([^)]*\bmax_bytes\b[^)]*\)\s*->[^{]*\bResult\b[^{]*\{`)
	rustBoundedAccumRe     = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.len\(\)\s*<\s*max_bytes\b|\bmax_bytes\s*-\s*[A-Za-z_][A-Za-z0-9_]*\.len\(\)`)
	rustOkReturnRe         = regexp.MustCompile(`\bOk\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)`)
	rustOverflowErrRe      = regexp.MustCompile(`(?i)\b(?:overflow(?:ed)?|fail_on_overflow|InvalidData|E507|SizeOrTrapLimit|exceeded)\b`)
	rustConstructedErrRe   = regexp.MustCompile(`\breturn\s+Err\s*\(\s*(?:std::io::Error|io::Error|Refusal(?:Code)?|Error)\b`)
)

// Rust xsd:boolean silent coercion regexes.
var (
	rustXsdBooleanCtxRe      = regexp.MustCompile(`(?i)(?:XMLSchema#boolean|xsd:boolean)`)
	rustBoolWildcardArmRe    = regexp.MustCompile(`_\s*=>\s*(?:[A-Za-z_][A-Za-z0-9_]*::)?(?:Boolean|Bool)\s*\(\s*(?:false|true)\s*\)`)
	rustBoolWildcardLitArmRe = regexp.MustCompile(`_\s*=>\s*(?:false|true)\b`)
	rustBoolMatchesMacroRe   = regexp.MustCompile(`\bmatches!\s*\([^,\n]+,\s*"true"(?:\s*\|\s*"1")?\s*\)`)
)

// pyExceptExceptionRe matches a Python `except Exception:` (or
// `except Exception as <name>:`) line. Group 1 captures leading whitespace.
var pyExceptExceptionRe = regexp.MustCompile(`^(\s*)except\s+Exception(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*:\s*(#.*)?$`)

// pyDefaultReturnRe matches a Python statement (already stripped of any
// trailing inline comment and surrounding whitespace) that returns an
// empty-but-successful-looking default value or an UNKNOWN_* sentinel.
var pyDefaultReturnRe = regexp.MustCompile(`^return\s+(?:None|\{\}|\[\]|set\(\)|""|''|"[A-Z0-9_]*UNKNOWN[A-Z0-9_]*"|'[A-Z0-9_]*UNKNOWN[A-Z0-9_]*')$`)

// pyPrintWarnOnlyRe matches a bare print(...) call in an except block that
// logs to stdout/stderr without raising or using structured logging.
var pyPrintWarnOnlyRe = regexp.MustCompile(`^print\(`)

// pyEmptyInitRe matches initializing an empty container before a try block.
var pyEmptyInitRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:set\(\)|\[\]|\{\}|""|'')$`)

// pyUnknownSentinelReturnRe matches returning a literal UNKNOWN_* placeholder
// fluent/sentinel string instead of failing closed on a missing field.
var pyUnknownSentinelReturnRe = regexp.MustCompile(`^\s*return\s+["']UNKNOWN_[A-Z0-9_]+["']\s*(?:#.*)?$`)

// Elixir fail-open authority/verification/lease/store/timezone fallback matchers.
var (
	elixirFailOpenBoolKeyRe   = regexp.MustCompile(`^:(?:odrl_[a-z0-9_]+|[a-z0-9_]*(?:valid|authorized|allowed|verified|authenticated|trusted|delegation_active|lease_valid|admitted|approved|signed|sealed)[a-z0-9_]*)$`)
	elixirAdmitMaskKeyRe      = regexp.MustCompile(`^:[a-z0-9_]*(?:admissibility_mask|admit_mask|capability_mask|permission_mask|policy_mask)$`)
	elixirNonZeroMaskValRe    = regexp.MustCompile(`^(?:@[a-z0-9_]+|0x[0-9a-fA-F]+|[1-9][0-9]*)$`)
	elixirEtsStoreValRe       = regexp.MustCompile(`^(?:[A-Za-z0-9_.]*\.)?Ets$`)
	elixirVerifyFuncNameRe    = regexp.MustCompile(`^(?:verify|validate)_`)
	elixirVerifyNilPatternRe  = regexp.MustCompile(`^\{\s*nil\s*,\s*_\s*\}$`)
	elixirErrorTuplePatternRe = regexp.MustCompile(`^\{\s*:error\s*,\s*_[^}]*\}$`)
	elixirBareVarBodyRe       = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
)

// goIfErrRe matches a Go `if err != nil {` guard. The match's end index is
// the position right after the opening brace, which is exactly what the
// brace-matching scan below needs to find the guard's body.
var goIfErrRe = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{`)

// goReturnKeywordRe finds every standalone `return` token inside a matched
// `if err != nil { ... }` block body.
var goReturnKeywordRe = regexp.MustCompile(`\breturn\b`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans path's content for a silent default-value fallback that
// masks a real failure, dispatching on file extension since each of the
// three shapes this pattern covers is language-specific syntax.
func (d detector) Detect(path string, content []byte) []llmcheat.Match {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".rs":
		return detectRust(path, content)
	case ".py":
		return detectPython(path, content)
	case ".go":
		return detectGo(path, content)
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

// detectRust flags every `.unwrap_or_default()` and every
// `.unwrap_or(Default::default())` call, either of which silently discards
// a `Result`/`Option`'s failure and substitutes the type's zero value.
func detectRust(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range rustUnwrapOrDefaultRe.FindAllIndex(content, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(content, loc[0])),
			Message:   "`.unwrap_or_default()` silently discards a Result/Option failure and substitutes a default value instead of surfacing it",
			Severity:  llmcheat.SeverityMedium,
		})
	}
	for _, loc := range rustUnwrapOrDefaultCallRe.FindAllIndex(content, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(content, loc[0])),
			Message:   "`.unwrap_or(Default::default())` silently discards a Result/Option failure and substitutes a default value instead of surfacing it",
			Severity:  llmcheat.SeverityMedium,
		})
	}

	stripped := stripRustCommentsPreserveNewlines(content)

	for _, loc := range rustEnvVarOkRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`env::var(...).ok()` silently collapses VarError::NotUnicode into None instead of distinguishing invalid UTF-8 from unset",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range rustEnvVarUnwrapOrElseDiscardRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`env::var(...).unwrap_or_else(|_| ...)` discards VarError (including NotUnicode) and falls open to a default value",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range rustParseBoolUnwrapOrRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`.parse::<bool>().unwrap_or(...)` silently coerces invalid boolean literals to a default instead of returning an error",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range rustUnwrapOrSentinelRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`.unwrap_or([0xFF...])` silently discards a Result/Option failure and substitutes a sentinel tag instead of propagating it",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	for _, loc := range rustBoundedReadFnRe.FindAllIndex(stripped, -1) {
		bracePos := loc[1] - 1
		braceClose := findMatchingBrace(stripped, bracePos)
		if braceClose < 0 {
			continue
		}
		body := stripped[bracePos+1 : braceClose]
		if !rustBoundedAccumRe.Match(body) || !rustOkReturnRe.Match(body) {
			continue
		}
		if rustOverflowErrRe.Match(body) && rustConstructedErrRe.Match(body) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "bounded reader stops appending past `max_bytes` and returns `Ok(...)` without an overflow error path, silently truncating input",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	lines := splitLines(stripped)
	xsdCtxUntil := -1
	for i, line := range lines {
		if rustXsdBooleanCtxRe.MatchString(line) {
			xsdCtxUntil = i + 10
		}
		if rustBoolWildcardArmRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "wildcard match arm silently coerces invalid input to a Boolean literal instead of failing closed",
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if i <= xsdCtxUntil {
			if rustBoolWildcardLitArmRe.MatchString(line) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "wildcard match arm in xsd:boolean parsing silently coerces invalid lexical values to a boolean literal instead of failing closed",
					Severity:  llmcheat.SeverityHigh,
				})
			} else if rustBoolMatchesMacroRe.MatchString(line) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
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
func stripRustCommentsPreserveNewlines(content []byte) []byte {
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
func detectPython(path string, content []byte) []llmcheat.Match {
	lines := splitLines(content)

	var matches []llmcheat.Match
	for i, line := range lines {
		// Flag direct placeholder sentinel returns like `return "UNKNOWN_FLUENT"`.
		if pyUnknownSentinelReturnRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "returns an UNKNOWN_* placeholder sentinel instead of failing closed on missing data",
				Severity:  llmcheat.SeverityHigh,
			})
		}

		m := pyExceptExceptionRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		exceptIndent := len(leadingWhitespace(line))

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
			indent := len(leadingWhitespace(bodyLine))
			if indent <= exceptIndent {
				break
			}
			code := strings.TrimSpace(stripPyLineComment(bodyLine))
			if code == "" {
				continue
			}
			endIdx = j
			sawStatement = true
			if !pyDefaultReturnRe.MatchString(code) {
				onlyDefaultReturn = false
			}
			if printStarted && printParenDepth > 0 {
				printParenDepth += strings.Count(code, "(") - strings.Count(code, ")")
				continue
			}
			if pyPrintWarnOnlyRe.MatchString(code) {
				printStarted = true
				printParenDepth = strings.Count(code, "(") - strings.Count(code, ")")
			} else {
				onlyPrintWarn = false
			}
		}

		if sawStatement && onlyDefaultReturn {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "except Exception block silently swallows the failure, returning a default/empty value instead of surfacing it",
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}

		// Catch `except Exception as ex: print("WARN ...", file=sys.stderr)`
		// that falls through to returning an empty container initialized before try.
		if sawStatement && onlyPrintWarn && pyFallsThroughToEmptyReturn(lines, i, endIdx, exceptIndent) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "except Exception block only prints a warning and falls through to returning an empty default value instead of failing closed",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

func pyFallsThroughToEmptyReturn(lines []string, exceptIdx, exceptEndIdx, exceptIndent int) bool {
	emptyVars := map[string]bool{}
	start := exceptIdx - 20
	if start < 0 {
		start = 0
	}
	for k := start; k < exceptIdx; k++ {
		code := strings.TrimSpace(stripPyLineComment(lines[k]))
		if m := pyEmptyInitRe.FindStringSubmatch(code); m != nil {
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
		if len(leadingWhitespace(raw)) > exceptIndent {
			continue
		}
		code := strings.TrimSpace(stripPyLineComment(raw))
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
func detectElixir(path string, content []byte) []llmcheat.Match {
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
		line := elixirSpanLine(call.Span)

		if allowFailOpen && elixirFailOpenBoolKeyRe.MatchString(key) && defVal == "true" {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      line,
				Message:   "fail-open boolean default `true` on authority/lease/verification key masks missing or unverified evidence",
				Severity:  llmcheat.SeverityHigh,
			})
		}
		if allowFailOpen && elixirAdmitMaskKeyRe.MatchString(key) && elixirNonZeroMaskValRe.MatchString(defVal) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      line,
				Message:   "silent non-zero default on admissibility/permission mask grants access when the field is omitted",
				Severity:  llmcheat.SeverityHigh,
			})
		}
		if key == ":store_module" && elixirEtsStoreValRe.MatchString(defVal) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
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
		if !elixirVerifyFuncNameRe.MatchString(fn.Name) {
			continue
		}
		for _, cl := range allClauses {
			if !elixirClauseInFunc(cl.Span, fn.Span) {
				continue
			}
			if elixirVerifyNilPatternRe.MatchString(strings.TrimSpace(cl.Pattern)) && strings.TrimSpace(cl.BodyText) == ":ok" {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      elixirSpanLine(cl.Span),
					Message:   "verification function silently returns :ok when verification inputs are nil instead of failing closed",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}
	}

	// 5. DateTime.shift_zone error branch returning unshifted DateTime.
	for _, call := range elixirast.FindCallsByName(ast, "DateTime", "shift_zone") {
		callLine := int(elixirSpanLine(call.Span))
		for _, cl := range allClauses {
			clLine := int(elixirSpanLine(cl.Span))
			if clLine < callLine || clLine > callLine+6 {
				continue
			}
			if elixirErrorTuplePatternRe.MatchString(strings.TrimSpace(cl.Pattern)) &&
				elixirBareVarBodyRe.MatchString(strings.TrimSpace(cl.BodyText)) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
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

func elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func elixirClauseInFunc(cl, fn elixirast.Span) bool {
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
func detectGo(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	for _, loc := range goIfErrRe.FindAllIndex(content, -1) {
		bracePos := loc[1] - 1 // goIfErrRe's match ends exactly on '{'.
		braceClose := findMatchingBrace(content, bracePos)
		if braceClose < 0 {
			continue
		}
		body := content[bracePos+1 : braceClose]
		if blockHasReturnAllNilLast(body) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(lineOf(content, loc[0])),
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
func blockHasReturnAllNilLast(body []byte) bool {
	for _, loc := range goReturnKeywordRe.FindAllIndex(body, -1) {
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

		parts := splitTopLevelCommas(stmt)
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
func splitTopLevelCommas(s string) []string {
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
func findMatchingBrace(content []byte, openIdx int) int {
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
