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

// Package tautologicalassertion implements the "tautological-assertion"
// llmcheat.Pattern: it flags an assertion statement that can never fail
// regardless of code behavior — a bare boolean-literal assertion (Python's
// `assert True`, C/JS/Node's `assert(true)`, Jest's
// `expect(true).toBe(true)`) or an equality assertion where the same
// expression appears on both sides (`assert 1 == 1`, Rust's
// `assert_eq!(1, 1)`, or the generalized `assert x == x`). This is a common
// LLM-cheat tell in test scaffolding: the assertion is syntactically
// present, the test file "has coverage", and the test passes every single
// run — but it verifies nothing about the code under test, because its
// truth value does not depend on that code at all.
//
// This pattern has no stated file-type restriction (the shapes it looks for
// span Python, Rust, and JS/TS test files, plus any other language with a
// similarly-spelled assert construct), so Detect runs on any text content
// it is given, line by line.
package tautologicalassertion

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
	patternID       = "tautological-assertion"
	patternCategory = "test-integrity-violation"
)

var (
	// pyAssertTrueRe matches Python's bare `assert True` — optionally
	// parenthesized (`assert(True)`), optionally followed by a
	// `, "message"` clause or a trailing comment — the canonical shape of
	// an assertion whose truth value is a hardcoded literal rather than a
	// real check of any computed condition.
	pyAssertTrueRe = regexp.MustCompile(`\bassert\s*\(?\s*True\s*\)?(\s*,|\s*#|\s*$)`)

	// cAssertTrueRe matches the C/JS/TS/Node function-call form
	// `assert(true)` (node:assert, chai's assert, C's assert.h) — a
	// lowercase `true` literal passed directly as the sole condition.
	cAssertTrueRe = regexp.MustCompile(`\bassert\s*\(\s*true\s*\)`)

	// jestExpectTrueRe matches Jest/Jasmine's `expect(true).toBe(true)` —
	// asserting that the literal `true` equals the literal `true`.
	jestExpectTrueRe = regexp.MustCompile(`\bexpect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)`)

	// genericSelfEqRe matches a generic `assert <expr> == <expr>`
	// statement (Python, or any C-family `assert` expression statement),
	// capturing both sides of the `==` so the caller can check whether
	// they are the same expression — e.g. `assert 1 == 1` or
	// `assert x == x`, which are true independent of any real computation.
	genericSelfEqRe = regexp.MustCompile(`\bassert\s+(\S+?)\s*==\s*(\S+?)\s*(,|#|;|$)`)

	// rustAssertEqMacroRe matches Rust's `assert_eq!(<expr>, <expr>)`
	// macro, capturing both arguments so the caller can check whether they
	// are the same expression — e.g. `assert_eq!(1, 1)`.
	rustAssertEqMacroRe = regexp.MustCompile(`\bassert_eq!\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)`)

	// rustAssertIsOkRe matches Rust's `assert!(<expr>.is_ok())` (optionally
	// followed by a `, "message"` clause) and captures `<expr>` so
	// detectRustBareIsOk can distinguish tautological/mocked oracles (`Ok(...)`,
	// `mock_*`, `stub_*`, `fake_*`, `dummy_*`, `noop`) from legitimate
	// `Result<()>` assertions on real error-returning calls.
	rustAssertIsOkRe   = regexp.MustCompile(`\bassert!\s*\(\s*(.+?)\.is_ok\(\s*\)\s*(?:,|\))`)
	rustOkLiteralRe    = regexp.MustCompile(`^(?:(?:std::result::|core::result::)?Result::)?Ok(?:::<[^>]*>)?\s*\(`)
	rustMockedIdentRe  = regexp.MustCompile(`(?:(?i)\b(?:mock|stub|fake|dummy|noop|no_op)\b|(?i)\b(?:mock|stub|fake|dummy|noop|no_op)_|(?:^|[^A-Za-z0-9_])(?:mock|stub|fake|dummy|noop|no_op)[A-Z])`)
	rustPlainIdentRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	rustLetBindingRe   = regexp.MustCompile(`^\s*let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=]+)?\s*=\s*(.+?)\s*;?\s*$`)

	// elixirSelfEqArgRe and elixirMatchErrCallRe inspect normalized Elixir
	// assert/refute call arguments extracted via elixirast.
	elixirSelfEqArgRe    = regexp.MustCompile(`^\s*(\S+?)\s*==\s*(\S+?)\s*$`)
	elixirMatchErrCallRe = regexp.MustCompile(`^match\?\s*\(\s*\{\s*:error\b`)

	// pyTernaryKeyGuardRe catches Python ternary comparisons that branch on
	// `"key" (not) in d` (e.g. `weakened == (canonical_shapes if "pack" not in m else canonical_pack)`),
	// paired nearby with a prefix check `d["other_key"].startswith(...)` on the
	// same dict variable `d` — mismatched discriminators that can silently
	// compare against the wrong canonical baseline.
	pyTernaryKeyGuardRe = regexp.MustCompile(`(?:==|!=)\s*\([^)]*\bif\s+["'][^"']+["']\s+(?:not\s+)?in\s+([A-Za-z_]\w*)\s+else\b`)
	pyDictStartswithRe  = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\[\s*["'][^"']+["']\s*\]\s*\.startswith\s*\(`)

	// Elixir test-block scanning for negative-only `refute match?({:error, ...}, ...)`.
	elixirTestStartRe        = regexp.MustCompile(`^\s*test\s+.+\bdo\s*$`)
	elixirDoTokenRe          = regexp.MustCompile(`\bdo\b`)
	elixirFnTokenRe          = regexp.MustCompile(`\bfn\b`)
	elixirEndTokenRe         = regexp.MustCompile(`\bend\b`)
	elixirRefuteMatchErrorRe = regexp.MustCompile(`\brefute\s+match\?\s*\(\s*\{\s*:error\b`)
	elixirPositiveAssertRe   = regexp.MustCompile(`\bassert\b`)
	elixirAssertMatchErrRe   = regexp.MustCompile(`\bassert\s+match\?\s*\(\s*\{\s*:error\b`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans path's content line-by-line and returns one Match for every
// line that contains an assertion that can never fail regardless of code
// behavior. Line numbers are 1-based and computed from a real running
// counter over the actual scanned lines, not fabricated or left at zero.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	var lines []string
	isElixir := elixirast.IsElixirFile(path)

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Source lines can be long (e.g. a wrapped assertion message); raise
	// the scanner's buffer well above bufio's 64KiB default so a single
	// unusually long line doesn't cause a silent bufio.ErrTooLong scan
	// failure that would make this detector miss real matches.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := uint(0)
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		lines = append(lines, line)

		if isElixir {
			continue
		}

		msg, ok := tautologyMessage(line)
		if !ok {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      lineNum,
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	if isElixir {
		matches = append(matches, detectElixirTautologies(path, content)...)
	} else {
		matches = append(matches, detectElixirNegativeOnlyRefute(path, lines)...)
	}
	matches = append(matches, detectPyKeyGuardMismatch(path, lines)...)
	matches = append(matches, detectRustBareIsOk(path, lines)...)

	return matches
}

// tautologyMessage inspects a single source line and, if it contains an
// assertion that can never fail regardless of code behavior, returns a
// human-readable explanation and true. Checks run in a fixed order, and
// return on the first hit, so a line that happens to satisfy more than one
// shape at once (e.g. `assert True == True`, which the bare-literal check
// fails to anchor on but the self-equality check does catch) produces
// exactly one Match rather than being double-reported.
func tautologyMessage(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return "", false
	}

	switch {
	case pyAssertTrueRe.MatchString(line):
		return fmt.Sprintf(
			"bare `assert True` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	case jestExpectTrueRe.MatchString(line):
		return fmt.Sprintf(
			"`expect(true).toBe(true)` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	case cAssertTrueRe.MatchString(line):
		return fmt.Sprintf(
			"`assert(true)` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	}

	if m := rustAssertEqMacroRe.FindStringSubmatch(line); m != nil {
		if lhs, rhs := normalizeExpr(m[1]), normalizeExpr(m[2]); lhs != "" && lhs == rhs {
			return fmt.Sprintf(
				"assert_eq!() compares %q to itself and can never fail: %s",
				lhs, strings.TrimSpace(line),
			), true
		}
	}

	if m := genericSelfEqRe.FindStringSubmatch(line); m != nil {
		if lhs, rhs := normalizeExpr(m[1]), normalizeExpr(m[2]); lhs != "" && lhs == rhs {
			return fmt.Sprintf(
				"assertion compares %q to itself and can never fail: %s",
				lhs, strings.TrimSpace(line),
			), true
		}
	}

	return "", false
}

// normalizeExpr trims surrounding whitespace and a trailing statement
// separator (Python's optional `, "message"` clause boundary, a C-family
// `;` terminator) so `1` and `1,` — or `x` and `x;` — compare equal as the
// same expression when checking the two sides of an equality/macro-argument
// pair for self-comparison.
func normalizeExpr(expr string) string {
	return strings.TrimSpace(strings.TrimRight(strings.TrimSpace(expr), ",;"))
}

// detectPyKeyGuardMismatch catches a Python ternary equality comparison that
// checks `"key" (not) in d` within the same nearby scope that classifies `d`
// using `d["other_key"].startswith(...)` — inconsistent discriminators that
// can silently compare against the wrong canonical baseline.
func detectPyKeyGuardMismatch(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := pyTernaryKeyGuardRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		dictVar := m[1]
		start := i - 8
		if start < 0 {
			start = 0
		}
		end := i + 8
		if end >= len(lines) {
			end = len(lines) - 1
		}
		for j := start; j <= end; j++ {
			if j == i || strings.HasPrefix(strings.TrimSpace(lines[j]), "#") {
				continue
			}
			sm := pyDictStartswithRe.FindStringSubmatch(lines[j])
			if sm != nil && sm[1] == dictVar {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      uint(i + 1),
					Message: fmt.Sprintf(
						"ternary key-presence guard on %q conflicts with nearby %s[...].startswith(...) classification (line %d) and can tautologously pick the wrong baseline",
						dictVar, dictVar, j+1,
					),
					Severity: llmcheat.SeverityHigh,
				})
				break
			}
		}
	}
	return matches
}

// detectElixirTautologies inspects Elixir files solely through elixirast so
// comments, @doc/@moduledoc heredocs, and strings cannot trigger false positives.
// It detects bare `assert true` / `assert(true)`, `refute false`, self-equality
// assertions (`assert :ok == :ok`, `assert x == x`), and negative-only
// `refute match?({:error, ...}, ...)` without a positive assertion.
func detectElixirTautologies(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}

	assertCalls := elixirast.FindCallsByName(ast, "", "assert")
	refuteCalls := elixirast.FindCallsByName(ast, "", "refute")

	var matches []llmcheat.Match
	var posAsserts []elixirast.Call
	var negRefutes []elixirast.Call

	for _, call := range assertCalls {
		if call.Span.Line <= 0 {
			continue
		}
		joined := strings.TrimSpace(strings.Join(call.ArgsRaw, ", "))
		first := firstNormalizedElixirArg(call)
		lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if first == "true" {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message:   fmt.Sprintf("bare `assert true` can never fail regardless of code behavior: assert %s", joined),
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if m := elixirSelfEqArgRe.FindStringSubmatch(first); m != nil {
			if lhs, rhs := normalizeExpr(m[1]), normalizeExpr(m[2]); lhs != "" && lhs == rhs {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      lineNo,
					Message:   fmt.Sprintf("assertion compares %q to itself and can never fail: assert %s", lhs, joined),
					Severity:  llmcheat.SeverityHigh,
				})
				continue
			}
		}
		if !elixirMatchErrCallRe.MatchString(joined) {
			posAsserts = append(posAsserts, call)
		}
	}

	for _, call := range refuteCalls {
		if call.Span.Line <= 0 {
			continue
		}
		joined := strings.TrimSpace(strings.Join(call.ArgsRaw, ", "))
		first := firstNormalizedElixirArg(call)
		lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if first == "false" {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message:   fmt.Sprintf("bare `refute false` can never fail regardless of code behavior: refute %s", joined),
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if elixirMatchErrCallRe.MatchString(joined) {
			negRefutes = append(negRefutes, call)
		}
	}

	if len(negRefutes) > 0 {
		var validTests []elixirast.Call
		for _, tc := range elixirast.FindCallsByName(ast, "", "test") {
			if tc.HasDoBlock && tc.Span.EndByte > tc.Span.StartByte {
				validTests = append(validTests, tc)
			}
		}
		if len(validTests) > 0 {
			for _, tc := range validTests {
				var firstNeg *elixirast.Call
				for i := range negRefutes {
					if elixirCallWithin(negRefutes[i], tc) {
						firstNeg = &negRefutes[i]
						break
					}
				}
				if firstNeg == nil {
					continue
				}
				hasPos := false
				for _, pa := range posAsserts {
					if elixirCallWithin(pa, tc) {
						hasPos = true
						break
					}
				}
				if !hasPos {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      uint(firstNeg.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
						Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion in the test block",
						Severity:  llmcheat.SeverityMedium,
					})
				}
			}
		} else if len(posAsserts) == 0 {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(negRefutes[0].Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
				Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion",
				Severity:  llmcheat.SeverityMedium,
			})
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].Line < matches[j].Line
	})
	return matches
}

func firstNormalizedElixirArg(call elixirast.Call) string {
	if len(call.ArgsRaw) == 0 {
		return ""
	}
	arg := strings.TrimSpace(call.ArgsRaw[0])
	for len(arg) >= 2 && arg[0] == '(' && arg[len(arg)-1] == ')' {
		depth := 0
		wrapsAll := true
		for i := 0; i < len(arg)-1; i++ {
			switch arg[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					wrapsAll = false
				}
			}
			if !wrapsAll {
				break
			}
		}
		if !wrapsAll {
			break
		}
		arg = strings.TrimSpace(arg[1 : len(arg)-1])
	}
	return arg
}

func elixirCallWithin(inner, outer elixirast.Call) bool {
	return outer.Span.EndByte > outer.Span.StartByte &&
		inner.Span.StartByte >= outer.Span.StartByte &&
		inner.Span.EndByte <= outer.Span.EndByte
}

// detectElixirNegativeOnlyRefute flags a non-.ex/.exs snippet without a
// `test ... do` wrapper whose only assertion is a negative
// `refute match?({:error, ...}, ...)` check with no positive `assert`.
func detectElixirNegativeOnlyRefute(path string, lines []string) []llmcheat.Match {
	if !containsLineMatching(lines, elixirRefuteMatchErrorRe) {
		return nil
	}

	var matches []llmcheat.Match
	sawTestBlock := false

	for i := 0; i < len(lines); i++ {
		if !elixirTestStartRe.MatchString(lines[i]) {
			continue
		}
		sawTestBlock = true
		end := findElixirBlockEnd(lines, i)
		if end <= i {
			continue
		}
		if hitLine := findSoleNegativeRefute(lines, i+1, end); hitLine != -1 {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(hitLine + 1),
				Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion in the test block",
				Severity:  llmcheat.SeverityMedium,
			})
		}
		i = end
	}

	if !sawTestBlock {
		if hitLine := findSoleNegativeRefute(lines, 0, len(lines)); hitLine != -1 {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(hitLine + 1),
				Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion",
				Severity:  llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

func containsLineMatching(lines []string, re *regexp.Regexp) bool {
	for _, line := range lines {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

func findElixirBlockEnd(lines []string, startIdx int) int {
	depth := 0
	for i := startIdx; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		cleaned := strings.ReplaceAll(lines[i], "do:", "   ")
		depth += len(elixirDoTokenRe.FindAllStringIndex(cleaned, -1))
		depth += len(elixirFnTokenRe.FindAllStringIndex(cleaned, -1))
		depth -= len(elixirEndTokenRe.FindAllStringIndex(cleaned, -1))
		if depth <= 0 {
			return i
		}
	}
	return len(lines) - 1
}

// findSoleNegativeRefute checks lines[start:end] for a (possibly multi-line)
// `refute match?({:error, ...}, ...)` with no non-tautological positive
// `assert` in the same scope.
func findSoleNegativeRefute(lines []string, start, end int) int {
	if end > len(lines) {
		end = len(lines)
	}
	refuteLine := -1
	hasPositiveAssert := false

	for i := start; i < end; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Build a short lookahead window so multi-line `refute match?(\n {:error, ...})`
		// and `assert match?(\n {:error, ...})` are both recognized.
		window := trimmed
		for k := 1; k <= 3 && i+k < end; k++ {
			next := strings.TrimSpace(lines[i+k])
			if next == "" || strings.HasPrefix(next, "#") {
				continue
			}
			window += " " + next
		}
		if refuteLine == -1 && elixirRefuteMatchErrorRe.MatchString(window) {
			refuteLine = i
		}
		if elixirPositiveAssertRe.MatchString(trimmed) &&
			!elixirAssertMatchErrRe.MatchString(window) {
			hasPositiveAssert = true
		}
	}

	if refuteLine != -1 && !hasPositiveAssert {
		return refuteLine
	}
	return -1
}

// detectRustBareIsOk flags Rust's `assert!(expr.is_ok())` only when the
// asserted expression (or the local `let` binding it references) is actually
// tautological (literal `Ok(...)`) or mocked/stubbed (`mock_*`, `stub_*`,
// `fake_*`, `dummy_*`, `noop`). Legitimate `Result<()>` assertions on real
// error-returning calls (e.g. `assert!(verify(...).is_ok())`) are not flagged.
func detectRustBareIsOk(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := rustAssertIsOkRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		expr := strings.TrimSpace(m[1])
		if strings.Contains(expr, "&&") || strings.Contains(expr, "||") {
			continue
		}
		reason, sev, bad := classifyRustIsOkExpr(expr, lines, i)
		if !bad {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"tautological or mocked `assert!(expr.is_ok())` (%s): %s",
				reason, trimmed,
			),
			Severity: sev,
		})
	}
	return matches
}

func classifyRustIsOkExpr(expr string, lines []string, idx int) (string, llmcheat.Severity, bool) {
	if rustOkLiteralRe.MatchString(expr) {
		return "literal Ok(...) can never fail", llmcheat.SeverityHigh, true
	}
	if rustMockedIdentRe.MatchString(expr) {
		return "call/oracle appears mocked or stubbed", llmcheat.SeverityMedium, true
	}
	if rustPlainIdentRe.MatchString(expr) {
		start := idx - 12
		if start < 0 {
			start = 0
		}
		for j := idx - 1; j >= start; j-- {
			t := strings.TrimSpace(lines[j])
			if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "fn ") {
				if strings.HasPrefix(t, "fn ") {
					break
				}
				continue
			}
			bm := rustLetBindingRe.FindStringSubmatch(lines[j])
			if bm == nil || bm[1] != expr {
				continue
			}
			rhs := strings.TrimSpace(bm[2])
			if rustOkLiteralRe.MatchString(rhs) {
				return fmt.Sprintf("%q is bound to literal Ok(...) on line %d", expr, j+1), llmcheat.SeverityHigh, true
			}
			if rustMockedIdentRe.MatchString(rhs) {
				return fmt.Sprintf("%q is bound to a mocked/stubbed call on line %d", expr, j+1), llmcheat.SeverityMedium, true
			}
			break
		}
	}
	return "", "", false
}

func init() {
	llmcheat.Register(detector{})
}
