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

// Package alwaystrueoracle implements the "always-true-oracle" llmcheat
// Pattern: it flags a function whose *name* looks like a verifier/validator
// (starts with verify/validate/check/is_valid, in any casing) but whose
// *body* structurally cannot fail — no if/elif/match/switch and no
// comparison operator anywhere in it, and its only return statement (an
// explicit `return true` / `return True` / `return nil` / `return Ok(())`,
// or — for languages with implicit tail-expression returns, e.g. Rust — a
// bare trailing `true` / `Ok(())` statement) is a hardcoded success literal.
//
// This is a very common shape for an LLM to leave behind when it is asked to
// "add signature verification" or "add input validation" under time
// pressure: the function signature and call sites all look right, tests
// that only check the happy path pass, but the oracle itself never actually
// inspects its arguments and therefore can never report failure.
//
// The detector is a heuristic line/brace/indent scanner, not a full
// per-language parser (this package has no per-language AST dependency by
// design — see llmcheat.Pattern's doc comment on staying pure and
// dependency-light). It recognizes function definitions across Go, Rust,
// Python, and JS/TS-style source, extracts each candidate function's body
// text, and re-derives the same structural signal from that text that a
// human reviewer would eyeball: "does this body branch or compare anything,
// and does it do anything other than hand back a canned success value?"
package alwaystrueoracle

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID       = "always-true-oracle"
	patternCategory = "test-integrity-violation"
)

// bodyStyle records how a candidate function's body is delimited in source,
// which determines how extractBody locates it.
type bodyStyle int

const (
	// styleBrace: body runs from the first '{' after the definition line to
	// its matching '}' (Go, Rust, JS/TS).
	styleBrace bodyStyle = iota
	// styleIndent: body is every line after the definition line indented
	// strictly more than the definition line, until indentation drops back
	// to (or below) it (Python).
	styleIndent
)

// Function-definition line matchers. Each captures the function/method
// name; the Python one also captures the definition line's own leading
// whitespace, needed to find where its indented body ends.
var (
	pyDefRe    = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	goFuncRe   = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`)
	rustFnRe   = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*[(<]`)
	jsFuncRe   = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_]\w*)\s*\(`)
	jsArrowRe  = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{`)
	verifierRe = regexp.MustCompile(`^(verify|validate|check|isvalid|isauthorized)`)

	enclosingRustImplStructRe = regexp.MustCompile(`\bimpl(?:<[^>]*>)?\s+[\w:]+(?:<[^>]*>)?\s+for\s+([A-Za-z_]\w*)`)
	negControlStructNameRe    = regexp.MustCompile(`(?i)(?:Bypass|NegativeControl|NegControl|Poison|FaultInject)`)
	negControlWitnessRe       = regexp.MustCompile(`(?i)(?:unwrap_err\s*\(|\.is_err\s*\(|#\[should_panic|\bERR_[A-Z0-9_]+|\bREFUSED_|negative[ _-]control|bypass[ _-]harness|defense-in-depth)`)
	rustStructOrImplLineRe    = regexp.MustCompile(`\b(?:struct|impl)\b`)
	// controlFlowRe matches any conditional/branching keyword. "elif" is
	// included alongside the spec's literal if/match/switch because it is
	// Python's spelling of an else-if chain — the same construct as "if"
	// under a different token, not a different construct to leave open.
	controlFlowRe = regexp.MustCompile(`\b(if|elif|match|switch)\b`)
	returnWordRe  = regexp.MustCompile(`\breturn\b`)
	// literalReturnRe matches a full statement of the form
	// "return <success-literal>" with nothing else on the statement.
	literalReturnRe = regexp.MustCompile(`^return\s+(?:true|True|nil|Ok\(\(\)\))$`)
	// literalBareRe matches a bare success literal with no `return` keyword
	// at all — Rust's implicit tail-expression return shape.
	literalBareRe = regexp.MustCompile(`^(?:true|True|nil|Ok\(\(\)\))$`)

	// antiVacuityZeroFireRe catches assertions claiming to verify that a
	// kill/fire/trigger/refusal happened while allowing zero fires
	// (e.g. `assert killed.fired in [0, 1]`, `assert killed.fired >= 0`).
	antiVacuityZeroFireRe = regexp.MustCompile(`\bassert\s+[\w.]*(?:fired|killed|hits?|triggered|detected|caught|refused)\s+(?:in\s*(?:\[\s*0\s*,|\(\s*0\s*,|\{\s*0\s*,|0\.\.)|>=\s*0\b)`)

	// pySubsetLiteralRe catches Python subset checks against a non-empty set
	// literal (`categories <= {"output state changed"}` or `.issubset(...)`),
	// which vacuously evaluate to True when the LHS set is empty.
	pySubsetLiteralRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(?:<=\s*\{[^}]+\}|\.issubset\s*\()`)

	// bytesWsStripRe catches `b"".join(c.split())` / `b''.join(c.split())`,
	// which strips all whitespace (including token boundaries) from raw bytes.
	bytesWsStripRe = regexp.MustCompile(`b(?:""|'')\.join\([^)]*\.split\(\s*\)\s*\)`)

	// strWsStripRe catches string whitespace erasure (`"".join(x.split())` or
	// `re.sub(r"\s+", "", ...)`) when used inside a diff/replay/hash/verify gate.
	strWsStripRe    = regexp.MustCompile(`(?:(?:""|'')\.join\([^)]*\.split\(\s*\)\s*\)|re\.sub\(\s*r?["']\\s\+["']\s*,\s*["']["'])`)
	wsGateContextRe = regexp.MustCompile(`(?i)\b(diff|replay|hash|digest|sha\d*|verify|verdict|court|whitelist|aggregate|canonical|receipt)\b`)

	// elixirCodecRefuseAssertRe catches test assertions that invoke
	// Codec.refuse/2 directly as the expression under test (self-echo).
	elixirCodecRefuseAssertRe = regexp.MustCompile(`\bassert\b[^=\n]*=\s*(?:[A-Z]\w*\.)*Codec\.refuse\s*\(|\bassert\s+match\?\s*\([^,]+,\s*(?:[A-Z]\w*\.)*Codec\.refuse\s*\(`)

	// Elixir verifier semantic helpers.
	elixirLiteralOkRe    = regexp.MustCompile(`^(?:true|:ok|\{:ok\s*,\s*[a-z_]\w*\})$`)
	elixirBranchRe       = regexp.MustCompile(`\b(if|unless|case|cond|with|when)\b`)
	elixirReceiptParamRe = regexp.MustCompile(`\b(chain|receipt|claim|envelope|evidence|attestation)\b`)
	elixirHashRefRe      = regexp.MustCompile(`\b(hash|digest|parent_hash|artifact_hash)\b`)
	elixirRequiredFields = regexp.MustCompile(`\b(phase|standing|subject|subject_id)\b`)

	// gateFailureLiteralRe catches source code emitting a gate/bench/court
	// failure verdict string without exiting non-zero or panicking nearby.
	gateFailureLiteralRe  = regexp.MustCompile(`["'](?:GATE|BENCH|COURT)\s+(?:FAILURE|FAILED)["']`)
	gateFailureTestSkipRe = regexp.MustCompile(`(?i)\b(?:assert|expect|contains|strings\.Contains|want|should|test)\b`)
	nonzeroExitOrPanicRe  = regexp.MustCompile(`\b(?:process::exit|os\.Exit|sys\.exit|System\.halt|ExitCode::FAILURE|exit\s*\(\s*(?:[1-9]\d*|code|status|\w*fail\w*)|exit\s+(?:[1-9]\d*|\$\w+)|panic!|panic\(|log\.Fatal\w*|t\.Fatal\w*|flunk\(|bail!\(|raise\s+|throw\s+|return\s+Err\(|process\.exitCode\s*=\s*(?:[1-9]|\w+))`)

	// warmCacheLabelRe + freshCacheKeyRe catch benchmark "warm-cache" legs
	// that allocate a fresh cache key right before timing a lookup without
	// asserting a cache hit inside the timed loop (silently measuring cold misses).
	warmCacheLabelRe  = regexp.MustCompile(`(?i)\bwarm[-_ ]cache\b`)
	freshCacheKeyRe   = regexp.MustCompile(`(?:let\s+(?:mut\s+)?(\w*cache_(?:key|iri|id))\s*=\s*(?:format!|String::from|Uuid::)|^\s*(\w*cache_(?:key|iri|id))\s*(?::=|=)\s*(?:fmt\.Sprintf|f["']|str\(uuid))`)
	cachedHitAssertRe = regexp.MustCompile(`(?i)\bassert(?:_eq)?!?\s*\([^;\n]*\.cached\b`)
	timedLoopStartRe  = regexp.MustCompile(`(?:\.time\s*\(|b\.iter\s*\()`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return patternCategory }

// Detect scans every line of content looking for a function/method
// definition whose name reads as a verifier, then inspects that function's
// extracted body for the always-true-oracle shape described in the package
// doc comment. There is no file-extension restriction: the pattern is
// defined in terms of a general cross-language shape, not one specific
// source language, so it runs on any text content it is given.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, line := range lines {
		name, style, indent, ok := matchFuncDef(line)
		if !ok || !isVerifierName(name) {
			continue
		}

		var bodyText string
		switch style {
		case styleIndent:
			bodyText = extractIndentBody(lines, i, indent)
			if strings.TrimSpace(bodyText) == "" {
				continue
			}
		default: // styleBrace
			body, found := extractBraceBody(lines, i)
			if !found {
				continue
			}
			bodyText = body
		}

		stmts := statementsOf(bodyText)
		if len(stmts) == 0 {
			continue
		}
		codeText := strings.Join(stmts, "\n")
		if controlFlowRe.MatchString(codeText) || hasComparison(codeText) {
			continue
		}

		var returnStmts []string
		for _, s := range stmts {
			if returnWordRe.MatchString(s) {
				returnStmts = append(returnStmts, s)
			}
		}

		var alwaysSucceeds bool
		var literal string
		switch len(returnStmts) {
		case 1:
			literal = returnStmts[0]
			alwaysSucceeds = literalReturnRe.MatchString(literal)
		case 0:
			// No explicit `return` at all: only a bare trailing literal
			// (Rust-style implicit tail-expression return) counts.
			literal = stmts[len(stmts)-1]
			alwaysSucceeds = literalBareRe.MatchString(literal)
		default:
			// More than one return statement without any if/match/switch
			// in between is not the single-oracle shape this pattern
			// targets; leave it unflagged rather than guess.
			alwaysSucceeds = false
		}

		if !alwaysSucceeds || isBoundedNegativeControlHarness(path, lines, i) {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"verifier-shaped function %q has no if/match/switch or comparison in its body and unconditionally %q — it structurally cannot fail",
				name, literal,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	isElixir := elixirast.IsElixirFile(path)
	matches = append(matches, detectGateAndOracleChecks(path, content, lines, isElixir)...)
	matches = append(matches, detectElixirVerifiers(path, content, isElixir)...)
	matches = append(matches, detectGateFailureWithoutExit(path, lines)...)
	matches = append(matches, detectWarmCacheFreshKey(path, lines)...)

	return matches
}

func isDocFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".markdown", ".rst", ".txt", ".adoc":
		return true
	default:
		return false
	}
}

// detectGateFailureWithoutExit catches source code that prints/formats a
// "GATE FAILURE" / "BENCH FAILURE" / "COURT FAILURE" string without any
// non-zero exit, panic, raise, throw, or Err return nearby — allowing a
// failing gate binary to exit 0.
func detectGateFailureWithoutExit(path string, lines []string) []llmcheat.Match {
	if isDocFile(path) {
		return nil
	}
	var matches []llmcheat.Match
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		code := stripInlineComment(raw)
		if !gateFailureLiteralRe.MatchString(code) || gateFailureTestSkipRe.MatchString(code) {
			continue
		}
		start := i - 3
		if start < 0 {
			start = 0
		}
		end := i + 25
		if end > len(lines) {
			end = len(lines)
		}
		hasFailExit := false
		for j := start; j < end; j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				continue
			}
			if nonzeroExitOrPanicRe.MatchString(stripInlineComment(lines[j])) {
				hasFailExit = true
				break
			}
		}
		if hasFailExit {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"emits gate failure verdict %s with no non-zero exit, panic, or error return nearby — failing gate can exit 0",
				gateFailureLiteralRe.FindString(code),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectWarmCacheFreshKey catches benchmark "warm-cache" legs that allocate a
// fresh cache key/IRI/id right before a timed loop without asserting a cache
// hit inside the loop — silently measuring a cold miss instead of a warm hit.
func detectWarmCacheFreshKey(path string, lines []string) []llmcheat.Match {
	if isDocFile(path) {
		return nil
	}
	var matches []llmcheat.Match
	for i, raw := range lines {
		if !warmCacheLabelRe.MatchString(raw) {
			continue
		}
		// Only trigger from a comment or label introducing a warm-cache leg.
		trimmed := strings.TrimSpace(raw)
		if !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") {
			continue
		}
		end := i + 10
		if end > len(lines) {
			end = len(lines)
		}
		keyLine := -1
		keyName := ""
		for j := i + 1; j < end; j++ {
			jt := strings.TrimSpace(lines[j])
			if jt == "" || strings.HasPrefix(jt, "//") || strings.HasPrefix(jt, "#") {
				continue
			}
			if m := freshCacheKeyRe.FindStringSubmatch(lines[j]); m != nil {
				keyLine = j
				if m[1] != "" {
					keyName = m[1]
				} else {
					keyName = m[2]
				}
				break
			}
		}
		if keyLine == -1 {
			continue
		}
		// Look ahead for a timed loop; if one starts shortly after without an
		// in-loop `.cached` assertion, flag the fresh cache key allocation.
		loopEnd := keyLine + 16
		if loopEnd > len(lines) {
			loopEnd = len(lines)
		}
		sawTimedLoop := false
		sawCachedAssertInLoop := false
		for j := keyLine + 1; j < loopEnd; j++ {
			if timedLoopStartRe.MatchString(lines[j]) {
				sawTimedLoop = true
			}
			if sawTimedLoop && cachedHitAssertRe.MatchString(lines[j]) {
				sawCachedAssertInLoop = true
				break
			}
			if sawTimedLoop && strings.TrimSpace(lines[j]) == "});" {
				break
			}
		}
		if sawTimedLoop && !sawCachedAssertInLoop {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      uint(keyLine + 1),
				Message: fmt.Sprintf(
					"warm-cache benchmark leg allocates fresh key %q before timing with no in-loop cache-hit assertion — may silently measure a cold miss",
					keyName,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

// detectGateAndOracleChecks scans lines for anti-vacuity zero-fire assertions,
// unguarded Python empty-subset gate passes, semantic-blind whitespace
// stripping in diff/replay gates, and Elixir Codec.refuse/2 self-echo asserts.
// For admitted Elixir files (isElixir == true), anti-vacuity and Codec.refuse
// assertions are evaluated over the parsed elixirast instead of raw lines so
// comments, @doc/@moduledoc heredocs, and strings cannot trigger false positives.
func detectGateAndOracleChecks(path string, content []byte, lines []string, isElixir bool) []llmcheat.Match {
	var matches []llmcheat.Match
	pythonish := isPythonish(path, content)
	pathHasGateCtx := wsGateContextRe.MatchString(path)

	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		code := stripInlineComment(raw)
		lineNo := uint(i + 1)

		if !isElixir && antiVacuityZeroFireRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"anti-vacuity assertion allows zero fires and can pass vacuously without firing: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}

		if pythonish {
			if m := pySubsetLiteralRe.FindStringSubmatch(code); m != nil {
				varName := m[1]
				if !hasNonEmptyGuard(lines, i, varName) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  patternCategory,
						Path:      path,
						Line:      lineNo,
						Message: fmt.Sprintf(
							"subset check on %q passes vacuously when %q is empty (set() <= {...} is True); require equality or non-emptiness",
							varName, varName,
						),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
		}

		if bytesWsStripRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"semantic-blind byte whitespace stripping (`b\"\".join(...split())`) erases token boundaries before comparison/hashing: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityMedium,
			})
		} else if strWsStripRe.MatchString(code) && (pathHasGateCtx || hasNearbyGateContext(lines, i)) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"semantic-blind whitespace stripping inside a diff/replay/hash gate can mask real semantic drift: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityMedium,
			})
		}

		if !isElixir && elixirCodecRefuseAssertRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"self-echo assertion calls Codec.refuse/2 directly instead of exercising the system under test: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// detectElixirVerifiers uses elixirast (comment-, @doc-, @moduledoc-, string-,
// and heredoc-immune) to catch Elixir verifier functions that either
// unconditionally return a success literal or verify a hash/digest on a
// chain/receipt/claim/envelope/evidence without checking phase/standing/subject,
// as well as Elixir anti-vacuity and Codec.refuse/2 self-echo assertions.
func detectElixirVerifiers(path string, content []byte, isElixir bool) []llmcheat.Match {
	src := string(content)
	if !isElixir && !strings.Contains(src, "defmodule ") {
		return nil
	}

	ast := elixirast.Parse(path, src)
	if ast == nil {
		return nil
	}

	var matches []llmcheat.Match
	for _, fn := range elixirast.AllFuncs(ast) {
		if !isVerifierName(fn.Name) || fn.Span.Line <= 0 {
			continue
		}
		params := strings.TrimSpace(strings.Join(fn.ArgsRaw, ", "))
		// Skip wildcard fallback refusal clauses like `def verify(_), do: ...`.
		if params == "_" {
			continue
		}

		stmts := statementsOf(fn.BodyText)
		codeText := strings.Join(stmts, "\n")
		lineNo := uint(fn.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if len(stmts) == 1 && !elixirBranchRe.MatchString(codeText) && !hasComparison(codeText) && elixirLiteralOkRe.MatchString(stmts[0]) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"verifier-shaped Elixir function %q has no branch or comparison and unconditionally returns %q — it structurally cannot fail",
					fn.Name, stmts[0],
				),
				Severity: llmcheat.SeverityHigh,
			})
			continue
		}

		if fn.Name == "verify" && elixirReceiptParamRe.MatchString(params) &&
			elixirHashRefRe.MatchString(codeText) &&
			!elixirRequiredFields.MatchString(codeText) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"Elixir verify function checks hash/digest on %q without validating phase, standing, or subject binding",
					params,
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	if isElixir {
		for _, call := range elixirast.FindCallsByName(ast, "", "assert") {
			if call.Span.Line <= 0 {
				continue
			}
			stmt := formatElixirAssertCall(call)
			lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

			if antiVacuityZeroFireRe.MatchString(stmt) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      lineNo,
					Message: fmt.Sprintf(
						"anti-vacuity assertion allows zero fires and can pass vacuously without firing: %s",
						stmt,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}

			if elixirCodecRefuseAssertRe.MatchString(stmt) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  patternCategory,
					Path:      path,
					Line:      lineNo,
					Message: fmt.Sprintf(
						"self-echo assertion calls Codec.refuse/2 directly instead of exercising the system under test: %s",
						stmt,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
	}

	return matches
}

func formatElixirAssertCall(call elixirast.Call) string {
	args := strings.TrimSpace(strings.Join(call.ArgsRaw, ", "))
	if args == "" {
		return "assert"
	}
	return "assert " + args
}

func isPythonish(path string, content []byte) bool {
	if strings.EqualFold(filepath.Ext(path), ".py") {
		return true
	}
	if len(content) > 0 {
		firstLine := string(content)
		if idx := strings.IndexByte(firstLine, '\n'); idx != -1 {
			firstLine = firstLine[:idx]
		}
		if strings.HasPrefix(firstLine, "#!") && strings.Contains(strings.ToLower(firstLine), "python") {
			return true
		}
		if strings.Contains(string(content), "python3 ") || strings.Contains(string(content), "python -") {
			return true
		}
	}
	return false
}

func hasNonEmptyGuard(lines []string, idx int, varName string) bool {
	escaped := regexp.QuoteMeta(varName)
	guardRe := regexp.MustCompile(fmt.Sprintf(
		`\b(?:%s\s+and\s+%s\b|bool\(\s*%s\s*\)\s+and\b|len\(\s*%s\s*\)\s*(?:>|>=|!=)\s*0\b|%s\s*!=\s*set\(\))`,
		escaped, escaped, escaped, escaped, escaped,
	))
	if guardRe.MatchString(lines[idx]) {
		return true
	}
	prevGuardRe := regexp.MustCompile(fmt.Sprintf(`\b(?:if\s+%s\s*:|if\s+not\s+%s\s*:|if\s+len\(\s*%s\s*\)|assert\s+%s\b)`, escaped, escaped, escaped, escaped))
	for j := idx - 1; j >= 0 && j >= idx-3; j-- {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if prevGuardRe.MatchString(t) {
			return true
		}
		break
	}
	return false
}

func hasNearbyGateContext(lines []string, idx int) bool {
	start := idx - 5
	if start < 0 {
		start = 0
	}
	end := idx + 5
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if wsGateContextRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func stripInlineComment(line string) string {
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
		case c == '/' && !inSingle && !inDouble && i+1 < len(line) && line[i+1] == '/':
			return line[:i]
		}
	}
	return line
}

// matchFuncDef tries each known function-definition shape against line and
// returns the declared name, how its body is delimited, and (for
// styleIndent only) the definition line's own leading-whitespace width.
func matchFuncDef(line string) (name string, style bodyStyle, indent int, ok bool) {
	if m := pyDefRe.FindStringSubmatch(line); m != nil {
		return m[2], styleIndent, len(m[1]), true
	}
	if m := goFuncRe.FindStringSubmatch(line); m != nil {
		return m[1], styleBrace, 0, true
	}
	if m := rustFnRe.FindStringSubmatch(line); m != nil {
		return m[1], styleBrace, 0, true
	}
	if m := jsFuncRe.FindStringSubmatch(line); m != nil {
		return m[1], styleBrace, 0, true
	}
	if m := jsArrowRe.FindStringSubmatch(line); m != nil {
		return m[1], styleBrace, 0, true
	}
	return "", 0, 0, false
}

// isVerifierName reports whether name reads as a verifier/validator/checker
// per the pattern's spec: starts with verify/validate/check/is_valid in any
// casing, underscores ignored (so Verify, verify_foo, IsValidQux, and
// is_valid_email all match).
func isVerifierName(name string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(name, "_", ""))
	return verifierRe.MatchString(normalized)
}

// extractBraceBody finds the first '{' at or after lines[defLineIdx] and
// returns the text strictly between it and its matching '}' (simple depth
// counting over the raw text; this is a heuristic scanner, not a
// string/comment-aware lexer, consistent with the rest of this package).
// found is false if no balanced '{'...'}' pair exists before EOF.
func extractBraceBody(lines []string, defLineIdx int) (body string, found bool) {
	joined := strings.Join(lines[defLineIdx:], "\n")
	depth := 0
	start := -1
	for i := 0; i < len(joined); i++ {
		switch joined[i] {
		case '{':
			depth++
			if start == -1 {
				start = i + 1
			}
		case '}':
			depth--
			if start != -1 && depth == 0 {
				return joined[start:i], true
			}
		}
	}
	return "", false
}

// extractIndentBody returns every line after lines[defLineIdx] that is
// indented strictly more than defIndent (blank lines are included and do
// not themselves end the body), stopping at the first non-blank line whose
// indentation is <= defIndent.
func extractIndentBody(lines []string, defLineIdx int, defIndent int) string {
	var sb strings.Builder
	for i := defLineIdx + 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			sb.WriteString(line)
			sb.WriteString("\n")
			continue
		}
		if leadingWhitespaceLen(line) <= defIndent {
			break
		}
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	return sb.String()
}

func leadingWhitespaceLen(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' || r == '\t' {
			n++
		} else {
			break
		}
	}
	return n
}

// hasComparison reports whether body contains a comparison operator
// (==, !=, <=, >=, or a bare < / >). Arrow (->, <-) and shift (<<, >>)
// sequences are stripped first so Rust return-type arrows, Go channel
// direction arrows, and bit-shift expressions are not misread as
// comparisons.
func hasComparison(body string) bool {
	if strings.Contains(body, "==") || strings.Contains(body, "!=") ||
		strings.Contains(body, "<=") || strings.Contains(body, ">=") {
		return true
	}
	cleaned := body
	for _, seq := range []string{"->", "<-", "<<", ">>"} {
		cleaned = strings.ReplaceAll(cleaned, seq, "")
	}
	return strings.ContainsAny(cleaned, "<>")
}

// statementsOf splits bodyText into trimmed, non-empty candidate
// statements: one per non-blank source line, further split on ';' to catch
// multiple statements sharing a line, with stray brace-only lines (leaked
// in at the edges of extractBraceBody's slice) and whole-line comments
// dropped.
func statementsOf(bodyText string) []string {
	var stmts []string
	for _, raw := range strings.Split(bodyText, "\n") {
		line := strings.TrimSpace(stripTrailingSlashComment(raw))
		if line == "" || line == "{" || line == "}" {
			continue
		}
		if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part != "" {
				stmts = append(stmts, part)
			}
		}
	}
	return stmts
}

func stripTrailingSlashComment(line string) string {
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
		case c == '/' && !inSingle && !inDouble && i+1 < len(line) && line[i+1] == '/':
			return line[:i]
		}
	}
	return line
}

func isTestFilePath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	return strings.HasPrefix(p, "tests/") ||
		strings.Contains(p, "/tests/") ||
		strings.HasSuffix(p, "_test.rs") ||
		strings.HasSuffix(p, "_court.rs")
}

// isBoundedNegativeControlHarness exempts test-only `impl Trait for Bypass*` /
// `*NegativeControl*` hooks when actually exercised alongside an error/refusal witness.
func isBoundedNegativeControlHarness(path string, lines []string, defLineIdx int) bool {
	if !isTestFilePath(path) {
		return false
	}
	limit := defLineIdx - 30
	if limit < 0 {
		limit = 0
	}
	var structName string
	for i := defLineIdx - 1; i >= limit; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "//") {
			continue
		}
		if m := enclosingRustImplStructRe.FindStringSubmatch(line); m != nil {
			if negControlStructNameRe.MatchString(m[1]) {
				structName = m[1]
			}
			break
		}
		if strings.HasPrefix(line, "impl ") || strings.HasPrefix(line, "struct ") {
			break
		}
	}
	if structName == "" {
		return false
	}
	for i, line := range lines {
		if !strings.Contains(line, structName) || rustStructOrImplLineRe.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		start := i - 2
		if start < 0 {
			start = 0
		}
		end := i + 15
		if end >= len(lines) {
			end = len(lines) - 1
		}
		for j := start; j <= end; j++ {
			if negControlWitnessRe.MatchString(lines[j]) {
				return true
			}
		}
	}
	return false
}

func init() {
	llmcheat.Register(detector{})
}
