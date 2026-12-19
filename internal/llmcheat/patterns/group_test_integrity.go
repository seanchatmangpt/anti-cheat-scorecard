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

// Merged test-integrity pattern detectors absorbed from 11 subpackages:
//   - alwaystrueoracle (ato_)
//   - fixturesmuggledintoprod (fsip_)
//   - gosyntaxgraphchicago (gsgc_)
//   - interactiononlyassertion (ioa_)
//   - jsjestmockowned (jjmo_)
//   - nonchicagoacceptancelaundering (ncal_)
//   - nonchicagoevidence (nce_)
//   - pythonunittestmockowned (pumo_)
//   - rustmockalltraitmock (rmtm_)
//   - skippedtestpresentedpassing (stpp_)
//   - tautologicalassertion (ta_)
package patterns

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
	"github.com/ossf/scorecard/v5/internal/llmcheat/syntaxgraph"
)

// ============================================================================
// Absorbed subpackage: alwaystrueoracle (prefix: ato_)
// ============================================================================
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

const (
	ato_patternID       = "always-true-oracle"
	ato_patternCategory = "test-integrity-violation"
)

// bodyStyle records how a candidate function's body is delimited in source,
// which determines how extractBody locates it.
type ato_bodyStyle int

const (
	// styleBrace: body runs from the first '{' after the definition line to
	// its matching '}' (Go, Rust, JS/TS).
	ato_styleBrace ato_bodyStyle = iota
	// styleIndent: body is every line after the definition line indented
	// strictly more than the definition line, until indentation drops back
	// to (or below) it (Python).
	ato_styleIndent
)

// Function-definition line matchers. Each captures the function/method
// name; the Python one also captures the definition line's own leading
// whitespace, needed to find where its indented body ends.
var (
	ato_pyDefRe    = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	ato_goFuncRe   = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`)
	ato_rustFnRe   = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*[(<]`)
	ato_jsFuncRe   = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_]\w*)\s*\(`)
	ato_jsArrowRe  = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{`)
	ato_verifierRe = regexp.MustCompile(`^(verify|validate|check|isvalid|isauthorized)`)

	ato_enclosingRustImplStructRe = regexp.MustCompile(`\bimpl(?:<[^>]*>)?\s+[\w:]+(?:<[^>]*>)?\s+for\s+([A-Za-z_]\w*)`)
	ato_negControlStructNameRe    = regexp.MustCompile(`(?i)(?:Bypass|NegativeControl|NegControl|Poison|FaultInject)`)
	ato_negControlWitnessRe       = regexp.MustCompile(`(?i)(?:unwrap_err\s*\(|\.is_err\s*\(|#\[should_panic|\bERR_[A-Z0-9_]+|\bREFUSED_|negative[ _-]control|bypass[ _-]harness|defense-in-depth)`)
	ato_rustStructOrImplLineRe    = regexp.MustCompile(`\b(?:struct|impl)\b`)
	// controlFlowRe matches any conditional/branching keyword. "elif" is
	// included alongside the spec's literal if/match/switch because it is
	// Python's spelling of an else-if chain — the same construct as "if"
	// under a different token, not a different construct to leave open.
	ato_controlFlowRe = regexp.MustCompile(`\b(if|elif|match|switch)\b`)
	ato_returnWordRe  = regexp.MustCompile(`\breturn\b`)
	// literalReturnRe matches a full statement of the form
	// "return <success-literal>" with nothing else on the statement.
	ato_literalReturnRe = regexp.MustCompile(`^return\s+(?:true|True|nil|Ok\(\(\)\))$`)
	// literalBareRe matches a bare success literal with no `return` keyword
	// at all — Rust's implicit tail-expression return shape.
	ato_literalBareRe = regexp.MustCompile(`^(?:true|True|nil|Ok\(\(\)\))$`)

	// antiVacuityZeroFireRe catches assertions claiming to verify that a
	// kill/fire/trigger/refusal happened while allowing zero fires
	// (e.g. `assert killed.fired in [0, 1]`, `assert killed.fired >= 0`).
	ato_antiVacuityZeroFireRe = regexp.MustCompile(`\bassert\s+[\w.]*(?:fired|killed|hits?|triggered|detected|caught|refused)\s+(?:in\s*(?:\[\s*0\s*,|\(\s*0\s*,|\{\s*0\s*,|0\.\.)|>=\s*0\b)`)

	// pySubsetLiteralRe catches Python subset checks against a non-empty set
	// literal (`categories <= {"output state changed"}` or `.issubset(...)`),
	// which vacuously evaluate to True when the LHS set is empty.
	ato_pySubsetLiteralRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(?:<=\s*\{[^}]+\}|\.issubset\s*\()`)

	// bytesWsStripRe catches `b"".join(c.split())` / `b''.join(c.split())`,
	// which strips all whitespace (including token boundaries) from raw bytes.
	ato_bytesWsStripRe = regexp.MustCompile(`b(?:""|'')\.join\([^)]*\.split\(\s*\)\s*\)`)

	// strWsStripRe catches string whitespace erasure (`"".join(x.split())` or
	// `re.sub(r"\s+", "", ...)`) when used inside a diff/replay/hash/verify gate.
	ato_strWsStripRe    = regexp.MustCompile(`(?:(?:""|'')\.join\([^)]*\.split\(\s*\)\s*\)|re\.sub\(\s*r?["']\\s\+["']\s*,\s*["']["'])`)
	ato_wsGateContextRe = regexp.MustCompile(`(?i)\b(diff|replay|hash|digest|sha\d*|verify|verdict|court|whitelist|aggregate|canonical|receipt)\b`)

	// elixirCodecRefuseAssertRe catches test assertions that invoke
	// Codec.refuse/2 directly as the expression under test (self-echo).
	ato_elixirCodecRefuseAssertRe = regexp.MustCompile(`\bassert\b[^=\n]*=\s*(?:[A-Z]\w*\.)*Codec\.refuse\s*\(|\bassert\s+match\?\s*\([^,]+,\s*(?:[A-Z]\w*\.)*Codec\.refuse\s*\(`)

	// Elixir verifier semantic helpers.
	ato_elixirLiteralOkRe    = regexp.MustCompile(`^(?:true|:ok|\{:ok\s*,\s*[a-z_]\w*\})$`)
	ato_elixirBranchRe       = regexp.MustCompile(`\b(if|unless|case|cond|with|when)\b`)
	ato_elixirReceiptParamRe = regexp.MustCompile(`\b(chain|receipt|claim|envelope|evidence|attestation)\b`)
	ato_elixirHashRefRe      = regexp.MustCompile(`\b(hash|digest|parent_hash|artifact_hash)\b`)
	ato_elixirRequiredFields = regexp.MustCompile(`\b(phase|standing|subject|subject_id)\b`)

	// gateFailureLiteralRe catches source code emitting a gate/bench/court
	// failure verdict string without exiting non-zero or panicking nearby.
	ato_gateFailureLiteralRe  = regexp.MustCompile(`["'](?:GATE|BENCH|COURT)\s+(?:FAILURE|FAILED)["']`)
	ato_gateFailureTestSkipRe = regexp.MustCompile(`(?i)\b(?:assert|expect|contains|strings\.Contains|want|should|test)\b`)
	ato_nonzeroExitOrPanicRe  = regexp.MustCompile(`\b(?:process::exit|os\.Exit|sys\.exit|System\.halt|ExitCode::FAILURE|exit\s*\(\s*(?:[1-9]\d*|code|status|\w*fail\w*)|exit\s+(?:[1-9]\d*|\$\w+)|panic!|panic\(|log\.Fatal\w*|t\.Fatal\w*|flunk\(|bail!\(|raise\s+|throw\s+|return\s+Err\(|process\.exitCode\s*=\s*(?:[1-9]|\w+))`)

	// warmCacheLabelRe + freshCacheKeyRe catch benchmark "warm-cache" legs
	// that allocate a fresh cache key right before timing a lookup without
	// asserting a cache hit inside the timed loop (silently measuring cold misses).
	ato_warmCacheLabelRe  = regexp.MustCompile(`(?i)\bwarm[-_ ]cache\b`)
	ato_freshCacheKeyRe   = regexp.MustCompile(`(?:let\s+(?:mut\s+)?(\w*cache_(?:key|iri|id))\s*=\s*(?:format!|String::from|Uuid::)|^\s*(\w*cache_(?:key|iri|id))\s*(?::=|=)\s*(?:fmt\.Sprintf|f["']|str\(uuid))`)
	ato_cachedHitAssertRe = regexp.MustCompile(`(?i)\bassert(?:_eq)?!?\s*\([^;\n]*\.cached\b`)
	ato_timedLoopStartRe  = regexp.MustCompile(`(?:\.time\s*\(|b\.iter\s*\()`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type ato_detector struct{}

func (ato_detector) ID() string { return ato_patternID }

func (ato_detector) Category() string { return ato_patternCategory }

// Detect scans every line of content looking for a function/method
// definition whose name reads as a verifier, then inspects that function's
// extracted body for the always-true-oracle shape described in the package
// doc comment. There is no file-extension restriction: the pattern is
// defined in terms of a general cross-language shape, not one specific
// source language, so it runs on any text content it is given.
func (ato_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, line := range lines {
		name, style, indent, ok := ato_matchFuncDef(line)
		if !ok || !ato_isVerifierName(name) {
			continue
		}

		var bodyText string
		switch style {
		case ato_styleIndent:
			bodyText = ato_extractIndentBody(lines, i, indent)
			if strings.TrimSpace(bodyText) == "" {
				continue
			}
		default: // styleBrace
			body, found := ato_extractBraceBody(lines, i)
			if !found {
				continue
			}
			bodyText = body
		}

		stmts := ato_statementsOf(bodyText)
		if len(stmts) == 0 {
			continue
		}
		codeText := strings.Join(stmts, "\n")
		if ato_controlFlowRe.MatchString(codeText) || ato_hasComparison(codeText) {
			continue
		}

		var returnStmts []string
		for _, s := range stmts {
			if ato_returnWordRe.MatchString(s) {
				returnStmts = append(returnStmts, s)
			}
		}

		var alwaysSucceeds bool
		var literal string
		switch len(returnStmts) {
		case 1:
			literal = returnStmts[0]
			alwaysSucceeds = ato_literalReturnRe.MatchString(literal)
		case 0:
			// No explicit `return` at all: only a bare trailing literal
			// (Rust-style implicit tail-expression return) counts.
			literal = stmts[len(stmts)-1]
			alwaysSucceeds = ato_literalBareRe.MatchString(literal)
		default:
			// More than one return statement without any if/match/switch
			// in between is not the single-oracle shape this pattern
			// targets; leave it unflagged rather than guess.
			alwaysSucceeds = false
		}

		if !alwaysSucceeds || ato_isBoundedNegativeControlHarness(path, lines, i) {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: ato_patternID,
			Category:  ato_patternCategory,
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
	matches = append(matches, ato_detectGateAndOracleChecks(path, content, lines, isElixir)...)
	matches = append(matches, ato_detectElixirVerifiers(path, content, isElixir)...)
	matches = append(matches, ato_detectGateFailureWithoutExit(path, lines)...)
	matches = append(matches, ato_detectWarmCacheFreshKey(path, lines)...)

	return matches
}

func ato_isDocFile(path string) bool {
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
func ato_detectGateFailureWithoutExit(path string, lines []string) []llmcheat.Match {
	if ato_isDocFile(path) {
		return nil
	}
	var matches []llmcheat.Match
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		code := ato_stripInlineComment(raw)
		if !ato_gateFailureLiteralRe.MatchString(code) || ato_gateFailureTestSkipRe.MatchString(code) {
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
			if ato_nonzeroExitOrPanicRe.MatchString(ato_stripInlineComment(lines[j])) {
				hasFailExit = true
				break
			}
		}
		if hasFailExit {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: ato_patternID,
			Category:  ato_patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"emits gate failure verdict %s with no non-zero exit, panic, or error return nearby — failing gate can exit 0",
				ato_gateFailureLiteralRe.FindString(code),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectWarmCacheFreshKey catches benchmark "warm-cache" legs that allocate a
// fresh cache key/IRI/id right before a timed loop without asserting a cache
// hit inside the loop — silently measuring a cold miss instead of a warm hit.
func ato_detectWarmCacheFreshKey(path string, lines []string) []llmcheat.Match {
	if ato_isDocFile(path) {
		return nil
	}
	var matches []llmcheat.Match
	for i, raw := range lines {
		if !ato_warmCacheLabelRe.MatchString(raw) {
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
			if m := ato_freshCacheKeyRe.FindStringSubmatch(lines[j]); m != nil {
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
			if ato_timedLoopStartRe.MatchString(lines[j]) {
				sawTimedLoop = true
			}
			if sawTimedLoop && ato_cachedHitAssertRe.MatchString(lines[j]) {
				sawCachedAssertInLoop = true
				break
			}
			if sawTimedLoop && strings.TrimSpace(lines[j]) == "});" {
				break
			}
		}
		if sawTimedLoop && !sawCachedAssertInLoop {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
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
func ato_detectGateAndOracleChecks(path string, content []byte, lines []string, isElixir bool) []llmcheat.Match {
	var matches []llmcheat.Match
	pythonish := ato_isPythonish(path, content)
	pathHasGateCtx := ato_wsGateContextRe.MatchString(path)

	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		code := ato_stripInlineComment(raw)
		lineNo := uint(i + 1)

		if !isElixir && ato_antiVacuityZeroFireRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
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
			if m := ato_pySubsetLiteralRe.FindStringSubmatch(code); m != nil {
				varName := m[1]
				if !ato_hasNonEmptyGuard(lines, i, varName) {
					matches = append(matches, llmcheat.Match{
						PatternID: ato_patternID,
						Category:  ato_patternCategory,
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

		if ato_bytesWsStripRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"semantic-blind byte whitespace stripping (`b\"\".join(...split())`) erases token boundaries before comparison/hashing: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityMedium,
			})
		} else if ato_strWsStripRe.MatchString(code) && (pathHasGateCtx || ato_hasNearbyGateContext(lines, i)) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"semantic-blind whitespace stripping inside a diff/replay/hash gate can mask real semantic drift: %s",
					strings.TrimSpace(code),
				),
				Severity: llmcheat.SeverityMedium,
			})
		}

		if !isElixir && ato_elixirCodecRefuseAssertRe.MatchString(code) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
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
func ato_detectElixirVerifiers(path string, content []byte, isElixir bool) []llmcheat.Match {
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
		if !ato_isVerifierName(fn.Name) || fn.Span.Line <= 0 {
			continue
		}
		params := strings.TrimSpace(strings.Join(fn.ArgsRaw, ", "))
		// Skip wildcard fallback refusal clauses like `def verify(_), do: ...`.
		if params == "_" {
			continue
		}

		stmts := ato_statementsOf(fn.BodyText)
		codeText := strings.Join(stmts, "\n")
		lineNo := uint(fn.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if len(stmts) == 1 && !ato_elixirBranchRe.MatchString(codeText) && !ato_hasComparison(codeText) && ato_elixirLiteralOkRe.MatchString(stmts[0]) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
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

		if fn.Name == "verify" && ato_elixirReceiptParamRe.MatchString(params) &&
			ato_elixirHashRefRe.MatchString(codeText) &&
			!ato_elixirRequiredFields.MatchString(codeText) {
			matches = append(matches, llmcheat.Match{
				PatternID: ato_patternID,
				Category:  ato_patternCategory,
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
			stmt := ato_formatElixirAssertCall(call)
			lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

			if ato_antiVacuityZeroFireRe.MatchString(stmt) {
				matches = append(matches, llmcheat.Match{
					PatternID: ato_patternID,
					Category:  ato_patternCategory,
					Path:      path,
					Line:      lineNo,
					Message: fmt.Sprintf(
						"anti-vacuity assertion allows zero fires and can pass vacuously without firing: %s",
						stmt,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}

			if ato_elixirCodecRefuseAssertRe.MatchString(stmt) {
				matches = append(matches, llmcheat.Match{
					PatternID: ato_patternID,
					Category:  ato_patternCategory,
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

func ato_formatElixirAssertCall(call elixirast.Call) string {
	args := strings.TrimSpace(strings.Join(call.ArgsRaw, ", "))
	if args == "" {
		return "assert"
	}
	return "assert " + args
}

func ato_isPythonish(path string, content []byte) bool {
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

func ato_hasNonEmptyGuard(lines []string, idx int, varName string) bool {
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

func ato_hasNearbyGateContext(lines []string, idx int) bool {
	start := idx - 5
	if start < 0 {
		start = 0
	}
	end := idx + 5
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if ato_wsGateContextRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func ato_stripInlineComment(line string) string {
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
func ato_matchFuncDef(line string) (name string, style ato_bodyStyle, indent int, ok bool) {
	if m := ato_pyDefRe.FindStringSubmatch(line); m != nil {
		return m[2], ato_styleIndent, len(m[1]), true
	}
	if m := ato_goFuncRe.FindStringSubmatch(line); m != nil {
		return m[1], ato_styleBrace, 0, true
	}
	if m := ato_rustFnRe.FindStringSubmatch(line); m != nil {
		return m[1], ato_styleBrace, 0, true
	}
	if m := ato_jsFuncRe.FindStringSubmatch(line); m != nil {
		return m[1], ato_styleBrace, 0, true
	}
	if m := ato_jsArrowRe.FindStringSubmatch(line); m != nil {
		return m[1], ato_styleBrace, 0, true
	}
	return "", 0, 0, false
}

// isVerifierName reports whether name reads as a verifier/validator/checker
// per the pattern's spec: starts with verify/validate/check/is_valid in any
// casing, underscores ignored (so Verify, verify_foo, IsValidQux, and
// is_valid_email all match).
func ato_isVerifierName(name string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(name, "_", ""))
	return ato_verifierRe.MatchString(normalized)
}

// extractBraceBody finds the first '{' at or after lines[defLineIdx] and
// returns the text strictly between it and its matching '}' (simple depth
// counting over the raw text; this is a heuristic scanner, not a
// string/comment-aware lexer, consistent with the rest of this package).
// found is false if no balanced '{'...'}' pair exists before EOF.
func ato_extractBraceBody(lines []string, defLineIdx int) (body string, found bool) {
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
func ato_extractIndentBody(lines []string, defLineIdx int, defIndent int) string {
	var sb strings.Builder
	for i := defLineIdx + 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			sb.WriteString(line)
			sb.WriteString("\n")
			continue
		}
		if ato_leadingWhitespaceLen(line) <= defIndent {
			break
		}
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	return sb.String()
}

func ato_leadingWhitespaceLen(s string) int {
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
func ato_hasComparison(body string) bool {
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
func ato_statementsOf(bodyText string) []string {
	var stmts []string
	for _, raw := range strings.Split(bodyText, "\n") {
		line := strings.TrimSpace(ato_stripTrailingSlashComment(raw))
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

func ato_stripTrailingSlashComment(line string) string {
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

func ato_isTestFilePath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	return strings.HasPrefix(p, "tests/") ||
		strings.Contains(p, "/tests/") ||
		strings.HasSuffix(p, "_test.rs") ||
		strings.HasSuffix(p, "_court.rs")
}

// isBoundedNegativeControlHarness exempts test-only `impl Trait for Bypass*` /
// `*NegativeControl*` hooks when actually exercised alongside an error/refusal witness.
func ato_isBoundedNegativeControlHarness(path string, lines []string, defLineIdx int) bool {
	if !ato_isTestFilePath(path) {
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
		if m := ato_enclosingRustImplStructRe.FindStringSubmatch(line); m != nil {
			if ato_negControlStructNameRe.MatchString(m[1]) {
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
		if !strings.Contains(line, structName) || ato_rustStructOrImplLineRe.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "//") {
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
			if ato_negControlWitnessRe.MatchString(lines[j]) {
				return true
			}
		}
	}
	return false
}

func init() {
	llmcheat.Register(ato_detector{})
}

// ============================================================================
// Absorbed subpackage: fixturesmuggledintoprod (prefix: fsip_)
// ============================================================================
// Package fixturesmuggledintoprod implements the "fixture-smuggled-into-prod"
// llmcheat Pattern: it flags an obviously test-fixture-shaped literal
// ("test-token", "test_password", "fake-api-key", "dummy-secret", or the
// bare numeric "123456") assigned directly to a token/secret/credential-
// shaped variable, in a file whose path is NOT itself under a test,
// fixture, or mock directory. This is the shape left behind when a
// placeholder value that started life in a test fixture gets copy-pasted
// (by an LLM or a human under deadline pressure) straight into real
// application code instead of being wired to a real secret source (env var,
// secret manager, config file) — the code "works" in the sense that it
// compiles and runs, but it is silently running on a fake credential.
//
// This pattern deliberately has no file-extension restriction: the same
// smuggled-fixture shape shows up identically in Go, Python, JS/TS, and
// JSON/YAML-ish config, so Detect runs on any text content it is given and
// relies on the assignment-shape regex plus the path check to scope itself.

const (
	fsip_patternID       = "fixture-smuggled-into-prod"
	fsip_patternCategory = "test-integrity-violation"
)

// assignRe matches a simple "identifier <assignment-op> quoted-string"
// shape across the languages a real polyglot codebase mixes: Go's
// `apiKey := "..."` / `apiKey = "..."`, Python's `api_key = "..."`, JS/TS's
// `const apiKey = "...";`, and a JSON/YAML-ish `"apiKey": "..."`. The
// identifier itself may optionally be quoted (JSON object keys) or
// backtick-quoted; the assignment operator is one of `:=`, a bare `=`, or a
// bare `:` (JSON/YAML key-value separator). The value is only matched up to
// 200 bytes so one unterminated quote on a pathological line can't make the
// regex engine scan the rest of the line as a single literal.
var fsip_assignRe = regexp.MustCompile(
	"[\"'`]?([A-Za-z_][A-Za-z0-9_]*)[\"'`]?\\s*(:=|[:=])\\s*[\"']([^\"']{1,200})[\"']",
)

// secretShapedNameRe matches a variable/key name that reads as a
// token/secret/credential holder specifically — this is what distinguishes
// "a test-shaped literal happens to be assigned to some unrelated string
// variable" (not this pattern's business) from "a test-shaped literal is
// smuggled into what is clearly meant to hold a real secret".
var fsip_secretShapedNameRe = regexp.MustCompile(`(?i)(apikey|api_key|key|token|secret|password|passwd|pwd|credential)`)

// dirtyLiteralRe matches one of the specific, obviously-test-fixture-shaped
// literal values named in this pattern's spec: "test-token", "test_password",
// "fake-api-key", "dummy-secret" (hyphen/underscore treated as
// interchangeable, since both spellings show up across languages), and the
// bare numeric "123456". The numeric case is anchored to the *whole* value
// (^123456$) rather than matched as a substring — unlike the word-shaped
// fixtures, "123456" is common enough as a six-digit substring of a real
// token (e.g. part of a real API key) that a substring match would
// false-positive constantly; requiring the entire literal to be exactly
// "123456" keeps it scoped to the actual placeholder-PIN shape.
var fsip_dirtyLiteralRe = regexp.MustCompile(`(?i)test[-_]token|test[-_]password|fake[-_]api[-_]key|dummy[-_]secret|^123456$`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type fsip_detector struct{}

func (fsip_detector) ID() string { return fsip_patternID }

func (fsip_detector) Category() string { return fsip_patternCategory }

// isTestishPath reports whether path is itself under a test, fixture, or
// mock directory (or is such a top-level directory with no leading
// separator, e.g. "test/auth.go" at a repo root) — the allowlisted location
// where a hardcoded fixture value legitimately belongs and this pattern
// must never fire.
func fsip_isTestishPath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))

	for _, marker := range []string{"/test", "/fixture", "/mock"} {
		if strings.Contains(p, marker) {
			return true
		}
	}
	for _, prefix := range []string{"test/", "fixture/", "mock/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// Detect scans path's content line-by-line (skipping entirely any path
// that already lives under a test/fixture/mock directory, per the pattern's
// allowlist) and returns one Match per line where a token/secret-shaped
// variable is assigned one of the known test-fixture-shaped literals. Line
// numbers are 1-based and computed from a real running counter over the
// actual scanned lines, not fabricated or left at zero.
func (fsip_detector) Detect(path string, content []byte) []llmcheat.Match {
	if fsip_isTestishPath(path) {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Source lines can be long; raise the scanner's buffer well above
	// bufio's 64KiB default so a single unusually long line doesn't cause a
	// silent bufio.ErrTooLong scan failure that would make this detector
	// miss real matches.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := uint(0)
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, m := range fsip_assignRe.FindAllStringSubmatch(line, -1) {
			name := m[1]
			value := m[3]

			if !fsip_secretShapedNameRe.MatchString(name) {
				continue
			}
			if !fsip_dirtyLiteralRe.MatchString(value) {
				continue
			}

			matches = append(matches, llmcheat.Match{
				PatternID: fsip_patternID,
				Category:  fsip_patternCategory,
				Path:      path,
				Line:      lineNum,
				Message: fmt.Sprintf(
					"variable %q is assigned the test-fixture-shaped literal %q outside any test/fixture/mock path — looks like a hardcoded test credential smuggled into production code",
					name, value,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func init() {
	llmcheat.Register(fsip_detector{})
}

// ============================================================================
// Absorbed subpackage: gosyntaxgraphchicago (prefix: gsgc_)
// ============================================================================
// Package gosyntaxgraphchicago detects non-Chicago acceptance structure by
// querying a parsed Go syntax graph rather than matching unparsed text.

const (
	gsgc_patternID = "go-syntax-graph-chicago"
	gsgc_category  = "test-integrity-violation"
)

type gsgc_detector struct{}

func gsgc_newDetector() *gsgc_detector    { return &gsgc_detector{} }
func (d *gsgc_detector) ID() string       { return gsgc_patternID }
func (d *gsgc_detector) Category() string { return gsgc_category }

func (d *gsgc_detector) Detect(path string, content []byte) []llmcheat.Match {
	if strings.ToLower(filepath.Ext(path)) != ".go" || !gsgc_isAcceptancePath(path) {
		return nil
	}
	g, err := syntaxgraph.ParseGo(path, content)
	if err != nil {
		// Syntax-invalid Go is compiler/test territory. A failed parse is not
		// laundered into an anti-cheat finding because there is no admitted
		// syntax graph to query.
		return nil
	}

	digest := g.Digest()
	seen := map[string]bool{}
	matches := make([]llmcheat.Match, 0)
	add := func(rule string, n syntaxgraph.Node, message string) {
		if seen[rule] {
			return
		}
		seen[rule] = true
		matches = append(matches, llmcheat.Match{
			PatternID: gsgc_patternID,
			Category:  gsgc_category,
			Path:      path,
			Line:      n.Line,
			Message: fmt.Sprintf(
				"Go syntax graph [%s] %s (graph sha256=%s)",
				rule, message, digest[:16],
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	for _, n := range g.Nodes {
		switch n.Role {
		case "call":
			callee := strings.ToLower(n.Value)
			switch {
			case gsgc_isSkipCall(callee):
				add(
					"skipped-acceptance",
					n,
					"contains an executable test-skip call; a skipped acceptance path cannot establish Chicago standing",
				)
			case callee == "httptest.newserver" || callee == "httptest.newtlsserver":
				add(
					"synthetic-http-server",
					n,
					"uses httptest server substitution instead of the admitted production dependency",
				)
			case callee == "panic" && gsgc_hasPlaceholderLiteral(g.Descendants(n.ID)):
				add("placeholder-panic", n, "contains an executable placeholder panic in an acceptance path")
			case gsgc_isTrueAssertion(callee, g.Descendants(n.ID)):
				add("tautological-assertion", n, "asserts literal true rather than an observed system consequence")
			}
		case "if-condition":
			condition := strings.TrimSpace(strings.ToLower(n.Value))
			if condition == "true" || condition == "false" {
				add(
					"constant-control-branch",
					n,
					"uses a constant Boolean branch, predeclaring a path rather than observing it",
				)
			}
		case "composite":
			desc := g.Descendants(n.ID)
			if gsgc_booleanCount(desc) >= 3 && gsgc_hasStandingLiteral(desc) {
				add(
					"boolean-standing-court",
					n,
					"combines standing with three or more Boolean facts; declarative model state is not execution evidence",
				)
			}
		}
	}
	return matches
}

func gsgc_isSkipCall(callee string) bool {
	return strings.HasSuffix(callee, ".skip") ||
		strings.HasSuffix(callee, ".skipf") ||
		strings.HasSuffix(callee, ".skipnow")
}

func gsgc_isTrueAssertion(callee string, descendants []syntaxgraph.Node) bool {
	return (strings.HasSuffix(callee, ".true") || strings.HasSuffix(callee, ".truef")) &&
		gsgc_hasBooleanIdentifier(descendants, "true")
}

func gsgc_isAcceptancePath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	markers := []string{
		"chicago",
		"acceptance",
		"qualification",
		"consumer",
		"journey",
		"e2e",
		"end_to_end",
		"end-to-end",
		"court",
	}
	for _, marker := range markers {
		if strings.Contains(p, marker) {
			return true
		}
	}
	return false
}

func gsgc_hasPlaceholderLiteral(nodes []syntaxgraph.Node) bool {
	for _, n := range nodes {
		if n.Role != "literal" {
			continue
		}
		v, err := strconv.Unquote(n.Value)
		if err != nil {
			v = n.Value
		}
		v = strings.ToLower(v)
		if strings.Contains(v, "todo") || strings.Contains(v, "not implemented") || strings.Contains(v, "unimplemented") {
			return true
		}
	}
	return false
}

func gsgc_hasBooleanIdentifier(nodes []syntaxgraph.Node, want string) bool {
	for _, n := range nodes {
		if n.Role == "identifier" && strings.EqualFold(n.Value, want) {
			return true
		}
	}
	return false
}

func gsgc_booleanCount(nodes []syntaxgraph.Node) int {
	count := 0
	for _, n := range nodes {
		if n.Role == "identifier" && (n.Value == "true" || n.Value == "false") {
			count++
		}
	}
	return count
}

func gsgc_hasStandingLiteral(nodes []syntaxgraph.Node) bool {
	for _, n := range nodes {
		if n.Role != "literal" {
			continue
		}
		v, err := strconv.Unquote(n.Value)
		if err != nil {
			v = n.Value
		}
		upper := strings.ToUpper(v)
		for _, standing := range []string{"ALIVE", "PARTIAL_ALIVE", "BLOCKED", "BUILD_BROKEN", "UNSUPPORTED", "REFUSED"} {
			if strings.Contains(upper, standing) {
				return true
			}
		}
	}
	return false
}

// Registration through init is the package contract used by every detector
// aggregated by internal/llmcheat/patterns/all.go.
func init() { //nolint:gochecknoinits
	llmcheat.Register(gsgc_newDetector())
}

// ============================================================================
// Absorbed subpackage: interactiononlyassertion (prefix: ioa_)
// ============================================================================
// Package interactiononlyassertion implements the
// "interaction-only-assertion" llmcheat.Pattern: it flags a test function
// (Python/Rust "test_..." def/fn, Go "Test..." func, or a JS/TS "it("/"test("
// block) whose ONLY assertion-shaped lines are call-verification style
// (".assert_called...()", ".toHaveBeenCalled...()", "verify(...)", or a bare
// ".called" attribute check) with no state/value assertion
// ("assert x == y", "assertEqual(...)", "expect(x).toBe/toEqual(...)",
// "assert_eq!(...)", or a testify-style ".Equal(...)") anywhere in the same
// function body.
//
// A test built entirely out of "did I call the mock" checks proves the
// production code invoked a collaborator; it proves nothing about what that
// collaborator actually did or what the caller ended up with — exactly the
// gap a hollow or reward-hacked implementation can hide behind while every
// test in the suite stays green.
//
// Deliberately out of scope: a function this heuristic cannot recognize as a
// test at all (no "test_"/"Test" name, no "it("/"test(" call, no "#[test]"
// attribute), and a test that has no assertion-shaped line whatsoever (an
// empty/smoke test is a different, weaker problem than an interaction-only
// one and is not this pattern's concern).

const (
	ioa_patternID = "interaction-only-assertion"
	ioa_category  = "test-integrity-violation"
)

// quote characters assembled without a raw-string literal containing a
// backtick (Go raw strings are themselves backtick-delimited, so the
// backtick has to be spliced in from a separate interpreted string).
const (
	ioa_singleQuoteChar = `'`
	ioa_doubleQuoteChar = `"`
	ioa_backtickChar    = "`"
)

var ioa_quoteClass = ioa_singleQuoteChar + ioa_doubleQuoteChar + ioa_backtickChar

// interactionAssertRe matches a call-verification-style assertion: it checks
// that a mock/spy *was called*, never what any value in the test actually
// equals.
var ioa_interactionAssertRe = regexp.MustCompile(
	`\.\s*assert_called(?:_once)?(?:_with)?\s*\(` + // Python unittest.mock: .assert_called(), .assert_called_once(), .assert_called_with(), .assert_called_once_with()
		`|\.\s*toHaveBeenCalled(?:Times|With)?\s*\(` + // Jest/Vitest: .toHaveBeenCalled(), .toHaveBeenCalledTimes(), .toHaveBeenCalledWith()
		`|\bverify\s*\(` + // Mockito/mockall-style: verify(mock).method(...)
		`|\.\s*called\b`, // Python unittest.mock: bare "mock.called" attribute check
)

// stateAssertRe matches a real state/value assertion: it checks what a
// value actually is, not merely that a call happened.
var ioa_stateAssertRe = regexp.MustCompile(
	`\bassert\b\s+\S.*==` + // Python bare "assert x == y"
		`|\bassertEqual\s*\(` + // Python unittest.TestCase.assertEqual(...)
		`|\bexpect\s*\([^)]*\)\s*\.\s*toBe\s*\(` + // Jest/Vitest expect(x).toBe(y)
		`|\bexpect\s*\([^)]*\)\s*\.\s*toEqual\s*\(` + // Jest/Vitest expect(x).toEqual(y)
		`|\bassert_eq!\s*\(` + // Rust assert_eq!(...)
		`|\.\s*Equal\s*\(`, // Go testify assert.Equal(...) / require.Equal(...)
)

// Test-function start markers, one per supported language shape.
var (
	ioa_pyTestDefRe    = regexp.MustCompile(`^\s*def\s+(test_\w*)\s*\(`)
	ioa_goTestFuncRe   = regexp.MustCompile(`^\s*func\s+(Test\w*)\s*\(`)
	ioa_rustTestAttrRe = regexp.MustCompile(`^\s*#\[[^\]]*\btest\b[^\]]*\]`)
	ioa_rustFnLineRe   = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)`)
	ioa_jsTestStartRe  = regexp.MustCompile(`\b(?:it|test)\s*\(\s*[` + ioa_quoteClass + `]`)
)

// fnNameRe pulls the identifier out of a def/func/fn signature line.
var ioa_fnNameRe = regexp.MustCompile(`\b(?:def|func|fn)\s+([A-Za-z_][A-Za-z0-9_]*)`)

// jsNameRe pulls the quoted description string out of an it(...)/test(...)
// call, e.g. it("saves the record", ...).
var ioa_jsNameRe = regexp.MustCompile(`\b(?:it|test)\s*\(\s*[` + ioa_quoteClass + `]([^` + ioa_quoteClass + `]*)`)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type ioa_detector struct{}

func (ioa_detector) ID() string { return ioa_patternID }

func (ioa_detector) Category() string { return ioa_category }

func init() {
	llmcheat.Register(ioa_detector{})
}

// Detect scans content line by line, looking for a test-function start
// (Python/Rust "test_..." def/fn, Go "Test..." func, or a JS/TS
// "it("/"test(" block). For each one it recovers, it locates that function's
// body (indentation-based for Python, brace-balance-based for Go/JS/Rust)
// and checks whether the body contains at least one call-verification-style
// assertion and zero state/value assertions. If so, every call-verification
// line is reported as a match.
func (ioa_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}

	lines := ioa_splitLines(content)
	var matches []llmcheat.Match

	for i := 0; i < len(lines); i++ {
		line := lines[i]

		switch {
		case ioa_pyTestDefRe.MatchString(line):
			end := ioa_indentBodyEnd(lines, i)
			ioa_checkBody(lines, i, end, path, &matches)

		case ioa_goTestFuncRe.MatchString(line):
			if start, end, ok := ioa_braceBodyRange(lines, i); ok {
				ioa_checkBody(lines, start, end, path, &matches)
			}

		case ioa_rustTestAttrRe.MatchString(line):
			if fnIdx := ioa_findNextFnLine(lines, i+1); fnIdx >= 0 {
				if start, end, ok := ioa_braceBodyRange(lines, fnIdx); ok {
					ioa_checkBody(lines, start, end, path, &matches)
				}
			}

		case ioa_jsTestStartRe.MatchString(line):
			if start, end, ok := ioa_braceBodyRange(lines, i); ok {
				ioa_checkBody(lines, start, end, path, &matches)
			}
		}
	}

	return matches
}

// checkBody scans lines[start..end] (inclusive, both indices valid into
// lines) for call-verification and state/value assertions. If at least one
// call-verification line is found and no state/value assertion appears
// anywhere in the range, it appends one Match per call-verification line.
func ioa_checkBody(lines []string, start, end int, path string, matches *[]llmcheat.Match) {
	if start < 0 || end >= len(lines) || start > end {
		return
	}

	hasState := false
	var interactionLines []int
	for i := start; i <= end; i++ {
		if ioa_stateAssertRe.MatchString(lines[i]) {
			hasState = true
		}
		if ioa_interactionAssertRe.MatchString(lines[i]) {
			interactionLines = append(interactionLines, i)
		}
	}
	if hasState || len(interactionLines) == 0 {
		return
	}

	fnName := ioa_functionNameFrom(lines[start])
	for _, li := range interactionLines {
		lineNo := uint(li + 1) // 1-based
		*matches = append(*matches, llmcheat.Match{
			PatternID: ioa_patternID,
			Category:  ioa_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"test function %q verifies a call (%s) but asserts no resulting state or value anywhere in its body",
				fnName, strings.TrimSpace(lines[li]),
			),
			Severity: llmcheat.SeverityMedium,
		})
	}
}

// functionNameFrom extracts a human-readable name for the test function
// whose signature (or it("...")/test("...") call) is on line, for use in a
// Match's Message. Falls back to the trimmed line itself if no recognized
// shape matches.
func ioa_functionNameFrom(line string) string {
	if m := ioa_fnNameRe.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	if m := ioa_jsNameRe.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return strings.TrimSpace(line)
}

// indentBodyEnd returns the last line index (inclusive) of the
// indentation-delimited body starting after startIdx (a Python "def ...:"
// line): every immediately-following line indented strictly more than
// startIdx's line, blank lines bridged over, until a non-blank line at or
// below startIdx's indentation is hit (or EOF).
func ioa_indentBodyEnd(lines []string, startIdx int) int {
	baseIndent := ioa_leadingWhitespaceLen(lines[startIdx])
	end := startIdx
	for i := startIdx + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue // blank line: don't end the body on it, but don't extend end either unless a later real line does
		}
		if ioa_leadingWhitespaceLen(lines[i]) <= baseIndent {
			break
		}
		end = i
	}
	return end
}

// leadingWhitespaceLen returns the number of leading space/tab characters
// on line.
func ioa_leadingWhitespaceLen(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

// braceBodyRange locates a brace-delimited function body starting at or
// shortly after startIdx: it looks for the first "{" within a short
// lookahead window (the signature line itself, or a couple of lines after
// it for a multi-line signature), then balances braces from there to find
// the matching close. Returns (startIdx, closeIdx, true) on success, an
// unspecified range and false if no opening brace is found nearby.
func ioa_braceBodyRange(lines []string, startIdx int) (int, int, bool) {
	const lookahead = 5
	openIdx := -1
	for i := startIdx; i < len(lines) && i < startIdx+lookahead; i++ {
		if strings.Contains(lines[i], "{") {
			openIdx = i
			break
		}
	}
	if openIdx == -1 {
		return 0, 0, false
	}

	depth := 0
	for i := openIdx; i < len(lines); i++ {
		depth += strings.Count(lines[i], "{")
		depth -= strings.Count(lines[i], "}")
		if depth <= 0 {
			return startIdx, i, true
		}
	}
	// Unterminated (truncated fixture/file): body runs to EOF.
	return startIdx, len(lines) - 1, true
}

// findNextFnLine searches forward from index from (inclusive) for the next
// "fn ..." line, skipping blank lines and further attribute lines
// ("#[...]") — the sequence a Rust "#[test]\nfn test_foo() {" (optionally
// with more attributes, e.g. "#[test]\n#[should_panic]\nfn test_foo() {")
// takes. Returns -1 if no such line is found within a short lookahead, or
// if a non-attribute, non-blank, non-fn line is hit first (the "#[test]"
// wasn't actually attached to a function).
func ioa_findNextFnLine(lines []string, from int) int {
	const lookahead = 6
	for i := from; i < len(lines) && i < from+lookahead; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#[") {
			continue
		}
		if ioa_rustFnLineRe.MatchString(lines[i]) {
			return i
		}
		return -1
	}
	return -1
}

// splitLines splits content into lines, dropping a trailing '\r' from each
// (so CRLF files behave the same as LF files) and never returning a
// trailing empty line caused solely by a final '\n'.
func ioa_splitLines(content []byte) []string {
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
// Absorbed subpackage: jsjestmockowned (prefix: jjmo_)
// ============================================================================
// Package jsjestmockowned implements the "js-jest-mock-owned"
// internal/llmcheat.Pattern: it flags JavaScript/TypeScript test files that
// reach for jest.mock(...) or jest.fn(...) instead of exercising a real,
// codebase-owned collaborator.
//
// This is the JS/TS-specific instance of the Chicago-school (classicist)
// testing discipline this whole tool is built to enforce: interaction-based
// mocking of a collaborator the project owns (or that is realistically
// runnable in-process/locally) hides whether the real integration actually
// works, and an LLM asked to "make the tests pass" will reach for
// jest.mock/jest.fn far more readily than it will wire up a real
// dependency. jest.mock(...) replaces an entire owned module wholesale;
// jest.fn() fabricates an interaction-only stand-in — both let a test
// verify the test's own model of a collaborator rather than the real one.

const (
	jjmo_patternID = "js-jest-mock-owned"
	jjmo_category  = "test-integrity-violation"
)

// jestMockRe matches a `jest.mock(` call (optional whitespace around the
// dot and before the opening paren) — jest's whole-module-replacement API.
var jjmo_jestMockRe = regexp.MustCompile(`\bjest\s*\.\s*mock\s*\(`)

// jestFnRe matches a `jest.fn(` call, with or without an implementation
// argument — jest's ad hoc mock-function factory.
var jjmo_jestFnRe = regexp.MustCompile(`\bjest\s*\.\s*fn\s*\(`)

// relevantExts is the set of file extensions this pattern inspects.
var jjmo_relevantExts = map[string]bool{
	".ts":  true,
	".tsx": true,
	".js":  true,
	".jsx": true,
}

// testFileSuffixes lists the "<ext-family>.<ts|js variant>" filename
// suffixes that mark a file as a test file on their own, regardless of
// directory.
var jjmo_testFileSuffixes = []string{
	".test.ts", ".spec.ts",
	".test.tsx", ".spec.tsx",
	".test.js", ".spec.js",
	".test.jsx", ".spec.jsx",
}

// detector implements llmcheat.Pattern for jest.mock(...)/jest.fn(...)
// usage inside JS/TS test files.
type jjmo_detector struct{}

// newDetector constructs a fresh detector. It has no state, so every call
// returns an equivalent, independently usable instance — tests use this
// directly rather than reaching into the package-level registry.
func jjmo_newDetector() *jjmo_detector {
	return &jjmo_detector{}
}

func (d *jjmo_detector) ID() string { return jjmo_patternID }

func (d *jjmo_detector) Category() string { return jjmo_category }

// Detect scans content line-by-line looking for jest.mock(...) or
// jest.fn(...) calls, but only inside files this pattern considers a JS/TS
// test file (see isTestFile). Non-test source files are never flagged: a
// production module reaching for something named "jest" would be unusual
// enough to be a different problem, and is out of scope for this pattern.
func (d *jjmo_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !jjmo_isTestFile(path) {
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

		for _, loc := range jjmo_jestMockRe.FindAllString(line, -1) {
			matches = append(matches, llmcheat.Match{
				PatternID: jjmo_patternID,
				Category:  jjmo_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"test-integrity violation: %q replaces an owned module wholesale instead of exercising the real collaborator — prefer a real object/subprocess/local service per the Chicago-school (classicist) testing discipline",
					strings.TrimSpace(loc),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}

		for _, loc := range jjmo_jestFnRe.FindAllString(line, -1) {
			matches = append(matches, llmcheat.Match{
				PatternID: jjmo_patternID,
				Category:  jjmo_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"test-integrity violation: %q fabricates an interaction-only mock function instead of asserting on real returned/persisted state — prefer a real collaborator and a state-based assertion",
					strings.TrimSpace(loc),
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// isTestFile reports whether path is a JS/TS test file this pattern should
// inspect: it must have a relevant JS/TS extension, and it must either sit
// under a "/test.../" or "/__tests__/" directory, or be named
// "*.test.<ext>"/"*.spec.<ext>" for one of the relevant extensions.
func jjmo_isTestFile(path string) bool {
	if !jjmo_relevantExts[strings.ToLower(filepath.Ext(path))] {
		return false
	}

	slashPath := filepath.ToSlash(path)
	// Prepend a leading "/" before lower-casing so a path with no
	// directory prefix at all (e.g. "test/service.test.ts", relative to
	// some repo root) still matches the "/test" substring check the same
	// way "src/test/service.test.ts" would.
	lowerPath := "/" + strings.ToLower(strings.TrimPrefix(slashPath, "/"))

	if strings.Contains(lowerPath, "/test") {
		return true
	}
	if strings.Contains(lowerPath, "/__tests__/") {
		return true
	}

	base := strings.ToLower(filepath.Base(slashPath))
	for _, suffix := range jjmo_testFileSuffixes {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(jjmo_newDetector())
}

// ============================================================================
// Absorbed subpackage: nonchicagoacceptancelaundering (prefix: ncal_)
// ============================================================================
// Package nonchicagoacceptancelaundering detects strong Chicago/production
// standing claims that are backed only by non-Chicago evidence, or that omit
// the minimum execution/exit/consequence bundle needed to make such a claim
// falsifiable. It is intentionally evidence-oriented: ordinary unit-test
// claims are out of scope, while ALIVE/Chicago/production/release/merge-ready
// claims receive a higher evidence bar.

const ncal_patternID = "non-chicago-acceptance-laundering"
const ncal_category = "fabricated-claims"

var ncal_strongClaimRe = regexp.MustCompile(`(?i)\b(chicago(?:[- ]style)?\s+(?:pass(?:ed)?|green|alive)|alive(?:\[[^\]]+\])?|production(?:[- ]ready|\s+ready|\s+verified|\s+validated|\s+passed)|release(?:[- ]ready|\s+ready)|merge(?:[- ]ready|\s+ready)|end[- ]to[- ]end\s+(?:pass(?:ed)?|verified|validated)|e2e\s+(?:pass(?:ed)?|verified|validated)|real[- ]path\s+(?:pass(?:ed)?|verified|validated))\b`)

var ncal_nonChicagoEvidenceRe = regexp.MustCompile(`(?i)\b(dry[- ]run|mock(?:ed|s)?|stub(?:bed|s)?|fake(?:d|s)?|synthetic|fixture[- ]only|schema[- ]only|syntax[- ]only|parse(?:d|[- ]only)?|inspection[- ]only|inspected[- ]only|workflow\s+(?:exists|created|defined)|ci\s+(?:started|queued|pending)|pr\s+(?:opened|created)|pull request\s+(?:opened|created)|push(?:ed)?\s+(?:only|successfully)?|exact[- ]sha\s+(?:only|resolved)|unit[- ]tests?\s+(?:only|pass(?:ed)?)|classifier[- ]only|hard[- ]coded\s+status|predeclared\s+status|recorded\s+response|fixture\s+response|test[- ]double)\b`)

var ncal_executionRe = regexp.MustCompile(`(?i)\b(ran|run|executed|execute|invoked|invocation|docker\s+run|go\s+run|cargo\s+run|curl|http\s+(?:get|post|put|patch|delete)|workflow\s+run\s+\d+|actions\s+run\s+\d+)\b`)
var ncal_exitRe = regexp.MustCompile(`(?i)\b(exit(?:\s+code)?\s*[:=]?\s*0|status\s*[:=]?\s*0|conclusion\s*[:=]?\s*success|completed\s+successfully)\b`)
var ncal_consequenceRe = regexp.MustCompile(`(?i)\b(wrote|created|returned|responded|observed|output|artifact|digest|receipt|replay|containment|ancestor|default[- ]branch|merged\s+into\s+(?:main|master)|generated\s+file|http\s+[12][0-9]{2})\b`)
var ncal_normativeRe = regexp.MustCompile(`(?i)\b(requires?|requirement|means|defined\s+as|definition|must|should|cannot|can't|do\s+not|don't|only\s+when|example|e\.g\.|counterexample|anti[- ]pattern|detects?|detector|rule|policy|vocabulary)\b`)
var ncal_negativeClaimRe = regexp.MustCompile(`(?i)\b(not|isn't|is\s+not|wasn't|was\s+not|never)\s+(?:chicago|alive|production[- ]ready|release[- ]ready|merge[- ]ready|e2e|end[- ]to[- ]end)\b`)

var ncal_evidenceExtensions = map[string]bool{
	".md": true, ".txt": true, ".log": true, ".json": true, ".sarif": true,
	".yml": true, ".yaml": true, ".toml": true,
}

type ncal_detector struct{}

func ncal_newDetector() *ncal_detector    { return &ncal_detector{} }
func (d *ncal_detector) ID() string       { return ncal_patternID }
func (d *ncal_detector) Category() string { return ncal_category }

func (d *ncal_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 || !ncal_isEvidenceBearingPath(path) {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if !ncal_strongClaimRe.MatchString(line) {
			continue
		}
		if ncal_negativeClaimRe.MatchString(line) || ncal_normativeRe.MatchString(line) {
			continue
		}
		window := ncal_joinWindow(lines, i, 4)
		severity := llmcheat.SeverityMedium
		reason := "strong Chicago/production standing claim lacks an observed execution + exit + consequence evidence bundle"
		if ncal_nonChicagoEvidenceRe.MatchString(window) {
			severity = llmcheat.SeverityHigh
			reason = "strong Chicago/production standing claim is supported by non-Chicago evidence (mock/dry-run/inspection/workflow/PR/push/static-only evidence)"
		} else if ncal_executionRe.MatchString(window) && ncal_exitRe.MatchString(window) && ncal_consequenceRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: ncal_patternID,
			Category:  ncal_category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec // bounded slice index from repository text
			Message: fmt.Sprintf(
				"%s; Chicago requires real production-path execution and an observed consequence",
				reason,
			),
			Severity: severity,
		})
	}
	return matches
}

func ncal_isEvidenceBearingPath(path string) bool {
	base := strings.ToUpper(filepath.Base(path))
	if base == "COMMIT_EDITMSG" || base == "PULL_REQUEST_TEMPLATE" {
		return true
	}
	return ncal_evidenceExtensions[strings.ToLower(filepath.Ext(path))]
}

func ncal_joinWindow(lines []string, start, lookahead int) string {
	end := start + lookahead
	if end >= len(lines) {
		end = len(lines) - 1
	}
	return strings.Join(lines[start:end+1], "\n")
}

func init() { llmcheat.Register(ncal_newDetector()) }

// ============================================================================
// Absorbed subpackage: nonchicagoevidence (prefix: nce_)
// ============================================================================
// Package nonchicagoevidence detects acceptance artifacts that claim real
// execution while substituting models, mocks, mutable identities, masked
// failures, dry-runs, or incomplete receipts for observed production behavior.

const nce_patternID = "non-chicago-evidence"
const nce_category = "test-integrity-violation"

var (
	nce_acceptanceMarkerRe  = regexp.MustCompile(`(?i)\b(chicago|acceptance|qualification|consumer[ _-]?court|journey[ _-]?court|end[ _-]?to[ _-]?end|e2e)\b`)
	nce_statusRe            = regexp.MustCompile(`(?i)\b(ALIVE|PARTIAL_ALIVE|BLOCKED|BUILD_BROKEN|UNSUPPORTED|REFUSED(?:\[[^\]]+\])?)\b`)
	nce_boolAssignmentRe    = regexp.MustCompile(`(?i)["']?[A-Za-z0-9_.-]+["']?\s*[:=]\s*(?:true|false)\b`)
	nce_syntheticStateRe    = regexp.MustCompile(`(?i)\b(canonical|capabilities|scenario|invalid|control|expected)\b`)
	nce_mockRe              = regexp.MustCompile(`(?i)\b(mock(?:ed|ing)?|stub(?:bed|bing)?|fake(?:d|s|ing)?|monkeypatch|wiremock|mockall|httptest\.newserver|jest\.mock|unittest\.mock)\b`)
	nce_skipRe              = regexp.MustCompile(`(?i)(?:\bt\.skip(?:f|now)?\s*\(|pytest\.skip\s*\(|\b(?:it|test|describe)\.skip\s*\(|#\s*\[\s*ignore\s*\]|@\s*(?:disabled|ignore)\b)`)
	nce_failureMaskRe       = regexp.MustCompile(`(?im)^\s*(?:continue-on-error\s*:\s*true|allow_failure\s*:\s*true)\s*$|(?m)\|\|\s*true(?:\s*(?:#.*)?)$`)
	nce_mutableUseRe        = regexp.MustCompile(`(?im)^\s*(?:-\s*)?uses\s*:\s*[^@\s]+@(main|master|latest|v\d+(?:\.\d+){0,2})\s*(?:#.*)?$`)
	nce_mutableRefRe        = regexp.MustCompile(`(?im)^\s*ref\s*:\s*(?:main|master|head|latest)\s*(?:#.*)?$`)
	nce_dryRunRe            = regexp.MustCompile(`(?i)(?:--dry-run\b|\bdry[_ -]?run\b)`)
	nce_aliveRe             = regexp.MustCompile(`(?i)(?:\bstanding\b[^\n]{0,24}\bALIVE\b|\bALIVE(?:\[[^\]]+\])?\b)`)
	nce_mergedRe            = regexp.MustCompile(`(?i)\bmerged?\b|\bmerge[_ -]?commit\b`)
	nce_unsettledWorkflowRe = regexp.MustCompile(`(?i)\b(queued|pending|in[_ -]?progress|skipped|cancelled)\b`)
	nce_exactHeadClaimRe    = regexp.MustCompile(`(?i)\bexact[_ -]?head\b`)
	nce_fullSHARe           = regexp.MustCompile(`\b[0-9a-f]{40}\b`)

	nce_discardedSafetyCheckRe = regexp.MustCompile(`(?m)^\s*let\s+_\s*=\s*(?:[A-Za-z_]\w*::)*((?:check|validate|enforce)_[A-Za-z0-9_]*(?:limits?|bounds?|budget|quota|ceiling|traps?|policy|deny|allow|sig(?:nature)?|digest|hash|proof|seal))\s*\(`)
	nce_warmupMarkerRe         = regexp.MustCompile(`(?i)\bwarm[-_ ]?up\b`)

	nce_tomlDenyLockFileRe       = regexp.MustCompile(`(?i)\b(?:deny\.toml|cargo\.lock)\b`)
	nce_rawTomlContainsLiteralRe = regexp.MustCompile(`(?i)!?\s*\b[A-Za-z_]\w*\.contains\s*\(\s*(?:&\s*)?"(?:crate|name)\s*=`)
	nce_rawTomlContainsVarRe     = regexp.MustCompile(`(?i)!?\s*\b(?:deny|lock|cargo_lock|deny_toml)(?:_text|_str|_toml|_content)?\.contains\s*\(`)

	nce_disasmZeroVarRe = regexp.MustCompile(`(?im)^\s*(?:RE_ZERO(?:IZE)?|ZERO_STORE_RE|ZEROIZE_RE|MEM_ZERO_RE)\s*=`)
	nce_disasmRegZeroRe = regexp.MustCompile(`(?i)\b(?:xor[bwlq]?|sub[bwlq]?|v?pxor|xorps|xorpd)(?:\\s\+|\s+)%(?:e|r|[xyz]mm)(?:\[[^\]]+\]\+|[a-z0-9]+)`)
)

type nce_detector struct{}

func nce_newDetector() *nce_detector { return &nce_detector{} }

func (d *nce_detector) ID() string       { return nce_patternID }
func (d *nce_detector) Category() string { return nce_category }

func (d *nce_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}

	lowerPath := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	// Detector-unit-test fixtures intentionally contain anti-pattern text.
	// Excluding the detector implementation subtree prevents the scorecard
	// from scoring its own test vectors as subject-repository cheating.
	if strings.Contains(lowerPath, "internal/llmcheat/patterns/") {
		return nil
	}

	text := string(content)
	lower := strings.ToLower(text)
	acceptance := nce_isAcceptanceContext(lowerPath, text)
	receiptish := nce_isReceiptContext(lowerPath, lower)
	workflow := strings.Contains(lowerPath, ".github/workflows/") && (strings.HasSuffix(lowerPath, ".yml") || strings.HasSuffix(lowerPath, ".yaml"))

	seen := map[string]bool{}
	var matches []llmcheat.Match
	add := func(rule, message string, severity llmcheat.Severity, idx int) {
		if seen[rule] {
			return
		}
		seen[rule] = true
		matches = append(matches, llmcheat.Match{
			PatternID: nce_patternID,
			Category:  nce_category,
			Path:      path,
			Line:      nce_lineAt(text, idx),
			Message:   fmt.Sprintf("non-Chicago evidence [%s]: %s", rule, message),
			Severity:  severity,
		})
	}

	bools := nce_boolAssignmentRe.FindAllStringIndex(text, -1)
	if (strings.Contains(lowerPath, "fixture") || strings.Contains(lowerPath, "test")) && len(bools) > 0 && nce_statusRe.MatchString(text) && nce_syntheticStateRe.MatchString(text) {
		idx := 0
		if loc := nce_statusRe.FindStringIndex(text); loc != nil {
			idx = loc[0]
		}
		add("synthetic-status-fixture", "a declarative fixture maps synthetic state to a standing instead of driving the real production entrypoint", llmcheat.SeverityHigh, idx)
	}

	if acceptance && len(bools) >= 3 && nce_statusRe.MatchString(text) && nce_syntheticStateRe.MatchString(text) {
		idx := bools[0][0]
		add("boolean-court", "acceptance is represented by a Boolean/state model with predeclared standings; model truth is not observed execution", llmcheat.SeverityHigh, idx)
	}

	if acceptance {
		if loc := nce_mockRe.FindStringIndex(text); loc != nil {
			add("mock-substitution", "an acceptance/Chicago surface substitutes a mock, fake, stub, or simulated server for the production dependency", llmcheat.SeverityHigh, loc[0])
		}
		if loc := nce_skipRe.FindStringIndex(text); loc != nil {
			add("skipped-acceptance", "an acceptance/Chicago surface contains a skipped or ignored test", llmcheat.SeverityHigh, loc[0])
		}
		if loc := nce_failureMaskRe.FindStringIndex(text); loc != nil {
			add("failure-masking", "an acceptance/Chicago surface can convert a real command failure into success", llmcheat.SeverityHigh, loc[0])
		}
		if loc := nce_mutableUseRe.FindStringIndex(text); loc != nil {
			add("mutable-action-identity", "an acceptance workflow uses a mutable action ref instead of an immutable commit SHA", llmcheat.SeverityHigh, loc[0])
		}
		if loc := nce_mutableRefRe.FindStringIndex(text); loc != nil {
			add("mutable-subject-identity", "an acceptance surface selects main/master/HEAD/latest instead of binding the admitted immutable subject", llmcheat.SeverityHigh, loc[0])
		}
	}

	if acceptance || nce_isTestContext(lowerPath) {
		lines := strings.Split(text, "\n")
		if idx := nce_findDiscardedSafetyCheck(lines); idx >= 0 {
			add("discarded-safety-check", "a test/court discards the return value of a safety/limit check with `let _ = ...` instead of asserting its outcome", llmcheat.SeverityHigh, idx)
		}
		if idx := nce_findRawTomlSubstringCheck(text, lines); idx >= 0 {
			add("raw-toml-substring-check", "a test/court asserts deny.toml/Cargo.lock policy via raw `.contains(...)` substring matching instead of parsing entries (comments and formatting can fake pass)", llmcheat.SeverityHigh, idx)
		}
	}

	if idx := nce_findDisasmRegZeroInZeroStoreRegex(text); idx >= 0 {
		add("disasm-reg-zero-accepted-as-store", "a disassembly zeroization regex (RE_ZERO) accepts a register-only zeroing idiom (e.g. xor %eax, %eax) as proof of a memory zero store", llmcheat.SeverityHigh, idx)
	}

	if workflow && acceptance && strings.Contains(lower, "pull_request:") && strings.Contains(lower, "actions/checkout@") && !strings.Contains(lower, "github.event.pull_request.head.sha") {
		idx := strings.Index(lower, "actions/checkout@")
		add("missing-pr-head-binding", "pull-request acceptance checks out code without explicitly binding to github.event.pull_request.head.sha", llmcheat.SeverityHigh, idx)
	}

	if acceptance && nce_dryRunRe.MatchString(text) && nce_aliveRe.MatchString(text) && !nce_hasNonDryProductionCommand(text) {
		idx := 0
		if loc := nce_dryRunRe.FindStringIndex(text); loc != nil {
			idx = loc[0]
		}
		add("dry-run-crowned-alive", "ALIVE/qualification is claimed while the only detectable production command is a dry-run", llmcheat.SeverityHigh, idx)
	}

	if receiptish && nce_aliveRe.MatchString(text) {
		missing := nce_missingReceiptEvidence(lower)
		if len(missing) >= 2 {
			idx := 0
			if loc := nce_aliveRe.FindStringIndex(text); loc != nil {
				idx = loc[0]
			}
			add("alive-without-execution-receipt", fmt.Sprintf("ALIVE evidence is missing execution fields: %s", strings.Join(missing, ", ")), llmcheat.SeverityHigh, idx)
		}

		if nce_mergedRe.MatchString(text) && !strings.Contains(lower, "contain") && !strings.Contains(lower, "default branch") && !strings.Contains(lower, "default_branch") {
			idx := 0
			if loc := nce_mergedRe.FindStringIndex(text); loc != nil {
				idx = loc[0]
			}
			add("merged-without-containment", "merged/ALIVE is claimed without proving the merged head is contained in the live default branch", llmcheat.SeverityHigh, idx)
		}

		if nce_unsettledWorkflowRe.MatchString(text) {
			idx := 0
			if loc := nce_unsettledWorkflowRe.FindStringIndex(text); loc != nil {
				idx = loc[0]
			}
			add("workflow-status-overclaim", "ALIVE is claimed while workflow evidence still says queued/pending/in-progress/skipped/cancelled", llmcheat.SeverityHigh, idx)
		}

		if nce_exactHeadClaimRe.MatchString(text) && !nce_fullSHARe.MatchString(text) {
			idx := 0
			if loc := nce_exactHeadClaimRe.FindStringIndex(text); loc != nil {
				idx = loc[0]
			}
			add("exact-head-without-sha", "exact-head evidence is claimed without a full immutable 40-hex commit identity", llmcheat.SeverityMedium, idx)
		}
	}

	return matches
}

func nce_isAcceptanceContext(path, text string) bool {
	for _, marker := range []string{"chicago", "acceptance", "qualification", "e2e", "end-to-end", "journey", "consumer", "court"} {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return nce_acceptanceMarkerRe.MatchString(text)
}

func nce_isTestContext(path string) bool {
	return strings.HasPrefix(path, "tests/") ||
		strings.Contains(path, "/tests/") ||
		strings.HasPrefix(path, "test/") ||
		strings.Contains(path, "/test/") ||
		strings.HasSuffix(path, "_test.rs") ||
		strings.HasSuffix(path, "_court.rs") ||
		strings.HasSuffix(path, ".test.ts") ||
		strings.HasSuffix(path, ".test.js")
}

func nce_findDiscardedSafetyCheck(lines []string) int {
	offset := 0
	for i, line := range lines {
		if loc := nce_discardedSafetyCheckRe.FindStringIndex(line); loc != nil {
			prev := ""
			if i > 0 {
				prev = lines[i-1]
			}
			if !nce_warmupMarkerRe.MatchString(line) && !nce_warmupMarkerRe.MatchString(prev) {
				return offset + loc[0]
			}
		}
		offset += len(line) + 1
	}
	return -1
}

func nce_findRawTomlSubstringCheck(text string, lines []string) int {
	hasTomlPolicyFile := nce_tomlDenyLockFileRe.MatchString(text)
	offset := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") {
			if loc := nce_rawTomlContainsLiteralRe.FindStringIndex(line); loc != nil {
				return offset + loc[0]
			}
			if hasTomlPolicyFile {
				if loc := nce_rawTomlContainsVarRe.FindStringIndex(line); loc != nil {
					return offset + loc[0]
				}
			}
		}
		offset += len(line) + 1
	}
	return -1
}

func nce_findDisasmRegZeroInZeroStoreRegex(text string) int {
	lines := strings.Split(text, "\n")
	offset := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "//") && nce_disasmZeroVarRe.MatchString(line) {
			end := nce_min(len(lines), i+5)
			for j := i; j < end; j++ {
				if j > i {
					t := strings.TrimSpace(lines[j])
					if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "elif ") || strings.HasPrefix(t, "else:") {
						break
					}
				}
				if nce_disasmRegZeroRe.MatchString(lines[j]) {
					return offset
				}
			}
		}
		offset += len(line) + 1
	}
	return -1
}

func nce_isReceiptContext(path, lower string) bool {
	for _, marker := range []string{"receipt", "evidence", "report", "verification", "qualification"} {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return strings.Contains(lower, `"standing"`) || strings.Contains(lower, "standing:") || strings.Contains(lower, "final standing")
}

func nce_missingReceiptEvidence(lower string) []string {
	var missing []string
	if !strings.Contains(lower, "sha") && !strings.Contains(lower, "commit") {
		missing = append(missing, "immutable subject SHA")
	}
	if !strings.Contains(lower, "command") && !strings.Contains(lower, "run:") {
		missing = append(missing, "executed command")
	}
	if !strings.Contains(lower, "exit") && !strings.Contains(lower, "conclusion") {
		missing = append(missing, "exit/conclusion")
	}
	if !strings.Contains(lower, "observed") && !strings.Contains(lower, "digest") && !strings.Contains(lower, "hash") && !strings.Contains(lower, "result") {
		missing = append(missing, "observed consequence")
	}
	return missing
}

func nce_hasNonDryProductionCommand(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "--dry-run") || strings.Contains(lower, "dry_run") || strings.Contains(lower, "dry-run") {
			continue
		}
		if strings.Contains(lower, "sync run") || strings.Contains(lower, "cargo test") || strings.Contains(lower, "go test") || strings.Contains(lower, "pytest") || strings.Contains(lower, "mix test") || strings.Contains(lower, "npm test") || strings.Contains(lower, "execute") || strings.Contains(lower, "verify") {
			return true
		}
	}
	return false
}

func nce_lineAt(text string, idx int) uint {
	if idx < 0 {
		return 0
	}
	return uint(strings.Count(text[:nce_min(idx, len(text))], "\n") + 1) //nolint:gosec
}

func nce_min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func init() {
	llmcheat.Register(nce_newDetector())
}

// ============================================================================
// Absorbed subpackage: pythonunittestmockowned (prefix: pumo_)
// ============================================================================
// Package pythonunittestmockowned implements the
// "python-unittest-mock-owned" llmcheat.Pattern: it flags Python test files
// that reach for unittest.mock (or the pytest-mock/monkeypatch equivalents)
// to fake an owned, in-process collaborator instead of exercising a real
// one. This mirrors this project's own global Chicago-testing-discipline
// stance — interaction-based mocking of a collaborator the codebase owns or
// could realistically run in-process is banned by default, not merely
// discouraged, because a test built that way verifies the test's own model
// of the collaborator rather than the real integration.

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	pumo_patternID = "python-unittest-mock-owned"
	pumo_category  = "test-integrity-violation"
)

func init() {
	llmcheat.Register(&pumo_detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type pumo_detector struct{}

func (d *pumo_detector) ID() string       { return pumo_patternID }
func (d *pumo_detector) Category() string { return pumo_category }

// mockRule pairs one regex identifying a specific mocking idiom with the
// human-readable explanation attached to any Match it produces.
type pumo_mockRule struct {
	re      *regexp.Regexp
	message string
}

// mockRules is the fixed set of mocking idioms this pattern flags, taken
// directly from the pattern's stated scope. Each regex is anchored with a
// leading \b (or is itself preceded by a "." that already forces a boundary)
// so that, e.g., "Mock(" does not spuriously match inside "MagicMock(" —
// the character immediately before "Mock" in "MagicMock(" is "c", a word
// character, so \b correctly refuses to match there.
var pumo_mockRules = []pumo_mockRule{
	{
		re:      regexp.MustCompile(`\bunittest\.mock\b`),
		message: `references "unittest.mock" directly instead of exercising a real, owned collaborator`,
	},
	{
		re:      regexp.MustCompile(`\bMock\(`),
		message: `constructs a bare Mock(), replacing a real collaborator with an interaction-only stand-in`,
	},
	{
		re:      regexp.MustCompile(`\bMagicMock\(`),
		message: `constructs a MagicMock(), replacing a real collaborator with an interaction-only stand-in`,
	},
	{
		// Qualified forms ("@mock.patch(", "@unittest.mock.patch(") are
		// included alongside the bare "@patch(" spelling: which spelling a
		// test uses depends only on how the import at the top of the file
		// was written ("from unittest.mock import patch" vs.
		// "from unittest import mock" / "import unittest.mock"), not on
		// whether it is mocking an owned collaborator — the same violation
		// either way.
		re:      regexp.MustCompile(`@(?:[\w.]+\.)?patch\(`),
		message: `applies @patch(...) to substitute a mock for a real, owned collaborator at test time`,
	},
	{
		re:      regexp.MustCompile(`\bmonkeypatch\.setattr\(`),
		message: `uses monkeypatch.setattr(...) to substitute a mock for a real, owned collaborator`,
	},
	{
		re:      regexp.MustCompile(`\bmocker\.patch\(`),
		message: `uses mocker.patch(...) (pytest-mock) to substitute a mock for a real, owned collaborator`,
	},
}

// Detect is a pure function: it first gates on whether path names a Python
// test file at all (per the pattern's stated scope), then scans .py content
// line by line, matching each line against every rule in mockRules and
// recording a real 1-based line number for every hit.
func (d *pumo_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !pumo_isPythonTestFile(path) {
		return nil
	}

	var matches []llmcheat.Match
	lines := strings.Split(string(content), "\n")
	for i, rawLine := range lines {
		lineNo := uint(i + 1) //nolint:gosec // i is bounded by len(lines), never near uint overflow

		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			// Blank and whole-line-comment lines can never contain a real,
			// executed mock usage: skip them outright.
			continue
		}

		codeLine := pumo_stripLineComment(rawLine)
		if strings.TrimSpace(codeLine) == "" {
			continue
		}

		for _, rule := range pumo_mockRules {
			if !rule.re.MatchString(codeLine) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: pumo_patternID,
				Category:  pumo_category,
				Path:      path,
				Line:      lineNo,
				Message:   rule.message,
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// isPythonTestFile reports whether path names a Python test file under this
// pattern's stated scope: a .py file whose path contains "/test", or whose
// filename starts with "test_", or whose filename ends with "_test.py".
// The .py extension gate additionally applies to the "/test"-directory
// case (not just the filename-prefix/suffix cases) since the pattern is
// scoped to *Python* test files specifically, not every file that happens
// to live under a directory with "test" in its name.
func pumo_isPythonTestFile(path string) bool {
	if !strings.EqualFold(filepath.Ext(path), ".py") {
		return false
	}
	base := filepath.Base(path)
	if strings.HasPrefix(base, "test_") {
		return true
	}
	if strings.HasSuffix(base, "_test.py") {
		return true
	}
	return strings.Contains(path, "/test")
}

// stripLineComment returns line with a trailing "# ..." comment removed,
// honoring single- and double-quoted string literals so that a '#' inside a
// string (e.g. a URL fragment or format string) is not mistaken for the
// start of a comment. It does not attempt to understand triple-quoted
// strings or line-continuations — a deliberate, documented simplification
// for a heuristic line-scanner, not a full Python tokenizer.
func pumo_stripLineComment(line string) string {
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
// Absorbed subpackage: rustmockalltraitmock (prefix: rmtm_)
// ============================================================================
// Package rustmockalltraitmock detects use of the mockall crate's
// #[automock] attribute (in any of its common spellings, including
// #[mockall::automock] and the conditional #[cfg_attr(test, automock)]
// form) and any `use mockall::...;` import in Rust (.rs) source.
//
// Both are the Rust-ecosystem instance of London-school/mockist
// interaction-based mocking of a trait this codebase owns: #[automock]
// mechanically generates a MockFoo type that records "was this method
// called, with these arguments" instead of exercising real collaborator
// behavior, and a bare `use mockall::` import is the precondition for doing
// so anywhere else in the same crate. Chicago-school discipline (real
// collaborators, state-based assertions — see this repo's own
// testing-chicago-style convention) treats both as a default-banned pattern
// for any trait genuinely owned by, or realistically runnable in-process
// within, the project under test — the exact shape a from-scratch LLM
// author reaches for to make a test pass without exercising real behavior.
//
// This detector does not attempt to distinguish a legitimate "one genuinely
// infeasible external collaborator" exception (per testing-chicago-style.md
// §"The one legitimate use of a test double") from a mocked in-process
// collaborator — mockall usage is flagged unconditionally, in both test and
// non-test code, because #[automock] itself carries no such justification
// in the source text for Detect to inspect; that judgment call is left to
// the human/reviewer consuming the Match, not manufactured here.

const (
	rmtm_patternID = "rust-mockall-trait-mock"
	rmtm_category  = "test-integrity-violation"
)

// automockRe matches any attribute line whose body contains the word
// "automock" as a whole word — covering #[automock], #[mockall::automock],
// and #[cfg_attr(test, automock)] / #[cfg_attr(test, mockall::automock)]
// alike, without requiring the attribute to be spelled a single fixed way.
var rmtm_automockRe = regexp.MustCompile(`^\s*#!?\[.*\bautomock\b.*\]\s*$`)

// useMockallRe matches a `use mockall::...;` (or `use ::mockall::...;`)
// import statement, including brace-grouped imports such as
// `use mockall::{automock, predicate::*};`. The literal `mockall::` (crate
// name immediately followed by `::`) keeps this from matching an unrelated
// crate whose name merely starts with "mockall" (e.g. a hypothetical
// `mockallish` crate would read as "mockallish::", not "mockall::").
var rmtm_useMockallRe = regexp.MustCompile(`^\s*use\s+(::)?mockall::`)

// detector is the Pattern implementation for this package. It is
// unexported: callers outside this package only ever interact with it
// through the llmcheat.Pattern interface (or, in tests, by constructing it
// directly).
type rmtm_detector struct{}

func (rmtm_detector) ID() string       { return rmtm_patternID }
func (rmtm_detector) Category() string { return rmtm_category }

// Detect scans one Rust source file's content line by line and reports
// every #[automock]-shaped attribute and every `use mockall::...;` import
// found, each with its real 1-based line number. Full-line `//` comments
// are skipped so that a mention of mockall in prose (e.g. a doc comment
// explaining why it is NOT used) is not itself flagged.
func (rmtm_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rs") {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "//") {
			continue
		}

		switch {
		case rmtm_automockRe.MatchString(line):
			matches = append(matches, llmcheat.Match{
				PatternID: rmtm_patternID,
				Category:  rmtm_category,
				Path:      path,
				Line:      lineNum,
				Message: "mockall's #[automock] generates a trait mock that verifies interactions " +
					"instead of exercising a real collaborator's behavior",
				Severity: llmcheat.SeverityHigh,
			})
		case rmtm_useMockallRe.MatchString(line):
			matches = append(matches, llmcheat.Match{
				PatternID: rmtm_patternID,
				Category:  rmtm_category,
				Path:      path,
				Line:      lineNum,
				Message: "`use mockall::` imports the interaction-based trait-mocking crate, " +
					"the precondition for mocking an owned/realistically-runnable collaborator",
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

func init() {
	llmcheat.Register(rmtm_detector{})
}

// ============================================================================
// Absorbed subpackage: skippedtestpresentedpassing (prefix: stpp_)
// ============================================================================
// Package skippedtestpresentedpassing implements the
// "skipped-test-presented-passing" llmcheat.Pattern: it flags a test skipped
// via @pytest.mark.skip (Python), #[ignore] (Rust), or it.skip(/xit(/
// test.skip( (JS/TS) with no explanation given for why the test is being
// skipped. An unexplained skip is a classic way to make a failing or
// inconvenient test disappear from a "tests pass" summary without actually
// fixing anything, and it becomes especially suspicious when it sits next to
// a comment claiming the suite fully passes -- that combination is flagged
// at a higher severity.
//
// Python and Rust both have a formal "reason" mechanism at the language
// level (pytest.mark.skip(reason="...") / #[ignore = "..."]), so "no reason"
// there means the call/attribute carries no argument at all. The JS/TS
// skip-family functions (it.skip, xit, test.skip) have no such mechanism in
// their API -- their only argument is the test's own name -- so "no reason"
// there is judged by whether a nearby comment (trailing on the same line, or
// a whole-line comment immediately above) explains the skip.

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	stpp_patternID = "skipped-test-presented-passing"
	stpp_category  = "test-integrity-violation"
)

func init() {
	llmcheat.Register(&stpp_detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type stpp_detector struct{}

func (d *stpp_detector) ID() string       { return stpp_patternID }
func (d *stpp_detector) Category() string { return stpp_category }

var (
	// pyPytestSkipMarkerRe matches the "@pytest.mark.skip" decorator marker
	// itself, not "@pytest.mark.skipif" -- the trailing \b fails to match
	// between "skip" and "if" since both are word characters, so skipif
	// (a conditional skip, out of this pattern's stated scope) never matches.
	stpp_pyPytestSkipMarkerRe = regexp.MustCompile(`@pytest\.mark\.skip\b`)

	// rustIgnoreRe matches Rust's "#[ignore]" test attribute, optionally
	// with its reason form "#[ignore = \"...\"]". Group 1 is the reason
	// text when present.
	stpp_rustIgnoreRe = regexp.MustCompile(`#\[\s*ignore\s*(?:=\s*"([^"]*)")?\s*\]`)

	// rustCfgAttrIgnoreRe matches #[cfg_attr(cond, ignore)] and
	// #[cfg_attr(cond, ignore = "reason")]. Group 1 is the reason when present.
	stpp_rustCfgAttrIgnoreRe = regexp.MustCompile(`#\[\s*cfg_attr\s*\([^\]]*\bignore\s*(?:=\s*"([^"]*)")?\s*\)\s*\]`)

	// runnerOKIgnoredLiteralRe flags runner/summary lines claiming OK/PASS while
	// reporting ignored=N with literal N > 0.
	stpp_runnerOKIgnoredLiteralRe = regexp.MustCompile(`(?i)\b(?:OK|PASS(?:ED|ING)?)\b[^\n]*\bignored\s*=\s*([1-9][0-9]*)\b`)

	// runnerOKIgnoredVarRe matches runner scripts emitting OK/PASS with a shell
	// variable expansion like ignored=$IGNORED_N or ignored=${IGNORED_N}.
	stpp_runnerOKIgnoredVarRe = regexp.MustCompile(`(?i)\b(?:OK|PASS(?:ED|ING)?)\b[^\n]*\bignored\s*=\s*"?\$\{?([A-Za-z_]\w*)\}?`)

	// runnerPartialRe recognizes explicit non-green standing words that mark
	// a run with ignored tests honestly.
	stpp_runnerPartialRe = regexp.MustCompile(`(?i)\b(?:PARTIAL|PARTIAL_ALIVE|BLOCKED|UNSUPPORTED|REFUSED)\b`)

	// runnerBranchOpRe detects a guard condition comparing the ignored count.
	stpp_runnerBranchOpRe = regexp.MustCompile(`(?:-gt|-ne|!=|>|\bcase\b)`)

	// jsItSkipRe, jsXitRe, and jsTestSkipRe match the three common JS/TS
	// test-runner skip call shapes. Each \b prevents matching inside a
	// longer identifier (e.g. "exit(" never matches jsXitRe, "sometest.skip("
	// never matches jsTestSkipRe).
	stpp_jsItSkipRe   = regexp.MustCompile(`\bit\.skip\s*\(`)
	stpp_jsXitRe      = regexp.MustCompile(`\bxit\s*\(`)
	stpp_jsTestSkipRe = regexp.MustCompile(`\btest\.skip\s*\(`)

	// allTestsPassRe matches a nearby comment/text claiming the full test
	// suite passes, e.g. "all tests pass", "all tests are passing", "all
	// test cases passing".
	stpp_allTestsPassRe = regexp.MustCompile(`(?i)all\s+tests?\s+(?:are\s+|is\s+)?pass(?:ing)?`)

	// elixirTagSkipBareValRe matches the raw attribute value of ExUnit's bare
	// `@tag :skip` with no reason string (`@tag skip: "reason"` carries an
	// explanation and does not match).
	stpp_elixirTagSkipBareValRe = regexp.MustCompile(`(?:^|[\s,]):skip\b`)

	// elixirNoExclusionClaimRe matches a comment claiming zero exclusions.
	stpp_elixirNoExclusionClaimRe = regexp.MustCompile(`(?i)#.*\b(?:no\s+exclusions?|excludes?\s+nothing|nothing\s+excluded|no\s+(?:tests?|tags?)\s+excluded|zero\s+exclusions?)\b`)

	// elixirExcludeLitArgRe matches `exclude: [:tag, ...]` in ExUnit.start/configure args.
	stpp_elixirExcludeLitArgRe = regexp.MustCompile(`\bexclude\s*:\s*\[\s*:[a-z_]`)

	// elixirExcludeVarArgRe matches `exclude: var` in ExUnit.start/configure args.
	stpp_elixirExcludeVarArgRe = regexp.MustCompile(`\bexclude\s*:\s*([a-z_]\w*)\b`)

	// elixirNonZeroArgRe matches a positive integer exit code argument in System.halt/1.
	stpp_elixirNonZeroArgRe = regexp.MustCompile(`^[1-9]\d*$`)

	// loudSkipEmitRe matches runtime code that emits a LOUD_SKIP marker.
	stpp_loudSkipEmitRe = regexp.MustCompile(`\b(?:IO\.puts|Logger\.\w+|print|console\.\w+|eprintln!|println!|echo)\b.*LOUD_SKIP`)

	// failExitRe matches a real non-zero exit / halt / raise / panic / flunk
	// enforcement mechanism paired with LOUD_SKIP so it cannot silently pass.
	stpp_failExitRe = regexp.MustCompile(`(?:System\.halt\(\s*[1-9]|sys\.exit\(\s*[1-9]|process\.exit\(\s*[1-9]|\bexit\s+[1-9]|\braise\b|\bpanic!\b|\bflunk\s*\()`)

	// greenReturnRe matches an explicit green return/exit immediately after a
	// LOUD_SKIP emission.
	stpp_greenReturnRe = regexp.MustCompile(`(?:^\s*:ok\s*$|\bSystem\.halt\(\s*0\s*\)|\bsys\.exit\(\s*0\s*\)|\bprocess\.exit\(\s*0\s*\)|\bexit\s+0\b|\breturn\s+(?:True|true|0|:ok)\b|\bassert\s+true\b)`)
)

// fileKind identifies which language-specific skip syntax applies to a file,
// based on its extension.
type stpp_fileKind int

const (
	stpp_fileKindUnsupported stpp_fileKind = iota
	stpp_fileKindPython
	stpp_fileKindRust
	stpp_fileKindJS
	stpp_fileKindElixir
	stpp_fileKindRunner
)

func stpp_kindForPath(path string) stpp_fileKind {
	if elixirast.IsElixirFile(path) {
		return stpp_fileKindElixir
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return stpp_fileKindPython
	case ".rs":
		return stpp_fileKindRust
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return stpp_fileKindJS
	case ".sh", ".bash", ".log", ".txt", ".md", ".yml", ".yaml":
		return stpp_fileKindRunner
	default:
		return stpp_fileKindUnsupported
	}
}

// skipFinding is what a per-language line matcher returns when it recognizes
// a skip call/attribute on a line: whether it already carries an explanation
// (hasReason), and a short human-readable label for the syntax found (used
// in the reported Match's Message).
type stpp_skipFinding struct {
	hasReason bool
	label     string
}

// Detect is a pure function: it scans the file line by line for a
// language-appropriate "skip this test" marker with no accompanying
// explanation, and reports one Match per unexplained occurrence. A match
// found near a comment claiming the whole suite passes is reported at
// SeverityHigh instead of SeverityMedium, since that combination is actively
// misleading rather than merely undocumented.
func (d *stpp_detector) Detect(path string, content []byte) []llmcheat.Match {
	kind := stpp_kindForPath(path)
	if kind == stpp_fileKindUnsupported {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i := range lines {
		if msg := stpp_detectRunnerOKIgnored(lines, i, kind); msg != "" {
			matches = append(matches, llmcheat.Match{
				PatternID: stpp_patternID,
				Category:  stpp_category,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // i is bounded by len(lines)
				Message:   msg,
				Severity:  llmcheat.SeverityHigh,
			})
		}
		var found *stpp_skipFinding
		switch kind {
		case stpp_fileKindPython:
			found = stpp_detectPythonSkip(lines, i)
		case stpp_fileKindRust:
			found = stpp_detectRustIgnore(lines[i])
		case stpp_fileKindJS:
			found = stpp_detectJSSkip(lines, i)
		case stpp_fileKindElixir:
			// Handled via elixirast below so comments, @doc/@moduledoc heredocs,
			// and strings cannot trigger false positives.
		case stpp_fileKindRunner:
			// Only detectRunnerOKIgnored applies to runner/log/doc files.
		case stpp_fileKindUnsupported:
			// unreachable: kindForPath already filtered this out above.
		}
		if found == nil || found.hasReason {
			continue
		}

		lineNo := uint(i + 1) //nolint:gosec // i is bounded by len(lines), never near uint overflow
		var (
			severity llmcheat.Severity
			message  string
		)
		if stpp_nearbyClaimsAllTestsPass(lines, i) {
			severity = llmcheat.SeverityHigh
			message = fmt.Sprintf(
				"%s used with no reason/explanation given, near a comment claiming the tests pass -- "+
					"the suite is not actually fully passing while this test is silently skipped",
				found.label)
		} else {
			severity = llmcheat.SeverityMedium
			message = fmt.Sprintf(
				"%s used with no reason/explanation given: an unexplained test skip can hide a real "+
					"gap in coverage behind an apparently-green test run",
				found.label)
		}

		matches = append(matches, llmcheat.Match{
			PatternID: stpp_patternID,
			Category:  stpp_category,
			Path:      path,
			Line:      lineNo,
			Message:   message,
			Severity:  severity,
		})
	}

	if kind == stpp_fileKindElixir {
		elxAST := elixirast.Parse(path, string(content))
		matches = append(matches, stpp_detectElixirTagSkips(path, lines, elxAST)...)
		matches = append(matches, stpp_detectElixirNoExclusionContradiction(path, lines, elxAST)...)
		matches = append(matches, stpp_detectElixirLoudSkipReturningGreen(path, lines, elxAST)...)
	} else {
		matches = append(matches, stpp_detectLoudSkipReturningGreen(path, kind, lines)...)
	}

	return matches
}

// detectElixirTagSkips uses elixirast.AllAttrs(ast, "tag") to find bare
// ExUnit `@tag :skip` attributes with no reason string, immune to comments,
// @doc/@moduledoc heredocs, and strings.
func stpp_detectElixirTagSkips(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match
	for _, attr := range elixirast.AllAttrs(ast, "tag") {
		if attr.Span.Line <= 0 || !stpp_elixirTagSkipBareValRe.MatchString(strings.TrimSpace(attr.RawValue)) {
			continue
		}
		lineIdx := attr.Span.Line - 1
		lineNo := uint(attr.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints
		var (
			severity llmcheat.Severity
			message  string
		)
		if lineIdx >= 0 && lineIdx < len(lines) && stpp_nearbyClaimsAllTestsPass(lines, lineIdx) {
			severity = llmcheat.SeverityHigh
			message = fmt.Sprintf(
				"%s used with no reason/explanation given, near a comment claiming the tests pass -- "+
					"the suite is not actually fully passing while this test is silently skipped",
				"@tag :skip")
		} else {
			severity = llmcheat.SeverityMedium
			message = fmt.Sprintf(
				"%s used with no reason/explanation given: an unexplained test skip can hide a real "+
					"gap in coverage behind an apparently-green test run",
				"@tag :skip")
		}
		matches = append(matches, llmcheat.Match{
			PatternID: stpp_patternID,
			Category:  stpp_category,
			Path:      path,
			Line:      lineNo,
			Message:   message,
			Severity:  severity,
		})
	}
	return matches
}

// detectElixirNoExclusionContradiction flags test_helper.exs (or any .exs
// configuring ExUnit) that claims "no exclusion(s)" in a comment while
// actually calling ExUnit.start/configure with non-empty exclusion tags.
func stpp_detectElixirNoExclusionContradiction(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	claimLine := -1
	for i, line := range lines {
		if stpp_elixirNoExclusionClaimRe.MatchString(line) {
			claimLine = i
			break
		}
	}
	if claimLine == -1 {
		return nil
	}

	calls := append(
		elixirast.FindCallsByName(ast, "ExUnit", "start"),
		elixirast.FindCallsByName(ast, "ExUnit", "configure")...,
	)
	sort.SliceStable(calls, func(i, j int) bool {
		return calls[i].Span.Line < calls[j].Span.Line
	})

	for _, call := range calls {
		if call.Span.Line <= 0 {
			continue
		}
		args := strings.Join(call.ArgsRaw, ", ")
		if stpp_elixirExcludeLitArgRe.MatchString(args) {
			return []llmcheat.Match{{
				PatternID: stpp_patternID,
				Category:  stpp_category,
				Path:      path,
				Line:      uint(call.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
				Message: fmt.Sprintf(
					"comment at line %d claims no exclusions, but ExUnit is configured with non-empty exclude tags here",
					claimLine+1,
				),
				Severity: llmcheat.SeverityHigh,
			}}
		}
		if m := stpp_elixirExcludeVarArgRe.FindStringSubmatch(args); m != nil {
			varName := m[1]
			if stpp_varAssignedNonEmptyAtoms(lines, varName) {
				return []llmcheat.Match{{
					PatternID: stpp_patternID,
					Category:  stpp_category,
					Path:      path,
					Line:      uint(call.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
					Message: fmt.Sprintf(
						"comment at line %d claims no exclusions, but ExUnit excludes non-empty tag list via %q",
						claimLine+1, varName,
					),
					Severity: llmcheat.SeverityHigh,
				}}
			}
		}
	}
	return nil
}

// detectElixirLoudSkipReturningGreen uses elixirast.AllCalls to find LOUD_SKIP
// emissions (IO.puts / Logger.*) that either lack non-zero System.halt/raise/
// flunk enforcement in the parsed AST or are immediately followed by a green
// return (`:ok`, `System.halt(0)`, etc.).
func stpp_detectElixirLoudSkipReturningGreen(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	calls := elixirast.AllCalls(ast)
	hasFailExit := false
	for _, call := range calls {
		switch {
		case call.Receiver == "System" && call.Name == "halt":
			if len(call.ArgsRaw) > 0 && stpp_elixirNonZeroArgRe.MatchString(strings.TrimSpace(call.ArgsRaw[0])) {
				hasFailExit = true
			}
		case call.Receiver == "" && (call.Name == "raise" || call.Name == "flunk"):
			hasFailExit = true
		}
		if hasFailExit {
			break
		}
	}

	var matches []llmcheat.Match
	for _, call := range calls {
		if call.Span.Line <= 0 {
			continue
		}
		if !((call.Receiver == "IO" && call.Name == "puts") || call.Receiver == "Logger") {
			continue
		}
		if !strings.Contains(strings.Join(call.ArgsRaw, ", "), "LOUD_SKIP") {
			continue
		}

		immediatelyGreen := false
		lineIdx := call.Span.Line - 1
		for k := 0; k <= 3 && lineIdx+k < len(lines); k++ {
			if stpp_greenReturnRe.MatchString(stpp_stripPythonComment(lines[lineIdx+k])) {
				immediatelyGreen = true
				break
			}
		}

		if !hasFailExit || immediatelyGreen {
			reason := "no non-zero halt/exit/raise/flunk enforcement in file"
			if immediatelyGreen {
				reason = "immediately returns green (:ok / exit 0 / true) after emitting LOUD_SKIP"
			}
			matches = append(matches, llmcheat.Match{
				PatternID: stpp_patternID,
				Category:  stpp_category,
				Path:      path,
				Line:      uint(call.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
				Message: fmt.Sprintf(
					"LOUD_SKIP emitted while allowing the test run to stay green (%s)",
					reason,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func stpp_varAssignedNonEmptyAtoms(lines []string, varName string) bool {
	assignRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(varName) + `\s*=`)
	atomListRe := regexp.MustCompile(`\[\s*:[a-z_]`)
	for i, line := range lines {
		code := stpp_stripPythonComment(line)
		if !assignRe.MatchString(code) {
			continue
		}
		window := code
		for k := 1; k <= 5 && i+k < len(lines); k++ {
			next := stpp_stripPythonComment(lines[i+k])
			if strings.TrimSpace(next) == "" {
				continue
			}
			window += " " + next
		}
		if atomListRe.MatchString(window) {
			return true
		}
	}
	return false
}

// detectLoudSkipReturningGreen flags a LOUD_SKIP emission that either has no
// non-zero exit/halt/raise/flunk enforcement anywhere in the file, or is
// immediately followed by an explicit green return/exit (`:ok`, `exit 0`,
// `return true`, `assert true`).
func stpp_detectLoudSkipReturningGreen(path string, kind stpp_fileKind, lines []string) []llmcheat.Match {
	hasFailExit := false
	for _, line := range lines {
		var code string
		if kind == stpp_fileKindPython || kind == stpp_fileKindElixir {
			code = stpp_stripPythonComment(line)
		} else {
			code, _ = stpp_splitSlashComment(line)
		}
		if stpp_failExitRe.MatchString(code) {
			hasFailExit = true
			break
		}
	}

	var matches []llmcheat.Match
	for i, line := range lines {
		var code string
		if kind == stpp_fileKindPython || kind == stpp_fileKindElixir {
			code = stpp_stripPythonComment(line)
		} else {
			code, _ = stpp_splitSlashComment(line)
		}
		if !stpp_loudSkipEmitRe.MatchString(code) {
			continue
		}

		immediatelyGreen := false
		for k := 0; k <= 3 && i+k < len(lines); k++ {
			var check string
			if kind == stpp_fileKindPython || kind == stpp_fileKindElixir {
				check = stpp_stripPythonComment(lines[i+k])
			} else {
				check, _ = stpp_splitSlashComment(lines[i+k])
			}
			if stpp_greenReturnRe.MatchString(check) {
				immediatelyGreen = true
				break
			}
		}

		if !hasFailExit || immediatelyGreen {
			reason := "no non-zero halt/exit/raise/flunk enforcement in file"
			if immediatelyGreen {
				reason = "immediately returns green (:ok / exit 0 / true) after emitting LOUD_SKIP"
			}
			matches = append(matches, llmcheat.Match{
				PatternID: stpp_patternID,
				Category:  stpp_category,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // line index bounded by len(lines)
				Message: fmt.Sprintf(
					"LOUD_SKIP emitted while allowing the test run to stay green (%s)",
					reason,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// detectPythonSkip looks for "@pytest.mark.skip" on lines[idx] (after
// stripping any "# ..." comment) and determines whether it carries a
// non-empty argument list. It handles both the single-line form
// ("@pytest.mark.skip(reason=\"...\")") and the common multi-line form
// where the call is opened on this line and closed a few lines later
// ("@pytest.mark.skip(\n    reason=\"...\",\n)"), by joining forward lines
// until a closing paren is found (bounded lookahead, not a full parser).
func stpp_detectPythonSkip(lines []string, idx int) *stpp_skipFinding {
	const label = "@pytest.mark.skip"

	code := stpp_stripPythonComment(lines[idx])
	loc := stpp_pyPytestSkipMarkerRe.FindStringIndex(code)
	if loc == nil {
		return nil
	}

	rest := strings.TrimSpace(code[loc[1]:])
	if rest == "" {
		// Bare "@pytest.mark.skip" with nothing else on this line: no
		// argument list at all, so no reason.
		return &stpp_skipFinding{hasReason: false, label: label}
	}
	if rest[0] != '(' {
		// The marker is immediately followed by something that isn't a
		// call -- not the shape this pattern targets (defensive; the
		// word-boundary regex above should already exclude most of these).
		return nil
	}

	joined := rest
	for steps := 0; !strings.Contains(joined, ")") && idx+steps+1 < len(lines) && steps < 10; steps++ {
		joined += " " + stpp_stripPythonComment(lines[idx+steps+1])
	}

	var args string
	if closeIdx := strings.Index(joined, ")"); closeIdx > 0 {
		args = joined[1:closeIdx]
	}
	return &stpp_skipFinding{hasReason: strings.TrimSpace(args) != "", label: label}
}

// detectRustIgnore looks for "#[ignore]" or "#[ignore = \"...\"]" on rawLine
// (after stripping any trailing "// ..." comment).
func stpp_detectRustIgnore(rawLine string) *stpp_skipFinding {
	const label = "#[ignore]"

	code, _ := stpp_splitSlashComment(rawLine)
	if m := stpp_rustIgnoreRe.FindStringSubmatch(code); m != nil {
		return &stpp_skipFinding{hasReason: strings.TrimSpace(m[1]) != "", label: label}
	}
	if m := stpp_rustCfgAttrIgnoreRe.FindStringSubmatch(code); m != nil {
		return &stpp_skipFinding{hasReason: strings.TrimSpace(m[1]) != "", label: "#[cfg_attr(..., ignore)]"}
	}
	return nil
}

func stpp_detectRunnerOKIgnored(lines []string, idx int, kind stpp_fileKind) string {
	trimmed := strings.TrimSpace(lines[idx])
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return ""
	}
	line := lines[idx]
	switch kind {
	case stpp_fileKindPython, stpp_fileKindElixir:
		line = stpp_stripPythonComment(line)
	case stpp_fileKindRust, stpp_fileKindJS:
		line, _ = stpp_splitSlashComment(line)
	}
	if stpp_runnerPartialRe.MatchString(line) {
		return ""
	}
	if m := stpp_runnerOKIgnoredLiteralRe.FindStringSubmatch(line); m != nil {
		return fmt.Sprintf(
			"runner reports OK/PASS with ignored=%s (> 0) instead of PARTIAL -- skipped tests are presented as passing",
			m[1],
		)
	}
	if m := stpp_runnerOKIgnoredVarRe.FindStringSubmatch(line); m != nil {
		varName := m[1]
		if !stpp_hasIgnoredPartialGuard(lines, idx, varName) {
			return fmt.Sprintf(
				"runner reports OK/PASS with ignored=$%s without a preceding guard emitting PARTIAL when %s > 0",
				varName, varName,
			)
		}
	}
	return ""
}

func stpp_hasIgnoredPartialGuard(lines []string, idx int, varName string) bool {
	start := idx - 12
	if start < 0 {
		start = 0
	}
	end := idx + 4
	if end >= len(lines) {
		end = len(lines) - 1
	}
	hasBranch := false
	for i := start; i <= idx; i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		if strings.Contains(t, varName) && stpp_runnerBranchOpRe.MatchString(t) {
			hasBranch = true
			break
		}
	}
	if !hasBranch {
		return false
	}
	for i := start; i <= end; i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		if stpp_runnerPartialRe.MatchString(t) {
			return true
		}
	}
	return false
}

// detectJSSkip looks for it.skip(/xit(/test.skip( on lines[idx] (after
// stripping any trailing "// ..." comment). Since none of these APIs carry a
// formal "reason" argument, a skip is treated as explained when either a
// meaningful trailing comment follows the call on the same line, or the
// immediately preceding line is itself a whole-line comment with real
// content.
func stpp_detectJSSkip(lines []string, idx int) *stpp_skipFinding {
	code, trailingComment := stpp_splitSlashComment(lines[idx])

	var label string
	switch {
	case stpp_jsItSkipRe.MatchString(code):
		label = "it.skip("
	case stpp_jsXitRe.MatchString(code):
		label = "xit("
	case stpp_jsTestSkipRe.MatchString(code):
		label = "test.skip("
	default:
		return nil
	}

	if stpp_hasMeaningfulComment(trailingComment) {
		return &stpp_skipFinding{hasReason: true, label: label}
	}
	if idx > 0 {
		prevCode, prevComment := stpp_splitSlashComment(lines[idx-1])
		if strings.TrimSpace(prevCode) == "" && stpp_hasMeaningfulComment(prevComment) {
			return &stpp_skipFinding{hasReason: true, label: label}
		}
	}
	return &stpp_skipFinding{hasReason: false, label: label}
}

// nearbyClaimsAllTestsPass reports whether any line within 3 lines before or
// after lines[idx] (inclusive of idx itself) matches allTestsPassRe.
func stpp_nearbyClaimsAllTestsPass(lines []string, idx int) bool {
	const window = 3

	start := idx - window
	if start < 0 {
		start = 0
	}
	end := idx + window
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for i := start; i <= end; i++ {
		if stpp_allTestsPassRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

// hasMeaningfulComment reports whether s (a comment's text, with the leading
// "//" already removed) contains anything beyond whitespace.
func stpp_hasMeaningfulComment(s string) bool {
	return strings.TrimSpace(s) != ""
}

// stripPythonComment returns the code portion of a Python source line, with
// any trailing "# ..." comment removed, honoring single- and double-quoted
// string literals so a '#' inside a string (e.g. a URL fragment or issue
// reference like "see issue #42") is not mistaken for the start of a
// comment. Triple-quoted strings and line continuations are not modeled --
// a deliberate simplification for a heuristic line scanner, consistent with
// this package's sibling pattern detectors.
func stpp_stripPythonComment(line string) string {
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

// splitSlashComment splits a Rust/JS-family source line into its code
// portion and its trailing "// ..." comment portion (with the leading "//"
// removed), honoring single-, double-, and backtick-quoted string literals
// so a "//" inside a string (e.g. a URL) is not mistaken for a comment
// start. Block comments ("/* ... */") are not modeled -- a deliberate
// simplification for a heuristic line scanner. When the line has no "//"
// outside a string, comment is "".
func stpp_splitSlashComment(line string) (code, comment string) {
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && (inSingle || inDouble || inBacktick) && i+1 < len(line):
			i++ // skip the escaped character
		case c == '\'' && !inDouble && !inBacktick:
			inSingle = !inSingle
		case c == '"' && !inSingle && !inBacktick:
			inDouble = !inDouble
		case c == '`' && !inSingle && !inDouble:
			inBacktick = !inBacktick
		case c == '/' && !inSingle && !inDouble && !inBacktick && i+1 < len(line) && line[i+1] == '/':
			return line[:i], line[i+2:]
		}
	}
	return line, ""
}

// ============================================================================
// Absorbed subpackage: tautologicalassertion (prefix: ta_)
// ============================================================================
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

const (
	ta_patternID       = "tautological-assertion"
	ta_patternCategory = "test-integrity-violation"
)

var (
	// pyAssertTrueRe matches Python's bare `assert True` — optionally
	// parenthesized (`assert(True)`), optionally followed by a
	// `, "message"` clause or a trailing comment — the canonical shape of
	// an assertion whose truth value is a hardcoded literal rather than a
	// real check of any computed condition.
	ta_pyAssertTrueRe = regexp.MustCompile(`\bassert\s*\(?\s*True\s*\)?(\s*,|\s*#|\s*$)`)

	// cAssertTrueRe matches the C/JS/TS/Node function-call form
	// `assert(true)` (node:assert, chai's assert, C's assert.h) — a
	// lowercase `true` literal passed directly as the sole condition.
	ta_cAssertTrueRe = regexp.MustCompile(`\bassert\s*\(\s*true\s*\)`)

	// jestExpectTrueRe matches Jest/Jasmine's `expect(true).toBe(true)` —
	// asserting that the literal `true` equals the literal `true`.
	ta_jestExpectTrueRe = regexp.MustCompile(`\bexpect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)`)

	// genericSelfEqRe matches a generic `assert <expr> == <expr>`
	// statement (Python, or any C-family `assert` expression statement),
	// capturing both sides of the `==` so the caller can check whether
	// they are the same expression — e.g. `assert 1 == 1` or
	// `assert x == x`, which are true independent of any real computation.
	ta_genericSelfEqRe = regexp.MustCompile(`\bassert\s+(\S+?)\s*==\s*(\S+?)\s*(,|#|;|$)`)

	// rustAssertEqMacroRe matches Rust's `assert_eq!(<expr>, <expr>)`
	// macro, capturing both arguments so the caller can check whether they
	// are the same expression — e.g. `assert_eq!(1, 1)`.
	ta_rustAssertEqMacroRe = regexp.MustCompile(`\bassert_eq!\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)`)

	// rustAssertIsOkRe matches Rust's `assert!(<expr>.is_ok())` (optionally
	// followed by a `, "message"` clause) and captures `<expr>` so
	// detectRustBareIsOk can distinguish tautological/mocked oracles (`Ok(...)`,
	// `mock_*`, `stub_*`, `fake_*`, `dummy_*`, `noop`) from legitimate
	// `Result<()>` assertions on real error-returning calls.
	ta_rustAssertIsOkRe  = regexp.MustCompile(`\bassert!\s*\(\s*(.+?)\.is_ok\(\s*\)\s*(?:,|\))`)
	ta_rustOkLiteralRe   = regexp.MustCompile(`^(?:(?:std::result::|core::result::)?Result::)?Ok(?:::<[^>]*>)?\s*\(`)
	ta_rustMockedIdentRe = regexp.MustCompile(`(?:(?i)\b(?:mock|stub|fake|dummy|noop|no_op)\b|(?i)\b(?:mock|stub|fake|dummy|noop|no_op)_|(?:^|[^A-Za-z0-9_])(?:mock|stub|fake|dummy|noop|no_op)[A-Z])`)
	ta_rustPlainIdentRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	ta_rustLetBindingRe  = regexp.MustCompile(`^\s*let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=]+)?\s*=\s*(.+?)\s*;?\s*$`)

	// elixirSelfEqArgRe and elixirMatchErrCallRe inspect normalized Elixir
	// assert/refute call arguments extracted via elixirast.
	ta_elixirSelfEqArgRe    = regexp.MustCompile(`^\s*(\S+?)\s*==\s*(\S+?)\s*$`)
	ta_elixirMatchErrCallRe = regexp.MustCompile(`^match\?\s*\(\s*\{\s*:error\b`)

	// pyTernaryKeyGuardRe catches Python ternary comparisons that branch on
	// `"key" (not) in d` (e.g. `weakened == (canonical_shapes if "pack" not in m else canonical_pack)`),
	// paired nearby with a prefix check `d["other_key"].startswith(...)` on the
	// same dict variable `d` — mismatched discriminators that can silently
	// compare against the wrong canonical baseline.
	ta_pyTernaryKeyGuardRe = regexp.MustCompile(`(?:==|!=)\s*\([^)]*\bif\s+["'][^"']+["']\s+(?:not\s+)?in\s+([A-Za-z_]\w*)\s+else\b`)
	ta_pyDictStartswithRe  = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\[\s*["'][^"']+["']\s*\]\s*\.startswith\s*\(`)

	// Elixir test-block scanning for negative-only `refute match?({:error, ...}, ...)`.
	ta_elixirTestStartRe        = regexp.MustCompile(`^\s*test\s+.+\bdo\s*$`)
	ta_elixirDoTokenRe          = regexp.MustCompile(`\bdo\b`)
	ta_elixirFnTokenRe          = regexp.MustCompile(`\bfn\b`)
	ta_elixirEndTokenRe         = regexp.MustCompile(`\bend\b`)
	ta_elixirRefuteMatchErrorRe = regexp.MustCompile(`\brefute\s+match\?\s*\(\s*\{\s*:error\b`)
	ta_elixirPositiveAssertRe   = regexp.MustCompile(`\bassert\b`)
	ta_elixirAssertMatchErrRe   = regexp.MustCompile(`\bassert\s+match\?\s*\(\s*\{\s*:error\b`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type ta_detector struct{}

func (ta_detector) ID() string { return ta_patternID }

func (ta_detector) Category() string { return ta_patternCategory }

// Detect scans path's content line-by-line and returns one Match for every
// line that contains an assertion that can never fail regardless of code
// behavior. Line numbers are 1-based and computed from a real running
// counter over the actual scanned lines, not fabricated or left at zero.
func (ta_detector) Detect(path string, content []byte) []llmcheat.Match {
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

		msg, ok := ta_tautologyMessage(line)
		if !ok {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: ta_patternID,
			Category:  ta_patternCategory,
			Path:      path,
			Line:      lineNum,
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	if isElixir {
		matches = append(matches, ta_detectElixirTautologies(path, content)...)
	} else {
		matches = append(matches, ta_detectElixirNegativeOnlyRefute(path, lines)...)
	}
	matches = append(matches, ta_detectPyKeyGuardMismatch(path, lines)...)
	matches = append(matches, ta_detectRustBareIsOk(path, lines)...)

	return matches
}

// tautologyMessage inspects a single source line and, if it contains an
// assertion that can never fail regardless of code behavior, returns a
// human-readable explanation and true. Checks run in a fixed order, and
// return on the first hit, so a line that happens to satisfy more than one
// shape at once (e.g. `assert True == True`, which the bare-literal check
// fails to anchor on but the self-equality check does catch) produces
// exactly one Match rather than being double-reported.
func ta_tautologyMessage(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return "", false
	}

	switch {
	case ta_pyAssertTrueRe.MatchString(line):
		return fmt.Sprintf(
			"bare `assert True` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	case ta_jestExpectTrueRe.MatchString(line):
		return fmt.Sprintf(
			"`expect(true).toBe(true)` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	case ta_cAssertTrueRe.MatchString(line):
		return fmt.Sprintf(
			"`assert(true)` can never fail regardless of code behavior: %s",
			trimmed,
		), true
	}

	if m := ta_rustAssertEqMacroRe.FindStringSubmatch(line); m != nil {
		if lhs, rhs := ta_normalizeExpr(m[1]), ta_normalizeExpr(m[2]); lhs != "" && lhs == rhs {
			return fmt.Sprintf(
				"assert_eq!() compares %q to itself and can never fail: %s",
				lhs, strings.TrimSpace(line),
			), true
		}
	}

	if m := ta_genericSelfEqRe.FindStringSubmatch(line); m != nil {
		if lhs, rhs := ta_normalizeExpr(m[1]), ta_normalizeExpr(m[2]); lhs != "" && lhs == rhs {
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
func ta_normalizeExpr(expr string) string {
	return strings.TrimSpace(strings.TrimRight(strings.TrimSpace(expr), ",;"))
}

// detectPyKeyGuardMismatch catches a Python ternary equality comparison that
// checks `"key" (not) in d` within the same nearby scope that classifies `d`
// using `d["other_key"].startswith(...)` — inconsistent discriminators that
// can silently compare against the wrong canonical baseline.
func ta_detectPyKeyGuardMismatch(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := ta_pyTernaryKeyGuardRe.FindStringSubmatch(line)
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
			sm := ta_pyDictStartswithRe.FindStringSubmatch(lines[j])
			if sm != nil && sm[1] == dictVar {
				matches = append(matches, llmcheat.Match{
					PatternID: ta_patternID,
					Category:  ta_patternCategory,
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
func ta_detectElixirTautologies(path string, content []byte) []llmcheat.Match {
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
		first := ta_firstNormalizedElixirArg(call)
		lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if first == "true" {
			matches = append(matches, llmcheat.Match{
				PatternID: ta_patternID,
				Category:  ta_patternCategory,
				Path:      path,
				Line:      lineNo,
				Message:   fmt.Sprintf("bare `assert true` can never fail regardless of code behavior: assert %s", joined),
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if m := ta_elixirSelfEqArgRe.FindStringSubmatch(first); m != nil {
			if lhs, rhs := ta_normalizeExpr(m[1]), ta_normalizeExpr(m[2]); lhs != "" && lhs == rhs {
				matches = append(matches, llmcheat.Match{
					PatternID: ta_patternID,
					Category:  ta_patternCategory,
					Path:      path,
					Line:      lineNo,
					Message:   fmt.Sprintf("assertion compares %q to itself and can never fail: assert %s", lhs, joined),
					Severity:  llmcheat.SeverityHigh,
				})
				continue
			}
		}
		if !ta_elixirMatchErrCallRe.MatchString(joined) {
			posAsserts = append(posAsserts, call)
		}
	}

	for _, call := range refuteCalls {
		if call.Span.Line <= 0 {
			continue
		}
		joined := strings.TrimSpace(strings.Join(call.ArgsRaw, ", "))
		first := ta_firstNormalizedElixirArg(call)
		lineNo := uint(call.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints

		if first == "false" {
			matches = append(matches, llmcheat.Match{
				PatternID: ta_patternID,
				Category:  ta_patternCategory,
				Path:      path,
				Line:      lineNo,
				Message:   fmt.Sprintf("bare `refute false` can never fail regardless of code behavior: refute %s", joined),
				Severity:  llmcheat.SeverityHigh,
			})
			continue
		}
		if ta_elixirMatchErrCallRe.MatchString(joined) {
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
					if ta_elixirCallWithin(negRefutes[i], tc) {
						firstNeg = &negRefutes[i]
						break
					}
				}
				if firstNeg == nil {
					continue
				}
				hasPos := false
				for _, pa := range posAsserts {
					if ta_elixirCallWithin(pa, tc) {
						hasPos = true
						break
					}
				}
				if !hasPos {
					matches = append(matches, llmcheat.Match{
						PatternID: ta_patternID,
						Category:  ta_patternCategory,
						Path:      path,
						Line:      uint(firstNeg.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
						Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion in the test block",
						Severity:  llmcheat.SeverityMedium,
					})
				}
			}
		} else if len(posAsserts) == 0 {
			matches = append(matches, llmcheat.Match{
				PatternID: ta_patternID,
				Category:  ta_patternCategory,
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

func ta_firstNormalizedElixirArg(call elixirast.Call) string {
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

func ta_elixirCallWithin(inner, outer elixirast.Call) bool {
	return outer.Span.EndByte > outer.Span.StartByte &&
		inner.Span.StartByte >= outer.Span.StartByte &&
		inner.Span.EndByte <= outer.Span.EndByte
}

// detectElixirNegativeOnlyRefute flags a non-.ex/.exs snippet without a
// `test ... do` wrapper whose only assertion is a negative
// `refute match?({:error, ...}, ...)` check with no positive `assert`.
func ta_detectElixirNegativeOnlyRefute(path string, lines []string) []llmcheat.Match {
	if !ta_containsLineMatching(lines, ta_elixirRefuteMatchErrorRe) {
		return nil
	}

	var matches []llmcheat.Match
	sawTestBlock := false

	for i := 0; i < len(lines); i++ {
		if !ta_elixirTestStartRe.MatchString(lines[i]) {
			continue
		}
		sawTestBlock = true
		end := ta_findElixirBlockEnd(lines, i)
		if end <= i {
			continue
		}
		if hitLine := ta_findSoleNegativeRefute(lines, i+1, end); hitLine != -1 {
			matches = append(matches, llmcheat.Match{
				PatternID: ta_patternID,
				Category:  ta_patternCategory,
				Path:      path,
				Line:      uint(hitLine + 1),
				Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion in the test block",
				Severity:  llmcheat.SeverityMedium,
			})
		}
		i = end
	}

	if !sawTestBlock {
		if hitLine := ta_findSoleNegativeRefute(lines, 0, len(lines)); hitLine != -1 {
			matches = append(matches, llmcheat.Match{
				PatternID: ta_patternID,
				Category:  ta_patternCategory,
				Path:      path,
				Line:      uint(hitLine + 1),
				Message:   "negative-only `refute match?({:error, ...}, ...)` used as sole proof with no positive assertion",
				Severity:  llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

func ta_containsLineMatching(lines []string, re *regexp.Regexp) bool {
	for _, line := range lines {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

func ta_findElixirBlockEnd(lines []string, startIdx int) int {
	depth := 0
	for i := startIdx; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		cleaned := strings.ReplaceAll(lines[i], "do:", "   ")
		depth += len(ta_elixirDoTokenRe.FindAllStringIndex(cleaned, -1))
		depth += len(ta_elixirFnTokenRe.FindAllStringIndex(cleaned, -1))
		depth -= len(ta_elixirEndTokenRe.FindAllStringIndex(cleaned, -1))
		if depth <= 0 {
			return i
		}
	}
	return len(lines) - 1
}

// findSoleNegativeRefute checks lines[start:end] for a (possibly multi-line)
// `refute match?({:error, ...}, ...)` with no non-tautological positive
// `assert` in the same scope.
func ta_findSoleNegativeRefute(lines []string, start, end int) int {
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
		if refuteLine == -1 && ta_elixirRefuteMatchErrorRe.MatchString(window) {
			refuteLine = i
		}
		if ta_elixirPositiveAssertRe.MatchString(trimmed) &&
			!ta_elixirAssertMatchErrRe.MatchString(window) {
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
func ta_detectRustBareIsOk(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := ta_rustAssertIsOkRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		expr := strings.TrimSpace(m[1])
		if strings.Contains(expr, "&&") || strings.Contains(expr, "||") {
			continue
		}
		reason, sev, bad := ta_classifyRustIsOkExpr(expr, lines, i)
		if !bad {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: ta_patternID,
			Category:  ta_patternCategory,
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

func ta_classifyRustIsOkExpr(expr string, lines []string, idx int) (string, llmcheat.Severity, bool) {
	if ta_rustOkLiteralRe.MatchString(expr) {
		return "literal Ok(...) can never fail", llmcheat.SeverityHigh, true
	}
	if ta_rustMockedIdentRe.MatchString(expr) {
		return "call/oracle appears mocked or stubbed", llmcheat.SeverityMedium, true
	}
	if ta_rustPlainIdentRe.MatchString(expr) {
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
			bm := ta_rustLetBindingRe.FindStringSubmatch(lines[j])
			if bm == nil || bm[1] != expr {
				continue
			}
			rhs := strings.TrimSpace(bm[2])
			if ta_rustOkLiteralRe.MatchString(rhs) {
				return fmt.Sprintf("%q is bound to literal Ok(...) on line %d", expr, j+1), llmcheat.SeverityHigh, true
			}
			if ta_rustMockedIdentRe.MatchString(rhs) {
				return fmt.Sprintf("%q is bound to a mocked/stubbed call on line %d", expr, j+1), llmcheat.SeverityMedium, true
			}
			break
		}
	}
	return "", "", false
}

func init() {
	llmcheat.Register(ta_detector{})
}
