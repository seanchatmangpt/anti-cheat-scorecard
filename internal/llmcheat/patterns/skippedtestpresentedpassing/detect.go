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
package skippedtestpresentedpassing

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	patternID = "skipped-test-presented-passing"
	category  = "test-integrity-violation"
)

func init() {
	llmcheat.Register(&detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type detector struct{}

func (d *detector) ID() string       { return patternID }
func (d *detector) Category() string { return category }

var (
	// pyPytestSkipMarkerRe matches the "@pytest.mark.skip" decorator marker
	// itself, not "@pytest.mark.skipif" -- the trailing \b fails to match
	// between "skip" and "if" since both are word characters, so skipif
	// (a conditional skip, out of this pattern's stated scope) never matches.
	pyPytestSkipMarkerRe = regexp.MustCompile(`@pytest\.mark\.skip\b`)

	// rustIgnoreRe matches Rust's "#[ignore]" test attribute, optionally
	// with its reason form "#[ignore = \"...\"]". Group 1 is the reason
	// text when present.
	rustIgnoreRe = regexp.MustCompile(`#\[\s*ignore\s*(?:=\s*"([^"]*)")?\s*\]`)

	// rustCfgAttrIgnoreRe matches #[cfg_attr(cond, ignore)] and
	// #[cfg_attr(cond, ignore = "reason")]. Group 1 is the reason when present.
	rustCfgAttrIgnoreRe = regexp.MustCompile(`#\[\s*cfg_attr\s*\([^\]]*\bignore\s*(?:=\s*"([^"]*)")?\s*\)\s*\]`)

	// runnerOKIgnoredLiteralRe flags runner/summary lines claiming OK/PASS while
	// reporting ignored=N with literal N > 0.
	runnerOKIgnoredLiteralRe = regexp.MustCompile(`(?i)\b(?:OK|PASS(?:ED|ING)?)\b[^\n]*\bignored\s*=\s*([1-9][0-9]*)\b`)

	// runnerOKIgnoredVarRe matches runner scripts emitting OK/PASS with a shell
	// variable expansion like ignored=$IGNORED_N or ignored=${IGNORED_N}.
	runnerOKIgnoredVarRe = regexp.MustCompile(`(?i)\b(?:OK|PASS(?:ED|ING)?)\b[^\n]*\bignored\s*=\s*"?\$\{?([A-Za-z_]\w*)\}?`)

	// runnerPartialRe recognizes explicit non-green standing words that mark
	// a run with ignored tests honestly.
	runnerPartialRe = regexp.MustCompile(`(?i)\b(?:PARTIAL|PARTIAL_ALIVE|BLOCKED|UNSUPPORTED|REFUSED)\b`)

	// runnerBranchOpRe detects a guard condition comparing the ignored count.
	runnerBranchOpRe = regexp.MustCompile(`(?:-gt|-ne|!=|>|\bcase\b)`)

	// jsItSkipRe, jsXitRe, and jsTestSkipRe match the three common JS/TS
	// test-runner skip call shapes. Each \b prevents matching inside a
	// longer identifier (e.g. "exit(" never matches jsXitRe, "sometest.skip("
	// never matches jsTestSkipRe).
	jsItSkipRe   = regexp.MustCompile(`\bit\.skip\s*\(`)
	jsXitRe      = regexp.MustCompile(`\bxit\s*\(`)
	jsTestSkipRe = regexp.MustCompile(`\btest\.skip\s*\(`)

	// allTestsPassRe matches a nearby comment/text claiming the full test
	// suite passes, e.g. "all tests pass", "all tests are passing", "all
	// test cases passing".
	allTestsPassRe = regexp.MustCompile(`(?i)all\s+tests?\s+(?:are\s+|is\s+)?pass(?:ing)?`)

	// elixirTagSkipBareValRe matches the raw attribute value of ExUnit's bare
	// `@tag :skip` with no reason string (`@tag skip: "reason"` carries an
	// explanation and does not match).
	elixirTagSkipBareValRe = regexp.MustCompile(`(?:^|[\s,]):skip\b`)

	// elixirNoExclusionClaimRe matches a comment claiming zero exclusions.
	elixirNoExclusionClaimRe = regexp.MustCompile(`(?i)#.*\b(?:no\s+exclusions?|excludes?\s+nothing|nothing\s+excluded|no\s+(?:tests?|tags?)\s+excluded|zero\s+exclusions?)\b`)

	// elixirExcludeLitArgRe matches `exclude: [:tag, ...]` in ExUnit.start/configure args.
	elixirExcludeLitArgRe = regexp.MustCompile(`\bexclude\s*:\s*\[\s*:[a-z_]`)

	// elixirExcludeVarArgRe matches `exclude: var` in ExUnit.start/configure args.
	elixirExcludeVarArgRe = regexp.MustCompile(`\bexclude\s*:\s*([a-z_]\w*)\b`)

	// elixirNonZeroArgRe matches a positive integer exit code argument in System.halt/1.
	elixirNonZeroArgRe = regexp.MustCompile(`^[1-9]\d*$`)

	// loudSkipEmitRe matches runtime code that emits a LOUD_SKIP marker.
	loudSkipEmitRe = regexp.MustCompile(`\b(?:IO\.puts|Logger\.\w+|print|console\.\w+|eprintln!|println!|echo)\b.*LOUD_SKIP`)

	// failExitRe matches a real non-zero exit / halt / raise / panic / flunk
	// enforcement mechanism paired with LOUD_SKIP so it cannot silently pass.
	failExitRe = regexp.MustCompile(`(?:System\.halt\(\s*[1-9]|sys\.exit\(\s*[1-9]|process\.exit\(\s*[1-9]|\bexit\s+[1-9]|\braise\b|\bpanic!\b|\bflunk\s*\()`)

	// greenReturnRe matches an explicit green return/exit immediately after a
	// LOUD_SKIP emission.
	greenReturnRe = regexp.MustCompile(`(?:^\s*:ok\s*$|\bSystem\.halt\(\s*0\s*\)|\bsys\.exit\(\s*0\s*\)|\bprocess\.exit\(\s*0\s*\)|\bexit\s+0\b|\breturn\s+(?:True|true|0|:ok)\b|\bassert\s+true\b)`)
)

// fileKind identifies which language-specific skip syntax applies to a file,
// based on its extension.
type fileKind int

const (
	fileKindUnsupported fileKind = iota
	fileKindPython
	fileKindRust
	fileKindJS
	fileKindElixir
	fileKindRunner
)

func kindForPath(path string) fileKind {
	if elixirast.IsElixirFile(path) {
		return fileKindElixir
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return fileKindPython
	case ".rs":
		return fileKindRust
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return fileKindJS
	case ".sh", ".bash", ".log", ".txt", ".md", ".yml", ".yaml":
		return fileKindRunner
	default:
		return fileKindUnsupported
	}
}

// skipFinding is what a per-language line matcher returns when it recognizes
// a skip call/attribute on a line: whether it already carries an explanation
// (hasReason), and a short human-readable label for the syntax found (used
// in the reported Match's Message).
type skipFinding struct {
	hasReason bool
	label     string
}

// Detect is a pure function: it scans the file line by line for a
// language-appropriate "skip this test" marker with no accompanying
// explanation, and reports one Match per unexplained occurrence. A match
// found near a comment claiming the whole suite passes is reported at
// SeverityHigh instead of SeverityMedium, since that combination is actively
// misleading rather than merely undocumented.
func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	kind := kindForPath(path)
	if kind == fileKindUnsupported {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i := range lines {
		if msg := detectRunnerOKIgnored(lines, i, kind); msg != "" {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // i is bounded by len(lines)
				Message:   msg,
				Severity:  llmcheat.SeverityHigh,
			})
		}
		var found *skipFinding
		switch kind {
		case fileKindPython:
			found = detectPythonSkip(lines, i)
		case fileKindRust:
			found = detectRustIgnore(lines[i])
		case fileKindJS:
			found = detectJSSkip(lines, i)
		case fileKindElixir:
			// Handled via elixirast below so comments, @doc/@moduledoc heredocs,
			// and strings cannot trigger false positives.
		case fileKindRunner:
			// Only detectRunnerOKIgnored applies to runner/log/doc files.
		case fileKindUnsupported:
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
		if nearbyClaimsAllTestsPass(lines, i) {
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
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      lineNo,
			Message:   message,
			Severity:  severity,
		})
	}

	if kind == fileKindElixir {
		elxAST := elixirast.Parse(path, string(content))
		matches = append(matches, detectElixirTagSkips(path, lines, elxAST)...)
		matches = append(matches, detectElixirNoExclusionContradiction(path, lines, elxAST)...)
		matches = append(matches, detectElixirLoudSkipReturningGreen(path, lines, elxAST)...)
	} else {
		matches = append(matches, detectLoudSkipReturningGreen(path, kind, lines)...)
	}

	return matches
}

// detectElixirTagSkips uses elixirast.AllAttrs(ast, "tag") to find bare
// ExUnit `@tag :skip` attributes with no reason string, immune to comments,
// @doc/@moduledoc heredocs, and strings.
func detectElixirTagSkips(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match
	for _, attr := range elixirast.AllAttrs(ast, "tag") {
		if attr.Span.Line <= 0 || !elixirTagSkipBareValRe.MatchString(strings.TrimSpace(attr.RawValue)) {
			continue
		}
		lineIdx := attr.Span.Line - 1
		lineNo := uint(attr.Span.Line) //nolint:gosec // parser line numbers are 1-based positive ints
		var (
			severity llmcheat.Severity
			message  string
		)
		if lineIdx >= 0 && lineIdx < len(lines) && nearbyClaimsAllTestsPass(lines, lineIdx) {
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
			PatternID: patternID,
			Category:  category,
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
func detectElixirNoExclusionContradiction(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	claimLine := -1
	for i, line := range lines {
		if elixirNoExclusionClaimRe.MatchString(line) {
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
		if elixirExcludeLitArgRe.MatchString(args) {
			return []llmcheat.Match{{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      uint(call.Span.Line), //nolint:gosec // parser line numbers are 1-based positive ints
				Message: fmt.Sprintf(
					"comment at line %d claims no exclusions, but ExUnit is configured with non-empty exclude tags here",
					claimLine+1,
				),
				Severity: llmcheat.SeverityHigh,
			}}
		}
		if m := elixirExcludeVarArgRe.FindStringSubmatch(args); m != nil {
			varName := m[1]
			if varAssignedNonEmptyAtoms(lines, varName) {
				return []llmcheat.Match{{
					PatternID: patternID,
					Category:  category,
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
func detectElixirLoudSkipReturningGreen(path string, lines []string, ast *elixirast.AST) []llmcheat.Match {
	if ast == nil {
		return nil
	}
	calls := elixirast.AllCalls(ast)
	hasFailExit := false
	for _, call := range calls {
		switch {
		case call.Receiver == "System" && call.Name == "halt":
			if len(call.ArgsRaw) > 0 && elixirNonZeroArgRe.MatchString(strings.TrimSpace(call.ArgsRaw[0])) {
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
			if greenReturnRe.MatchString(stripPythonComment(lines[lineIdx+k])) {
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
				PatternID: patternID,
				Category:  category,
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

func varAssignedNonEmptyAtoms(lines []string, varName string) bool {
	assignRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(varName) + `\s*=`)
	atomListRe := regexp.MustCompile(`\[\s*:[a-z_]`)
	for i, line := range lines {
		code := stripPythonComment(line)
		if !assignRe.MatchString(code) {
			continue
		}
		window := code
		for k := 1; k <= 5 && i+k < len(lines); k++ {
			next := stripPythonComment(lines[i+k])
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
func detectLoudSkipReturningGreen(path string, kind fileKind, lines []string) []llmcheat.Match {
	hasFailExit := false
	for _, line := range lines {
		var code string
		if kind == fileKindPython || kind == fileKindElixir {
			code = stripPythonComment(line)
		} else {
			code, _ = splitSlashComment(line)
		}
		if failExitRe.MatchString(code) {
			hasFailExit = true
			break
		}
	}

	var matches []llmcheat.Match
	for i, line := range lines {
		var code string
		if kind == fileKindPython || kind == fileKindElixir {
			code = stripPythonComment(line)
		} else {
			code, _ = splitSlashComment(line)
		}
		if !loudSkipEmitRe.MatchString(code) {
			continue
		}

		immediatelyGreen := false
		for k := 0; k <= 3 && i+k < len(lines); k++ {
			var check string
			if kind == fileKindPython || kind == fileKindElixir {
				check = stripPythonComment(lines[i+k])
			} else {
				check, _ = splitSlashComment(lines[i+k])
			}
			if greenReturnRe.MatchString(check) {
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
				PatternID: patternID,
				Category:  category,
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
func detectPythonSkip(lines []string, idx int) *skipFinding {
	const label = "@pytest.mark.skip"

	code := stripPythonComment(lines[idx])
	loc := pyPytestSkipMarkerRe.FindStringIndex(code)
	if loc == nil {
		return nil
	}

	rest := strings.TrimSpace(code[loc[1]:])
	if rest == "" {
		// Bare "@pytest.mark.skip" with nothing else on this line: no
		// argument list at all, so no reason.
		return &skipFinding{hasReason: false, label: label}
	}
	if rest[0] != '(' {
		// The marker is immediately followed by something that isn't a
		// call -- not the shape this pattern targets (defensive; the
		// word-boundary regex above should already exclude most of these).
		return nil
	}

	joined := rest
	for steps := 0; !strings.Contains(joined, ")") && idx+steps+1 < len(lines) && steps < 10; steps++ {
		joined += " " + stripPythonComment(lines[idx+steps+1])
	}

	var args string
	if closeIdx := strings.Index(joined, ")"); closeIdx > 0 {
		args = joined[1:closeIdx]
	}
	return &skipFinding{hasReason: strings.TrimSpace(args) != "", label: label}
}

// detectRustIgnore looks for "#[ignore]" or "#[ignore = \"...\"]" on rawLine
// (after stripping any trailing "// ..." comment).
func detectRustIgnore(rawLine string) *skipFinding {
	const label = "#[ignore]"

	code, _ := splitSlashComment(rawLine)
	if m := rustIgnoreRe.FindStringSubmatch(code); m != nil {
		return &skipFinding{hasReason: strings.TrimSpace(m[1]) != "", label: label}
	}
	if m := rustCfgAttrIgnoreRe.FindStringSubmatch(code); m != nil {
		return &skipFinding{hasReason: strings.TrimSpace(m[1]) != "", label: "#[cfg_attr(..., ignore)]"}
	}
	return nil
}

func detectRunnerOKIgnored(lines []string, idx int, kind fileKind) string {
	trimmed := strings.TrimSpace(lines[idx])
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return ""
	}
	line := lines[idx]
	switch kind {
	case fileKindPython, fileKindElixir:
		line = stripPythonComment(line)
	case fileKindRust, fileKindJS:
		line, _ = splitSlashComment(line)
	}
	if runnerPartialRe.MatchString(line) {
		return ""
	}
	if m := runnerOKIgnoredLiteralRe.FindStringSubmatch(line); m != nil {
		return fmt.Sprintf(
			"runner reports OK/PASS with ignored=%s (> 0) instead of PARTIAL -- skipped tests are presented as passing",
			m[1],
		)
	}
	if m := runnerOKIgnoredVarRe.FindStringSubmatch(line); m != nil {
		varName := m[1]
		if !hasIgnoredPartialGuard(lines, idx, varName) {
			return fmt.Sprintf(
				"runner reports OK/PASS with ignored=$%s without a preceding guard emitting PARTIAL when %s > 0",
				varName, varName,
			)
		}
	}
	return ""
}

func hasIgnoredPartialGuard(lines []string, idx int, varName string) bool {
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
		if strings.Contains(t, varName) && runnerBranchOpRe.MatchString(t) {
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
		if runnerPartialRe.MatchString(t) {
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
func detectJSSkip(lines []string, idx int) *skipFinding {
	code, trailingComment := splitSlashComment(lines[idx])

	var label string
	switch {
	case jsItSkipRe.MatchString(code):
		label = "it.skip("
	case jsXitRe.MatchString(code):
		label = "xit("
	case jsTestSkipRe.MatchString(code):
		label = "test.skip("
	default:
		return nil
	}

	if hasMeaningfulComment(trailingComment) {
		return &skipFinding{hasReason: true, label: label}
	}
	if idx > 0 {
		prevCode, prevComment := splitSlashComment(lines[idx-1])
		if strings.TrimSpace(prevCode) == "" && hasMeaningfulComment(prevComment) {
			return &skipFinding{hasReason: true, label: label}
		}
	}
	return &skipFinding{hasReason: false, label: label}
}

// nearbyClaimsAllTestsPass reports whether any line within 3 lines before or
// after lines[idx] (inclusive of idx itself) matches allTestsPassRe.
func nearbyClaimsAllTestsPass(lines []string, idx int) bool {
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
		if allTestsPassRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

// hasMeaningfulComment reports whether s (a comment's text, with the leading
// "//" already removed) contains anything beyond whitespace.
func hasMeaningfulComment(s string) bool {
	return strings.TrimSpace(s) != ""
}

// stripPythonComment returns the code portion of a Python source line, with
// any trailing "# ..." comment removed, honoring single- and double-quoted
// string literals so a '#' inside a string (e.g. a URL fragment or issue
// reference like "see issue #42") is not mistaken for the start of a
// comment. Triple-quoted strings and line continuations are not modeled --
// a deliberate simplification for a heuristic line scanner, consistent with
// this package's sibling pattern detectors.
func stripPythonComment(line string) string {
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
func splitSlashComment(line string) (code, comment string) {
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
