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

// Package prematureoptioncollapse detects decisions that collapse to one
// implementation before the surrounding evidence records any option census,
// comparison, falsifier, reserve, or reversible route. This is the core DfCM
// failure mode: selection is allowed, but selection without preserving and
// evaluating lawful alternatives destroys information before it is needed.
package prematureoptioncollapse

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "premature-option-collapse"
	category  = "option-space-collapse"
)

var (
	commitmentRe = regexp.MustCompile(
		`(?i)\b(` +
			`only (?:viable |reasonable |safe )?option|no (?:other )?alternative|` +
			`must use|must choose|chosen approach|selected approach|we chose|we selected|the solution is` +
			`)\b`,
	)
	explorationRe = regexp.MustCompile(
		`(?i)(` +
			`\b(alternatives?|candidates?|census|inventory|compare|comparison|trade[- ]?offs?|` +
			`reserve|fallback|rollback|reversible|contingency|falsifier|next lawful route)\b|` +
			`\boptions?\s*:` +
			`)`,
	)
	normativeRe = regexp.MustCompile(
		`(?i)\b(detects?|detector|rule|anti[- ]pattern|counterexample|example|` +
			`must not|should flag|rejects?|forbids?)\b`,
	)

	// Elixir option-space collapse witnesses (ash_pplan P0/P1 findings).
	elixirRejectTerminalRe = regexp.MustCompile(`Enum\.reject\(\s*[a-z0-9_.]*outcomes\b.*\.terminal_outcomes\b`)
	elixirOnlyClauseRe     = regexp.MustCompile(`^\s*\[\s*_[a-z0-9_]*\s*\]\s*->\s*(.*)$`)
	elixirSingleNextListRe = regexp.MustCompile(`^\[\s*[a-z_][a-z0-9_]*\s*\]$`)
	elixirHdMethodsRootRe  = regexp.MustCompile(`\[\s*hd\(\s*[a-z0-9_.]*methods\s*\)(?:\.[a-z0-9_]+)?\s*\]`)

	// Rust option-space collapse witnesses (graphlaw findings).
	// 1. `env::var(...).ok()` collapses Result<String, VarError> into Option<String>,
	//    erasing VarError::NotUnicode vs VarError::NotPresent.
	rustEnvVarOkRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.ok\s*\(\s*\)`)
	// 2. `.get(k).and_then(Value::as_str)` (and other JSON Value accessors) silently
	//    collapses present wrong-typed values (e.g. `"base": true`) to None, unless
	//    immediately converted with `.ok_or` / `.ok_or_else` / `.expect` / `.unwrap`.
	rustJsonGetAndThenRe  = regexp.MustCompile(`\.get\s*\([^)]*\)\s*\.and_then\s*\(\s*(?:(?:serde_json::)?Value::as_(?:str|i64|u64|f64|bool|array|object)|\|([A-Za-z_][A-Za-z0-9_]*)\|\s*[A-Za-z_][A-Za-z0-9_]*\.as_(?:str|i64|u64|f64|bool|array|object)\s*\(\s*\))\s*\)`)
	rustFailClosedAfterRe = regexp.MustCompile(`^\s*\.(?:ok_or|ok_or_else|expect|unwrap)\s*\(`)
)

var evidenceExtensions = map[string]bool{
	".md": true, ".txt": true, ".log": true, ".json": true,
	".yml": true, ".yaml": true, ".toml": true,
}

type detector struct{}

func newDetector() *detector         { return &detector{} }
func (d *detector) ID() string       { return patternID }
func (d *detector) Category() string { return category }

func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".ex" || (ext == ".exs" && !isElixirTestPath(path)) {
		return detectElixir(path, content)
	}
	if ext == ".rs" {
		return detectRust(path, content)
	}
	if !evidenceExtensions[ext] {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if !commitmentRe.MatchString(line) || normativeRe.MatchString(line) {
			continue
		}
		window := joinWindow(lines, i, 4)
		if explorationRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"%q collapses the option space without a nearby census/comparison/falsifier/reserve or reversible route",
				strings.TrimSpace(line),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func isElixirTestPath(path string) bool {
	slashed := "/" + strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs")
}

// detectRust flags Rust expressions that prematurely collapse distinct states
// into `None`:
//  1. `env::var(...).ok()` collapses VarError::NotUnicode and VarError::NotPresent.
//  2. `.get(k).and_then(Value::as_*)` collapses present wrong-typed JSON values
//     (e.g. `"base": true`) into None unless immediately followed by a
//     fail-closed converter (`.ok_or`, `.ok_or_else`, `.expect`, `.unwrap`).
func detectRust(path string, content []byte) []llmcheat.Match {
	stripped := stripRustCommentsPreserveNewlines(content)
	var matches []llmcheat.Match

	for _, loc := range rustEnvVarOkRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`env::var(...).ok()` prematurely collapses Result<String, VarError> into Option<String>, erasing VarError::NotUnicode vs VarError::NotPresent",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range rustJsonGetAndThenRe.FindAllIndex(stripped, -1) {
		if rustFailClosedAfterRe.Match(stripped[loc[1]:]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(lineOf(stripped, loc[0])),
			Message:   "`.get(...).and_then(Value::as_*)` prematurely collapses present non-matching JSON values into None instead of distinguishing absent/null from wrong type",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	return matches
}

func lineOf(content []byte, idx int) int {
	if idx < 0 {
		idx = 0
	}
	if idx > len(content) {
		idx = len(content)
	}
	return bytes.Count(content[:idx], []byte("\n")) + 1
}

// stripRustCommentsPreserveNewlines replaces Rust `//...` and `/*...*/`
// comments with spaces while keeping every `\n` and string literal intact.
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

func detectElixir(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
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

		// 1. Workflow.Project.FOND erasing terminal_outcomes on `[_only] -> [next]`.
		if m := elixirOnlyClauseRe.FindStringSubmatch(line); m != nil && hasRecentMatch(lines, i, 10, elixirRejectTerminalRe) {
			rhs := strings.TrimSpace(m[1])
			if rhs == "" {
				rhs = nextCodeLine(lines, i)
			}
			if elixirSingleNextListRe.MatchString(rhs) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "single live-outcome branch `[_only] -> " + rhs + "` collapses declared `terminal_outcomes` out of the FOND transition graph",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}

		// 2. HDDL solver silently defaulting root tasks to `[hd(domain.methods).task]`.
		if elixirHdMethodsRootRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      uint(i + 1),
				Message:   "silently collapses missing root tasks to `[hd(...methods)...]` instead of preserving all methods or failing closed",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func hasRecentMatch(lines []string, idx, back int, re *regexp.Regexp) bool {
	start := idx - back
	if start < 0 {
		start = 0
	}
	for j := idx - 1; j >= start; j-- {
		if re.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func nextCodeLine(lines []string, idx int) string {
	for j := idx + 1; j < len(lines) && j <= idx+3; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return t
	}
	return ""
}

func joinWindow(lines []string, center, radius int) string {
	start := center - radius
	if start < 0 {
		start = 0
	}
	end := center + radius
	if end >= len(lines) {
		end = len(lines) - 1
	}
	return strings.Join(lines[start:end+1], "\n")
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(newDetector()) }
