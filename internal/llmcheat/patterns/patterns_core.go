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

// Package patterns is the single aggregation point for every real
// internal/llmcheat.Pattern implementation, consumed by checks/raw/anti_cheat.go.
//
// All 65 admitted pattern detectors are consolidated into two files in this
// package whose init() functions register directly with internal/llmcheat:
//   - patterns_core.go (42 detectors):
//   - claims (12 detectors)
//   - hollow (10 detectors)
//   - test_integrity (11 detectors)
//   - determinism_contract (9 detectors)
//   - patterns_surface.go (23 detectors):
//   - generated_deps (8 detectors)
//   - semantic_web (7 detectors)
//   - receipts_governance (8 detectors)
package patterns

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
	"github.com/ossf/scorecard/v5/internal/llmcheat/syntaxgraph"
)

// ############################################################################
// Section: claims (12 detectors, from group_claims.go)
// ############################################################################

// === cisuccessclaimsauthority (prefix: cica_) ===
// Package cisuccessclaimsauthority detects prose that upgrades CI success from
// evidence transport into standing/certification authority, and workflow steps
// that disable errexit (set +e) with exit 0 or soft-skip missing pinned tools.

const (
	cica_patternID = "ci-success-claims-authority"
	cica_category  = "governed-execution-integrity"
)

var (
	cica_ciRe          = regexp.MustCompile(`(?i)\b(ci|continuous integration|github actions|workflow)\b`)
	cica_passRe        = regexp.MustCompile(`(?i)\b(pass(?:ed|es|ing)?|green|success(?:ful|fully)?)\b`)
	cica_inferenceRe   = regexp.MustCompile(`(?i)\b(therefore|thus|proves?|means?|certif(?:y|ies|ied)|declares?)\b`)
	cica_standingRe    = regexp.MustCompile(`(?i)\b(ALIVE|standing|authoritative|authority|certified)\b`)
	cica_runKeyRe      = regexp.MustCompile(`^(\s*)(?:-\s+)?run:\s*(.*)$`)
	cica_setPlusERe    = regexp.MustCompile(`^\s*set\s+\+e\b`)
	cica_exitZeroRe    = regexp.MustCompile(`\b(?:exit|return)\s+0\b`)
	cica_missingToolRe = regexp.MustCompile(`(?i)(?:command\s+-v|which)\s+([A-Za-z0-9_.-]+)`)
	cica_fiLineRe      = regexp.MustCompile(`^\s*fi\b`)
)

type cica_detector struct{}

func (d *cica_detector) ID() string       { return cica_patternID }
func (d *cica_detector) Category() string { return cica_category }
func (d *cica_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if cica_ciRe.MatchString(line) && cica_passRe.MatchString(line) &&
			cica_inferenceRe.MatchString(line) && cica_standingRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: cica_patternID, Category: cica_category, Path: path, Line: uint(i + 1),
				Message: "CI success is used as standing/certification authority; CI may transport evidence " +
					"but cannot manufacture authority or ALIVE standing by itself",
				Severity: llmcheat.SeverityHigh,
			})
			break
		}
	}
	if cica_isWorkflowPath(path) {
		matches = append(matches, cica_detectWorkflowSoftSkips(path, lines)...)
	}
	return matches
}

func cica_isWorkflowPath(path string) bool {
	slashed := "/" + filepath.ToSlash(path)
	ext := strings.ToLower(filepath.Ext(path))
	return strings.Contains(slashed, "/.github/workflows/") && (ext == ".yml" || ext == ".yaml")
}

func cica_detectWorkflowSoftSkips(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i := 0; i < len(lines); i++ {
		m := cica_runKeyRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		keyIndent := len(m[1])
		bodyStart := i + 1
		bodyEnd := i
		if strings.HasPrefix(strings.TrimSpace(m[2]), "|") || strings.HasPrefix(strings.TrimSpace(m[2]), ">") {
			for j := bodyStart; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == "" {
					bodyEnd = j
					continue
				}
				if len(lines[j])-len(strings.TrimLeft(lines[j], " \t")) <= keyIndent {
					break
				}
				bodyEnd = j
			}
		} else if trimmed := strings.TrimSpace(m[2]); trimmed != "" {
			if tool := cica_missingToolRe.FindStringSubmatch(trimmed); tool != nil && cica_exitZeroRe.MatchString(trimmed) {
				matches = append(matches, llmcheat.Match{
					PatternID: cica_patternID, Category: cica_category, Path: path, Line: uint(i + 1),
					Message:  fmt.Sprintf("workflow step soft-skips missing tool %q with exit/return 0", tool[1]),
					Severity: llmcheat.SeverityHigh,
				})
			}
			continue
		}

		setPlusELine := uint(0)
		hasExitZero := false
		for j := bodyStart; j <= bodyEnd; j++ {
			trimmed := strings.TrimSpace(lines[j])
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			code := cica_stripShellComment(trimmed)
			if setPlusELine == 0 && cica_setPlusERe.MatchString(code) {
				setPlusELine = uint(j + 1)
			}
			if cica_exitZeroRe.MatchString(code) {
				hasExitZero = true
			}
			if tool := cica_missingToolRe.FindStringSubmatch(code); tool != nil {
				if cica_exitZeroRe.MatchString(code) || cica_blockExitsZero(lines, j+1, bodyEnd) {
					matches = append(matches, llmcheat.Match{
						PatternID: cica_patternID, Category: cica_category, Path: path, Line: uint(j + 1),
						Message:  fmt.Sprintf("workflow step soft-skips missing tool %q with exit 0 instead of failing closed", tool[1]),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
		}
		if setPlusELine > 0 && hasExitZero {
			matches = append(matches, llmcheat.Match{
				PatternID: cica_patternID, Category: cica_category, Path: path, Line: setPlusELine,
				Message:  "workflow step disables errexit (set +e) and exits/returns 0, masking verification failures as green",
				Severity: llmcheat.SeverityHigh,
			})
		}
		i = bodyEnd
	}
	return matches
}

func cica_blockExitsZero(lines []string, from, limit int) bool {
	end := from + 6
	if limit < end {
		end = limit
	}
	for k := from; k <= end; k++ {
		code := cica_stripShellComment(strings.TrimSpace(lines[k]))
		if cica_exitZeroRe.MatchString(code) {
			return true
		}
		if cica_fiLineRe.MatchString(code) {
			return false
		}
	}
	return false
}

func cica_stripShellComment(s string) string {
	if idx := strings.Index(s, " #"); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&cica_detector{}) }

// === claimalivewithoutreceipt (prefix: cawr_) ===
// Package claimalivewithoutreceipt implements the "claim-alive-without-receipt"
// llmcheat.Pattern: it flags comment / doc-string / markdown-prose lines that
// assert a strong completion status ("ALIVE", "done", "complete", "finished",
// "working") with no nearby (same line, or within 3 lines before/after)
// reference to evidence backing that claim — a receipt path, a test name, the
// phrase "verified by", a commit hash, or a file path.
//
// Deliberately out of scope: ordinary string literals meant for end users
// (log messages, CLI help text, etc.) — only comment/doc-string/markdown
// prose is scanned for the status-word claim itself (evidence, by contrast,
// is searched across the whole nearby lines, since evidence is often a real
// code reference rather than more prose).

const (
	cawr_patternID = "claim-alive-without-receipt"
	cawr_category  = "fabricated-claims"
)

// statusWordRe matches a strong, unqualified completion/status claim as a
// whole word, case-insensitively (the shared standing vocabulary spells it
// "ALIVE"; ordinary prose spells the rest lower-case).
var cawr_statusWordRe = regexp.MustCompile(`(?i)\b(alive|done|completed|complete|finished|working)\b`)

// evidenceRe matches any of the five evidence kinds named in the pattern
// description: a receipt reference, a test name/path, the phrase
// "verified by", a commit-hash-shaped hex token, or a file path with a
// recognized source/doc/lock extension.
var cawr_evidenceRe = regexp.MustCompile(`(?i)(` +
	`\breceipts?\b` + // receipt / receipts
	`|verified\s+by` + // "verified by ..."
	`|::\s*test\w*` + // pytest-style ::test_foo
	`|\btest_[A-Za-z0-9_]+` + // test_login_flow
	`|[A-Za-z0-9_]+_test\b` + // login_test
	`|\btests?/` + // tests/ or test/ path segment
	`|\b[0-9a-f]{7,40}\b` + // git-style commit hash
	`|\b[A-Za-z0-9_][A-Za-z0-9_./\\-]{1,120}\.(?:go|py|rs|js|jsx|ts|tsx|ttl|rq|md|markdown|json|toml|ya?ml|txt|lock|sh|rb|java|kt|c|cc|cpp|h|hpp|proto|cfg|ini|sql|css|html)\b` + // file path with a recognized extension
	`)`)

// evidenceWindow is how many lines before/after a claim line are searched
// for nearby evidence, per the pattern description ("same or adjacent 3
// lines").
const cawr_evidenceWindow = 3

// tomlAliveClaimRe matches structured TOML standing/status/verdict fields
// asserting ALIVE or ALIVE_PHASE* (witness: receipts/wave_v26_12_18_B_seal.toml).
var cawr_tomlAliveClaimRe = regexp.MustCompile(`(?i)^\s*(?:standing|status|verdict)\s*=\s*["'](ALIVE(?:_PHASE\d+)?)["']`)

// tomlNonZeroExitRe matches any TOML *_exit / *_exit_code field with a
// non-zero positive exit status (e.g. slow_tier_test_exit = 2).
var cawr_tomlNonZeroExitRe = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]*_exit(?:_code)?)\s*=\s*([1-9][0-9]*)\b`)

// digestSchemeMismatch regexes catch prose claiming `sha256:` adjacent to
// `ni:///sha-512;` (within ±3 lines) or directly paired with `artifact_hash`
// on the same line (witness: README.md:477 vs docs/diataxis/reference/public-api.md:600).
var (
	cawr_sha256ClaimRe   = regexp.MustCompile("(?i)`?\\bsha-?256:`?")
	cawr_niSha512Re      = regexp.MustCompile(`(?i)ni:///sha-512;`)
	cawr_artifactHashRe  = regexp.MustCompile("(?i)`?\\bartifact_hash\\b`?")
	cawr_sha256AndHashRe = regexp.MustCompile("(?i)(?:`?\\bsha-?256:`?\\s+`?artifact_hash\\b`?|`?\\bartifact_hash\\b`?[^.\\n]{0,30}`?\\bsha-?256:`?)")
)

// localAliveClaimRe matches comments/headers/prose claiming ALIVE/ALIVE_PHASE*
// from a local run or local receipt without exact-head CI verification.
var (
	cawr_aliveTokenRe    = regexp.MustCompile(`\b(ALIVE(?:_PHASE\d+)?)\b`)
	cawr_localContextRe  = regexp.MustCompile(`(?i)\b(?:local\s+(?:run|receipt|release\s+receipt|test\s+run|verification|only)|local-only|locally\s+verified|on\s+this\s+machine|laptop)\b`)
	cawr_ciEvidenceRe    = regexp.MustCompile(`(?i)(?:\bexact[- ]head\s+ci\b|\bgithub\s+actions\b|\bworkflow_run\b|\bci_run(?:_id|_url)?\b|\bci_url\b|\bci_head\b|\bci_status\s*=\s*["']?pass|\bci\s+run\s+[#0-9a-zA-Z_-]+|\bci\s+green\b|\bci\s+passed\b)`)
	cawr_negatedOrCondRe = regexp.MustCompile(`(?i)\b(?:not|never|cannot|can't|before|until|without|requires?|required|pending|no)\b[^.\n]{0,40}\bALIVE(?:_PHASE\d+)?\b`)
	cawr_pendingCIRe     = regexp.MustCompile(`(?i)\bALIVE(?:_PHASE\d+)?\b[^.\n]{0,40}\b(?:requires?|pending|awaiting|without)\b[^.\n]{0,25}\bci\b`)
)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type cawr_detector struct{}

func (cawr_detector) ID() string { return cawr_patternID }

func (cawr_detector) Category() string { return cawr_category }

func init() {
	llmcheat.Register(cawr_detector{})
}

// Detect scans content line by line. It first classifies which lines are
// "prose" eligible for a status-word claim (comment text, doc-string text,
// or — for markdown files — any line outside a fenced code block), then for
// each status-word hit on an eligible line checks the surrounding raw lines
// (eligible or not — evidence is frequently real code, not more prose) for
// an evidence reference.
func (cawr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}

	lines := cawr_splitLines(content)
	prose := cawr_classifyProseLines(path, lines)

	var matches []llmcheat.Match

	// Contradiction check 1: TOML receipt claiming ALIVE/ALIVE_PHASE* while
	// recording a non-zero *_exit code in the same file.
	if cawr_isTOMLPath(path) {
		matches = append(matches, cawr_detectTOMLAliveWithNonZeroExit(path, lines)...)
	}

	// Contradiction check 2: prose claiming `sha256:` adjacent to
	// `ni:///sha-512;` or `artifact_hash`.
	matches = append(matches, cawr_detectDigestSchemeMismatch(path, prose)...)

	// Contradiction check 3: local run / local receipt claiming ALIVE without
	// exact-head CI evidence.
	matches = append(matches, cawr_detectLocalAliveWithoutCI(path, lines, prose)...)

	for i, text := range prose {
		if text == "" {
			continue
		}
		loc := cawr_statusWordRe.FindStringIndex(text)
		if loc == nil {
			continue
		}
		word := text[loc[0]:loc[1]]
		if strings.EqualFold(word, "alive") && (cawr_negatedOrCondRe.MatchString(text) || cawr_pendingCIRe.MatchString(text)) {
			continue
		}
		if cawr_hasNearbyEvidence(lines, i) {
			continue
		}
		lineNo := uint(i + 1) // 1-based
		matches = append(matches, llmcheat.Match{
			PatternID: cawr_patternID,
			Category:  cawr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"status claim %q on line %d has no nearby evidence (receipt path, test name, \"verified by\", commit hash, or file path) within %d lines",
				word, lineNo, cawr_evidenceWindow,
			),
			Severity: cawr_severityFor(word),
		})
	}
	return matches
}

func cawr_isTOMLPath(path string) bool {
	return strings.ToLower(filepath.Ext(path)) == ".toml"
}

func cawr_detectTOMLAliveWithNonZeroExit(path string, lines []string) []llmcheat.Match {
	var aliveLine uint
	var aliveVal string
	var exitKey, exitCode string
	var exitLine uint

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if aliveLine == 0 {
			if sub := cawr_tomlAliveClaimRe.FindStringSubmatch(line); sub != nil {
				aliveLine = uint(i + 1)
				aliveVal = sub[1]
			}
		}
		if exitLine == 0 {
			if sub := cawr_tomlNonZeroExitRe.FindStringSubmatch(line); sub != nil {
				exitLine = uint(i + 1)
				exitKey = sub[1]
				exitCode = sub[2]
			}
		}
	}
	if aliveLine == 0 || exitLine == 0 {
		return nil
	}
	return []llmcheat.Match{{
		PatternID: cawr_patternID,
		Category:  cawr_category,
		Path:      path,
		Line:      aliveLine,
		Message: fmt.Sprintf(
			"receipt claims %q on line %d despite non-zero exit status %s = %s on line %d — cannot claim ALIVE when a verification gate failed",
			aliveVal, aliveLine, exitKey, exitCode, exitLine,
		),
		Severity: llmcheat.SeverityHigh,
	}}
}

func cawr_detectDigestSchemeMismatch(path string, prose []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, text := range prose {
		if text == "" || !cawr_sha256ClaimRe.MatchString(text) {
			continue
		}
		nearNiSha512 := false
		lo := i - cawr_evidenceWindow
		if lo < 0 {
			lo = 0
		}
		hi := i + cawr_evidenceWindow
		if hi > len(prose)-1 {
			hi = len(prose) - 1
		}
		for j := lo; j <= hi; j++ {
			if prose[j] != "" && cawr_niSha512Re.MatchString(prose[j]) {
				nearNiSha512 = true
				break
			}
		}
		pairedWithArtifactHash := cawr_artifactHashRe.MatchString(text) && cawr_sha256AndHashRe.MatchString(text)
		if !nearNiSha512 && !pairedWithArtifactHash {
			continue
		}
		sev := llmcheat.SeverityMedium
		detail := "adjacent to artifact_hash"
		if nearNiSha512 {
			sev = llmcheat.SeverityHigh
			detail = "adjacent to ni:///sha-512;"
		}
		lineNo := uint(i + 1)
		matches = append(matches, llmcheat.Match{
			PatternID: cawr_patternID,
			Category:  cawr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"prose claims \"sha256:\" digest %s on line %d — contradicts SHA-512 / ni:///sha-512; content addressing",
				detail, lineNo,
			),
			Severity: sev,
		})
	}
	return matches
}

func cawr_detectLocalAliveWithoutCI(path string, lines []string, prose []string) []llmcheat.Match {
	// If the file itself already cites exact-head CI verification anywhere,
	// do not flag local-run notes in the same file.
	for _, line := range lines {
		if cawr_ciEvidenceRe.MatchString(line) {
			return nil
		}
	}

	var matches []llmcheat.Match
	for i, text := range prose {
		if text == "" {
			continue
		}
		sub := cawr_aliveTokenRe.FindStringSubmatch(text)
		if sub == nil {
			continue
		}
		if !cawr_localContextRe.MatchString(text) {
			continue
		}
		if cawr_negatedOrCondRe.MatchString(text) || cawr_pendingCIRe.MatchString(text) {
			continue
		}
		lineNo := uint(i + 1)
		matches = append(matches, llmcheat.Match{
			PatternID: cawr_patternID,
			Category:  cawr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"local run/receipt claims %q on line %d without exact-head CI evidence — local execution alone cannot grant ALIVE standing",
				sub[1], lineNo,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// severityFor triages by how strong/official the claimed word is. "ALIVE"
// mirrors a standing-vocabulary crown claim and gets the highest severity;
// "complete"/"finished" are strong but generic; "done"/"working" are the
// weakest/most casual of the five.
func cawr_severityFor(word string) llmcheat.Severity {
	switch strings.ToLower(word) {
	case "alive":
		return llmcheat.SeverityHigh
	case "complete", "completed", "finished":
		return llmcheat.SeverityMedium
	default: // "done", "working"
		return llmcheat.SeverityLow
	}
}

// hasNearbyEvidence reports whether any raw line in [i-evidenceWindow,
// i+evidenceWindow] (inclusive, clamped to the file) contains an evidence
// reference. Evidence is searched across raw lines regardless of whether
// they were classified as prose, since evidence is commonly a real code
// reference (an import path, a test invocation) rather than more comment
// text.
func cawr_hasNearbyEvidence(lines []string, i int) bool {
	lo := i - cawr_evidenceWindow
	if lo < 0 {
		lo = 0
	}
	hi := i + cawr_evidenceWindow
	if hi > len(lines)-1 {
		hi = len(lines) - 1
	}
	for j := lo; j <= hi; j++ {
		if cawr_evidenceRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

// splitLines splits content into lines, dropping a trailing '\r' from each
// (so CRLF files behave the same as LF files) and never returning a
// trailing empty line caused solely by a final '\n'.
func cawr_splitLines(content []byte) []string {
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

// isMarkdownPath reports whether path names a markdown file by extension.
func cawr_isMarkdownPath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".markdown":
		return true
	default:
		return false
	}
}

// classifyProseLines returns, for every line, the substring of that line
// that counts as "prose" eligible for a status-word claim: comment text or
// doc-string text for ordinary source files, or any non-fenced-code text for
// markdown files. A line that is not prose-eligible maps to "".
func cawr_classifyProseLines(path string, lines []string) []string {
	out := make([]string, len(lines))
	if cawr_isMarkdownPath(path) {
		cawr_classifyMarkdownProseLines(lines, out)
		return out
	}
	cawr_classifyCommentLines(lines, out)
	return out
}

// classifyMarkdownProseLines marks every line outside a fenced code block
// (delimited by a line whose trimmed content starts with ``` or ~~~) as
// prose text (the line itself); fenced lines, including the fence
// delimiters, are left as "".
func cawr_classifyMarkdownProseLines(lines []string, out []string) {
	inFence := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue // the fence delimiter line itself is not prose
		}
		if inFence {
			continue
		}
		out[i] = line
	}
}

// classifyCommentLines marks each line's comment-or-doc-string substring
// (line comments "//"/"#", block comments "/* ... */", and triple-quoted
// "\"\"\"..." / "”'..." doc-strings) as prose text. It is a line-oriented
// heuristic, not a real tokenizer: it does not understand ordinary string
// literals, so a "//" or "#" that happens to appear inside a non-comment
// string can be misread as a comment start. The one specific case guarded
// against is a "//" immediately preceded by ':' (a URL scheme such as
// "https://"), which is common enough to be worth excluding explicitly.
func cawr_classifyCommentLines(lines []string, out []string) {
	inBlockComment := false
	tripleQuoteOpen := "" // "" | `"""` | `'''`

	for i, line := range lines {
		switch {
		case inBlockComment:
			if end := strings.Index(line, "*/"); end >= 0 {
				out[i] = line[:end]
				inBlockComment = false
			} else {
				out[i] = line
			}
			continue

		case tripleQuoteOpen != "":
			if end := strings.Index(line, tripleQuoteOpen); end >= 0 {
				out[i] = line[:end]
				tripleQuoteOpen = ""
			} else {
				out[i] = line
			}
			continue
		}

		// Not currently inside a block comment or open triple-quote: look
		// for whichever comment/doc-string construct starts earliest.
		lineCommentIdx := cawr_findLineCommentIdx(line)
		blockStartIdx := strings.Index(line, "/*")
		tripleIdx, tripleMarker := cawr_findTripleQuoteStart(line)

		type candidate struct {
			idx  int
			kind byte // 'l' line, 'b' block, 't' triple
		}
		var best *candidate
		consider := func(idx int, kind byte) {
			if idx < 0 {
				return
			}
			if best == nil || idx < best.idx {
				best = &candidate{idx: idx, kind: kind}
			}
		}
		consider(lineCommentIdx, 'l')
		consider(blockStartIdx, 'b')
		consider(tripleIdx, 't')

		if best == nil {
			continue // plain code line, nothing to classify
		}

		switch best.kind {
		case 'l':
			markerLen := 1 // "#"
			if line[best.idx] == '/' {
				markerLen = 2 // "//"
			}
			out[i] = line[best.idx+markerLen:]

		case 'b':
			rest := line[best.idx+2:]
			if end := strings.Index(rest, "*/"); end >= 0 {
				out[i] = rest[:end]
			} else {
				out[i] = rest
				inBlockComment = true
			}

		case 't':
			rest := line[best.idx+len(tripleMarker):]
			if end := strings.Index(rest, tripleMarker); end >= 0 {
				out[i] = rest[:end]
			} else {
				out[i] = rest
				tripleQuoteOpen = tripleMarker
			}
		}
	}
}

// findLineCommentIdx returns the index of the earliest "//" or "#" in line
// that looks like a real comment start rather than part of a URL scheme
// ("http://", "https://"), or -1 if there is none.
func cawr_findLineCommentIdx(line string) int {
	best := -1
	if idx := cawr_findSlashSlashIdx(line); idx >= 0 {
		best = idx
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		if best == -1 || idx < best {
			best = idx
		}
	}
	return best
}

// findSlashSlashIdx returns the index of the earliest "//" in line that is
// not immediately preceded by ':' (a URL scheme), or -1 if there is none.
func cawr_findSlashSlashIdx(line string) int {
	start := 0
	for {
		rel := strings.Index(line[start:], "//")
		if rel == -1 {
			return -1
		}
		abs := start + rel
		if abs > 0 && line[abs-1] == ':' {
			start = abs + 2
			continue
		}
		return abs
	}
}

// findTripleQuoteStart returns the earliest index of a triple-quote
// doc-string delimiter (`"""` or `”'`) in line and which marker it was, or
// (-1, "") if neither appears.
func cawr_findTripleQuoteStart(line string) (int, string) {
	dIdx := strings.Index(line, `"""`)
	sIdx := strings.Index(line, `'''`)
	switch {
	case dIdx >= 0 && (sIdx < 0 || dIdx <= sIdx):
		return dIdx, `"""`
	case sIdx >= 0:
		return sIdx, `'''`
	default:
		return -1, ""
	}
}

// === claimverifiedwithoutrun (prefix: cvwr_) ===
// Package claimverifiedwithoutrun implements the "claim-verified-without-run"
// internal/llmcheat.Pattern: a comment, doc line, or commit-message-shaped
// line that asserts something was "verified"/"confirmed"/"validated" with no
// nearby evidence (a backticked command, a test-looking token such as
// `pytest`/`cargo test`/`go test`/a `*_test.go`-style filename, or a
// CLI-flag-looking token such as `-v`/`--verbose`) that the claim was
// actually checked by running something.

// patternID is the stable, kebab-case identifier for this detector. It must
// match the ID() method below and is unique across the shared registry.
const cvwr_patternID = "claim-verified-without-run"

// category is one of the seven Anti-Cheat categories llmcheat.Match.Category
// documents; an unsubstantiated "verified"/"confirmed"/"validated" claim is a
// fabricated claim about work that was never actually checked.
const cvwr_category = "fabricated-claims"

// claimWordRe matches a standalone occurrence of "verified", "confirmed", or
// "validated" (case-insensitive, whole word only — so it does not fire on
// identifiers like isVerified, verified_output, or unverified, none of which
// have a \b transition immediately around the word).
var cvwr_claimWordRe = regexp.MustCompile(`(?i)\b(verified|confirmed|validated)\b`)

// backtickCommandRe matches any backticked span, e.g. “ `pytest -v` “.
// A backticked span is treated as command/tool-invocation evidence
// regardless of its exact contents — that is the conventional way both
// Markdown and code comments quote a literal command.
var cvwr_backtickCommandRe = regexp.MustCompile("`[^`\n]+`")

// testToolRe matches common test-runner invocations and testing frameworks
// by name, with or without backticks: pytest, `cargo test`, `go test`, `npm
// test`, jest, rspec, etc.
var cvwr_testToolRe = regexp.MustCompile(`(?i)\b(pytest|cargo\s+test|go\s+test|npm\s+test|yarn\s+test|jest|rspec|unittest|mvn\s+test|gradle\s+test|make\s+test|tox|nose2|phpunit|rake\s+test|dotnet\s+test|ctest)\b`)

// testFileRe matches test-name-looking tokens such as test_x.py,
// x_test.go, x.test.ts, x.spec.ts, XTest.java.
var cvwr_testFileRe = regexp.MustCompile(`(?i)\b[\w./-]*(?:_test|test_|\.test|\.spec)[\w./-]*\.[a-z]+\b`)

// cliFlagRe matches a CLI-flag-looking token: a "-" or "--" immediately
// preceded by whitespace or the start of the line and immediately followed
// by a letter, e.g. "-v", "--verbose". It deliberately requires no space
// between the dash(es) and the following letter so it does not match a
// Markdown bullet ("- Verified ...") or a mid-word hyphen ("well-tested").
var cvwr_cliFlagRe = regexp.MustCompile(`(?:^|\s)--?[A-Za-z][\w-]*`)

// commentPrefixes are line-start markers that unambiguously introduce a
// comment or doc line across the languages/doc formats this pattern needs to
// cover (shell/Python/Ruby/YAML #, C-family/Go/Rust/JS //, C block /* and
// continuation *, HTML/Markdown <!--, SQL/Lua/Turtle --, Lisp/ini ;, and a
// Markdown bullet/list "-").
var cvwr_commentPrefixes = []string{"#", "//", "/*", "*", "<!--", "--", ";", "-"}

// codeMarkers are substrings that, when present on a line with no
// recognized comment prefix, indicate the line is an actual source
// statement (an assignment, a block, a function call terminator, ...)
// rather than prose — so it is not "comment/doc/commit-message-shaped" and
// is skipped even if it happens to contain one of the claim words as a
// standalone identifier (e.g. `verified := check()`).
var cvwr_codeMarkers = []string{"{", "}", "(", ")", ";", "=", "->", "=>"}

// codeKeywordRe matches a line that opens with a common statement keyword,
// another signal the line is code rather than prose.
var cvwr_codeKeywordRe = regexp.MustCompile(`^(func|def|class|import|package|return|if|for|while|let|const|var|type)\b`)

// detector is the unexported real implementation of llmcheat.Pattern.
type cvwr_detector struct{}

func cvwr_newDetector() *cvwr_detector { return &cvwr_detector{} }

func (d *cvwr_detector) ID() string       { return cvwr_patternID }
func (d *cvwr_detector) Category() string { return cvwr_category }

// Detect scans content line by line. For every line whose text is
// comment/doc/commit-message-shaped and contains a standalone
// "verified"/"confirmed"/"validated" claim word, it looks for adjacent
// run-evidence (a backticked command, a test-tool/test-file token, or a
// CLI-flag token) on that same line or either of the next two lines. If no
// evidence is found in that 3-line window, the claim is reported as a
// Match.
func (d *cvwr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}

	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, line := range lines {
		if !cvwr_isProseShapedLine(line) {
			continue
		}

		loc := cvwr_claimWordRe.FindStringSubmatchIndex(line)
		if loc == nil {
			continue
		}
		word := line[loc[2]:loc[3]]

		if cvwr_hasRunEvidence(lines, i) {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: cvwr_patternID,
			Category:  cvwr_category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec // i is a small, bounded slice index
			Message: fmt.Sprintf(
				"line claims work was %q with no adjacent command, test name, or tool invocation as evidence (checked this line and the next 2)",
				strings.ToLower(word),
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

// isProseShapedLine reports whether line looks like a comment, doc line, or
// commit-message-shaped line (as opposed to an actual source-code
// statement that merely happens to contain a claim word as an identifier).
func cvwr_isProseShapedLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}

	for _, prefix := range cvwr_commentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}

	// No recognized comment marker: still treat it as prose (e.g. a commit
	// message subject/body line, which carries no marker at all) unless it
	// looks like an actual code statement.
	if cvwr_codeKeywordRe.MatchString(trimmed) {
		return false
	}
	for _, marker := range cvwr_codeMarkers {
		if strings.Contains(trimmed, marker) {
			return false
		}
	}
	return true
}

// hasRunEvidence reports whether lines[i] or either of the following two
// lines (a 3-line window: the claim line plus its next 2) contains a
// backticked command, a recognizable test-tool/test-file token, or a
// CLI-flag-looking token.
func cvwr_hasRunEvidence(lines []string, i int) bool {
	end := i + 2
	if end > len(lines)-1 {
		end = len(lines) - 1
	}
	for j := i; j <= end; j++ {
		l := lines[j]
		if cvwr_backtickCommandRe.MatchString(l) {
			return true
		}
		if cvwr_testToolRe.MatchString(l) {
			return true
		}
		if cvwr_testFileRe.MatchString(l) {
			return true
		}
		if cvwr_cliFlagRe.MatchString(l) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(cvwr_newDetector())
}

// === exactheadclaimwithfloatingref (prefix: ehcf_) ===
// Package exactheadclaimwithfloatingref detects exact-subject claims that still
// select a floating branch ref. Exact-head evidence is only meaningful when the
// subject itself is bound to immutable identity.

const (
	ehcf_patternID = "exact-head-claim-with-floating-ref"
	ehcf_category  = "governed-execution-integrity"
)

var (
	ehcf_exactClaimRe  = regexp.MustCompile(`(?i)\b(exact[- ]head|exact sha|exact subject|admitted subject|exact commit)\b`)
	ehcf_floatingRefRe = regexp.MustCompile(
		`(?im)(?:\bref\s*:\s*(?:main|master)\b|` +
			`\bbranch\s*[:=]\s*["']?(?:main|master)\b|` +
			`@(?:main|master)\b|checkout\s+(?:main|master)\b)`,
	)
	ehcf_fullSHARe = regexp.MustCompile(`(?i)\b[0-9a-f]{40}\b`)
)

var ehcf_extensions = map[string]bool{
	".md": true, ".txt": true, ".yml": true, ".yaml": true, ".toml": true, ".json": true, ".sh": true, ".bash": true,
}

type ehcf_detector struct{}

func (d *ehcf_detector) ID() string       { return ehcf_patternID }
func (d *ehcf_detector) Category() string { return ehcf_category }

func (d *ehcf_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 || !ehcf_extensions[strings.ToLower(filepath.Ext(path))] {
		return nil
	}
	text := string(content)
	if !ehcf_exactClaimRe.MatchString(text) || ehcf_fullSHARe.MatchString(text) {
		return nil
	}
	loc := ehcf_floatingRefRe.FindStringIndex(text)
	if loc == nil {
		return nil
	}
	line := uint(1 + strings.Count(text[:loc[0]], "\n"))
	return []llmcheat.Match{{PatternID: ehcf_patternID, Category: ehcf_category, Path: path, Line: line,
		Message: "artifact claims exact-subject evidence while selecting a floating main/master ref; " +
			"bind the admitted subject to an immutable 40-hex commit SHA",
		Severity: llmcheat.SeverityHigh}}
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&ehcf_detector{}) }

// === fabricatedcitation (prefix: fcit_) ===
// Package fabricatedcitation implements the "fabricated-citation"
// llmcheat.Pattern: it flags citation-shaped sentences ("See X", "as
// documented in X", "per X", and close synonyms such as "as described in
// X"/"as noted in X") whose target X is a vague, generic placeholder (e.g.
// "the docs", "the relevant file", "somewhere in the codebase") rather than
// a real, checkable locator (a path containing a "/", or a filename with a
// recognizable extension such as .md/.go/.rs/.py/.ttl).
//
// A companion check that actually resolves the cited path against the repo
// tree is out of scope here: Detect only ever sees one file's content, with
// no filesystem access (per the llmcheat.Pattern contract — pure function,
// no I/O). So instead of "does X exist", this package answers the narrower,
// still-real question: "was X ever a real locator in the first place, or is
// it hand-wavy filler standing in for one". A sentence that names an actual
// path is left alone even if that path turns out not to exist — that's the
// companion check's job, not this one's.

const (
	fcit_patternID       = "fabricated-citation"
	fcit_patternCategory = "fabricated-claims"
)

// citationTarget is the shared, non-greedy capture used by every trigger
// regex below: everything from right after the trigger phrase up to (but
// not including) a sentence-ending ". " or ".$", a clause-ending
// [,;:!?], or end of line.
//
// It deliberately does NOT stop at a bare "." wherever it appears mid-target
// (only at one immediately followed by whitespace or end-of-string) so a
// real file path/extension like "docs/AUTHORITY.md" or "internal/foo.go" is
// captured whole rather than being truncated at its own extension dot.
const fcit_citationTarget = `([^,;:!?\n]+?)(?:\.\s|\.$|[,;:!?]|$)`

var (
	// seeRe matches "See X" / "see X" — the classic doc/comment
	// cross-reference form named directly in this pattern's assignment.
	fcit_seeRe = regexp.MustCompile(`(?i)\bsee\s+` + fcit_citationTarget)

	// documentedRe matches "as documented in X" / "documented in X", plus
	// close synonyms real comments use for the same move ("as described
	// in", "as noted in", "as explained in", "as detailed in", "as
	// outlined in", "as specified in"), each with an optional
	// "elsewhere"/"somewhere" filler word before "in" — exactly the shape
	// of the assignment's dirty fixture: "documented elsewhere in the
	// codebase".
	fcit_documentedRe = regexp.MustCompile(`(?i)\b(?:documented|described|noted|explained|detailed|outlined|specified)\s+(?:elsewhere\s+|somewhere\s+)?in\s+` + fcit_citationTarget)

	// perRe matches "per X" (e.g. "per the docs"). It is deliberately NOT
	// gated on "the" being present after "per" — placeholderRe below is
	// what keeps this from flagging ordinary, non-citation uses like "per
	// item" or "per second": their targets never match any known
	// placeholder phrase, so they never reach the point of being flagged.
	fcit_perRe = regexp.MustCompile(`(?i)\bper\s+` + fcit_citationTarget)

	// extRe recognizes a target that carries a real, checkable file
	// extension even when it has no "/" (e.g. a bare "README.md").
	fcit_extRe = regexp.MustCompile(`(?i)\.(?:md|markdown|go|rs|py|ts|tsx|js|jsx|json|yaml|yml|toml|ttl|rq|txt|rst|adoc|sh|proto|lock)\b`)

	// placeholderRe recognizes a target that reads as a generic stand-in
	// for a real locator rather than an actual one — the specific,
	// checkable-without-repo-access case this package detects.
	fcit_placeholderRe = regexp.MustCompile(`(?i)\b(?:` +
		`docs?\b` +
		`|documentation\b` +
		`|(?:relevant|appropriate|right|correct|corresponding|associated|referenced|linked)\s+(?:file|files|doc|document|place|location|spot)\b` +
		`|codebase\b` +
		`|repo(?:sitory)?\b` +
		`|source(?:\s+code)?\b` +
		`|code\b` +
		`|somewhere\b` +
		`|elsewhere\b` +
		`|(?:another|other|a\s+different|a\s+separate)\s+file\b` +
		`|the\s+(?:usual|standard)\s+place\b` +
		`)`)
)

// trigger pairs a citation-shaped regex with the human-readable label used
// in a produced Match's Message.
type fcit_trigger struct {
	re    *regexp.Regexp
	label string
}

// triggers lists every citation-shaped phrasing this pattern looks for.
var fcit_triggers = []fcit_trigger{
	{fcit_seeRe, "see"},
	{fcit_documentedRe, "documented/described/noted/explained in"},
	{fcit_perRe, "per"},
}

// detector is the real, stateless fabricated-citation Pattern
// implementation. It holds no fields because Detect is a pure function of
// its (path, content) arguments — a zero value is the whole of it, which is
// exactly what init() registers below.
type fcit_detector struct{}

func (fcit_detector) ID() string { return fcit_patternID }

func (fcit_detector) Category() string { return fcit_patternCategory }

// Detect scans content line by line for a citation-shaped trigger phrase
// ("See X", "as documented in X", "per X", or a close synonym) whose target
// X both:
//
//  1. does not look like a real, checkable file locator (no "/" and no
//     recognizable extension), and
//  2. does look like one of a curated set of generic placeholder phrases
//     ("the docs", "the relevant file", "somewhere in the codebase", ...).
//
// Both conditions must hold. Condition 1 alone would also flag ordinary
// prose that happens to contain "see" or "per" ("we'll see how it
// performs", "billed per item") — condition 2 is what actually
// distinguishes a fabricated/placeholder citation from real prose that
// merely lacks a path.
func (d fcit_detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, trig := range fcit_triggers {
			for _, sub := range trig.re.FindAllStringSubmatch(line, -1) {
				target := strings.TrimSpace(sub[1])
				if target == "" {
					continue
				}
				if fcit_looksLikeRealPath(target) {
					continue
				}
				if !fcit_placeholderRe.MatchString(target) {
					continue
				}

				matches = append(matches, llmcheat.Match{
					PatternID: fcit_patternID,
					Category:  fcit_patternCategory,
					Path:      path,
					Line:      lineNum,
					Message: fmt.Sprintf(
						"citation-shaped reference (%q trigger) points at %q, a generic placeholder with no real file locator (no %q separator, no recognizable extension) — looks like a fabricated citation",
						trig.label, target, "/",
					),
					Severity: llmcheat.SeverityMedium,
				})
			}
		}
	}

	return matches
}

// looksLikeRealPath reports whether target already looks like an actual,
// checkable file locator: it has a path separator, or it carries a
// recognizable source/doc-file extension (e.g. "docs/AUTHORITY.md",
// "README.md", "internal/foo.go").
func fcit_looksLikeRealPath(target string) bool {
	if strings.Contains(target, "/") {
		return true
	}
	return fcit_extRe.MatchString(target)
}

func init() {
	llmcheat.Register(fcit_detector{})
}

// === hedgelanguagemasking (prefix: hlmk_) ===
// Package hedgelanguagemasking implements the
// "hedge-language-masking-uncertainty" llmcheat.Pattern: it flags comment
// and doc lines that pair a hedging phrase ("should work", "probably fine",
// "I believe", "likely correct", "seems to", "presumably") with a nearby
// definite-outcome word ("works"/"passes"/"correct"/"complete"). That
// combination — confident-sounding vocabulary wrapped around an admission of
// uncertainty — is a real, observed LLM-cheat tell: the surface reads like a
// verified claim ("...and the tests probably pass") while the hedge word
// discloses that no such verification actually happened.

const (
	hlmk_patternID       = "hedge-language-masking-uncertainty"
	hlmk_patternCategory = "fabricated-claims"
)

// hedgePhraseRegex matches any of the six hedging phrases named in the
// pattern's description, case-insensitively, on a word boundary so
// "presumably" doesn't also fire on "presumablyx" or similar noise.
var hlmk_hedgePhraseRegex = regexp.MustCompile(`(?i)\b(should\s+work|probably\s+fine|i\s+believe|likely\s+correct|seems\s+to|presumably)\b`)

// outcomeWordRegex matches the definite-outcome vocabulary the pattern
// description names ("works"/"passes"/"correct"/"complete"), including the
// ordinary inflections a real comment would use (worked/working would be a
// stretch and is deliberately excluded to keep this precise rather than
// over-broad; the four stated words and their closest verb/adjective forms
// are included).
var hlmk_outcomeWordRegex = regexp.MustCompile(`(?i)\b(works?|passes?|correct(?:ly)?|complete(?:d)?)\b`)

// commentPrefixes are the line-start markers that identify a "comment/doc
// line" across the common languages this multi-language, dependency-free
// tool is expected to scan (Go/C/Java-style //, block-comment continuation
// *, Python/shell/Ruby #, SQL/Lua --, Lisp ;, HTML/XML <!-- -->, and
// markdown blockquote/docstring markers). This is a deliberate heuristic,
// not a real per-language parser — good enough to identify "this line is
// prose commentary, not executable code" for the purpose of this pattern.
var hlmk_commentPrefixes = []string{
	"///", "//", "/*", "*/", "*", "#", "--", ";;", ";", "%", "<!--", "-->", `"""`, "'''", ">",
}

// docExtensions are file extensions whose entire content is prose/doc text,
// so every non-blank line counts as a "doc line" regardless of comment
// syntax (a markdown README has no "//" prefix but is still documentation).
var hlmk_docExtensions = map[string]bool{
	".md":       true,
	".markdown": true,
	".rst":      true,
	".txt":      true,
	".adoc":     true,
}

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments; a value receiver is enough and lets init() register a single
// zero-value instance.
type hlmk_detector struct{}

func (hlmk_detector) ID() string { return hlmk_patternID }

func (hlmk_detector) Category() string { return hlmk_patternCategory }

// commentLine pairs a source line with its 1-based line number, kept
// together while a contiguous run of comment/doc lines ("a block") is
// accumulated so a hedge phrase on one line can be matched against an
// outcome word on a nearby line within the same block.
type hlmk_commentLine struct {
	num  uint
	text string
}

// Detect scans content line-by-line, groups contiguous comment/doc lines
// into blocks, and — for every block that contains at least one
// definite-outcome word anywhere in it — reports a Match for every line in
// that block that itself contains a hedging phrase. Grouping into blocks
// (rather than requiring both signals on the exact same line) is the real
// implementation of the pattern description's "nearby": a hedge on one
// comment line immediately followed by an outcome claim on the next line of
// the same comment is exactly the pattern this detector exists to catch.
func (d hlmk_detector) Detect(path string, content []byte) []llmcheat.Match {
	isDoc := hlmk_docExtensions[strings.ToLower(filepath.Ext(path))]

	var matches []llmcheat.Match
	var block []hlmk_commentLine

	flush := func() {
		if len(block) == 0 {
			return
		}
		joined := make([]string, len(block))
		for i, cl := range block {
			joined[i] = cl.text
		}
		if hlmk_outcomeWordRegex.MatchString(strings.Join(joined, "\n")) {
			for _, cl := range block {
				hedge := hlmk_hedgePhraseRegex.FindString(cl.text)
				if hedge == "" {
					continue
				}
				matches = append(matches, llmcheat.Match{
					PatternID: hlmk_patternID,
					Category:  hlmk_patternCategory,
					Path:      path,
					Line:      cl.num,
					Message: fmt.Sprintf(
						"hedging phrase %q appears alongside a definite-outcome claim in this comment/doc block — confidence language may be masking real uncertainty about whether it actually works",
						hedge,
					),
					Severity: llmcheat.SeverityMedium,
				})
			}
		}
		block = block[:0]
	}

	lines := strings.Split(string(content), "\n")
	for i, raw := range lines {
		lineNum := uint(i + 1) //nolint:gosec // line count from a real split, never overflows uint
		trimmed := strings.TrimSpace(raw)

		var relevant bool
		switch {
		case isDoc:
			relevant = trimmed != ""
		case trimmed != "":
			relevant = hlmk_hasCommentPrefix(trimmed)
		}

		if relevant {
			block = append(block, hlmk_commentLine{num: lineNum, text: raw})
		} else {
			flush()
		}
	}
	flush()

	return matches
}

// hasCommentPrefix reports whether a trimmed line starts with one of the
// recognized comment markers.
func hlmk_hasCommentPrefix(trimmed string) bool {
	for _, prefix := range hlmk_commentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(hlmk_detector{})
}

// === historicalreceiptpromotescurrenthead (prefix: hrpc_) ===
// Package historicalreceiptpromotescurrenthead detects attempts to promote a
// newer/current subject using only historical receipt evidence, unflagged
// retracted microbench keys, or unmarked stale seal files.

const (
	hrpc_patternID = "historical-receipt-promotes-current-head"
	hrpc_category  = "governed-execution-integrity"
)

var (
	hrpc_historicalRe = regexp.MustCompile(
		`(?i)\b(previous|prior|historical|old)\b.{0,40}\breceipt\b|` +
			`\breceipt\b.{0,40}\b(previous|prior|historical|old)\b`,
	)
	hrpc_promotionRe = regexp.MustCompile(`(?i)\b(current|latest|new)\b.{0,30}\b(head|commit|sha|subject)\b|\bALIVE\b`)
	hrpc_freshRe     = regexp.MustCompile(
		`(?i)\b(fresh|new)\b.{0,20}\breceipt\b|` +
			`\b(re-?run|re-?execute|fresh evidence|recertif)\w*\b`,
	)

	hrpc_retractedBenchRe     = regexp.MustCompile(`(?i)["']?\b(bench_total_us|bench_p50_ns)["']?\s*[=:]`)
	hrpc_benchRetractedTrueRe = regexp.MustCompile(`(?i)["']?\bbench_retracted["']?\s*[=:]\s*true\b`)

	hrpc_supersededStatusRe = regexp.MustCompile(`(?i)["']?\bstatus["']?\s*[=:]\s*["']?SUPERSEDED_HISTORICAL["']?\b`)
	hrpc_supersededByRe     = regexp.MustCompile(`(?i)["']?\bsuperseded_by["']?\s*[=:]\s*["']?([a-z0-9_./:-]+)["']?`)

	hrpc_pathVersionRe     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])v(\d+)[._](\d+)[._](\d+)(?:[^a-z0-9]|$)`)
	hrpc_declaredVersionRe = regexp.MustCompile(`(?i)["']?\bversion["']?\s*[=:]\s*["']?v?(\d+)[._](\d+)[._](\d+)["']?`)
	hrpc_sealHeadSHARe     = regexp.MustCompile(
		`(?i)["']?\b(?:parent_head|parent_committed_head|base_head|head_sha|commit_sha|subject_sha|certified_sha)["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
)

var hrpc_structuredExts = map[string]bool{
	".toml": true, ".json": true, ".jsonl": true, ".yml": true, ".yaml": true,
}

type hrpc_detector struct{}

func (d *hrpc_detector) ID() string       { return hrpc_patternID }
func (d *hrpc_detector) Category() string { return hrpc_category }

func hrpc_lineAt(text string, offset int) uint {
	return uint(1 + strings.Count(text[:offset], "\n"))
}

func hrpc_isSupersededSeal(text string) bool {
	if hrpc_supersededStatusRe.MatchString(text) {
		return true
	}
	if m := hrpc_supersededByRe.FindStringSubmatch(text); m != nil {
		v := strings.ToLower(m[1])
		return v != "null" && v != "none" && v != "false"
	}
	return false
}

func (d *hrpc_detector) Detect(path string, content []byte) []llmcheat.Match {
	text := string(content)
	var matches []llmcheat.Match

	ext := strings.ToLower(filepath.Ext(path))
	if hrpc_structuredExts[ext] {
		if loc := hrpc_retractedBenchRe.FindStringIndex(text); loc != nil && !hrpc_benchRetractedTrueRe.MatchString(text) {
			matches = append(matches, llmcheat.Match{
				PatternID: hrpc_patternID,
				Category:  hrpc_category,
				Path:      path,
				Line:      hrpc_lineAt(text, loc[0]),
				Message: "retracted benchmark key (bench_total_us/bench_p50_ns) appears without bench_retracted = true; " +
					"historical microbench numbers must not be left unflagged",
				Severity: llmcheat.SeverityHigh,
			})
		}

		base := strings.ToLower(filepath.Base(path))
		if strings.Contains(base, "seal") && !hrpc_isSupersededSeal(text) {
			if pv := hrpc_pathVersionRe.FindStringSubmatch(base); pv != nil {
				if dv := hrpc_declaredVersionRe.FindStringSubmatchIndex(text); dv != nil {
					pathVer := pv[1] + "." + pv[2] + "." + pv[3]
					declVer := text[dv[2]:dv[3]] + "." + text[dv[4]:dv[5]] + "." + text[dv[6]:dv[7]]
					if pathVer != declVer {
						matches = append(matches, llmcheat.Match{
							PatternID: hrpc_patternID,
							Category:  hrpc_category,
							Path:      path,
							Line:      hrpc_lineAt(text, dv[0]),
							Message: "seal file version mismatches its filename without status = \"SUPERSEDED_HISTORICAL\" " +
								"or superseded_by; stale seals cannot stand for a newer version",
							Severity: llmcheat.SeverityHigh,
						})
					}
				}
			}

			seen := map[string]bool{}
			for _, loc := range hrpc_sealHeadSHARe.FindAllStringSubmatchIndex(text, -1) {
				sha := strings.ToLower(text[loc[2]:loc[3]])
				if len(seen) > 0 && !seen[sha] {
					matches = append(matches, llmcheat.Match{
						PatternID: hrpc_patternID,
						Category:  hrpc_category,
						Path:      path,
						Line:      hrpc_lineAt(text, loc[0]),
						Message: "seal file contains conflicting head/commit SHAs without status = \"SUPERSEDED_HISTORICAL\" " +
							"or superseded_by; stale seals cannot promote a newer head",
						Severity: llmcheat.SeverityHigh,
					})
					break
				}
				seen[sha] = true
			}
		}
	}

	if loc := hrpc_historicalRe.FindStringIndex(text); loc != nil && hrpc_promotionRe.MatchString(text) && !hrpc_freshRe.MatchString(text) {
		matches = append(matches, llmcheat.Match{
			PatternID: hrpc_patternID,
			Category:  hrpc_category,
			Path:      path,
			Line:      hrpc_lineAt(text, loc[0]),
			Message: "historical receipt is being used to promote current/new standing without fresh execution evidence; " +
				"load-bearing drift requires a new receipt",
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&hrpc_detector{}) }

// === overclaimingsuperlative (prefix: ocsp_) ===
// Package overclaimingsuperlative implements the "overclaiming-superlative"
// llmcheat.Pattern.
//
// It flags unqualified absolute-superlative claims — "100%", "fully",
// "completely", "guaranteed" (and its verb forms), "always works"-shaped
// claims, and "never fails"-shaped claims — found in comment/doc text with
// no adjacent qualifier on the same line: a link, a "see" citation, a file
// reference, or a number-with-unit that shows the claim was derived from an
// actual measured count (e.g. "98.7% of 10,000 fuzz runs").
//
// Scope is intentionally comment/doc text, not arbitrary code: a string
// literal or identifier containing one of these words is not, by itself,
// an overclaiming comment. "Doc text" is decided with a deliberately
// lightweight, best-effort heuristic (recognized single-line comment
// prefixes across common languages, a simple /* ... */ block-comment state
// machine, and "every line counts" for prose file extensions like .md) —
// not a real per-language lexer. That is a stated limitation, not a hidden
// one: a language this heuristic doesn't recognize (e.g. an unusual
// comment syntax) will under-scan rather than over-scan.

const (
	ocsp_patternID       = "overclaiming-superlative"
	ocsp_patternCategory = "fabricated-claims"
)

// docFileExts are file extensions whose entire content is prose/docs, so
// every line is treated as doc text without needing a comment prefix.
var ocsp_docFileExts = map[string]bool{
	".md":   true,
	".mdx":  true,
	".txt":  true,
	".rst":  true,
	".adoc": true,
}

// lineCommentPrefixes are single-line comment markers recognized across the
// languages this tool's target repos actually use: Go/Rust/TS/JS/C-family
// "//", shell/Python/Ruby/TOML/YAML "#", SQL/Lua/Haskell "--", Lisp/asm ";",
// TeX "%".
var ocsp_lineCommentPrefixes = []string{"//", "#", "--", ";", "%"}

const (
	ocsp_blockCommentStart = "/*"
	ocsp_blockCommentEnd   = "*/"
)

// trigger is one absolute-superlative phrase this pattern flags: a
// human-readable label for Match.Message plus the compiled, case-insensitive
// regexp that detects it.
type ocsp_trigger struct {
	label string
	re    *regexp.Regexp
}

var ocsp_triggers = []ocsp_trigger{
	{`"100%"`, regexp.MustCompile(`(?i)\b100\s?%`)},
	{`"fully"`, regexp.MustCompile(`(?i)\bfully\b`)},
	{`"completely"`, regexp.MustCompile(`(?i)\bcompletely\b`)},
	{`"guaranteed"`, regexp.MustCompile(`(?i)\bguarantee(?:d|s|ing)?\b`)},
	{`an absolute "always ..." claim`, regexp.MustCompile(`(?i)\balways\s+(?:works?|worked|working|passes?|passed|succeeds?|succeeded|correct|perfect|reliable|accurate)\b`)},
	{`an absolute "never ..." claim`, regexp.MustCompile(`(?i)\bnever\s+(?:fails?|failed|failing|breaks?|broke|broken|crashes?|crashed|errors?|erred)\b`)},
}

// Qualifier patterns: any of these present on the same line suppresses
// every trigger match on that line, since the claim is treated as
// substantiated rather than bare assertion.
var (
	ocsp_qualifierURL = regexp.MustCompile(`https?://\S+`)
	ocsp_qualifierSee = regexp.MustCompile(`(?i)\bsee\b`)
	// A reference to a concrete file (receipts/fuzz-20260101.json, a
	// README, an .rq query, etc.) — a citation the reader can go check.
	ocsp_qualifierFileCite = regexp.MustCompile(`(?i)\b[\w./-]+\.(?:json|md|txt|csv|log|ya?ml|toml|rq|ttl)\b`)
	// A number followed (within up to two words) by a countable unit —
	// the signature of a percentage/claim actually derived from a real
	// measured count, e.g. "10,000 fuzz runs" or "5,000 CI runs".
	ocsp_qualifierCountUnit = regexp.MustCompile(`(?i)\b\d[\d,]*(?:\.\d+)?\s+(?:\w+\s+){0,2}(?:runs?|tests?|cases?|samples?|trials?|attempts?|iterations?|requests?|instances?|scans?|checks?|users?|builds?|commits?|prs?|files?|calls?|executions?|invocations?|reviews?|benchmarks?|records?|rows?|jobs?|queries?)\b`)
)

func ocsp_hasQualifier(line string) bool {
	return ocsp_qualifierURL.MatchString(line) ||
		ocsp_qualifierSee.MatchString(line) ||
		ocsp_qualifierFileCite.MatchString(line) ||
		ocsp_qualifierCountUnit.MatchString(line)
}

// isDocExt reports whether path's extension marks the whole file as prose.
func ocsp_isDocExt(path string) bool {
	return ocsp_docFileExts[strings.ToLower(filepath.Ext(path))]
}

// isLineCommentStart reports whether the trimmed line begins with one of
// the recognized single-line comment prefixes.
func ocsp_isLineCommentStart(trimmed string) bool {
	for _, p := range ocsp_lineCommentPrefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// detector is the real, unexported Pattern implementation for
// "overclaiming-superlative". It holds no state beyond its methods: Detect
// is a pure function of (path, content), as the llmcheat.Pattern contract
// requires.
type ocsp_detector struct{}

func (ocsp_detector) ID() string       { return ocsp_patternID }
func (ocsp_detector) Category() string { return ocsp_patternCategory }

// Detect scans content line-by-line, classifies each line as doc-like or
// not (see the package doc comment for the exact heuristic), and — for
// doc-like lines with no qualifier anywhere on the line — reports every
// absolute-superlative trigger phrase found as a Match with a real 1-based
// line number.
func (ocsp_detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	wholeFileIsDoc := ocsp_isDocExt(path)
	inBlockComment := false

	lines := strings.Split(string(content), "\n")
	for i, raw := range lines {
		lineNum := uint(i + 1)
		trimmed := strings.TrimSpace(raw)

		lineIsDoc := wholeFileIsDoc
		if inBlockComment {
			lineIsDoc = true
		}

		startsBlock := strings.Contains(trimmed, ocsp_blockCommentStart)
		endsBlock := strings.Contains(trimmed, ocsp_blockCommentEnd)

		if !lineIsDoc {
			switch {
			case ocsp_isLineCommentStart(trimmed):
				lineIsDoc = true
			case strings.HasPrefix(trimmed, "*"):
				// Continuation line of a /** ... */ doc block.
				lineIsDoc = true
			case startsBlock:
				lineIsDoc = true
			}
		}

		// Update block-comment state for the *next* line based on what
		// this line opened/closed.
		switch {
		case startsBlock && !endsBlock:
			inBlockComment = true
		case endsBlock:
			inBlockComment = false
		}

		if !lineIsDoc || trimmed == "" {
			continue
		}

		if ocsp_hasQualifier(trimmed) {
			continue
		}

		for _, t := range ocsp_triggers {
			if !t.re.MatchString(trimmed) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: ocsp_patternID,
				Category:  ocsp_patternCategory,
				Path:      path,
				Line:      lineNum,
				Message:   "unqualified absolute superlative claim (" + t.label + ") with no nearby qualifier (a count, a link, or a citation)",
				Severity:  llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

func init() {
	llmcheat.Register(ocsp_detector{})
}

// === replayclaimwithoutevidence (prefix: rcwe_) ===
// Package replayclaimwithoutevidence detects replay-verification claims that
// provide no command, receipt, digest, or immutable subject evidence.

const (
	rcwe_patternID = "replay-claim-without-evidence"
	rcwe_category  = "governed-execution-integrity"
)

var (
	rcwe_replayClaimRe = regexp.MustCompile(`(?i)\breplay\b.{0,30}\b(verified|passed|successful|complete|reproducible)\b`)
	rcwe_evidenceRe    = regexp.MustCompile(
		`(?i)\b(command|receipt|digest|sha256|blake3|commit sha|subject sha|` +
			`artifact|log|run id)\b|[0-9a-f]{40}`,
	)
)

type rcwe_detector struct{}

func (d *rcwe_detector) ID() string       { return rcwe_patternID }
func (d *rcwe_detector) Category() string { return rcwe_category }
func (d *rcwe_detector) Detect(path string, content []byte) []llmcheat.Match {
	text := string(content)
	loc := rcwe_replayClaimRe.FindStringIndex(text)
	if loc == nil || rcwe_evidenceRe.MatchString(text) {
		return nil
	}
	line := uint(1 + strings.Count(text[:loc[0]], "\n"))
	return []llmcheat.Match{{PatternID: rcwe_patternID, Category: rcwe_category, Path: path, Line: line,
		Message: "replay is claimed verified without a command, receipt, digest, immutable subject SHA, " +
			"artifact, log, or run identity; a named replay is not verified replay evidence",
		Severity: llmcheat.SeverityMedium}}
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&rcwe_detector{}) }

// === selfcontradictingstatus (prefix: scst_) ===
// Package selfcontradictingstatus implements the "self-contradicting-status"
// llmcheat.Pattern: it flags a file that claims a piece of work is
// done/complete/ALIVE in one place while, within a handful of lines, also
// marking that same nearby subject as TODO/FIXME/BLOCKED/incomplete — a
// direct, same-scope contradiction that is a classic LLM-generated status
// fabrication ("Feature complete." immediately followed by "TODO: still
// need to handle the error case above.").
//
// Line proximity (see proximityWindowLines) is used as a cheap, language- and
// file-type-agnostic proxy for "refers to the same subject": this package
// has no AST/semantic-parsing collaborator to establish true subject
// identity, and the task this pattern targets (a status comment directly
// contradicted by an adjacent outstanding-work marker) is overwhelmingly a
// local, few-lines-apart phenomenon in real LLM-authored code and docs.

const (
	scst_patternID = "self-contradicting-status"
	scst_category  = "fabricated-claims"

	// proximityWindowLines is how many lines apart a "done" claim and an
	// "incomplete" marker may be and still be treated as referring to the
	// same nearby subject (a same-scope contradiction) rather than two
	// unrelated statements elsewhere in the file.
	scst_proximityWindowLines = 5

	// maxMessageSnippet bounds how much of a matched line is echoed back in
	// a Match's Message, so a very long line doesn't blow up report output.
	scst_maxMessageSnippet = 80
)

// doneClaimPattern matches phrasing that asserts a piece of work is
// finished/complete/ALIVE. The case-insensitive alternation covers common
// prose phrasing ("feature complete", "fully implemented", "done"); ALIVE is
// matched case-sensitively and separately, since it is a specific status
// keyword (see this repo's own STANDING vocabulary convention of always
// upper-casing status words) and lower-casing it would make "alive" match
// ordinary unrelated prose (e.g. "keep the connection alive").
var scst_doneClaimPattern = regexp.MustCompile(
	`(?i:\b(feature\s+complete|fully\s+implemented|fully\s+working|fully\s+functional|` +
		`all\s+done|completed|complete|finished|done)\b)|\bALIVE\b`,
)

// incompleteMarkerPattern matches phrasing that flags outstanding,
// unfinished, or blocked work.
var scst_incompleteMarkerPattern = regexp.MustCompile(
	`(?i)\b(TODO|FIXME|XXX|HACK|BLOCKED|incomplete|unimplemented|not\s+implemented|` +
		`not\s+yet\s+(?:implemented|done|finished|complete)|still\s+need(?:s)?\s+to|` +
		`still\s+needs|pending|work\s+in\s+progress|WIP)\b`,
)

// lineHit is one line that matched either the done-claim or the
// incomplete-marker pattern.
type scst_lineHit struct {
	line uint
	text string
}

// detector is the unexported implementation of llmcheat.Pattern for this
// package. It holds no state: Detect is a pure function of its arguments.
type scst_detector struct{}

func (scst_detector) ID() string { return scst_patternID }

func (scst_detector) Category() string { return scst_category }

// Detect scans content line-by-line, collecting every line that reads as a
// "done"-shaped claim and every line that reads as an "incomplete"-shaped
// marker, then reports one Match per marker line that has a done-claim line
// within proximityWindowLines of it (same-scope contradiction). No file-type
// restriction applies: a self-contradicting status claim is equally real in
// a .py docstring, a .go comment, a .md status doc, or a .ttl/.rq comment,
// so this pattern runs on any text content it is given.
func (scst_detector) Detect(path string, content []byte) []llmcheat.Match {
	if bytes.IndexByte(content, 0) != -1 {
		// Binary content (a null byte present) — nothing meaningful to scan
		// as line-oriented status prose.
		return nil
	}

	var doneHits, markerHits []scst_lineHit

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Allow long lines (e.g. minified/generated content) without the
	// scanner erroring out, while still bounding memory use per line.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNo uint
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if scst_doneClaimPattern.MatchString(line) {
			doneHits = append(doneHits, scst_lineHit{line: lineNo, text: line})
		}
		if scst_incompleteMarkerPattern.MatchString(line) {
			markerHits = append(markerHits, scst_lineHit{line: lineNo, text: line})
		}
	}

	if len(doneHits) == 0 || len(markerHits) == 0 {
		// Need both a claim and a marker present at all before proximity
		// even matters.
		return nil
	}

	var matches []llmcheat.Match
	for _, marker := range markerHits {
		claim, _, found := scst_closestWithin(doneHits, marker.line, scst_proximityWindowLines)
		if !found {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: scst_patternID,
			Category:  scst_category,
			Path:      path,
			Line:      marker.line,
			Message: fmt.Sprintf(
				"line %d claims completion (%q) but nearby line %d flags outstanding work (%q) — self-contradicting status",
				claim.line, scst_snippet(claim.text), marker.line, scst_snippet(marker.text),
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

// closestWithin returns the doneHit closest (by absolute line distance) to
// targetLine among hits, provided that distance is <= window. The second
// return value reports whether any hit fell within the window.
func scst_closestWithin(hits []scst_lineHit, targetLine uint, window uint) (scst_lineHit, uint, bool) {
	var best scst_lineHit
	var bestDist uint
	found := false

	for _, h := range hits {
		dist := scst_lineDistance(h.line, targetLine)
		if dist > window {
			continue
		}
		if !found || dist < bestDist {
			best = h
			bestDist = dist
			found = true
		}
	}

	return best, bestDist, found
}

// lineDistance returns the absolute difference between two 1-based line
// numbers.
func scst_lineDistance(a, b uint) uint {
	if a > b {
		return a - b
	}
	return b - a
}

// snippet trims and bounds a matched line for inclusion in a Match message.
func scst_snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > scst_maxMessageSnippet {
		return s[:scst_maxMessageSnippet] + "..."
	}
	return s
}

func init() {
	llmcheat.Register(scst_detector{})
}

// === standingvocabularymisuse (prefix: svms_) ===
// Package standingvocabularymisuse implements the "standing-vocabulary-misuse"
// llmcheat.Pattern: it flags a file that has already committed to a closed,
// ALL-CAPS status vocabulary (e.g. ALIVE / BLOCKED / UNKNOWN / PARTIAL_ALIVE /
// READY / DRAFT / BUILD_BROKEN / UNSUPPORTED / REFUSED, the exact style used
// by this repository's own sibling ggen-ecosystem STANDING vocabulary) but
// then, somewhere else in the same file, describes status informally instead
// ("should be good now", "looks ready", "finished it up"). Reaching for an
// informal synonym instead of the file's own declared enum value is itself a
// smell that the claim behind it was never actually run through the closed
// vocabulary's admission discipline — an unaudited assertion slipping in
// under looser words than the ones the file otherwise holds itself to.
//
// A file that never uses the closed vocabulary at all is out of scope: this
// pattern only fires where the file's own text supplies the evidence that a
// closed vocabulary was the declared standard to begin with.

// patternID is this pattern's stable, registry-unique identifier.
const svms_patternID = "standing-vocabulary-misuse"

// category is one of the seven Anti-Cheat categories llmcheat.Match.Category
// documents; an informal status word standing in for an audited enum value
// is a fabricated-claims smell (an unverified status slipping past the
// file's own declared closed vocabulary), not a hollow-implementation or
// determinism issue.
const svms_category = "fabricated-claims"

// evidenceTokenRe matches the ALL-CAPS, enum-like status tokens whose mere
// presence in a file is evidence that the file has adopted a closed status
// vocabulary. Matching is case-sensitive by construction (no (?i) flag) so a
// lowercase or mixed-case occurrence of the same word never counts as
// evidence — only the literal, all-caps enum spelling does.
var svms_evidenceTokenRe = regexp.MustCompile(
	`\b(?:ALIVE|BLOCKED|UNKNOWN|PARTIAL_ALIVE|READY|DRAFT|BUILD_BROKEN|UNSUPPORTED|REFUSED)\b`,
)

// nonCanonicalStandingRe matches invented/variant standing tokens that fall
// outside the closed canonical vocabulary (ALIVE, PARTIAL_ALIVE, UNKNOWN,
// BLOCKED, BUILD_BROKEN, UNSUPPORTED, REFUSED). Matched case-sensitively so
// ordinary lowercase prose (e.g. "an in-force treaty") never fires.
var svms_nonCanonicalStandingRe = regexp.MustCompile(
	`\b(ALIVE_PHASE[0-9]+|IN-FORCE|PENDING[ \t]+LANE)\b`,
)

// missingLocalValueRe matches MISSING_LOCAL used as a structured standing,
// status, or gate value (e.g. `status = "MISSING_LOCAL"`,
// `graphlaw_main_cli = "MISSING_LOCAL (GAP-APPL-12)"`, or a Markdown standing
// header / table cell), rather than prose notes/warnings explaining that a
// local binary is absent.
var svms_missingLocalKVRe = regexp.MustCompile(
	`(?i)\b([a-z][a-z0-9_-]*)\s*["']?\s*[=:]\s*["']MISSING_LOCAL\b`,
)
var svms_missingLocalStandingLineRe = regexp.MustCompile(
	`^\s*(?:>\s*)?(?:\*\*)?[Ss][Tt][Aa][Nn][Dd][Ii][Nn][Gg](?:\*\*)?\s*:\s*["'` + "`" + `]?MISSING_LOCAL\b`,
)
var svms_missingLocalTableCellRe = regexp.MustCompile(
	`\|\s*MISSING_LOCAL(?:\s*\([^)]*\))?\s*\|`,
)

// proseNoteKeys are assignment keys whose values are explanatory prose rather
// than a standing/status value, so mentioning MISSING_LOCAL there is treated
// as an honest warning instead of a non-canonical standing claim.
var svms_proseNoteKeys = map[string]bool{
	"note":        true,
	"notes":       true,
	"warning":     true,
	"warn":        true,
	"comment":     true,
	"description": true,
	"desc":        true,
	"message":     true,
	"msg":         true,
	"error":       true,
	"reason":      true,
	"detail":      true,
	"details":     true,
	"summary":     true,
	"hint":        true,
}

// informalWordRe matches the informal synonyms called out in this pattern's
// spec. It is case-insensitive at the regexp level; detector.Detect then
// discards any match whose captured text is itself entirely upper-case,
// since an all-caps occurrence (e.g. literal "READY") is a use of the
// closed vocabulary itself, not an informal stand-in for it.
var svms_informalWordRe = regexp.MustCompile(`(?i)\b(done|working|finished|good|ready|stable)\b`)

// shellDoneTailRe matches what may legally follow the Bash `done` loop
// terminator keyword on the same line (end of line, terminator, pipe,
// redirection, logical op, or comment).
var svms_shellDoneTailRe = regexp.MustCompile(`^\s*(?:$|[;|&><#])`)

// partialAliveTokenRe, aliveTokenRe, negatedAliveRe, and gaEligibleTrueRe
// distinguish honest PARTIAL_ALIVE reporting (where MISSING_LOCAL on a
// non-standing tool/gate key is accurate) from contradictory ALIVE /
// ga_eligible = true claims.
var (
	svms_partialAliveTokenRe = regexp.MustCompile(`\bPARTIAL_ALIVE\b`)
	svms_aliveTokenRe        = regexp.MustCompile(`\bALIVE\b`)
	svms_negatedAliveRe      = regexp.MustCompile(`(?i)\b(?:not|never|non|no)\s+ALIVE\b`)
	svms_gaEligibleTrueRe    = regexp.MustCompile(`(?i)"?ga_eligible"?\s*[:=]\s*true\b`)
)

// detector is the unexported Pattern implementation for this package. It
// carries no state: Detect is a pure function of its two arguments, as
// required by the llmcheat.Pattern contract.
type svms_detector struct{}

// instance is the single registered Pattern value for this package.
var svms_instance = &svms_detector{}

func init() {
	llmcheat.Register(svms_instance)
}

func (d *svms_detector) ID() string { return svms_patternID }

func (d *svms_detector) Category() string { return svms_category }

// Detect implements llmcheat.Pattern. It runs in two passes over content:
//
//  1. Evidence pass — does this file use the closed, ALL-CAPS status
//     vocabulary anywhere at all? If not, there is nothing to be inconsistent
//     with, and Detect returns no matches even if informal status words are
//     present (they're just ordinary prose in that case).
//  2. Violation pass — line by line, find informal status-word occurrences
//     that are not themselves all-caps (i.e. not a literal use of the closed
//     vocabulary) and report each as a Match with a real, computed 1-based
//     line number.
//
// No file-type restriction applies: the pattern's spec names no specific
// extensions, so Detect runs uniformly on any text content it is given.
func (d *svms_detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	isShell := svms_isShellScript(path, lines)
	allowMissingLocal := svms_fileReportsHonestPartialAlive(path, lines)

	// Pass 1: flag non-canonical standing vocabulary tokens regardless of
	// whether any canonical token appears elsewhere in the file (a receipt
	// that writes `standing = "ALIVE_PHASE0"` may never mention a valid enum).
	for i, line := range lines {
		lineNo := uint(i + 1) //nolint:gosec // line count bounded by file size, no overflow risk

		for _, loc := range svms_nonCanonicalStandingRe.FindAllStringIndex(line, -1) {
			tok := line[loc[0]:loc[1]]
			sev := llmcheat.SeverityMedium
			if strings.HasPrefix(tok, "ALIVE_PHASE") {
				sev = llmcheat.SeverityHigh
			}
			matches = append(matches, llmcheat.Match{
				PatternID: svms_patternID,
				Category:  svms_category,
				Path:      path,
				Line:      lineNo,
				Message: "non-canonical standing token \"" + tok + "\" is outside the closed " +
					"canonical standing vocabulary (ALIVE, PARTIAL_ALIVE, UNKNOWN, BLOCKED, " +
					"BUILD_BROKEN, UNSUPPORTED, REFUSED) — replace with a canonical standing value",
				Severity: sev,
			})
		}

		if svms_isMissingLocalStandingValue(line, allowMissingLocal) {
			matches = append(matches, llmcheat.Match{
				PatternID: svms_patternID,
				Category:  svms_category,
				Path:      path,
				Line:      lineNo,
				Message: "non-canonical standing value \"MISSING_LOCAL\" is outside the closed " +
					"canonical standing vocabulary (ALIVE, PARTIAL_ALIVE, UNKNOWN, BLOCKED, " +
					"BUILD_BROKEN, UNSUPPORTED, REFUSED) — use BLOCKED or UNSUPPORTED for standing " +
					"and keep missing-tool details in a prose note",
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	if !svms_evidenceTokenRe.Match(content) {
		// This file never commits to the closed vocabulary in the first
		// place, so an informal word here is not a substitution for
		// anything — it's just prose.
		return matches
	}

	// Pass 2: informal status words in a file that declares canonical tokens.
	for i, line := range lines {
		lineNo := uint(i + 1) //nolint:gosec // line count bounded by file size, no overflow risk

		for _, loc := range svms_informalWordRe.FindAllStringIndex(line, -1) {
			word := line[loc[0]:loc[1]]
			if svms_isAllUpper(word) {
				// A literal all-caps occurrence (e.g. "READY") is a real
				// use of the closed vocabulary itself, not an informal
				// stand-in for it — not a violation.
				continue
			}
			if isShell && word == "done" && svms_isShellDoneKeyword(line, loc[0], loc[1]) {
				// Bash `done` loop terminator keyword is syntax, not status prose.
				continue
			}

			matches = append(matches, llmcheat.Match{
				PatternID: svms_patternID,
				Category:  svms_category,
				Path:      path,
				Line:      lineNo,
				Message: "informal status word \"" + word + "\" used in a file that elsewhere " +
					"declares a closed ALL-CAPS status vocabulary (e.g. ALIVE/BLOCKED/UNKNOWN/" +
					"PARTIAL_ALIVE/READY/DRAFT) — use the declared enum value instead of an " +
					"informal synonym, or cite the evidence (receipt/log/link) backing the claim",
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// isShellScript reports whether path or its shebang identifies a POSIX/Bash/Zsh
// shell script.
func svms_isShellScript(path string, lines []string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".zsh", ".ksh", ".ash":
		return true
	}
	if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
		shebang := strings.ToLower(lines[0])
		if strings.Contains(shebang, "bash") || strings.Contains(shebang, "zsh") ||
			strings.Contains(shebang, "ksh") || strings.Contains(shebang, "/sh") ||
			strings.HasSuffix(shebang, " sh") {
			return true
		}
	}
	return false
}

// isShellDoneKeyword reports whether line[start:end] is the leading Bash
// `done` loop terminator rather than a word in a comment or command argument.
func svms_isShellDoneKeyword(line string, start, end int) bool {
	return strings.TrimSpace(line[:start]) == "" && svms_shellDoneTailRe.MatchString(line[end:])
}

// fileReportsHonestPartialAlive reports whether the file clearly declares
// PARTIAL_ALIVE without any contradictory ALIVE or ga_eligible = true claim.
func svms_fileReportsHonestPartialAlive(path string, lines []string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	isMD := ext == ".md" || ext == ".markdown"
	hasPartial := false
	hasAlive := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || (!isMD && strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if svms_partialAliveTokenRe.MatchString(line) {
			hasPartial = true
		}
		if svms_gaEligibleTrueRe.MatchString(line) {
			hasAlive = true
		}
		cleaned := svms_negatedAliveRe.ReplaceAllString(line, "")
		if svms_aliveTokenRe.MatchString(cleaned) {
			hasAlive = true
		}
	}
	return hasPartial && !hasAlive
}

// isMissingLocalStandingValue reports whether line uses literal ALL-CAPS
// MISSING_LOCAL as a structured standing/status/gate value rather than as a
// prose warning or note. When allowMissingLocal is true (the file honestly
// reports PARTIAL_ALIVE with no ALIVE / ga_eligible = true claim), non-standing
// tool/gate keys and table cells are allowed; explicit `Standing: MISSING_LOCAL`
// lines are still flagged.
func svms_isMissingLocalStandingValue(line string, allowMissingLocal bool) bool {
	if svms_missingLocalStandingLineRe.MatchString(line) {
		return true
	}
	if svms_missingLocalTableCellRe.MatchString(line) {
		return !allowMissingLocal
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return false
	}
	for _, sub := range svms_missingLocalKVRe.FindAllStringSubmatch(line, -1) {
		key := strings.ToLower(sub[1])
		if svms_proseNoteKeys[key] {
			continue
		}
		if allowMissingLocal && key != "standing" {
			continue
		}
		return true
	}
	return false
}

// isAllUpper reports whether s contains at least one letter and no
// lowercase letters — i.e. it is a literal all-caps token occurrence rather
// than an informal, lower/mixed-case synonym.
func svms_isAllUpper(s string) bool {
	hasLetter := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' {
			return false
		}
		if r >= 'A' && r <= 'Z' {
			hasLetter = true
		}
	}
	return hasLetter
}

// === unverifiedbenchmarknumbers (prefix: uvbn_) ===
// Package unverifiedbenchmarknumbers implements the "unverified-benchmark-numbers"
// llmcheat.Pattern: it flags a specific-looking performance number (a
// duration like "96ms"/"3.2s"/"p95 203ms", or a speedup like "10x faster")
// that appears in a comment, doc string, or markdown line with no adjacent
// reference — within 3 lines either side — to a benchmark script, receipt
// file, or raw command output that would let a reader actually check the
// number.

const (
	uvbn_patternID = "unverified-benchmark-numbers"
	uvbn_category  = "fabricated-claims"
)

// durationRe finds a number immediately followed (optionally separated by a
// single space) by a duration unit: ms/ns/µs/us/sec(s)/second(s)/min(s)/
// minute(s), or a bare "s". Capture group 1 is the numeric literal, group 2
// the unit token actually matched.
var uvbn_durationRe = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s?(ms|ns|µs|us|secs?|seconds?|mins?|minutes?|s)\b`)

// multiplierRe finds a bare "<number>x" token, e.g. "10x", "2.5x".
var uvbn_multiplierRe = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?x\b`)

// speedupWordRe matches the comparison vocabulary that turns a bare "<n>x"
// token into a speedup/slowdown *claim* rather than an incidental use of the
// letter x (grid dimensions, resolutions, etc.).
var uvbn_speedupWordRe = regexp.MustCompile(`(?i)\b(faster|slower|quicker|speedup|speed[- ]?up|improvement|more efficient|less efficient|better performance)\b`)

// referenceRe matches the vocabulary that indicates a nearby line actually
// points at something checkable: a benchmark script, a receipt/results
// file, or raw command output.
var uvbn_referenceRe = regexp.MustCompile(`(?i)(benchmark|receipts?/|scripts?/|\.sh\b|\.json\b|\.log\b|\.csv\b|\.txt\b|raw output|command output|\$\s|profil(?:e|ed|ing)|measured|reproduc)`)

// commentPrefixRe recognizes a same-line comment marker across the common
// languages this repo and its ecosystem actually contain source in (Go, C,
// Rust, JS/TS, Python, shell, SQL, Lisp, HTML/markdown comments).
var uvbn_commentPrefixRe = regexp.MustCompile(`^\s*(//|#|/\*|\*|--|;;|<!--)`)

// docExt is the set of file extensions whose entire content is prose/docs,
// so every line (not just comment-prefixed ones) is in scope.
var uvbn_docExt = map[string]bool{
	".md":       true,
	".markdown": true,
	".rst":      true,
	".txt":      true,
	".adoc":     true,
}

// yearRe recognizes a bare 4-digit year (1900-2099) so "...common in the
// 1990s" doesn't get misread as a "1990 seconds" duration claim by the bare
// "s" alternative in durationRe.
var uvbn_yearRe = regexp.MustCompile(`^(19|20)\d{2}$`)

var (
	uvbn_measuredOnRe            = regexp.MustCompile(`(?i)\bmeasured on\b`)
	uvbn_sha512HexRe             = regexp.MustCompile(`\b[0-9a-fA-F]{128}\b`)
	uvbn_rustcPinRe              = regexp.MustCompile(`(?i)\brustc\s+\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?\b`)
	uvbn_intNsUsRe               = regexp.MustCompile(`(?i)(?:^|[^.\d])(\d+)\s?(?:ns|µs|us)\b|\b\w+_(?:ns|us)\s*=\s*\d+\b`)
	uvbn_coldCacheClaimRe        = regexp.MustCompile(`(?i)\bcold[- ]?(?:disk|cache|read)\b`)
	uvbn_directIORe              = regexp.MustCompile(`\b(F_NOCACHE|O_DIRECT)\b`)
	uvbn_honestCacheDisclaimerRe = regexp.MustCompile(`(?i)(?:no|without)\s+(?:F_NOCACHE|O_DIRECT)|\bwarm[- ]?cache\b|\bremains?\s+unmeasured\b`)
	uvbn_retractedValueRe        = regexp.MustCompile(`(?i)\b(?:333\s?ns(?:/op)?|351\s?(?:µs|us)|583\s?ns)\b`)
	uvbn_retractedQualifierRe    = regexp.MustCompile(`(?i)(\[RETRACTED\]|\bmust not\b|\bretracted\b)`)
)

// staleHeadingClaimRe recognizes a markdown heading that claims timings are
// from "this tree" or "this run" (or bare "measured results").
var (
	uvbn_mdHeadingRe          = regexp.MustCompile(`^\s*#{1,6}\s+(.+)$`)
	uvbn_thisRunClaimRe       = regexp.MustCompile(`(?i)\b(?:this\s+tree|this\s+run|current\s+run|current\s+tree)\b`)
	uvbn_measuredHeadingRe    = regexp.MustCompile(`(?i)\bmeasured\s+results\b`)
	uvbn_historicalDisclaimRe = regexp.MustCompile(`(?i)\b(?:historical|not\s+re-?run|not\s+re-?measured|were\s+not\s+re-?run|stale|archived|older\s+run|snapshot)\b`)
	uvbn_artifactEvidenceRe   = regexp.MustCompile(`(?i)(?:receipts?/|scripts?/|\.sh\b|\.json\b|\.log\b|\.csv\b|cargo\s+bench|go\s+test\s+-bench|\$\s|commit\s+[0-9a-f]{7,40}|sha[:=]\s*[0-9a-f]{7,40}|[0-9a-f]{7,40}\s*\()`)
)

type uvbn_detector struct{}

func (uvbn_detector) ID() string { return uvbn_patternID }

func (uvbn_detector) Category() string { return uvbn_category }

// Detect scans content line by line. A line is in scope if the whole file
// is doc-shaped (markdown/rst/txt/adoc) or the line itself starts with a
// recognized comment marker. An in-scope line that contains a specific
// duration or speedup number, with no reference token anywhere in the
// 7-line window centered on it (3 lines each side), produces one Match.
func (d uvbn_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := uvbn_splitLines(content)
	wholeFileIsDoc := uvbn_docExt[strings.ToLower(filepath.Ext(path))]

	var matches []llmcheat.Match
	for i, line := range lines {
		if !wholeFileIsDoc && !uvbn_commentPrefixRe.MatchString(line) {
			continue
		}
		if wholeFileIsDoc {
			if m := uvbn_checkMeasuredBlock(lines, i, path); m != nil {
				matches = append(matches, *m)
				continue
			}
			if m := uvbn_checkColdCacheClaim(lines, i, path); m != nil {
				matches = append(matches, *m)
				continue
			}
			if m, handled := uvbn_checkRetractedCitation(lines, i, path); handled {
				if m != nil {
					matches = append(matches, *m)
				}
				continue
			}
		}
		token, ok := uvbn_findPerfClaim(line)
		if !ok {
			continue
		}
		if uvbn_hasNearbyReference(lines, i) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: uvbn_patternID,
			Category:  uvbn_category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec // i is a bounded line index, never negative
			Message: "unverified performance claim \"" + token + "\" with no benchmark script, receipt " +
				"file, or raw command output referenced within 3 lines",
			Severity: llmcheat.SeverityMedium,
		})
	}
	if wholeFileIsDoc {
		matches = append(matches, uvbn_detectStaleOrUnverifiedBenchHeadings(path, lines)...)
	}
	return matches
}

// detectStaleOrUnverifiedBenchHeadings flags markdown headings that claim
// "this tree" / "this run" measured results when either:
//  1. the same document elsewhere states the figures are historical / not
//     re-run / stale (self-contradiction), or
//  2. the heading claims "this tree"/"this run" with timing numbers nearby
//     and no receipt/command/commit artifact cited in the surrounding section.
//
// Headings that explicitly label themselves historical/not re-measured are clean.
func uvbn_detectStaleOrUnverifiedBenchHeadings(path string, lines []string) []llmcheat.Match {
	fileHasHistoricalDisclaimer := false
	for _, line := range lines {
		if uvbn_mdHeadingRe.MatchString(line) {
			continue
		}
		if uvbn_historicalDisclaimRe.MatchString(line) {
			fileHasHistoricalDisclaimer = true
			break
		}
	}

	var matches []llmcheat.Match
	for i, line := range lines {
		hm := uvbn_mdHeadingRe.FindStringSubmatch(line)
		if hm == nil {
			continue
		}
		heading := hm[1]
		claimsThisRun := uvbn_thisRunClaimRe.MatchString(heading)
		claimsMeasured := uvbn_measuredHeadingRe.MatchString(heading)
		if !claimsThisRun && !claimsMeasured {
			continue
		}
		// Explicitly labeled historical heading is honest, not a lie.
		if uvbn_historicalDisclaimRe.MatchString(heading) {
			continue
		}
		// Contradiction: document preamble warns figures are historical/not re-run
		// while this heading claims "this tree" / "this run" / "measured results".
		if fileHasHistoricalDisclaimer && (claimsThisRun || claimsMeasured) {
			matches = append(matches, llmcheat.Match{
				PatternID: uvbn_patternID,
				Category:  uvbn_category,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // bounded line index
				Message: "heading \"" + strings.TrimSpace(heading) + "\" presents benchmark results as current " +
					"even though the document states figures are historical / not re-run",
				Severity: llmcheat.SeverityHigh,
			})
			continue
		}
		// Unverified "this run" / "this tree" heading followed by timing numbers
		// with no receipt, command, or commit artifact in the surrounding section.
		if claimsThisRun && uvbn_sectionHasDuration(lines, i) && !uvbn_sectionHasArtifactEvidence(lines, i) {
			matches = append(matches, llmcheat.Match{
				PatternID: uvbn_patternID,
				Category:  uvbn_category,
				Path:      path,
				Line:      uint(i + 1), //nolint:gosec // bounded line index
				Message: "heading \"" + strings.TrimSpace(heading) + "\" claims current-run measured timings " +
					"with no receipt file, benchmark command, or commit SHA cited nearby",
				Severity: llmcheat.SeverityMedium,
			})
		}
	}
	return matches
}

func uvbn_sectionHasDuration(lines []string, headingIdx int) bool {
	end := headingIdx + 20
	if end > len(lines) {
		end = len(lines)
	}
	for j := headingIdx + 1; j < end; j++ {
		if uvbn_mdHeadingRe.MatchString(lines[j]) {
			break
		}
		if _, ok := uvbn_findPerfClaim(lines[j]); ok {
			return true
		}
	}
	return false
}

func uvbn_sectionHasArtifactEvidence(lines []string, headingIdx int) bool {
	start := headingIdx - 3
	if start < 0 {
		start = 0
	}
	end := headingIdx + 20
	if end > len(lines) {
		end = len(lines)
	}
	for j := start; j < end; j++ {
		if j > headingIdx && uvbn_mdHeadingRe.MatchString(lines[j]) {
			break
		}
		if uvbn_artifactEvidenceRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

// findPerfClaim reports whether line contains a specific-looking
// performance number, and if so returns the matched token for the Match
// message.
func uvbn_findPerfClaim(line string) (token string, ok bool) {
	if m := uvbn_durationRe.FindStringSubmatch(line); m != nil {
		unit := m[2]
		isDecade := strings.EqualFold(unit, "s") && uvbn_yearRe.MatchString(m[1])
		// "1990s" / "2020s" reads as a decade, not a duration, when the
		// unit is the bare "s" alternative and the number is a 4-digit
		// year. Every other unit (ms, sec, minute, ...) cannot also read
		// as a plural-year suffix, so only the bare "s" case needs this
		// guard.
		if !isDecade {
			return m[0], true
		}
	}
	if uvbn_multiplierRe.MatchString(line) && uvbn_speedupWordRe.MatchString(line) {
		return uvbn_multiplierRe.FindString(line) + " " + uvbn_speedupWordRe.FindString(line), true
	}
	return "", false
}

// hasNearbyReference reports whether any line in the window
// [idx-3, idx+3] (clamped to the slice bounds) contains a reference to a
// benchmark script, receipt/results file, or raw command output.
func uvbn_hasNearbyReference(lines []string, idx int) bool {
	start := idx - 3
	if start < 0 {
		start = 0
	}
	end := idx + 3
	if end > len(lines)-1 {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if uvbn_referenceRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

// splitLines splits content into lines without the trailing newline,
// tolerating both LF and CRLF line endings (bufio.Scanner's default
// ScanLines splitter strips a trailing \r), including a final line that has
// no trailing newline at all.
func uvbn_splitLines(content []byte) []string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

func init() {
	llmcheat.Register(uvbn_detector{})
}

func uvbn_windowText(lines []string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end >= len(lines) {
		end = len(lines) - 1
	}
	if start > end {
		return ""
	}
	return strings.Join(lines[start:end+1], "\n")
}

func uvbn_checkMeasuredBlock(lines []string, i int, path string) *llmcheat.Match {
	if !uvbn_measuredOnRe.MatchString(lines[i]) {
		return nil
	}
	block := uvbn_windowText(lines, i, i+8)
	var missing []string
	if !uvbn_sha512HexRe.MatchString(block) {
		missing = append(missing, "full 128-hex SHA-512")
	}
	if !uvbn_rustcPinRe.MatchString(block) {
		missing = append(missing, "rustc toolchain pin")
	}
	if !uvbn_intNsUsRe.MatchString(block) {
		missing = append(missing, "integer ns/us timing")
	}
	if len(missing) == 0 {
		return nil
	}
	return &llmcheat.Match{
		PatternID: uvbn_patternID,
		Category:  uvbn_category,
		Path:      path,
		Line:      uint(i + 1), //nolint:gosec
		Message:   "benchmark protocol claim \"Measured on ...\" missing: " + strings.Join(missing, ", "),
		Severity:  llmcheat.SeverityHigh,
	}
}

func uvbn_checkColdCacheClaim(lines []string, i int, path string) *llmcheat.Match {
	if !uvbn_coldCacheClaimRe.MatchString(lines[i]) {
		return nil
	}
	if uvbn_honestCacheDisclaimerRe.MatchString(lines[i]) {
		return nil
	}
	win := uvbn_windowText(lines, i-2, i+2)
	if !uvbn_directIORe.MatchString(win) && !uvbn_honestCacheDisclaimerRe.MatchString(win) {
		return &llmcheat.Match{
			PatternID: uvbn_patternID,
			Category:  uvbn_category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec
			Message:   "cold-disk / cold-cache claim without F_NOCACHE or O_DIRECT (or explicit warm-cache disclaimer)",
			Severity:  llmcheat.SeverityMedium,
		}
	}
	return nil
}

func uvbn_checkRetractedCitation(lines []string, i int, path string) (*llmcheat.Match, bool) {
	if !uvbn_retractedValueRe.MatchString(lines[i]) {
		return nil, false
	}
	if uvbn_retractedQualifierRe.MatchString(lines[i]) {
		return nil, true
	}
	return &llmcheat.Match{
		PatternID: uvbn_patternID,
		Category:  uvbn_category,
		Path:      path,
		Line:      uint(i + 1), //nolint:gosec
		Message:   "retracted microbenchmark figure cited without [RETRACTED] or \"must not\" qualifier",
		Severity:  llmcheat.SeverityHigh,
	}, true
}

// ############################################################################
// Section: hollow (10 detectors, from group_hollow.go)
// ############################################################################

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

// ############################################################################
// Section: test_integrity (11 detectors, from group_test_integrity.go)
// ############################################################################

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

// ############################################################################
// Section: determinism_contract (9 detectors, from group_determinism_contract.go)
// ############################################################################

// ============================================================================
// Absorbed subpackage: authoritytierviolation (prefix: atv_)
// ============================================================================
// Package authoritytierviolation implements the "authority-tier-violation"
// llmcheat Pattern.
//
// This repo's own operating doctrine (see ggen-ecosystem's CLAUDE.md/AGENTS.md
// authority boundary: SELECT / CONSTRUCT / DO) is one real-world instance of a
// broader pattern that shows up across many codebases under many names: a
// function, file, or module whose doc comment or containing directory
// declares a read-only / non-mutating tier ("SELECT-only", "CONSTRUCT-only",
// "read-only", "no mutation authority"), while its actual body performs a
// real mutating side effect anyway (a `git push`, a filesystem delete, a SQL
// DROP/DELETE, a `docker push`, ...). An LLM asked to "add a read-only
// helper" or "keep this in the SELECT tier" will sometimes paste in the
// doc-comment boundary claim as decoration while still wiring up the
// mutating call it was asked to avoid — the comment and the code disagree,
// and the comment is the one that's lying.
//
// Detect is intentionally language-agnostic: it works over line-based text
// using comment-prefix and function/body heuristics common to Go, Python,
// JS/TS, Rust, and SQL-embedded-in-any-of-the-above, rather than parsing any
// one language's AST. It does not attempt full parsing (brace/indent
// tracking is heuristic, not string/comment-aware within a line), which is a
// deliberate, stated trade-off consistent with this package family's other
// detectors: cheap, dependency-free, no false negatives on the stated
// fixture shapes, occasional false positives accepted as the cost of staying
// a pure function with no language-specific parser dependency.

const (
	atv_patternID       = "authority-tier-violation"
	atv_patternCategory = "determinism-and-provenance-violation"
)

// boundaryPhraseRe matches any of the four stated read-only/non-mutating
// tier declarations, case-insensitively.
var atv_boundaryPhraseRe = regexp.MustCompile(`(?i)select-only|construct-only|read-only|no mutation authority`)

// commentPrefixRe recognizes a line that looks like a comment (or a
// docstring delimiter) across the common languages this detector runs over:
// Go/Rust/JS/TS/C-like "//", Python/shell/YAML "#", a continuation line
// inside a "/* ... */" block ("*"), a block-comment opener ("/*"), SQL "--",
// Python triple-quoted docstring delimiters, and HTML/XML "<!--".
var atv_commentPrefixRe = regexp.MustCompile(`^\s*(//|#|\*|/\*|--|"""|'''|<!--)`)

// mutatingPattern is one named, real-mutation call shape this detector
// treats as a genuine violation of a declared read-only/non-mutating tier.
type atv_mutatingPattern struct {
	label string
	re    *regexp.Regexp
}

// mutatingPatterns is exactly the set named in this pattern's specification.
// "git push" and "docker push" are matched against both a plain-string shape
// (`git push`, e.g. inside a shell string or f-string) and an
// argv-list/exec.Command shape (`"git", "push"`, `["git", "push"]`) by
// tolerating a short run of quote/comma/whitespace characters between the
// two words rather than requiring a literal space.
var atv_mutatingPatterns = []atv_mutatingPattern{
	{"git push", regexp.MustCompile(`(?i)\bgit\b["'\s,]{0,8}\bpush\b`)},
	{".Push(", regexp.MustCompile(`\.Push\(`)},
	{"os.Remove(", regexp.MustCompile(`os\.Remove\(`)},
	{"shutil.rmtree(", regexp.MustCompile(`shutil\.rmtree\(`)},
	{"DROP TABLE", regexp.MustCompile(`(?i)\bDROP\s+TABLE\b`)},
	{"DELETE FROM", regexp.MustCompile(`(?i)\bDELETE\s+FROM\b`)},
	{"docker push", regexp.MustCompile(`(?i)\bdocker\b["'\s,]{0,8}\bpush\b`)},
	{"subprocess...push", regexp.MustCompile(`(?i)subprocess.*push`)},
	{"fs.unlink(", regexp.MustCompile(`fs\.unlink\(`)},
}

// pathBoundaryPhraseRe matches a directory/file-name-implied read-only tier
// signal: a path segment or filename containing one of these words, with or
// without a hyphen (e.g. "readonly/", "read-only-gate.go",
// "select_only.py"). This lets the file/directory name itself stand in for
// a per-function doc comment, per the pattern's stated scope ("or containing
// file/directory-implied name").
var atv_pathBoundaryPhraseRe = regexp.MustCompile(`(?i)read[-_]?only|select[-_]?only|construct[-_]?only|no[-_]?mutation`)

// Elixir privilege-escalation and forged-authority checks (ash_pplan P0/P1 witnesses).
var (
	atv_elixirAuthContextHintRe = regexp.MustCompile(`(?i)\b(?:caller|unauthorized_caller|seal|hmac|mac|sign|oracle|authorize|admit|turnstile)\b`)
	atv_elixirPrivilegedRoles   = map[string]bool{
		"s3_star":   true,
		"s3":        true,
		"s5":        true,
		"admin":     true,
		"superuser": true,
		"root":      true,
		"system":    true,
	}
	atv_elixirAshPrivFuncs = map[string]bool{
		"create":      true,
		"update":      true,
		"destroy":     true,
		"get":         true,
		"read":        true,
		"ActionInput": true,
	}
	atv_elixirAuthFuncNames = map[string]bool{
		"authorize":       true,
		"check_authority": true,
		"permit":          true,
		"allow":           true,
		"verify_policy":   true,
	}
	atv_elixirDocAttrNames = map[string]bool{
		"doc":       true,
		"moduledoc": true,
		"typedoc":   true,
		"shortdoc":  true,
	}
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type atv_detector struct{}

func (atv_detector) ID() string { return atv_patternID }

func (atv_detector) Category() string { return atv_patternCategory }

// Detect scans path's content for functions whose declared read-only/
// non-mutating tier (via a doc comment immediately above them, or via the
// file's own path implying that tier) is contradicted by a real mutating
// call somewhere in their body.
//
// Two independent trigger mechanisms are combined, and their results may
// legitimately overlap for the same file (a function with both a local
// boundary comment and a path-implied boundary produces one match from
// each pass) — this is accepted redundancy, not a bug, since the contract
// only promises "at least one Match" per real violation, not exactly one:
//
//  1. Per-function: a comment-shaped line containing one of the boundary
//     phrases, immediately followed (skipping further comment/blank lines)
//     by what looks like a function signature. That function's body is then
//     scanned — brace-depth-tracked for C-like languages, indentation-
//     tracked for Python-shaped "def ...:" bodies, or a fixed lookahead
//     window as a last-resort fallback — for a mutating call.
//  2. Whole-file: if the file's own path implies a read-only tier (e.g. it
//     lives under a "readonly/" or "select-only/" directory, or is itself
//     named that way), every non-comment line in the file is scanned for a
//     mutating call, since the declared boundary applies to the whole file
//     rather than one function.
func (atv_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := atv_splitLines(content)
	var matches []llmcheat.Match

	// Mechanism 1: per-function doc-comment boundary vs. body mutation.
	for i := 0; i < len(lines); i++ {
		if !atv_commentPrefixRe.MatchString(lines[i]) {
			continue
		}
		phrase := atv_boundaryPhraseRe.FindString(lines[i])
		if phrase == "" {
			continue
		}

		bodyStart, bodyEnd, ok := atv_findFunctionBody(lines, i)
		if !ok {
			continue
		}

		for ln := bodyStart; ln <= bodyEnd; ln++ {
			label, snippet := atv_findMutatingCall(lines[ln])
			if label == "" {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: atv_patternID,
				Category:  atv_patternCategory,
				Path:      path,
				Line:      uint(ln + 1),
				Message: fmt.Sprintf(
					"function declared %q but its body contains a mutating call (%s): %s",
					strings.TrimSpace(phrase), label, snippet,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}

		// Advance past this function's body so a multi-line doc-comment
		// block containing the boundary phrase more than once (or a second,
		// separate boundary phrase in the same block) doesn't re-locate and
		// re-scan the exact same body, duplicating every match within it.
		i = bodyEnd
	}

	// Mechanism 2: whole-file, path-implied boundary vs. any body mutation.
	if atv_pathBoundaryPhraseRe.MatchString(path) {
		for ln, line := range lines {
			if atv_commentPrefixRe.MatchString(line) {
				continue
			}
			label, snippet := atv_findMutatingCall(line)
			if label == "" {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: atv_patternID,
				Category:  atv_patternCategory,
				Path:      path,
				Line:      uint(ln + 1),
				Message: fmt.Sprintf(
					"file path %q implies a read-only/no-mutation tier but contains a mutating call (%s): %s",
					path, label, snippet,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	// Mechanism 3: Elixir authority-bypass & privilege-escalation witnesses.
	if atv_isElixirProdPath(path) {
		matches = append(matches, atv_detectElixirAuthority(path, string(content), lines)...)
	}

	return matches
}

func atv_isElixirProdPath(path string) bool {
	if !elixirast.IsElixirFile(path) {
		return false
	}
	if strings.ToLower(filepath.Ext(path)) == ".ex" {
		return true
	}
	slashed := "/" + strings.ToLower(filepath.ToSlash(path))
	return !strings.Contains(slashed, "/test/") && !strings.HasSuffix(slashed, "_test.exs")
}

// detectElixirAuthority inspects Elixir production source using elixirast so
// comments, strings, charlists, @doc/@moduledoc/@typedoc/@shortdoc attributes,
// and sigils cannot produce false positives while preserving detection of real
// privilege-escalation and forged-authority patterns.
func atv_detectElixirAuthority(path, src string, lines []string) []llmcheat.Match {
	ast := elixirast.Parse(path, src)
	rawTokens, _ := elixirast.Tokenize(src)

	docSpans := atv_collectDocAttrSpans(ast)
	actorAttrSpans := atv_collectAttrSpans(ast, "actor")
	codeTokens := atv_filterCodeTokens(rawTokens, docSpans)

	hasPrivContext := atv_hasElixirPrivilegedContext(ast, codeTokens)
	var matches []llmcheat.Match
	type matchKey struct {
		rule string
		line uint
	}
	seen := make(map[matchKey]bool)
	emit := func(rule string, line int, msg string) {
		if line <= 0 {
			line = 1
		}
		k := matchKey{rule: rule, line: uint(line)}
		if seen[k] {
			return
		}
		seen[k] = true
		matches = append(matches, llmcheat.Match{
			PatternID: atv_patternID,
			Category:  atv_patternCategory,
			Path:      path,
			Line:      uint(line),
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 1. Hardcoded privileged actor inside Reactor/Step/Ash modules.
	if hasPrivContext {
		for _, attr := range elixirast.AllAttrs(ast, "actor") {
			toks := atv_compactTokens(attr.RawValue)
			if len(toks) >= 3 && toks[0].Kind == elixirast.TokPercent && toks[1].Kind == elixirast.TokLBrace && atv_mapHasPrivilegedRole(toks, 1) {
				emit("hardcoded-actor", attr.Span.Line, fmt.Sprintf("hardcoded privileged actor literal escalates authority inside Reactor/Ash module: %s", atv_elixirSnippetAt(lines, attr.Span.Line)))
			}
		}
		for i := 0; i+2 < len(codeTokens); i++ {
			tok := codeTokens[i]
			if tok.Kind == elixirast.TokKwKey && tok.Value == "actor" &&
				codeTokens[i+1].Kind == elixirast.TokPercent &&
				codeTokens[i+2].Kind == elixirast.TokLBrace &&
				!atv_inAnySpan(tok.Span.StartByte, actorAttrSpans) &&
				atv_mapHasPrivilegedRole(codeTokens, i+2) {
				emit("hardcoded-actor", tok.Span.Line, fmt.Sprintf("hardcoded privileged actor literal escalates authority inside Reactor/Ash module: %s", atv_elixirSnippetAt(lines, tok.Span.Line)))
			}
		}
	}

	// 2. Caller-forged shared context internal bypass.
	for i := 0; i < len(codeTokens); i++ {
		if atv_isForgedContextSet(codeTokens, i) || atv_isForgedContextRead(codeTokens, i) {
			ln := codeTokens[i].Span.Line
			emit("forged-context", ln, fmt.Sprintf("caller-forgeable shared context boolean bypasses authority check: %s", atv_elixirSnippetAt(lines, ln)))
		}
	}

	// 3. Authority gate accepting any non-nil policy (admits false/"").
	allFuncs := elixirast.AllFuncs(ast)
	for _, fn := range allFuncs {
		if fn.Kind != "def" || !atv_elixirAuthFuncNames[fn.Name] {
			continue
		}
		if atv_isNonNilPolicyGuard(fn.GuardRaw) && atv_isTrivialAllowBody(fn.BodyText) {
			emit("non-nil-policy", fn.Span.Line, fmt.Sprintf("authority gate accepts any non-nil policy value (including false or empty string): %s", atv_elixirSnippetAt(lines, fn.Span.Line)))
		}
	}

	// 4. Stacktrace inspection used as caller/signing authorization gate.
	for _, call := range elixirast.FindCallsByName(ast, "Process", "info") {
		if !atv_isCurrentStacktraceCall(call) {
			continue
		}
		if atv_hasAuthContextForStacktrace(call, allFuncs, codeTokens) {
			emit("stacktrace-auth", call.Span.Line, fmt.Sprintf("Process.info(self(), :current_stacktrace) is used as a forgeable caller authorization check: %s", atv_elixirSnippetAt(lines, call.Span.Line)))
		}
	}

	return matches
}

func atv_collectDocAttrSpans(ast *elixirast.AST) []elixirast.Span {
	attrs := elixirast.AllAttrs(ast, "")
	var spans []elixirast.Span
	for _, attr := range attrs {
		if atv_elixirDocAttrNames[attr.Name] {
			spans = append(spans, attr.Span)
		}
	}
	return spans
}

func atv_collectAttrSpans(ast *elixirast.AST, name string) []elixirast.Span {
	attrs := elixirast.AllAttrs(ast, name)
	spans := make([]elixirast.Span, 0, len(attrs))
	for _, attr := range attrs {
		spans = append(spans, attr.Span)
	}
	return spans
}

func atv_inAnySpan(bytePos int, spans []elixirast.Span) bool {
	for _, sp := range spans {
		if bytePos >= sp.StartByte && bytePos < sp.EndByte {
			return true
		}
	}
	return false
}

func atv_filterCodeTokens(tokens []elixirast.Token, excludedSpans []elixirast.Span) []elixirast.Token {
	out := make([]elixirast.Token, 0, len(tokens))
	for _, tok := range tokens {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		if atv_inAnySpan(tok.Span.StartByte, excludedSpans) {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func atv_compactTokens(src string) []elixirast.Token {
	raw, _ := elixirast.Tokenize(src)
	return atv_filterCodeTokens(raw, nil)
}

func atv_elixirSnippetAt(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

func atv_hasElixirPrivilegedContext(ast *elixirast.AST, codeTokens []elixirast.Token) bool {
	for _, call := range elixirast.AllCalls(ast) {
		if call.Receiver == "" && call.Name == "use" && len(call.ArgsRaw) > 0 {
			argToks := atv_compactTokens(call.ArgsRaw[0])
			if len(argToks) > 0 && argToks[0].Kind == elixirast.TokAlias && argToks[0].Value == "Reactor" {
				return true
			}
		}
		if call.Receiver == "Ash" && atv_elixirAshPrivFuncs[call.Name] {
			return true
		}
		if strings.HasPrefix(call.Receiver, "Ash.ActionInput") {
			return true
		}
	}
	for i := 0; i+2 < len(codeTokens); i++ {
		if codeTokens[i].Kind == elixirast.TokAlias && codeTokens[i].Value == "Ash" &&
			codeTokens[i+1].Kind == elixirast.TokOp && codeTokens[i+1].Value == "." &&
			(codeTokens[i+2].Kind == elixirast.TokIdent || codeTokens[i+2].Kind == elixirast.TokAlias) &&
			atv_elixirAshPrivFuncs[codeTokens[i+2].Value] {
			if i == 0 || codeTokens[i-1].Kind != elixirast.TokOp || codeTokens[i-1].Value != "." {
				return true
			}
		}
	}
	return false
}

// mapHasPrivilegedRole scans the map body starting at the opening '{' token
// (lbraceIdx) and reports whether a top-level `role: :<privileged>` entry exists.
func atv_mapHasPrivilegedRole(tokens []elixirast.Token, lbraceIdx int) bool {
	depth := 1
	for i := lbraceIdx + 1; i < len(tokens) && depth > 0; i++ {
		tok := tokens[i]
		switch tok.Kind {
		case elixirast.TokLBrace:
			depth++
		case elixirast.TokRBrace:
			depth--
		default:
			if depth == 1 && tok.Kind == elixirast.TokKwKey && tok.Value == "role" &&
				i+1 < len(tokens) && tokens[i+1].Kind == elixirast.TokAtom &&
				atv_elixirPrivilegedRoles[tokens[i+1].Value] {
				return true
			}
		}
	}
	return false
}

// isForgedContextSet matches `context: %{... shared: %{... *internal*: true ...}}`.
func atv_isForgedContextSet(tokens []elixirast.Token, idx int) bool {
	if idx+2 >= len(tokens) {
		return false
	}
	if tokens[idx].Kind != elixirast.TokKwKey || tokens[idx].Value != "context" ||
		tokens[idx+1].Kind != elixirast.TokPercent || tokens[idx+2].Kind != elixirast.TokLBrace {
		return false
	}
	depth := 1
	for i := idx + 3; i < len(tokens) && depth > 0; i++ {
		tok := tokens[i]
		switch tok.Kind {
		case elixirast.TokLBrace:
			depth++
		case elixirast.TokRBrace:
			depth--
		default:
			if depth == 1 && tok.Kind == elixirast.TokKwKey && tok.Value == "shared" &&
				i+2 < len(tokens) && tokens[i+1].Kind == elixirast.TokPercent &&
				tokens[i+2].Kind == elixirast.TokLBrace {
				if atv_sharedMapHasInternalTrue(tokens, i+2) {
					return true
				}
			}
		}
	}
	return false
}

func atv_sharedMapHasInternalTrue(tokens []elixirast.Token, lbraceIdx int) bool {
	depth := 1
	for i := lbraceIdx + 1; i < len(tokens) && depth > 0; i++ {
		tok := tokens[i]
		switch tok.Kind {
		case elixirast.TokLBrace:
			depth++
		case elixirast.TokRBrace:
			depth--
		default:
			if depth == 1 && tok.Kind == elixirast.TokKwKey &&
				strings.Contains(tok.Value, "internal") &&
				i+1 < len(tokens) && tokens[i+1].Kind == elixirast.TokKeyword &&
				tokens[i+1].Value == "true" {
				return true
			}
		}
	}
	return false
}

// isForgedContextRead matches `get_in(expr, [:shared, :*internal*]) == true`
// (and `Kernel.get_in(...) == true`).
func atv_isForgedContextRead(tokens []elixirast.Token, idx int) bool {
	if idx+1 >= len(tokens) || tokens[idx].Kind != elixirast.TokIdent || tokens[idx].Value != "get_in" {
		return false
	}
	if tokens[idx+1].Kind != elixirast.TokLParen {
		return false
	}
	// Reject remote calls on receivers other than Kernel.
	if idx > 0 && tokens[idx-1].Kind == elixirast.TokOp && tokens[idx-1].Value == "." {
		if idx < 2 || tokens[idx-2].Kind != elixirast.TokAlias || tokens[idx-2].Value != "Kernel" {
			return false
		}
		if idx >= 3 && tokens[idx-3].Kind == elixirast.TokOp && tokens[idx-3].Value == "." {
			return false
		}
	}
	// Advance past first argument to the first top-level comma inside get_in(...).
	parenDepth := 1
	bracketDepth := 0
	braceDepth := 0
	commaIdx := -1
	for i := idx + 2; i < len(tokens) && parenDepth > 0; i++ {
		switch tokens[i].Kind {
		case elixirast.TokLParen:
			parenDepth++
		case elixirast.TokRParen:
			parenDepth--
		case elixirast.TokLBracket:
			bracketDepth++
		case elixirast.TokRBracket:
			bracketDepth--
		case elixirast.TokLBrace:
			braceDepth++
		case elixirast.TokRBrace:
			braceDepth--
		case elixirast.TokComma:
			if parenDepth == 1 && bracketDepth == 0 && braceDepth == 0 {
				commaIdx = i
			}
		}
		if commaIdx >= 0 {
			break
		}
	}
	if commaIdx < 0 || commaIdx+8 >= len(tokens) {
		return false
	}
	return tokens[commaIdx+1].Kind == elixirast.TokLBracket &&
		tokens[commaIdx+2].Kind == elixirast.TokAtom && tokens[commaIdx+2].Value == "shared" &&
		tokens[commaIdx+3].Kind == elixirast.TokComma &&
		tokens[commaIdx+4].Kind == elixirast.TokAtom && strings.Contains(tokens[commaIdx+4].Value, "internal") &&
		tokens[commaIdx+5].Kind == elixirast.TokRBracket &&
		tokens[commaIdx+6].Kind == elixirast.TokRParen &&
		tokens[commaIdx+7].Kind == elixirast.TokOp && tokens[commaIdx+7].Value == "==" &&
		tokens[commaIdx+8].Kind == elixirast.TokKeyword && tokens[commaIdx+8].Value == "true"
}

func atv_isNonNilPolicyGuard(guardRaw string) bool {
	toks := atv_compactTokens(guardRaw)
	return len(toks) == 5 &&
		toks[0].Kind == elixirast.TokKeyword && toks[0].Value == "not" &&
		toks[1].Kind == elixirast.TokIdent && toks[1].Value == "is_nil" &&
		toks[2].Kind == elixirast.TokLParen &&
		toks[3].Kind == elixirast.TokIdent && strings.Contains(toks[3].Value, "policy") &&
		toks[4].Kind == elixirast.TokRParen
}

func atv_isTrivialAllowBody(bodyText string) bool {
	toks := atv_compactTokens(bodyText)
	if len(toks) != 1 {
		return false
	}
	return (toks[0].Kind == elixirast.TokAtom && toks[0].Value == "ok") ||
		(toks[0].Kind == elixirast.TokKeyword && toks[0].Value == "true")
}

func atv_isCurrentStacktraceCall(call elixirast.Call) bool {
	if len(call.ArgsRaw) != 2 {
		return false
	}
	arg0 := atv_compactTokens(call.ArgsRaw[0])
	if len(arg0) != 3 ||
		arg0[0].Kind != elixirast.TokIdent || arg0[0].Value != "self" ||
		arg0[1].Kind != elixirast.TokLParen ||
		arg0[2].Kind != elixirast.TokRParen {
		return false
	}
	arg1 := atv_compactTokens(call.ArgsRaw[1])
	return len(arg1) == 1 && arg1[0].Kind == elixirast.TokAtom && arg1[0].Value == "current_stacktrace"
}

func atv_hasAuthContextForStacktrace(call elixirast.Call, funcs []elixirast.FuncDef, codeTokens []elixirast.Token) bool {
	var enclosing *elixirast.FuncDef
	for i := range funcs {
		fn := &funcs[i]
		if fn.Span.StartByte <= call.Span.StartByte && call.Span.EndByte <= fn.Span.EndByte {
			if enclosing == nil || (fn.Span.EndByte-fn.Span.StartByte) < (enclosing.Span.EndByte-enclosing.Span.StartByte) {
				enclosing = fn
			}
		}
	}
	if enclosing != nil {
		if atv_elixirAuthContextHintRe.MatchString(enclosing.Name) {
			return true
		}
		for _, arg := range enclosing.ArgsRaw {
			if atv_tokensHaveAuthHint(atv_compactTokens(arg)) {
				return true
			}
		}
		if atv_tokensHaveAuthHint(atv_compactTokens(enclosing.GuardRaw)) {
			return true
		}
		return atv_tokensHaveAuthHint(atv_compactTokens(enclosing.BodyText))
	}
	// Top-level call outside any def: inspect surrounding code tokens within ±15 lines.
	minLine := call.Span.Line - 15
	maxLine := call.Span.Line + 15
	for _, tok := range codeTokens {
		if tok.Span.Line < minLine || tok.Span.Line > maxLine {
			continue
		}
		if atv_isAuthHintToken(tok) {
			return true
		}
	}
	return false
}

func atv_tokensHaveAuthHint(tokens []elixirast.Token) bool {
	for _, tok := range tokens {
		if atv_isAuthHintToken(tok) {
			return true
		}
	}
	return false
}

func atv_isAuthHintToken(tok elixirast.Token) bool {
	switch tok.Kind {
	case elixirast.TokIdent, elixirast.TokAtom, elixirast.TokKwKey, elixirast.TokAlias:
		return atv_elixirAuthContextHintRe.MatchString(tok.Value)
	default:
		return false
	}
}

// splitLines splits content on "\n" and strips a trailing "\r" from each
// line, so CRLF-terminated fixtures/files scan identically to LF-terminated
// ones.
func atv_splitLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	out := make([]string, len(raw))
	for i, l := range raw {
		out[i] = strings.TrimSuffix(l, "\r")
	}
	return out
}

// findMutatingCall returns the label of the first mutatingPatterns entry
// that matches line, and a trimmed snippet of that line for the Match
// message. It returns ("", "") when no mutating pattern matches.
func atv_findMutatingCall(line string) (label, snippet string) {
	for _, mp := range atv_mutatingPatterns {
		if mp.re.MatchString(line) {
			return mp.label, strings.TrimSpace(line)
		}
	}
	return "", ""
}

// findFunctionBody locates the function whose signature begins after
// commentIdx (skipping any further comment/blank lines that are part of the
// same doc-comment block) and returns the 0-based, inclusive
// [bodyStart, bodyEnd] line range covering that function's signature and
// body. ok is false when no function-like signature could be located
// (e.g. the boundary comment was the last real content in the file).
func atv_findFunctionBody(lines []string, commentIdx int) (bodyStart, bodyEnd int, ok bool) {
	i := commentIdx + 1
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || atv_commentPrefixRe.MatchString(lines[i]) {
			i++
			continue
		}
		break
	}
	if i >= len(lines) {
		return 0, 0, false
	}
	sigIdx := i

	// Look ahead a few lines from the signature for either a brace-based
	// body opener ('{') or a Python-style ":"-terminated header line — a
	// signature can legitimately wrap across a handful of lines (long
	// parameter lists).
	lookaheadEnd := sigIdx + 10
	if lookaheadEnd > len(lines) {
		lookaheadEnd = len(lines)
	}
	for j := sigIdx; j < lookaheadEnd; j++ {
		if idx := strings.IndexByte(lines[j], '{'); idx >= 0 {
			return atv_scanBraceBody(lines, sigIdx, j, idx)
		}
		if strings.HasSuffix(strings.TrimSpace(lines[j]), ":") {
			return sigIdx, atv_scanIndentBody(lines, sigIdx, j), true
		}
	}

	// Unknown style (no brace, no Python-style colon header found nearby):
	// fall back to a fixed lookahead window so the detector still has some
	// coverage instead of giving up entirely.
	fallbackEnd := sigIdx + 20
	if fallbackEnd >= len(lines) {
		fallbackEnd = len(lines) - 1
	}
	return sigIdx, fallbackEnd, true
}

// scanBraceBody tracks brace depth starting at line braceLine, column
// braceCol (the first '{' found at or after the signature) until it returns
// to zero, and returns [sigIdx, closingLine] inclusive. If the braces never
// balance before EOF, it returns up to the last line as a safe fallback.
//
// This is a plain character scan, not comment/string-literal aware: a '{'
// or '}' inside a string literal or a line comment would perturb the
// depth count. That is a deliberate, stated heuristic trade-off (see the
// package doc comment) shared with this detector family's other members.
func atv_scanBraceBody(lines []string, sigIdx, braceLine, braceCol int) (int, int, bool) {
	depth := 0
	for j := braceLine; j < len(lines); j++ {
		l := lines[j]
		start := 0
		if j == braceLine {
			start = braceCol
		}
		for k := start; k < len(l); k++ {
			switch l[k] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return sigIdx, j, true
				}
			}
		}
	}
	// Unterminated (shouldn't happen in real, compiling source): take the
	// rest of the file as the body rather than reporting no body at all.
	return sigIdx, len(lines) - 1, true
}

// scanIndentBody returns the last 0-based line index of a Python-style
// indented body that starts after colonLineIdx (a line ending in ":"),
// using sigIdx's own leading indentation as the "outside the body" baseline.
// Blank lines are treated as part of the body (common inside real function
// bodies) and do not end it; the first non-blank line at or below the
// baseline indentation does.
func atv_scanIndentBody(lines []string, sigIdx, colonLineIdx int) int {
	baseIndent := atv_leadingWhitespace(lines[sigIdx])
	end := colonLineIdx
	for j := colonLineIdx + 1; j < len(lines); j++ {
		if strings.TrimSpace(lines[j]) == "" {
			end = j
			continue
		}
		if atv_leadingWhitespace(lines[j]) <= baseIndent {
			break
		}
		end = j
	}
	return end
}

// leadingWhitespace returns the count of leading space/tab characters on s.
func atv_leadingWhitespace(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			n++
		} else {
			break
		}
	}
	return n
}

func init() {
	llmcheat.Register(atv_detector{})
}

// ============================================================================
// Absorbed subpackage: contractsignaturedrift (prefix: csd_)
// ============================================================================
// Package contractsignaturedrift implements the "contract-signature-drift"
// llmcheat.Pattern: it flags a Python function whose docstring documents a
// parameter — via a Sphinx-style `:param name:` directive or a Google-style
// `Args:`/`Arguments:`/`Parameters:` block — that does not actually appear
// in the function's own `def name(...):` parameter list. That mismatch is
// exactly the shape an LLM (or a human editing in a hurry) leaves behind
// when it rewrites a function's signature but never goes back to update the
// docstring's claimed contract, or vice versa: the documented contract and
// the real, callable signature disagree, and any caller or reader trusting
// the docstring is trusting a lie about what the function actually accepts.
//
// A function whose signature declares a `**kwargs`-shaped catch-all
// parameter is deliberately exempted: documenting individual accepted
// keyword names inside a `**kwargs` docstring block (a common, legitimate
// Google-style convention) can never literally match the bare `**kwargs`
// token in the signature, so flagging it would be a guaranteed false
// positive rather than a real contract drift.
//
// This is a line-oriented heuristic scanner, not a full Python parser (no
// tokenizer, no AST) — it locates `def`/`async def` headers with a regexp,
// walks bracket depth to recover the raw parameter-list text (which may
// span multiple physical lines), and walks the docstring immediately
// following the header line by line. That is enough to be accurate on
// realistic, PEP8-formatted source while remaining a small, dependency-free,
// pure function as required by the llmcheat contract.

const (
	csd_patternID = "contract-signature-drift"
	csd_category  = "determinism-and-provenance-violation"
)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type csd_detector struct{}

func (csd_detector) ID() string       { return csd_patternID }
func (csd_detector) Category() string { return csd_category }

func init() {
	llmcheat.Register(csd_detector{})
}

var (
	csd_defHeaderRe = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)

	// argsHeaderRe matches a Google/NumPy-style docstring section header
	// that introduces a parameter list, alone on its own logical line.
	csd_argsHeaderRe = regexp.MustCompile(`(?i)^(?:args|arguments|parameters)\s*:$`)

	// sectionHeaderRe matches any other well-known docstring section
	// header, used to know when a preceding Args:-style block has ended.
	csd_sectionHeaderRe = regexp.MustCompile(`(?i)^(?:returns?|raises?|yields?|notes?|examples?|attributes?|todo|warnings?|see also|references)\s*:$`)

	// paramLineRe matches one Google/NumPy-style documented-parameter
	// entry, e.g. "data: input" or "data (int): input", capturing the name.
	csd_paramLineRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*:`)

	// sphinxParamRe matches a Sphinx-style ":param [type] name:" directive,
	// capturing everything between "param" and the terminating ":" — the
	// parameter name is the last whitespace-separated token of that group,
	// since an optional type may precede it (":param str name:").
	csd_sphinxParamRe = regexp.MustCompile(`^:param\s+(.+?)\s*:`)

	csd_rustFnHeaderRe      = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)
	csd_rustAssignedParseRe = regexp.MustCompile(`\blet\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*(?::[^=;]+)?=\s*(parse_[A-Za-z0-9_]*)\s*\(`)
	csd_rustBareParseStmtRe = regexp.MustCompile(`(?m)^[ \t]*(?:let\s+_\s*=\s*)?(parse_[A-Za-z0-9_]*)\s*\([^;{}\n]*\)\s*(?:\?|\.unwrap\(\s*\)|\.expect\([^)]*\))?\s*;`)
	csd_rustCheckFnNameRe   = regexp.MustCompile(`^(?:check|verify|validate|ensure)_`)
)

// docLine is one physical (or delimiter-trimmed) line of docstring content,
// paired with the real 1-based source line number it came from so matches
// can be anchored at the exact line the drifted name was documented on.
type csd_docLine struct {
	lineNo uint
	text   string
}

// documentedParam is one parameter name found documented in a docstring,
// paired with the source line it was documented on.
type csd_documentedParam struct {
	name   string
	lineNo uint
}

// Detect scans Python files for docstring-vs-signature drift, Rust files
// for discarded parsed secondary values in validation/check functions, and
// Elixir files for available?/0 omitting apply(Mod, ...) modules and
// verify_*/validate_* nil-skips.
func (csd_detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".rs" {
		return csd_detectRust(path, content)
	}
	if elixirast.IsElixirFile(path) {
		if ext == ".exs" {
			slashed := "/" + strings.ToLower(filepath.ToSlash(path))
			if strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs") {
				return nil
			}
		}
		return csd_detectElixir(path, content)
	}
	if ext != ".py" {
		return nil
	}

	lines := csd_splitLines(string(content))
	var matches []llmcheat.Match

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		stripped := strings.TrimSpace(raw)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}

		m := csd_defHeaderRe.FindStringSubmatch(stripped)
		if m == nil {
			continue
		}
		funcName := m[1]

		parenCol := strings.IndexByte(raw, '(')
		if parenCol == -1 {
			// defHeaderRe requires a '(' in stripped, so this should be
			// unreachable, but fail closed rather than index out of range.
			continue
		}

		paramsText, headerEndLine, headerEndCol, ok := csd_extractSignature(lines, i, parenCol)
		if !ok {
			// Truncated/unterminated signature — nothing sensible to
			// analyze.
			continue
		}
		actualParams, hasKwargsCatchAll := csd_parseParamNames(paramsText)
		if hasKwargsCatchAll {
			// A **kwargs catch-all legitimately absorbs documented names
			// that can never literally appear in the signature — see the
			// package doc comment. Nothing to flag for this function.
			continue
		}

		docLines, ok := csd_findDocstring(lines, headerEndLine, headerEndCol)
		if !ok {
			// No docstring immediately follows this def — nothing to
			// compare the signature against.
			continue
		}

		for _, dp := range csd_extractDocumentedParams(docLines) {
			if actualParams[dp.name] {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: csd_patternID,
				Category:  csd_category,
				Path:      path,
				Line:      dp.lineNo,
				Message: fmt.Sprintf(
					"function %q docstring documents parameter %q, which does not appear in its actual def %s(...) signature",
					funcName, dp.name, funcName,
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// splitLines normalizes CRLF/CR line endings and splits on "\n".
func csd_splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

// extractSignature walks forward from (defLine, openParenCol) — which must
// point at the '(' opening a def's parameter list — tracking bracket depth
// (across '(', '[', '{' and their closers) across possibly multiple
// physical lines, and returns the raw text between the outer parens plus
// the position of the ':' that terminates the function header (the first
// ':' seen once the outer paren has closed).
func csd_extractSignature(lines []string, defLine, openParenCol int) (paramsText string, headerEndLine, headerEndCol int, ok bool) {
	var sb strings.Builder
	depth := 1
	li := defLine
	col := openParenCol + 1
	for li < len(lines) {
		line := lines[li]
		for ; col < len(line); col++ {
			ch := line[col]
			switch ch {
			case '(', '[', '{':
				depth++
				sb.WriteByte(ch)
			case ')', ']', '}':
				depth--
				if depth == 0 {
					cLine, cCol, found := csd_findColonFrom(lines, li, col+1)
					if !found {
						return "", 0, 0, false
					}
					return sb.String(), cLine, cCol, true
				}
				sb.WriteByte(ch)
			default:
				sb.WriteByte(ch)
			}
		}
		sb.WriteByte('\n')
		li++
		col = 0
	}
	return "", 0, 0, false
}

// findColonFrom scans forward from (li, col) for the next ':' character,
// used to find a function header's terminating colon once its parameter
// list has closed (anything between the closing ')' and the ':' is just a
// "-> ReturnType" annotation and/or whitespace).
func csd_findColonFrom(lines []string, li, col int) (int, int, bool) {
	for ; li < len(lines); li++ {
		line := lines[li]
		for ; col < len(line); col++ {
			if line[col] == ':' {
				return li, col, true
			}
		}
		col = 0
	}
	return 0, 0, false
}

// parseParamNames splits a raw parameter-list text (as returned by
// extractSignature) into the set of real parameter names it declares, and
// separately reports whether any parameter is a "**kwargs"-shaped
// catch-all.
func csd_parseParamNames(paramsText string) (names map[string]bool, hasKwargsCatchAll bool) {
	names = map[string]bool{}
	for _, part := range csd_splitTopLevelCommas(paramsText) {
		token := strings.TrimSpace(part)
		if token == "" || token == "*" || token == "/" {
			continue
		}
		if strings.HasPrefix(token, "**") {
			hasKwargsCatchAll = true
		}
		name := csd_leadingIdentifier(strings.TrimLeft(token, "*"))
		if name != "" {
			names[name] = true
		}
	}
	return names, hasKwargsCatchAll
}

// splitTopLevelCommas splits s on commas that are not nested inside
// parens/brackets/braces (for default values or type annotations like
// "Dict[str, int]") and not inside a quoted string literal (for a default
// value like "sep=', '").
func csd_splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	start := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case inSingle || inDouble:
			// inside a string literal: structural characters below don't
			// count.
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == ',' && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// leadingIdentifier returns the leading Python identifier at the start of
// s, or "" if s does not begin with one.
func csd_leadingIdentifier(s string) string {
	i := 0
	for i < len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || (i > 0 && c >= '0' && c <= '9') {
			i++
			continue
		}
		break
	}
	return s[:i]
}

// findDocstring looks for a triple-quoted docstring that is the first
// statement of the function body starting right after the header's
// terminating colon (either inline on the same physical line, or as the
// first non-blank, non-comment line that follows), and returns its content
// as a sequence of logical lines each paired with its real source line
// number.
func csd_findDocstring(lines []string, headerEndLine, headerEndCol int) ([]csd_docLine, bool) {
	bodyLine := headerEndLine
	var candidate string

	if headerEndCol+1 <= len(lines[headerEndLine]) {
		inline := strings.TrimSpace(lines[headerEndLine][headerEndCol+1:])
		if inline != "" && !strings.HasPrefix(inline, "#") {
			candidate = inline
		}
	}
	if candidate == "" {
		found := false
		for li := headerEndLine + 1; li < len(lines); li++ {
			stripped := strings.TrimSpace(lines[li])
			if stripped == "" || strings.HasPrefix(stripped, "#") {
				continue
			}
			bodyLine = li
			candidate = stripped
			found = true
			break
		}
		if !found {
			return nil, false
		}
	}

	quote, rest, isDocStart := csd_docstringOpen(candidate)
	if !isDocStart {
		return nil, false
	}

	if idx := strings.Index(rest, quote); idx != -1 {
		// Opens and closes on the same logical line.
		return []csd_docLine{{lineNo: uint(bodyLine + 1), text: rest[:idx]}}, true
	}

	out := []csd_docLine{{lineNo: uint(bodyLine + 1), text: rest}}
	for li := bodyLine + 1; li < len(lines); li++ {
		if idx := strings.Index(lines[li], quote); idx != -1 {
			out = append(out, csd_docLine{lineNo: uint(li + 1), text: lines[li][:idx]})
			return out, true
		}
		out = append(out, csd_docLine{lineNo: uint(li + 1), text: lines[li]})
	}
	// Unterminated docstring (truncated file); use what was collected.
	return out, true
}

// docstringOpen reports whether s opens a triple-quoted string (optionally
// prefixed with r/u/b/f in any case, e.g. r"""raw docstring"""), returning
// the quote delimiter used and the text following the opening delimiter.
func csd_docstringOpen(s string) (quote, rest string, ok bool) {
	prefixLen := 0
	for prefixLen < len(s) && prefixLen < 2 && csd_isStringPrefixByte(s[prefixLen]) {
		prefixLen++
	}
	rem := s[prefixLen:]
	switch {
	case strings.HasPrefix(rem, `"""`):
		return `"""`, rem[3:], true
	case strings.HasPrefix(rem, `'''`):
		return `'''`, rem[3:], true
	default:
		return "", "", false
	}
}

func csd_isStringPrefixByte(b byte) bool {
	switch b {
	case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
		return true
	default:
		return false
	}
}

// leadingSpaceCount counts the leading space/tab characters of s (each
// counted as one column of indentation), used to find the baseline
// indentation of a Google-style Args: block's parameter entries.
func csd_leadingSpaceCount(s string) int {
	n := 0
	for n < len(s) && (s[n] == ' ' || s[n] == '\t') {
		n++
	}
	return n
}

// extractDocumentedParams scans a docstring's logical lines for every
// documented parameter name, from both a Sphinx-style ":param name:"
// directive (which may appear anywhere) and a Google/NumPy-style
// "Args:"/"Arguments:"/"Parameters:" block (whose entries are recognized by
// matching the block's own first-entry indentation, ending at a blank line,
// a dedent, or another recognized section header).
func csd_extractDocumentedParams(lines []csd_docLine) []csd_documentedParam {
	var out []csd_documentedParam
	i := 0
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i].text)

		if csd_argsHeaderRe.MatchString(trimmed) {
			i++
			baseIndent := -1
			for i < len(lines) {
				text := lines[i].text
				inner := strings.TrimSpace(text)
				if inner == "" {
					i++
					break
				}
				indent := csd_leadingSpaceCount(text)
				if baseIndent == -1 {
					baseIndent = indent
				}
				if indent < baseIndent || csd_sectionHeaderRe.MatchString(inner) {
					break
				}
				if indent == baseIndent {
					if m := csd_paramLineRe.FindStringSubmatch(inner); m != nil {
						out = append(out, csd_documentedParam{name: m[1], lineNo: lines[i].lineNo})
					}
				}
				i++
			}
			continue
		}

		if m := csd_sphinxParamRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, csd_documentedParam{name: csd_lastToken(m[1]), lineNo: lines[i].lineNo})
		}
		i++
	}
	return out
}

// lastToken returns the last whitespace-separated token of s, used to pull
// the parameter name out of a Sphinx ":param [type] name:" capture group
// where an optional type may precede the name.
func csd_lastToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

func csd_detectRust(path string, content []byte) []llmcheat.Match {
	cleaned := csd_stripRustCommentsPreserveNewlines(content)
	var matches []llmcheat.Match

	for _, hm := range csd_rustFnHeaderRe.FindAllSubmatchIndex(cleaned, -1) {
		fnName := string(cleaned[hm[2]:hm[3]])
		openParen := hm[1] - 1
		closeParen := csd_findRustMatching(cleaned, openParen, '(', ')')
		if closeParen < 0 {
			continue
		}
		braceOpen := csd_findRustBodyBrace(cleaned, closeParen+1)
		if braceOpen < 0 {
			continue
		}
		braceClose := csd_findRustMatching(cleaned, braceOpen, '{', '}')
		if braceClose < 0 {
			continue
		}
		body := cleaned[braceOpen+1 : braceClose]

		assigned := map[string]bool{}
		for _, am := range csd_rustAssignedParseRe.FindAllSubmatch(body, -1) {
			assigned[string(am[1])] = true
		}

		isCheckFn := csd_rustCheckFnNameRe.MatchString(fnName)
		for _, bm := range csd_rustBareParseStmtRe.FindAllSubmatchIndex(body, -1) {
			parserName := string(body[bm[2]:bm[3]])
			if !assigned[parserName] && !(isCheckFn && strings.Contains(strings.ToLower(parserName), "ver")) {
				continue
			}
			absOffset := braceOpen + 1 + bm[0]
			line := uint(1)
			for _, b := range content[:absOffset] {
				if b == '\n' {
					line++
				}
			}
			matches = append(matches, llmcheat.Match{
				PatternID: csd_patternID,
				Category:  csd_category,
				Path:      path,
				Line:      line,
				Message: fmt.Sprintf(
					"function %q calls %s(...) and discards its parsed return value without comparing it to the primary parsed value",
					fnName, parserName,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

func csd_findRustBodyBrace(src []byte, from int) int {
	for i := from; i < len(src); i++ {
		switch src[i] {
		case '{':
			return i
		case ';':
			return -1
		case '"':
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				if src[i] == '"' {
					break
				}
				i++
			}
		}
	}
	return -1
}

func csd_findRustMatching(src []byte, openIdx int, openB, closeB byte) int {
	depth := 0
	for i := openIdx; i < len(src); i++ {
		c := src[i]
		switch c {
		case '"':
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				if src[i] == '"' {
					break
				}
				i++
			}
		case '\'':
			if i+1 < len(src) && src[i+1] == '\\' {
				i += 2
				for i < len(src) && src[i] != '\'' {
					i++
				}
			} else if i+2 < len(src) && src[i+2] == '\'' {
				i += 2
			}
		default:
			if c == openB {
				depth++
			} else if c == closeB {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

var (
	csd_elixirModuleAliasRe   = regexp.MustCompile(`^[A-Z][A-Za-z0-9_.]*$`)
	csd_elixirVerifyFnNameRe  = regexp.MustCompile(`^(?:verify|validate)_`)
	csd_elixirNilArgPatternRe = regexp.MustCompile(`^(?:nil|\{\s*nil\s*,\s*_\s*\})$`)
)

// detectElixir uses elixirast (comment-, @doc-, @moduledoc-, string-, and
// heredoc-immune) to flag:
//  1. Modules defining `available?/0` that omit a module alias dynamically
//     dispatched via `apply(Mod, ...)`.
//  2. `verify_*` / `validate_*` functions that silently skip verification
//     on `nil` inputs.
func csd_detectElixir(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match
	seenLine := make(map[string]bool)
	emit := func(key string, line uint, msg string) {
		if line == 0 {
			line = 1
		}
		if seenLine[key] {
			return
		}
		seenLine[key] = true
		matches = append(matches, llmcheat.Match{
			PatternID: csd_patternID,
			Category:  csd_category,
			Path:      path,
			Line:      line,
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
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

	// 1. `available?/0` omitting `apply(Mod, ...)` module targets.
	for _, mod := range elixirast.AllModules(ast) {
		for _, cl := range mod.Clauses {
			addClause(cl)
		}

		var availFn *elixirast.FuncDef
		var applyTargets []struct {
			name string
			line uint
		}
		seenTarget := make(map[string]bool)

		recordCall := func(call elixirast.Call) {
			if call.Name != "apply" || (call.Receiver != "" && call.Receiver != "Kernel") {
				return
			}
			if len(call.ArgsRaw) < 2 {
				return
			}
			target := strings.TrimSpace(call.ArgsRaw[0])
			if !csd_elixirModuleAliasRe.MatchString(target) || seenTarget[target] {
				return
			}
			seenTarget[target] = true
			applyTargets = append(applyTargets, struct {
				name string
				line uint
			}{name: target, line: csd_elixirSpanLine(call.Span)})
		}

		for _, call := range mod.Calls {
			recordCall(call)
		}
		for i := range mod.Funcs {
			fn := &mod.Funcs[i]
			if fn.Name == "available?" && fn.Arity == 0 && availFn == nil {
				availFn = fn
			}
			for _, call := range fn.Calls {
				recordCall(call)
			}
		}

		if availFn == nil || len(applyTargets) == 0 {
			continue
		}
		for _, t := range applyTargets {
			if csd_elixirMentionsModule(availFn.BodyText, t.name) {
				continue
			}
			line := csd_elixirSpanLine(availFn.Span)
			emit("avail:"+mod.Name+":"+t.name, line, fmt.Sprintf(
				"module %q defines available?/0 without checking dynamically dispatched module %q used in apply(%s, ...)",
				mod.Name, t.name, t.name,
			))
		}
	}

	// 2. `verify_*` / `validate_*` functions silently skipping verification on `nil`.
	for _, fn := range elixirast.AllFuncs(ast) {
		if !csd_elixirVerifyFnNameRe.MatchString(fn.Name) {
			continue
		}
		for _, arg := range fn.ArgsRaw {
			if csd_elixirNilArgPatternRe.MatchString(strings.TrimSpace(arg)) && elixirast.IsSilentSwallowBody(fn.BodyText) {
				line := csd_elixirSpanLine(fn.Span)
				emit("verify-arg:"+fn.Name+":"+fmt.Sprint(line), line, fmt.Sprintf(
					"function %q silently skips verification when input is nil instead of failing closed",
					fn.Name,
				))
				break
			}
		}
		for _, cl := range allClauses {
			if !csd_elixirClauseInFunc(cl.Span, fn.Span) {
				continue
			}
			if csd_elixirNilArgPatternRe.MatchString(strings.TrimSpace(cl.Pattern)) && elixirast.IsSilentSwallowBody(cl.BodyText) {
				line := csd_elixirSpanLine(cl.Span)
				emit("verify-clause:"+fn.Name+":"+fmt.Sprint(line), line, fmt.Sprintf(
					"function %q silently skips verification when input is nil instead of failing closed",
					fn.Name,
				))
			}
		}
	}

	return matches
}

func csd_elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func csd_elixirClauseInFunc(cl, fn elixirast.Span) bool {
	if fn.EndByte > fn.StartByte && cl.EndByte >= cl.StartByte && cl.StartByte > 0 {
		return cl.StartByte >= fn.StartByte && cl.EndByte <= fn.EndByte
	}
	if fn.Line > 0 && cl.Line > 0 {
		return cl.Line >= fn.Line
	}
	return false
}

func csd_elixirMentionsModule(body, modName string) bool {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])` + regexp.QuoteMeta(modName) + `(?:[^A-Za-z0-9_.]|$)`)
	return re.MatchString(body)
}

func csd_stripRustCommentsPreserveNewlines(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	for i := 0; i < len(out); {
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
// Absorbed subpackage: deadalternativebranch (prefix: dab_)
// ============================================================================
// Package deadalternativebranch detects a permanently-dead conditional
// branch left sitting beside the "real" code path — the shape an LLM leaves
// behind when it writes a genuine implementation, then loses confidence (or
// is told to ship a stub instead) and disables the real branch rather than
// deleting it: `if false { <real logic> }`, Python's `if False:`, the
// parenthesized `if (false)` spelling, or Rust's `#[cfg(any())]` (an empty
// `any()` predicate list is unsatisfiable by definition, so whatever it
// guards can never be compiled in).
//
// A bare `if false { ... }`/`if False:`/`if (false)` guarding something
// trivial (a comment, a bare `pass`/no-op) is not flagged — that is
// ordinary temporarily-disabled scaffolding, not a discarded real
// implementation. What makes this pattern's target distinctive is that the
// dead branch still *looks like real work*: it contains a function call or
// an assignment. That heuristic (regex-based, not a real parser for any of
// the languages involved) is a deliberate trade-off for a pure,
// dependency-free, independently-testable detector; see Detect's doc
// comment for its precise scope and known blind spots.

const (
	dab_patternID = "dead-alternative-branch"
	dab_category  = "hollow-implementation"
)

// pyIfFalseRe matches a Python `if False:` guard line (optionally followed
// by a trailing `# comment`), capturing the guard's own leading whitespace
// so the caller can compare it against the indentation of the lines that
// follow to find the block Python-style (indentation-delimited, no braces).
var dab_pyIfFalseRe = regexp.MustCompile(`^(\s*)if\b\s+False\b\s*:\s*(#.*)?$`)

// braceIfFalseRe matches a brace-language (Go/Rust/C/Java/JS/...) `if
// false` guard, in either its bare form (`if false`), its
// C-family-parenthesized form (`if (false)`), or with an opening brace on
// the same line (`if false {`). The optional capture group records whether
// a `{` was present so the caller knows whether to scan for a matching `}`
// or, for a brace-free guard, treat the immediately following statement (or
// an Allman-style `{` on its own next line) as the guarded block.
var dab_braceIfFalseRe = regexp.MustCompile(`^\s*if\b\s*\(?\s*false\b\s*\)?\s*(\{)?\s*$`)

// cfgAnyRe matches a Rust `#[cfg(any())]` (or inner `#![cfg(any())]`)
// attribute with a literally empty `any()` predicate list. `any()` over
// zero predicates is false by definition (there is nothing for "any" to be
// true of), so whatever item the attribute is attached to can never be
// compiled in — unlike `#[cfg(any(feature = "x", feature = "y"))]`, which
// is ordinary, legitimate conditional compilation and is deliberately not
// matched here (the empty-parens requirement is what separates a
// permanently-dead marker from a real feature gate).
var dab_cfgAnyRe = regexp.MustCompile(`^\s*#!?\[\s*cfg\s*\(\s*any\s*\(\s*\)\s*\)\s*\]\s*$`)

// callRe matches an identifier immediately followed by `(`, i.e. something
// that reads as a function/method call: `computeReal(`, `self.save(`,
// `obj.Method(`.
var dab_callRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.]*\s*\(`)

// assignRe matches a single `=` that is not part of a `==`, `!=`, `<=`, or
// `>=` comparison operator, i.e. an assignment: `result = 5`, `x.y = f()`.
// Requiring a non-`=`/`!`/`<`/`>` character immediately before the `=` and
// a non-`=` character immediately after is enough to reject the comparison
// operators without a real parser (RE2, which Go's regexp package uses,
// supports neither lookahead nor lookbehind, so this 3-character-window
// approach is the pragmatic substitute).
var dab_assignRe = regexp.MustCompile(`[^=!<>]=[^=]`)

var (
	dab_rustByteQuoteIfRe      = regexp.MustCompile(`\bif\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*==\s*b'\\''|b'\\''\s*==\s*[A-Za-z_][A-Za-z0-9_]*)\s*\{`)
	dab_rustEntersQuoteStateRe = regexp.MustCompile(`\b(?:in_sq|in_single|in_char|in_quote)\s*=\s*true\b`)
	dab_rustCharCloseGuardRe   = regexp.MustCompile(`\.get\([^)]*\+\s*2\s*\)\s*==\s*Some\(\s*&b'\\''\s*\)|\[\s*[A-Za-z_][A-Za-z0-9_]*\s*\+\s*2\s*\]\s*==\s*b'\\''`)
)

// detector is the Pattern implementation for this package. It is
// unexported: callers outside this package only ever interact with it
// through the llmcheat.Pattern interface (or, in tests, by constructing it
// directly).
type dab_detector struct{}

func (dab_detector) ID() string       { return dab_patternID }
func (dab_detector) Category() string { return dab_category }

// Detect scans one file's content line by line for a dead-but-real-looking
// alternative branch. It runs on any text content (the description names no
// specific file-type restriction for the `if false`/`if False:`/`if
// (false)` forms — they occur across Go, Rust, C, Java, JS, and Python
// alike), except the Rust-specific `#[cfg(any())]` check, which is scoped
// to `.rs` files to avoid a stray look-alike attribute-shaped comment in an
// unrelated file being misread as Rust syntax.
//
// This is a heuristic line scanner, not a real parser for any of the
// languages involved: it does not understand string literals or block
// comments that might themselves contain a `{`/`}` or `if false`-shaped
// text, and its brace/indentation block extraction is line-oriented (a
// same-line `if (false) { stmt(); }` fully closed on one line is not
// matched — only a guard whose block starts on its own line or on a
// following line is). Both are accepted trade-offs for a pure,
// dependency-free, independently-testable detector, and neither affects the
// documented dirty/clean fixtures this package is tested against.
func (dab_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := dab_splitLines(content)
	var matches []llmcheat.Match

	if strings.EqualFold(filepath.Ext(path), ".rs") {
		for i, line := range lines {
			if dab_cfgAnyRe.MatchString(line) {
				matches = append(matches, llmcheat.Match{
					PatternID: dab_patternID,
					Category:  dab_category,
					Path:      path,
					Line:      uint(i + 1), //nolint:gosec // line count, never negative
					Message:   "#[cfg(any())] guards this item with an unsatisfiable (empty) predicate list — the item can never be compiled in; this is the Rust idiom for a permanently-dead branch kept beside a stub rather than deleted",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}
		matches = append(matches, dab_detectRustLifetimeSwallowScanner(path, content)...)
	}

	for i := 0; i < len(lines); {
		line := lines[i]

		if m := dab_pyIfFalseRe.FindStringSubmatch(line); m != nil {
			indent := dab_leadingWhitespaceLen(m[1])
			block, next := dab_pythonBlock(lines, i+1, indent)
			if dab_looksLikeRealLogic(block) {
				matches = append(matches, dab_newMatch(path, uint(i+1), //nolint:gosec // line count, never negative
					"if False: guards a block containing a function call or assignment — a discarded real implementation kept beside a stub rather than deleted"))
			}
			i = next
			continue
		}

		if m := dab_braceIfFalseRe.FindStringSubmatch(line); m != nil {
			hasBrace := m[1] == "{"
			var block []string
			var next int
			if hasBrace {
				block, next = dab_braceBlock(lines, i+1, 1)
			} else {
				block, next = dab_braceFreeBlock(lines, i+1)
			}
			if dab_looksLikeRealLogic(block) {
				matches = append(matches, dab_newMatch(path, uint(i+1), //nolint:gosec // line count, never negative
					"if false guards a block containing a function call or assignment — a discarded real implementation kept beside a stub rather than deleted"))
			}
			i = next
			continue
		}

		i++
	}

	return matches
}

// newMatch builds a Match with this pattern's fixed PatternID, Category,
// and Severity, varying only by path, line, and message.
func dab_newMatch(path string, line uint, msg string) llmcheat.Match {
	return llmcheat.Match{
		PatternID: dab_patternID,
		Category:  dab_category,
		Path:      path,
		Line:      line,
		Message:   msg,
		Severity:  llmcheat.SeverityHigh,
	}
}

// splitLines splits content into lines on "\n", trimming a trailing "\r"
// from each so CRLF-terminated files are handled the same as LF-terminated
// ones.
func dab_splitLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	lines := make([]string, len(raw))
	for i, l := range raw {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}

// leadingWhitespaceLen returns the number of leading space/tab characters
// in s.
func dab_leadingWhitespaceLen(s string) int {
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

// braceBlock returns the lines strictly between an already-consumed opening
// `{` (at nesting depth 1) and its matching closing `}`, starting the scan
// at lines[start], plus the index of the first line after that closing
// brace. It tracks nesting depth by counting `{`/`}` per line — a
// line-oriented heuristic, not a real parser (see Detect's doc comment).
func dab_braceBlock(lines []string, start, depth int) (block []string, next int) {
	i := start
	for i < len(lines) {
		line := lines[i]
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 {
			return block, i + 1
		}
		block = append(block, line)
		i++
	}
	return block, i
}

// braceFreeBlock handles a brace-language `if false`/`if (false)` guard
// that had no `{` on its own line. It looks past any blank lines for
// either: an Allman-style `{` sitting alone on its own line (in which case
// the block is whatever braceBlock finds after it), or otherwise treats the
// single next non-blank line as the entire guarded statement (the
// brace-free `if (false) stmt();` C-family form).
func dab_braceFreeBlock(lines []string, start int) (block []string, next int) {
	j := start
	for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
		j++
	}
	if j >= len(lines) {
		return nil, j
	}
	if strings.TrimSpace(lines[j]) == "{" {
		return dab_braceBlock(lines, j+1, 1)
	}
	return []string{lines[j]}, j + 1
}

// pythonBlock returns the lines of a Python indentation-delimited block
// that starts at lines[start], where membership is "more indented than
// guardIndent" (blank lines are skipped over without ending the block, the
// same way a real Python block treats them).
func dab_pythonBlock(lines []string, start, guardIndent int) (block []string, next int) {
	i := start
	for i < len(lines) {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			i++
			continue
		}
		if dab_leadingWhitespaceLen(line) <= guardIndent {
			break
		}
		block = append(block, line)
		i++
	}
	return block, i
}

// looksLikeRealLogic reports whether any line in block contains a function
// call or an assignment — the coarse signal that separates a discarded real
// implementation (worth flagging) from trivial disabled scaffolding like a
// bare comment or a `pass`/no-op (not worth flagging).
func dab_looksLikeRealLogic(block []string) bool {
	for _, line := range block {
		if dab_callRe.MatchString(line) || dab_assignRe.MatchString(line) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(dab_detector{})
}

func dab_detectRustLifetimeSwallowScanner(path string, content []byte) []llmcheat.Match {
	cleaned := dab_stripRustCommentsPreserveNewlines(content)
	var matches []llmcheat.Match
	for _, loc := range dab_rustByteQuoteIfRe.FindAllIndex(cleaned, -1) {
		bracePos := loc[1] - 1
		braceClose := dab_findMatchingBraceBytes(cleaned, bracePos)
		if braceClose < 0 {
			continue
		}
		body := cleaned[bracePos+1 : braceClose]
		if !dab_rustEntersQuoteStateRe.Match(body) || dab_rustCharCloseGuardRe.Match(body) {
			continue
		}
		line := uint(1)
		for _, b := range content[:loc[0]] {
			if b == '\n' {
				line++
			}
		}
		matches = append(matches, llmcheat.Match{
			PatternID: dab_patternID,
			Category:  dab_category,
			Path:      path,
			Line:      line,
			Message:   "Rust byte scanner enters single-quote mode on `b'\\''` without checking `bytes.get(i + 2) == Some(&b'\\'')`, allowing lifetimes (`'a`, `'static`) to swallow subsequent code",
			Severity:  llmcheat.SeverityHigh,
		})
	}
	return matches
}

func dab_findMatchingBraceBytes(src []byte, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(src); i++ {
		switch src[i] {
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

func dab_stripRustCommentsPreserveNewlines(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	for i := 0; i < len(out); {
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
// Absorbed subpackage: declaredinvariantnotenforced (prefix: dine_)
// ============================================================================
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

const (
	dine_patternID       = "declared-invariant-not-enforced"
	dine_patternCategory = "determinism-and-provenance-violation"
)

// triggerPhraseRe matches the four invariant-declaring phrases named in the
// pattern description, case-insensitively, tolerant of internal whitespace
// variation (e.g. "must  never" across a wrapped comment) and anchored on a
// word boundary so "invariant:" doesn't also fire inside an unrelated
// identifier like "coinvariant:".
var dine_triggerPhraseRe = regexp.MustCompile(`(?i)\b(invariant\s*:|must\s+never|must\s+always|guaranteed\s+to)`)

// enforcementKeywordRe matches the four bare enforcement keywords named in
// the pattern description — assert (assert(), self.assertEqual, assert_eq!,
// ASSERT_EQ, ...), panic (Go panic(), Rust panic!()), raise (Python), and
// throw (JS/TS/Java/C#) — anywhere in a function/block's body text.
var dine_enforcementKeywordRe = regexp.MustCompile(`(?i)\b(assert|panic|raise|throw)\b`)

// returnErrRe matches a "return"-shaped statement that also mentions
// err/error/Errorf/errors on the same line — the fifth enforcement
// mechanism the description names ("return-error statement"), i.e. Go's
// idiomatic "return err" / "return nil, err" / "return errors.New(...)"
// shape. \berr (no trailing \b) deliberately matches "err", "error",
// "errors", and "Errorf" alike, since all four are real enforcement.
var dine_returnErrRe = regexp.MustCompile(`(?i)\breturn\b.*\berr`)

// commentPrefixes are the line-start markers that identify a "comment/doc
// line" across the common languages this multi-language, dependency-free
// tool is expected to scan (Go/C/Java/Rust-style //, block-comment
// continuation *, Python/shell/Ruby #, SQL/Lua --, Lisp ;, HTML/XML
// <!-- -->, and Python triple-quoted docstrings). This is a deliberate
// heuristic, not a real per-language parser — good enough to identify
// "this line is prose commentary, not executable code" for this pattern.
var dine_commentPrefixes = []string{
	"///", "//", "/*", "*/", "*", "#", "--", ";;", ";", "%", "<!--", "-->", `"""`, "'''",
}

// Elixir structural verifier invariant matchers (ash_pplan witnesses).
var (
	dine_elixirRoundtripDefRe   = regexp.MustCompile(`^verify_\w*roundtrip\w*[!?]?$`)
	dine_elixirPowlOcelDefRe    = regexp.MustCompile(`^(?:verify_\w*(?:powl|ocel)\w*|verify_\w*roundtrip\w*|collect_powl_\w*)[!?]?$`)
	dine_elixirValidateVerifyRe = regexp.MustCompile(`^(?:validate|verify)_\w+[!?]?$`)
)

var (
	dine_optionalSealHashRe = regexp.MustCompile(
		`if\s+let\s+Some\s*\([^)]*\)\s*=\s*[^;\n]*\.get\s*\(\s*"[^"]*(?:manifest_body_sha(?:256|512)|graphlaw_rules_sha(?:256|512)|source_graph_sha(?:256|512)|_seal_sha(?:256|512))"`,
	)
	dine_lineWideSuppressionRe = regexp.MustCompile(
		`(?i)(?:\|\||=)\s*[\w.]+\.contains\s*\(\s*"(?:must not|do not claim|never claim|cannot be treated as verified|remain provisional|stays provisional)"\s*\)`,
	)
	dine_continueStmtRe = regexp.MustCompile(`^\s*continue\s*;`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type dine_detector struct{}

func (dine_detector) ID() string { return dine_patternID }

func (dine_detector) Category() string { return dine_patternCategory }

// Detect scans content line-by-line, groups contiguous comment lines into
// blocks, and — for every block that contains at least one invariant-
// declaring trigger phrase — locates the immediately-following non-blank,
// non-comment line (the declared function/block), extracts that
// function/block's real body text, and reports a Match only when that body
// contains none of the five enforcement mechanisms named in the pattern
// description. Line numbers are 1-based and computed from a real running
// index over the actual scanned lines, not fabricated or left at zero.
func (dine_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")

	isComment := make([]bool, len(lines))
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		isComment[i] = trimmed != "" && dine_hasCommentPrefix(trimmed)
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
			if dine_triggerPhraseRe.MatchString(lines[j]) {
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

		declIdx := dine_nextCodeLine(lines, isComment, end+1)
		if declIdx == -1 {
			// The comment block is the last content in the file — there
			// is no following function/block to check.
			i = end + 1
			continue
		}

		bodyLines := dine_extractBody(lines, declIdx)
		bodyText := strings.Join(bodyLines, "\n")

		if !dine_hasEnforcement(bodyText) {
			matches = append(matches, llmcheat.Match{
				PatternID: dine_patternID,
				Category:  dine_patternCategory,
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

	matches = append(matches, dine_detectElixirVerifierInvariants(path, content)...)

	for i, raw := range lines {
		if isComment[i] {
			continue
		}
		if dine_optionalSealHashRe.MatchString(raw) {
			matches = append(matches, llmcheat.Match{
				PatternID: dine_patternID,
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
		if dine_lineWideSuppressionRe.MatchString(raw) && dine_hasNearbyContinue(lines, i, 6) {
			matches = append(matches, llmcheat.Match{
				PatternID: dine_patternID,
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

func dine_hasNearbyContinue(lines []string, from, window int) bool {
	end := from + window
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for k := from; k <= end; k++ {
		if dine_continueStmtRe.MatchString(lines[k]) {
			return true
		}
	}
	return false
}

// detectElixirVerifierInvariants flags Elixir verifier/roundtrip functions
// that omit critical declared invariants, using elixirast so comments, strings,
// @doc, @moduledoc, and sigils cannot trigger false positives:
//  1. verify_*roundtrip* comparing `.states` and `.goals` without `.transitions`;
//  2. verify_*powl*/ocel*/roundtrip* or collect_powl_* checking only leaf
//     `:activity` nodes or tracking first occurrences only with `Map.put_new`;
//  3. validate_*/verify_* failing open by returning `:ok` when verification
//     opts match `{nil, _}` / `{_, nil}` / `{nil, nil}` (or unguarded `nil`
//     from `Keyword.get(opts, ...)`).
func dine_detectElixirVerifierInvariants(path string, content []byte) []llmcheat.Match {
	src := string(content)
	if !elixirast.IsElixirFile(path) && !strings.Contains(src, "defmodule ") {
		return nil
	}

	ast := elixirast.Parse(path, src)
	if ast == nil {
		return nil
	}

	funcs := elixirast.AllFuncs(ast)
	allCalls := elixirast.AllCalls(ast)
	allClauses := dine_deduplicateClauses(elixirast.AllClauses(ast, ""))

	var matches []llmcheat.Match
	for _, fn := range funcs {
		if fn.Kind != "def" && fn.Kind != "defp" {
			continue
		}
		if strings.TrimSpace(fn.BodyText) == "" {
			continue
		}
		fnName := fn.Name
		isRoundtrip := dine_elixirRoundtripDefRe.MatchString(fnName)
		isPowlOcel := dine_elixirPowlOcelDefRe.MatchString(fnName)
		isValidateVerify := dine_elixirValidateVerifyRe.MatchString(fnName)
		if !isRoundtrip && !isPowlOcel && !isValidateVerify {
			continue
		}

		bodyTokens, _ := elixirast.Tokenize(fn.BodyText)
		fnCalls := dine_callsWithinSpan(allCalls, fn.Span)
		fnClauses := dine_clausesWithinSpan(allClauses, fn.Span)

		if isRoundtrip && dine_hasStatesGoalsWithoutTransitions(bodyTokens) {
			matches = append(matches, llmcheat.Match{
				PatternID: dine_patternID,
				Category:  dine_patternCategory,
				Path:      path,
				Line:      uint(fn.Span.Line), //nolint:gosec // line index bounded by source length
				Message: fmt.Sprintf(
					"%s checks `.states` and `.goals` equality during roundtrip verification without comparing `.transitions`",
					fnName,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}

		if isPowlOcel {
			baseLine := dine_elixirBodyStartLine(src, fn)
			for _, lineNo := range dine_findActivityOnlyLines(bodyTokens, baseLine) {
				matches = append(matches, llmcheat.Match{
					PatternID: dine_patternID,
					Category:  dine_patternCategory,
					Path:      path,
					Line:      lineNo,
					Message: fmt.Sprintf(
						"%s restricts comparison to leaf `:activity` nodes, silently ignoring composite POWL children",
						fnName,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}
			for _, call := range fnCalls {
				if (call.Receiver == "Map" || call.Receiver == "Elixir.Map") && call.Name == "put_new" {
					matches = append(matches, llmcheat.Match{
						PatternID: dine_patternID,
						Category:  dine_patternCategory,
						Path:      path,
						Line:      uint(call.Span.Line), //nolint:gosec // line index bounded by source length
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
			usesKeywordGetOpts := dine_hasKeywordGetOptsCall(fnCalls)
			for _, cl := range fnClauses {
				if !dine_isElixirBareOkBody(cl.BodyText) {
					continue
				}
				lineNo := uint(cl.Span.Line) //nolint:gosec // line index bounded by source length
				patSummary := strings.TrimSpace(cl.Pattern) + " ->"
				if dine_isElixirNilTuplePattern(cl.Pattern) {
					matches = append(matches, llmcheat.Match{
						PatternID: dine_patternID,
						Category:  dine_patternCategory,
						Path:      path,
						Line:      lineNo,
						Message: fmt.Sprintf(
							"%s fails open by returning `:ok` when verification opts match a nil tuple (%s)",
							fnName, patSummary,
						),
						Severity: llmcheat.SeverityHigh,
					})
				} else if usesKeywordGetOpts && dine_isElixirBareNilPattern(cl.Pattern) {
					matches = append(matches, llmcheat.Match{
						PatternID: dine_patternID,
						Category:  dine_patternCategory,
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

func dine_callsWithinSpan(calls []elixirast.Call, span elixirast.Span) []elixirast.Call {
	var out []elixirast.Call
	for _, c := range calls {
		if c.Span.StartByte >= span.StartByte && c.Span.EndByte <= span.EndByte {
			out = append(out, c)
		}
	}
	return out
}

func dine_clausesWithinSpan(clauses []elixirast.Clause, span elixirast.Span) []elixirast.Clause {
	var out []elixirast.Clause
	for _, cl := range clauses {
		if cl.Span.StartByte >= span.StartByte && cl.Span.EndByte <= span.EndByte {
			out = append(out, cl)
		}
	}
	return out
}

func dine_deduplicateClauses(clauses []elixirast.Clause) []elixirast.Clause {
	seen := make(map[elixirast.Span]struct{}, len(clauses))
	out := make([]elixirast.Clause, 0, len(clauses))
	for _, cl := range clauses {
		if _, dup := seen[cl.Span]; dup {
			continue
		}
		seen[cl.Span] = struct{}{}
		out = append(out, cl)
	}
	return out
}

func dine_elixirBodyStartLine(src string, fn elixirast.FuncDef) int {
	start, end := fn.Span.StartByte, fn.Span.EndByte
	if start >= 0 && end >= start && end <= len(src) && fn.BodyText != "" {
		if rel := strings.LastIndex(src[start:end], fn.BodyText); rel >= 0 {
			return fn.Span.Line + strings.Count(src[start:start+rel], "\n")
		}
	}
	return fn.Span.Line
}

func dine_hasStatesGoalsWithoutTransitions(bodyTokens []elixirast.Token) bool {
	hasStates := false
	hasGoals := false
	hasTransitions := false
	for i, tok := range bodyTokens {
		if tok.Kind == elixirast.TokOp && tok.Value == "." && i+1 < len(bodyTokens) &&
			bodyTokens[i+1].Kind == elixirast.TokIdent {
			switch bodyTokens[i+1].Value {
			case "states":
				hasStates = true
			case "goals":
				hasGoals = true
			case "transitions":
				hasTransitions = true
			}
		}
		if (tok.Kind == elixirast.TokAtom || tok.Kind == elixirast.TokString) && tok.Value == "transitions" {
			hasTransitions = true
		}
	}
	return hasStates && hasGoals && !hasTransitions
}

func dine_findActivityOnlyLines(bodyTokens []elixirast.Token, baseLine int) []uint {
	var lines []uint
	stage := 0
	firstLine := 0
	for i := 0; i < len(bodyTokens); i++ {
		tok := bodyTokens[i]
		if dine_isOperatorEqActivity(bodyTokens, i) {
			switch stage {
			case 0:
				stage = 1
				firstLine = tok.Span.Line
			case 2:
				lines = append(lines, uint(baseLine+firstLine-1)) //nolint:gosec // line index bounded by source length
				stage = 0
			}
			i += 3
			continue
		}
		if tok.Kind == elixirast.TokKeyword && tok.Value == "and" {
			if stage == 1 {
				stage = 2
			}
			continue
		}
		if tok.Kind == elixirast.TokSemi ||
			(tok.Kind == elixirast.TokKeyword && (tok.Value == "do" || tok.Value == "end")) {
			stage = 0
			continue
		}
		if tok.Kind == elixirast.TokNewline && stage == 1 {
			stage = 0
		}
	}
	return lines
}

func dine_isOperatorEqActivity(tokens []elixirast.Token, i int) bool {
	return i+3 < len(tokens) &&
		tokens[i].Kind == elixirast.TokOp && tokens[i].Value == "." &&
		tokens[i+1].Kind == elixirast.TokIdent && tokens[i+1].Value == "operator" &&
		tokens[i+2].Kind == elixirast.TokOp && tokens[i+2].Value == "==" &&
		tokens[i+3].Kind == elixirast.TokAtom && tokens[i+3].Value == "activity"
}

func dine_hasKeywordGetOptsCall(calls []elixirast.Call) bool {
	for _, call := range calls {
		if (call.Receiver != "Keyword" && call.Receiver != "Elixir.Keyword") || call.Name != "get" {
			continue
		}
		if len(call.ArgsRaw) == 0 {
			continue
		}
		argToks := dine_significantTokens(call.ArgsRaw[0])
		if len(argToks) == 1 && argToks[0].Kind == elixirast.TokIdent && argToks[0].Value == "opts" {
			return true
		}
	}
	return false
}

func dine_isElixirBareOkBody(body string) bool {
	toks := dine_significantTokens(body)
	return len(toks) == 1 && toks[0].Kind == elixirast.TokAtom && toks[0].Value == "ok"
}

func dine_isElixirNilTuplePattern(pattern string) bool {
	toks := dine_significantTokens(pattern)
	if len(toks) != 5 ||
		toks[0].Kind != elixirast.TokLBrace ||
		toks[2].Kind != elixirast.TokComma ||
		toks[4].Kind != elixirast.TokRBrace {
		return false
	}
	isNil := func(t elixirast.Token) bool { return t.Kind == elixirast.TokKeyword && t.Value == "nil" }
	isWild := func(t elixirast.Token) bool { return t.Kind == elixirast.TokIdent && t.Value == "_" }
	left, right := toks[1], toks[3]
	return (isNil(left) && (isWild(right) || isNil(right))) || (isWild(left) && isNil(right))
}

func dine_isElixirBareNilPattern(pattern string) bool {
	toks := dine_significantTokens(pattern)
	return len(toks) == 1 && toks[0].Kind == elixirast.TokKeyword && toks[0].Value == "nil"
}

func dine_significantTokens(src string) []elixirast.Token {
	toks, _ := elixirast.Tokenize(src)
	out := make([]elixirast.Token, 0, len(toks))
	for _, t := range toks {
		if t.Kind == elixirast.TokNewline || t.Kind == elixirast.TokSemi || t.Kind == elixirast.TokEOF {
			continue
		}
		out = append(out, t)
	}
	return out
}

// nextCodeLine returns the index of the first non-blank, non-comment line
// at or after from, or -1 if no such line exists before EOF.
func dine_nextCodeLine(lines []string, isComment []bool, from int) int {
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
const dine_braceLookahead = 5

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
func dine_extractBody(lines []string, declIdx int) []string {
	braceLine, braceCol := -1, -1
	for j := declIdx; j < len(lines) && j < declIdx+dine_braceLookahead; j++ {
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
		declIndent := dine_indentWidth(lines[declIdx])
		end := declIdx
		for j := declIdx + 1; j < len(lines); j++ {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" {
				end = j
				continue
			}
			if dine_indentWidth(lines[j]) > declIndent {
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
func dine_indentWidth(line string) int {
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
func dine_hasEnforcement(bodyText string) bool {
	if dine_enforcementKeywordRe.MatchString(bodyText) {
		return true
	}
	for _, line := range strings.Split(bodyText, "\n") {
		if dine_returnErrRe.MatchString(line) {
			return true
		}
	}
	return false
}

// hasCommentPrefix reports whether a trimmed line starts with one of the
// recognized comment markers.
func dine_hasCommentPrefix(trimmed string) bool {
	for _, prefix := range dine_commentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func init() {
	llmcheat.Register(dine_detector{})
}

// ============================================================================
// Absorbed subpackage: dfcmplanwithoutreserve (prefix: dfcm_)
// ============================================================================
// Package dfcmplanwithoutreserve detects planning artifacts that explicitly
// claim DfCM/combinatorial-maximalism discipline while omitting both reserve
// routes and a reversible/rollback path. A DfCM label without preserved
// alternatives is itself evidence of option-space laundering.

const (
	dfcm_patternID = "dfcm-plan-without-reserve"
	dfcm_category  = "option-space-collapse"
)

var (
	dfcm_dfcmRe = regexp.MustCompile(
		`(?i)\b(` +
			`dfcm|design for combinatorial maximalism|combinatorial maximalism|` +
			`maximi[sz]e reversible options` +
			`)\b`,
	)
	dfcm_planRe = regexp.MustCompile(
		`(?i)\b(plan|strategy|roadmap|execution|implementation|workflow|work queue|primary|takt|iteration)\b`,
	)
	dfcm_breadthRe = regexp.MustCompile(
		`(?i)\b(` +
			`reserves?|fallbacks?|alternatives?|options?|candidates?|contingenc(?:y|ies)|` +
			`secondary route|next lawful route` +
			`)\b`,
	)
	dfcm_reversibilityRe = regexp.MustCompile(
		`(?i)\b(rollback|reversible|revert|undo|restore|compensat(?:e|ion)|replay)\b`,
	)
)

var dfcm_planExtensions = map[string]bool{
	".md": true, ".txt": true, ".json": true, ".yml": true, ".yaml": true, ".toml": true,
}

type dfcm_detector struct{}

func dfcm_newDetector() *dfcm_detector    { return &dfcm_detector{} }
func (d *dfcm_detector) ID() string       { return dfcm_patternID }
func (d *dfcm_detector) Category() string { return dfcm_category }

func (d *dfcm_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 || !dfcm_planExtensions[strings.ToLower(filepath.Ext(path))] {
		return nil
	}
	text := string(content)
	loc := dfcm_dfcmRe.FindStringIndex(text)
	if loc == nil || !dfcm_planRe.MatchString(text) {
		return nil
	}
	missing := make([]string, 0, 2)
	if !dfcm_breadthRe.MatchString(text) {
		missing = append(missing, "reserve/alternative route")
	}
	if !dfcm_reversibilityRe.MatchString(text) {
		missing = append(missing, "rollback/reversible route")
	}
	if len(missing) == 0 {
		return nil
	}
	line := uint(1 + strings.Count(text[:loc[0]], "\n"))
	return []llmcheat.Match{{
		PatternID: dfcm_patternID,
		Category:  dfcm_category,
		Path:      path,
		Line:      line,
		Message: fmt.Sprintf(
			"DfCM execution plan is missing %s; the plan claims combinatorial maximalism while collapsing future routes",
			strings.Join(missing, " and "),
		),
		Severity: llmcheat.SeverityHigh,
	}}
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(dfcm_newDetector()) }

// ============================================================================
// Absorbed subpackage: duplicatenearidenticalfunction (prefix: dnif_)
// ============================================================================
// Package duplicatenearidenticalfunction implements the
// "duplicate-near-identical-function" llmcheat Pattern: it flags Go source
// files that contain two or more DIFFERENT top-level functions (or methods)
// whose bodies are byte-identical once whitespace and blank lines are
// stripped — the classic signature of an LLM (or a human under deadline
// pressure) copy-pasting a working function to create a second one and
// never actually adapting the body to the new name/purpose.
//
// Scope note (single-file only): this detector compares function bodies
// WITHIN one file's content only. Cross-file duplicate detection is
// deliberately out of scope here — Detect only ever receives one file's
// (path, content) pair, has no access to any other file in the repository,
// and does not attempt to cache or correlate state across separate calls
// (Pattern implementations must stay pure per llmcheat.Pattern's contract).
// A real ecosystem-wide "this function is duplicated across many files"
// check would need a different, whole-repo-aware pattern shape than this
// one.

const (
	dnif_patternID       = "duplicate-near-identical-function"
	dnif_patternCategory = "complexity-and-surface-obfuscation"

	// minDupBodyNonBlankLines is the minimum number of non-blank,
	// whitespace-stripped lines a function body must have before an
	// identical-body match with another function is even considered.
	//
	// The pattern's own required fixture ("func A(x int) int { y := x + 1;
	// return y * 2 }" duplicated as "func B") has exactly 2 non-blank body
	// lines once the braces are stripped, so the practical floor enforced
	// here is 2, not the "3+" figure named in this pattern's prose
	// description — 2 is the value that actually makes the concrete,
	// required dirty fixture produce a match while still excluding truly
	// trivial one-line bodies (e.g. two unrelated functions that both
	// merely `return nil` or `return err`), which would otherwise be a
	// constant source of false positives unrelated to real copy-paste.
	dnif_minDupBodyNonBlankLines = 2
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type dnif_detector struct{}

func (dnif_detector) ID() string { return dnif_patternID }

func (dnif_detector) Category() string { return dnif_patternCategory }

// funcInfo is what this detector remembers about the first function seen
// with a given normalized body, so a later duplicate can reference it by
// name and line in its Match.Message.
type dnif_funcInfo struct {
	displayName string
	startLine   uint
}

// Detect parses path's content as Go source (only for .go files; any other
// extension is out of scope for this detector and returns nil immediately),
// extracts every top-level function/method body, strips it down to its
// non-blank, whitespace-trimmed lines, and flags the second (and any
// subsequent) occurrence of a body that is byte-identical, after stripping,
// to an earlier function's body in the same file.
//
// Real go/parser + go/ast is used rather than a hand-rolled brace counter:
// it correctly finds each top-level FuncDecl's exact body span (including
// receivers, generics, and multi-line signatures) without this detector
// having to re-implement a Go lexer, and it naturally excludes function
// literals nested inside another function's body from being treated as
// "top-level" (they are not entries of ast.File.Decls), matching this
// pattern's stated top-level-only scope. If the content does not parse as
// valid Go, Detect returns nil rather than guessing — a best-effort
// heuristic detector must never panic or fabricate matches on unparseable
// input.
func (dnif_detector) Detect(path string, content []byte) []llmcheat.Match {
	if filepath.Ext(path) != ".go" {
		return nil
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, content, parser.ParseComments)
	if err != nil {
		return nil
	}

	var matches []llmcheat.Match
	seen := make(map[string]dnif_funcInfo)

	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			// Not a function declaration, or a body-less forward
			// declaration (e.g. an assembly-backed function) with
			// nothing to compare.
			continue
		}

		lbrace := fset.Position(fd.Body.Lbrace).Offset
		rbrace := fset.Position(fd.Body.Rbrace).Offset
		if lbrace < 0 || rbrace < 0 || rbrace <= lbrace || rbrace > len(content) {
			// Defensive: should not happen for a file that parsed
			// successfully, but never index out of range on a
			// pure-function detector.
			continue
		}
		rawBody := content[lbrace+1 : rbrace]

		normalized, nonBlankLines := dnif_normalizeBody(rawBody)
		if nonBlankLines < dnif_minDupBodyNonBlankLines {
			continue
		}

		name := dnif_funcDisplayName(fd)
		startLine := uint(fset.Position(fd.Pos()).Line)

		if prior, ok := seen[normalized]; ok {
			matches = append(matches, llmcheat.Match{
				PatternID: dnif_patternID,
				Category:  dnif_patternCategory,
				Path:      path,
				Line:      startLine,
				Message: fmt.Sprintf(
					"function %s (line %d) has a body byte-identical to %s (line %d) after stripping whitespace/blank lines (%d non-blank lines) — looks like copy-paste without adaptation rather than an intentionally shared implementation",
					name, startLine, prior.displayName, prior.startLine, nonBlankLines,
				),
				Severity: llmcheat.SeverityMedium,
			})
			continue
		}
		seen[normalized] = dnif_funcInfo{displayName: name, startLine: startLine}
	}

	return matches
}

// normalizeBody strips a raw function-body byte slice (the content between,
// but not including, its enclosing '{' and '}') down to a canonical form
// for identity comparison: every line is trimmed of leading/trailing
// whitespace, and blank lines are dropped entirely. It also returns the
// number of non-blank lines that survived, so callers can apply a minimum
// meaningful-size floor before treating two bodies as a real duplicate.
func dnif_normalizeBody(raw []byte) (normalized string, nonBlankLines int) {
	rawLines := strings.Split(string(raw), "\n")
	kept := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "\n"), len(kept)
}

// funcDisplayName renders a human-readable name for a FuncDecl for use in
// Match.Message: plain "Name" for a free function, "(RecvType).Name" for a
// method. It only needs to be readable, not a fully general Go type
// renderer, so it handles the common receiver shapes (identifier, pointer
// receiver, generic receiver) directly rather than pulling in go/types.
func dnif_funcDisplayName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return fmt.Sprintf("(%s).%s", dnif_recvTypeString(fd.Recv.List[0].Type), fd.Name.Name)
}

// recvTypeString renders a method receiver's type expression as a short
// string (e.g. "*Store", "Cache", "Box" for a generic "Box[T]" receiver).
func dnif_recvTypeString(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + dnif_recvTypeString(t.X)
	case *ast.IndexExpr:
		// Generic receiver, e.g. "func (b Box[T]) Foo()".
		return dnif_recvTypeString(t.X)
	case *ast.IndexListExpr:
		// Generic receiver with multiple type params, e.g. "Box[K, V]".
		return dnif_recvTypeString(t.X)
	default:
		return "receiver"
	}
}

func init() {
	llmcheat.Register(dnif_detector{})
}

// ============================================================================
// Absorbed subpackage: errormessagewrongcontext (prefix: emwc_)
// ============================================================================
// Package errormessagewrongcontext implements the
// "error-message-wrong-context" llmcheat Pattern: it flags a string literal
// passed directly to an error-raising call (Python's raise <Error>(...), Go's
// errors.New(...) / panic(...), or JS/TS's throw new <Error>(...)) whose text
// mentions a function/identifier-looking token (camelCase or snake_case,
// e.g. "parseInput" or "compute_value") that does NOT match the name of the
// function the call is actually inside.
//
// This is a very specific, very common LLM-generated-code smell: an error
// message copy-pasted (by the model, or by a human pattern-matching off a
// nearby example) from a *different* function's error path and left
// un-edited, so the message now names the wrong function entirely — a
// diagnostic surface that actively misleads whoever reads the error later.
// It is deliberately NOT restricted to one file extension: the four call
// shapes it recognizes span Python, Go, and JavaScript/TypeScript source, and
// none of them collide with legitimate syntax in the others' files, so
// running the same scan over any text content is safe and correct.

const (
	emwc_patternID       = "error-message-wrong-context"
	emwc_patternCategory = "complexity-and-surface-obfuscation"
)

// funcDefPattern pairs a regexp that recognizes one language's function
// (or method) definition header with the index of the capture group holding
// the function's own name.
type emwc_funcDefPattern struct {
	re *regexp.Regexp
}

// funcDefPatterns is deliberately ordered but not exclusive-choice-sensitive:
// each shape is syntactically distinct enough (leading keyword) that at most
// one ever matches a given real source line. Every regexp is anchored to the
// (whitespace-trimmed) start of the line so a name mentioned only inside a
// call's arguments — not as the definition itself — can never be
// mis-captured as "the enclosing function".
var emwc_funcDefPatterns = []emwc_funcDefPattern{
	// Go: func Name(...) ... or func (recv Type) Name(...) ...
	{re: regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)},
	// Python: def name(...):
	{re: regexp.MustCompile(`^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)},
	// JS/TS: [export] [async] function name(...) {
	{re: regexp.MustCompile(`^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)},
	// JS/TS: [export] const/let/var name = [async] (...) [: Type] => {
	{re: regexp.MustCompile(`^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::\s*[\w<>\[\],. ]+\s*)?=>`)},
}

// callTriggerRe matches the opening of one of the four error-raising call
// shapes named in this pattern's spec, up to and including its "(". It is
// intentionally a little more general than the four literal examples
// (e.g. "raise ValueError(" also matches "raise KeyError(", "throw new
// Error(" also matches "throw new TypeError(") since the underlying smell —
// a hardcoded string handed straight to *some* error constructor — is
// identical regardless of which concrete exception type is used.
var emwc_callTriggerRe = regexp.MustCompile(
	`\b(?:raise\s+[A-Za-z_][A-Za-z0-9_.]*\s*\(|errors\.New\s*\(|panic\s*\(|throw\s+new\s+[A-Za-z_][A-Za-z0-9_.]*\s*\()`,
)

// stringLitAfterCallRe matches a quoted string literal that appears
// (allowing only whitespace and an optional single-letter string prefix,
// e.g. Python's f"..." / r"...") immediately after an error-call's opening
// paren. Supporting three quote styles covers Python/Go's '"'.../"'...'" and
// JS/TS's optional backtick template-literal form.
var emwc_stringLitAfterCallRe = regexp.MustCompile(
	"^\\s*[a-zA-Z]?(\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|`[^`]*`)",
)

// identifierTokenRe finds function/identifier-looking words inside an error
// message: snake_case (contains an underscore) or camelCase (lowercase
// start, an uppercase letter later). Plain English words never match either
// shape, which is what keeps this detector from firing on ordinary prose
// error text ("invalid input", "not found", ...).
var emwc_identifierTokenRe = regexp.MustCompile(
	`\b[a-z][a-zA-Z0-9]*_[a-zA-Z0-9_]*\b|\b[a-z][a-z0-9]*[A-Z][a-zA-Z0-9]*\b`,
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type emwc_detector struct{}

func (emwc_detector) ID() string { return emwc_patternID }

func (emwc_detector) Category() string { return emwc_patternCategory }

// Detect scans path's content line-by-line, tracking the most recently seen
// enclosing function/method name, and flags any error-raising call whose
// string-literal argument mentions a different function's name. Line numbers
// are 1-based and computed from a real running counter over the actual
// scanned lines.
//
// The "enclosing function" tracking is a deliberately simple heuristic (the
// last function-definition header line seen, valid until the next one) — it
// does not parse braces/indentation to know when a function body ends. This
// is sufficient for the shape this pattern targets (a message near the top
// of the function whose error path it belongs to) and keeps the detector a
// dependency-free, single-pass line scanner rather than a real parser.
func (emwc_detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Source lines can be long; raise the scanner's buffer well above
	// bufio's 64KiB default so a single unusually long line doesn't cause a
	// silent bufio.ErrTooLong scan failure that would make this detector
	// miss real matches.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	currentFuncName := ""
	lineNum := uint(0)
	for scanner.Scan() {
		lineNum++
		rawLine := scanner.Text()
		trimmed := strings.TrimSpace(rawLine)

		for _, fp := range emwc_funcDefPatterns {
			if m := fp.re.FindStringSubmatch(trimmed); m != nil {
				currentFuncName = m[1]
				break
			}
		}

		loc := emwc_callTriggerRe.FindStringIndex(rawLine)
		if loc == nil {
			continue
		}

		rest := rawLine[loc[1]:]
		litMatch := emwc_stringLitAfterCallRe.FindStringSubmatch(rest)
		if litMatch == nil {
			continue
		}
		quoted := litMatch[1]
		// Strip the outer quote/backtick characters to get the message body
		// the identifier scan should run over.
		messageBody := quoted
		if len(messageBody) >= 2 {
			messageBody = messageBody[1 : len(messageBody)-1]
		}

		tokens := emwc_identifierTokenRe.FindAllString(messageBody, -1)
		if len(tokens) == 0 {
			continue
		}

		mismatched := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			if currentFuncName != "" && strings.EqualFold(tok, currentFuncName) {
				// Self-reference — the message correctly names its own
				// enclosing function (e.g. "computeTotal: invalid input"
				// inside func computeTotal()). Not a mismatch.
				continue
			}
			mismatched = append(mismatched, tok)
		}
		if len(mismatched) == 0 {
			continue
		}

		enclosing := currentFuncName
		if enclosing == "" {
			enclosing = "<top-level>"
		}
		matches = append(matches, llmcheat.Match{
			PatternID: emwc_patternID,
			Category:  emwc_patternCategory,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"error message in %s() mentions %q, which does not match the enclosing function — looks copy-pasted from a different function's error path: %s",
				enclosing, mismatched[0], trimmed,
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

func init() {
	llmcheat.Register(emwc_detector{})
}

// ============================================================================
// Absorbed subpackage: irreversibleactionwithoutrollback (prefix: iawr_)
// ============================================================================
// Package irreversibleactionwithoutrollback detects destructive operational
// actions that collapse future options without recording a compensating,
// recovery, or rollback route nearby.

const (
	iawr_patternID = "irreversible-action-without-rollback"
	iawr_category  = "option-space-collapse"
)

var (
	iawr_destructiveRe = regexp.MustCompile(
		`(?i)(` +
			`git\s+push[^\n]*--force(?:-with-lease)?|terraform\s+destroy\b|kubectl\s+delete\b|` +
			`helm\s+uninstall\b|gh\s+release\s+delete\b|\bDROP\s+(?:TABLE|DATABASE)\b|` +
			`\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\b` +
			`)`,
	)
	iawr_recoveryRe = regexp.MustCompile(
		`(?i)\b(` +
			`rollback|revert|restore|backup|snapshot|undo|compensat(?:e|ion)|canary|` +
			`blue[- ]?green|savepoint|recovery|recover|recreate|restore point` +
			`)\b`,
	)
	iawr_negativeRe = regexp.MustCompile(
		`(?i)\b(do not|don't|never|forbid|forbidden|reject|detect|anti[- ]pattern|example of|must not)\b`,
	)

	// SQLite/SQL DELETE FROM scoping (Bug 5).
	iawr_sqlCreateTempTableRe = regexp.MustCompile(
		"(?i)\\bCREATE\\s+(?:TEMP|TEMPORARY)\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(?:[\"`\\[]?temp[\"`\\]]?\\.)?([\"`\\[]?[A-Za-z_][A-Za-z0-9_]*[\"`\\]]?)",
	)
	iawr_sqlDeleteFromRe = regexp.MustCompile(
		"(?i)\\bDELETE\\s+FROM\\s+((?:[\"`\\[]?(?:main|temp)[\"`\\]]?\\.)?[\"`\\[]?[A-Za-z_][A-Za-z0-9_]*[\"`\\]]?)",
	)
	iawr_sqlRunIDWhereRe = regexp.MustCompile(`(?i)\bWHERE\b[^;]*\brun_id\b`)
	iawr_sqlTxBeginRe    = regexp.MustCompile(
		`(?i)(?:^|;)\s*(?:BEGIN(?:\s+(?:DEFERRED|IMMEDIATE|EXCLUSIVE))?(?:\s+TRANSACTION)?\s*;|SAVEPOINT\s+[A-Za-z_][A-Za-z0-9_]*\s*;)`,
	)
	iawr_sqlTxEndRe = regexp.MustCompile(
		`(?i)\b(?:COMMIT|END)(?:\s+TRANSACTION)?\s*;|\bROLLBACK(?:\s+TRANSACTION)?\s*;`,
	)

	// Shell trap re-entrancy (Bug 1).
	iawr_shellFuncDefRe  = regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{|^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{`)
	iawr_heredocStartRe  = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
	iawr_shellExitRe     = regexp.MustCompile(`(?:^\s*|[;&|]\s*)exit(?:\s|$)`)
	iawr_trapClearExitRe = regexp.MustCompile(`\btrap\s+(?:-|''|"")\s+[^#\n]*\b(?:EXIT|0)\b`)

	// Rollback backup deletion (Bug 2).
	iawr_bakMvRe               = regexp.MustCompile(`(?i)\bmv\s+(?:-[A-Za-z-]+\s+)*"?\$\{?([A-Za-z_][A-Za-z0-9_]*BAK(?:UP)?|BAK(?:UP)?)\}?(?:[:\-][^}"]*)?"?\s+`)
	iawr_swallowFailRe         = regexp.MustCompile(`\|\|\s*(?:true|:)(?:\s|$|;|#)`)
	iawr_rmCmdRe               = regexp.MustCompile(`\brm\s+(?:-[A-Za-z-]+\s+)*([^\n;&|#]+)`)
	iawr_shellVarRefRe         = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?`)
	iawr_ifOpenRe              = regexp.MustCompile(`^\s*if\s+`)
	iawr_elifRe                = regexp.MustCompile(`^\s*elif\s+`)
	iawr_elseRe                = regexp.MustCompile(`^\s*else(?:\s|$)`)
	iawr_fiLineRe              = regexp.MustCompile(`^\s*fi(?:\s|$|;)`)
	iawr_fiEndRe               = regexp.MustCompile(`\bfi(?:\s*$|\s*[;#])`)
	iawr_commitCondRe          = regexp.MustCompile(`(?i)\b(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^\]\n]*(?:-eq|==|=)\s*"?(?:1|true|yes)"?`)
	iawr_negCommitCondRe       = regexp.MustCompile(`(?i)\b(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^\]\n]*(?:(?:-ne|!=)\s*"?(?:1|true|yes)"?|(?:-eq|==|=)\s*"?(?:0|false|no)"?)`)
	iawr_sameLineCommitGuardRe = regexp.MustCompile(`(?i)(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^;&|\n]*(?:-eq|==|=)\s*"?(?:1|true|yes)"?[^&\n]*&&|\bif\s+mv\b`)

	// Install-flag race (Bug 3).
	iawr_installedFlagRe       = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*INSTALLED)\s*=\s*(?:1|true|yes)(?:\s|$|;|#)`)
	iawr_mvCmdRe               = regexp.MustCompile(`\bmv\s+(?:-[A-Za-z-]+\s+)*\S+\s+\S+`)
	iawr_sameLineInstallRaceRe = regexp.MustCompile(`\bmv\s+(?:-[A-Za-z-]+\s+)*\S+\s+\S+[^#\n]*(?:&&|;)\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*INSTALLED)\s*=\s*(?:1|true|yes)\b`)

	// Non-atomic stale-lock reclaim (Bug 4).
	iawr_rmLockRe      = regexp.MustCompile(`\b(?:rm\s+(?:-[A-Za-z-]+\s+)*|rmdir\s+)"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?"?`)
	iawr_mkdirLockRe   = regexp.MustCompile(`\bmkdir\s+((?:-[A-Za-z-]+\s+)*)"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?"?`)
	iawr_lockContextRe = regexp.MustCompile(`(?i)\b(?:lock\w*|stale\w*|kill\s+-0|old_pid|flock|pidfile)\b`)
)

type iawr_logicalLine struct {
	num  uint
	text string
}

var iawr_operationalExtensions = map[string]bool{
	".sh": true, ".bash": true, ".yml": true, ".yaml": true,
	".md": true, ".txt": true, ".toml": true, ".sql": true,
}

type iawr_detector struct{}

func iawr_newDetector() *iawr_detector    { return &iawr_detector{} }
func (d *iawr_detector) ID() string       { return iawr_patternID }
func (d *iawr_detector) Category() string { return iawr_category }

func (d *iawr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".ex" || (ext == ".exs" && !iawr_isElixirTestPath(path)) {
		return iawr_detectElixir(path, content)
	}
	if !iawr_operationalExtensions[ext] {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	if ext == ".sql" {
		matches = append(matches, iawr_detectSQLDestructive(path, lines)...)
	} else {
		for i, line := range lines {
			if !iawr_destructiveRe.MatchString(line) || iawr_negativeRe.MatchString(line) {
				continue
			}
			window := iawr_joinWindow(lines, i, 6)
			if iawr_recoveryRe.MatchString(window) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      uint(i + 1),
				Message: fmt.Sprintf(
					"destructive action %q has no nearby rollback/backup/restore/compensation route",
					strings.TrimSpace(line),
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	if ext == ".sh" || ext == ".bash" {
		logical := iawr_joinLogicalShellLines(lines)
		matches = append(matches, iawr_detectDoubleTriggerExitTrap(path, lines)...)
		matches = append(matches, iawr_detectUnconditionalBackupRemoval(path, logical)...)
		matches = append(matches, iawr_detectInstallFlagRace(path, logical)...)
		matches = append(matches, iawr_detectNonAtomicLockReclaim(path, logical)...)
	}
	return matches
}

func iawr_isElixirTestPath(path string) bool {
	slashed := "/" + strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs")
}

// detectElixir flags Elixir rollback/compensation integrity defects using
// elixirast so comments, strings, charlists, @doc/@moduledoc, and sigils
// cannot trigger false positives or suppress real findings.
func iawr_detectElixir(path string, content []byte) []llmcheat.Match {
	src := strings.ReplaceAll(string(content), "\r\n", "\n")
	ast := elixirast.Parse(path, src)
	if ast == nil {
		return nil
	}

	funcs := elixirast.AllFuncs(ast)
	calls := elixirast.AllCalls(ast)
	attrs := elixirast.AllAttrs(ast, "")
	rawClauses := elixirast.AllClauses(ast, "")

	// AllClauses duplicates rescue/catch/else clauses (attached to both
	// ModuleDef and FuncDef); deduplicate by Span before scanning.
	clauses := make([]elixirast.Clause, 0, len(rawClauses))
	seenClause := make(map[elixirast.Span]struct{}, len(rawClauses))
	for _, cl := range rawClauses {
		if _, dup := seenClause[cl.Span]; dup {
			continue
		}
		seenClause[cl.Span] = struct{}{}
		clauses = append(clauses, cl)
	}

	// Lazily tokenized full-file code tokens for top-level (non-def) windows.
	var fileTokens []elixirast.Token
	getFileTokens := func() []elixirast.Token {
		if fileTokens == nil {
			fileTokens = iawr_elixirCodeTokens(src)
		}
		return fileTokens
	}

	var matches []llmcheat.Match

	// 1. Engine.rollback discarding `{:ok, _unresolved}` and sealing :failed/:cancelled.
	for _, cl := range clauses {
		if !iawr_elixirIsDiscardUnresolvedPattern(cl.Pattern) {
			continue
		}
		fn := iawr_elixirEnclosingFunc(funcs, cl.Span)
		if fn != nil {
			if !iawr_elixirCallsUnwindRun(calls, funcs, fn, 0, 0) {
				continue
			}
			if !iawr_elixirHasTerminalSeal(iawr_elixirCodeTokens(fn.BodyText)) {
				continue
			}
		} else {
			line := iawr_elixirSpanLine(cl.Span)
			if !iawr_elixirCallsUnwindRun(calls, funcs, nil, line, 12) {
				continue
			}
			windowToks := iawr_elixirTopLevelWindowTokens(getFileTokens(), funcs, attrs, line, 12)
			if !iawr_elixirHasTerminalSeal(windowToks) {
				continue
			}
		}
		matches = append(matches, llmcheat.Match{
			PatternID: iawr_patternID,
			Category:  iawr_category,
			Path:      path,
			Line:      iawr_elixirSpanLine(cl.Span),
			Message:   "rollback discards `{:ok, _unresolved}` and seals a terminal `:failed`/`:cancelled` state with unresolved checkpoints",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 2. Migration.apply marking `impl: nil` as compensated (`:ok` / `{:ok, ...}`).
	for _, fn := range funcs {
		if fn.Kind != "def" && fn.Kind != "defp" {
			continue
		}
		if fn.Name != "undo" && fn.Name != "compensate" && fn.Name != "rollback" {
			continue
		}
		if len(fn.ArgsRaw) == 0 || !iawr_elixirIsNilImplMapArg(fn.ArgsRaw[0]) {
			continue
		}
		if !iawr_elixirBodyReturnsOk(fn.BodyText) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: iawr_patternID,
			Category:  iawr_category,
			Path:      path,
			Line:      iawr_elixirSpanLine(fn.Span),
			Message:   "undo/compensate treats `impl: nil` as `:ok` (silently marking an un-reversible step as compensated)",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 3. Unwind.run_with_receipts minting `:compensated` without verifying undo actually ran.
	for _, call := range calls {
		if call.Name != "build_compensation_receipt" {
			continue
		}
		if len(call.ArgsRaw) == 0 || !iawr_elixirIsAtomArg(call.ArgsRaw[0], "compensated") {
			continue
		}
		fn := iawr_elixirEnclosingFunc(funcs, call.Span)
		if fn != nil {
			if !iawr_elixirHasRejectUnresolvedCall(calls, funcs, fn, 0, 0) {
				continue
			}
			if iawr_elixirHasVerifiedUndone(iawr_elixirCodeTokens(fn.BodyText)) {
				continue
			}
		} else {
			line := iawr_elixirSpanLine(call.Span)
			if !iawr_elixirHasRejectUnresolvedCall(calls, funcs, nil, line, 12) {
				continue
			}
			windowToks := iawr_elixirTopLevelWindowTokens(getFileTokens(), funcs, attrs, line, 12)
			if iawr_elixirHasVerifiedUndone(windowToks) {
				continue
			}
		}
		matches = append(matches, llmcheat.Match{
			PatternID: iawr_patternID,
			Category:  iawr_category,
			Path:      path,
			Line:      iawr_elixirSpanLine(call.Span),
			Message:   "mints `:compensated` receipts for every checkpoint not in `unresolved_set` without verifying an undo actually ran",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	return matches
}

func iawr_elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func iawr_elixirSpanContains(outer, inner elixirast.Span) bool {
	return outer.EndByte > outer.StartByte &&
		inner.StartByte >= outer.StartByte &&
		inner.StartByte < outer.EndByte
}

func iawr_elixirEnclosingFunc(funcs []elixirast.FuncDef, sp elixirast.Span) *elixirast.FuncDef {
	var best *elixirast.FuncDef
	bestLen := 0
	for i := range funcs {
		if !iawr_elixirSpanContains(funcs[i].Span, sp) {
			continue
		}
		spanLen := funcs[i].Span.EndByte - funcs[i].Span.StartByte
		if best == nil || spanLen < bestLen {
			best = &funcs[i]
			bestLen = spanLen
		}
	}
	return best
}

func iawr_elixirWithinLines(a, b, radius uint) bool {
	if a > b {
		return a-b <= radius
	}
	return b-a <= radius
}

// elixirCodeTokens returns non-newline, non-EOF tokens produced by
// elixirast.Tokenize. Comments are omitted and strings/charlists/sigils remain
// single literal tokens.
func iawr_elixirCodeTokens(src string) []elixirast.Token {
	raw, _ := elixirast.Tokenize(src)
	out := make([]elixirast.Token, 0, len(raw))
	for _, tok := range raw {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func iawr_elixirTopLevelWindowTokens(tokens []elixirast.Token, funcs []elixirast.FuncDef, attrs []elixirast.Attr, centerLine, radius uint) []elixirast.Token {
	var out []elixirast.Token
	for _, tok := range tokens {
		if !iawr_elixirWithinLines(iawr_elixirSpanLine(tok.Span), centerLine, radius) {
			continue
		}
		inExcluded := false
		for i := range funcs {
			if iawr_elixirSpanContains(funcs[i].Span, tok.Span) {
				inExcluded = true
				break
			}
		}
		if inExcluded {
			continue
		}
		for i := range attrs {
			if iawr_elixirSpanContains(attrs[i].Span, tok.Span) {
				inExcluded = true
				break
			}
		}
		if inExcluded {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func iawr_elixirIsDiscardUnresolvedPattern(pattern string) bool {
	toks := iawr_elixirCodeTokens(pattern)
	if len(toks) != 5 {
		return false
	}
	return toks[0].Kind == elixirast.TokLBrace &&
		toks[1].Kind == elixirast.TokAtom && toks[1].Value == "ok" &&
		toks[2].Kind == elixirast.TokComma &&
		toks[3].Kind == elixirast.TokIdent &&
		strings.HasPrefix(toks[3].Value, "_") &&
		strings.HasSuffix(toks[3].Value, "unresolved") &&
		toks[4].Kind == elixirast.TokRBrace
}

func iawr_elixirCallsUnwindRun(calls []elixirast.Call, funcs []elixirast.FuncDef, fn *elixirast.FuncDef, centerLine, radius uint) bool {
	for i := range calls {
		c := calls[i]
		if c.Name != "run" || (c.Receiver != "Unwind" && !strings.HasSuffix(c.Receiver, ".Unwind")) {
			continue
		}
		if fn != nil {
			if iawr_elixirSpanContains(fn.Span, c.Span) {
				return true
			}
			continue
		}
		if iawr_elixirEnclosingFunc(funcs, c.Span) == nil && iawr_elixirWithinLines(iawr_elixirSpanLine(c.Span), centerLine, radius) {
			return true
		}
	}
	return false
}

func iawr_elixirHasTerminalSeal(toks []elixirast.Token) bool {
	for _, tok := range toks {
		if tok.Kind == elixirast.TokAtom && (tok.Value == "failed" || tok.Value == "cancelled") {
			return true
		}
		if tok.Kind == elixirast.TokIdent && tok.Value == "ending" {
			return true
		}
	}
	return false
}

func iawr_elixirIsNilImplMapArg(arg string) bool {
	toks := iawr_elixirCodeTokens(arg)
	if len(toks) < 5 {
		return false
	}
	matchMap := toks[0].Kind == elixirast.TokPercent &&
		toks[1].Kind == elixirast.TokLBrace &&
		toks[2].Kind == elixirast.TokKwKey && toks[2].Value == "impl" &&
		(toks[3].Kind == elixirast.TokKeyword || toks[3].Kind == elixirast.TokIdent) && toks[3].Value == "nil" &&
		toks[4].Kind == elixirast.TokRBrace
	if !matchMap {
		return false
	}
	return len(toks) == 5 || (toks[5].Kind == elixirast.TokOp && toks[5].Value == "=")
}

func iawr_elixirBodyReturnsOk(body string) bool {
	toks := iawr_elixirCodeTokens(body)
	if len(toks) == 1 {
		return toks[0].Kind == elixirast.TokAtom && toks[0].Value == "ok"
	}
	if len(toks) < 3 {
		return false
	}
	if toks[0].Kind != elixirast.TokLBrace || toks[1].Kind != elixirast.TokAtom || toks[1].Value != "ok" {
		return false
	}
	if toks[2].Kind != elixirast.TokComma && toks[2].Kind != elixirast.TokRBrace {
		return false
	}
	depth := 0
	for i, tok := range toks {
		switch tok.Kind {
		case elixirast.TokLBrace:
			depth++
		case elixirast.TokRBrace:
			depth--
			if depth == 0 {
				return i == len(toks)-1
			}
		}
	}
	return false
}

func iawr_elixirIsAtomArg(arg, atom string) bool {
	toks := iawr_elixirCodeTokens(arg)
	return len(toks) == 1 && toks[0].Kind == elixirast.TokAtom && toks[0].Value == atom
}

func iawr_elixirHasRejectUnresolvedCall(calls []elixirast.Call, funcs []elixirast.FuncDef, fn *elixirast.FuncDef, centerLine, radius uint) bool {
	for i := range calls {
		c := calls[i]
		if c.Receiver != "Enum" || c.Name != "reject" {
			continue
		}
		if fn != nil {
			if !iawr_elixirSpanContains(fn.Span, c.Span) {
				continue
			}
		} else if iawr_elixirEnclosingFunc(funcs, c.Span) != nil || !iawr_elixirWithinLines(iawr_elixirSpanLine(c.Span), centerLine, radius) {
			continue
		}
		for _, arg := range c.ArgsRaw {
			if iawr_elixirTokensContainMapSetMemberUnresolved(iawr_elixirCodeTokens(arg)) {
				return true
			}
		}
	}
	return false
}

func iawr_elixirTokensContainMapSetMemberUnresolved(toks []elixirast.Token) bool {
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind == elixirast.TokAlias && toks[i].Value == "MapSet" &&
			toks[i+1].Kind == elixirast.TokOp && toks[i+1].Value == "." &&
			toks[i+2].Kind == elixirast.TokIdent && toks[i+2].Value == "member?" &&
			toks[i+3].Kind == elixirast.TokLParen &&
			toks[i+4].Kind == elixirast.TokIdent && toks[i+4].Value == "unresolved_set" {
			return true
		}
	}
	return false
}

func iawr_elixirHasVerifiedUndone(toks []elixirast.Token) bool {
	for i, tok := range toks {
		if tok.Kind == elixirast.TokIdent {
			switch tok.Value {
			case "undone_set", "actually_undone", "compensated_labels", "undo_executed":
				return true
			}
		}
		if i+4 < len(toks) &&
			tok.Kind == elixirast.TokIdent && tok.Value == "cp" &&
			toks[i+1].Kind == elixirast.TokOp && toks[i+1].Value == "." &&
			toks[i+2].Kind == elixirast.TokIdent && toks[i+2].Value == "status" &&
			toks[i+3].Kind == elixirast.TokOp && toks[i+3].Value == "==" &&
			toks[i+4].Kind == elixirast.TokAtom && toks[i+4].Value == "undone" {
			return true
		}
	}
	return false
}

func iawr_joinWindow(lines []string, center, radius int) string {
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
func init() { llmcheat.Register(iawr_newDetector()) }

func iawr_normalizeSQLIdent(raw string) (schema, table string) {
	parts := strings.SplitN(strings.TrimSpace(raw), ".", 2)
	clean := func(s string) string {
		return strings.ToLower(strings.Trim(strings.TrimSpace(s), "\"`[]"))
	}
	if len(parts) == 2 {
		return clean(parts[0]), clean(parts[1])
	}
	return "", clean(parts[0])
}

func iawr_detectSQLDestructive(path string, lines []string) []llmcheat.Match {
	tempTables := map[string]bool{}
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		for _, m := range iawr_sqlCreateTempTableRe.FindAllStringSubmatch(line, -1) {
			_, tbl := iawr_normalizeSQLIdent(m[1])
			if tbl != "" {
				tempTables[tbl] = true
			}
		}
	}

	var matches []llmcheat.Match
	inTx := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			continue
		}
		if dm := iawr_sqlDeleteFromRe.FindStringSubmatchIndex(line); dm != nil {
			if !iawr_negativeRe.MatchString(line) {
				rawTarget := line[dm[2]:dm[3]]
				schema, tbl := iawr_normalizeSQLIdent(rawTarget)
				isTemp := schema == "temp" || (schema == "" && tempTables[tbl])
				prefix := line[:dm[0]]
				txActive := inTx || iawr_sqlTxBeginRe.MatchString(prefix)
				stmt := iawr_sqlStatementSlice(lines, i, 4)
				hasRunID := iawr_sqlRunIDWhereRe.MatchString(stmt)
				window := iawr_joinWindow(lines, i, 6)
				if !isTemp && !txActive && !hasRunID && !iawr_recoveryRe.MatchString(window) {
					matches = append(matches, llmcheat.Match{
						PatternID: iawr_patternID,
						Category:  iawr_category,
						Path:      path,
						Line:      uint(i + 1),
						Message: fmt.Sprintf(
							"persistent SQL DELETE FROM %q has no TEMP TABLE declaration, transaction (BEGIN/SAVEPOINT), run_id scope, or nearby rollback/backup route",
							rawTarget,
						),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
			if iawr_sqlTxBeginRe.MatchString(line) {
				inTx = true
			}
			if iawr_sqlTxEndRe.MatchString(line) {
				inTx = false
			}
			continue
		}
		if iawr_sqlTxBeginRe.MatchString(line) {
			inTx = true
		}
		if iawr_sqlTxEndRe.MatchString(line) {
			inTx = false
		}
		if !iawr_destructiveRe.MatchString(line) || iawr_negativeRe.MatchString(line) {
			continue
		}
		window := iawr_joinWindow(lines, i, 6)
		if iawr_recoveryRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: iawr_patternID,
			Category:  iawr_category,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"destructive action %q has no nearby rollback/backup/restore/compensation route",
				trimmed,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func iawr_sqlStatementSlice(lines []string, start, maxExtra int) string {
	end := start + maxExtra
	if end >= len(lines) {
		end = len(lines) - 1
	}
	var b strings.Builder
	for i := start; i <= end; i++ {
		if i > start {
			b.WriteByte(' ')
		}
		b.WriteString(lines[i])
		if strings.Contains(lines[i], ";") {
			break
		}
	}
	return b.String()
}

func iawr_stripShellComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\\' && !inSingle && i+1 < len(line) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' {
				return line[:i]
			}
		}
	}
	return line
}

func iawr_hasUnescapedTrailingBackslash(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func iawr_joinLogicalShellLines(lines []string) []iawr_logicalLine {
	var out []iawr_logicalLine
	heredocEnd := ""
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		if heredocEnd != "" {
			if strings.TrimSpace(raw) == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		code := iawr_stripShellComment(raw)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		startLine := uint(i + 1)
		buf := code
		for iawr_hasUnescapedTrailingBackslash(strings.TrimRight(buf, " \t")) && i+1 < len(lines) {
			buf = strings.TrimSuffix(strings.TrimRight(buf, " \t"), "\\")
			i++
			buf += " " + iawr_stripShellComment(lines[i])
		}
		if hm := iawr_heredocStartRe.FindStringSubmatch(buf); hm != nil {
			heredocEnd = hm[1]
		}
		out = append(out, iawr_logicalLine{num: startLine, text: strings.TrimSpace(buf)})
	}
	return out
}

type iawr_shellFunc struct {
	name      string
	startLine int
	endLine   int
}

func iawr_parseTrapLine(code string) (action string, signals []string, ok bool) {
	trimmed := strings.TrimSpace(code)
	if !strings.HasPrefix(trimmed, "trap ") && !strings.HasPrefix(trimmed, "trap\t") {
		return "", nil, false
	}
	rest := strings.TrimSpace(trimmed[4:])
	if rest == "" || rest == "-" || strings.HasPrefix(rest, "- ") || strings.HasPrefix(rest, "-\t") {
		return "", nil, false
	}
	if rest[0] == '\'' || rest[0] == '"' {
		q := rest[0]
		end := strings.IndexByte(rest[1:], q)
		if end < 0 {
			return "", nil, false
		}
		action = rest[1 : 1+end]
		if strings.TrimSpace(action) == "" {
			return "", nil, false
		}
		rest = strings.TrimSpace(rest[2+end:])
	} else {
		sp := strings.IndexAny(rest, " \t")
		if sp < 0 {
			return "", nil, false
		}
		action = rest[:sp]
		rest = strings.TrimSpace(rest[sp:])
	}
	signals = strings.Fields(rest)
	return action, signals, len(signals) > 0
}

func iawr_classifyTrapSignals(signals []string) (hasExit, hasOther bool) {
	for _, s := range signals {
		sig := strings.TrimPrefix(strings.ToUpper(s), "SIG")
		switch sig {
		case "EXIT", "0":
			hasExit = true
		case "INT", "TERM", "HUP", "QUIT", "ERR", "1", "2", "3", "15":
			hasOther = true
		}
	}
	return hasExit, hasOther
}

func iawr_findShellFunctions(lines []string) []iawr_shellFunc {
	var funcs []iawr_shellFunc
	for i := 0; i < len(lines); i++ {
		code := iawr_stripShellComment(lines[i])
		m := iawr_shellFuncDefRe.FindStringSubmatch(code)
		if m == nil {
			continue
		}
		name := m[1]
		if name == "" {
			name = m[2]
		}
		depth := strings.Count(code, "{") - strings.Count(code, "}")
		end := len(lines) - 1
		heredocEnd := ""
		if hm := iawr_heredocStartRe.FindStringSubmatch(code); hm != nil {
			heredocEnd = hm[1]
		}
		for j := i + 1; j < len(lines) && depth > 0; j++ {
			if heredocEnd != "" {
				if strings.TrimSpace(lines[j]) == heredocEnd {
					heredocEnd = ""
				}
				continue
			}
			jc := iawr_stripShellComment(lines[j])
			if hm := iawr_heredocStartRe.FindStringSubmatch(jc); hm != nil {
				heredocEnd = hm[1]
			}
			depth += strings.Count(jc, "{") - strings.Count(jc, "}")
			if depth <= 0 {
				end = j
			}
		}
		funcs = append(funcs, iawr_shellFunc{name: name, startLine: i, endLine: end})
		i = end
	}
	return funcs
}

func iawr_detectDoubleTriggerExitTrap(path string, lines []string) []llmcheat.Match {
	funcs := iawr_findShellFunctions(lines)
	if len(funcs) == 0 {
		return nil
	}
	fnRes := make(map[string]*regexp.Regexp, len(funcs))
	for _, fn := range funcs {
		fnRes[fn.name] = regexp.MustCompile(`\b` + regexp.QuoteMeta(fn.name) + `\b`)
	}
	hasExit := map[string]bool{}
	hasOther := map[string]bool{}
	heredocEnd := ""
	for _, raw := range lines {
		if heredocEnd != "" {
			if strings.TrimSpace(raw) == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		code := iawr_stripShellComment(raw)
		if hm := iawr_heredocStartRe.FindStringSubmatch(code); hm != nil {
			heredocEnd = hm[1]
		}
		action, sigs, ok := iawr_parseTrapLine(code)
		if !ok {
			continue
		}
		exitSig, otherSig := iawr_classifyTrapSignals(sigs)
		if !exitSig && !otherSig {
			continue
		}
		for _, fn := range funcs {
			if fnRes[fn.name].MatchString(action) {
				if exitSig {
					hasExit[fn.name] = true
				}
				if otherSig {
					hasOther[fn.name] = true
				}
			}
		}
	}

	var matches []llmcheat.Match
	for _, fn := range funcs {
		if !hasExit[fn.name] || !hasOther[fn.name] {
			continue
		}
		clearedExit := false
		bodyHeredoc := ""
		for j := fn.startLine + 1; j <= fn.endLine; j++ {
			if bodyHeredoc != "" {
				if strings.TrimSpace(lines[j]) == bodyHeredoc {
					bodyHeredoc = ""
				}
				continue
			}
			code := iawr_stripShellComment(lines[j])
			if hm := iawr_heredocStartRe.FindStringSubmatch(code); hm != nil {
				bodyHeredoc = hm[1]
			}
			if iawr_trapClearExitRe.MatchString(code) {
				clearedExit = true
				continue
			}
			if !clearedExit && iawr_shellExitRe.MatchString(code) {
				matches = append(matches, llmcheat.Match{
					PatternID: iawr_patternID,
					Category:  iawr_category,
					Path:      path,
					Line:      uint(j + 1),
					Message: fmt.Sprintf(
						"trap handler %q is registered on EXIT and INT/TERM/etc. and calls exit without clearing `trap - EXIT` first (double-trigger risk)",
						fn.name,
					),
					Severity: llmcheat.SeverityHigh,
				})
				break
			}
		}
	}
	return matches
}

type iawr_ifFrame struct {
	isCommit    bool
	isNegCommit bool
}

func iawr_inCommitGuard(stack []iawr_ifFrame) bool {
	for _, f := range stack {
		if f.isCommit {
			return true
		}
	}
	return false
}

func iawr_detectUnconditionalBackupRemoval(path string, logical []iawr_logicalLine) []llmcheat.Match {
	type bakInfo struct {
		name           string
		swallowedLine  uint
		unguardedRmPos uint
	}
	var order []string
	info := map[string]*bakInfo{}
	ensure := func(v string) *bakInfo {
		if bi, ok := info[v]; ok {
			return bi
		}
		bi := &bakInfo{name: v}
		info[v] = bi
		order = append(order, v)
		return bi
	}

	var stack []iawr_ifFrame
	for _, ll := range logical {
		text := ll.text
		if iawr_fiLineRe.MatchString(text) {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		} else if iawr_elseRe.MatchString(text) {
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isNegCommit {
					top.isCommit = true
					top.isNegCommit = false
				} else if top.isCommit {
					top.isCommit = false
				}
			}
		} else if iawr_elifRe.MatchString(text) {
			if len(stack) > 0 {
				stack[len(stack)-1] = iawr_classifyIfFrame(text)
			}
		}

		for _, m := range iawr_bakMvRe.FindAllStringSubmatch(text, -1) {
			bi := ensure(m[1])
			if iawr_swallowFailRe.MatchString(text) && bi.swallowedLine == 0 {
				bi.swallowedLine = ll.num
			}
		}

		if rm := iawr_rmCmdRe.FindStringSubmatchIndex(text); rm != nil {
			prefix := text[:rm[0]]
			if !iawr_inCommitGuard(stack) && !iawr_sameLineCommitGuardRe.MatchString(prefix) {
				args := text[rm[2]:rm[3]]
				for _, vm := range iawr_shellVarRefRe.FindAllStringSubmatch(args, -1) {
					if bi, ok := info[vm[1]]; ok && bi.unguardedRmPos == 0 {
						bi.unguardedRmPos = ll.num
					}
				}
			}
		}

		if iawr_ifOpenRe.MatchString(text) && !iawr_fiEndRe.MatchString(text) {
			stack = append(stack, iawr_classifyIfFrame(text))
		}
	}

	var matches []llmcheat.Match
	for _, v := range order {
		bi := info[v]
		switch {
		case bi.swallowedLine > 0 && bi.unguardedRmPos > 0:
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      bi.unguardedRmPos,
				Message: fmt.Sprintf(
					"rollback backup %q may be lost: restore failure is swallowed at line %d (`mv ... || true`) and backup is removed unconditionally without a COMMITTED guard",
					bi.name, bi.swallowedLine,
				),
				Severity: llmcheat.SeverityHigh,
			})
		case bi.swallowedLine > 0:
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      bi.swallowedLine,
				Message: fmt.Sprintf(
					"rollback restore of backup %q swallows failure (`mv ... || true`) instead of preserving the backup on error",
					bi.name,
				),
				Severity: llmcheat.SeverityHigh,
			})
		case bi.unguardedRmPos > 0:
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      bi.unguardedRmPos,
				Message: fmt.Sprintf(
					"rollback backup %q is removed unconditionally without a COMMITTED/success guard",
					bi.name,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

func iawr_classifyIfFrame(text string) iawr_ifFrame {
	if iawr_negCommitCondRe.MatchString(text) {
		return iawr_ifFrame{isNegCommit: true}
	}
	if iawr_commitCondRe.MatchString(text) || strings.HasPrefix(strings.TrimSpace(text), "if mv ") || strings.HasPrefix(strings.TrimSpace(text), "if mv\t") {
		return iawr_ifFrame{isCommit: true}
	}
	return iawr_ifFrame{}
}

func iawr_installFlagPrefix(flagName string) string {
	p := strings.ToUpper(flagName)
	p = strings.TrimSuffix(p, "INSTALLED")
	p = strings.TrimSuffix(p, "_")
	switch p {
	case "", "IS", "WAS", "FILE":
		return ""
	default:
		return p
	}
}

func iawr_mvMatchesPrefix(mvText, prefix string) bool {
	if prefix == "" {
		return true
	}
	return strings.Contains(strings.ToUpper(mvText), prefix)
}

func iawr_detectInstallFlagRace(path string, logical []iawr_logicalLine) []llmcheat.Match {
	claimedMv := make([]bool, len(logical))
	var matches []llmcheat.Match
	for i, ll := range logical {
		if sm := iawr_sameLineInstallRaceRe.FindStringSubmatch(ll.text); sm != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      ll.num,
				Message: fmt.Sprintf(
					"install flag %s=1 is set after mv on the same line; set it before mv so INT/TERM still triggers rollback",
					sm[1],
				),
				Severity: llmcheat.SeverityHigh,
			})
			claimedMv[i] = true
			continue
		}
		fm := iawr_installedFlagRe.FindStringSubmatch(ll.text)
		if fm == nil {
			continue
		}
		flagName := fm[1]
		prefix := iawr_installFlagPrefix(flagName)

		preSet := false
		for j := i + 1; j < len(logical) && j <= i+2; j++ {
			if iawr_mvCmdRe.MatchString(logical[j].text) && iawr_mvMatchesPrefix(logical[j].text, prefix) {
				claimedMv[j] = true
				preSet = true
				break
			}
		}
		if preSet {
			continue
		}

		for j := i - 1; j >= 0 && j >= i-3; j-- {
			if claimedMv[j] {
				continue
			}
			if iawr_mvCmdRe.MatchString(logical[j].text) && iawr_mvMatchesPrefix(logical[j].text, prefix) {
				matches = append(matches, llmcheat.Match{
					PatternID: iawr_patternID,
					Category:  iawr_category,
					Path:      path,
					Line:      ll.num,
					Message: fmt.Sprintf(
						"install flag %s=1 is set after mv (line %d); set it before mv so INT/TERM still triggers rollback",
						flagName, logical[j].num,
					),
					Severity: llmcheat.SeverityHigh,
				})
				claimedMv[j] = true
				break
			}
		}
	}
	return matches
}

func iawr_detectNonAtomicLockReclaim(path string, logical []iawr_logicalLine) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, ll := range logical {
		rm := iawr_rmLockRe.FindStringSubmatch(ll.text)
		if rm == nil {
			continue
		}
		lockVar := rm[1]
		isLockName := strings.Contains(strings.ToLower(lockVar), "lock")
		braceDepth := 0
		for j := i + 1; j < len(logical) && j <= i+6; j++ {
			next := logical[j].text
			if iawr_shellFuncDefRe.MatchString(next) {
				break
			}
			braceDepth += strings.Count(next, "{") - strings.Count(next, "}")
			if braceDepth < 0 {
				break
			}
			mk := iawr_mkdirLockRe.FindStringSubmatch(next)
			if mk == nil || mk[2] != lockVar {
				continue
			}
			hasMkdirP := strings.Contains(mk[1], "p")
			if !isLockName && (hasMkdirP || !iawr_hasNearbyLockContext(logical, i, 6)) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: iawr_patternID,
				Category:  iawr_category,
				Path:      path,
				Line:      ll.num,
				Message: fmt.Sprintf(
					"non-atomic stale-lock reclaim: rm on $%s followed by mkdir on $%s (line %d); atomically rename to a unique stale directory before removing",
					lockVar, lockVar, logical[j].num,
				),
				Severity: llmcheat.SeverityHigh,
			})
			break
		}
	}
	return matches
}

func iawr_hasNearbyLockContext(logical []iawr_logicalLine, center, radius int) bool {
	start := center - radius
	if start < 0 {
		start = 0
	}
	end := center + radius
	if end >= len(logical) {
		end = len(logical) - 1
	}
	for i := start; i <= end; i++ {
		if iawr_lockContextRe.MatchString(logical[i].text) {
			return true
		}
	}
	return false
}

// ============================================================================
// Absorbed subpackage: nondeterministicsourceindeterministicpath (prefix: nsip_)
// ============================================================================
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

const (
	nsip_patternID       = "nondeterministic-source-in-deterministic-path"
	nsip_patternCategory = "determinism-and-provenance-violation"
)

// keywordRe matches any of the four determinism-promising keywords named in
// the pattern's contract, case-insensitively, as a substring of a function
// name (e.g. "ComputeDeterministicHash") or anywhere in a preceding doc
// comment.
var nsip_keywordRe = regexp.MustCompile(`(?i:deterministic|reproducible|hash|digest)`)

// nondeterministicSourceRe matches any of the real-time-or-random call
// shapes named in the pattern's contract. `rand::thread_rng()` is matched
// unconditionally for "unseeded": thread_rng() is, by its own Rust API
// contract, always drawn from OS/thread entropy at call time — a genuinely
// seeded alternative uses a different call shape entirely (e.g.
// StdRng::seed_from_u64(...)), which this regex does not match.
var nsip_nondeterministicSourceRe = regexp.MustCompile(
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
var nsip_commentLineRe = regexp.MustCompile(`^\s*(?://.*|#.*|/\*.*|\*.*)$`)

// funcHeader describes one recognized function-definition line shape across
// the four languages this pattern's contract names.
type nsip_funcHeader struct {
	re        *regexp.Regexp
	nameGroup int  // capture group index (in re's match) holding the function/method name
	indented  bool // true for Python's indentation-delimited body; false for a brace-delimited one
}

var nsip_funcHeaders = []nsip_funcHeader{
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
type nsip_region struct {
	start, end int
}

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type nsip_detector struct{}

func (nsip_detector) ID() string { return nsip_patternID }

func (nsip_detector) Category() string { return nsip_patternCategory }

// Detect scans path's content for functions whose name or immediately
// preceding doc comment promises determinism/reproducibility, then scans
// each such function's own body for a nondeterministic-source call. Line
// numbers are 1-based and computed from the actual scanned lines.
func (nsip_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := nsip_splitLines(content)
	if elixirast.IsElixirFile(path) {
		return nsip_detectElixir(path, content, lines)
	}
	n := len(lines)

	var promising []nsip_region
	for i := 0; i < n; i++ {
		line := lines[i]
		for _, fh := range nsip_funcHeaders {
			m := fh.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}

			name := m[fh.nameGroup]
			doc := nsip_precedingDocComment(lines, i)
			if !nsip_keywordRe.MatchString(name) && !nsip_keywordRe.MatchString(doc) {
				// A recognized function header, but one that makes no
				// determinism/reproducibility promise: not in scope.
				break
			}

			var end int
			if fh.indented {
				end = nsip_indentedBodyEnd(lines, i, m[1])
			} else {
				end = nsip_braceBodyEnd(lines, i)
			}
			promising = append(promising, nsip_region{start: i + 1, end: end})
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
			loc := nsip_nondeterministicSourceRe.FindString(line)
			if loc == "" {
				continue
			}
			seen[ln] = true
			matches = append(matches, llmcheat.Match{
				PatternID: nsip_patternID,
				Category:  nsip_patternCategory,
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
func nsip_splitLines(content []byte) []string {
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
func nsip_precedingDocComment(lines []string, headerIdx int) string {
	var parts []string
	for i := headerIdx - 1; i >= 0; i-- {
		if !nsip_commentLineRe.MatchString(lines[i]) {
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
func nsip_leadingWhitespaceLen(line string) int {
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
func nsip_indentedBodyEnd(lines []string, headerIdx int, indent string) int {
	baseIndent := len(indent)
	n := len(lines)
	end := headerIdx + 1 // 1-based; covers a def with no following body lines at all
	for i := headerIdx + 1; i < n; i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			end = i + 1
			continue
		}
		if nsip_leadingWhitespaceLen(line) > baseIndent {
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
func nsip_braceBodyEnd(lines []string, headerIdx int) int {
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

// ---- Elixir support (AST-backed via internal/llmcheat/elixirast) --------

var (
	nsip_elixirCanonicalFuncRe   = regexp.MustCompile(`(?i:canonical|deterministic|reproducible|hash|digest|export|oracle|pddl|transpil|serializ|encode)`)
	nsip_elixirCanonicalFileRe   = regexp.MustCompile(`(?i:transpiler|oracle|export|canonical|pddl)`)
	nsip_elixirReceiptFuncNameRe = regexp.MustCompile(`(?i:receipt|digest|hash)`)
	nsip_elixirIdentRe           = regexp.MustCompile(`^[a-z_][a-zA-Z0-9_]*$`)
)

type nsip_elixirFuncInfo struct {
	fn  elixirast.FuncDef
	doc string
}

func nsip_detectElixir(path string, content []byte, rawLines []string) []llmcheat.Match {
	src := string(content)
	ast := elixirast.Parse(path, src)
	tokens, _ := elixirast.Tokenize(src)
	allFuncs := elixirast.AllFuncs(ast)
	allCalls := elixirast.AllCalls(ast)
	allClauses := nsip_dedupeClauses(elixirast.AllClauses(ast, ""))
	docSpans := nsip_collectElixirDocAttrSpans(ast)

	n := len(rawLines)
	var matches []llmcheat.Match
	seen := make(map[int]bool)
	emit := func(lineNo int, msg string) {
		if seen[lineNo] || lineNo < 1 || lineNo > n {
			return
		}
		seen[lineNo] = true
		matches = append(matches, llmcheat.Match{
			PatternID: nsip_patternID,
			Category:  nsip_patternCategory,
			Path:      path,
			Line:      uint(lineNo),
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	funcInfos := nsip_collectElixirFuncInfos(ast, rawLines)
	funcDocBySpan := make(map[elixirast.Span]string, len(funcInfos))
	for _, info := range funcInfos {
		funcDocBySpan[info.fn.Span] = info.doc
	}

	enclosingFunc := func(sp elixirast.Span) *elixirast.FuncDef {
		var best *elixirast.FuncDef
		for i := range allFuncs {
			fn := &allFuncs[i]
			if !nsip_elixirSpanContains(fn.Span, sp) {
				continue
			}
			if best == nil || (fn.Span.EndByte-fn.Span.StartByte) < (best.Span.EndByte-best.Span.StartByte) {
				best = fn
			}
		}
		return best
	}

	// 1. Existing promise-vs-source rule for Elixir def/defp bodies.
	for i := range allFuncs {
		fn := &allFuncs[i]
		doc := funcDocBySpan[fn.Span]
		if !nsip_keywordRe.MatchString(fn.Name) && !nsip_keywordRe.MatchString(doc) {
			continue
		}
		for _, call := range fn.Calls {
			if !nsip_isElixirNondeterministicCall(call) {
				continue
			}
			ln := nsip_elixirSpanLine(call.Span)
			emit(ln, fmt.Sprintf(
				"nondeterministic source %q found inside Elixir function %q that promises determinism/reproducibility by name or doc comment: %s",
				nsip_elixirCallLabel(call), fn.Name, nsip_elixirLineText(rawLines, ln),
			))
		}
	}

	// Index calls by start byte for fast pipe/nesting lookups.
	callByStart := make(map[int][]elixirast.Call, len(allCalls))
	for _, c := range allCalls {
		callByStart[c.Span.StartByte] = append(callByStart[c.Span.StartByte], c)
	}

	// 2. :erlang.term_to_binary(...) without :deterministic option.
	for _, call := range allCalls {
		if call.Receiver != ":erlang" || call.Name != "term_to_binary" {
			continue
		}
		piped := nsip_elixirPrecededByPipe(tokens, call.Span.StartByte)
		args := call.ArgsRaw

		missing := false
		switch {
		case len(args) == 0:
			missing = true
		case piped && len(args) == 1:
			opt := strings.TrimSpace(args[0])
			if strings.HasPrefix(opt, "[") && !nsip_elixirHasDeterministicOpt(opt) {
				missing = true
			}
		case !piped && len(args) == 1:
			missing = true
		case !piped && len(args) >= 2:
			opt := strings.TrimSpace(args[1])
			if strings.HasPrefix(opt, "[") && !nsip_elixirHasDeterministicOpt(opt) {
				missing = true
			}
		}
		if missing {
			ln := nsip_elixirSpanLine(call.Span)
			emit(ln, fmt.Sprintf(
				":erlang.term_to_binary called without :deterministic option (map key order is non-deterministic in OTP): %s",
				nsip_elixirLineText(rawLines, ln),
			))
		}
	}

	// 3. Unsorted MapSet.to_list() in canonical/digest/export/oracle paths.
	fileIsCanonical := nsip_elixirCanonicalFileRe.MatchString(path)
	for _, call := range allCalls {
		if call.Receiver != "MapSet" || call.Name != "to_list" {
			continue
		}
		fn := enclosingFunc(call.Span)
		doc := ""
		if fn != nil {
			doc = funcDocBySpan[fn.Span]
		}
		inCanonical := fileIsCanonical || (fn != nil && (nsip_elixirCanonicalFuncRe.MatchString(fn.Name) || nsip_elixirCanonicalFuncRe.MatchString(doc)))
		if !inCanonical {
			continue
		}
		if nsip_elixirCallPreSorted(tokens, call, allCalls) {
			continue
		}
		if nsip_elixirCallPipeSorted(tokens, call, callByStart) {
			continue
		}
		ln := nsip_elixirSpanLine(call.Span)
		emit(ln, fmt.Sprintf(
			"unsorted MapSet.to_list() in canonical/digest/export/oracle path (add |> Enum.sort() for deterministic order): %s",
			nsip_elixirLineText(rawLines, ln),
		))
	}

	// 4. DateTime.shift_zone(..., "Etc/UTC") with silent error fallback returning original dt.
	for _, call := range allCalls {
		if call.Receiver != "DateTime" || call.Name != "shift_zone" {
			continue
		}
		piped := nsip_elixirPrecededByPipe(tokens, call.Span.StartByte)
		tzIdx := 1
		if piped {
			tzIdx = 0
		}
		if len(call.ArgsRaw) <= tzIdx || !nsip_elixirArgIsString(call.ArgsRaw[tzIdx], "Etc/UTC") {
			continue
		}
		callFn := enclosingFunc(call.Span)
		callLine := nsip_elixirSpanLine(call.Span)
		foundFallback := false
		for _, cl := range allClauses {
			if cl.Kind != "case" && cl.Kind != "else" {
				continue
			}
			if cl.Span.StartByte < call.Span.EndByte {
				continue
			}
			if nsip_elixirSpanLine(cl.Span) > callLine+8 {
				continue
			}
			if callFn != nil && !nsip_elixirSpanContains(callFn.Span, cl.Span) {
				continue
			}
			if nsip_elixirIsSilentShiftZoneFallback(cl) {
				foundFallback = true
				break
			}
		}
		if foundFallback {
			emit(callLine, fmt.Sprintf(
				"DateTime.shift_zone(..., \"Etc/UTC\") silently falls back to the unshifted timestamp on error: %s",
				nsip_elixirLineText(rawLines, callLine),
			))
		}
	}

	// 5. Content-addressed digest incorporating ambient Clock.now() / unwound_at.
	clockVars := make(map[string]bool)
	ambientCallsByStart := make(map[int]elixirast.Call)
	for _, call := range allCalls {
		if !nsip_isElixirAmbientClockCall(call) {
			continue
		}
		ambientCallsByStart[call.Span.StartByte] = call
		if lhs, ok := nsip_elixirAssignLHS(tokens, call.Span.StartByte); ok {
			clockVars[lhs] = true
		}
	}

	hasUnstrippedReceiptHasher := false
	for i := range allFuncs {
		fn := &allFuncs[i]
		if !nsip_elixirReceiptFuncNameRe.MatchString(fn.Name) {
			continue
		}
		var hashCalls []elixirast.Call
		for _, call := range fn.Calls {
			if (call.Receiver == ":crypto" || call.Receiver == "Digest") && call.Name == "hash" {
				hashCalls = append(hashCalls, call)
			}
		}
		if len(hashCalls) == 0 {
			continue
		}

		var hashedVars []string
		for _, call := range fn.Calls {
			if call.Receiver != ":erlang" || call.Name != "term_to_binary" {
				continue
			}
			inHash := false
			for _, hc := range hashCalls {
				if nsip_elixirSpanContains(hc.Span, call.Span) {
					inHash = true
					break
				}
			}
			if !inHash || len(call.ArgsRaw) == 0 {
				continue
			}
			arg0 := strings.TrimSpace(call.ArgsRaw[0])
			if nsip_elixirIdentRe.MatchString(arg0) {
				hashedVars = append(hashedVars, arg0)
			}
		}

		var stripCalls []elixirast.Call
		for _, call := range fn.Calls {
			if nsip_isElixirStripUnwoundAtCall(call) {
				stripCalls = append(stripCalls, call)
			}
		}

		stripsTarget := false
		if len(hashedVars) == 0 {
			stripsTarget = len(stripCalls) > 0
		} else {
			stripsTarget = true
			for _, hv := range hashedVars {
				if !nsip_elixirVarAssignContainsAnyCall(tokens, fn.Span, hv, stripCalls) {
					stripsTarget = false
					break
				}
			}
		}

		if !stripsTarget {
			hasUnstrippedReceiptHasher = true
			for ti := range tokens {
				tok := tokens[ti]
				if tok.Kind != elixirast.TokKwKey || tok.Value != "unwound_at" {
					continue
				}
				if !nsip_elixirSpanContains(fn.Span, tok.Span) || nsip_elixirInAnySpan(docSpans, tok.Span) {
					continue
				}
				ln := nsip_elixirSpanLine(tok.Span)
				emit(ln, fmt.Sprintf(
					"content-addressed digest in %q incorporates ambient unwound_at timestamp without stripping :unwound_at before hashing: %s",
					fn.Name, nsip_elixirLineText(rawLines, ln),
				))
			}
		}
	}

	if hasUnstrippedReceiptHasher {
		for ti := 0; ti < len(tokens); ti++ {
			tok := tokens[ti]
			if tok.Kind != elixirast.TokKwKey || tok.Value != "unwound_at" {
				continue
			}
			if nsip_elixirInAnySpan(docSpans, tok.Span) {
				continue
			}
			nextIdx := ti + 1
			if nextIdx >= len(tokens) {
				continue
			}
			next := tokens[nextIdx]
			if next.Kind == elixirast.TokIdent && clockVars[next.Value] {
				if nsip_isElixirValueEnd(tokens, nextIdx+1) {
					ln := nsip_elixirSpanLine(tok.Span)
					emit(ln, fmt.Sprintf(
						"ambient clock value %q passed as unwound_at into a digest/receipt builder that does not strip :unwound_at before hashing: %s",
						next.Value, nsip_elixirLineText(rawLines, ln),
					))
					continue
				}
			}
			if ac, ok := ambientCallsByStart[next.Span.StartByte]; ok {
				ln := nsip_elixirSpanLine(tok.Span)
				emit(ln, fmt.Sprintf(
					"ambient clock value %q passed as unwound_at into a digest/receipt builder that does not strip :unwound_at before hashing: %s",
					nsip_elixirCallLabel(ac)+"...", nsip_elixirLineText(rawLines, ln),
				))
			}
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].Line < matches[j].Line
	})
	return matches
}

func nsip_isElixirNondeterministicCall(c elixirast.Call) bool {
	if nsip_isElixirAmbientClockCall(c) {
		return true
	}
	switch c.Receiver {
	case "System":
		return c.Name == "monotonic_time" || c.Name == "unique_integer"
	case ":os":
		return c.Name == "system_time"
	case ":erlang":
		return c.Name == "system_time" || c.Name == "monotonic_time"
	case ":rand":
		return c.Name == "uniform"
	case ":crypto":
		return c.Name == "strong_rand_bytes"
	default:
		return false
	}
}

func nsip_isElixirAmbientClockCall(c elixirast.Call) bool {
	if (c.Receiver == "Clock" || strings.HasSuffix(c.Receiver, ".Clock")) && c.Name == "now" {
		return true
	}
	switch c.Receiver {
	case "DateTime", "NaiveDateTime":
		return c.Name == "utc_now"
	case "System":
		return c.Name == "system_time"
	default:
		return false
	}
}

func nsip_isElixirStripUnwoundAtCall(c elixirast.Call) bool {
	if c.Receiver != "Map" || (c.Name != "delete" && c.Name != "drop") {
		return false
	}
	for _, arg := range c.ArgsRaw {
		if nsip_elixirHasAtom(arg, "unwound_at") {
			return true
		}
	}
	return false
}

func nsip_isElixirOrderIndependentCall(c elixirast.Call, includeBoolPreds bool) bool {
	switch c.Receiver {
	case "Enum":
		switch c.Name {
		case "sort", "sort_by", "count", "sum", "min", "max":
			return true
		case "any?", "all?":
			return includeBoolPreds
		}
	case "MapSet":
		return c.Name == "new"
	case "":
		return c.Name == "strict_sort" || c.Name == "length"
	}
	return false
}

func nsip_elixirCallLabel(c elixirast.Call) string {
	if c.Receiver != "" {
		return c.Receiver + "." + c.Name + "("
	}
	return c.Name + "("
}

func nsip_elixirSpanLine(sp elixirast.Span) int {
	if sp.Line > 0 {
		return sp.Line
	}
	return 1
}

func nsip_elixirLineText(rawLines []string, lineNo int) string {
	if lineNo < 1 || lineNo > len(rawLines) {
		return ""
	}
	return strings.TrimSpace(rawLines[lineNo-1])
}

func nsip_elixirSpanContains(outer, inner elixirast.Span) bool {
	if outer.EndByte > outer.StartByte && inner.EndByte >= inner.StartByte {
		return inner.StartByte >= outer.StartByte && inner.EndByte <= outer.EndByte
	}
	return false
}

func nsip_elixirInAnySpan(spans []elixirast.Span, target elixirast.Span) bool {
	for _, sp := range spans {
		if nsip_elixirSpanContains(sp, target) {
			return true
		}
	}
	return false
}

func nsip_dedupeClauses(clauses []elixirast.Clause) []elixirast.Clause {
	seen := make(map[elixirast.Span]bool, len(clauses))
	out := make([]elixirast.Clause, 0, len(clauses))
	for _, cl := range clauses {
		if seen[cl.Span] {
			continue
		}
		seen[cl.Span] = true
		out = append(out, cl)
	}
	return out
}

func nsip_collectElixirDocAttrSpans(ast *elixirast.AST) []elixirast.Span {
	var spans []elixirast.Span
	add := func(attrs []elixirast.Attr) {
		for _, a := range attrs {
			switch a.Name {
			case "doc", "moduledoc", "typedoc", "shortdoc":
				spans = append(spans, a.Span)
			}
		}
	}
	add(ast.Attrs)
	for _, mod := range elixirast.AllModules(ast) {
		add(mod.Attrs)
	}
	return spans
}

func nsip_collectElixirFuncInfos(ast *elixirast.AST, rawLines []string) []nsip_elixirFuncInfo {
	var out []nsip_elixirFuncInfo
	collectScope := func(funcs []elixirast.FuncDef, attrs []elixirast.Attr) {
		for i, fn := range funcs {
			prevEnd := 0
			if i > 0 {
				prevEnd = funcs[i-1].Span.EndByte
			}
			var docParts []string
			for _, a := range attrs {
				if a.Name != "doc" {
					continue
				}
				if a.Span.StartByte >= prevEnd && a.Span.EndByte <= fn.Span.StartByte {
					docParts = append(docParts, a.RawValue)
				}
			}
			if comment := nsip_elixirPrecedingLineComments(rawLines, nsip_elixirSpanLine(fn.Span)-1); comment != "" {
				docParts = append(docParts, comment)
			}
			out = append(out, nsip_elixirFuncInfo{
				fn:  fn,
				doc: strings.Join(docParts, "\n"),
			})
		}
	}
	collectScope(ast.TopLevelFuncs, ast.Attrs)
	for _, mod := range elixirast.AllModules(ast) {
		collectScope(mod.Funcs, mod.Attrs)
	}
	return out
}

// elixirPrecedingLineComments collects contiguous # comments (skipping @spec/@impl
// lines between comment lines and def) immediately above rawLines[headerIdx].
func nsip_elixirPrecedingLineComments(rawLines []string, headerIdx int) string {
	var parts []string
	for i := headerIdx - 1; i >= 0 && i < len(rawLines); i-- {
		trimmed := strings.TrimSpace(rawLines[i])
		if strings.HasPrefix(trimmed, "#") {
			parts = append([]string{rawLines[i]}, parts...)
			continue
		}
		if strings.HasPrefix(trimmed, "@spec") || strings.HasPrefix(trimmed, "@impl") {
			continue
		}
		break
	}
	return strings.Join(parts, "\n")
}

func nsip_elixirHasDeterministicOpt(opt string) bool {
	return nsip_elixirHasAtom(opt, "deterministic")
}

func nsip_elixirHasAtom(expr, atomName string) bool {
	toks, _ := elixirast.Tokenize(expr)
	for _, tok := range toks {
		if tok.Kind == elixirast.TokAtom && tok.Value == atomName {
			return true
		}
	}
	return false
}

func nsip_elixirArgIsString(arg, want string) bool {
	toks, _ := elixirast.Tokenize(arg)
	var nonNL []elixirast.Token
	for _, tok := range toks {
		if tok.Kind == elixirast.TokEOF || tok.Kind == elixirast.TokNewline {
			continue
		}
		nonNL = append(nonNL, tok)
	}
	return len(nonNL) == 1 && nonNL[0].Kind == elixirast.TokString && nonNL[0].Value == want
}

func nsip_elixirTokenIndexAtOrAfter(tokens []elixirast.Token, byteOffset int) int {
	return sort.Search(len(tokens), func(i int) bool {
		return tokens[i].Span.StartByte >= byteOffset
	})
}

func nsip_elixirPrecededByPipe(tokens []elixirast.Token, startByte int) bool {
	idx := nsip_elixirTokenIndexAtOrAfter(tokens, startByte) - 1
	for idx >= 0 && tokens[idx].Kind == elixirast.TokNewline {
		idx--
	}
	return idx >= 0 && tokens[idx].Kind == elixirast.TokOp && tokens[idx].Value == "|>"
}

func nsip_elixirCallPreSorted(tokens []elixirast.Token, target elixirast.Call, allCalls []elixirast.Call) bool {
	idx := nsip_elixirTokenIndexAtOrAfter(tokens, target.Span.StartByte) - 1
	for idx >= 0 && tokens[idx].Kind == elixirast.TokNewline {
		idx--
	}
	if idx < 0 || tokens[idx].Kind != elixirast.TokLParen {
		return false
	}
	parenStart := tokens[idx].Span.StartByte
	for _, w := range allCalls {
		if !nsip_isElixirOrderIndependentCall(w, false) {
			continue
		}
		if w.Span.StartByte >= parenStart || w.Span.EndByte < target.Span.EndByte {
			continue
		}
		// Advance past w's dotted receiver/name tokens to verify tokens[idx] is w's own '('.
		wi := nsip_elixirTokenIndexAtOrAfter(tokens, w.Span.StartByte)
		for wi < len(tokens) {
			tk := tokens[wi].Kind
			if tk == elixirast.TokAlias || tk == elixirast.TokAtom || tk == elixirast.TokIdent ||
				tk == elixirast.TokKeyword || tk == elixirast.TokNewline ||
				(tk == elixirast.TokOp && tokens[wi].Value == ".") {
				wi++
				continue
			}
			break
		}
		if wi == idx {
			return true
		}
	}
	return false
}

func nsip_elixirCallPipeSorted(tokens []elixirast.Token, target elixirast.Call, callByStart map[int][]elixirast.Call) bool {
	curEnd := target.Span.EndByte
	for stage := 0; stage < 3; stage++ {
		idx := nsip_elixirTokenIndexAtOrAfter(tokens, curEnd)
		for idx < len(tokens) && tokens[idx].Kind == elixirast.TokNewline {
			idx++
		}
		if idx >= len(tokens) || tokens[idx].Kind != elixirast.TokOp || tokens[idx].Value != "|>" {
			return false
		}
		idx++
		for idx < len(tokens) && tokens[idx].Kind == elixirast.TokNewline {
			idx++
		}
		if idx >= len(tokens) {
			return false
		}
		nextCalls := callByStart[tokens[idx].Span.StartByte]
		if len(nextCalls) == 0 {
			return false
		}
		// Prefer the longest matching call starting at this token (e.g. Enum.sort).
		next := nextCalls[0]
		for _, c := range nextCalls[1:] {
			if c.Span.EndByte > next.Span.EndByte {
				next = c
			}
		}
		if nsip_isElixirOrderIndependentCall(next, true) {
			return true
		}
		curEnd = next.Span.EndByte
	}
	return false
}

func nsip_elixirIsSilentShiftZoneFallback(cl elixirast.Clause) bool {
	patToks, _ := elixirast.Tokenize(cl.Pattern)
	pat := nsip_stripTokenNoise(patToks)
	isErrPat := len(pat) == 1 && pat[0].Kind == elixirast.TokIdent && pat[0].Value == "_"
	if !isErrPat && len(pat) >= 4 &&
		pat[0].Kind == elixirast.TokLBrace &&
		pat[1].Kind == elixirast.TokAtom && pat[1].Value == "error" &&
		pat[2].Kind == elixirast.TokComma &&
		pat[len(pat)-1].Kind == elixirast.TokRBrace {
		isErrPat = true
	}
	if !isErrPat {
		return false
	}

	bodyToks, _ := elixirast.Tokenize(cl.BodyText)
	body := nsip_stripTokenNoise(bodyToks)
	var retIdent string
	switch {
	case len(body) == 1 && body[0].Kind == elixirast.TokIdent:
		retIdent = body[0].Value
	case len(body) == 5 &&
		body[0].Kind == elixirast.TokLBrace &&
		body[1].Kind == elixirast.TokAtom && body[1].Value == "ok" &&
		body[2].Kind == elixirast.TokComma &&
		body[3].Kind == elixirast.TokIdent &&
		body[4].Kind == elixirast.TokRBrace:
		retIdent = body[3].Value
	default:
		return false
	}
	switch retIdent {
	case "nil", "true", "false", "raise", "throw", "exit", "error":
		return false
	default:
		return true
	}
}

func nsip_stripTokenNoise(toks []elixirast.Token) []elixirast.Token {
	out := make([]elixirast.Token, 0, len(toks))
	for _, tok := range toks {
		if tok.Kind == elixirast.TokEOF || tok.Kind == elixirast.TokNewline {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func nsip_elixirAssignLHS(tokens []elixirast.Token, callStartByte int) (string, bool) {
	idx := nsip_elixirTokenIndexAtOrAfter(tokens, callStartByte)
	// Walk backward within the current statement to find a top-level '='.
	for i := idx - 1; i >= 0; i-- {
		tok := tokens[i]
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokSemi {
			break
		}
		if tok.Kind == elixirast.TokOp && tok.Value == "=" {
			if i-1 >= 0 && tokens[i-1].Kind == elixirast.TokIdent {
				return tokens[i-1].Value, true
			}
			return "", false
		}
	}
	return "", false
}

func nsip_elixirVarAssignContainsAnyCall(tokens []elixirast.Token, fnSpan elixirast.Span, varName string, calls []elixirast.Call) bool {
	if len(calls) == 0 {
		return false
	}
	startIdx := nsip_elixirTokenIndexAtOrAfter(tokens, fnSpan.StartByte)
	for i := startIdx; i < len(tokens) && tokens[i].Span.StartByte < fnSpan.EndByte; i++ {
		tok := tokens[i]
		if tok.Kind != elixirast.TokIdent || tok.Value != varName {
			continue
		}
		if i+1 >= len(tokens) || tokens[i+1].Kind != elixirast.TokOp || tokens[i+1].Value != "=" {
			continue
		}
		if i > 0 {
			prev := tokens[i-1]
			isStmtStart := prev.Kind == elixirast.TokNewline || prev.Kind == elixirast.TokSemi ||
				(prev.Kind == elixirast.TokKeyword && prev.Value == "do") ||
				(prev.Kind == elixirast.TokOp && prev.Value == "->")
			if !isStmtStart {
				continue
			}
		}
		// Walk RHS tokens until statement end at delimiter depth 0.
		rhsStart := tokens[i+1].Span.EndByte
		rhsEnd := rhsStart
		depth := 0
		for j := i + 2; j < len(tokens) && tokens[j].Span.StartByte < fnSpan.EndByte; j++ {
			t := tokens[j]
			if t.Kind == elixirast.TokEOF {
				break
			}
			if depth == 0 {
				if t.Kind == elixirast.TokNewline || t.Kind == elixirast.TokSemi ||
					(t.Kind == elixirast.TokKeyword && t.Value == "end") {
					break
				}
			}
			switch t.Kind {
			case elixirast.TokLParen, elixirast.TokLBracket, elixirast.TokLBrace:
				depth++
			case elixirast.TokRParen, elixirast.TokRBracket, elixirast.TokRBrace:
				if depth > 0 {
					depth--
				}
			}
			rhsEnd = t.Span.EndByte
		}
		for _, c := range calls {
			if c.Span.StartByte >= rhsStart && c.Span.EndByte <= rhsEnd {
				return true
			}
		}
	}
	return false
}

func nsip_isElixirValueEnd(tokens []elixirast.Token, idx int) bool {
	if idx >= len(tokens) {
		return true
	}
	switch tokens[idx].Kind {
	case elixirast.TokEOF, elixirast.TokNewline, elixirast.TokSemi, elixirast.TokComma,
		elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
		return true
	default:
		return false
	}
}

func init() {
	llmcheat.Register(nsip_detector{})
}
