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

// Claim, receipt, standing-vocabulary, and benchmark-integrity pattern detectors.

package patterns

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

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
