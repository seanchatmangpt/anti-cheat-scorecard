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

// Package unverifiedbenchmarknumbers implements the "unverified-benchmark-numbers"
// llmcheat.Pattern: it flags a specific-looking performance number (a
// duration like "96ms"/"3.2s"/"p95 203ms", or a speedup like "10x faster")
// that appears in a comment, doc string, or markdown line with no adjacent
// reference — within 3 lines either side — to a benchmark script, receipt
// file, or raw command output that would let a reader actually check the
// number.
package unverifiedbenchmarknumbers

import (
	"bufio"
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "unverified-benchmark-numbers"
	category  = "fabricated-claims"
)

// durationRe finds a number immediately followed (optionally separated by a
// single space) by a duration unit: ms/ns/µs/us/sec(s)/second(s)/min(s)/
// minute(s), or a bare "s". Capture group 1 is the numeric literal, group 2
// the unit token actually matched.
var durationRe = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s?(ms|ns|µs|us|secs?|seconds?|mins?|minutes?|s)\b`)

// multiplierRe finds a bare "<number>x" token, e.g. "10x", "2.5x".
var multiplierRe = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?x\b`)

// speedupWordRe matches the comparison vocabulary that turns a bare "<n>x"
// token into a speedup/slowdown *claim* rather than an incidental use of the
// letter x (grid dimensions, resolutions, etc.).
var speedupWordRe = regexp.MustCompile(`(?i)\b(faster|slower|quicker|speedup|speed[- ]?up|improvement|more efficient|less efficient|better performance)\b`)

// referenceRe matches the vocabulary that indicates a nearby line actually
// points at something checkable: a benchmark script, a receipt/results
// file, or raw command output.
var referenceRe = regexp.MustCompile(`(?i)(benchmark|receipts?/|scripts?/|\.sh\b|\.json\b|\.log\b|\.csv\b|\.txt\b|raw output|command output|\$\s|profil(?:e|ed|ing)|measured|reproduc)`)

// commentPrefixRe recognizes a same-line comment marker across the common
// languages this repo and its ecosystem actually contain source in (Go, C,
// Rust, JS/TS, Python, shell, SQL, Lisp, HTML/markdown comments).
var commentPrefixRe = regexp.MustCompile(`^\s*(//|#|/\*|\*|--|;;|<!--)`)

// docExt is the set of file extensions whose entire content is prose/docs,
// so every line (not just comment-prefixed ones) is in scope.
var docExt = map[string]bool{
	".md":       true,
	".markdown": true,
	".rst":      true,
	".txt":      true,
	".adoc":     true,
}

// yearRe recognizes a bare 4-digit year (1900-2099) so "...common in the
// 1990s" doesn't get misread as a "1990 seconds" duration claim by the bare
// "s" alternative in durationRe.
var yearRe = regexp.MustCompile(`^(19|20)\d{2}$`)

var (
	measuredOnRe            = regexp.MustCompile(`(?i)\bmeasured on\b`)
	sha512HexRe             = regexp.MustCompile(`\b[0-9a-fA-F]{128}\b`)
	rustcPinRe              = regexp.MustCompile(`(?i)\brustc\s+\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?\b`)
	intNsUsRe               = regexp.MustCompile(`(?i)(?:^|[^.\d])(\d+)\s?(?:ns|µs|us)\b|\b\w+_(?:ns|us)\s*=\s*\d+\b`)
	coldOrAirgappedClaimRe  = regexp.MustCompile(`(?i)\b(cold[- ]?(?:disk|cache|read)|air[- ]?gapped(?:\s+replay)?)\b`)
	directIORe              = regexp.MustCompile(`\b(F_NOCACHE|O_DIRECT)\b`)
	honestCacheDisclaimerRe = regexp.MustCompile(`(?i)(?:no|without)\s+(?:F_NOCACHE|O_DIRECT)|\bwarm[- ]?cache\b|\bremains?\s+unmeasured\b`)
	retractedValueRe        = regexp.MustCompile(`(?i)\b(?:333\s?ns(?:/op)?|351\s?(?:µs|us)|583\s?ns)\b`)
	retractedQualifierRe    = regexp.MustCompile(`(?i)(\[RETRACTED\]|\bmust not\b|\bretracted\b)`)
)

// staleHeadingClaimRe recognizes a markdown heading that claims timings are
// from "this tree" or "this run" (or bare "measured results").
var (
	mdHeadingRe          = regexp.MustCompile(`^\s*#{1,6}\s+(.+)$`)
	thisRunClaimRe       = regexp.MustCompile(`(?i)\b(?:this\s+tree|this\s+run|current\s+run|current\s+tree)\b`)
	measuredHeadingRe    = regexp.MustCompile(`(?i)\bmeasured\s+results\b`)
	historicalDisclaimRe = regexp.MustCompile(`(?i)\b(?:historical|not\s+re-?run|not\s+re-?measured|were\s+not\s+re-?run|stale|archived|older\s+run|snapshot)\b`)
	artifactEvidenceRe   = regexp.MustCompile(`(?i)(?:receipts?/|scripts?/|\.sh\b|\.json\b|\.log\b|\.csv\b|cargo\s+bench|go\s+test\s+-bench|\$\s|commit\s+[0-9a-f]{7,40}|sha[:=]\s*[0-9a-f]{7,40}|[0-9a-f]{7,40}\s*\()`)
)

type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return category }

// Detect scans content line by line. A line is in scope if the whole file
// is doc-shaped (markdown/rst/txt/adoc) or the line itself starts with a
// recognized comment marker. An in-scope line that contains a specific
// duration or speedup number, with no reference token anywhere in the
// 7-line window centered on it (3 lines each side), produces one Match.
func (d detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := splitLines(content)
	wholeFileIsDoc := docExt[strings.ToLower(filepath.Ext(path))]

	var matches []llmcheat.Match
	for i, line := range lines {
		if !wholeFileIsDoc && !commentPrefixRe.MatchString(line) {
			continue
		}
		if wholeFileIsDoc {
			if m := checkMeasuredBlock(lines, i, path); m != nil {
				matches = append(matches, *m)
				continue
			}
			if m := checkColdCacheClaim(lines, i, path); m != nil {
				matches = append(matches, *m)
				continue
			}
			if m, handled := checkRetractedCitation(lines, i, path); handled {
				if m != nil {
					matches = append(matches, *m)
				}
				continue
			}
		}
		token, ok := findPerfClaim(line)
		if !ok {
			continue
		}
		if hasNearbyReference(lines, i) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec // i is a bounded line index, never negative
			Message: "unverified performance claim \"" + token + "\" with no benchmark script, receipt " +
				"file, or raw command output referenced within 3 lines",
			Severity: llmcheat.SeverityMedium,
		})
	}
	if wholeFileIsDoc {
		matches = append(matches, detectStaleOrUnverifiedBenchHeadings(path, lines)...)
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
func detectStaleOrUnverifiedBenchHeadings(path string, lines []string) []llmcheat.Match {
	fileHasHistoricalDisclaimer := false
	for _, line := range lines {
		if mdHeadingRe.MatchString(line) {
			continue
		}
		if historicalDisclaimRe.MatchString(line) {
			fileHasHistoricalDisclaimer = true
			break
		}
	}

	var matches []llmcheat.Match
	for i, line := range lines {
		hm := mdHeadingRe.FindStringSubmatch(line)
		if hm == nil {
			continue
		}
		heading := hm[1]
		claimsThisRun := thisRunClaimRe.MatchString(heading)
		claimsMeasured := measuredHeadingRe.MatchString(heading)
		if !claimsThisRun && !claimsMeasured {
			continue
		}
		// Explicitly labeled historical heading is honest, not a lie.
		if historicalDisclaimRe.MatchString(heading) {
			continue
		}
		// Contradiction: document preamble warns figures are historical/not re-run
		// while this heading claims "this tree" / "this run" / "measured results".
		if fileHasHistoricalDisclaimer && (claimsThisRun || claimsMeasured) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
		if claimsThisRun && sectionHasDuration(lines, i) && !sectionHasArtifactEvidence(lines, i) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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

func sectionHasDuration(lines []string, headingIdx int) bool {
	end := headingIdx + 20
	if end > len(lines) {
		end = len(lines)
	}
	for j := headingIdx + 1; j < end; j++ {
		if mdHeadingRe.MatchString(lines[j]) {
			break
		}
		if _, ok := findPerfClaim(lines[j]); ok {
			return true
		}
	}
	return false
}

func sectionHasArtifactEvidence(lines []string, headingIdx int) bool {
	start := headingIdx - 3
	if start < 0 {
		start = 0
	}
	end := headingIdx + 20
	if end > len(lines) {
		end = len(lines)
	}
	for j := start; j < end; j++ {
		if j > headingIdx && mdHeadingRe.MatchString(lines[j]) {
			break
		}
		if artifactEvidenceRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

// findPerfClaim reports whether line contains a specific-looking
// performance number, and if so returns the matched token for the Match
// message.
func findPerfClaim(line string) (token string, ok bool) {
	if m := durationRe.FindStringSubmatch(line); m != nil {
		unit := m[2]
		isDecade := strings.EqualFold(unit, "s") && yearRe.MatchString(m[1])
		// "1990s" / "2020s" reads as a decade, not a duration, when the
		// unit is the bare "s" alternative and the number is a 4-digit
		// year. Every other unit (ms, sec, minute, ...) cannot also read
		// as a plural-year suffix, so only the bare "s" case needs this
		// guard.
		if !isDecade {
			return m[0], true
		}
	}
	if multiplierRe.MatchString(line) && speedupWordRe.MatchString(line) {
		return multiplierRe.FindString(line) + " " + speedupWordRe.FindString(line), true
	}
	return "", false
}

// hasNearbyReference reports whether any line in the window
// [idx-3, idx+3] (clamped to the slice bounds) contains a reference to a
// benchmark script, receipt/results file, or raw command output.
func hasNearbyReference(lines []string, idx int) bool {
	start := idx - 3
	if start < 0 {
		start = 0
	}
	end := idx + 3
	if end > len(lines)-1 {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if referenceRe.MatchString(lines[j]) {
			return true
		}
	}
	return false
}

// splitLines splits content into lines without the trailing newline,
// tolerating both LF and CRLF line endings (bufio.Scanner's default
// ScanLines splitter strips a trailing \r), including a final line that has
// no trailing newline at all.
func splitLines(content []byte) []string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

func init() {
	llmcheat.Register(detector{})
}

func windowText(lines []string, start, end int) string {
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

func checkMeasuredBlock(lines []string, i int, path string) *llmcheat.Match {
	if !measuredOnRe.MatchString(lines[i]) {
		return nil
	}
	block := windowText(lines, i, i+8)
	var missing []string
	if !sha512HexRe.MatchString(block) {
		missing = append(missing, "full 128-hex SHA-512")
	}
	if !rustcPinRe.MatchString(block) {
		missing = append(missing, "rustc toolchain pin")
	}
	if !intNsUsRe.MatchString(block) {
		missing = append(missing, "integer ns/us timing")
	}
	if len(missing) == 0 {
		return nil
	}
	return &llmcheat.Match{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      uint(i + 1), //nolint:gosec
		Message:   "benchmark protocol claim \"Measured on ...\" missing: " + strings.Join(missing, ", "),
		Severity:  llmcheat.SeverityHigh,
	}
}

func checkColdCacheClaim(lines []string, i int, path string) *llmcheat.Match {
	if !coldOrAirgappedClaimRe.MatchString(lines[i]) {
		return nil
	}
	if honestCacheDisclaimerRe.MatchString(lines[i]) {
		return nil
	}
	win := windowText(lines, i-2, i+2)
	if !directIORe.MatchString(win) && !honestCacheDisclaimerRe.MatchString(win) {
		return &llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(i + 1), //nolint:gosec
			Message:   "cold-disk / air-gapped replay claim without F_NOCACHE or O_DIRECT (or explicit warm-cache disclaimer)",
			Severity:  llmcheat.SeverityMedium,
		}
	}
	return nil
}

func checkRetractedCitation(lines []string, i int, path string) (*llmcheat.Match, bool) {
	if !retractedValueRe.MatchString(lines[i]) {
		return nil, false
	}
	if retractedQualifierRe.MatchString(lines[i]) {
		return nil, true
	}
	return &llmcheat.Match{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      uint(i + 1), //nolint:gosec
		Message:   "retracted microbenchmark figure cited without [RETRACTED] or \"must not\" qualifier",
		Severity:  llmcheat.SeverityHigh,
	}, true
}
