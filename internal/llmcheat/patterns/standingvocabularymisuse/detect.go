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
package standingvocabularymisuse

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// patternID is this pattern's stable, registry-unique identifier.
const patternID = "standing-vocabulary-misuse"

// category is one of the seven Anti-Cheat categories llmcheat.Match.Category
// documents; an informal status word standing in for an audited enum value
// is a fabricated-claims smell (an unverified status slipping past the
// file's own declared closed vocabulary), not a hollow-implementation or
// determinism issue.
const category = "fabricated-claims"

// evidenceTokenRe matches the ALL-CAPS, enum-like status tokens whose mere
// presence in a file is evidence that the file has adopted a closed status
// vocabulary. Matching is case-sensitive by construction (no (?i) flag) so a
// lowercase or mixed-case occurrence of the same word never counts as
// evidence — only the literal, all-caps enum spelling does.
var evidenceTokenRe = regexp.MustCompile(
	`\b(?:ALIVE|BLOCKED|UNKNOWN|PARTIAL_ALIVE|READY|DRAFT|BUILD_BROKEN|UNSUPPORTED|REFUSED)\b`,
)

// nonCanonicalStandingRe matches invented/variant standing tokens that fall
// outside the closed canonical vocabulary (ALIVE, PARTIAL_ALIVE, UNKNOWN,
// BLOCKED, BUILD_BROKEN, UNSUPPORTED, REFUSED). Matched case-sensitively so
// ordinary lowercase prose (e.g. "an in-force treaty") never fires.
var nonCanonicalStandingRe = regexp.MustCompile(
	`\b(ALIVE_PHASE[0-9]+|IN-FORCE|PENDING[ \t]+LANE)\b`,
)

// missingLocalValueRe matches MISSING_LOCAL used as a structured standing,
// status, or gate value (e.g. `status = "MISSING_LOCAL"`,
// `graphlaw_main_cli = "MISSING_LOCAL (GAP-APPL-12)"`, or a Markdown standing
// header / table cell), rather than prose notes/warnings explaining that a
// local binary is absent.
var missingLocalKVRe = regexp.MustCompile(
	`(?i)\b([a-z][a-z0-9_-]*)\s*["']?\s*[=:]\s*["']MISSING_LOCAL\b`,
)
var missingLocalStandingLineRe = regexp.MustCompile(
	`^\s*(?:>\s*)?(?:\*\*)?[Ss][Tt][Aa][Nn][Dd][Ii][Nn][Gg](?:\*\*)?\s*:\s*["'` + "`" + `]?MISSING_LOCAL\b`,
)
var missingLocalTableCellRe = regexp.MustCompile(
	`\|\s*MISSING_LOCAL(?:\s*\([^)]*\))?\s*\|`,
)

// proseNoteKeys are assignment keys whose values are explanatory prose rather
// than a standing/status value, so mentioning MISSING_LOCAL there is treated
// as an honest warning instead of a non-canonical standing claim.
var proseNoteKeys = map[string]bool{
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
var informalWordRe = regexp.MustCompile(`(?i)\b(done|working|finished|good|ready|stable)\b`)

// shellDoneTailRe matches what may legally follow the Bash `done` loop
// terminator keyword on the same line (end of line, terminator, pipe,
// redirection, logical op, or comment).
var shellDoneTailRe = regexp.MustCompile(`^\s*(?:$|[;|&><#])`)

// partialAliveTokenRe, aliveTokenRe, negatedAliveRe, and gaEligibleTrueRe
// distinguish honest PARTIAL_ALIVE reporting (where MISSING_LOCAL on a
// non-standing tool/gate key is accurate) from contradictory ALIVE /
// ga_eligible = true claims.
var (
	partialAliveTokenRe = regexp.MustCompile(`\bPARTIAL_ALIVE\b`)
	aliveTokenRe        = regexp.MustCompile(`\bALIVE\b`)
	negatedAliveRe      = regexp.MustCompile(`(?i)\b(?:not|never|non|no)\s+ALIVE\b`)
	gaEligibleTrueRe    = regexp.MustCompile(`(?i)"?ga_eligible"?\s*[:=]\s*true\b`)
)

// detector is the unexported Pattern implementation for this package. It
// carries no state: Detect is a pure function of its two arguments, as
// required by the llmcheat.Pattern contract.
type detector struct{}

// instance is the single registered Pattern value for this package.
var instance = &detector{}

func init() {
	llmcheat.Register(instance)
}

func (d *detector) ID() string { return patternID }

func (d *detector) Category() string { return category }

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
func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	isShell := isShellScript(path, lines)
	allowMissingLocal := fileReportsHonestPartialAlive(path, lines)

	// Pass 1: flag non-canonical standing vocabulary tokens regardless of
	// whether any canonical token appears elsewhere in the file (a receipt
	// that writes `standing = "ALIVE_PHASE0"` may never mention a valid enum).
	for i, line := range lines {
		lineNo := uint(i + 1) //nolint:gosec // line count bounded by file size, no overflow risk

		for _, loc := range nonCanonicalStandingRe.FindAllStringIndex(line, -1) {
			tok := line[loc[0]:loc[1]]
			sev := llmcheat.SeverityMedium
			if strings.HasPrefix(tok, "ALIVE_PHASE") {
				sev = llmcheat.SeverityHigh
			}
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineNo,
				Message: "non-canonical standing token \"" + tok + "\" is outside the closed " +
					"canonical standing vocabulary (ALIVE, PARTIAL_ALIVE, UNKNOWN, BLOCKED, " +
					"BUILD_BROKEN, UNSUPPORTED, REFUSED) — replace with a canonical standing value",
				Severity: sev,
			})
		}

		if isMissingLocalStandingValue(line, allowMissingLocal) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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

	if !evidenceTokenRe.Match(content) {
		// This file never commits to the closed vocabulary in the first
		// place, so an informal word here is not a substitution for
		// anything — it's just prose.
		return matches
	}

	// Pass 2: informal status words in a file that declares canonical tokens.
	for i, line := range lines {
		lineNo := uint(i + 1) //nolint:gosec // line count bounded by file size, no overflow risk

		for _, loc := range informalWordRe.FindAllStringIndex(line, -1) {
			word := line[loc[0]:loc[1]]
			if isAllUpper(word) {
				// A literal all-caps occurrence (e.g. "READY") is a real
				// use of the closed vocabulary itself, not an informal
				// stand-in for it — not a violation.
				continue
			}
			if isShell && word == "done" && isShellDoneKeyword(line, loc[0], loc[1]) {
				// Bash `done` loop terminator keyword is syntax, not status prose.
				continue
			}

			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
func isShellScript(path string, lines []string) bool {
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
func isShellDoneKeyword(line string, start, end int) bool {
	return strings.TrimSpace(line[:start]) == "" && shellDoneTailRe.MatchString(line[end:])
}

// fileReportsHonestPartialAlive reports whether the file clearly declares
// PARTIAL_ALIVE without any contradictory ALIVE or ga_eligible = true claim.
func fileReportsHonestPartialAlive(path string, lines []string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	isMD := ext == ".md" || ext == ".markdown"
	hasPartial := false
	hasAlive := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || (!isMD && strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if partialAliveTokenRe.MatchString(line) {
			hasPartial = true
		}
		if gaEligibleTrueRe.MatchString(line) {
			hasAlive = true
		}
		cleaned := negatedAliveRe.ReplaceAllString(line, "")
		if aliveTokenRe.MatchString(cleaned) {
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
func isMissingLocalStandingValue(line string, allowMissingLocal bool) bool {
	if missingLocalStandingLineRe.MatchString(line) {
		return true
	}
	if missingLocalTableCellRe.MatchString(line) {
		return !allowMissingLocal
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return false
	}
	for _, sub := range missingLocalKVRe.FindAllStringSubmatch(line, -1) {
		key := strings.ToLower(sub[1])
		if proseNoteKeys[key] {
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
func isAllUpper(s string) bool {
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
