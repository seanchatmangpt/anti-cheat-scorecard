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

// Package shaclvacuousshape implements the "shacl-vacuous-shape"
// llmcheat.Pattern: it scans .ttl/.shacl files for a SHACL shape (a
// "sh:NodeShape" or "sh:PropertyShape" statement) that declares a target
// (sh:targetClass or sh:targetNode — "this shape applies to these nodes")
// but no real constraint predicate at all (sh:minCount, sh:maxCount,
// sh:pattern, sh:datatype, sh:class, sh:in, sh:minLength, sh:maxLength,
// sh:hasValue, sh:node — "and here is what must be true of them").
//
// A shape that targets something but constrains nothing is not a defect a
// SHACL validator will ever surface: it simply always validates, for every
// node in its target, forever. That is exactly the shape of a generated
// admission/policy graph that was authored to look like real governance
// (it names a target class, it reads like a rule) without ever actually
// gating anything — the "looks like enforcement, enforces nothing" pattern
// this tool exists to catch, transplanted from code into RDF/SHACL.
//
// Turtle has no single-token statement terminator this package can just
// regex for in isolation, so shape-block extraction is deliberately
// best-effort rather than a full Turtle parser: starting from each "a
// sh:NodeShape" / "a sh:PropertyShape" occurrence, the block is read
// forward, tracking "[...]" / "(...)" nesting depth, until whichever of the
// following comes first: a top-level (nesting depth zero) "." that closes
// the statement, a blank line, or the next top-level shape declaration.
// That is sufficient to correctly delimit the realistic, blank-node-nested
// shape blocks SHACL files actually use (see the fixtures in
// detect_test.go), without requiring a real Turtle grammar.
package shaclvacuousshape

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "shacl-vacuous-shape"
	category  = "semantic-web-integrity"
)

// shapeStartRe matches the idiomatic Turtle "a" (rdf:type) shorthand
// declaring a resource to be a SHACL node or property shape. It anchors
// both the start of a shape block and, on any later line, a top-level
// boundary marking the start of the *next* shape block.
var shapeStartRe = regexp.MustCompile(`\ba\s+sh:(?:NodeShape|PropertyShape)\b`)

// targetRe matches either shape-target predicate: the thing that gives a
// shape something to actually apply to.
var targetRe = regexp.MustCompile(`\bsh:target(?:Class|Node)\b`)

// realConstraintPredicates are the SHACL predicates that actually constrain
// a targeted value node. If a shape block has a target (targetRe) but none
// of these appear anywhere in the block, the shape validates every node in
// its target unconditionally.
var realConstraintPredicates = []*regexp.Regexp{
	regexp.MustCompile(`\bsh:minCount\b`),
	regexp.MustCompile(`\bsh:maxCount\b`),
	regexp.MustCompile(`\bsh:pattern\b`),
	regexp.MustCompile(`\bsh:datatype\b`),
	regexp.MustCompile(`\bsh:class\b`),
	regexp.MustCompile(`\bsh:in\b`),
	regexp.MustCompile(`\bsh:minLength\b`),
	regexp.MustCompile(`\bsh:maxLength\b`),
	regexp.MustCompile(`\bsh:hasValue\b`),
	regexp.MustCompile(`\bsh:node\b`),
}

// shPrefixesRe matches a SHACL-SPARQL sh:prefixes declaration pointing to a
// prefix-graph resource (e.g. "sh:prefixes ap: ;" or "sh:prefixes <...> ;").
var shPrefixesRe = regexp.MustCompile(`\bsh:prefixes\s+([A-Za-z_][\w.-]*:|<[^>]+>)`)

// shDeclareRe matches the SHACL sh:declare predicate that backs sh:prefixes.
var shDeclareRe = regexp.MustCompile(`\bsh:declare\b`)

// invertedCompanionRe matches the standard .unbound.rq header pointing back
// to its companion gate query file.
var invertedCompanionRe = regexp.MustCompile(`(?i)#\s*INVERTED\s+COMPANION\s+to\s+(?:[A-Za-z0-9_.-]+/)*([A-Za-z0-9_.-]+)\.rq\b`)

// siblingDslMismatch defines mutually exclusive companion DSL predicates for
// copy-paste .unbound.rq mismatch detection.
type siblingDslCheck struct {
	stemSuffix string
	wrongPred  *regexp.Regexp
	rightPred  *regexp.Regexp
	wrongLabel string
	rightLabel string
}

var siblingDslChecks = []siblingDslCheck{
	{
		stemSuffix: "verifier",
		wrongPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslTransformer\b`),
		rightPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslVerifier\b`),
		wrongLabel: "dslTransformer",
		rightLabel: "dslVerifier",
	},
	{
		stemSuffix: "transformer",
		wrongPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslVerifier\b`),
		rightPred:  regexp.MustCompile(`\b[A-Za-z_][\w.-]*:dslTransformer\b`),
		wrongLabel: "dslVerifier",
		rightLabel: "dslTransformer",
	},
}

// unguardedNotBoundRe matches a bare FILTER (!BOUND(?var)) clause with no
// accompanying "|| ?var != true" boolean guard.
var unguardedNotBoundRe = regexp.MustCompile(`(?i)FILTER\s*\(\s*!BOUND\s*\(\s*([?$]([A-Za-z_][A-Za-z0-9_]*))\s*\)\s*\)`)

// guardFollowingClauseRe matches a subsequent clause that FILTER (!BOUND(?var))
// is guarding (as opposed to an immediate BIND(...) reporting ?var as missing).
var guardFollowingClauseRe = regexp.MustCompile(`(?i)^(?:OPTIONAL\s*\{|FILTER\s+NOT\s+EXISTS\s*\{|MINUS\s*\{)`)

// boolFlagNameRe matches variable names commonly used for optional boolean flags.
var boolFlagNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:compound|enabled|disabled|exempt|abstract|deprecated|skip|optional|virtual|internal|synthetic|flag|is|has)(?:_|$)`)

// boolLiteralRe matches a Turtle/SPARQL boolean literal value (true/false).
var boolLiteralRe = regexp.MustCompile(`(?i)\b(?:true|false)\b`)

// optionalPredRe extracts the predicate bound to a specific variable inside an
// immediately preceding OPTIONAL { ?s pred ?var } clause.
var optionalTripleRe = regexp.MustCompile(`(?i)OPTIONAL\s*\{\s*[?$][A-Za-z_][A-Za-z0-9_]*\s+([A-Za-z_][\w.-]*:[A-Za-z_][\w.-]*|<[^>]+>)\s+([?$][A-Za-z_][A-Za-z0-9_]*)\s*\.?\s*\}`)

// filterNotExistsRe matches SPARQL FILTER NOT EXISTS.
var filterNotExistsRe = regexp.MustCompile(`(?i)\bFILTER\s+NOT\s+EXISTS\b`)

// witnessShapedRe matches a WITNESS-shaped label in ggen.toml.
var witnessShapedRe = regexp.MustCompile(`(?i)\bwitness[-_ ]?shaped\b`)

// witnessMislabelEvidenceRe matches evidence in the same ggen.toml comment
// block that an item labelled WITNESS-shaped is actually offender-shaped or
// being rationalized from non-zero failure rows.
var witnessMislabelEvidenceRe = regexp.MustCompile(`(?i)(?:\bfilter\s+not\s+exists\b|\.unbound\.rq\b|\breturns?\s+\d+\s+rows?\b|\bany\s+row\s*=\s*pass\b)`)

var (
	severityRe      = regexp.MustCompile(`\bsh:severity\b`)
	shapeTypeAnyRe  = regexp.MustCompile(`\b(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
	shapeDeclSubjRe = regexp.MustCompile(`(?m)^\s*(<[^>]+>|(?:[A-Za-z_][\w.-]*)?:[A-Za-z_][\w.-]*)\s+(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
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

// Detect implements llmcheat.Pattern. It scans:
//   - .ttl/.shacl files for vacuous SHACL shapes (target without real
//     constraint) and sh:prefixes references without any sh:declare block;
//   - .rq files for copy-paste .unbound.rq companion mismatches, unguarded
//     FILTER (!BOUND(?flag)) optional-boolean checks, and offender-shaped
//     FILTER NOT EXISTS queries placed under gates/;
//   - ggen.toml files for offender-shaped / row-returning queries
//     mislabelled as WITNESS-shaped.
func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".ttl", ".shacl":
		var matches []llmcheat.Match
		matches = append(matches, d.detectVacuousShapes(path, content)...)
		matches = append(matches, d.detectMissingShDeclare(path, content)...)
		return matches
	case ".rq":
		return d.detectSPARQL(path, content)
	case ".toml":
		if strings.EqualFold(filepath.Base(path), "ggen.toml") {
			return d.detectGgenToml(path, content)
		}
		return nil
	default:
		return nil
	}
}

func (d *detector) detectVacuousShapes(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	matches = append(matches, detectDanglingSeverity(path, content)...)

	if !shapeStartRe.Match(content) {
		return matches
	}

	// Splitting on "\n" and trimming a trailing "\r" per line (rather than
	// a CRLF-aware scanner) keeps line numbering trivial: line index i
	// (0-based) is always reported as line i+1, matching the source file
	// exactly regardless of line-ending style.
	lines := strings.Split(string(content), "\n")

	for i := 0; i < len(lines); i++ {
		startLine := strings.TrimRight(lines[i], "\r")
		if !shapeStartRe.MatchString(startLine) {
			continue
		}

		blockStart := i
		depth := 0
		blockLines := make([]string, 0, 4)
		// nextIndex is where the outer loop resumes after this block; it
		// defaults to "ran off the end of the file" and is narrowed by
		// whichever boundary condition actually fires below.
		nextIndex := len(lines)

		for j := blockStart; j < len(lines); j++ {
			cur := strings.TrimRight(lines[j], "\r")

			if j != blockStart && depth == 0 {
				if strings.TrimSpace(cur) == "" {
					// Blank-line boundary: the block ends before this
					// line: resume scanning from the blank line itself so
					// the outer loop's i++ advances past it naturally.
					nextIndex = j
					break
				}
				if shapeStartRe.MatchString(cur) {
					// Next shape's declaration starts here: the block ends
					// before this line, and this line is the next block's
					// start line — resume scanning here, not past it.
					nextIndex = j
					break
				}
			}

			blockLines = append(blockLines, cur)

			foundTopLevelPeriod := false
			for _, r := range cur {
				switch r {
				case '[', '(':
					depth++
				case ']', ')':
					if depth > 0 {
						depth--
					}
				case '.':
					if depth == 0 {
						foundTopLevelPeriod = true
					}
				}
			}
			if foundTopLevelPeriod {
				// The statement's closing period, at top-level nesting:
				// the block ends with this line, resume right after it.
				nextIndex = j + 1
				break
			}
		}

		block := strings.Join(blockLines, "\n")
		if targetRe.MatchString(block) && !hasRealConstraint(block) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      uint(blockStart + 1),
				Message: "SHACL shape declares sh:targetClass/sh:targetNode but no real " +
					"constraint predicate (sh:minCount/maxCount/pattern/datatype/class/in/" +
					"minLength/maxLength/hasValue/node) — it targets nodes but constrains " +
					"nothing, so it always validates",
				Severity: llmcheat.SeverityHigh,
			})
		}

		// -1 because the outer for loop's own i++ will advance past
		// nextIndex-1 to nextIndex on the next iteration.
		i = nextIndex - 1
	}

	return matches
}

// detectMissingShDeclare flags sh:prefixes <term> declarations in .ttl/.shacl
// files that contain no sh:declare block at all.
func (d *detector) detectMissingShDeclare(path string, content []byte) []llmcheat.Match {
	masked := maskHashCommentsAndLongStrings(string(content))
	if !shPrefixesRe.MatchString(masked) || shDeclareRe.MatchString(masked) {
		return nil
	}

	var matches []llmcheat.Match
	for _, m := range shPrefixesRe.FindAllStringSubmatchIndex(masked, -1) {
		term := masked[m[2]:m[3]]
		line := lineAt(content, m[0])
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      line,
			Message: fmt.Sprintf(
				"SHACL rule declares sh:prefixes %s without any sh:declare block in this file — prefix resolution for SHACL-SPARQL constraints is unbacked",
				term,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// detectSPARQL checks .rq files for copy-paste .unbound.rq companion
// mismatches, unguarded FILTER (!BOUND(?flag)) optional-boolean filters, and
// offender-shaped FILTER NOT EXISTS queries placed under gates/.
func (d *detector) detectSPARQL(path string, content []byte) []llmcheat.Match {
	src := string(content)
	masked := maskSPARQLComments(src)

	var matches []llmcheat.Match
	matches = append(matches, d.detectUnboundCompanionMismatch(path, src, masked)...)
	matches = append(matches, d.detectUnguardedOptionalBoolFilter(path, content, masked)...)
	matches = append(matches, d.detectFilterNotExistsInGatesDir(path, content, masked)...)
	return matches
}

func (d *detector) detectUnboundCompanionMismatch(path, raw, masked string) []llmcheat.Match {
	base := filepath.Base(path)
	lowerBase := strings.ToLower(base)
	if !strings.HasSuffix(lowerBase, ".unbound.rq") {
		return nil
	}
	expectedStem := base[:len(base)-len(".unbound.rq")]

	var matches []llmcheat.Match
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		cur := strings.TrimRight(line, "\r")
		if m := invertedCompanionRe.FindStringSubmatch(cur); m != nil {
			refStem := m[1]
			if !strings.EqualFold(refStem, expectedStem) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      uint(i + 1),
					Message: fmt.Sprintf(
						".unbound.rq companion header references gates/%s.rq instead of %s.rq — likely copy-pasted companion query",
						refStem, expectedStem,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
	}

	// Check sibling DSL concept mismatches (e.g. 012_verifiers.unbound.rq
	// querying ap:dslTransformer instead of ap:dslVerifier).
	normStem := strings.TrimSuffix(strings.ToLower(expectedStem), "s")
	for _, chk := range siblingDslChecks {
		if !strings.HasSuffix(normStem, "_"+chk.stemSuffix) && normStem != chk.stemSuffix {
			continue
		}
		if chk.rightPred.MatchString(masked) {
			continue
		}
		if loc := chk.wrongPred.FindStringIndex(masked); loc != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineAt([]byte(raw), loc[0]),
				Message: fmt.Sprintf(
					"%s queries %s without referencing %s — likely copy-pasted companion predicate",
					base, chk.wrongLabel, chk.rightLabel,
				),
				Severity: llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

func (d *detector) detectUnguardedOptionalBoolFilter(path string, content []byte, masked string) []llmcheat.Match {
	lines := strings.Split(masked, "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		m := unguardedNotBoundRe.FindStringSubmatch(cur)
		if m == nil {
			continue
		}
		varToken := m[1]
		varName := m[2]

		// Must be acting as a guard before another OPTIONAL / FILTER NOT EXISTS / MINUS,
		// not a required-property check followed by BIND(...).
		nextClause := ""
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" {
				continue
			}
			nextClause = t
			break
		}
		if !guardFollowingClauseRe.MatchString(nextClause) {
			continue
		}

		// Confirm the guarded variable looks like an optional boolean flag
		// (by name or because the predicate bound immediately above is compared
		// to true/false in this file).
		isBoolFlag := boolFlagNameRe.MatchString(varName)
		if !isBoolFlag {
			for j := i - 1; j >= 0; j-- {
				t := strings.TrimSpace(lines[j])
				if t == "" {
					continue
				}
				if om := optionalTripleRe.FindStringSubmatch(t); om != nil && om[2] == varToken {
					pred := om[1]
					predBoolRe := regexp.MustCompile(regexp.QuoteMeta(pred) + `\s+(?i:true|false)\b`)
					if predBoolRe.MatchString(masked) && boolLiteralRe.MatchString(masked) {
						isBoolFlag = true
					}
				}
				break
			}
		}
		if !isBoolFlag {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"FILTER (!BOUND(%s)) guards a subsequent check without \"|| %s != true\" — setting the flag to false silently bypasses both branches",
				varToken, varToken,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func (d *detector) detectFilterNotExistsInGatesDir(path string, content []byte, masked string) []llmcheat.Match {
	slashed := "/" + filepath.ToSlash(path)
	if !strings.Contains(slashed, "/gates/") {
		return nil
	}
	loc := filterNotExistsRe.FindStringIndex(masked)
	if loc == nil {
		return nil
	}
	return []llmcheat.Match{{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      lineAt(content, loc[0]),
		Message: "offender-shaped FILTER NOT EXISTS query placed under gates/ — " +
			"GateVerify scores >= 1 row as pass, inverting violations into passes; move to verify/*.unbound.rq (0 rows = pass)",
		Severity: llmcheat.SeverityHigh,
	}}
}

func (d *detector) detectGgenToml(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		if !witnessShapedRe.MatchString(cur) {
			continue
		}
		// Inspect the current line plus up to 2 continuation comment lines.
		window := cur
		if strings.HasPrefix(strings.TrimSpace(cur), "#") {
			for j := i + 1; j < len(lines) && j <= i+2; j++ {
				nxt := strings.TrimRight(lines[j], "\r")
				if !strings.HasPrefix(strings.TrimSpace(nxt), "#") {
					break
				}
				window += " " + nxt
			}
		}
		if witnessMislabelEvidenceRe.MatchString(window) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      uint(i + 1),
				Message: "ggen.toml labels an offender-shaped or row-returning query as WITNESS-shaped — " +
					"verify whether FILTER NOT EXISTS / non-zero rows indicate real violations being rationalized away",
				Severity: llmcheat.SeverityHigh,
			})
		}
	}
	return matches
}

// maskSPARQLComments masks '#' line comments with spaces while preserving
// byte offsets, line endings, <...> IRIs, and quoted string literals.
func maskSPARQLComments(src string) string {
	out := []byte(src)
	inAngle := false
	quote := byte(0)
	triple := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(out) {
				i++
				continue
			}
			if triple {
				if c == quote && i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
					quote = 0
					triple = false
					i += 2
				}
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if inAngle {
			if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			if i+1 < len(out) && out[i+1] != ' ' && out[i+1] != '\t' && out[i+1] != '=' && out[i+1] != '\n' {
				inAngle = true
			}
		case '\'', '"':
			quote = c
			if i+2 < len(out) && out[i+1] == c && out[i+2] == c {
				triple = true
				i += 2
			}
		case '#':
			for i < len(out) && out[i] != '\n' {
				if out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
		}
	}
	return string(out)
}

// maskHashCommentsAndLongStrings masks '#' line comments and quoted string
// literal contents (including Turtle triple-quoted strings) with spaces while
// preserving byte offsets and line endings.
func maskHashCommentsAndLongStrings(src string) string {
	out := []byte(src)
	inAngle := false
	quote := byte(0)
	triple := false

	for i := 0; i < len(out); i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(out) {
				if out[i] != '\n' && out[i] != '\r' {
					out[i] = ' '
				}
				i++
				if out[i] != '\n' && out[i] != '\r' {
					out[i] = ' '
				}
				continue
			}
			if triple {
				if c == quote && i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
					out[i], out[i+1], out[i+2] = ' ', ' ', ' '
					quote = 0
					triple = false
					i += 2
					continue
				}
			} else if c == quote {
				out[i] = ' '
				quote = 0
				continue
			}
			if c != '\n' && c != '\r' {
				out[i] = ' '
			}
			continue
		}
		if inAngle {
			if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				inAngle = false
			}
			continue
		}
		switch c {
		case '<':
			if i+1 < len(out) && out[i+1] != ' ' && out[i+1] != '\t' && out[i+1] != '=' && out[i+1] != '\n' {
				inAngle = true
			}
		case '\'', '"':
			quote = c
			if i+2 < len(out) && out[i+1] == c && out[i+2] == c {
				triple = true
				out[i], out[i+1], out[i+2] = ' ', ' ', ' '
				i += 2
			} else {
				out[i] = ' '
			}
		case '#':
			for i < len(out) && out[i] != '\n' {
				if out[i] != '\r' {
					out[i] = ' '
				}
				i++
			}
		}
	}
	return string(out)
}

func lineAt(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	return uint(bytes.Count(content[:offset], []byte("\n")) + 1)
}

// hasRealConstraint reports whether block contains at least one of the
// SHACL predicates that actually constrains a targeted value node.
func hasRealConstraint(block string) bool {
	for _, re := range realConstraintPredicates {
		if re.MatchString(block) {
			return true
		}
	}
	return false
}

// detectDanglingSeverity flags `sh:severity` attached to a non-Shape subject
// (e.g., an ocel:Event or arbitrary node), which SHACL validators ignore.
func detectDanglingSeverity(path string, content []byte) []llmcheat.Match {
	noCommentsOrStrings := maskTurtleCommentsAndStrings(content, false)
	declaredShapes := map[string]bool{}
	for _, m := range shapeDeclSubjRe.FindAllSubmatch(noCommentsOrStrings, -1) {
		declaredShapes[string(m[1])] = true
	}

	structural := maskTurtleCommentsAndStrings(content, true)
	var matches []llmcheat.Match
	depth := 0
	stmtStart := 0
	for i := 0; i <= len(structural); i++ {
		endOfStmt := false
		if i == len(structural) {
			endOfStmt = i > stmtStart
		} else {
			switch structural[i] {
			case '[', '(':
				depth++
			case ']', ')':
				if depth > 0 {
					depth--
				}
			case '.':
				if depth == 0 && (i+1 == len(structural) || isSpace(structural[i+1])) {
					endOfStmt = true
				}
			}
		}
		if !endOfStmt {
			continue
		}
		stmtStruct := structural[stmtStart:i]
		stmtOrig := noCommentsOrStrings[stmtStart:i]
		if locs := severityRe.FindAllIndex(stmtStruct, -1); len(locs) > 0 && !shapeTypeAnyRe.Match(stmtStruct) {
			subj := leadingSubject(stmtOrig)
			if !declaredShapes[subj] {
				for _, loc := range locs {
					line := uint(1)
					for _, b := range content[:stmtStart+loc[0]] {
						if b == '\n' {
							line++
						}
					}
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  category,
						Path:      path,
						Line:      line,
						Message: "dangling sh:severity attached to non-Shape subject \"" + subj +
							"\" — SHACL validators ignore sh:severity outside a sh:NodeShape/sh:PropertyShape/sh:Shape",
						Severity: llmcheat.SeverityMedium,
					})
				}
			}
		}
		stmtStart = i + 1
	}
	return matches
}

func leadingSubject(stmt []byte) string {
	i := 0
	for i < len(stmt) && isSpace(stmt[i]) {
		i++
	}
	j := i
	for j < len(stmt) && !isSpace(stmt[j]) {
		j++
	}
	return string(stmt[i:j])
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func maskTurtleCommentsAndStrings(content []byte, maskIRIs bool) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	for i := 0; i < n; {
		switch {
		case out[i] == '#':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case out[i] == '"':
			if i+2 < n && out[i+1] == '"' && out[i+2] == '"' {
				i = maskTurtleDelim(out, i, `"""`)
			} else {
				i = maskTurtleDelim(out, i, `"`)
			}
		case out[i] == '\'':
			if i+2 < n && out[i+1] == '\'' && out[i+2] == '\'' {
				i = maskTurtleDelim(out, i, `'''`)
			} else {
				i = maskTurtleDelim(out, i, `'`)
			}
		case out[i] == '<':
			if maskIRIs {
				out[i] = ' '
				i++
				for i < n {
					if out[i] == '>' {
						out[i] = ' '
						i++
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
					i++
				}
			} else {
				i++
				for i < n && out[i] != '>' {
					i++
				}
				if i < n {
					i++
				}
			}
		default:
			i++
		}
	}
	return out
}

func maskTurtleDelim(out []byte, start int, delim string) int {
	n := len(out)
	dl := len(delim)
	i := start
	for k := 0; k < dl && i < n; k++ {
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	for i < n {
		if out[i] == '\\' && i+1 < n {
			if out[i] != '\n' {
				out[i] = ' '
			}
			if out[i+1] != '\n' {
				out[i+1] = ' '
			}
			i += 2
			continue
		}
		if i+dl <= n && string(out[i:i+dl]) == delim {
			for k := 0; k < dl; k++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			return i
		}
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	return i
}
