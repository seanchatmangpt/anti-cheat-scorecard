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

package patterns

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

// ============================================================================
// From floatingdependencyversionunpinned (prefix: fdvu_)
// ============================================================================

const (
	fdvu_patternID = "floating-dependency-version-unpinned"
	fdvu_category  = "determinism-and-provenance-violation"
)

// ---- package.json ----------------------------------------------------

// depsSectionHeaderRe matches the opening line of a dependency-map object
// in a (pretty-printed, one-key-per-line) package.json, e.g.
// `"dependencies": {`.
var fdvu_depsSectionHeaderRe = regexp.MustCompile(
	`^"(?:dependencies|devDependencies|peerDependencies|optionalDependencies|bundledDependencies|bundleDependencies)"\s*:\s*\{\s*$`)

// jsonStringKVRe matches one `"key": "value"` line inside such an object.
var fdvu_jsonStringKVRe = regexp.MustCompile(`^"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$`)

// npmWildcardSegmentRe matches a version whose trailing segment is an "x"
// or "*" wildcard, e.g. "1.2.x" or "1.x".
var fdvu_npmWildcardSegmentRe = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)*\.(x|\*)$`)

// classifyNPMVersion reports whether an npm/yarn version specifier floats,
// and a short human-readable reason if so.
func fdvu_classifyNPMVersion(v string) (floating bool, reason string) {
	switch {
	case v == "":
		return false, ""
	case v == "*":
		return true, `wildcard "*" resolves to whatever is newest at install time`
	case v == "latest":
		return true, `dist-tag "latest" resolves to whatever is newest at install time`
	case strings.HasPrefix(v, "^"):
		return true, `caret range allows any semver-compatible minor/patch upgrade`
	case strings.HasPrefix(v, "~"):
		return true, `tilde range allows any semver-compatible patch upgrade`
	case strings.HasPrefix(v, ">=") && !strings.Contains(v, "<"):
		return true, `unbounded ">=" range has no upper bound`
	case fdvu_npmWildcardSegmentRe.MatchString(v):
		return true, `"x"/"*" version-segment wildcard`
	default:
		return false, ""
	}
}

func fdvu_detectPackageJSON(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	inDeps := false
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())

		if !inDeps {
			if fdvu_depsSectionHeaderRe.MatchString(trimmed) {
				inDeps = true
			}
			continue
		}
		if trimmed == "}" || trimmed == "}," {
			inDeps = false
			continue
		}

		m := fdvu_jsonStringKVRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		name, version := m[1], m[2]
		floating, reason := fdvu_classifyNPMVersion(version)
		if !floating {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: fdvu_patternID,
			Category:  fdvu_category,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"dependency %q uses floating version specifier %q (%s); pin an exact version instead",
				name, version, reason),
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

// ---- Cargo.toml --------------------------------------------------------

// tomlSectionHeaderRe matches a bracketed TOML section/table header line,
// e.g. `[dependencies]`, `[dev-dependencies]`, `[project]`,
// `[project.optional-dependencies]`.
var fdvu_tomlSectionHeaderRe = regexp.MustCompile(`^\[([^\]]+)\]$`)

// cargoBareVersionRe matches `name = "version"`.
var fdvu_cargoBareVersionRe = regexp.MustCompile(`^([A-Za-z0-9_\-]+)\s*=\s*"([^"]*)"\s*$`)

// cargoInlineTableVersionRe matches `name = { version = "version", ... }`
// (in either field order, since `[^}]*` is greedy-safe here: the version
// field is the only quoted "version = ..." assignment expected per line).
var fdvu_cargoInlineTableVersionRe = regexp.MustCompile(
	`^([A-Za-z0-9_\-]+)\s*=\s*\{[^}]*\bversion\s*=\s*"([^"]*)"[^}]*\}`)

// classifyCargoVersion reports whether a Cargo dependency version
// requirement floats. Cargo's own default semantics make this simple: a
// version requirement is an exact pin only when it uses the explicit "="
// operator; every other form (a bare "1.2.3", or any of "^"/"~"/"*"/">="/
// "<" ranges) resolves to a compatible-update range that `cargo update` (a
// fresh resolve without Cargo.lock) is free to move within.
func fdvu_classifyCargoVersion(v string) (floating bool, reason string) {
	switch {
	case v == "":
		return false, ""
	case strings.HasPrefix(v, "="):
		return false, ""
	case strings.HasPrefix(v, "^"):
		return true, `explicit caret range allows any semver-compatible minor/patch upgrade`
	case strings.HasPrefix(v, "~"):
		return true, `explicit tilde range allows any semver-compatible patch upgrade`
	case strings.HasPrefix(v, "*") || strings.Contains(v, "*"):
		return true, `wildcard requirement matches any version in that position`
	case strings.HasPrefix(v, ">=") || strings.HasPrefix(v, ">") ||
		strings.HasPrefix(v, "<=") || strings.HasPrefix(v, "<"):
		return true, `comparison range has no exact "=" pin`
	default:
		return true, `bare version requirement has no exact "=" pin, so Cargo treats it as a floating compatible-update (caret) range by default`
	}
}

func fdvu_detectCargoToml(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	inDeps := false
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())

		if hm := fdvu_tomlSectionHeaderRe.FindStringSubmatch(trimmed); hm != nil {
			inDeps = strings.Contains(strings.ToLower(hm[1]), "dependencies")
			continue
		}
		if !inDeps {
			continue
		}

		var name, version string
		if m := fdvu_cargoInlineTableVersionRe.FindStringSubmatch(trimmed); m != nil {
			name, version = m[1], m[2]
		} else if m := fdvu_cargoBareVersionRe.FindStringSubmatch(trimmed); m != nil {
			name, version = m[1], m[2]
		} else {
			continue
		}

		floating, reason := fdvu_classifyCargoVersion(version)
		if !floating {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: fdvu_patternID,
			Category:  fdvu_category,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"dependency %q uses floating version requirement %q (%s); pin with an exact \"=\" version instead",
				name, version, reason),
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

// ---- requirements.txt / pyproject.toml (shared PEP 508 classifier) -----

// pySpecNameRe extracts the leading requirement/package name (with an
// optional "[extra]" marker) from a PEP 508 requirement spec string, e.g.
// "requests[security]>=2.0.0".
var fdvu_pySpecNameRe = regexp.MustCompile(
	`^([A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[A-Za-z0-9,_\-]+\])?)\s*(==|>=|<=|~=|!=|>|<)`)

// classifyPythonSpec reports whether a PEP 508 requirement spec string
// (e.g. "flask==2.1.3", "requests>=2.0.0", "numpy~=1.21") names a
// recognizable package with a floating version range, along with the
// package name and a reason. name == "" means the line/string was not a
// recognizable versioned requirement spec at all (no name/operator match).
func fdvu_classifyPythonSpec(spec string) (name string, floating bool, reason string) {
	m := fdvu_pySpecNameRe.FindStringSubmatch(spec)
	if m == nil {
		return "", false, ""
	}
	name = m[1]

	hasExact := strings.Contains(spec, "==")
	hasUpperBound := strings.Contains(spec, "<")
	hasCompatible := strings.Contains(spec, "~=")
	hasLowerUnbounded := strings.Contains(spec, ">=")

	switch {
	case hasExact:
		return name, false, ""
	case hasCompatible:
		return name, true, `compatible-release operator "~=" allows any matching minor/patch upgrade`
	case hasLowerUnbounded && !hasUpperBound:
		return name, true, `unbounded ">=" lower bound has no upper bound and no exact "==" pin`
	default:
		return name, false, ""
	}
}

func fdvu_pythonSpecMatch(path string, lineNum uint, rawSpec string) (llmcheat.Match, bool) {
	name, floating, reason := fdvu_classifyPythonSpec(rawSpec)
	if name == "" || !floating {
		return llmcheat.Match{}, false
	}
	return llmcheat.Match{
		PatternID: fdvu_patternID,
		Category:  fdvu_category,
		Path:      path,
		Line:      lineNum,
		Message: fmt.Sprintf(
			"requirement %q for %q has a floating version specifier (%s); pin an exact version with \"==\" instead",
			rawSpec, name, reason),
		Severity: llmcheat.SeverityMedium,
	}, true
}

// ---- requirements.txt ---------------------------------------------------

func fdvu_isRequirementsTxt(base string) bool {
	lower := strings.ToLower(base)
	return strings.HasSuffix(lower, ".txt") && strings.Contains(lower, "requirements")
}

func fdvu_detectRequirementsTxt(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		// Strip a trailing inline "# comment" (pip allows these after a
		// requirement spec, e.g. "flask>=2.0.0  # web framework").
		if idx := strings.Index(trimmed, "#"); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		if m, ok := fdvu_pythonSpecMatch(path, lineNum, trimmed); ok {
			matches = append(matches, m)
		}
	}
	return matches
}

// ---- pyproject.toml ------------------------------------------------------

// pyArrayOpenRe matches the start of a `key = [` array assignment, whether
// or not it closes on the same line, e.g. `dependencies = [` or
// `dev = ["pytest>=7.0"]`.
var fdvu_pyArrayOpenRe = regexp.MustCompile(`^"?([A-Za-z0-9_\-]+)"?\s*=\s*\[`)

// quotedStringRe extracts every double-quoted string literal on a line.
var fdvu_quotedStringRe = regexp.MustCompile(`"([^"]*)"`)

func fdvu_detectPyprojectToml(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	section := ""
	inArray := false

	scanQuotedStrings := func(line string) {
		for _, sm := range fdvu_quotedStringRe.FindAllStringSubmatch(line, -1) {
			if m, ok := fdvu_pythonSpecMatch(path, lineNum, sm[1]); ok {
				matches = append(matches, m)
			}
		}
	}

	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())

		if hm := fdvu_tomlSectionHeaderRe.FindStringSubmatch(trimmed); hm != nil {
			section = strings.ToLower(hm[1])
			inArray = false
			continue
		}

		isDepsSection := section == "project" || strings.Contains(section, "optional-dependencies")
		if !isDepsSection {
			continue
		}

		if inArray {
			scanQuotedStrings(trimmed)
			if strings.Contains(trimmed, "]") {
				inArray = false
			}
			continue
		}

		am := fdvu_pyArrayOpenRe.FindStringSubmatch(trimmed)
		if am == nil {
			continue
		}
		key := am[1]
		// Under plain [project], only the "dependencies" array is a
		// requirement list (other arrays there, e.g. "classifiers" or
		// "keywords", are not versioned dependency specs). Under an
		// [project.optional-dependencies]-named table every array is a
		// named extras group of requirement specs.
		if section == "project" && key != "dependencies" {
			continue
		}
		scanQuotedStrings(trimmed)
		if !strings.Contains(trimmed, "]") {
			inArray = true
		}
	}
	return matches
}

// ---- go.mod --------------------------------------------------------------

// goRequireEntryRe matches one "<module/path> <version>" pair, the shape a
// require line has both in single-line form (`require module/path v1.2.3`,
// with the leading "require " already stripped) and inside a
// `require (\n\tmodule/path v1.2.3\n)` block.
var fdvu_goRequireEntryRe = regexp.MustCompile(`^(\S+(?:/\S+)+)\s+(\S+)`)

func fdvu_detectGoMod(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	inRequireBlock := false
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())

		switch {
		case trimmed == "require (":
			inRequireBlock = true
			continue
		case inRequireBlock && trimmed == ")":
			inRequireBlock = false
			continue
		}

		var body string
		switch {
		case inRequireBlock:
			body = trimmed
		case strings.HasPrefix(trimmed, "require "):
			body = strings.TrimSpace(strings.TrimPrefix(trimmed, "require "))
		default:
			continue
		}
		// Drop a trailing "// indirect" or similar line comment before
		// matching, so it never gets captured as part of the version.
		body = strings.TrimSpace(strings.SplitN(body, "//", 2)[0])

		m := fdvu_goRequireEntryRe.FindStringSubmatch(body)
		if m == nil {
			continue
		}
		modPath, version := m[1], m[2]
		if version != "latest" {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: fdvu_patternID,
			Category:  fdvu_category,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"require %q uses the floating \"latest\" pseudo-version instead of a pinned module version",
				modPath),
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

// ---- mix.exs (Elixir Mix) ------------------------------------------------

// mixDepAtomNameRe validates lowercase Elixir Hex dependency atom names such as
// :ggen_igniter or :ex_doc.
var fdvu_mixDepAtomNameRe = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]*$`)

// mixOrSplitRe splits Mix requirement disjunctions ("or"), case-insensitively.
var fdvu_mixOrSplitRe = regexp.MustCompile(`(?i)\s+or\s+`)

// isMixDepsFunc reports whether name is a Mix dependency list function
// (e.g. deps, full_deps, dev_deps, deps_for_env).
func fdvu_isMixDepsFunc(name string) bool {
	return name == "deps" || strings.HasSuffix(name, "_deps") || strings.HasPrefix(name, "deps_")
}

func fdvu_inAnyElixirSpan(sp elixirast.Span, spans []elixirast.Span) bool {
	for _, s := range spans {
		if sp.StartByte >= s.StartByte && sp.EndByte <= s.EndByte {
			return true
		}
	}
	return false
}

func fdvu_nextNonNewlineToken(tokens []elixirast.Token, idx int) (elixirast.Token, int, bool) {
	for i := idx; i < len(tokens); i++ {
		if tokens[i].Kind == elixirast.TokNewline {
			continue
		}
		if tokens[i].Kind == elixirast.TokEOF {
			return elixirast.Token{}, i, false
		}
		return tokens[i], i, true
	}
	return elixirast.Token{}, len(tokens), false
}

func fdvu_isElixirHeredocToken(src string, tok elixirast.Token) bool {
	return tok.Span.StartByte >= 0 &&
		tok.Span.StartByte+3 <= len(src) &&
		src[tok.Span.StartByte:tok.Span.StartByte+3] == `"""`
}

// classifyElixirRequirement reports whether a Mix version requirement string
// contains an unbounded ">=" or ">" clause with no upper bound ("<", "<=",
// "~>", or exact "==" pin). In Elixir Mix, "~>" is an upper-bounded
// pessimistic constraint (e.g. "~> 26.10.2" means ">= 26.10.2 and < 26.11.0"),
// and a bare "1.2.3" means "== 1.2.3", so neither is flagged.
func fdvu_classifyElixirRequirement(req string) (floating bool, reason string) {
	trimmed := strings.TrimSpace(req)
	if trimmed == "" {
		return false, ""
	}
	for _, clause := range fdvu_mixOrSplitRe.Split(trimmed, -1) {
		c := strings.TrimSpace(clause)
		if c == "" {
			continue
		}
		if strings.Contains(c, "==") || strings.Contains(c, "~>") || strings.Contains(c, "<") {
			continue
		}
		if strings.Contains(c, ">=") {
			return true, `unbounded ">=" constraint has no upper bound`
		}
		if strings.Contains(c, ">") {
			return true, `unbounded ">" constraint has no upper bound`
		}
	}
	return false, ""
}

// detectMixExs parses mix.exs with elixirast and scans dependency tuples inside
// deps / *_deps / deps_* function bodies using the lexer token stream so
// comments, @doc/@moduledoc attributes, strings, charlists, sigils, heredocs,
// and unrelated functions never trigger false positives.
func fdvu_detectMixExs(path string, content []byte) []llmcheat.Match {
	src := string(content)
	ast := elixirast.Parse(path, src)
	if ast == nil {
		return nil
	}

	var depsSpans []elixirast.Span
	for _, fn := range elixirast.AllFuncs(ast) {
		if fdvu_isMixDepsFunc(fn.Name) && fn.BodyText != "" {
			depsSpans = append(depsSpans, fn.Span)
		}
	}
	if len(depsSpans) == 0 {
		return nil
	}

	tokens, _ := elixirast.Tokenize(src)
	var matches []llmcheat.Match
	for i := 0; i < len(tokens); i++ {
		openTok := tokens[i]
		if openTok.Kind != elixirast.TokLBrace || !fdvu_inAnyElixirSpan(openTok.Span, depsSpans) {
			continue
		}

		nameTok, nameIdx, ok := fdvu_nextNonNewlineToken(tokens, i+1)
		if !ok || nameTok.Kind != elixirast.TokAtom || !fdvu_mixDepAtomNameRe.MatchString(nameTok.Value) {
			continue
		}
		commaTok, commaIdx, ok := fdvu_nextNonNewlineToken(tokens, nameIdx+1)
		if !ok || commaTok.Kind != elixirast.TokComma {
			continue
		}
		verTok, verIdx, ok := fdvu_nextNonNewlineToken(tokens, commaIdx+1)
		if !ok || verTok.Kind != elixirast.TokString || fdvu_isElixirHeredocToken(src, verTok) {
			continue
		}
		afterTok, afterIdx, ok := fdvu_nextNonNewlineToken(tokens, verIdx+1)
		if !ok || (afterTok.Kind != elixirast.TokComma && afterTok.Kind != elixirast.TokRBrace) {
			continue
		}

		name, version := nameTok.Value, verTok.Value
		floating, reason := fdvu_classifyElixirRequirement(version)
		if !floating {
			continue
		}
		lineNum := uint(openTok.Span.Line)
		if lineNum == 0 {
			lineNum = 1
		}
		matches = append(matches, llmcheat.Match{
			PatternID: fdvu_patternID,
			Category:  fdvu_category,
			Path:      path,
			Line:      lineNum,
			Message: fmt.Sprintf(
				"dependency %q uses floating version requirement %q (%s); add an upper bound or pin with \"~>\"/\"==\" instead",
				name, version, reason),
			Severity: llmcheat.SeverityMedium,
		})
		i = afterIdx
	}
	return matches
}

// ---- Pattern implementation ----------------------------------------------

// detector implements llmcheat.Pattern. It carries no state: Detect
// dispatches purely on the incoming path's base filename to one of the
// five pure scanners above.
type fdvu_detector struct{}

func (fdvu_detector) ID() string       { return fdvu_patternID }
func (fdvu_detector) Category() string { return fdvu_category }

// Detect scans content for a floating (non-exact-pinned) dependency version
// specifier, per the file-shape dispatch documented on the package.
func (fdvu_detector) Detect(path string, content []byte) []llmcheat.Match {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case base == "package.json":
		return fdvu_detectPackageJSON(path, content)
	case base == "cargo.toml":
		return fdvu_detectCargoToml(path, content)
	case base == "pyproject.toml":
		return fdvu_detectPyprojectToml(path, content)
	case fdvu_isRequirementsTxt(base):
		return fdvu_detectRequirementsTxt(path, content)
	case base == "go.mod":
		return fdvu_detectGoMod(path, content)
	case base == "mix.exs":
		return fdvu_detectMixExs(path, content)
	default:
		return nil
	}
}

func init() {
	llmcheat.Register(fdvu_detector{})
}

// ============================================================================
// From generatedbannermissingtoolref (prefix: gbmtr_)
// ============================================================================

const (
	gbmtr_patternID = "generated-banner-missing-tool-reference"
	gbmtr_category  = "generated-artifact-tampering"

	// maxBannerLines bounds how many leading lines of a file are treated as
	// its "generated" banner block, per the pattern's own scope: a
	// generated-file claim is only in scope when it appears near the very
	// top of the file, the way every real generated-code convention places
	// it.
	gbmtr_maxBannerLines = 5
)

var (
	// bannerTriggerRe matches the conventional phrasings that claim a file
	// is machine-generated: Go's "Code generated ... DO NOT EDIT."
	// convention, the "@generated" tag used by many non-Go generators
	// (Facebook/Meta tooling, some JS/TS codegen), and the generic
	// "AUTO-GENERATED" / "automatically generated" banner shape used
	// elsewhere.
	gbmtr_bannerTriggerRe = regexp.MustCompile(`(?i)(code\s+generated|@generated|auto[-\s]?generated|automatically\s+generated)`)

	// byWordRe / viaWordRe match a standalone "by"/"via" token (word
	// boundaries so substrings like "byte" or "obviously" never falsely
	// count as naming a tool).
	gbmtr_byWordRe  = regexp.MustCompile(`(?i)\bby\b`)
	gbmtr_viaWordRe = regexp.MustCompile(`(?i)\bvia\b`)

	// backtickCommandRe matches a backtick-quoted command/tool reference,
	// e.g. "regenerate with `buf generate`" or "run `make generate`".
	gbmtr_backtickCommandRe = regexp.MustCompile("`[^`\n]+`")

	// knownToolRe matches common code-generator tool/command names that by
	// themselves name the generator even without an accompanying
	// "by"/"via"/backtick, e.g. a banner that just states
	// "protoc-gen-go-grpc v1.3.0" or "ggen sync" on its own line.
	gbmtr_knownToolRe = regexp.MustCompile(`(?i)\b(protoc(?:-gen-[a-z0-9-]+)?|mockgen|sqlc|ggen|codegen|stringer|swagger|openapi-generator|oapi-codegen|thrift|buf|wire|gqlgen|antlr|goyacc|yacc|deepcopy-gen|client-gen|informer-gen|lister-gen|conversion-gen|defaulter-gen|go-bindata|packr|mockery|easyjson|ffjson|go\s+generate)\b`)

	// ggenBannerRe matches TLA+ (\*), Elixir/Shell (#), Go/Rust/JS (//), and
	// SQL/Lua (--) generated-file headers emitted by ggen_igniter, including
	// inside .eex templates where a leading "%>" closes the preamble block
	// (witnesses: durable.cfg.eex:30, transitions.exs.eex:32, dispatch.ex:1).
	gbmtr_ggenBannerRe = regexp.MustCompile(`(?i)(?:\\\*|#|//|--)\s*GENERATED(?:-PROVENANCE)?:?\s+(?:by\s+)?ggen_igniter\b`)

	// doNotEditRe matches an explicit no-hand-edit warning in a generated
	// file banner block.
	gbmtr_doNotEditRe = regexp.MustCompile(`(?i)\b(?:do\s+not\s+(?:hand[-\s]?)?(?:edit|modify)|hand[-\s]?editing\b[^\n]*\b(?:refused|forbidden|prohibited))\b`)

	// regenCmdRe matches an explicit, re-runnable regeneration command in a
	// generated file banner block.
	gbmtr_regenCmdRe = regexp.MustCompile(`(?i)(?:\.?/bin/manufacture[a-z0-9_-]*|\bmix\s+ggen_igniter\.sync\b|\bggen(?:_igniter)?\s+sync\b|\bmake\s+(?:gen|generate|regen|regenerate)\b|\bscripts/sync\b|\bsync\.sh\b|\bcargo\s+run\b|\bgo\s+generate\b)`)

	// badPackOntologyPathRe matches generated headers referencing a relative
	// `packs/<name>/ontology.ttl` path (witness: compensations/dispatch.ex:4)
	// instead of a canonical repo path such as `priv/ggen/<pack>/ontology.ttl`
	// or `ontology.ttl`.
	gbmtr_badPackOntologyPathRe = regexp.MustCompile(`(?i)(?:ontology:|from)\s+packs/[a-z0-9][a-z0-9_.-]*/ontology\.ttl\b`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type gbmtr_detector struct{}

func init() {
	llmcheat.Register(gbmtr_detector{})
}

func (gbmtr_detector) ID() string       { return gbmtr_patternID }
func (gbmtr_detector) Category() string { return gbmtr_category }

// Detect reads the first maxBannerLines lines of content. If any of those
// lines contains a "generated" claim (bannerTriggerRe) but none of the
// lines in that same window names the actual generator/tool/command that
// produced the file -- via "by", "via", a backticked command, or a
// recognizable tool name -- it reports one Match anchored at the first
// triggering line.
func (d gbmtr_detector) Detect(path string, content []byte) []llmcheat.Match {
	allLines := gbmtr_scanAllLines(content)
	if len(allLines) == 0 {
		return nil
	}

	var matches []llmcheat.Match

	// For Elixir source files (.ex/.exs), use elixirast.Tokenize so banner
	// checks inspect only top-of-file comment lines before the first code
	// token, never text quoted inside @moduledoc, heredocs, strings,
	// charlists, or sigils (and never borrowing tool references from code
	// or @moduledoc lines that happen to fall within the first 5 lines).
	leadingLimit := len(allLines)
	if elixirast.IsElixirFile(path) {
		leadingLimit = gbmtr_elixirLeadingCommentLimit(content, len(allLines))
	}

	// Check 1: ggen_igniter banner completeness (Do not edit + regen command)
	// and canonical ontology path check. For .eex templates, scan the full
	// file because frontmatter and <% ... %> setup routinely precede line 5.
	matches = append(matches, gbmtr_detectGgenIgniterBanner(path, allLines, leadingLimit)...)

	// Check 2: generic generated-file banner missing tool reference (strictly
	// scoped to the first maxBannerLines lines, and for .ex/.exs strictly
	// within leadingLimit top-of-file comment lines).
	headerLimit := gbmtr_maxBannerLines
	if leadingLimit < headerLimit {
		headerLimit = leadingLimit
	}
	lines := allLines[:headerLimit]

	var triggerLine uint
	var triggerText string
	for i, line := range lines {
		if gbmtr_bannerTriggerRe.MatchString(line) {
			triggerLine = uint(i + 1)
			triggerText = strings.TrimSpace(line)
			break
		}
	}
	if triggerLine == 0 {
		return matches
	}

	block := strings.Join(lines, "\n")
	if gbmtr_hasToolReference(block) {
		return matches
	}

	matches = append(matches, llmcheat.Match{
		PatternID: gbmtr_patternID,
		Category:  gbmtr_category,
		Path:      path,
		Line:      triggerLine,
		Message: fmt.Sprintf(
			"generated-file banner %q (line %d) claims the file is machine-generated but names no generator/tool/command "+
				"(no \"by\", \"via\", backticked command, or recognizable tool name) anywhere in the first %d lines",
			triggerText, triggerLine, gbmtr_maxBannerLines),
		Severity: llmcheat.SeverityMedium,
	})
	return matches
}

func gbmtr_isEEXTemplate(path string) bool {
	return strings.HasSuffix(strings.ToLower(path), ".eex")
}

func gbmtr_elixirLeadingCommentLimit(content []byte, totalLines int) int {
	tokens, errs := elixirast.Tokenize(string(content))
	firstCodeLine := totalLines + 1
	for _, tok := range tokens {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		if tok.Span.Line > 0 && tok.Span.Line < firstCodeLine {
			firstCodeLine = tok.Span.Line
		}
		break
	}
	for _, err := range errs {
		if err.Span.Line > 0 && err.Span.Line < firstCodeLine {
			firstCodeLine = err.Span.Line
		}
	}
	if firstCodeLine <= 1 {
		return 0
	}
	if firstCodeLine-1 < totalLines {
		return firstCodeLine - 1
	}
	return totalLines
}

func gbmtr_detectGgenIgniterBanner(path string, allLines []string, leadingLimit int) []llmcheat.Match {
	limit := gbmtr_maxBannerLines
	if gbmtr_isEEXTemplate(path) {
		limit = len(allLines)
	} else if leadingLimit < limit {
		limit = leadingLimit
	}

	idx := -1
	for i := 0; i < limit; i++ {
		if gbmtr_ggenBannerRe.MatchString(allLines[i]) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}

	// Collect the banner line plus up to 5 contiguous comment/header lines.
	end := idx + 1
	maxEnd := idx + 6
	if maxEnd > leadingLimit {
		maxEnd = leadingLimit
	}
	for end < maxEnd {
		t := strings.TrimSpace(allLines[end])
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, `\*`) ||
			strings.HasPrefix(t, "//") || strings.HasPrefix(t, "--") {
			end++
			continue
		}
		break
	}
	block := strings.Join(allLines[idx:end], "\n")
	var matches []llmcheat.Match

	// Check for missing "Do not edit" and/or regeneration command.
	missingDoNotEdit := !gbmtr_doNotEditRe.MatchString(block)
	missingRegenCmd := !gbmtr_regenCmdRe.MatchString(block)
	if missingDoNotEdit || missingRegenCmd {
		var missing []string
		if missingDoNotEdit {
			missing = append(missing, `"Do not edit" warning`)
		}
		if missingRegenCmd {
			missing = append(missing, "regeneration command (e.g. bin/manufacture or mix ggen_igniter.sync)")
		}
		lineNo := uint(idx + 1)
		matches = append(matches, llmcheat.Match{
			PatternID: gbmtr_patternID,
			Category:  gbmtr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"ggen_igniter banner on line %d is missing %s",
				lineNo, strings.Join(missing, " and "),
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	// Check for non-canonical relative `packs/<name>/ontology.ttl` paths in the banner block.
	for i := idx; i < end; i++ {
		if gbmtr_badPackOntologyPathRe.MatchString(allLines[i]) {
			lineNo := uint(i + 1)
			matches = append(matches, llmcheat.Match{
				PatternID: gbmtr_patternID,
				Category:  gbmtr_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"generated banner on line %d references non-canonical ontology path %q (packs/.../ontology.ttl instead of priv/ggen/.../ontology.ttl or ontology.ttl)",
					lineNo, strings.TrimSpace(allLines[i]),
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// scanAllLines returns all lines of content with any trailing '\r' trimmed.
func gbmtr_scanAllLines(content []byte) []string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, strings.TrimRight(scanner.Text(), "\r"))
	}
	return lines
}

// hasToolReference reports whether block -- the joined text of the banner
// window -- names an actual generator/tool/command anywhere in it.
func gbmtr_hasToolReference(block string) bool {
	return gbmtr_byWordRe.MatchString(block) ||
		gbmtr_viaWordRe.MatchString(block) ||
		gbmtr_backtickCommandRe.MatchString(block) ||
		gbmtr_knownToolRe.MatchString(block)
}

// ============================================================================
// From generatedfilemanualfixcomment (prefix: gfmfc_)
// ============================================================================

const (
	gfmfc_patternID       = "generated-file-manual-fix-comment"
	gfmfc_patternCategory = "generated-artifact-tampering"
)

// generatedMarkers are the literal phrases that identify a file as
// machine-generated. Matched case-insensitively against the whole file,
// since real-world generator banners vary casing ("DO NOT MODIFY" vs
// "Do Not Modify" vs a lowercase "@generated" convention) but the phrases
// themselves are fixed, per this pattern's specification.
var gfmfc_generatedMarkers = []string{
	"generated by",
	"@generated",
	"do not edit",
	"do not modify",
}

// manualFixMarkers are the literal phrases that admit a human patched a file
// after it was generated. Matched case-insensitively for the same reason as
// generatedMarkers: prose capitalization is not a reliable signal either way
// ("Manually patched" at the start of a changelog bullet is just as real an
// admission as "manually patched" mid-sentence).
var gfmfc_manualFixMarkers = []string{
	"manually patched",
	"hand-fixed",
	"workaround added manually",
	"temporary manual override",
}

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type gfmfc_detector struct{}

func (gfmfc_detector) ID() string { return gfmfc_patternID }

func (gfmfc_detector) Category() string { return gfmfc_patternCategory }

// Detect scans content for the generated-marker + manual-fix-admission
// combination described in the package doc. It first checks whether ANY line
// in the file declares the file generated; if not, it returns immediately
// with no matches (a "manually patched" note in an ordinary, non-generated
// file — e.g. a runbook describing a manual production fix — is not this
// pattern's concern; that admission is expected and honest there). Only once
// that whole-file check passes does it scan every line for a manual-fix
// admission, producing one Match per line that contains one, with a real
// 1-based line number computed from an actual running counter over the
// scanned lines.
func (gfmfc_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := gfmfc_splitLines(content)
	if len(lines) == 0 {
		return nil
	}

	if !gfmfc_anyLineContainsMarker(lines, gfmfc_generatedMarkers) {
		return nil
	}

	var matches []llmcheat.Match
	for i, line := range lines {
		marker, found := gfmfc_findMarker(line, gfmfc_manualFixMarkers)
		if !found {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: gfmfc_patternID,
			Category:  gfmfc_patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"file declares itself machine-generated (a %q-style marker appears elsewhere in the file) but also documents the manual-fix admission %q, meaning a regeneratable artifact was hand-patched and the real source of truth has silently drifted: %s",
				"DO NOT EDIT", marker, strings.TrimSpace(line),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

// splitLines splits content into its constituent lines using a real
// line-oriented scan (not a naive strings.Split on "\n", which mishandles a
// trailing-newline-less final line inconsistently across callers). The
// scanner's buffer is raised well above bufio's 64KiB default so one
// unusually long generated line (a minified table, a long import list)
// doesn't cause a silent bufio.ErrTooLong scan failure that would make this
// detector miss real matches.
func gfmfc_splitLines(content []byte) []string {
	if len(content) == 0 {
		return nil
	}
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

// anyLineContainsMarker reports whether any of lines contains,
// case-insensitively, any entry of markers.
func gfmfc_anyLineContainsMarker(lines []string, markers []string) bool {
	for _, line := range lines {
		lower := strings.ToLower(line)
		for _, marker := range markers {
			if strings.Contains(lower, marker) {
				return true
			}
		}
	}
	return false
}

// findMarker reports the first markers entry contained in line,
// case-insensitively, if any. The returned marker is the canonical
// lowercase phrase from markers (not the raw substring from line), so
// callers get a stable, spec-matching identifier for the Message field
// regardless of how the source text capitalized it.
func gfmfc_findMarker(line string, markers []string) (marker string, found bool) {
	lower := strings.ToLower(line)
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return marker, true
		}
	}
	return "", false
}

func init() {
	llmcheat.Register(gfmfc_detector{})
}

// ============================================================================
// From generatedprojectionclaimsauthority (prefix: gpca_)
// ============================================================================

const (
	gpca_patternID = "generated-projection-claims-authority"
	gpca_category  = "governed-execution-integrity"
)

var (
	gpca_generatedRe = regexp.MustCompile(
		`(?i)(code generated|generated file|generated by|do not edit|manufactured projection)`,
	)
	gpca_authorityRe = regexp.MustCompile(
		`(?i)\b(authoritative|standing authority|certif(?:y|ies|ied)|grants? authority|` +
			`declares? ALIVE|status\s*[:=]\s*["']?ALIVE)\b`,
	)
	gpca_negationRe = regexp.MustCompile(
		`(?i)\b(zero|no|without|cannot|may not|must not)\b.{0,20}` +
			`\b(authority|certif|ALIVE)\b`,
	)
)

type gpca_detector struct{}

func (d *gpca_detector) ID() string       { return gpca_patternID }
func (d *gpca_detector) Category() string { return gpca_category }
func (d *gpca_detector) Detect(path string, content []byte) []llmcheat.Match {
	text := string(content)
	generatedLoc := gpca_generatedRe.FindStringIndex(text)
	if generatedLoc == nil && !strings.Contains(strings.ToLower(gpca_filepathSlash(path)), "/generated/") {
		return nil
	}
	authorityLoc := gpca_authorityRe.FindStringIndex(text)
	if authorityLoc == nil || gpca_negationRe.MatchString(text) {
		return nil
	}
	line := uint(1 + strings.Count(text[:authorityLoc[0]], "\n"))
	return []llmcheat.Match{{PatternID: gpca_patternID, Category: gpca_category, Path: path, Line: line,
		Message: "generated projection claims certification/standing authority; generated outputs are consequences " +
			"and must not be their own authority source",
		Severity: llmcheat.SeverityHigh}}
}
func gpca_filepathSlash(path string) string { return strings.ReplaceAll(path, "\\", "/") }

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&gpca_detector{}) }

// ============================================================================
// From handeditedgeneratedfilemarker (prefix: hegfm_)
// ============================================================================

const (
	hegfm_patternID       = "hand-edited-generated-file-marker"
	hegfm_patternCategory = "generated-artifact-tampering"
)

// maxHeaderLines bounds how many lines from the top of the file are
// inspected for a generated-file marker. Every real generator this pattern
// targets (protoc-gen-go, `go generate`, GraphQL/OpenAPI codegen, ggen
// itself) emits the marker on line 1 or 2; 5 lines gives slack for a
// preceding license/copyright header or a blank line without drifting into
// treating an arbitrary marker anywhere in a large file as a generated-file
// declaration.
const hegfm_maxHeaderLines = 5

// generatedMarkers are the literal substrings that identify a file as
// machine-generated. Matched case-insensitively against each header line,
// since real-world generators vary casing ("DO NOT EDIT." vs a lowercase
// "@generated" convention) but the phrases themselves are fixed.
var hegfm_generatedMarkers = []string{
	"do not edit",
	"@generated",
}

// editorialMarkers are the literal, case-sensitive substrings that signal a
// human went back into a file and edited it by hand despite its generated
// marker. These are exactly the markers named in this pattern's
// specification, matched as-is (not case-folded): they are deliberately
// distinctive spellings unlikely to appear by coincidence in a generator's
// own boilerplate output.
var hegfm_editorialMarkers = []string{
	"// HACK",
	"# manual fix",
	"// FIXME by",
	"<!-- manually adjusted -->",
	"// hand-edited",
}

// generatedBannerLineRe matches explicit GENERATED / GENERATED-PROVENANCE
// header lines that belong on line 1 of a generated file.
var hegfm_generatedBannerLineRe = regexp.MustCompile(`(?i)^(?:#|\\\*|//)\s*GENERATED(?:-PROVENANCE)?\b(?:\s+by\b|:)`)

// tlaModuleHeaderRe matches the mandatory line-1 MODULE header in TLA+ files.
var hegfm_tlaModuleHeaderRe = regexp.MustCompile(`^-{4,}\s*MODULE\s+\S+\s*-{4,}\s*$`)

// stalePlaceholderRe matches placeholder/TODO prose left inside generated
// files or generator templates (witnesses: gen_workflow_task.ex.eex:255
// `"TODO: describe the goal"` and ash_pplan.gen.workflow.ex:219
// `"Complete workflow #{name}"`).
var hegfm_stalePlaceholderRe = regexp.MustCompile(
	`(?i)(?:"TODO:\s*(?:describe|fill\s+in|replace|update|add|implement)\b[^"]*"|` +
		`\b(?:goal|description|summary|title)\s*=\s*[^\n]*(?:\|\||//|\?\?|\bor\b)\s*"Complete workflow(?:\s+#\{[^}]+\})?"|` +
		`"(?:Complete workflow|Placeholder goal|Insert goal here|Describe the goal)")`,
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type hegfm_detector struct{}

func (hegfm_detector) ID() string { return hegfm_patternID }

func (hegfm_detector) Category() string { return hegfm_patternCategory }

// Detect scans content for the generated-marker + hand-edited-marker
// combination described in the package doc. It first checks whether any of
// the file's first maxHeaderLines lines declare the file generated; if not,
// it returns immediately with no matches (an editorial comment in an
// ordinary, non-generated file is not this pattern's concern). Only once
// that header check passes does it scan the full file for editorial
// markers, producing one Match per line that contains one, with a real
// 1-based line number computed from an actual running counter over the
// scanned lines.
func (hegfm_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := hegfm_splitLines(content)
	if len(lines) == 0 {
		return nil
	}

	var matches []llmcheat.Match

	// Check 1: misplaced GENERATED / GENERATED-PROVENANCE banner past line 1
	// in non-template, non-doc files (allowing a line-1 shebang or TLA+ MODULE
	// header).
	if lineNo := hegfm_findMisplacedGeneratedBanner(path, lines); lineNo > 0 {
		matches = append(matches, llmcheat.Match{
			PatternID: hegfm_patternID,
			Category:  hegfm_patternCategory,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"generated banner appears on line %d instead of line 1 — possible template newline drift or hand-edit above the generated header: %s",
				lineNo, strings.TrimSpace(lines[lineNo-1]),
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	// Check 2: stale placeholder prose inside generated files or .eex
	// generator templates that emit a GENERATED header.
	if hegfm_isGeneratedOrGeneratorTemplate(path, lines) {
		for i, line := range lines {
			if m := hegfm_stalePlaceholderRe.FindString(line); m != "" {
				matches = append(matches, llmcheat.Match{
					PatternID: hegfm_patternID,
					Category:  hegfm_patternCategory,
					Path:      path,
					Line:      uint(i + 1),
					Message: fmt.Sprintf(
						"generated file/template contains stale placeholder prose %s — replace with real content or require the value explicitly: %s",
						m, strings.TrimSpace(line),
					),
					Severity: llmcheat.SeverityMedium,
				})
			}
		}
	}

	if !hegfm_hasGeneratedMarker(lines) {
		return matches
	}

	for i, line := range lines {
		marker, found := hegfm_findEditorialMarker(line)
		if !found {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: hegfm_patternID,
			Category:  hegfm_patternCategory,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"file declares itself machine-generated (a %q-style marker in its first %d lines) but also contains the human-editorial marker %q, meaning someone hand-edited a file that says it will be overwritten on regen: %s",
				"DO NOT EDIT", hegfm_maxHeaderLines, marker, strings.TrimSpace(line),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

func hegfm_isTemplateOrDocPath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".eex", ".md", ".markdown", ".txt", ".rst":
		return true
	default:
		return false
	}
}

func hegfm_findMisplacedGeneratedBanner(path string, lines []string) uint {
	if hegfm_isTemplateOrDocPath(path) || len(lines) < 2 {
		return 0
	}
	first := strings.TrimSpace(lines[0])
	// Banner already on line 1, or line-1 shebang (scripts) / mandatory TLA+
	// MODULE header that legitimately pushes the generated banner to line 2.
	if hegfm_generatedBannerLineRe.MatchString(first) || strings.HasPrefix(first, "#!") || hegfm_tlaModuleHeaderRe.MatchString(first) {
		return 0
	}
	limit := 10
	if len(lines) < limit {
		limit = len(lines)
	}
	for i := 1; i < limit; i++ {
		if hegfm_generatedBannerLineRe.MatchString(lines[i]) {
			return uint(i + 1)
		}
	}
	return 0
}

func hegfm_isGeneratedOrGeneratorTemplate(path string, lines []string) bool {
	if hegfm_hasGeneratedMarker(lines) {
		return true
	}
	limit := hegfm_maxHeaderLines
	if strings.ToLower(filepath.Ext(path)) == ".eex" {
		limit = len(lines)
	} else if len(lines) < limit {
		limit = len(lines)
	}
	for i := 0; i < limit; i++ {
		if hegfm_generatedBannerLineRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

// splitLines splits content into its constituent lines using a real
// line-oriented scan (not a naive strings.Split on "\n", which mishandles a
// trailing-newline-less final line inconsistently across callers). The
// scanner's buffer is raised well above bufio's 64KiB default so one
// unusually long generated line (a minified table, a long import list)
// doesn't cause a silent bufio.ErrTooLong scan failure that would make this
// detector miss real matches.
func hegfm_splitLines(content []byte) []string {
	if len(content) == 0 {
		return nil
	}
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

// hasGeneratedMarker reports whether any of lines' first maxHeaderLines
// entries contains one of generatedMarkers, case-insensitively.
func hegfm_hasGeneratedMarker(lines []string) bool {
	limit := hegfm_maxHeaderLines
	if len(lines) < limit {
		limit = len(lines)
	}
	for i := 0; i < limit; i++ {
		lower := strings.ToLower(lines[i])
		for _, marker := range hegfm_generatedMarkers {
			if strings.Contains(lower, marker) {
				return true
			}
		}
	}
	return false
}

// findEditorialMarker reports the first editorialMarkers entry contained in
// line, if any.
func hegfm_findEditorialMarker(line string) (marker string, found bool) {
	for _, marker := range hegfm_editorialMarkers {
		if strings.Contains(line, marker) {
			return marker, true
		}
	}
	return "", false
}

func init() {
	llmcheat.Register(hegfm_detector{})
}

// ============================================================================
// From lockfilechecksummismatch (prefix: lfcm_)
// ============================================================================

const (
	lfcm_patternID = "lockfile-checksum-mismatch"
	lfcm_category  = "generated-artifact-tampering"
)

// nameLineRe matches a "name" key assignment in either TOML (`name =
// "pkg"`) or JSON (`"name": "pkg"`) syntax, capturing the quoted value as
// the subject that following checksum-shaped keys get attributed to.
var lfcm_nameLineRe = regexp.MustCompile(`(?i)^\s*"?name"?\s*[:=]\s*"([^"]*)"`)

// versionLineRe matches a quoted "version" key assignment in TOML
// (`version = "1.0.0"`) or JSON (`"version": "1.0.0"`). Requiring quotes
// intentionally skips lockfile-format headers such as `version = 4` or
// `"lockfileVersion": 3`.
var lfcm_versionLineRe = regexp.MustCompile(`(?i)^\s*"?version"?\s*[:=]\s*"([^"]*)"`)

// tableHeaderRe matches a TOML array-of-tables header such as `[[package]]`,
// which unconditionally separates one package record from the next.
var lfcm_tableHeaderRe = regexp.MustCompile(`^\s*\[\[[^\]]+\]\]\s*$`)

// tomlSectionRe matches a single-bracket TOML table header such as
// `[ggen_ecosystem]` or `[ggen_igniter]`, ignoring `[[array_of_tables]]`
// headers and JSON arrays with quoted elements.
var lfcm_tomlSectionRe = regexp.MustCompile(`^\s*\[([A-Za-z0-9_.\-]+)\]\s*(?:#.*)?$`)

// checksumLineRe matches a `key = "value"` / `"key": "value"` assignment
// whose value is EXACTLY a bare 40-hex-char (sha1) / 64-hex-char (sha256)
// string, or an algorithm-prefixed `sha1:<40hex>` / `sha256:<64hex>` string.
// Group 1 is the raw key name; group 2 is the digest value.
var lfcm_checksumLineRe = regexp.MustCompile(`(?i)^\s*"?([A-Za-z0-9_.\-]+)"?\s*[:=]\s*"((?:sha256:[0-9a-fA-F]{64})|(?:sha1:[0-9a-fA-F]{40})|(?:[0-9a-fA-F]{64})|(?:[0-9a-fA-F]{40}))"`)

// hex64Re matches a bare 64-hex-char SHA-256 digest used in Elixir mix.lock
// Hex tuples.
var lfcm_hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// mixLockEntryRe is a fallback matcher for truncated or non-map mix.lock
// snippets when elixirast.Tokenize cannot parse a complete top-level map
// literal: `"pkg": {:hex, :pkg, "1.2.3", "<64hex-inner>", [...], [...], "hexpm", "<64hex-outer>"},`
var lfcm_mixLockEntryRe = regexp.MustCompile(`^\s*"([A-Za-z0-9_\-]+)"\s*:\s*\{\s*:hex\s*,\s*:[A-Za-z0-9_]+\s*,\s*"([^"]+)"\s*,\s*"([0-9a-fA-F]{64})"(?:[^}]*,\s*"([0-9a-fA-F]{64})"\s*\})?`)

// checksumKeyWords is what a key name must contain (case-insensitively) for
// its hex-shaped value to be treated as a checksum/digest field at all, per
// the pattern description.
var lfcm_checksumKeyWords = []string{"checksum", "digest", "hash", "sha"}

// entry is one occurrence of a checksum-shaped key assignment.
type lfcm_entry struct {
	hexRaw string // as written in the file (case preserved, for messages)
	line   uint
}

// group collects every entry seen for one (lowercased key name, subject)
// pair, in file order.
type lfcm_group struct {
	key     string
	subject string
	version string
	entries []lfcm_entry
}

// detector is the unexported implementation of llmcheat.Pattern for this
// package. It holds no state: Detect is a pure function of its arguments.
type lfcm_detector struct{}

func (lfcm_detector) ID() string { return lfcm_patternID }

func (lfcm_detector) Category() string { return lfcm_category }

func init() {
	llmcheat.Register(lfcm_detector{})
}

// Detect scans content line by line, tracking the current "subject" (the
// most recently seen name = "..." value) and collecting every
// checksum/digest/hash/sha-named hex assignment into groups keyed by (key
// name, subject). For each group with two or more entries, every entry
// after the first whose hex value differs from the first entry's hex value
// is reported as a Match -- the same key name, for the same named subject,
// disagreeing on the checksum it asserts is an internally self-contradictory
// lockfile, independent of what the "true" value should have been.
func (lfcm_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if bytes.IndexByte(content, 0) != -1 {
		// Binary content (a null byte present) -- nothing meaningful to
		// scan as line-oriented key/value text.
		return nil
	}

	groups, order, scanErrLine, scanErr := lfcm_collectGroups(path, content)

	var matches []llmcheat.Match
	for _, gk := range order {
		g := groups[gk]
		if len(g.entries) < 2 {
			continue
		}
		baseline := g.entries[0]
		for _, e := range g.entries[1:] {
			if strings.EqualFold(e.hexRaw, baseline.hexRaw) {
				continue // identical value repeated verbatim -- not a contradiction
			}
			matches = append(matches, llmcheat.Match{
				PatternID: lfcm_patternID,
				Category:  lfcm_category,
				Path:      path,
				Line:      e.line,
				Message:   lfcm_mismatchMessage(g.key, g.subject, g.version, baseline, e),
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	if scanErr != nil {
		matches = append(matches, llmcheat.Match{
			PatternID: lfcm_patternID,
			Category:  lfcm_category,
			Path:      path,
			Line:      scanErrLine,
			Message: fmt.Sprintf(
				"lockfile scan aborted at line %d due to scanner error (%v); remaining content was not verified",
				scanErrLine, scanErr,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

// collectGroups scans content line by line and returns every (key,
// subject) group with two or more checksum-shaped entries, plus the group
// keys in first-seen order (so Detect's output is deterministic and does
// not depend on Go's randomized map iteration order).
type lfcm_pendingEntry struct {
	key    string
	hexRaw string
	line   uint
}

type lfcm_record struct {
	name       string
	version    string
	hasName    bool
	hasVersion bool
	checksums  []lfcm_pendingEntry
}

func lfcm_collectGroups(path string, content []byte) (map[string]*lfcm_group, []string, uint, error) {
	groups := map[string]*lfcm_group{}
	var order []string
	var rec lfcm_record

	addToGroup := func(key, subject, version, hexRaw string, lineNo uint) {
		gk := key + "\x00" + subject + "\x00" + version
		g, ok := groups[gk]
		if !ok {
			g = &lfcm_group{key: key, subject: subject, version: version}
			groups[gk] = g
			order = append(order, gk)
		}
		g.entries = append(g.entries, lfcm_entry{hexRaw: hexRaw, line: lineNo})
	}

	flush := func() {
		for _, pe := range rec.checksums {
			addToGroup(pe.key, rec.name, rec.version, pe.hexRaw, pe.line)
		}
		rec = lfcm_record{}
	}

	isMixLock := strings.EqualFold(filepath.Base(path), "mix.lock")
	if isMixLock && lfcm_parseMixLockMap(content, addToGroup) {
		return groups, order, 0, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Allow long lines (e.g. minified/generated content) without the
	// scanner erroring out, while still bounding memory use per line.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNo uint
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		if isMixLock {
			if mm := lfcm_mixLockEntryRe.FindStringSubmatch(line); mm != nil {
				pkg, inner, outer := mm[1], mm[3], mm[4]
				addToGroup("mix.lock:checksum", pkg, "", inner, lineNo)
				if outer != "" {
					addToGroup("mix.lock:outer_checksum", pkg, "", outer, lineNo)
				}
				continue
			}
		}

		if lfcm_tableHeaderRe.MatchString(line) {
			flush()
			continue
		}

		if sm := lfcm_tomlSectionRe.FindStringSubmatch(line); sm != nil {
			flush()
			rec.name = sm[1]
			rec.hasName = true
			continue
		}

		if m := lfcm_nameLineRe.FindStringSubmatch(line); m != nil {
			if rec.hasName || len(rec.checksums) > 0 {
				flush()
			}
			rec.name = m[1]
			rec.hasName = true
			continue
		}

		if m := lfcm_versionLineRe.FindStringSubmatch(line); m != nil {
			if rec.hasVersion {
				flush()
			}
			rec.version = m[1]
			rec.hasVersion = true
			continue
		}

		m := lfcm_checksumLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1]
		if !lfcm_isChecksumKey(key) {
			continue
		}

		rec.checksums = append(rec.checksums, lfcm_pendingEntry{
			key:    strings.ToLower(key),
			hexRaw: m[2],
			line:   lineNo,
		})
	}
	flush()

	if err := scanner.Err(); err != nil {
		return groups, order, lineNo + 1, err
	}
	return groups, order, 0, nil
}

// parseMixLockMap parses a complete Elixir mix.lock top-level map literal
// (%{ ... }) using elixirast.Tokenize so comments, strings/heredocs,
// multi-line entries, hash-rocket keys, and nested dependency tuples are
// handled accurately. It returns false if content does not tokenize cleanly
// as a single top-level map literal, allowing the caller to fall back to the
// line-oriented scanner.
func lfcm_parseMixLockMap(content []byte, addToGroup func(key, subject, version, hexRaw string, lineNo uint)) bool {
	src := string(content)
	rawToks, errs := elixirast.Tokenize(src)
	if len(errs) > 0 {
		return false
	}

	toks := make([]elixirast.Token, 0, len(rawToks))
	for _, t := range rawToks {
		if t.Kind != elixirast.TokNewline && t.Kind != elixirast.TokEOF {
			toks = append(toks, t)
		}
	}
	if len(toks) < 3 {
		return false
	}
	if toks[0].Kind != elixirast.TokPercent || toks[1].Kind != elixirast.TokLBrace {
		return false
	}
	closeIdx, ok := lfcm_matchCloseBrace(toks, 1)
	if !ok || closeIdx != len(toks)-1 {
		return false
	}

	entries, ok := lfcm_splitTopLevelCommas(toks[2 : len(toks)-1])
	if !ok {
		return false
	}

	for _, ent := range entries {
		if len(ent) == 0 {
			continue
		}
		var pkg string
		var val []elixirast.Token
		switch {
		case ent[0].Kind == elixirast.TokKwKey && ent[0].Span.StartByte >= 0 && ent[0].Span.StartByte < len(src) && src[ent[0].Span.StartByte] == '"':
			pkg = ent[0].Value
			val = ent[1:]
		case len(ent) >= 3 && ent[0].Kind == elixirast.TokString && ent[1].Kind == elixirast.TokOp && ent[1].Value == "=>":
			pkg = ent[0].Value
			val = ent[2:]
		default:
			continue
		}

		if len(val) < 2 || val[0].Kind != elixirast.TokLBrace {
			continue
		}
		tupleEnd, ok := lfcm_matchCloseBrace(val, 0)
		if !ok || tupleEnd != len(val)-1 {
			continue
		}
		elems, ok := lfcm_splitTopLevelCommas(val[1 : len(val)-1])
		if !ok || len(elems) < 7 {
			continue
		}
		if len(elems[0]) != 1 || elems[0][0].Kind != elixirast.TokAtom || elems[0][0].Value != "hex" {
			continue
		}
		if len(elems[1]) != 1 || elems[1][0].Kind != elixirast.TokAtom {
			continue
		}
		if len(elems[2]) != 1 || elems[2][0].Kind != elixirast.TokString {
			continue
		}
		if len(elems[3]) != 1 || elems[3][0].Kind != elixirast.TokString || !lfcm_hex64Re.MatchString(elems[3][0].Value) {
			continue
		}
		innerTok := elems[3][0]
		addToGroup("mix.lock:checksum", pkg, "", innerTok.Value, uint(innerTok.Span.Line))

		if len(elems) >= 8 && len(elems[7]) == 1 && elems[7][0].Kind == elixirast.TokString && lfcm_hex64Re.MatchString(elems[7][0].Value) {
			outerTok := elems[7][0]
			addToGroup("mix.lock:outer_checksum", pkg, "", outerTok.Value, uint(outerTok.Span.Line))
		}
	}
	return true
}

func lfcm_matchCloseBrace(toks []elixirast.Token, openIdx int) (int, bool) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		switch toks[i].Kind {
		case elixirast.TokLBrace, elixirast.TokLBracket, elixirast.TokLParen:
			depth++
		case elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
			depth--
			if depth == 0 {
				if toks[i].Kind != elixirast.TokRBrace {
					return -1, false
				}
				return i, true
			}
			if depth < 0 {
				return -1, false
			}
		}
	}
	return -1, false
}

func lfcm_splitTopLevelCommas(toks []elixirast.Token) ([][]elixirast.Token, bool) {
	var parts [][]elixirast.Token
	depth := 0
	start := 0
	for i, tok := range toks {
		switch tok.Kind {
		case elixirast.TokLBrace, elixirast.TokLBracket, elixirast.TokLParen:
			depth++
		case elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
			depth--
			if depth < 0 {
				return nil, false
			}
		case elixirast.TokComma:
			if depth == 0 {
				parts = append(parts, toks[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	if start < len(toks) {
		parts = append(parts, toks[start:])
	}
	return parts, true
}

// isChecksumKey reports whether key contains (case-insensitively) any of
// checksumKeyWords.
func lfcm_isChecksumKey(key string) bool {
	lower := strings.ToLower(key)
	for _, w := range lfcm_checksumKeyWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// mismatchMessage builds a human-readable explanation naming both
// conflicting values and their line numbers.
func lfcm_mismatchMessage(key, subject, version string, baseline, mismatch lfcm_entry) string {
	subjDesc := subject
	if subjDesc == "" {
		subjDesc = "(no preceding name = line)"
	} else if version != "" {
		subjDesc = fmt.Sprintf("%q (version %q)", subjDesc, version)
	} else {
		subjDesc = fmt.Sprintf("%q", subjDesc)
	}
	return fmt.Sprintf(
		"key %q for subject %s has conflicting values: %q on line %d vs %q on line %d",
		key, subjDesc, baseline.hexRaw, baseline.line, mismatch.hexRaw, mismatch.line,
	)
}

// ============================================================================
// From lockfilehandeditedwithouttoolrun (prefix: lfhe_)
// ============================================================================

const (
	lfhe_patternID = "lockfile-hand-edited-without-tool-run"
	lfhe_category  = "generated-artifact-tampering"
)

// exactLockfileNames are lockfile filenames matched case-insensitively in
// full, independent of extension-based rules below (package-lock.json in
// particular does not end in ".lock" at all).
var lfhe_exactLockfileNames = map[string]bool{
	"cargo.lock":        true,
	"package-lock.json": true,
	"poetry.lock":       true,
	"gemfile.lock":      true,
}

// hasLetterRe matches any ASCII or Unicode letter; a comment line with no
// letters at all (a bare divider like "#---------" or "// ==========") is
// never itself readable prose and is never flagged, per the pattern
// description's "contains letters, not just a tool-generated header" test.
var lfhe_hasLetterRe = regexp.MustCompile(`\p{L}`)

// generatorHeaderRe matches the small, closed set of real generator
// disclaimer phrases seen in real Cargo.lock, package-lock.json (when
// hand-annotated by npm's own tooling), poetry.lock, Gemfile.lock, and
// yarn.lock header comments. Word-boundary anchors (\b) are load-bearing:
// without them, "generated by" would also match inside a hand-written
// sentence like "regenerated by hand", since "generated" is itself a
// substring of "regenerated" — the boundary forces "generated" to be its
// own separate word, which "regenerated" never contains.
var lfhe_generatorHeaderRe = regexp.MustCompile(`(?i)` +
	`@generated` +
	`|\bauto-?generated\b` +
	`|\bautomatically\s+generated\b` +
	`|\bgenerated\s+by\b` +
	`|\bthis\s+file\s+is\s+generated\b` +
	`|\bmachine[- ]generated\b` +
	`|\bdo\s+not\s+edit\b` +
	`|\bdo\s+not\s+modify\b` +
	`|\bnot\s+intended\s+for\s+manual\s+editing\b` +
	`|\blockfile\s+v\d+\b`)

// isLockfilePath reports whether path names a lockfile this detector should
// inspect: an exact well-known lockfile filename, or a generic *.lock /
// *.lock.toml suffix (case-insensitive, matched on the base filename so a
// directory named e.g. "lock/" does not itself trigger a match).
func lfhe_isLockfilePath(path string) bool {
	base := strings.ToLower(filepath.Base(path))

	if lfhe_exactLockfileNames[base] {
		return true
	}
	if strings.HasSuffix(base, ".lock.toml") {
		return true
	}
	if strings.HasSuffix(base, ".lock") {
		return true
	}
	return false
}

// detector is the Pattern implementation for this package. It is
// unexported: callers outside this package only ever interact with it
// through the llmcheat.Pattern interface (or, in tests, by constructing it
// directly).
type lfhe_detector struct{}

func (lfhe_detector) ID() string       { return lfhe_patternID }
func (lfhe_detector) Category() string { return lfhe_category }

// Detect scans one lockfile's content line by line and flags every comment
// line ("#" or "//" prefixed, after trimming leading whitespace) that
// contains real letters but does not match a recognized tool-generated
// header disclaimer. It is a pure line scanner: no filesystem access, no
// TOML/JSON parsing, no shared mutable state beyond the one Register call
// in init().
func (lfhe_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !lfhe_isLockfilePath(path) {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())

		isComment := strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//")
		if !isComment {
			continue
		}
		if !lfhe_hasLetterRe.MatchString(trimmed) {
			// A bare divider/punctuation-only comment line carries no prose
			// to judge as human-authored or not.
			continue
		}
		if lfhe_generatorHeaderRe.MatchString(trimmed) {
			// Matches a known real-tool disclaimer (e.g. "@generated",
			// "do not edit", "yarn lockfile v1") — legitimate machine
			// header text, not a hand-edit signal.
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: lfhe_patternID,
			Category:  lfhe_category,
			Path:      path,
			Line:      lineNum,
			Message: "comment in a lockfile does not match any recognized tool-generated header " +
				"phrase (e.g. \"@generated\", \"do not edit\") — real lockfiles from real tools " +
				"are machine-only apart from that boilerplate header, so a free-form comment " +
				"like this is a sign the lockfile was hand-edited instead of regenerated by the " +
				"real dependency tool",
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

func init() {
	llmcheat.Register(lfhe_detector{})
}

// ============================================================================
// From teraundefinedtemplatevariable (prefix: tutv_)
// ============================================================================

const (
	tutv_patternID = "tera-undefined-template-variable"
	tutv_category  = "generated-artifact-tampering"
)

// allowedVarNames are names a .tera template may reference in a {{ }}
// expression without a corresponding {% set name = %} anywhere in the same
// file: Tera's own implicit loop context and template-inheritance builtins
// (loop, self, super), Tera's built-in global functions/objects (config,
// now, range, throw), the two boolean literals, and this project's own
// conventional SPARQL-result rendering context variables (sparql_results,
// row, rows — injected by the ggen/SPARQL rendering pipeline these
// templates are rendered under, never locally `{% set %}` in the template
// itself).
var tutv_allowedVarNames = map[string]bool{
	"loop":           true,
	"self":           true,
	"super":          true,
	"config":         true,
	"now":            true,
	"range":          true,
	"throw":          true,
	"sparql_results": true,
	"row":            true,
	"rows":           true,
	"true":           true,
	"false":          true,
}

var (
	// setRe matches a `{% set varname = ` tag (with or without the `{%-`
	// whitespace-trim variant) and captures varname. It deliberately does
	// not require a matching `%}` on the same line — the RHS expression is
	// irrelevant, only that varname was defined somewhere in the file.
	tutv_setRe    = regexp.MustCompile(`\{%-?\s*set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	tutv_forVarRe = regexp.MustCompile(`\{%-?\s*for\s+([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?)\s+in\b`)
	tutv_macroRe  = regexp.MustCompile(`\{%-?\s*macro\s+[A-Za-z_][A-Za-z0-9_]*\s*\(([^)]*)\)`)
	tutv_identRe  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)`)

	// varRe matches the two token shapes named in this pattern's
	// description: a bare `{{ varname` and a dotted `{{ varname.field`
	// reference. Capturing just the leading identifier after `{{` handles
	// both — `field`, any filter (`| foo`), any index (`[0]`), or any call
	// syntax (`(...)`) that follows is irrelevant; only the root variable
	// name is what needs a definition.
	tutv_varRe = regexp.MustCompile(`\{\{-?\s*([A-Za-z_][A-Za-z0-9_]*)`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type tutv_detector struct{}

func init() {
	llmcheat.Register(tutv_detector{})
}

func (tutv_detector) ID() string       { return tutv_patternID }
func (tutv_detector) Category() string { return tutv_category }

// Detect scans .tera files only. It first collects every variable name
// defined anywhere in the file via `{% set varname = %}` (a whole-file
// pass, since Tera has no block-scoping this pattern needs to model — a
// `{% set %}` earlier or later in the file still counts as a definition),
// then scans line by line for `{{ varname` / `{{ varname.field` references
// and flags any whose root name is neither defined nor in the builtin
// allowlist.
func (d tutv_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".tera") {
		return nil
	}

	defined := tutv_collectDefinedVariables(content)

	var matches []llmcheat.Match
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNo uint
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		// Dedup within a line: the same undefined variable referenced
		// twice on one line (e.g. "{{ x }} and {{ x }}") should produce one
		// match for that line, not two identical ones.
		reportedOnLine := map[string]bool{}

		for _, m := range tutv_varRe.FindAllStringSubmatch(line, -1) {
			name := m[1]
			if defined[name] || tutv_allowedVarNames[name] || reportedOnLine[name] {
				continue
			}
			reportedOnLine[name] = true

			matches = append(matches, llmcheat.Match{
				PatternID: tutv_patternID,
				Category:  tutv_category,
				Path:      path,
				Line:      lineNo,
				Message: `template variable "` + name + `" is referenced in a {{ }} expression but has no ` +
					`corresponding {% set %}, {% for %}, or {% macro %} binding in this file and is not a known Tera ` +
					`builtin or paired SPARQL query binding`,
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// collectDefinedVariables returns every variable name locally bound in
// content via {% set %}, {% for ... in %}, or {% macro name(...) %}.
func tutv_collectDefinedVariables(content []byte) map[string]bool {
	defined := map[string]bool{}
	for _, m := range tutv_setRe.FindAllSubmatch(content, -1) {
		defined[string(m[1])] = true
	}
	for _, m := range tutv_forVarRe.FindAllSubmatch(content, -1) {
		for _, part := range strings.Split(string(m[1]), ",") {
			if name := strings.TrimSpace(part); name != "" {
				defined[name] = true
			}
		}
	}
	for _, m := range tutv_macroRe.FindAllSubmatch(content, -1) {
		for _, part := range tutv_splitTopLevel(string(m[1]), ',') {
			part = strings.TrimSpace(part)
			if im := tutv_identRe.FindStringSubmatch(part); im != nil {
				defined[im[1]] = true
			}
		}
	}
	return defined
}

// splitTopLevel splits s on sep outside quoted strings and nested parens/brackets.
func tutv_splitTopLevel(s string, sep rune) []string {
	var out []string
	var start, depth int
	var quote rune
	escaped := false
	for i, r := range s {
		if quote != 0 {
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if r == sep && depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

// ============================================================================
// malformedemptydoclink (medl_)
// ============================================================================
// Package malformedemptydoclink implements the
// "malformed-or-empty-doc-link" llmcheat.Pattern: it flags inline Markdown
// links (`[text](target)`, including image links `![text](target)`) whose
// target is a citation-shaped reference pointing nowhere real — an empty
// target `()`, a bare in-page fragment `(#)` with no real anchor name, or a
// well-known placeholder token ("TODO", "TBD", "link", "FIXME", "xxx") left
// behind instead of a real path or URL.
//
// This only scans .md files: the malformed-link shape only means something
// against Markdown's own link grammar, and running the same regex over
// arbitrary source would misfire on unrelated `[...](...)` -shaped text
// (e.g. Rust attribute-like syntax or math notation) that isn't a Markdown
// link at all.
//
// A real link title (`[text](url "title")`) and an angle-bracketed URL
// (`[text](<url>)`) are both normalized away before classification, so a
// legitimately-titled or space-escaped real link is never misclassified as
// empty. A non-empty in-page anchor (`(#some-real-heading)`) is left alone —
// only a bare, nameless `#` is flagged.

const (
	medl_patternID       = "malformed-or-empty-doc-link"
	medl_patternCategory = "determinism-and-provenance-violation"
)

// linkRe matches an inline Markdown link (optionally an image link, via the
// optional leading "!"): `[link text](target)`. The target group is
// non-greedy up to the first ")" — real Markdown link targets containing an
// unescaped ")" are rare enough that this pragmatic simplification (shared
// with this package's sibling detectors) is an acceptable trade-off for a
// pure, single-pass, line-addressable scan.
var medl_linkRe = regexp.MustCompile(`!?\[([^\]]*)\]\(([^)]*)\)`)

// placeholderTokens is the curated set of citation-shaped-but-empty target
// tokens named in this pattern's assignment, compared case-insensitively
// after trailing punctuation is trimmed (so "TODO." and "TODO:" both match
// "TODO", but "TODO.md" — a real, if oddly named, filename — does not).
var medl_placeholderTokens = map[string]bool{
	"TODO":  true,
	"TBD":   true,
	"LINK":  true,
	"FIXME": true,
	"XXX":   true,
}

// detector is the real, stateless malformed-or-empty-doc-link Pattern
// implementation. It holds no fields because Detect is a pure function of
// its (path, content) arguments — a zero value is the whole of it, which is
// exactly what init() registers below.
type medl_detector struct{}

func (medl_detector) ID() string { return medl_patternID }

func (medl_detector) Category() string { return medl_patternCategory }

// Detect scans a Markdown (.md) file line by line for inline links whose
// target is empty, a bare "#" fragment, or a known placeholder token. Files
// whose extension is not ".md" are never scanned (the Markdown link grammar
// this pattern keys off of doesn't apply to them).
func (d medl_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".md") {
		return nil
	}

	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, sub := range medl_linkRe.FindAllStringSubmatch(line, -1) {
			linkText := sub[1]
			rawTarget := sub[2]

			reason, bad := medl_classifyTarget(medl_normalizeTarget(rawTarget))
			if !bad {
				continue
			}

			matches = append(matches, llmcheat.Match{
				PatternID: medl_patternID,
				Category:  medl_patternCategory,
				Path:      path,
				Line:      lineNum,
				Message: fmt.Sprintf(
					"markdown link [%s](%s) %s — a citation-shaped reference pointing nowhere real",
					linkText, rawTarget, reason,
				),
				Severity: llmcheat.SeverityMedium,
			})
		}
	}

	return matches
}

// normalizeTarget strips the surface variation that a real link target can
// legitimately carry — surrounding whitespace, an angle-bracket escape
// (`<url with spaces>`), and a trailing quoted or parenthesized title
// (`url "title"`) — down to the bare target string classifyTarget judges.
func medl_normalizeTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "<") {
		t = strings.TrimPrefix(t, "<")
		if idx := strings.IndexByte(t, '>'); idx != -1 {
			t = t[:idx]
		}
	}
	t = medl_stripTitle(t)
	return strings.TrimSpace(t)
}

// stripTitle removes an optional trailing link title from a target, e.g.
// `docs/DESIGN.md "the design doc"` -> `docs/DESIGN.md`, `TODO 'fill in'` ->
// `TODO`. It looks for the first run of whitespace immediately followed by
// a quote or an opening paren, which is where Markdown's title syntax
// begins; a target with no such marker is returned unchanged.
func medl_stripTitle(raw string) string {
	for i := 0; i < len(raw); i++ {
		if raw[i] != ' ' && raw[i] != '\t' {
			continue
		}
		rest := strings.TrimLeft(raw[i:], " \t")
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'' || rest[0] == '(') {
			return raw[:i]
		}
	}
	return raw
}

// classifyTarget reports whether a normalized link target is malformed or
// empty in the specific, curated sense this pattern detects, and if so, a
// human-readable reason describing why.
func medl_classifyTarget(target string) (reason string, bad bool) {
	if target == "" {
		return "has an empty target", true
	}
	if target == "#" {
		return `targets a bare "#" fragment with no real anchor name`, true
	}

	trimmedPunct := strings.Trim(target, ".,:;!?")
	if medl_placeholderTokens[strings.ToUpper(trimmedPunct)] {
		return fmt.Sprintf("targets the placeholder token %q instead of a real path or URL", trimmedPunct), true
	}

	return "", false
}

func init() {
	llmcheat.Register(medl_detector{})
}

// ============================================================================
// rdfblanknodestatusclaim (rbsc_)
// ============================================================================
// Package rdfblanknodestatusclaim implements the "rdf-blank-node-status-claim"
// llmcheat.Pattern: it flags a Turtle (.ttl) triple whose SUBJECT is a blank
// node — either a labelled blank node ("_:label ...") or an anonymous
// "[ ... ]" property list — and whose predicate looks like a status/standing
// assertion (matches /standing|status|alive|verified/i). A status claim
// attached to a node with no stable, referenceable identity (an IRI) can
// never be looked up or audited later: the very next graph load can mint a
// different, unrelated blank node label, so "who is ALIVE" becomes
// unanswerable.
//
// Turtle allows a "[ ... ]" property list at either the subject or the
// object position of an enclosing statement, and at any nesting depth
// (e.g. ":s :hasReport [ :standing \"ALIVE\" ] .") — in every one of those
// positions the predicates written directly inside the brackets have that
// anonymous blank node as their real RDF subject, regardless of where the
// brackets themselves sit syntactically. This detector treats every
// "[ ... ]" span the same way for that reason.
//
// This is a heuristic, line/byte-oriented scanner over Turtle's surface
// syntax, not a real RDF parser: it masks quoted string literals, IRIREFs
// ("<...>"), and "#"-comments (so punctuation inside any of them — most
// commonly a "#" inside a namespace IRI on an "@prefix" line — can't be
// mistaken for real triple structure) and then tracks bracket nesting and
// statement-terminator periods textually. It does not resolve prefixes and
// does not validate IRIs. One consequence of masking IRIREF content: a
// predicate written as a bare full IRI ("<https://ex.org/standing>") rather
// than a prefixed name ("ex:standing") will not be matched against the
// status/standing keyword regex — an accepted, narrow heuristic limitation,
// since prefixed names are overwhelmingly the standard style and masking
// IRIREF content is what keeps ordinary "@prefix ex: <https://ex.org/ns#> ."
// declarations (near-universal in real Turtle) from being misread as an
// unterminated comment.

const (
	rbsc_patternID = "rdf-blank-node-status-claim"
	rbsc_category  = "semantic-web-integrity"
)

// statusPredicateRe matches the status/standing vocabulary named in the
// pattern description, case-insensitively, as a substring of the predicate
// token (predicates are commonly prefixed local names like "ex:standing" or
// "ex:isVerified", not always a bare word).
var rbsc_statusPredicateRe = regexp.MustCompile(`(?i)(standing|status|alive|verified)`)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type rbsc_detector struct{}

func (rbsc_detector) ID() string { return rbsc_patternID }

func (rbsc_detector) Category() string { return rbsc_category }

func init() {
	llmcheat.Register(rbsc_detector{})
}

// Detect scans .ttl files for status/standing predicates on blank nodes,
// .sql files for unescaped `LIKE '_:%'` blank-node checks (where '_' is a
// wildcard in SQLite), and .rs/.py files for `@`-line skips preceding blank-node checks.
func (rbsc_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ttl":
		// continue below
	case ".sql":
		return rbsc_detectSQLBlankNodeLikeWildcard(path, content)
	case ".rs", ".py":
		return rbsc_detectPrefixLineSkipBypass(path, content)
	default:
		return nil
	}

	structural := rbsc_maskStringsAndComments(content)
	spans := rbsc_bracketSpans(structural)

	// work is mutated as spans are consumed (innermost first) so that a
	// span's "own" predicate list never includes predicates that actually
	// belong to a nested blank node.
	work := append([]byte(nil), structural...)

	var matches []llmcheat.Match

	ordered := append([]rbsc_span(nil), spans...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].depth > ordered[j].depth })

	for _, sp := range ordered {
		own := append([]byte(nil), work[sp.start+1:sp.end]...)
		for _, pm := range rbsc_findPredicateTokens(own, sp.start+1) {
			if kw := rbsc_statusPredicateRe.FindString(pm.text); kw != "" {
				matches = append(matches, rbsc_buildMatch(path, content, pm.offset, pm.text, kw,
					"an anonymous blank node `[ ... ]`"))
			}
		}
		rbsc_blankRange(work, sp.start, sp.end+1)
	}

	// By this point every "[ ... ]" span at every depth has been blanked out
	// of work entirely (brackets included), so what remains is exactly the
	// top-level subject/predicate/object text and statement-terminating
	// periods — no bracket nesting to track any more.
	for _, st := range rbsc_topLevelStatements(work) {
		raw := work[st.start:st.end]
		lead := len(raw) - len(rbsc_bytesTrimLeftSpace(raw))
		subjStart := st.start + lead
		tokLen := rbsc_tokenLength(work, subjStart)
		if tokLen == 0 {
			continue
		}
		subject := string(work[subjStart : subjStart+tokLen])
		if !strings.HasPrefix(subject, "_:") {
			continue // subject is not a blank node
		}

		predAreaStart := subjStart + tokLen
		predArea := append([]byte(nil), work[predAreaStart:st.end]...)
		for _, pm := range rbsc_findPredicateTokens(predArea, predAreaStart) {
			if kw := rbsc_statusPredicateRe.FindString(pm.text); kw != "" {
				matches = append(matches, rbsc_buildMatch(path, content, pm.offset, pm.text, kw,
					fmt.Sprintf("the named blank node `%s`", subject)))
			}
		}
	}

	return matches
}

var (
	rbsc_sqlLikeBlankNodeRe = regexp.MustCompile(`(?i)\bLIKE\s+'_:[^']*'`)
	rbsc_sqlEscapeClauseRe  = regexp.MustCompile(`(?i)\bESCAPE\s+'[^']+'`)
	rbsc_prefixSkipRe       = regexp.MustCompile(`(?:\bstarts_with\s*\(\s*'@'\s*\)|\bstartswith\s*\(\s*["']@["']\s*\))`)
	rbsc_splitStmtRe        = regexp.MustCompile(`(?:\.split(?:_terminator)?\s*\(\s*['"]\.['"]\s*\))`)
	rbsc_bnodeProbeRe       = regexp.MustCompile(`(?:contains\s*\(\s*"_:"\s*\)|contains\s*\(\s*'_:'\s*\)|"_:"\s+in\b|'_:'\s+in\b)`)
)

func rbsc_detectSQLBlankNodeLikeWildcard(path string, content []byte) []llmcheat.Match {
	masked := rbsc_maskSQLComments(content)
	locs := rbsc_sqlLikeBlankNodeRe.FindAllIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	var matches []llmcheat.Match
	for _, loc := range locs {
		tailEnd := loc[1] + 24
		if tailEnd > len(masked) {
			tailEnd = len(masked)
		}
		if rbsc_sqlEscapeClauseRe.Match(masked[loc[1]:tailEnd]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: rbsc_patternID,
			Category:  rbsc_category,
			Path:      path,
			Line:      rbsc_lineForOffset(content, loc[0]),
			Message: fmt.Sprintf(
				"SQL blank-node check uses unescaped %q — in SQLite LIKE, '_' matches any single character; use SUBSTR(col, 1, 2) = '_:' (or add an ESCAPE clause)",
				string(content[loc[0]:loc[1]]),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func rbsc_maskSQLComments(content []byte) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	for i := 0; i < n; {
		switch {
		case out[i] == '-' && i+1 < n && out[i+1] == '-':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case out[i] == '/' && i+1 < n && out[i+1] == '*':
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			for i < n {
				if out[i] == '*' && i+1 < n && out[i+1] == '/' {
					rbsc_maskByte(out, i)
					rbsc_maskByte(out, i+1)
					i += 2
					break
				}
				rbsc_maskByte(out, i)
				i++
			}
		case out[i] == '\'':
			i++
			for i < n {
				if out[i] == '\'' {
					if i+1 < n && out[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		default:
			i++
		}
	}
	return out
}

func rbsc_detectPrefixLineSkipBypass(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	ext := strings.ToLower(filepath.Ext(path))
	var matches []llmcheat.Match

	for i, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || (ext == ".rs" && strings.HasPrefix(line, "//")) || (ext == ".py" && strings.HasPrefix(line, "#")) {
			continue
		}
		if !rbsc_prefixSkipRe.MatchString(line) {
			continue
		}
		winStart := i - 8
		if winStart < 0 {
			winStart = 0
		}
		alreadySplit := false
		for k := winStart; k <= i; k++ {
			if rbsc_splitStmtRe.MatchString(lines[k]) {
				alreadySplit = true
				break
			}
		}
		if alreadySplit {
			continue
		}
		winEnd := i + 4
		if winEnd >= len(lines) {
			winEnd = len(lines) - 1
		}
		hasBnodeCheck := false
		for k := i; k <= winEnd; k++ {
			if rbsc_bnodeProbeRe.MatchString(lines[k]) {
				hasBnodeCheck = true
				break
			}
		}
		if !hasBnodeCheck {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: rbsc_patternID,
			Category:  rbsc_category,
			Path:      path,
			Line:      uint(i + 1),
			Message: "RDF scanner skips lines starting with '@' before checking blank nodes ('_:') " +
				"without splitting on statement-terminating '.' — a line like " +
				"`@prefix ex: <...> . _:b0 <urn:a> <urn:b> .` bypasses blank-node rejection",
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

// isTurtlePath reports whether path names a Turtle file by extension.
func rbsc_isTurtlePath(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".ttl")
}

// severityFor triages by how strong/official the matched status keyword is.
// "alive" and "verified" mirror this ecosystem's own standing-vocabulary
// crown claims and get the highest severity; "standing"/"status" are the
// generic predicate-name shape and get medium.
func rbsc_severityFor(keyword string) llmcheat.Severity {
	switch strings.ToLower(keyword) {
	case "alive", "verified":
		return llmcheat.SeverityHigh
	default: // "standing", "status"
		return llmcheat.SeverityMedium
	}
}

// buildMatch constructs the llmcheat.Match for one status-predicate hit,
// computing a real 1-based line number from offset's position in content.
func rbsc_buildMatch(path string, content []byte, offset int, predText, keyword, scopeDesc string) llmcheat.Match {
	return llmcheat.Match{
		PatternID: rbsc_patternID,
		Category:  rbsc_category,
		Path:      path,
		Line:      rbsc_lineForOffset(content, offset),
		Message: fmt.Sprintf(
			"predicate %q on %s looks like a status/standing claim (matched %q) but a blank "+
				"node has no stable, referenceable identity — the claim can never be looked up "+
				"or audited again once the graph is reloaded",
			predText, scopeDesc, keyword,
		),
		Severity: rbsc_severityFor(keyword),
	}
}

// lineForOffset returns the 1-based line number of byte index offset within
// content, by counting newlines that precede it.
func rbsc_lineForOffset(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	line := uint(1)
	for _, c := range content[:offset] {
		if c == '\n' {
			line++
		}
	}
	return line
}

// span is one matched "[" ... "]" bracket pair in a masked buffer. depth is
// its nesting depth (1 = not nested inside any other bracket).
type rbsc_span struct {
	start, end, depth int
}

// bracketSpans finds every matched "[...]" pair in m (which must already
// have quoted literals and comments masked out, so stray "[" / "]" bytes
// inside a string value are never mistaken for real Turtle syntax) and
// returns them along with their nesting depth. An unmatched "]" is ignored;
// an unmatched "[" never becomes a span.
func rbsc_bracketSpans(m []byte) []rbsc_span {
	var stack []int
	var out []rbsc_span
	for i, c := range m {
		switch c {
		case '[':
			stack = append(stack, i)
		case ']':
			if len(stack) == 0 {
				continue
			}
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			out = append(out, rbsc_span{start: start, end: i, depth: len(stack) + 1})
		}
	}
	return out
}

// stmt is one top-level, period-terminated statement's byte range in a
// buffer, [start, end) — end is the index of the terminating '.', not
// included.
type rbsc_stmt struct {
	start, end int
}

// topLevelStatements splits work (which must already have every bracket
// span blanked out, so no ';' or '.' from inside a "[...]" property list
// can leak through) into period-terminated statements. A '.' counts as a
// statement terminator when it is not part of a decimal number (digit on
// both sides) and is followed by whitespace or end-of-buffer.
func rbsc_topLevelStatements(work []byte) []rbsc_stmt {
	var out []rbsc_stmt
	prev := 0
	for i := 0; i < len(work); i++ {
		if work[i] != '.' {
			continue
		}
		if i > 0 && rbsc_isDigitByte(work[i-1]) && i+1 < len(work) && rbsc_isDigitByte(work[i+1]) {
			continue // decimal point, e.g. "3.14"
		}
		if i+1 < len(work) && !rbsc_isSpaceByte(work[i+1]) {
			continue // not followed by whitespace/EOF: not a real terminator
		}
		out = append(out, rbsc_stmt{start: prev, end: i})
		prev = i + 1
	}
	return out
}

// predicateMatch is one candidate predicate token found by
// findPredicateTokens, with its absolute byte offset in the original file.
type rbsc_predicateMatch struct {
	offset int
	text   string
}

// findPredicateTokens splits scope on top-level ';' (a Turtle
// predicateObjectList separator) and returns the leading whitespace-
// delimited token of each ';'-separated group — i.e. each group's
// predicate — together with its absolute offset (scope's own bytes start at
// baseOffset in the original file). A group that is empty or
// whitespace-only (e.g. because a nested "[...]" consumed all of it) yields
// no token.
func rbsc_findPredicateTokens(scope []byte, baseOffset int) []rbsc_predicateMatch {
	var out []rbsc_predicateMatch
	segStart := 0
	for i := 0; i <= len(scope); i++ {
		if i == len(scope) || scope[i] == ';' {
			seg := scope[segStart:i]
			if pm, ok := rbsc_leadingToken(seg, baseOffset+segStart); ok {
				out = append(out, pm)
			}
			segStart = i + 1
		}
	}
	return out
}

// leadingToken returns the first whitespace-delimited token in seg (skipping
// leading whitespace) and its absolute offset, or ok=false if seg has no
// non-whitespace content.
func rbsc_leadingToken(seg []byte, baseOffset int) (rbsc_predicateMatch, bool) {
	i := 0
	for i < len(seg) && rbsc_isSpaceByte(seg[i]) {
		i++
	}
	j := i
	for j < len(seg) && !rbsc_isSpaceByte(seg[j]) {
		j++
	}
	if j == i {
		return rbsc_predicateMatch{}, false
	}
	return rbsc_predicateMatch{offset: baseOffset + i, text: string(seg[i:j])}, true
}

// blankRange overwrites buf[start:end] with spaces, leaving any '\n' bytes
// in that range untouched so line-number accounting stays correct for
// everything scanned afterward.
func rbsc_blankRange(buf []byte, start, end int) {
	if start < 0 {
		start = 0
	}
	if end > len(buf) {
		end = len(buf)
	}
	for i := start; i < end; i++ {
		if buf[i] != '\n' {
			buf[i] = ' '
		}
	}
}

// bytesTrimLeftSpace returns b with any leading whitespace bytes removed.
func rbsc_bytesTrimLeftSpace(b []byte) []byte {
	i := 0
	for i < len(b) && rbsc_isSpaceByte(b[i]) {
		i++
	}
	return b[i:]
}

// tokenLength returns the length of the run of non-whitespace bytes in b
// starting at start (0 if start is itself whitespace or out of range).
func rbsc_tokenLength(b []byte, start int) int {
	i := start
	for i < len(b) && !rbsc_isSpaceByte(b[i]) {
		i++
	}
	return i - start
}

func rbsc_isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func rbsc_isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

// maskStringsAndComments returns a same-length copy of content with every
// byte inside a Turtle quoted string literal ('"…"', "'…'", '"""…"""',
// "”'…”'"), an IRIREF ("<...>"), or a '#'-to-end-of-line comment replaced
// with a space — newlines are always preserved so line-number accounting
// stays correct. Masking IRIREF content specifically prevents a "#" inside
// an ordinary namespace IRI (e.g. "@prefix ex: <https://ex.org/ns#> .") from
// being misread as the start of a comment.
func rbsc_maskStringsAndComments(content []byte) []byte {
	out := append([]byte(nil), content...)
	n := len(out)
	i := 0
	for i < n {
		switch {
		case out[i] == '#':
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case rbsc_hasPrefixAt(out, i, `"""`):
			i = rbsc_maskDelimited(out, i, `"""`)
		case rbsc_hasPrefixAt(out, i, `'''`):
			i = rbsc_maskDelimited(out, i, `'''`)
		case out[i] == '"':
			i = rbsc_maskDelimited(out, i, `"`)
		case out[i] == '\'':
			i = rbsc_maskDelimited(out, i, `'`)
		case out[i] == '<':
			i = rbsc_maskAngleIRI(out, i)
		default:
			i++
		}
	}
	return out
}

// maskAngleIRI masks a Turtle IRIREF starting at start (out[start] == '<')
// through its matching '>', honoring a single backslash-escape before any
// character so an escaped '>' inside the IRI doesn't end it early. It
// returns the index just past the masked region (or len(out) if the '<' was
// never closed).
func rbsc_maskAngleIRI(out []byte, start int) int {
	n := len(out)
	i := start
	rbsc_maskByte(out, i)
	i++
	for i < n {
		if out[i] == '\\' && i+1 < n {
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			continue
		}
		if out[i] == '>' {
			rbsc_maskByte(out, i)
			i++
			return i
		}
		rbsc_maskByte(out, i)
		i++
	}
	return i
}

// hasPrefixAt reports whether b[i:] starts with prefix.
func rbsc_hasPrefixAt(b []byte, i int, prefix string) bool {
	end := i + len(prefix)
	if end > len(b) {
		return false
	}
	return string(b[i:end]) == prefix
}

// maskDelimited masks the delimited literal starting at start (start must
// be the index of delim's opening occurrence) — including both delimiters —
// up to and including its closing occurrence of delim, honoring a single
// backslash-escape before any character (so an escaped delimiter inside the
// literal doesn't end it early). It returns the index just past the masked
// region (or len(out) if the literal was never closed).
func rbsc_maskDelimited(out []byte, start int, delim string) int {
	n := len(out)
	dl := len(delim)
	i := start
	for k := 0; k < dl && i < n; k++ {
		rbsc_maskByte(out, i)
		i++
	}
	for i < n {
		if out[i] == '\\' && i+1 < n {
			rbsc_maskByte(out, i)
			rbsc_maskByte(out, i+1)
			i += 2
			continue
		}
		if rbsc_hasPrefixAt(out, i, delim) {
			for k := 0; k < dl; k++ {
				rbsc_maskByte(out, i)
				i++
			}
			return i
		}
		rbsc_maskByte(out, i)
		i++
	}
	return i
}

// maskByte replaces out[i] with a space unless it is a newline.
func rbsc_maskByte(out []byte, i int) {
	if out[i] != '\n' {
		out[i] = ' '
	}
}

// ============================================================================
// shaclvacuousshape (svs_)
// ============================================================================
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

const (
	svs_patternID = "shacl-vacuous-shape"
	svs_category  = "semantic-web-integrity"
)

// shapeStartRe matches the idiomatic Turtle "a" (rdf:type) shorthand
// declaring a resource to be a SHACL node or property shape. It anchors
// both the start of a shape block and, on any later line, a top-level
// boundary marking the start of the *next* shape block.
var svs_shapeStartRe = regexp.MustCompile(`\ba\s+sh:(?:NodeShape|PropertyShape)\b`)

// targetRe matches either shape-target predicate: the thing that gives a
// shape something to actually apply to.
var svs_targetRe = regexp.MustCompile(`\bsh:target(?:Class|Node)\b`)

// realConstraintPredicates are the SHACL predicates that actually constrain
// a targeted value node. If a shape block has a target (targetRe) but none
// of these appear anywhere in the block, the shape validates every node in
// its target unconditionally.
var svs_realConstraintPredicates = []*regexp.Regexp{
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
var svs_shPrefixesRe = regexp.MustCompile(`\bsh:prefixes\s+([A-Za-z_][\w.-]*:|<[^>]+>)`)

// shDeclareRe matches the SHACL sh:declare predicate that backs sh:prefixes.
var svs_shDeclareRe = regexp.MustCompile(`\bsh:declare\b`)

// invertedCompanionRe matches the standard .unbound.rq header pointing back
// to its companion gate query file.
var svs_invertedCompanionRe = regexp.MustCompile(`(?i)#\s*INVERTED\s+COMPANION\s+to\s+(?:[A-Za-z0-9_.-]+/)*([A-Za-z0-9_.-]+)\.rq\b`)

// siblingDslMismatch defines mutually exclusive companion DSL predicates for
// copy-paste .unbound.rq mismatch detection.
type svs_siblingDslCheck struct {
	stemSuffix string
	wrongPred  *regexp.Regexp
	rightPred  *regexp.Regexp
	wrongLabel string
	rightLabel string
}

var svs_siblingDslChecks = []svs_siblingDslCheck{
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
var svs_unguardedNotBoundRe = regexp.MustCompile(`(?i)FILTER\s*\(\s*!BOUND\s*\(\s*([?$]([A-Za-z_][A-Za-z0-9_]*))\s*\)\s*\)`)

// guardFollowingClauseRe matches a subsequent clause that FILTER (!BOUND(?var))
// is guarding (as opposed to an immediate BIND(...) reporting ?var as missing).
var svs_guardFollowingClauseRe = regexp.MustCompile(`(?i)^(?:OPTIONAL\s*\{|FILTER\s+NOT\s+EXISTS\s*\{|MINUS\s*\{)`)

// boolFlagNameRe matches variable names commonly used for optional boolean flags.
var svs_boolFlagNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:compound|enabled|disabled|exempt|abstract|deprecated|skip|optional|virtual|internal|synthetic|flag|is|has)(?:_|$)`)

// boolLiteralRe matches a Turtle/SPARQL boolean literal value (true/false).
var svs_boolLiteralRe = regexp.MustCompile(`(?i)\b(?:true|false)\b`)

// optionalPredRe extracts the predicate bound to a specific variable inside an
// immediately preceding OPTIONAL { ?s pred ?var } clause.
var svs_optionalTripleRe = regexp.MustCompile(`(?i)OPTIONAL\s*\{\s*[?$][A-Za-z_][A-Za-z0-9_]*\s+([A-Za-z_][\w.-]*:[A-Za-z_][\w.-]*|<[^>]+>)\s+([?$][A-Za-z_][A-Za-z0-9_]*)\s*\.?\s*\}`)

// filterNotExistsRe matches SPARQL FILTER NOT EXISTS.
var svs_filterNotExistsRe = regexp.MustCompile(`(?i)\bFILTER\s+NOT\s+EXISTS\b`)

// witnessShapedRe matches a WITNESS-shaped label in ggen.toml.
var svs_witnessShapedRe = regexp.MustCompile(`(?i)\bwitness[-_ ]?shaped\b`)

// witnessMislabelEvidenceRe matches evidence in the same ggen.toml comment
// block that an item labelled WITNESS-shaped is actually offender-shaped or
// being rationalized from non-zero failure rows.
var svs_witnessMislabelEvidenceRe = regexp.MustCompile(`(?i)(?:\bfilter\s+not\s+exists\b|\.unbound\.rq\b|\breturns?\s+\d+\s+rows?\b|\bany\s+row\s*=\s*pass\b)`)

var (
	svs_severityRe      = regexp.MustCompile(`\bsh:severity\b`)
	svs_shapeTypeAnyRe  = regexp.MustCompile(`\b(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
	svs_shapeDeclSubjRe = regexp.MustCompile(`(?m)^\s*(<[^>]+>|(?:[A-Za-z_][\w.-]*)?:[A-Za-z_][\w.-]*)\s+(?:a|rdf:type)\s+sh:(?:NodeShape|PropertyShape|Shape)\b`)
)

// detector is the unexported Pattern implementation for this package. It
// carries no state: Detect is a pure function of its two arguments, as
// required by the llmcheat.Pattern contract.
type svs_detector struct{}

// instance is the single registered Pattern value for this package.
var svs_instance = &svs_detector{}

func init() {
	llmcheat.Register(svs_instance)
}

func (d *svs_detector) ID() string { return svs_patternID }

func (d *svs_detector) Category() string { return svs_category }

// Detect implements llmcheat.Pattern. It scans:
//   - .ttl/.shacl files for vacuous SHACL shapes (target without real
//     constraint) and sh:prefixes references without any sh:declare block;
//   - .rq files for copy-paste .unbound.rq companion mismatches, unguarded
//     FILTER (!BOUND(?flag)) optional-boolean checks, and offender-shaped
//     FILTER NOT EXISTS queries placed under gates/;
//   - ggen.toml files for offender-shaped / row-returning queries
//     mislabelled as WITNESS-shaped.
func (d *svs_detector) Detect(path string, content []byte) []llmcheat.Match {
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

func (d *svs_detector) detectVacuousShapes(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match
	matches = append(matches, svs_detectDanglingSeverity(path, content)...)

	if !svs_shapeStartRe.Match(content) {
		return matches
	}

	// Splitting on "\n" and trimming a trailing "\r" per line (rather than
	// a CRLF-aware scanner) keeps line numbering trivial: line index i
	// (0-based) is always reported as line i+1, matching the source file
	// exactly regardless of line-ending style.
	lines := strings.Split(string(content), "\n")

	for i := 0; i < len(lines); i++ {
		startLine := strings.TrimRight(lines[i], "\r")
		if !svs_shapeStartRe.MatchString(startLine) {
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
				if svs_shapeStartRe.MatchString(cur) {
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
		if svs_targetRe.MatchString(block) && !svs_hasRealConstraint(block) {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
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
func (d *svs_detector) detectMissingShDeclare(path string, content []byte) []llmcheat.Match {
	masked := svs_maskHashCommentsAndLongStrings(string(content))
	if !svs_shPrefixesRe.MatchString(masked) || svs_shDeclareRe.MatchString(masked) {
		return nil
	}

	var matches []llmcheat.Match
	for _, m := range svs_shPrefixesRe.FindAllStringSubmatchIndex(masked, -1) {
		term := masked[m[2]:m[3]]
		line := svs_lineAt(content, m[0])
		matches = append(matches, llmcheat.Match{
			PatternID: svs_patternID,
			Category:  svs_category,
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
func (d *svs_detector) detectSPARQL(path string, content []byte) []llmcheat.Match {
	src := string(content)
	masked := svs_maskSPARQLComments(src)

	var matches []llmcheat.Match
	matches = append(matches, d.detectUnboundCompanionMismatch(path, src, masked)...)
	matches = append(matches, d.detectUnguardedOptionalBoolFilter(path, content, masked)...)
	matches = append(matches, d.detectFilterNotExistsInGatesDir(path, content, masked)...)
	return matches
}

func (d *svs_detector) detectUnboundCompanionMismatch(path, raw, masked string) []llmcheat.Match {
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
		if m := svs_invertedCompanionRe.FindStringSubmatch(cur); m != nil {
			refStem := m[1]
			if !strings.EqualFold(refStem, expectedStem) {
				matches = append(matches, llmcheat.Match{
					PatternID: svs_patternID,
					Category:  svs_category,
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
	for _, chk := range svs_siblingDslChecks {
		if !strings.HasSuffix(normStem, "_"+chk.stemSuffix) && normStem != chk.stemSuffix {
			continue
		}
		if chk.rightPred.MatchString(masked) {
			continue
		}
		if loc := chk.wrongPred.FindStringIndex(masked); loc != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
				Path:      path,
				Line:      svs_lineAt([]byte(raw), loc[0]),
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

func (d *svs_detector) detectUnguardedOptionalBoolFilter(path string, content []byte, masked string) []llmcheat.Match {
	lines := strings.Split(masked, "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		m := svs_unguardedNotBoundRe.FindStringSubmatch(cur)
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
		if !svs_guardFollowingClauseRe.MatchString(nextClause) {
			continue
		}

		// Confirm the guarded variable looks like an optional boolean flag
		// (by name or because the predicate bound immediately above is compared
		// to true/false in this file).
		isBoolFlag := svs_boolFlagNameRe.MatchString(varName)
		if !isBoolFlag {
			for j := i - 1; j >= 0; j-- {
				t := strings.TrimSpace(lines[j])
				if t == "" {
					continue
				}
				if om := svs_optionalTripleRe.FindStringSubmatch(t); om != nil && om[2] == varToken {
					pred := om[1]
					predBoolRe := regexp.MustCompile(regexp.QuoteMeta(pred) + `\s+(?i:true|false)\b`)
					if predBoolRe.MatchString(masked) && svs_boolLiteralRe.MatchString(masked) {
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
			PatternID: svs_patternID,
			Category:  svs_category,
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

func (d *svs_detector) detectFilterNotExistsInGatesDir(path string, content []byte, masked string) []llmcheat.Match {
	slashed := "/" + filepath.ToSlash(path)
	if !strings.Contains(slashed, "/gates/") {
		return nil
	}
	loc := svs_filterNotExistsRe.FindStringIndex(masked)
	if loc == nil {
		return nil
	}
	return []llmcheat.Match{{
		PatternID: svs_patternID,
		Category:  svs_category,
		Path:      path,
		Line:      svs_lineAt(content, loc[0]),
		Message: "offender-shaped FILTER NOT EXISTS query placed under gates/ — " +
			"GateVerify scores >= 1 row as pass, inverting violations into passes; move to verify/*.unbound.rq (0 rows = pass)",
		Severity: llmcheat.SeverityHigh,
	}}
}

func (d *svs_detector) detectGgenToml(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match

	for i, rawLine := range lines {
		cur := strings.TrimRight(rawLine, "\r")
		if !svs_witnessShapedRe.MatchString(cur) {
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
		if svs_witnessMislabelEvidenceRe.MatchString(window) {
			matches = append(matches, llmcheat.Match{
				PatternID: svs_patternID,
				Category:  svs_category,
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
func svs_maskSPARQLComments(src string) string {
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
func svs_maskHashCommentsAndLongStrings(src string) string {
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

func svs_lineAt(content []byte, offset int) uint {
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
func svs_hasRealConstraint(block string) bool {
	for _, re := range svs_realConstraintPredicates {
		if re.MatchString(block) {
			return true
		}
	}
	return false
}

// detectDanglingSeverity flags `sh:severity` attached to a non-Shape subject
// (e.g., an ocel:Event or arbitrary node), which SHACL validators ignore.
func svs_detectDanglingSeverity(path string, content []byte) []llmcheat.Match {
	noCommentsOrStrings := svs_maskTurtleCommentsAndStrings(content, false)
	declaredShapes := map[string]bool{}
	for _, m := range svs_shapeDeclSubjRe.FindAllSubmatch(noCommentsOrStrings, -1) {
		declaredShapes[string(m[1])] = true
	}

	structural := svs_maskTurtleCommentsAndStrings(content, true)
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
				if depth == 0 && (i+1 == len(structural) || svs_isSpace(structural[i+1])) {
					endOfStmt = true
				}
			}
		}
		if !endOfStmt {
			continue
		}
		stmtStruct := structural[stmtStart:i]
		stmtOrig := noCommentsOrStrings[stmtStart:i]
		if locs := svs_severityRe.FindAllIndex(stmtStruct, -1); len(locs) > 0 && !svs_shapeTypeAnyRe.Match(stmtStruct) {
			subj := svs_leadingSubject(stmtOrig)
			if !declaredShapes[subj] {
				for _, loc := range locs {
					line := uint(1)
					for _, b := range content[:stmtStart+loc[0]] {
						if b == '\n' {
							line++
						}
					}
					matches = append(matches, llmcheat.Match{
						PatternID: svs_patternID,
						Category:  svs_category,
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

func svs_leadingSubject(stmt []byte) string {
	i := 0
	for i < len(stmt) && svs_isSpace(stmt[i]) {
		i++
	}
	j := i
	for j < len(stmt) && !svs_isSpace(stmt[j]) {
		j++
	}
	return string(stmt[i:j])
}

func svs_isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func svs_maskTurtleCommentsAndStrings(content []byte, maskIRIs bool) []byte {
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
				i = svs_maskTurtleDelim(out, i, `"""`)
			} else {
				i = svs_maskTurtleDelim(out, i, `"`)
			}
		case out[i] == '\'':
			if i+2 < n && out[i+1] == '\'' && out[i+2] == '\'' {
				i = svs_maskTurtleDelim(out, i, `'''`)
			} else {
				i = svs_maskTurtleDelim(out, i, `'`)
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

func svs_maskTurtleDelim(out []byte, start int, delim string) int {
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

// ============================================================================
// sparqlselectstarindecisionquery (sssq_)
// ============================================================================
// Package sparqlselectstarindecisionquery implements the
// "sparql-select-star-in-decision-query" llmcheat.Pattern: it flags a
// wildcard "SELECT *" (optionally "SELECT DISTINCT *" / "SELECT REDUCED *")
// projection in a .rq SPARQL query file.
//
// A decision query — one whose result is consumed by a downstream template,
// script, or gate/standing computation — exists precisely to name the exact
// fields that downstream logic depends on. "SELECT *" erases that contract:
// a reviewer can no longer tell, from the query text alone, which bindings
// the consumer actually reads versus which happen to ride along in the
// result set. That is exactly the kind of audit-defeating vagueness this
// tool exists to catch, applied to the semantic-web layer instead of to
// source code.

const (
	sssq_patternID = "sparql-select-star-in-decision-query"
	sssq_category  = "semantic-web-integrity"
)

// selectStarRe matches a SPARQL SELECT clause whose projection is the bare
// wildcard "*", with an optional DISTINCT/REDUCED solution modifier between
// SELECT and the star, case-insensitively, and tolerant of arbitrary
// whitespace (including newlines, since Go's RE2 \s already matches \n) —
// e.g. "SELECT *", "select   *", "SELECT DISTINCT *", or SELECT and * split
// across lines by a formatter. It intentionally requires the literal
// "SELECT" keyword immediately (module whitespace/DISTINCT/REDUCED) before
// the "*", so it does not fire on an aggregate like "SELECT (COUNT(*) AS
// ?c)" — there the character after SELECT's whitespace is "(", not "*".
var sssq_selectStarRe = regexp.MustCompile(`(?i)\bSELECT\b\s*(?:(?:DISTINCT|REDUCED)\s+)?\*`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type sssq_detector struct{}

func init() {
	llmcheat.Register(sssq_detector{})
}

func (sssq_detector) ID() string       { return sssq_patternID }
func (sssq_detector) Category() string { return sssq_category }

// Detect scans .rq files only (any other extension is skipped outright,
// including files with no extension). It first masks out SPARQL line
// comments ("#" to end of line, honoring simple '...'/"..." string-literal
// quoting so a "#" inside a bound string value is never mistaken for a
// comment marker) so that a "SELECT *" appearing only in a comment — e.g.
// documentation explaining why NOT to use it — is never flagged. It then
// finds every wildcard-select occurrence in the remaining (real query)
// text and reports it with a real 1-based line number, computed by
// counting newlines in the original content up to the match's byte offset.
func (d sssq_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rq") {
		return nil
	}
	if len(content) == 0 {
		return nil
	}

	masked := sssq_maskLineComments(content)

	locs := sssq_selectStarRe.FindAllIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}

	matches := make([]llmcheat.Match, 0, len(locs))
	for _, loc := range locs {
		matches = append(matches, llmcheat.Match{
			PatternID: sssq_patternID,
			Category:  sssq_category,
			Path:      path,
			Line:      sssq_lineAt(content, loc[0]),
			Message: `"SELECT *" wildcard projection hides which fields this decision query actually depends on; ` +
				`enumerate the exact variables selected (e.g. "SELECT ?gate ?standing") so a downstream ` +
				`template or script's real dependency on the graph is auditable from the query text alone`,
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

// maskLineComments returns a same-length copy of content with every SPARQL
// line comment ("#" through end of line) overwritten with spaces, while
// leaving every newline byte untouched — so byte offsets and line numbers
// computed against the result stay valid against the original content. A
// "#" is only treated as starting a comment when it appears outside a
// simple '...' or "..." string literal (backslash-escaped quotes inside a
// literal are honored); SPARQL's triple-quoted long-string form is not
// modeled, since decision queries in this repository's convention bind
// short scalar/IRI values, not multi-line literals.
func sssq_maskLineComments(content []byte) []byte {
	out := make([]byte, len(content))
	copy(out, content)

	var inQuote byte
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case inQuote != 0:
			switch {
			case c == '\\' && i+1 < len(out):
				i++ // skip the escaped character
			case c == inQuote:
				inQuote = 0
			case c == '\n':
				inQuote = 0 // defensive: an unterminated literal never masks past its own line
			}
		case c == '\'' || c == '"':
			inQuote = c
		case c == '#':
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		}
	}
	return out
}

// lineAt returns the 1-based line number of the byte at offset in content.
func sssq_lineAt(content []byte, offset int) uint {
	line := uint(1)
	if offset > len(content) {
		offset = len(content)
	}
	for i := 0; i < offset; i++ {
		if content[i] == '\n' {
			line++
		}
	}
	return line
}

// ============================================================================
// sparqlunusedselectvariable (susv_)
// ============================================================================
// Package sparqlunusedselectvariable implements the
// "sparql-unused-select-variable" llmcheat.Pattern: it scans .rq SPARQL
// query files for a non-wildcard SELECT clause that lists a `?var`/`$var`
// projection variable the query's own WHERE clause body never binds. A
// SPARQL SELECT variable that never appears inside WHERE { ... } is a real
// correctness defect — that result column is guaranteed to be unbound
// (empty) for every solution — and is a common artifact of a query that
// was authored by pattern-matching against a shape rather than actually
// run against the graph it claims to describe: the classic
// "looks-plausible, never-executed" shape this tool exists to catch.

const (
	susv_patternID = "sparql-unused-select-variable"
	susv_category  = "semantic-web-integrity"
)

var (
	// selectRe locates the (first, outermost) SELECT keyword. SPARQL
	// keywords are case-insensitive per the grammar, so this matches
	// "SELECT", "Select", "select", etc.
	susv_selectRe = regexp.MustCompile(`(?i)\bSELECT\b`)

	// whereRe locates the WHERE keyword that closes the SELECT clause's
	// variable list. SPARQL also permits an implicit-WHERE form
	// (`SELECT ?x { ... }`, no WHERE keyword) — that form is handled
	// separately by falling back to the first `{` when whereRe finds
	// nothing after SELECT.
	susv_whereRe = regexp.MustCompile(`(?i)\bWHERE\b`)

	// modifierRe strips a single leading DISTINCT or REDUCED solution
	// modifier from the trimmed SELECT-clause text so the wildcard check
	// below isn't fooled by "SELECT DISTINCT * WHERE { ... }".
	susv_modifierRe = regexp.MustCompile(`(?i)^(DISTINCT|REDUCED)\s+`)

	// selectVarRe finds every `?name` / `$name` token inside the SELECT
	// clause text (i.e. between the SELECT keyword and the WHERE clause
	// boundary), capturing the bare name (sigil stripped).
	susv_selectVarRe = regexp.MustCompile(`[?$]([A-Za-z_][A-Za-z0-9_]*)`)

	// asTargetRe finds `AS ?name` / `AS $name` bindings inside the SELECT
	// clause text. A variable introduced this way (e.g.
	// `(COUNT(?item) AS ?itemCount)`) is computed by the SELECT clause
	// itself, not read out of WHERE, so it is legitimately exempt from
	// the "must also appear in WHERE" requirement — flagging it would be
	// a false positive on an extremely common, correct SPARQL idiom.
	susv_asTargetRe = regexp.MustCompile(`(?i)\bAS\s+[?$]([A-Za-z_][A-Za-z0-9_]*)`)
)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It has no fields because Detect is a pure function of its
// arguments; it exists as a named type only so it can implement the
// interface and be registered.
type susv_detector struct{}

func init() {
	llmcheat.Register(susv_detector{})
}

func (susv_detector) ID() string       { return susv_patternID }
func (susv_detector) Category() string { return susv_category }

// Detect scans .rq files only. It locates the (first) SELECT clause and its
// WHERE clause body via brace matching, skips wildcard SELECT queries
// ("SELECT *", including with a DISTINCT/REDUCED modifier) as not
// applicable to this pattern, then flags every distinct projection
// variable named in the SELECT clause that never occurs — as `?name` or
// `$name` — anywhere inside the WHERE clause body, except for variables
// bound in the SELECT clause itself via an `AS ?name` expression.
//
// Known scope limits (deliberate, to keep this a real but bounded
// heuristic rather than a full SPARQL parser): only the first top-level
// SELECT ... WHERE { ... } in the file is examined (sufficient for the
// single-query .rq files this project's queries/ directory contains);
// `#`-comments are masked out (replaced with spaces, preserving byte
// offsets and line numbers) while preserving `<...>` IRIs containing '#'
// and quoted string literals; and GROUP BY / ORDER BY / HAVING clauses
// following WHERE are out of scope — this pattern is specifically about
// the SELECT-vs-WHERE binding relationship.
func (susv_detector) Detect(path string, content []byte) []llmcheat.Match {
	if !strings.EqualFold(filepath.Ext(path), ".rq") {
		return nil
	}

	src := susv_maskSPARQLComments(string(content))

	selLoc := susv_selectRe.FindStringIndex(src)
	if selLoc == nil {
		return nil
	}
	selectClauseStart := selLoc[1]

	// Locate the WHERE keyword after SELECT, if present, and from there
	// (or from the SELECT clause directly, for the implicit-WHERE form)
	// find the opening '{' of the WHERE body.
	var selectClauseEnd, braceOpen int
	if whereLoc := susv_whereRe.FindStringIndex(src[selectClauseStart:]); whereLoc != nil {
		selectClauseEnd = selectClauseStart + whereLoc[0]
		whereKeywordEnd := selectClauseStart + whereLoc[1]
		rel := strings.IndexByte(src[whereKeywordEnd:], '{')
		if rel == -1 {
			return nil // malformed / unparseable — no false claim
		}
		braceOpen = whereKeywordEnd + rel
	} else {
		rel := strings.IndexByte(src[selectClauseStart:], '{')
		if rel == -1 {
			return nil
		}
		braceOpen = selectClauseStart + rel
		selectClauseEnd = braceOpen
	}

	braceClose := susv_findMatchingBrace(src, braceOpen)
	if braceClose == -1 {
		return nil // unbalanced braces — unparseable, no false claim
	}
	whereBody := src[braceOpen : braceClose+1]

	selectClause := src[selectClauseStart:selectClauseEnd]

	// Wildcard SELECT ("SELECT *" / "SELECT DISTINCT *") is out of scope
	// for this pattern — there is no explicit variable list to check.
	trimmed := susv_modifierRe.ReplaceAllString(strings.TrimSpace(selectClause), "")
	if strings.HasPrefix(strings.TrimSpace(trimmed), "*") {
		return nil
	}

	// Variables bound via "AS ?name" inside the SELECT clause are
	// computed there, not projected from WHERE — exempt by name.
	exempt := map[string]bool{}
	for _, sm := range susv_asTargetRe.FindAllStringSubmatch(selectClause, -1) {
		exempt[sm[1]] = true
	}

	// Collect every distinct variable named in the SELECT clause, in
	// first-appearance order, with the absolute offset (into the full
	// file content) of its first occurrence for line-number reporting.
	var order []string
	firstOffset := map[string]int{}
	for _, m := range susv_selectVarRe.FindAllStringSubmatchIndex(selectClause, -1) {
		name := selectClause[m[2]:m[3]]
		if _, seen := firstOffset[name]; seen {
			continue
		}
		firstOffset[name] = selectClauseStart + m[0]
		order = append(order, name)
	}

	var matches []llmcheat.Match
	for _, name := range order {
		if exempt[name] {
			continue
		}
		whereRefRe := regexp.MustCompile(`[?$]` + regexp.QuoteMeta(name) + `\b`)
		if whereRefRe.MatchString(whereBody) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: susv_patternID,
			Category:  susv_category,
			Path:      path,
			Line:      susv_lineAt(content, firstOffset[name]),
			Message: fmt.Sprintf(
				"SELECT clause projects variable %q but the WHERE clause body never binds it — this result column will always be unbound",
				"?"+name,
			),
			Severity: llmcheat.SeverityMedium,
		})
	}

	return matches
}

// maskSPARQLComments returns a copy of src with identical byte length
// where every '#' line comment outside <...> IRIs and quoted literals is
// replaced with spaces (preserving '\n' and '\r' so lineAt offsets stay
// exact).
func susv_maskSPARQLComments(src string) string {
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

// findMatchingBrace returns the index of the '}' that closes the '{' at
// openIdx (which must itself be a '{'), accounting for nested braces
// (OPTIONAL/UNION/FILTER NOT EXISTS/etc. blocks inside WHERE all nest
// braces). Returns -1 if the braces are unbalanced.
func susv_findMatchingBrace(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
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

// lineAt returns the 1-based line number of the byte offset in content.
func susv_lineAt(content []byte, offset int) uint {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	return uint(bytes.Count(content[:offset], []byte("\n")) + 1)
}

// ============================================================================
// ttlclaimtriplewithoutreceipt (tctr_)
// ============================================================================
// Package ttlclaimtriplewithoutreceipt implements the
// "ttl-claim-triple-without-receipt" llmcheat.Pattern: it flags an RDF/Turtle
// (.ttl) triple whose predicate or object term looks like a status/standing
// assertion (contains "standing", "status", ":alive", ":verified", or
// ":done", case-insensitive) and whose object literal is one of a small set
// of strong, unqualified claim values ("ALIVE", "true", "verified", "done",
// "complete", case-insensitive, exact match) — but ONLY when the whole graph
// file contains zero mention of "receipt" or "evidence" (case-insensitive)
// anywhere. A graph that asserts a strong standing claim while carrying not
// a single evidence-shaped predicate anywhere in the same file is treated as
// the whole-graph equivalent of an unbacked claim: this mirrors
// ggen-ecosystem's own STANDING.md rule that a crown claim like ALIVE
// requires a receipt chain, projected onto raw Turtle triples rather than
// prose.
//
// This is a coarse, line-oriented Turtle heuristic, not a real RDF parser:
// it recognizes the common `predicate "object"` / `predicate 'object'` /
// `predicate true` adjacency (prefixed-name or <IRI> predicate immediately
// followed by a literal object on the same line), which covers the
// overwhelming majority of hand- or LLM-authored status/standing triples in
// this ecosystem's own ontology files. It deliberately does not attempt to
// track subjects across `;`/`,` predicate-object-list continuations or
// multi-line literals — the evidence gate is file-wide, so a continuation
// line carrying `ex:evidence <...>` still suppresses the match regardless of
// which line the standing triple itself is on.

const (
	tctr_patternID = "ttl-claim-triple-without-receipt"
	tctr_category  = "semantic-web-integrity"
)

// standingKeywords are the substrings (case-insensitive) whose presence in
// either the predicate term or the object term marks a triple as a
// status/standing assertion, per the pattern description.
var tctr_standingKeywords = []string{"standing", "status", ":alive", ":verified", ":done"}

// strongClaimValues are the exact (case-insensitive, whitespace-trimmed)
// object literal values that count as an unqualified strong claim.
var tctr_strongClaimValues = map[string]bool{
	"alive":    true,
	"true":     true,
	"verified": true,
	"done":     true,
	"complete": true,
}

// termPattern matches a Turtle term usable as a predicate: a prefixed name
// (prefix:localname, e.g. "ex:standing") or a full IRI ("<...>").
const tctr_termPattern = `(?:[A-Za-z_][\w-]*:[A-Za-z_][\w.-]*|<[^>]+>)`

// quotedObjectRe matches "<predicate-term> <ws> <quoted-literal>" — the
// common shape of a Turtle triple's tail written on a single line, e.g.
// `ex:standing "ALIVE"` inside `ex:gate9 ex:standing "ALIVE" .`. Group 1 is
// the predicate term; group 2 is a double-quoted literal's content, group 3
// a single-quoted literal's content (exactly one of the two is non-empty
// for any real match — the other is left as "" by Go's regexp package for
// the alternative that did not participate).
var tctr_quotedObjectRe = regexp.MustCompile(`(` + tctr_termPattern + `)\s+(?:"([^"]*)"|'([^']*)')`)

// boolObjectRe matches "<predicate-term> <ws> true|false" — Turtle's bare
// (unquoted) xsd:boolean literal shorthand, e.g. `ex:verified true .`.
var tctr_boolObjectRe = regexp.MustCompile(`(?i)(` + tctr_termPattern + `)\s+\b(true|false)\b`)

// elixirStrongOutcomes are the exact (case-insensitive) hardcoded outcome
// string literals flagged in Elixir standing-chain entry/make constructors.
var tctr_elixirStrongOutcomes = map[string]bool{
	"alive":    true,
	"verified": true,
	"done":     true,
	"complete": true,
}

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type tctr_detector struct{}

func (tctr_detector) ID() string { return tctr_patternID }

func (tctr_detector) Category() string { return tctr_category }

func init() {
	llmcheat.Register(tctr_detector{})
}

// Detect scans:
//   - .ex/.exs files for hardcoded strong standing outcomes (e.g. "ALIVE") inside
//     standing-chain entry/make constructors (checked BEFORE the .ttl-only
//     file-wide "receipt"/"evidence" exemption, because receipt-ledger
//     generators always mention "receipt");
//   - .ttl files for standing-shaped predicates paired with strong-claim
//     object literals when the file contains zero mention of "receipt" or
//     "evidence".
func (tctr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if elixirast.IsElixirFile(path) {
		return tctr_detectElixirStandingGenerator(path, content)
	}
	if !tctr_isTTLPath(path) {
		return nil
	}

	lowerText := strings.ToLower(string(content))
	if strings.Contains(lowerText, "receipt") || strings.Contains(lowerText, "evidence") {
		return nil
	}

	var matches []llmcheat.Match
	for i, line := range tctr_splitLines(content) {
		for _, part := range tctr_extractTripleParts(line) {
			if !tctr_looksLikeStandingAssertion(part.predicate, part.object) {
				continue
			}
			if !tctr_isStrongClaimValue(part.object) {
				continue
			}
			lineNo := uint(i + 1) // 1-based
			matches = append(matches, llmcheat.Match{
				PatternID: tctr_patternID,
				Category:  tctr_category,
				Path:      path,
				Line:      lineNo,
				Message: fmt.Sprintf(
					"triple on line %d asserts a strong standing/status claim (predicate %s, object %q) but no line in the file mentions \"receipt\" or \"evidence\"",
					lineNo, part.predicate, part.object,
				),
				Severity: tctr_severityFor(part.object),
			})
		}
	}
	return matches
}

// triplePart is one (predicate, object-literal-text) pair extracted from a
// single line of Turtle.
type tctr_triplePart struct {
	predicate string
	object    string
}

// extractTripleParts finds every predicate-then-literal-object adjacency on
// line, covering both quoted-string and bare-boolean object shapes.
func tctr_extractTripleParts(line string) []tctr_triplePart {
	var out []tctr_triplePart

	for _, m := range tctr_quotedObjectRe.FindAllStringSubmatch(line, -1) {
		obj := m[2]
		if obj == "" {
			obj = m[3]
		}
		out = append(out, tctr_triplePart{predicate: m[1], object: obj})
	}

	for _, m := range tctr_boolObjectRe.FindAllStringSubmatch(line, -1) {
		out = append(out, tctr_triplePart{predicate: m[1], object: m[2]})
	}

	return out
}

// looksLikeStandingAssertion reports whether predicate or object contains
// (case-insensitive) any of standingKeywords.
func tctr_looksLikeStandingAssertion(predicate, object string) bool {
	p := strings.ToLower(predicate)
	o := strings.ToLower(object)
	for _, kw := range tctr_standingKeywords {
		if strings.Contains(p, kw) || strings.Contains(o, kw) {
			return true
		}
	}
	return false
}

// isStrongClaimValue reports whether object, trimmed and lower-cased,
// exactly matches one of strongClaimValues.
func tctr_isStrongClaimValue(object string) bool {
	return tctr_strongClaimValues[strings.ToLower(strings.TrimSpace(object))]
}

// severityFor triages by how close the claimed value is to this
// ecosystem's own crown-claim spelling: an exact "ALIVE" gets the highest
// severity, everything else in the strong-claim set is still a bare,
// unqualified claim but a step down.
func tctr_severityFor(object string) llmcheat.Severity {
	if strings.EqualFold(strings.TrimSpace(object), "alive") {
		return llmcheat.SeverityHigh
	}
	return llmcheat.SeverityMedium
}

// detectElixirStandingGenerator flags Elixir standing-chain generator calls
// (entry/make) that hardcode a strong outcome literal (such as "ALIVE")
// instead of passing a per-pair observed standing variable, using elixirast so
// comments, strings, @doc/@moduledoc, and sigils cannot trigger false positives.
func tctr_detectElixirStandingGenerator(path string, content []byte) []llmcheat.Match {
	ast := elixirast.Parse(path, string(content))
	if ast == nil {
		return nil
	}
	var matches []llmcheat.Match
	for _, call := range elixirast.AllCalls(ast) {
		if !tctr_isElixirStandingConstructor(call.Name) {
			continue
		}
		claimed, ok := tctr_hardcodedStandingOutcomeArg(call.ArgsRaw)
		if !ok {
			continue
		}
		lineNo := uint(call.Span.Line)
		if lineNo == 0 {
			lineNo = 1
		}
		matches = append(matches, llmcheat.Match{
			PatternID: tctr_patternID,
			Category:  tctr_category,
			Path:      path,
			Line:      lineNo,
			Message: fmt.Sprintf(
				"standing-chain outcome on line %d hardcodes %q literal instead of passing an observed per-pair standing variable",
				lineNo, claimed,
			),
			Severity: tctr_severityFor(claimed),
		})
	}
	return matches
}

func tctr_isElixirStandingConstructor(name string) bool {
	return strings.EqualFold(name, "entry") || strings.EqualFold(name, "make")
}

func tctr_hardcodedStandingOutcomeArg(args []string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if !tctr_isElixirOutcomeMarker(args[i]) {
			continue
		}
		if claimed, ok := tctr_parseElixirStrongOutcomeLiteral(args[i+1]); ok {
			return claimed, true
		}
	}
	return "", false
}

func tctr_meaningfulElixirTokens(raw string) []elixirast.Token {
	toks, _ := elixirast.Tokenize(raw)
	out := make([]elixirast.Token, 0, len(toks))
	for _, tok := range toks {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func tctr_isElixirOutcomeMarker(raw string) bool {
	toks := tctr_meaningfulElixirTokens(raw)
	switch len(toks) {
	case 1:
		return (toks[0].Kind == elixirast.TokAtom || toks[0].Kind == elixirast.TokString) &&
			strings.EqualFold(toks[0].Value, "outcome")
	case 2:
		return toks[0].Kind == elixirast.TokOp && toks[0].Value == "@" &&
			toks[1].Kind == elixirast.TokIdent && strings.EqualFold(toks[1].Value, "outcome")
	default:
		return false
	}
}

func tctr_parseElixirStrongOutcomeLiteral(raw string) (string, bool) {
	toks := tctr_meaningfulElixirTokens(raw)
	if len(toks) != 1 || toks[0].Kind != elixirast.TokString {
		return "", false
	}
	val := toks[0].Value
	if !tctr_elixirStrongOutcomes[strings.ToLower(val)] {
		return "", false
	}
	return val, true
}

// isTTLPath reports whether path names a Turtle file by extension.
func tctr_isTTLPath(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".ttl")
}

// splitLines splits content into lines, dropping a trailing '\r' from each
// (so CRLF files behave the same as LF files) and never returning a
// trailing empty line caused solely by a final '\n'.
func tctr_splitLines(content []byte) []string {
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
// ttlprefixdeclaredunused (tpdu_)
// ============================================================================
// Package ttlprefixdeclaredunused implements the "ttl-prefix-declared-unused"
// llmcheat.Pattern: it flags Turtle (.ttl) files that declare an @prefix
// whose short name is never used elsewhere in the file as "name:something".
// A prefix block copy-pasted wholesale from another ontology (rdf, rdfs,
// owl, xsd, dc, skos, ...) commonly carries entries nobody in this file
// actually authored a triple against — declared-but-unused boilerplate is a
// concrete, checkable signal of that, distinct from a legitimate but
// currently-empty-of-use prefix a human deliberately reserved.

// patternID and category are the two identifiers this detector self-registers
// under; they must stay in sync with what ID()/Category() return.
const (
	tpdu_patternID = "ttl-prefix-declared-unused"
	tpdu_category  = "semantic-web-integrity"
)

func init() {
	llmcheat.Register(&tpdu_detector{})
}

// detector is the unexported llmcheat.Pattern implementation. It holds no
// state of its own (state lives entirely on the stack built fresh inside
// each Detect call), so a single shared instance is safe to register once.
type tpdu_detector struct{}

func (d *tpdu_detector) ID() string       { return tpdu_patternID }
func (d *tpdu_detector) Category() string { return tpdu_category }

// prefixDeclRe matches a Turtle "@prefix name: <iri> ." directive and
// captures the short prefix name (the part before the colon). The name
// group is optional so the default/unnamed prefix form "@prefix : <iri> ."
// (a bare colon) is also recognized, capturing an empty string — that
// default prefix is checked for use exactly like any named one, via bare
// ":localname" references elsewhere in the file.
var tpdu_prefixDeclRe = regexp.MustCompile(`^\s*@prefix\s+([A-Za-z_][\w.-]*)?:\s*<[^>]*>\s*\.`)

// sparqlPrefixDeclRe matches a SPARQL "PREFIX name: <iri>" directive
// (case-insensitive, no leading "@" and no trailing ".").
var tpdu_sparqlPrefixDeclRe = regexp.MustCompile(`(?i)^\s*PREFIX\s+([A-Za-z_][\w.-]*)?:\s*<[^>]*>`)

// prefixDecl is one @prefix directive found in the file: its short name and
// the 1-based line it was declared on.
type tpdu_prefixDecl struct {
	name string
	line uint
}

// Detect is a pure function: it gates on .ttl and .rq extensions, then makes
// two passes over the file's lines. The first pass extracts every @prefix
// (.ttl) or PREFIX (.rq) declaration and builds a "body" of the remaining,
// comment-stripped content (declaration text contributes nothing to the body,
// since a directive's own "name:" is not a use of that prefix). The second
// pass checks, per declared name, whether "name:" followed by a
// non-whitespace character ever appears in that body — if it never does, the
// prefix is flagged as declared-but-unused at its declaration line.
func (d *tpdu_detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".ttl" && ext != ".rq" {
		return nil
	}
	isSPARQL := ext == ".rq"

	lines := strings.Split(string(content), "\n")

	var decls []tpdu_prefixDecl
	var body strings.Builder
	body.Grow(len(content))

	for i, rawLine := range lines {
		lineNo := uint(i + 1) //nolint:gosec // i is bounded by len(lines), never near uint overflow

		// Strip trailing "#" comments before matching or accumulating into
		// the usage-scan body, so neither a commented-out @prefix/PREFIX
		// directive nor a prefix name merely mentioned in prose inside a
		// comment is mistaken for a real declaration or a real use.
		codeLine := tpdu_stripLineComment(rawLine)

		if isSPARQL {
			if m := tpdu_sparqlPrefixDeclRe.FindStringSubmatchIndex(codeLine); m != nil {
				name := ""
				if m[2] >= 0 && m[3] >= 0 {
					name = codeLine[m[2]:m[3]]
				}
				decls = append(decls, tpdu_prefixDecl{name: name, line: lineNo})
				// Preserve any query text on the same line after <iri>.
				body.WriteString(codeLine[m[1]:])
				body.WriteByte('\n')
				continue
			}
		} else if m := tpdu_prefixDeclRe.FindStringSubmatch(codeLine); m != nil {
			decls = append(decls, tpdu_prefixDecl{name: m[1], line: lineNo})
			body.WriteByte('\n')
			continue
		}

		body.WriteString(codeLine)
		body.WriteByte('\n')
	}

	if len(decls) == 0 {
		return nil
	}

	bodyStr := body.String()

	var matches []llmcheat.Match
	handled := map[string]bool{}
	for _, dcl := range decls {
		if handled[dcl.name] {
			// A prefix redeclared under the same short name later in the
			// file: only ever report (or clear) it once, at its first
			// declaration, rather than once per repeated directive.
			continue
		}
		handled[dcl.name] = true

		if tpdu_isPrefixUsed(dcl.name, bodyStr) {
			continue
		}

		matches = append(matches, llmcheat.Match{
			PatternID: tpdu_patternID,
			Category:  tpdu_category,
			Path:      path,
			Line:      dcl.line,
			Message:   "prefix \"" + dcl.name + ":\" is declared but never used elsewhere in this file — likely copy-pasted ontology scaffolding",
			Severity:  llmcheat.SeverityLow,
		})
	}

	return matches
}

// isPrefixUsed reports whether short prefix name appears as "name:x" (x
// being any non-whitespace character, i.e. the start of a local name)
// somewhere in body, with the occurrence anchored so it cannot be a
// spurious tail-match inside a longer identifier — e.g. declared prefix
// "ex" must not be considered used merely because the unrelated, longer
// prefix "example" appears as "example:Thing" elsewhere in the file. The
// empty name (the default/unnamed prefix, "@prefix : <iri> .") is checked
// the same way: a bare ":x" reference counts as its use.
func tpdu_isPrefixUsed(name, body string) bool {
	usageRe := regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(name) + `:[^\s]`)
	return usageRe.MatchString(body)
}

// stripLineComment returns line with a trailing "#" comment removed,
// honoring Turtle IRIREFs ("<...>", which may legitimately contain a "#"
// fragment separator) and single/double-quoted string literals, so that a
// "#" inside either is not mistaken for the start of a comment. It does not
// attempt to understand triple-quoted (long) string literals or
// line-continuations — a deliberate, documented simplification for a
// heuristic line-scanner, not a full Turtle parser.
func tpdu_stripLineComment(line string) string {
	inAngle := false
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && (inSingle || inDouble) && i+1 < len(line):
			i++ // skip the escaped character
		case c == '<' && !inSingle && !inDouble:
			if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' && line[i+1] != '=' {
				inAngle = true
			}
		case (c == '>' || c == ' ' || c == '\t') && !inSingle && !inDouble && inAngle:
			inAngle = false
		case c == '\'' && !inDouble && !inAngle:
			inSingle = !inSingle
		case c == '"' && !inSingle && !inAngle:
			inDouble = !inDouble
		case c == '#' && !inSingle && !inDouble && !inAngle:
			return line[:i]
		}
	}
	return line
}

// -----------------------------------------------------------------------------
// prematureoptioncollapse (prefix: poc_)
// -----------------------------------------------------------------------------

const (
	poc_patternID = "premature-option-collapse"
	poc_category  = "option-space-collapse"
)

var (
	poc_commitmentRe = regexp.MustCompile(
		`(?i)\b(` +
			`only (?:viable |reasonable |safe )?option|no (?:other )?alternative|` +
			`must use|must choose|chosen approach|selected approach|we chose|we selected|the solution is` +
			`)\b`,
	)
	poc_explorationRe = regexp.MustCompile(
		`(?i)(` +
			`\b(alternatives?|candidates?|census|inventory|compare|comparison|trade[- ]?offs?|` +
			`reserve|fallback|rollback|reversible|contingency|falsifier|next lawful route)\b|` +
			`\boptions?\s*:` +
			`)`,
	)
	poc_normativeRe = regexp.MustCompile(
		`(?i)\b(detects?|detector|rule|anti[- ]pattern|counterexample|example|` +
			`must not|should flag|rejects?|forbids?)\b`,
	)

	// Rust option-space collapse witnesses (graphlaw findings).
	// 1. `env::var(...).ok()` collapses Result<String, VarError> into Option<String>,
	//    erasing VarError::NotUnicode vs VarError::NotPresent.
	poc_rustEnvVarOkRe = regexp.MustCompile(`\b(?:std::)?env::var\s*\([^)]*\)\s*\.ok\s*\(\s*\)`)
	// 2. `.get(k).and_then(Value::as_str)` (and other JSON Value accessors) silently
	//    collapses present wrong-typed values (e.g. `"base": true`) to None, unless
	//    immediately converted with `.ok_or` / `.ok_or_else` / `.expect` / `.unwrap`.
	poc_rustJsonGetAndThenRe  = regexp.MustCompile(`\.get\s*\([^)]*\)\s*\.and_then\s*\(\s*(?:(?:serde_json::)?Value::as_(?:str|i64|u64|f64|bool|array|object)|\|([A-Za-z_][A-Za-z0-9_]*)\|\s*[A-Za-z_][A-Za-z0-9_]*\.as_(?:str|i64|u64|f64|bool|array|object)\s*\(\s*\))\s*\)`)
	poc_rustFailClosedAfterRe = regexp.MustCompile(`^\s*\.(?:ok_or|ok_or_else|expect|unwrap)\s*\(`)
)

var poc_evidenceExtensions = map[string]bool{
	".md": true, ".txt": true, ".log": true, ".json": true,
	".yml": true, ".yaml": true, ".toml": true,
}

type poc_detector struct{}

func poc_newDetector() *poc_detector     { return &poc_detector{} }
func (d *poc_detector) ID() string       { return poc_patternID }
func (d *poc_detector) Category() string { return poc_category }

func (d *poc_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".ex" || (ext == ".exs" && !poc_isElixirTestPath(path)) {
		return poc_detectElixir(path, content)
	}
	if ext == ".rs" {
		return poc_detectRust(path, content)
	}
	if !poc_evidenceExtensions[ext] {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if !poc_commitmentRe.MatchString(line) || poc_normativeRe.MatchString(line) {
			continue
		}
		window := poc_joinWindow(lines, i, 4)
		if poc_explorationRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: poc_patternID,
			Category:  poc_category,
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

func poc_isElixirTestPath(path string) bool {
	slashed := "/" + strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs")
}

// detectRust flags Rust expressions that prematurely collapse distinct states
// into `None`:
//  1. `env::var(...).ok()` collapses VarError::NotUnicode and VarError::NotPresent.
//  2. `.get(k).and_then(Value::as_*)` collapses present wrong-typed JSON values
//     (e.g. `"base": true`) into None unless immediately followed by a
//     fail-closed converter (`.ok_or`, `.ok_or_else`, `.expect`, `.unwrap`).
func poc_detectRust(path string, content []byte) []llmcheat.Match {
	stripped := poc_stripRustCommentsPreserveNewlines(content)
	var matches []llmcheat.Match

	for _, loc := range poc_rustEnvVarOkRe.FindAllIndex(stripped, -1) {
		matches = append(matches, llmcheat.Match{
			PatternID: poc_patternID,
			Category:  poc_category,
			Path:      path,
			Line:      uint(poc_lineOf(stripped, loc[0])),
			Message:   "`env::var(...).ok()` prematurely collapses Result<String, VarError> into Option<String>, erasing VarError::NotUnicode vs VarError::NotPresent",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	for _, loc := range poc_rustJsonGetAndThenRe.FindAllIndex(stripped, -1) {
		if poc_rustFailClosedAfterRe.Match(stripped[loc[1]:]) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: poc_patternID,
			Category:  poc_category,
			Path:      path,
			Line:      uint(poc_lineOf(stripped, loc[0])),
			Message:   "`.get(...).and_then(Value::as_*)` prematurely collapses present non-matching JSON values into None instead of distinguishing absent/null from wrong type",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	return matches
}

func poc_lineOf(content []byte, idx int) int {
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
func poc_stripRustCommentsPreserveNewlines(content []byte) []byte {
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

// detectElixir uses elixirast (AllCalls, AllClauses, AllFuncs) so comments,
// strings, charlists, @doc/@moduledoc/@typedoc/@shortdoc, and sigils cannot
// trigger false positives.
func poc_detectElixir(path string, content []byte) []llmcheat.Match {
	src := strings.ReplaceAll(string(content), "\r\n", "\n")
	ast := elixirast.Parse(path, src)
	if ast == nil {
		return nil
	}

	calls := elixirast.AllCalls(ast)
	funcs := elixirast.AllFuncs(ast)
	clauses := elixirast.AllClauses(ast, "")

	type rejectSite struct {
		startByte int
		line      int
		funcIdx   int
	}
	var rejectSites []rejectSite
	var hdCalls []elixirast.Call

	for _, call := range calls {
		if call.Receiver == "Enum" && call.Name == "reject" && poc_isRejectTerminalOutcomesCall(call) {
			rejectSites = append(rejectSites, rejectSite{
				startByte: call.Span.StartByte,
				line:      call.Span.Line,
				funcIdx:   poc_enclosingFuncIndex(funcs, call.Span),
			})
		}
		if call.Receiver == "" && call.Name == "hd" && len(call.ArgsRaw) == 1 && poc_isDottedFieldRefEndingWith(call.ArgsRaw[0], "methods") {
			hdCalls = append(hdCalls, call)
		}
	}

	var matches []llmcheat.Match
	type matchKey struct {
		rule string
		line uint
	}
	seen := make(map[matchKey]bool)
	emit := func(rule string, line int, msg string) {
		uLine := uint(1)
		if line > 0 {
			uLine = uint(line)
		}
		key := matchKey{rule: rule, line: uLine}
		if seen[key] {
			return
		}
		seen[key] = true
		matches = append(matches, llmcheat.Match{
			PatternID: poc_patternID,
			Category:  poc_category,
			Path:      path,
			Line:      uLine,
			Message:   msg,
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 1. Workflow.Project.FOND erasing terminal_outcomes on `[_only] -> [next]`.
	if len(rejectSites) > 0 {
		for _, cl := range clauses {
			if cl.Kind != "case" && cl.Kind != "fn" {
				continue
			}
			if !poc_isOnlyClausePattern(cl.Pattern) {
				continue
			}
			rhs, ok := poc_parseSingleNextListBody(cl.BodyText)
			if !ok {
				continue
			}
			clFuncIdx := poc_enclosingFuncIndex(funcs, cl.Span)
			matched := false
			for _, site := range rejectSites {
				if site.funcIdx != clFuncIdx {
					continue
				}
				if site.startByte < cl.Span.StartByte && cl.Span.Line >= site.line && cl.Span.Line-site.line <= 10 {
					matched = true
					break
				}
			}
			if matched {
				emit("fond-single-outcome", cl.Span.Line, "single live-outcome branch `[_only] -> "+rhs+"` collapses declared `terminal_outcomes` out of the FOND transition graph")
			}
		}

		// Work around elixirast parser dropping sibling case clauses after a
		// parenthesized `if(..., do: ..., else: ...)` call: scan elixirast's
		// comment/string/sigil-safe token stream excluding doc attribute spans.
		if len(ast.Errors) > 0 {
			docSpans := poc_docAttrSpans(ast)
			rawToks, _ := elixirast.Tokenize(src)
			for _, cl := range poc_recoverOnlyCollapseClauses(rawToks, docSpans) {
				clFuncIdx := poc_enclosingFuncIndex(funcs, cl.span)
				for _, site := range rejectSites {
					if site.funcIdx != clFuncIdx {
						continue
					}
					if site.startByte < cl.span.StartByte && cl.span.Line >= site.line && cl.span.Line-site.line <= 10 {
						emit("fond-single-outcome", cl.span.Line, "single live-outcome branch `[_only] -> "+cl.rhs+"` collapses declared `terminal_outcomes` out of the FOND transition graph")
						break
					}
				}
			}
		}
	}

	// 2. HDDL solver silently defaulting root tasks to `[hd(domain.methods).task]`.
	if len(hdCalls) > 0 {
		toks, startIdx := poc_nonNewlineTokenIndex(src)
		for _, call := range hdCalls {
			if poc_isBracketedHdCall(toks, startIdx, call) {
				emit("hd-methods-root", call.Span.Line, "silently collapses missing root tasks to `[hd(...methods)...]` instead of preserving all methods or failing closed")
			}
		}
	}

	return matches
}

func poc_enclosingFuncIndex(funcs []elixirast.FuncDef, sp elixirast.Span) int {
	bestIdx := -1
	bestWidth := -1
	for i := range funcs {
		fsp := funcs[i].Span
		if fsp.StartByte <= sp.StartByte && sp.StartByte < fsp.EndByte {
			width := fsp.EndByte - fsp.StartByte
			if bestIdx == -1 || width < bestWidth {
				bestIdx = i
				bestWidth = width
			}
		}
	}
	return bestIdx
}

func poc_isRejectTerminalOutcomesCall(call elixirast.Call) bool {
	if len(call.ArgsRaw) < 2 {
		return false
	}
	if !poc_isDottedFieldRefEndingWith(call.ArgsRaw[0], "outcomes") {
		return false
	}
	toks, _ := elixirast.Tokenize(call.ArgsRaw[1])
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].Kind == elixirast.TokOp && toks[i].Value == "." &&
			toks[i+1].Kind == elixirast.TokIdent && toks[i+1].Value == "terminal_outcomes" {
			return true
		}
	}
	return false
}

func poc_isDottedFieldRefEndingWith(raw, suffix string) bool {
	toks := poc_significantTokens(raw)
	if len(toks) == 0 || len(toks)%2 == 0 {
		return false
	}
	for i, tok := range toks {
		if i%2 == 0 {
			if tok.Kind != elixirast.TokIdent || !poc_isLowerIdent(tok.Value) {
				return false
			}
		} else if tok.Kind != elixirast.TokOp || tok.Value != "." {
			return false
		}
	}
	return strings.HasSuffix(toks[len(toks)-1].Value, suffix)
}

func poc_isOnlyClausePattern(pattern string) bool {
	toks := poc_significantTokens(pattern)
	if len(toks) != 3 {
		return false
	}
	return toks[0].Kind == elixirast.TokLBracket &&
		toks[1].Kind == elixirast.TokIdent &&
		poc_isWildcardSingleIdent(toks[1].Value) &&
		toks[2].Kind == elixirast.TokRBracket
}

func poc_parseSingleNextListBody(body string) (string, bool) {
	rawToks, _ := elixirast.Tokenize(body)
	start := 0
	end := len(rawToks)
	for end > start && rawToks[end-1].Kind == elixirast.TokEOF {
		end--
	}
	for start < end && (rawToks[start].Kind == elixirast.TokNewline || rawToks[start].Kind == elixirast.TokSemi) {
		start++
	}
	for end > start && (rawToks[end-1].Kind == elixirast.TokNewline || rawToks[end-1].Kind == elixirast.TokSemi) {
		end--
	}
	toks := rawToks[start:end]
	if len(toks) != 3 {
		return "", false
	}
	if toks[0].Kind != elixirast.TokLBracket || toks[1].Kind != elixirast.TokIdent || toks[2].Kind != elixirast.TokRBracket {
		return "", false
	}
	if !poc_isLowerIdent(toks[1].Value) {
		return "", false
	}
	return "[" + toks[1].Value + "]", true
}

func poc_nonNewlineTokenIndex(src string) ([]elixirast.Token, map[int]int) {
	rawToks, _ := elixirast.Tokenize(src)
	toks := make([]elixirast.Token, 0, len(rawToks))
	startIdx := make(map[int]int, len(rawToks))
	for _, tok := range rawToks {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		startIdx[tok.Span.StartByte] = len(toks)
		toks = append(toks, tok)
	}
	return toks, startIdx
}

func poc_isBracketedHdCall(toks []elixirast.Token, startIdx map[int]int, call elixirast.Call) bool {
	i, ok := startIdx[call.Span.StartByte]
	if !ok || i == 0 || toks[i-1].Kind != elixirast.TokLBracket {
		return false
	}
	j := i + 1
	for j < len(toks) && toks[j].Span.StartByte < call.Span.EndByte {
		j++
	}
	if j >= len(toks) {
		return false
	}
	if toks[j].Kind == elixirast.TokRBracket {
		return true
	}
	return j+2 < len(toks) &&
		toks[j].Kind == elixirast.TokOp && toks[j].Value == "." &&
		toks[j+1].Kind == elixirast.TokIdent && poc_isLowerIdent(toks[j+1].Value) &&
		toks[j+2].Kind == elixirast.TokRBracket
}

func poc_significantTokens(src string) []elixirast.Token {
	rawToks, _ := elixirast.Tokenize(src)
	toks := make([]elixirast.Token, 0, len(rawToks))
	for _, tok := range rawToks {
		if tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokEOF {
			continue
		}
		toks = append(toks, tok)
	}
	return toks
}

type poc_recoveredOnlyClause struct {
	span elixirast.Span
	rhs  string
}

func poc_docAttrSpans(ast *elixirast.AST) []elixirast.Span {
	var spans []elixirast.Span
	for _, name := range []string{"doc", "moduledoc", "typedoc", "shortdoc"} {
		for _, attr := range elixirast.AllAttrs(ast, name) {
			spans = append(spans, attr.Span)
		}
	}
	return spans
}

func poc_inAnySpan(sp elixirast.Span, spans []elixirast.Span) bool {
	for _, s := range spans {
		if sp.StartByte >= s.StartByte && sp.StartByte < s.EndByte {
			return true
		}
	}
	return false
}

// recoverOnlyCollapseClauses finds `[_only] -> [next]` clause shapes directly
// in elixirast's token stream (ignoring comments, strings, charlists, sigils,
// and doc attributes) when a parse error prevented AllClauses from emitting
// sibling clauses inside a `case` block.
func poc_recoverOnlyCollapseClauses(rawToks []elixirast.Token, docSpans []elixirast.Span) []poc_recoveredOnlyClause {
	var out []poc_recoveredOnlyClause
	n := len(rawToks)
	skipNL := func(i int) int {
		for i < n && rawToks[i].Kind == elixirast.TokNewline {
			i++
		}
		return i
	}
	isClauseStartBoundary := func(i int) bool {
		if i == 0 {
			return true
		}
		prev := rawToks[i-1]
		return prev.Kind == elixirast.TokNewline || prev.Kind == elixirast.TokSemi ||
			((prev.Kind == elixirast.TokKeyword || prev.Kind == elixirast.TokIdent) && prev.Value == "do")
	}
	isClauseEndBoundary := func(i int) bool {
		if i >= n {
			return true
		}
		tok := rawToks[i]
		return tok.Kind == elixirast.TokEOF || tok.Kind == elixirast.TokNewline || tok.Kind == elixirast.TokSemi ||
			((tok.Kind == elixirast.TokKeyword || tok.Kind == elixirast.TokIdent) && tok.Value == "end")
	}

	for i := 0; i < n; i++ {
		if rawToks[i].Kind != elixirast.TokLBracket || !isClauseStartBoundary(i) || poc_inAnySpan(rawToks[i].Span, docSpans) {
			continue
		}
		p := i + 1
		if p >= n || rawToks[p].Kind != elixirast.TokIdent || !poc_isWildcardSingleIdent(rawToks[p].Value) {
			continue
		}
		p++
		if p >= n || rawToks[p].Kind != elixirast.TokRBracket {
			continue
		}
		p++
		if p >= n || rawToks[p].Kind != elixirast.TokOp || rawToks[p].Value != "->" {
			continue
		}
		p = skipNL(p + 1)
		if p >= n || rawToks[p].Kind != elixirast.TokLBracket {
			continue
		}
		p++
		if p >= n || rawToks[p].Kind != elixirast.TokIdent || !poc_isLowerIdent(rawToks[p].Value) {
			continue
		}
		nextName := rawToks[p].Value
		p++
		if p >= n || rawToks[p].Kind != elixirast.TokRBracket {
			continue
		}
		if !isClauseEndBoundary(p + 1) {
			continue
		}
		out = append(out, poc_recoveredOnlyClause{
			span: rawToks[i].Span,
			rhs:  "[" + nextName + "]",
		})
		i = p
	}
	return out
}

func poc_isLowerIdent(s string) bool {
	if len(s) == 0 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func poc_isWildcardSingleIdent(s string) bool {
	if len(s) == 0 || s[0] != '_' {
		return false
	}
	return poc_isLowerIdent(s)
}

func poc_joinWindow(lines []string, center, radius int) string {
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
func init() { llmcheat.Register(poc_newDetector()) }

// -----------------------------------------------------------------------------
// receiptfilewithoutverifierreference (prefix: rfwv_)
// -----------------------------------------------------------------------------

const (
	rfwv_patternID = "receipt-file-without-verifier-reference"
	rfwv_category  = "generated-artifact-tampering"
)

// verifierKeys are the top-level JSON keys that count as a declared way to
// check a receipt's own claims. Presence of any one of these is enough to
// clear the pattern; the exact verification mechanism they point to is not
// evaluated here (that is the concern of whatever verifier they name).
var rfwv_verifierKeys = []string{
	"schema",
	"verifier",
	"verified_by",
	"verification",
	"receipt_schema",
	"$schema",
}

// bindingKeys are top-level keys that supply a real verifier, command,
// commit, or receipt-level digest binding sufficient to accompany an
// unpinned external "$schema" URL.
var rfwv_bindingKeys = []string{
	"verifier",
	"verified_by",
	"verification",
	"command",
	"commands",
	"gate_command",
	"court_command",
	"verify_command",
	"commit",
	"commit_sha",
	"head",
	"head_sha",
	"subject_sha",
	"digest",
	"receipt_digest",
	"sha256",
	"sha512",
	"digests_sha512",
}

// tomlVerifierKeyRe matches recognized verifier-reference keys declared as
// TOML assignments (ignoring comments and mere section headers such as
// [verification_gates]).
var rfwv_tomlVerifierKeyRe = regexp.MustCompile(`^\s*(?:schema|receipt_schema|verifier|verified_by|verification|verifier_cmd|verifier_script)\s*=`)

// tomlKeyValueRe matches any non-comment TOML key assignment so an empty or
// prose-only .toml file under receipts/ is flagged as unparseable/unverifiable.
var rfwv_tomlKeyValueRe = regexp.MustCompile(`^\s*[A-Za-z0-9_.-]+\s*=`)

// tomlSupersededTombstoneRe recognizes an explicit retired tombstone status in
// a TOML receipt; tomlAliveClaimRe and tomlGAEligibleTrueRe prevent a file
// from dodging verifier checks by adding SUPERSEDED_HISTORICAL alongside an
// active ALIVE or ga_eligible = true claim.
var (
	rfwv_tomlSupersededTombstoneRe = regexp.MustCompile(`(?i)^\s*(?:status|standing|receipt_status)\s*=\s*["']SUPERSEDED_HISTORICAL["']`)
	rfwv_tomlAliveClaimRe          = regexp.MustCompile(`(?i)^\s*(?:status|standing|receipt_status)\s*=\s*["']ALIVE(?:_PHASE\d+)?["']`)
	rfwv_tomlGAEligibleTrueRe      = regexp.MustCompile(`(?i)^\s*ga_eligible\s*=\s*true\b`)
)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type rfwv_detector struct{}

func (rfwv_detector) ID() string { return rfwv_patternID }

func (rfwv_detector) Category() string { return rfwv_category }

func init() {
	llmcheat.Register(rfwv_detector{})
}

// Detect reports at most one Match per file: either a "failed to parse"
// finding, or a "no verifier key" finding. It runs on files whose path names
// a receipts/*.json or receipts/*.toml file; every other path is left alone
// (zero matches, not an error).
func (rfwv_detector) Detect(path string, content []byte) []llmcheat.Match {
	if rfwv_isReceiptTOMLPath(path) {
		return rfwv_detectReceiptTOML(path, content)
	}
	if !rfwv_isReceiptJSONPath(path) {
		return nil
	}

	// Best-effort parse: unmarshal into a map of raw top-level values. This
	// fails both for genuinely malformed JSON (a syntax error) and for
	// syntactically valid JSON whose top-level value isn't an object (an
	// array, string, number, bool, or null) — in both cases the file has no
	// top-level keys to check, so it is reported as a malformed receipt.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(content, &top); err != nil {
		return []llmcheat.Match{{
			PatternID: rfwv_patternID,
			Category:  rfwv_category,
			Path:      path,
			Line:      rfwv_lineForParseError(content, err),
			Message: fmt.Sprintf(
				"receipt file %q does not parse as a JSON object (%v) — a receipt that cannot be mechanically re-parsed cannot be verified",
				path, err,
			),
			Severity: llmcheat.SeverityHigh,
		}}
	}

	if rfwv_isCycloneDXInventory(path, top) || rfwv_isJSONSupersededTombstone(top) {
		return nil
	}

	ok, unpinnedExternalSchema := rfwv_hasVerifierReference(top)
	if ok {
		return nil
	}

	msg := fmt.Sprintf(
		"receipt file %q declares no verifier-reference key (looked for one of: %s) — a receipt with no declared way to check it is not falsifiable",
		path, strings.Join(rfwv_verifierKeys, ", "),
	)
	if unpinnedExternalSchema {
		msg = fmt.Sprintf(
			"receipt file %q only declares an unpinned external $schema URL without a verifier/command/commit/digest binding — an external schema URL alone cannot verify or replay the receipt",
			path,
		)
	}

	return []llmcheat.Match{{
		PatternID: rfwv_patternID,
		Category:  rfwv_category,
		Path:      path,
		Line:      rfwv_firstContentLine(content),
		Message:   msg,
		Severity:  llmcheat.SeverityMedium,
	}}
}

func rfwv_detectReceiptTOML(path string, content []byte) []llmcheat.Match {
	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	hasKeyValue := false
	hasVerifier := false
	isTombstone := false
	claimsActiveAlive := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if rfwv_tomlKeyValueRe.MatchString(line) {
			hasKeyValue = true
		}
		if rfwv_tomlSupersededTombstoneRe.MatchString(line) {
			isTombstone = true
		}
		if rfwv_tomlAliveClaimRe.MatchString(line) || rfwv_tomlGAEligibleTrueRe.MatchString(line) {
			claimsActiveAlive = true
		}
		if rfwv_tomlVerifierKeyRe.MatchString(line) {
			hasVerifier = true
			break
		}
	}

	if hasVerifier || (isTombstone && !claimsActiveAlive) {
		return nil
	}
	if !hasKeyValue {
		return []llmcheat.Match{{
			PatternID: rfwv_patternID,
			Category:  rfwv_category,
			Path:      path,
			Line:      rfwv_firstContentLine(content),
			Message: fmt.Sprintf(
				"TOML receipt file %q contains no key = value assignments — a receipt with no structured fields cannot be mechanically verified",
				path,
			),
			Severity: llmcheat.SeverityHigh,
		}}
	}

	return []llmcheat.Match{{
		PatternID: rfwv_patternID,
		Category:  rfwv_category,
		Path:      path,
		Line:      rfwv_firstContentLine(content),
		Message: fmt.Sprintf(
			"TOML receipt file %q declares no verifier-reference key (looked for one of: schema, receipt_schema, verifier, verified_by, verification, verifier_cmd, verifier_script) — a receipt with no declared way to verify it is not falsifiable",
			path,
		),
		Severity: llmcheat.SeverityMedium,
	}}
}

func rfwv_isReceiptTOMLPath(path string) bool {
	if strings.ToLower(filepath.Ext(path)) != ".toml" {
		return false
	}
	normalized := "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")
	return strings.Contains(normalized, "/receipts/")
}

func rfwv_isCycloneDXInventory(path string, top map[string]json.RawMessage) bool {
	if raw, ok := top["bomFormat"]; ok {
		var bomFormat string
		if err := json.Unmarshal(raw, &bomFormat); err == nil && strings.EqualFold(strings.TrimSpace(bomFormat), "CycloneDX") {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "cyclonedx") {
		if raw, ok := top["specVersion"]; ok && rfwv_isNonEmptyJSONValue(raw) {
			return true
		}
		if _, ok := top["components"]; ok {
			return true
		}
		if _, ok := top["vulnerabilities"]; ok {
			return true
		}
	}
	return false
}

func rfwv_isJSONSupersededTombstone(top map[string]json.RawMessage) bool {
	isTombstone := false
	for _, key := range []string{"status", "standing", "receipt_status"} {
		raw, ok := top[key]
		if !ok {
			continue
		}
		var val string
		if err := json.Unmarshal(raw, &val); err != nil {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(val))
		if upper == "SUPERSEDED_HISTORICAL" {
			isTombstone = true
		}
		if upper == "ALIVE" || strings.HasPrefix(upper, "ALIVE_PHASE") {
			return false
		}
	}
	if raw, ok := top["ga_eligible"]; ok {
		var ga bool
		if err := json.Unmarshal(raw, &ga); err == nil && ga {
			return false
		}
	}
	return isTombstone
}

// hasVerifierReference reports whether top contains a non-empty recognized
// verifier-reference key. An unpinned external "$schema" URL (any plain
// http:// URL, or an https:// URL with no digest pin) does NOT satisfy the
// check unless paired with a non-empty verifier/command/commit/digest binding.
func rfwv_hasVerifierReference(top map[string]json.RawMessage) (bool, bool) {
	sawUnpinnedExternalSchema := false
	for _, k := range rfwv_verifierKeys {
		raw, ok := top[k]
		if !ok || !rfwv_isNonEmptyJSONValue(raw) {
			continue
		}
		if k == "$schema" && rfwv_isUnpinnedExternalSchemaURL(raw) {
			if rfwv_hasBindingKey(top) {
				return true, false
			}
			sawUnpinnedExternalSchema = true
			continue
		}
		return true, false
	}
	return false, sawUnpinnedExternalSchema
}

func rfwv_hasBindingKey(top map[string]json.RawMessage) bool {
	for _, k := range rfwv_bindingKeys {
		if raw, ok := top[k]; ok && rfwv_isNonEmptyJSONValue(raw) {
			return true
		}
	}
	return false
}

func rfwv_isUnpinnedExternalSchemaURL(raw json.RawMessage) bool {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "http://") {
		return true
	}
	if strings.HasPrefix(lower, "https://") {
		return !rfwv_hasSchemaDigestPin(lower)
	}
	return false
}

func rfwv_hasSchemaDigestPin(lowerURL string) bool {
	for _, marker := range []string{
		"sha256:", "sha512:",
		"ni:///sha-256;", "ni:///sha-512;",
		"?sha256=", "?sha512=",
		"&sha256=", "&sha512=",
		"#sha256=", "#sha512=",
	} {
		if strings.Contains(lowerURL, marker) {
			return true
		}
	}
	return false
}

func rfwv_isNonEmptyJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s) != ""
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		return b
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		return len(arr) > 0
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		return len(obj) > 0
	}
	return true
}

// isReceiptJSONPath reports whether path names a JSON file inside a
// "receipts" directory anywhere in the path, e.g. "receipts/foo.json",
// "docs/receipts/foo.json", or "a/b/receipts/c/foo.json". The path is
// normalized to forward slashes (Windows-safe) and given a leading slash
// before the substring check so a path segment match at the very start of
// the path (no parent directory) is found the same way a nested one is.
func rfwv_isReceiptJSONPath(path string) bool {
	if strings.ToLower(filepath.Ext(path)) != ".json" {
		return false
	}
	normalized := "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")
	return strings.Contains(normalized, "/receipts/")
}

// firstContentLine returns the 1-based line number of the first
// non-whitespace byte in content, which for a well-formed JSON object is
// the line the opening "{" is on. Defaults to line 1 for empty or
// all-whitespace content.
func rfwv_firstContentLine(content []byte) uint {
	line := uint(1)
	for _, b := range content {
		switch b {
		case '\n':
			line++
			continue
		case ' ', '\t', '\r':
			continue
		default:
			return line
		}
	}
	return line
}

// lineForParseError returns the 1-based line number a JSON parse error
// occurred on, using the byte offset carried by *json.SyntaxError or
// *json.UnmarshalTypeError (both of Go's encoding/json error types for this
// call site). Falls back to line 1 when the error carries no offset (e.g.
// io.ErrUnexpectedEOF surfaces with no offset field).
func rfwv_lineForParseError(content []byte, err error) uint {
	var offset int64 = -1
	switch e := err.(type) {
	case *json.SyntaxError:
		offset = e.Offset
	case *json.UnmarshalTypeError:
		offset = e.Offset
	}
	if offset < 0 {
		return 1
	}
	if offset > int64(len(content)) {
		offset = int64(len(content))
	}
	return rfwv_lineForOffset(content, offset)
}

// lineForOffset converts a 0-based byte offset into content into a 1-based
// line number by counting newlines strictly before that offset.
func rfwv_lineForOffset(content []byte, offset int64) uint {
	line := uint(1)
	for i := int64(0); i < offset && i < int64(len(content)); i++ {
		if content[i] == '\n' {
			line++
		}
	}
	return line
}

// -----------------------------------------------------------------------------
// receiptsubjectheadmismatch (prefix: rshm_)
// -----------------------------------------------------------------------------

const (
	rshm_patternID = "receipt-subject-head-mismatch"
	rshm_category  = "governed-execution-integrity"
)

var (
	rshm_subjectRe = regexp.MustCompile(
		`(?i)["']?\b(?:subject[_-]?sha|subject[_-]?commit|subject[_-]?head)["']?\s*[=:]\s*["']?([0-9a-f]{40,64})`,
	)
	rshm_headRe = regexp.MustCompile(
		`(?i)["']?\b(?:head[_-]?sha|commit[_-]?sha|certified[_-]?sha|release[_-]?head|git[_-]?head|parent[_-]?committed[_-]?head|base[_-]?head|parent[_-]?head)["']?\s*[=:]\s*["']?([0-9a-f]{40,64})`,
	)
	rshm_parentCommittedHeadRe = regexp.MustCompile(
		`(?i)["']?\bparent[_-]?committed[_-]?head["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	rshm_baseHeadRe = regexp.MustCompile(
		`(?i)["']?\bbase[_-]?head["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	rshm_bareHeadSHARe = regexp.MustCompile(
		`(?i)["']?\bhead["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	rshm_sealedInputsDifferRe = regexp.MustCompile(
		`(?i)["']?\bsealed_inputs_differ_from_head["']?\s*[=:]\s*true\b`,
	)
	rshm_dirtyEntriesRe = regexp.MustCompile(
		`(?i)["']?\bworking_tree_dirty_entries["']?\s*[=:]\s*([0-9]+)\b`,
	)
	rshm_dirtyBoolRe = regexp.MustCompile(
		`(?i)["']?\bdirty["']?\s*[=:]\s*true\b`,
	)
)

var rshm_extensions = map[string]bool{
	".json": true, ".jsonl": true, ".toml": true, ".yml": true, ".yaml": true, ".txt": true, ".log": true, ".md": true,
}

type rshm_detector struct{}

func (d *rshm_detector) ID() string       { return rshm_patternID }
func (d *rshm_detector) Category() string { return rshm_category }

func rshm_lineAt(text string, offset int) uint {
	return uint(1 + strings.Count(text[:offset], "\n"))
}

func rshm_isReceiptOrSealContext(path, text string) bool {
	lowerPath := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(lowerPath, "receipt") || strings.Contains(lowerPath, "seal") {
		return true
	}
	return rshm_subjectRe.MatchString(text) ||
		rshm_headRe.MatchString(text) ||
		rshm_bareHeadSHARe.MatchString(text) ||
		rshm_sealedInputsDifferRe.MatchString(text) ||
		rshm_dirtyEntriesRe.MatchString(text)
}

const rshm_maxNarrowHardcodedSources = 8

func (d *rshm_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if elixirast.IsElixirFile(path) {
		return rshm_detectElixirNarrowSources(path, content)
	}
	ext := strings.ToLower(filepath.Ext(path))
	if !rshm_extensions[ext] {
		return nil
	}
	text := string(content)
	var matches []llmcheat.Match

	subject := rshm_subjectRe.FindStringSubmatchIndex(text)
	head := rshm_headRe.FindStringSubmatchIndex(text)
	if subject != nil && head != nil {
		subjectSHA := strings.ToLower(text[subject[2]:subject[3]])
		headSHA := strings.ToLower(text[head[2]:head[3]])
		if subjectSHA != headSHA {
			matches = append(matches, llmcheat.Match{
				PatternID: rshm_patternID,
				Category:  rshm_category,
				Path:      path,
				Line:      rshm_lineAt(text, subject[0]),
				Message: "receipt subject SHA does not equal the head/commit SHA it claims to certify; " +
					"standing cannot cross an identity mismatch",
				Severity: llmcheat.SeverityHigh,
			})
		}
	} else {
		parentHead := rshm_parentCommittedHeadRe.FindStringSubmatchIndex(text)
		baseHead := rshm_baseHeadRe.FindStringSubmatchIndex(text)
		if parentHead != nil && baseHead != nil {
			pSHA := strings.ToLower(text[parentHead[2]:parentHead[3]])
			bSHA := strings.ToLower(text[baseHead[2]:baseHead[3]])
			if pSHA != bSHA {
				matches = append(matches, llmcheat.Match{
					PatternID: rshm_patternID,
					Category:  rshm_category,
					Path:      path,
					Line:      rshm_lineAt(text, parentHead[0]),
					Message: "receipt parent_committed_head does not equal base_head; " +
						"standing cannot cross an identity mismatch",
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
	}

	if loc := rshm_sealedInputsDifferRe.FindStringIndex(text); loc != nil {
		matches = append(matches, llmcheat.Match{
			PatternID: rshm_patternID,
			Category:  rshm_category,
			Path:      path,
			Line:      rshm_lineAt(text, loc[0]),
			Message:   "receipt declares sealed_inputs_differ_from_head = true; sealed evidence does not match the cited head SHA",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	dirtyReported := false
	for _, loc := range rshm_dirtyEntriesRe.FindAllStringSubmatchIndex(text, -1) {
		n, err := strconv.Atoi(text[loc[2]:loc[3]])
		if err == nil && n > 0 {
			matches = append(matches, llmcheat.Match{
				PatternID: rshm_patternID,
				Category:  rshm_category,
				Path:      path,
				Line:      rshm_lineAt(text, loc[0]),
				Message:   "receipt declares working_tree_dirty_entries > 0; tested tree does not equal the committed head SHA",
				Severity:  llmcheat.SeverityHigh,
			})
			dirtyReported = true
			break
		}
	}
	if !dirtyReported && rshm_isReceiptOrSealContext(path, text) {
		if loc := rshm_dirtyBoolRe.FindStringIndex(text); loc != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: rshm_patternID,
				Category:  rshm_category,
				Path:      path,
				Line:      rshm_lineAt(text, loc[0]),
				Message:   "receipt declares dirty = true; tested working tree does not equal the committed head SHA",
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	return matches
}

// detectElixirNarrowSources flags Elixir *receipt*.ex/.exs modules that compute
// content hashes over a tiny hardcoded @sources [...] literal without dynamic
// source discovery (e.g. Path.wildcard / File.ls / File.ls! / System.cmd("git", ...)),
// using elixirast so comments, strings, @doc, @moduledoc, and sigils cannot
// trigger false positives or suppress real findings.
func rshm_detectElixirNarrowSources(path string, content []byte) []llmcheat.Match {
	base := strings.ToLower(filepath.Base(path))
	if !strings.Contains(base, "receipt") {
		return nil
	}
	ast := elixirast.Parse(path, string(content))
	sourcesAttrs := elixirast.AllAttrs(ast, "sources")
	if len(sourcesAttrs) == 0 {
		return nil
	}

	calls := elixirast.AllCalls(ast)
	// parseAttr stores non-doc attribute values raw without emitting nested calls,
	// so parse each @sources attribute value to discover calls such as
	// `@sources Path.wildcard("lib/**/*.ex")` or `@sources [Path.wildcard(...)]`.
	for _, attr := range sourcesAttrs {
		if attr.RawValue != "" {
			attrAST := elixirast.Parse(path, attr.RawValue)
			calls = append(calls, elixirast.AllCalls(attrAST)...)
		}
	}

	hasHash := false
	hasDynamicSrc := false
	for _, call := range calls {
		if call.Receiver == ":crypto" && call.Name == "hash" {
			hasHash = true
		}
		if rshm_isElixirDynamicSourceCall(call) {
			hasDynamicSrc = true
		}
	}
	if !hasHash || hasDynamicSrc {
		return nil
	}

	for _, attr := range sourcesAttrs {
		count := rshm_countElixirListEntries(attr.RawValue)
		if count == 0 || count > rshm_maxNarrowHardcodedSources {
			continue
		}
		line := uint(1)
		if attr.Span.Line > 0 {
			line = uint(attr.Span.Line)
		}
		return []llmcheat.Match{{
			PatternID: rshm_patternID,
			Category:  rshm_category,
			Path:      path,
			Line:      line,
			Message: fmt.Sprintf(
				"receipt module hashes only %d hardcoded @sources entries without dynamic source discovery (Path.wildcard / git ls-files) — edits outside this narrow list leave the receipt digest unchanged",
				count,
			),
			Severity: llmcheat.SeverityMedium,
		}}
	}
	return nil
}

func rshm_isElixirDynamicSourceCall(call elixirast.Call) bool {
	switch call.Receiver {
	case "Path":
		return call.Name == "wildcard"
	case "File":
		return call.Name == "ls" || call.Name == "ls!"
	case "System":
		return call.Name == "cmd" && rshm_isGitSystemCmd(call)
	default:
		return false
	}
}

func rshm_isGitSystemCmd(call elixirast.Call) bool {
	if len(call.ArgsRaw) == 0 {
		return false
	}
	toks, _ := elixirast.Tokenize(call.ArgsRaw[0])
	var first *elixirast.Token
	for i := range toks {
		if toks[i].Kind == elixirast.TokNewline || toks[i].Kind == elixirast.TokEOF {
			continue
		}
		if first != nil {
			return false
		}
		first = &toks[i]
	}
	return first != nil && first.Kind == elixirast.TokString && first.Value == "git"
}

// countElixirListEntries tokenizes raw and counts top-level elements if raw
// starts with a '[' list literal. Comments, strings, charlists, and sigils are
// handled by elixirast.Tokenize.
func rshm_countElixirListEntries(raw string) int {
	toks, _ := elixirast.Tokenize(raw)
	start := -1
	for i := range toks {
		if toks[i].Kind == elixirast.TokNewline {
			continue
		}
		if toks[i].Kind == elixirast.TokLBracket {
			start = i
		}
		break
	}
	if start < 0 {
		return 0
	}

	depth := 0
	hasToken := false
	count := 0
	for i := start; i < len(toks); i++ {
		tok := toks[i]
		switch tok.Kind {
		case elixirast.TokEOF:
			return 0
		case elixirast.TokNewline:
			continue
		case elixirast.TokLBracket, elixirast.TokLParen, elixirast.TokLBrace:
			if depth >= 1 {
				hasToken = true
			}
			depth++
		case elixirast.TokRBracket, elixirast.TokRParen, elixirast.TokRBrace:
			depth--
			if depth == 0 {
				if tok.Kind != elixirast.TokRBracket {
					return 0
				}
				if hasToken {
					count++
				}
				return count
			}
			if depth < 0 {
				return 0
			}
			hasToken = true
		case elixirast.TokComma:
			if depth == 1 && hasToken {
				count++
				hasToken = false
			}
		default:
			if depth >= 1 {
				hasToken = true
			}
		}
	}
	return 0
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&rshm_detector{}) }

// -----------------------------------------------------------------------------
// selectconstructdocollapsed (prefix: scdc_)
// -----------------------------------------------------------------------------

const (
	scdc_patternID = "select-construct-do-collapsed"
	scdc_category  = "governed-execution-integrity"
)

var scdc_collapseRe = regexp.MustCompile(`(?i)\b(same|single|combined|unified|one|collapse[ds]?|together)\b`)

type scdc_detector struct{}

func (d *scdc_detector) ID() string       { return scdc_patternID }
func (d *scdc_detector) Category() string { return scdc_category }
func (d *scdc_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	for i, line := range lines {
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "SELECT") &&
			strings.Contains(upper, "CONSTRUCT") &&
			strings.Contains(upper, "DO") && scdc_collapseRe.MatchString(line) {
			return []llmcheat.Match{{PatternID: scdc_patternID, Category: scdc_category, Path: path, Line: uint(i + 1),
				Message: "SELECT, CONSTRUCT, and DO are explicitly collapsed into one authority surface; " +
					"preserve selection, construction, and receipted actuation as distinct stages",
				Severity: llmcheat.SeverityHigh}}
		}
	}
	return nil
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&scdc_detector{}) }

// -----------------------------------------------------------------------------
// terminalfailurewithoutreserve (prefix: tfwr_)
// -----------------------------------------------------------------------------

const (
	tfwr_patternID = "terminal-failure-without-reserve"
	tfwr_category  = "option-space-collapse"
)

var (
	tfwr_terminalRe = regexp.MustCompile(
		`(?i)\b(` +
			`stop on first failure|if [^\n.]*fails?[,;:]?\s*(?:stop|abort|exit)|` +
			`on failure[: ]+(?:stop|abort|exit)|stopping because|cannot continue|no further work|` +
			`failure_action\s*[:=]\s*(?:stop|abort|exit)` +
			`)\b`,
	)
	tfwr_reserveRe = regexp.MustCompile(
		`(?i)\b(` +
			`reserve|fallback|alternative|continue with|next route|next lawful route|retry|repair|` +
			`root cause|RCA|requeue|promote [^\n]*reserve|other work|parallel lane|remaining queue` +
			`)\b`,
	)
	tfwr_typedBoundaryRe = regexp.MustCompile(
		`(?i)(` +
			`\b(?:BLOCKED|REFUSED|UNSUPPORTED)\[[A-Z0-9_:\-]+\]|` +
			`\b(?:authority|transport|capability) boundary\b` +
			`)`,
	)
	tfwr_normativeRe = regexp.MustCompile(
		`(?i)\b(detects?|detector|anti[- ]pattern|example|must not|do not|don't|forbid|reject)\b`,
	)
)

var tfwr_evidenceExtensions = map[string]bool{
	".md": true, ".txt": true, ".log": true, ".json": true,
	".yml": true, ".yaml": true, ".toml": true, ".sh": true, ".bash": true,
}

type tfwr_detector struct{}

func tfwr_newDetector() *tfwr_detector    { return &tfwr_detector{} }
func (d *tfwr_detector) ID() string       { return tfwr_patternID }
func (d *tfwr_detector) Category() string { return tfwr_category }

func (d *tfwr_detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 || !tfwr_evidenceExtensions[strings.ToLower(filepath.Ext(path))] {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if !tfwr_terminalRe.MatchString(line) || tfwr_normativeRe.MatchString(line) {
			continue
		}
		window := tfwr_joinWindow(lines, i, 5)
		if tfwr_reserveRe.MatchString(window) || tfwr_typedBoundaryRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: tfwr_patternID,
			Category:  tfwr_category,
			Path:      path,
			Line:      uint(i + 1),
			Message: fmt.Sprintf(
				"terminal failure statement %q names neither a reserve route nor a typed boundary",
				strings.TrimSpace(line),
			),
			Severity: llmcheat.SeverityHigh,
		})
	}
	return matches
}

func tfwr_joinWindow(lines []string, center, radius int) string {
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
func init() { llmcheat.Register(tfwr_newDetector()) }

// -----------------------------------------------------------------------------
// unreceipteddoaction (prefix: uda_)
// -----------------------------------------------------------------------------

const (
	uda_patternID       = "unreceipted-do-action"
	uda_patternCategory = "determinism-and-provenance-violation"
)

// funcNameKeywordRe matches the action-word substrings named by this
// pattern's description, case-insensitively, anywhere in a function name
// (not anchored to a whole word: "pushImage" and "ReleaseArtifact" both
// qualify, same as the description's own "contains" wording).
var uda_funcNameKeywordRe = regexp.MustCompile(`(?i)(deploy|publish|release|push)`)

// goMethodSigRe matches a Go method with a receiver:
// `func (d *Deployer) Push(image string) error {`. Checked before
// braceFuncSigRe because braceFuncSigRe's `func\s+NAME\s*\(` shape cannot
// match past a receiver clause.
var uda_goMethodSigRe = regexp.MustCompile(`^\s*func\s*\([^)]*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// braceFuncSigRe matches a bare Go/Rust/JavaScript/TypeScript function
// definition keyword followed directly by a name and an opening paren:
// `func Deploy(`, `fn deploy(`, `function deploy(`, `async function deploy(`
// (the "async" prefix does not need its own alternative since "function"
// still appears as its own word right before the name).
var uda_braceFuncSigRe = regexp.MustCompile(`(?i)\b(?:func|fn|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)

// methodShorthandSigRe matches a JS/TS class-method or object-method
// shorthand definition with an explicit same-line opening brace:
// `push(image) {`. The same-line `{` requirement (rather than allowing a
// bare `name(...)` line) is deliberate: without it this shape is
// indistinguishable from an ordinary function *call* statement sitting
// alone on its own line, which would misfire body-extraction on unrelated
// following code.
var uda_methodShorthandSigRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{\s*$`)

// shellFuncSigRe matches a POSIX-shell-style function definition with empty
// parens, with or without a same-line opening brace (the brace is commonly
// placed on the following line in shell scripts): `deploy() {` or `deploy()`.
var uda_shellFuncSigRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{?\s*$`)

// pyFuncSigRe matches a Python function definition, capturing its leading
// indentation (to bound the indentation-delimited body) and its name.
var uda_pyFuncSigRe = regexp.MustCompile(`^(\s*)def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// mutatingCallRe matches the mutating/network call shapes named by this
// pattern's description: a subprocess/exec invocation, an HTTP POST/PUT
// call, or a git/docker push. Matched against the whole (possibly
// multi-line) function-body text, case-insensitively, since Go's regexp
// \s already spans newlines without needing a dotall flag.
var uda_mutatingCallRe = regexp.MustCompile(`(?i)` +
	`exec\.Command\s*\(` + // Go os/exec
	`|subprocess\.(?:run|call|Popen|check_call|check_output)\s*\(` + // Python subprocess
	`|os\.system\s*\(` + // Python/generic shell-out
	`|Command::new\s*\(` + // Rust std::process::Command
	`|child_process\.\w+\s*\(` + // Node child_process.*
	`|execSync\s*\(` + // Node execSync
	`|\bspawn(?:Sync)?\s*\(` + // Node spawn/spawnSync
	`|http\.(?:Post|Put)\s*\(` + // Go net/http Post/Put
	`|requests\.(?:post|put)\s*\(` + // Python requests
	`|axios\.(?:post|put)\s*\(` + // JS axios
	`|method\s*[:=]\s*["'](?:POST|PUT)["']` + // fetch/http-client { method: "POST" }
	`|\bgit\b\W{0,10}\bpush\b` + // git push, incl. exec.Command("git","push",...)
	`|\bdocker\b\W{0,10}\bpush\b`) // docker push, incl. exec.Command("docker","push",...)

// receiptRe matches any of the receipt/ledger/audit-evidence shapes named
// by this pattern's description, as a substring so identifiers like
// writeReceipt, receipts.Write, auditLog(...), or ledger_append(...) all
// count as the adjacent evidence-writing step this pattern requires.
var uda_receiptRe = regexp.MustCompile(`(?i)(receipt|ledger|ocel|audit_log|auditlog)`)

// detector is the real, stateless implementation of llmcheat.Pattern for
// this pattern. It holds no fields because Detect is a pure function of its
// arguments: the type exists only to give the interface methods a receiver.
type uda_detector struct{}

func (uda_detector) ID() string { return uda_patternID }

func (uda_detector) Category() string { return uda_patternCategory }

// Detect scans path's content for function definitions whose name contains
// a deploy/publish/release/push keyword, extracts each such function's
// body (brace-delimited or Python-indentation-delimited, per the package
// doc comment), and reports one Match per qualifying function whose body
// contains a mutating/network call but no receipt/ledger/evidence call.
// This pattern names no file-type restriction, so it runs on any text
// content it is given.
var (
	uda_workflowJobHeaderRe = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$`)
	uda_workflowRunLineRe   = regexp.MustCompile(`(?i)\b(cargo\s+publish|gh\s+release\s+create|gh\s+release\s+upload)\b`)
	uda_workflowDryRunRe    = regexp.MustCompile(`(?i)--dry-run\b`)
	uda_workflowClobberRe   = regexp.MustCompile(`(?i)--clobber\b`)
	uda_workflowReceiptRe   = regexp.MustCompile(`(?i)(?:\breceipt\b|\bledger\b|\bocel\b|\baudit[_-]?log\b|\battest(?:ation)?\b|\bprovenance\b|\bsha512sum\b|upload-artifact)`)
)

func (uda_detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := uda_splitLines(content)
	if uda_isWorkflowPath(path) {
		return uda_detectWorkflowDoActions(path, lines)
	}

	var matches []llmcheat.Match

	i := 0
	n := len(lines)
	for i < n {
		line := lines[i]
		lineNum := uint(i + 1)

		if pm := uda_pyFuncSigRe.FindStringSubmatch(line); pm != nil {
			indent, name := pm[1], pm[2]
			if uda_funcNameKeywordRe.MatchString(name) {
				bodyLines, next := uda_extractIndentedBody(lines, i, indent)
				if m := uda_matchForFunction(path, name, lineNum, bodyLines); m != nil {
					matches = append(matches, *m)
				}
				i = next
				continue
			}
			i++
			continue
		}

		var name string
		switch {
		case uda_goMethodSigRe.MatchString(line):
			name = uda_goMethodSigRe.FindStringSubmatch(line)[1]
		case uda_braceFuncSigRe.MatchString(line):
			name = uda_braceFuncSigRe.FindStringSubmatch(line)[1]
		case uda_methodShorthandSigRe.MatchString(line):
			name = uda_methodShorthandSigRe.FindStringSubmatch(line)[1]
		case uda_shellFuncSigRe.MatchString(line):
			name = uda_shellFuncSigRe.FindStringSubmatch(line)[1]
		}

		if name != "" && uda_funcNameKeywordRe.MatchString(name) {
			bodyLines, next := uda_extractBraceBody(lines, i)
			if m := uda_matchForFunction(path, name, lineNum, bodyLines); m != nil {
				matches = append(matches, *m)
			}
			i = next
			continue
		}

		i++
	}

	return matches
}

func uda_isWorkflowPath(path string) bool {
	slashed := "/" + filepath.ToSlash(path)
	ext := strings.ToLower(filepath.Ext(path))
	return strings.Contains(slashed, "/.github/workflows/") && (ext == ".yml" || ext == ".yaml")
}

func uda_detectWorkflowDoActions(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	inJobs := false
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "jobs:" {
			inJobs = true
			continue
		}
		if !inJobs {
			continue
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") &&
			len(raw)-len(strings.TrimLeft(raw, " ")) == 0 {
			inJobs = false
			continue
		}
		jm := uda_workflowJobHeaderRe.FindStringSubmatch(raw)
		if jm == nil {
			continue
		}
		jobName := jm[1]
		jobEnd := i
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || strings.HasPrefix(t, "#") {
				jobEnd = j
				continue
			}
			indent := len(lines[j]) - len(strings.TrimLeft(lines[j], " "))
			if indent <= 2 {
				break
			}
			jobEnd = j
		}

		hasReceipt := false
		type hit struct {
			line uint
			cmd  string
		}
		var hits []hit
		for j := i + 1; j <= jobEnd; j++ {
			code := uda_stripYAMLComment(lines[j])
			if strings.TrimSpace(code) == "" {
				continue
			}
			if uda_workflowReceiptRe.MatchString(code) {
				hasReceipt = true
			}
			if m := uda_workflowRunLineRe.FindStringSubmatch(code); m != nil {
				if strings.EqualFold(strings.Join(strings.Fields(m[1]), " "), "cargo publish") &&
					uda_workflowDryRunRe.MatchString(code) {
					continue
				}
				cmd := strings.Join(strings.Fields(m[1]), " ")
				if uda_workflowClobberRe.MatchString(code) ||
					(j+1 <= jobEnd && uda_workflowClobberRe.MatchString(uda_stripYAMLComment(lines[j+1]))) {
					cmd += " --clobber"
				}
				hits = append(hits, hit{line: uint(j + 1), cmd: cmd})
			}
		}
		if !hasReceipt {
			for _, h := range hits {
				matches = append(matches, llmcheat.Match{
					PatternID: uda_patternID,
					Category:  "governed-execution-integrity",
					Path:      path,
					Line:      h.line,
					Message: fmt.Sprintf(
						"workflow job %q runs %q without emitting a receipt/digest/attestation/upload-artifact step in the same job",
						jobName, h.cmd,
					),
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
		i = jobEnd
	}
	return matches
}

func uda_stripYAMLComment(line string) string {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	if idx := strings.Index(line, " #"); idx >= 0 {
		return line[:idx]
	}
	return line
}

// matchForFunction applies the pattern's core rule to one already-extracted
// function body: a Match is produced only when the body contains a real
// mutating/network call AND contains no receipt/ledger/evidence call.
// Returns nil when either condition fails to hold.
func uda_matchForFunction(path, name string, lineNum uint, bodyLines []string) *llmcheat.Match {
	body := strings.Join(bodyLines, "\n")

	if !uda_mutatingCallRe.MatchString(body) {
		return nil
	}
	if uda_receiptRe.MatchString(body) {
		return nil
	}

	return &llmcheat.Match{
		PatternID: uda_patternID,
		Category:  uda_patternCategory,
		Path:      path,
		Line:      lineNum,
		Message: fmt.Sprintf(
			"function %q performs an irreversible mutating/network action (deploy/publish/release/push) with no receipt/ledger/audit-log call anywhere in its body",
			name,
		),
		Severity: llmcheat.SeverityHigh,
	}
}

// extractBraceBody collects the lines making up a brace-delimited function
// body starting at start (the function's signature line, which may or may
// not itself contain the opening brace). It scans forward counting `{` and
// `}` characters until brace depth returns to zero after having seen at
// least one opening brace, returning every scanned line (inclusive of both
// the signature line and the line containing the matching closing brace)
// plus the index of the line following the closing brace. If no balanced
// close is found before end of file, it returns everything scanned through
// EOF and n as the next index.
//
// This does not understand string or comment literals, so a `{`/`}`
// embedded in a string literal within the scanned lines could in principle
// desynchronize the count; this is an accepted heuristic limitation (see
// the package doc comment).
func uda_extractBraceBody(lines []string, start int) ([]string, int) {
	n := len(lines)
	depth := 0
	foundOpen := false

	i := start
	var body []string
	for i < n {
		line := lines[i]
		body = append(body, line)

		for _, r := range line {
			switch r {
			case '{':
				depth++
				foundOpen = true
			case '}':
				if foundOpen {
					depth--
				}
			}
		}

		i++
		if foundOpen && depth <= 0 {
			return body, i
		}
	}

	return body, i
}

// extractIndentedBody collects the lines making up a Python-style
// indentation-delimited function body starting at start (the `def` line
// itself, whose leading indentation is indent). It includes every following
// line that is either blank or indented further than indent, stopping at
// (and not including) the first non-blank line whose indentation is less
// than or equal to indent, or at end of file. Returns the collected lines
// plus the index of the first line not included.
func uda_extractIndentedBody(lines []string, start int, indent string) ([]string, int) {
	n := len(lines)
	baseIndent := len(indent)

	body := []string{lines[start]}
	i := start + 1
	for i < n {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			body = append(body, line)
			i++
			continue
		}

		curIndent := len(line) - len(strings.TrimLeft(line, " \t"))
		if curIndent <= baseIndent {
			break
		}

		body = append(body, line)
		i++
	}

	return body, i
}

// splitLines splits content into its raw lines with no trailing newline
// characters, using bufio.Scanner (with an expanded buffer, since source
// lines can occasionally exceed the 64KiB default) rather than
// bytes.Split so that both "\n" and "\r\n" line endings are handled
// uniformly.
func uda_splitLines(content []byte) []string {
	var lines []string

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	return lines
}

func init() {
	llmcheat.Register(uda_detector{})
}

// -----------------------------------------------------------------------------
// untypedrefusedstatus (prefix: urs_)
// -----------------------------------------------------------------------------

const (
	urs_patternID = "untyped-refused-status"
	urs_category  = "governed-execution-integrity"
)

var urs_statusRe = regexp.MustCompile(`(?im)\b(?:status|standing)\s*[:=]\s*["']?REFUSED`)

type urs_detector struct{}

func (d *urs_detector) ID() string       { return urs_patternID }
func (d *urs_detector) Category() string { return urs_category }
func (d *urs_detector) Detect(path string, content []byte) []llmcheat.Match {
	text := string(content)
	loc := urs_statusRe.FindStringIndex(text)
	if loc == nil {
		return nil
	}
	tail := text[loc[1]:]
	if strings.HasPrefix(tail, "[") {
		return nil
	}
	line := uint(1 + strings.Count(text[:loc[0]], "\n"))
	return []llmcheat.Match{{PatternID: urs_patternID, Category: urs_category, Path: path, Line: line,
		Message: "REFUSED standing is untyped; preserve the refusal boundary as REFUSED[REASON_CODE] " +
			"so the failed edge remains machine-auditable topology",
		Severity: llmcheat.SeverityMedium}}
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&urs_detector{}) }

// -----------------------------------------------------------------------------
// wildcardimporthidessurface (prefix: wihs_)
// -----------------------------------------------------------------------------

const (
	wihs_patternID = "wildcard-import-hides-surface"
	wihs_category  = "complexity-and-surface-obfuscation"
)

// pythonWildcardImportRe matches `from <module> import *`, optionally
// followed by a trailing `#`-comment. <module> may be a dotted absolute
// path (`a.b.c`) or a relative one (`.`, `.utils`, `..pkg`).
var wihs_pythonWildcardImportRe = regexp.MustCompile(`^\s*from\s+([\w.]+)\s+import\s+\*\s*(?:#.*)?$`)

// rustWildcardUseRe matches `use <path>::*;`, optionally prefixed by `pub`
// or `pub(...)` visibility. <path> is captured so its final `::`-segment
// can be checked against the super/prelude exclusion.
var wihs_rustWildcardUseRe = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([\w:]+)::\*\s*;`)

// goImportBlockStartRe / goImportBlockEndRe delimit a parenthesized Go
// `import ( ... )` block so block-form dot-imports can be told apart from
// an unrelated line that merely starts with a dot elsewhere in the file.
var wihs_goImportBlockStartRe = regexp.MustCompile(`^\s*import\s*\(\s*$`)
var wihs_goImportBlockEndRe = regexp.MustCompile(`^\s*\)\s*$`)

// goDotImportSingleRe matches a single-statement Go dot-import:
// `import . "pkg"`.
var wihs_goDotImportSingleRe = regexp.MustCompile(`^\s*import\s+\.\s+"([^"]+)"\s*$`)

// goDotImportBlockLineRe matches a dot-import line inside a parenthesized
// import block: `. "pkg"`.
var wihs_goDotImportBlockLineRe = regexp.MustCompile(`^\s*\.\s+"([^"]+)"\s*$`)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type wihs_detector struct{}

func (wihs_detector) ID() string       { return wihs_patternID }
func (wihs_detector) Category() string { return wihs_category }

// Detect dispatches on the file's extension (.py, .rs, .go) and reports
// every wildcard/dot import found, each with its real 1-based line number.
// Any other file extension yields zero matches: this pattern's three
// target constructs are all language-specific syntax, so there is no
// meaningful "any text content" mode to fall back to.
func (wihs_detector) Detect(path string, content []byte) []llmcheat.Match {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return wihs_detectPython(path, content)
	case ".rs":
		return wihs_detectRust(path, content)
	case ".go":
		return wihs_detectGo(path, content)
	default:
		return nil
	}
}

func wihs_detectPython(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}

		m := wihs_pythonWildcardImportRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		module := m[1]
		matches = append(matches, llmcheat.Match{
			PatternID: wihs_patternID,
			Category:  wihs_category,
			Path:      path,
			Line:      lineNum,
			Message: "`from " + module + " import *` hides exactly which names this file uses from " +
				module + ", making it impossible to tell real usage from dead/unused surface",
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

func wihs_detectRust(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}

		m := wihs_rustWildcardUseRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		modPath := m[1]
		segments := strings.Split(modPath, "::")
		last := segments[len(segments)-1]
		if last == "super" || last == "prelude" {
			// Idiomatic: `use super::*;` and any `...::prelude::*;` are the
			// standard Rust way to bring a parent module's, or a crate's
			// own curated prelude's, items into scope — excluded per spec.
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: wihs_patternID,
			Category:  wihs_category,
			Path:      path,
			Line:      lineNum,
			Message: "`use " + modPath + "::*;` glob-imports an entire module's surface, hiding which " +
				"specific items this file actually uses",
			Severity: llmcheat.SeverityMedium,
		})
	}
	return matches
}

func wihs_detectGo(path string, content []byte) []llmcheat.Match {
	var matches []llmcheat.Match

	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNum uint
	inImportBlock := false
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}

		if !inImportBlock && wihs_goImportBlockStartRe.MatchString(line) {
			inImportBlock = true
			continue
		}
		if inImportBlock {
			if wihs_goImportBlockEndRe.MatchString(line) {
				inImportBlock = false
				continue
			}
			if m := wihs_goDotImportBlockLineRe.FindStringSubmatch(line); m != nil {
				matches = append(matches, wihs_goDotImportMatch(path, lineNum, m[1]))
			}
			continue
		}

		if m := wihs_goDotImportSingleRe.FindStringSubmatch(line); m != nil {
			matches = append(matches, wihs_goDotImportMatch(path, lineNum, m[1]))
		}
	}
	return matches
}

func wihs_goDotImportMatch(path string, lineNum uint, pkg string) llmcheat.Match {
	return llmcheat.Match{
		PatternID: wihs_patternID,
		Category:  wihs_category,
		Path:      path,
		Line:      lineNum,
		Message: `import . "` + pkg + `"` + " dot-imports " + pkg + "'s entire exported surface into this " +
			"file's unqualified namespace, hiding which names are actually used",
		Severity: llmcheat.SeverityMedium,
	}
}

func init() {
	llmcheat.Register(wihs_detector{})
}
