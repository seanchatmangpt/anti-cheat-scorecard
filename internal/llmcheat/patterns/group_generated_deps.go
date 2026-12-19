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
	"fmt"
	"path/filepath"
	"regexp"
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
