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

// Package patterns aggregates pattern detectors.
// This file consolidates 9 determinism & contract pattern subpackages into package patterns.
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
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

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
