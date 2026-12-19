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
package contractsignaturedrift

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID = "contract-signature-drift"
	category  = "determinism-and-provenance-violation"
)

// detector is the unexported Pattern implementation. It carries no state:
// Detect is a pure function of (path, content).
type detector struct{}

func (detector) ID() string       { return patternID }
func (detector) Category() string { return category }

func init() {
	llmcheat.Register(detector{})
}

var (
	defHeaderRe = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)

	// argsHeaderRe matches a Google/NumPy-style docstring section header
	// that introduces a parameter list, alone on its own logical line.
	argsHeaderRe = regexp.MustCompile(`(?i)^(?:args|arguments|parameters)\s*:$`)

	// sectionHeaderRe matches any other well-known docstring section
	// header, used to know when a preceding Args:-style block has ended.
	sectionHeaderRe = regexp.MustCompile(`(?i)^(?:returns?|raises?|yields?|notes?|examples?|attributes?|todo|warnings?|see also|references)\s*:$`)

	// paramLineRe matches one Google/NumPy-style documented-parameter
	// entry, e.g. "data: input" or "data (int): input", capturing the name.
	paramLineRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*:`)

	// sphinxParamRe matches a Sphinx-style ":param [type] name:" directive,
	// capturing everything between "param" and the terminating ":" — the
	// parameter name is the last whitespace-separated token of that group,
	// since an optional type may precede it (":param str name:").
	sphinxParamRe = regexp.MustCompile(`^:param\s+(.+?)\s*:`)

	rustFnHeaderRe      = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)
	rustAssignedParseRe = regexp.MustCompile(`\blet\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*(?::[^=;]+)?=\s*(parse_[A-Za-z0-9_]*)\s*\(`)
	rustBareParseStmtRe = regexp.MustCompile(`(?m)^[ \t]*(?:let\s+_\s*=\s*)?(parse_[A-Za-z0-9_]*)\s*\([^;{}\n]*\)\s*(?:\?|\.unwrap\(\s*\)|\.expect\([^)]*\))?\s*;`)
	rustCheckFnNameRe   = regexp.MustCompile(`^(?:check|verify|validate|ensure)_`)
)

// docLine is one physical (or delimiter-trimmed) line of docstring content,
// paired with the real 1-based source line number it came from so matches
// can be anchored at the exact line the drifted name was documented on.
type docLine struct {
	lineNo uint
	text   string
}

// documentedParam is one parameter name found documented in a docstring,
// paired with the source line it was documented on.
type documentedParam struct {
	name   string
	lineNo uint
}

// Detect scans Python files for docstring-vs-signature drift, Rust files
// for discarded parsed secondary values in validation/check functions, and
// Elixir files for available?/0 omitting apply(Mod, ...) modules and
// verify_*/validate_* nil-skips.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".rs" {
		return detectRust(path, content)
	}
	if elixirast.IsElixirFile(path) {
		if ext == ".exs" {
			slashed := "/" + strings.ToLower(filepath.ToSlash(path))
			if strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs") {
				return nil
			}
		}
		return detectElixir(path, content)
	}
	if ext != ".py" {
		return nil
	}

	lines := splitLines(string(content))
	var matches []llmcheat.Match

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		stripped := strings.TrimSpace(raw)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}

		m := defHeaderRe.FindStringSubmatch(stripped)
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

		paramsText, headerEndLine, headerEndCol, ok := extractSignature(lines, i, parenCol)
		if !ok {
			// Truncated/unterminated signature — nothing sensible to
			// analyze.
			continue
		}
		actualParams, hasKwargsCatchAll := parseParamNames(paramsText)
		if hasKwargsCatchAll {
			// A **kwargs catch-all legitimately absorbs documented names
			// that can never literally appear in the signature — see the
			// package doc comment. Nothing to flag for this function.
			continue
		}

		docLines, ok := findDocstring(lines, headerEndLine, headerEndCol)
		if !ok {
			// No docstring immediately follows this def — nothing to
			// compare the signature against.
			continue
		}

		for _, dp := range extractDocumentedParams(docLines) {
			if actualParams[dp.name] {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
func splitLines(s string) []string {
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
func extractSignature(lines []string, defLine, openParenCol int) (paramsText string, headerEndLine, headerEndCol int, ok bool) {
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
					cLine, cCol, found := findColonFrom(lines, li, col+1)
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
func findColonFrom(lines []string, li, col int) (int, int, bool) {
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
func parseParamNames(paramsText string) (names map[string]bool, hasKwargsCatchAll bool) {
	names = map[string]bool{}
	for _, part := range splitTopLevelCommas(paramsText) {
		token := strings.TrimSpace(part)
		if token == "" || token == "*" || token == "/" {
			continue
		}
		if strings.HasPrefix(token, "**") {
			hasKwargsCatchAll = true
		}
		name := leadingIdentifier(strings.TrimLeft(token, "*"))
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
func splitTopLevelCommas(s string) []string {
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
func leadingIdentifier(s string) string {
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
func findDocstring(lines []string, headerEndLine, headerEndCol int) ([]docLine, bool) {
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

	quote, rest, isDocStart := docstringOpen(candidate)
	if !isDocStart {
		return nil, false
	}

	if idx := strings.Index(rest, quote); idx != -1 {
		// Opens and closes on the same logical line.
		return []docLine{{lineNo: uint(bodyLine + 1), text: rest[:idx]}}, true
	}

	out := []docLine{{lineNo: uint(bodyLine + 1), text: rest}}
	for li := bodyLine + 1; li < len(lines); li++ {
		if idx := strings.Index(lines[li], quote); idx != -1 {
			out = append(out, docLine{lineNo: uint(li + 1), text: lines[li][:idx]})
			return out, true
		}
		out = append(out, docLine{lineNo: uint(li + 1), text: lines[li]})
	}
	// Unterminated docstring (truncated file); use what was collected.
	return out, true
}

// docstringOpen reports whether s opens a triple-quoted string (optionally
// prefixed with r/u/b/f in any case, e.g. r"""raw docstring"""), returning
// the quote delimiter used and the text following the opening delimiter.
func docstringOpen(s string) (quote, rest string, ok bool) {
	prefixLen := 0
	for prefixLen < len(s) && prefixLen < 2 && isStringPrefixByte(s[prefixLen]) {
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

func isStringPrefixByte(b byte) bool {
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
func leadingSpaceCount(s string) int {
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
func extractDocumentedParams(lines []docLine) []documentedParam {
	var out []documentedParam
	i := 0
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i].text)

		if argsHeaderRe.MatchString(trimmed) {
			i++
			baseIndent := -1
			for i < len(lines) {
				text := lines[i].text
				inner := strings.TrimSpace(text)
				if inner == "" {
					i++
					break
				}
				indent := leadingSpaceCount(text)
				if baseIndent == -1 {
					baseIndent = indent
				}
				if indent < baseIndent || sectionHeaderRe.MatchString(inner) {
					break
				}
				if indent == baseIndent {
					if m := paramLineRe.FindStringSubmatch(inner); m != nil {
						out = append(out, documentedParam{name: m[1], lineNo: lines[i].lineNo})
					}
				}
				i++
			}
			continue
		}

		if m := sphinxParamRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, documentedParam{name: lastToken(m[1]), lineNo: lines[i].lineNo})
		}
		i++
	}
	return out
}

// lastToken returns the last whitespace-separated token of s, used to pull
// the parameter name out of a Sphinx ":param [type] name:" capture group
// where an optional type may precede the name.
func lastToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

func detectRust(path string, content []byte) []llmcheat.Match {
	cleaned := stripRustCommentsPreserveNewlines(content)
	var matches []llmcheat.Match

	for _, hm := range rustFnHeaderRe.FindAllSubmatchIndex(cleaned, -1) {
		fnName := string(cleaned[hm[2]:hm[3]])
		openParen := hm[1] - 1
		closeParen := findRustMatching(cleaned, openParen, '(', ')')
		if closeParen < 0 {
			continue
		}
		braceOpen := findRustBodyBrace(cleaned, closeParen+1)
		if braceOpen < 0 {
			continue
		}
		braceClose := findRustMatching(cleaned, braceOpen, '{', '}')
		if braceClose < 0 {
			continue
		}
		body := cleaned[braceOpen+1 : braceClose]

		assigned := map[string]bool{}
		for _, am := range rustAssignedParseRe.FindAllSubmatch(body, -1) {
			assigned[string(am[1])] = true
		}

		isCheckFn := rustCheckFnNameRe.MatchString(fnName)
		for _, bm := range rustBareParseStmtRe.FindAllSubmatchIndex(body, -1) {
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
				PatternID: patternID,
				Category:  category,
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

func findRustBodyBrace(src []byte, from int) int {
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

func findRustMatching(src []byte, openIdx int, openB, closeB byte) int {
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
	elixirModuleAliasRe   = regexp.MustCompile(`^[A-Z][A-Za-z0-9_.]*$`)
	elixirVerifyFnNameRe  = regexp.MustCompile(`^(?:verify|validate)_`)
	elixirNilArgPatternRe = regexp.MustCompile(`^(?:nil|\{\s*nil\s*,\s*_\s*\})$`)
)

// detectElixir uses elixirast (comment-, @doc-, @moduledoc-, string-, and
// heredoc-immune) to flag:
//  1. Modules defining `available?/0` that omit a module alias dynamically
//     dispatched via `apply(Mod, ...)`.
//  2. `verify_*` / `validate_*` functions that silently skip verification
//     on `nil` inputs.
func detectElixir(path string, content []byte) []llmcheat.Match {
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
			PatternID: patternID,
			Category:  category,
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
			if !elixirModuleAliasRe.MatchString(target) || seenTarget[target] {
				return
			}
			seenTarget[target] = true
			applyTargets = append(applyTargets, struct {
				name string
				line uint
			}{name: target, line: elixirSpanLine(call.Span)})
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
			if elixirMentionsModule(availFn.BodyText, t.name) {
				continue
			}
			line := elixirSpanLine(availFn.Span)
			emit("avail:"+mod.Name+":"+t.name, line, fmt.Sprintf(
				"module %q defines available?/0 without checking dynamically dispatched module %q used in apply(%s, ...)",
				mod.Name, t.name, t.name,
			))
		}
	}

	// 2. `verify_*` / `validate_*` functions silently skipping verification on `nil`.
	for _, fn := range elixirast.AllFuncs(ast) {
		if !elixirVerifyFnNameRe.MatchString(fn.Name) {
			continue
		}
		for _, arg := range fn.ArgsRaw {
			if elixirNilArgPatternRe.MatchString(strings.TrimSpace(arg)) && elixirast.IsSilentSwallowBody(fn.BodyText) {
				line := elixirSpanLine(fn.Span)
				emit("verify-arg:"+fn.Name+":"+fmt.Sprint(line), line, fmt.Sprintf(
					"function %q silently skips verification when input is nil instead of failing closed",
					fn.Name,
				))
				break
			}
		}
		for _, cl := range allClauses {
			if !elixirClauseInFunc(cl.Span, fn.Span) {
				continue
			}
			if elixirNilArgPatternRe.MatchString(strings.TrimSpace(cl.Pattern)) && elixirast.IsSilentSwallowBody(cl.BodyText) {
				line := elixirSpanLine(cl.Span)
				emit("verify-clause:"+fn.Name+":"+fmt.Sprint(line), line, fmt.Sprintf(
					"function %q silently skips verification when input is nil instead of failing closed",
					fn.Name,
				))
			}
		}
	}

	return matches
}

func elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func elixirClauseInFunc(cl, fn elixirast.Span) bool {
	if fn.EndByte > fn.StartByte && cl.EndByte >= cl.StartByte && cl.StartByte > 0 {
		return cl.StartByte >= fn.StartByte && cl.EndByte <= fn.EndByte
	}
	if fn.Line > 0 && cl.Line > 0 {
		return cl.Line >= fn.Line
	}
	return false
}

func elixirMentionsModule(body, modName string) bool {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])` + regexp.QuoteMeta(modName) + `(?:[^A-Za-z0-9_.]|$)`)
	return re.MatchString(body)
}

func stripRustCommentsPreserveNewlines(src []byte) []byte {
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
