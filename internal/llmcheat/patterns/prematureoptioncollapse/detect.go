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
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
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

// detectElixir uses elixirast (AllCalls, AllClauses, AllFuncs) so comments,
// strings, charlists, @doc/@moduledoc/@typedoc/@shortdoc, and sigils cannot
// trigger false positives.
func detectElixir(path string, content []byte) []llmcheat.Match {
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
		if call.Receiver == "Enum" && call.Name == "reject" && isRejectTerminalOutcomesCall(call) {
			rejectSites = append(rejectSites, rejectSite{
				startByte: call.Span.StartByte,
				line:      call.Span.Line,
				funcIdx:   enclosingFuncIndex(funcs, call.Span),
			})
		}
		if call.Receiver == "" && call.Name == "hd" && len(call.ArgsRaw) == 1 && isDottedFieldRefEndingWith(call.ArgsRaw[0], "methods") {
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
			PatternID: patternID,
			Category:  category,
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
			if !isOnlyClausePattern(cl.Pattern) {
				continue
			}
			rhs, ok := parseSingleNextListBody(cl.BodyText)
			if !ok {
				continue
			}
			clFuncIdx := enclosingFuncIndex(funcs, cl.Span)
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
			docSpans := docAttrSpans(ast)
			rawToks, _ := elixirast.Tokenize(src)
			for _, cl := range recoverOnlyCollapseClauses(rawToks, docSpans) {
				clFuncIdx := enclosingFuncIndex(funcs, cl.span)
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
		toks, startIdx := nonNewlineTokenIndex(src)
		for _, call := range hdCalls {
			if isBracketedHdCall(toks, startIdx, call) {
				emit("hd-methods-root", call.Span.Line, "silently collapses missing root tasks to `[hd(...methods)...]` instead of preserving all methods or failing closed")
			}
		}
	}

	return matches
}

func enclosingFuncIndex(funcs []elixirast.FuncDef, sp elixirast.Span) int {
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

func isRejectTerminalOutcomesCall(call elixirast.Call) bool {
	if len(call.ArgsRaw) < 2 {
		return false
	}
	if !isDottedFieldRefEndingWith(call.ArgsRaw[0], "outcomes") {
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

func isDottedFieldRefEndingWith(raw, suffix string) bool {
	toks := significantTokens(raw)
	if len(toks) == 0 || len(toks)%2 == 0 {
		return false
	}
	for i, tok := range toks {
		if i%2 == 0 {
			if tok.Kind != elixirast.TokIdent || !isLowerIdent(tok.Value) {
				return false
			}
		} else if tok.Kind != elixirast.TokOp || tok.Value != "." {
			return false
		}
	}
	return strings.HasSuffix(toks[len(toks)-1].Value, suffix)
}

func isOnlyClausePattern(pattern string) bool {
	toks := significantTokens(pattern)
	if len(toks) != 3 {
		return false
	}
	return toks[0].Kind == elixirast.TokLBracket &&
		toks[1].Kind == elixirast.TokIdent &&
		isWildcardSingleIdent(toks[1].Value) &&
		toks[2].Kind == elixirast.TokRBracket
}

func parseSingleNextListBody(body string) (string, bool) {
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
	if !isLowerIdent(toks[1].Value) {
		return "", false
	}
	return "[" + toks[1].Value + "]", true
}

func nonNewlineTokenIndex(src string) ([]elixirast.Token, map[int]int) {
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

func isBracketedHdCall(toks []elixirast.Token, startIdx map[int]int, call elixirast.Call) bool {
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
		toks[j+1].Kind == elixirast.TokIdent && isLowerIdent(toks[j+1].Value) &&
		toks[j+2].Kind == elixirast.TokRBracket
}

func significantTokens(src string) []elixirast.Token {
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

type recoveredOnlyClause struct {
	span elixirast.Span
	rhs  string
}

func docAttrSpans(ast *elixirast.AST) []elixirast.Span {
	var spans []elixirast.Span
	for _, name := range []string{"doc", "moduledoc", "typedoc", "shortdoc"} {
		for _, attr := range elixirast.AllAttrs(ast, name) {
			spans = append(spans, attr.Span)
		}
	}
	return spans
}

func inAnySpan(sp elixirast.Span, spans []elixirast.Span) bool {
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
func recoverOnlyCollapseClauses(rawToks []elixirast.Token, docSpans []elixirast.Span) []recoveredOnlyClause {
	var out []recoveredOnlyClause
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
		if rawToks[i].Kind != elixirast.TokLBracket || !isClauseStartBoundary(i) || inAnySpan(rawToks[i].Span, docSpans) {
			continue
		}
		p := i + 1
		if p >= n || rawToks[p].Kind != elixirast.TokIdent || !isWildcardSingleIdent(rawToks[p].Value) {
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
		if p >= n || rawToks[p].Kind != elixirast.TokIdent || !isLowerIdent(rawToks[p].Value) {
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
		out = append(out, recoveredOnlyClause{
			span: rawToks[i].Span,
			rhs:  "[" + nextName + "]",
		})
		i = p
	}
	return out
}

func isLowerIdent(s string) bool {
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

func isWildcardSingleIdent(s string) bool {
	if len(s) == 0 || s[0] != '_' {
		return false
	}
	return isLowerIdent(s)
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
