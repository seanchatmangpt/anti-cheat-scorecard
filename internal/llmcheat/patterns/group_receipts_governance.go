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
	"strconv"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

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
