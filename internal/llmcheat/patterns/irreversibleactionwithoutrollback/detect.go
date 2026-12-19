// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

// Package irreversibleactionwithoutrollback detects destructive operational
// actions that collapse future options without recording a compensating,
// recovery, or rollback route nearby.
package irreversibleactionwithoutrollback

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID = "irreversible-action-without-rollback"
	category  = "option-space-collapse"
)

var (
	destructiveRe = regexp.MustCompile(
		`(?i)(` +
			`git\s+push[^\n]*--force(?:-with-lease)?|terraform\s+destroy\b|kubectl\s+delete\b|` +
			`helm\s+uninstall\b|gh\s+release\s+delete\b|\bDROP\s+(?:TABLE|DATABASE)\b|` +
			`\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\b` +
			`)`,
	)
	recoveryRe = regexp.MustCompile(
		`(?i)\b(` +
			`rollback|revert|restore|backup|snapshot|undo|compensat(?:e|ion)|canary|` +
			`blue[- ]?green|savepoint|recovery|recover|recreate|restore point` +
			`)\b`,
	)
	negativeRe = regexp.MustCompile(
		`(?i)\b(do not|don't|never|forbid|forbidden|reject|detect|anti[- ]pattern|example of|must not)\b`,
	)

	// SQLite/SQL DELETE FROM scoping (Bug 5).
	sqlCreateTempTableRe = regexp.MustCompile(
		"(?i)\\bCREATE\\s+(?:TEMP|TEMPORARY)\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(?:[\"`\\[]?temp[\"`\\]]?\\.)?([\"`\\[]?[A-Za-z_][A-Za-z0-9_]*[\"`\\]]?)",
	)
	sqlDeleteFromRe = regexp.MustCompile(
		"(?i)\\bDELETE\\s+FROM\\s+((?:[\"`\\[]?(?:main|temp)[\"`\\]]?\\.)?[\"`\\[]?[A-Za-z_][A-Za-z0-9_]*[\"`\\]]?)",
	)
	sqlRunIDWhereRe = regexp.MustCompile(`(?i)\bWHERE\b[^;]*\brun_id\b`)
	sqlTxBeginRe    = regexp.MustCompile(
		`(?i)(?:^|;)\s*(?:BEGIN(?:\s+(?:DEFERRED|IMMEDIATE|EXCLUSIVE))?(?:\s+TRANSACTION)?\s*;|SAVEPOINT\s+[A-Za-z_][A-Za-z0-9_]*\s*;)`,
	)
	sqlTxEndRe = regexp.MustCompile(
		`(?i)\b(?:COMMIT|END)(?:\s+TRANSACTION)?\s*;|\bROLLBACK(?:\s+TRANSACTION)?\s*;`,
	)

	// Shell trap re-entrancy (Bug 1).
	shellFuncDefRe  = regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{|^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{`)
	heredocStartRe  = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
	shellExitRe     = regexp.MustCompile(`(?:^\s*|[;&|]\s*)exit(?:\s|$)`)
	trapClearExitRe = regexp.MustCompile(`\btrap\s+(?:-|''|"")\s+[^#\n]*\b(?:EXIT|0)\b`)

	// Rollback backup deletion (Bug 2).
	bakMvRe               = regexp.MustCompile(`(?i)\bmv\s+(?:-[A-Za-z-]+\s+)*"?\$\{?([A-Za-z_][A-Za-z0-9_]*BAK(?:UP)?|BAK(?:UP)?)\}?(?:[:\-][^}"]*)?"?\s+`)
	swallowFailRe         = regexp.MustCompile(`\|\|\s*(?:true|:)(?:\s|$|;|#)`)
	rmCmdRe               = regexp.MustCompile(`\brm\s+(?:-[A-Za-z-]+\s+)*([^\n;&|#]+)`)
	shellVarRefRe         = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?`)
	ifOpenRe              = regexp.MustCompile(`^\s*if\s+`)
	elifRe                = regexp.MustCompile(`^\s*elif\s+`)
	elseRe                = regexp.MustCompile(`^\s*else(?:\s|$)`)
	fiLineRe              = regexp.MustCompile(`^\s*fi(?:\s|$|;)`)
	fiEndRe               = regexp.MustCompile(`\bfi(?:\s*$|\s*[;#])`)
	commitCondRe          = regexp.MustCompile(`(?i)\b(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^\]\n]*(?:-eq|==|=)\s*"?(?:1|true|yes)"?`)
	negCommitCondRe       = regexp.MustCompile(`(?i)\b(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^\]\n]*(?:(?:-ne|!=)\s*"?(?:1|true|yes)"?|(?:-eq|==|=)\s*"?(?:0|false|no)"?)`)
	sameLineCommitGuardRe = regexp.MustCompile(`(?i)(?:COMMITTED|SUCCEEDED|SUCCESS|INSTALLED_OK|OK)\b[^;&|\n]*(?:-eq|==|=)\s*"?(?:1|true|yes)"?[^&\n]*&&|\bif\s+mv\b`)

	// Install-flag race (Bug 3).
	installedFlagRe       = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*INSTALLED)\s*=\s*(?:1|true|yes)(?:\s|$|;|#)`)
	mvCmdRe               = regexp.MustCompile(`\bmv\s+(?:-[A-Za-z-]+\s+)*\S+\s+\S+`)
	sameLineInstallRaceRe = regexp.MustCompile(`\bmv\s+(?:-[A-Za-z-]+\s+)*\S+\s+\S+[^#\n]*(?:&&|;)\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*INSTALLED)\s*=\s*(?:1|true|yes)\b`)

	// Non-atomic stale-lock reclaim (Bug 4).
	rmLockRe      = regexp.MustCompile(`\b(?:rm\s+(?:-[A-Za-z-]+\s+)*|rmdir\s+)"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?"?`)
	mkdirLockRe   = regexp.MustCompile(`\bmkdir\s+((?:-[A-Za-z-]+\s+)*)"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:[:\-][^}"]*)?"?`)
	lockContextRe = regexp.MustCompile(`(?i)\b(?:lock\w*|stale\w*|kill\s+-0|old_pid|flock|pidfile)\b`)
)

type logicalLine struct {
	num  uint
	text string
}

var operationalExtensions = map[string]bool{
	".sh": true, ".bash": true, ".yml": true, ".yaml": true,
	".md": true, ".txt": true, ".toml": true, ".sql": true,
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
	if !operationalExtensions[ext] {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	var matches []llmcheat.Match
	if ext == ".sql" {
		matches = append(matches, detectSQLDestructive(path, lines)...)
	} else {
		for i, line := range lines {
			if !destructiveRe.MatchString(line) || negativeRe.MatchString(line) {
				continue
			}
			window := joinWindow(lines, i, 6)
			if recoveryRe.MatchString(window) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
		logical := joinLogicalShellLines(lines)
		matches = append(matches, detectDoubleTriggerExitTrap(path, lines)...)
		matches = append(matches, detectUnconditionalBackupRemoval(path, logical)...)
		matches = append(matches, detectInstallFlagRace(path, logical)...)
		matches = append(matches, detectNonAtomicLockReclaim(path, logical)...)
	}
	return matches
}

func isElixirTestPath(path string) bool {
	slashed := "/" + strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(slashed, "/test/") || strings.HasSuffix(slashed, "_test.exs")
}

// detectElixir flags Elixir rollback/compensation integrity defects using
// elixirast so comments, strings, charlists, @doc/@moduledoc, and sigils
// cannot trigger false positives or suppress real findings.
func detectElixir(path string, content []byte) []llmcheat.Match {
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
			fileTokens = elixirCodeTokens(src)
		}
		return fileTokens
	}

	var matches []llmcheat.Match

	// 1. Engine.rollback discarding `{:ok, _unresolved}` and sealing :failed/:cancelled.
	for _, cl := range clauses {
		if !elixirIsDiscardUnresolvedPattern(cl.Pattern) {
			continue
		}
		fn := elixirEnclosingFunc(funcs, cl.Span)
		if fn != nil {
			if !elixirCallsUnwindRun(calls, funcs, fn, 0, 0) {
				continue
			}
			if !elixirHasTerminalSeal(elixirCodeTokens(fn.BodyText)) {
				continue
			}
		} else {
			line := elixirSpanLine(cl.Span)
			if !elixirCallsUnwindRun(calls, funcs, nil, line, 12) {
				continue
			}
			windowToks := elixirTopLevelWindowTokens(getFileTokens(), funcs, attrs, line, 12)
			if !elixirHasTerminalSeal(windowToks) {
				continue
			}
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      elixirSpanLine(cl.Span),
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
		if len(fn.ArgsRaw) == 0 || !elixirIsNilImplMapArg(fn.ArgsRaw[0]) {
			continue
		}
		if !elixirBodyReturnsOk(fn.BodyText) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      elixirSpanLine(fn.Span),
			Message:   "undo/compensate treats `impl: nil` as `:ok` (silently marking an un-reversible step as compensated)",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	// 3. Unwind.run_with_receipts minting `:compensated` without verifying undo actually ran.
	for _, call := range calls {
		if call.Name != "build_compensation_receipt" {
			continue
		}
		if len(call.ArgsRaw) == 0 || !elixirIsAtomArg(call.ArgsRaw[0], "compensated") {
			continue
		}
		fn := elixirEnclosingFunc(funcs, call.Span)
		if fn != nil {
			if !elixirHasRejectUnresolvedCall(calls, funcs, fn, 0, 0) {
				continue
			}
			if elixirHasVerifiedUndone(elixirCodeTokens(fn.BodyText)) {
				continue
			}
		} else {
			line := elixirSpanLine(call.Span)
			if !elixirHasRejectUnresolvedCall(calls, funcs, nil, line, 12) {
				continue
			}
			windowToks := elixirTopLevelWindowTokens(getFileTokens(), funcs, attrs, line, 12)
			if elixirHasVerifiedUndone(windowToks) {
				continue
			}
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      elixirSpanLine(call.Span),
			Message:   "mints `:compensated` receipts for every checkpoint not in `unresolved_set` without verifying an undo actually ran",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	return matches
}

func elixirSpanLine(sp elixirast.Span) uint {
	if sp.Line > 0 {
		return uint(sp.Line)
	}
	return 1
}

func elixirSpanContains(outer, inner elixirast.Span) bool {
	return outer.EndByte > outer.StartByte &&
		inner.StartByte >= outer.StartByte &&
		inner.StartByte < outer.EndByte
}

func elixirEnclosingFunc(funcs []elixirast.FuncDef, sp elixirast.Span) *elixirast.FuncDef {
	var best *elixirast.FuncDef
	bestLen := 0
	for i := range funcs {
		if !elixirSpanContains(funcs[i].Span, sp) {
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

func elixirWithinLines(a, b, radius uint) bool {
	if a > b {
		return a-b <= radius
	}
	return b-a <= radius
}

// elixirCodeTokens returns non-newline, non-EOF tokens produced by
// elixirast.Tokenize. Comments are omitted and strings/charlists/sigils remain
// single literal tokens.
func elixirCodeTokens(src string) []elixirast.Token {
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

func elixirTopLevelWindowTokens(tokens []elixirast.Token, funcs []elixirast.FuncDef, attrs []elixirast.Attr, centerLine, radius uint) []elixirast.Token {
	var out []elixirast.Token
	for _, tok := range tokens {
		if !elixirWithinLines(elixirSpanLine(tok.Span), centerLine, radius) {
			continue
		}
		inExcluded := false
		for i := range funcs {
			if elixirSpanContains(funcs[i].Span, tok.Span) {
				inExcluded = true
				break
			}
		}
		if inExcluded {
			continue
		}
		for i := range attrs {
			if elixirSpanContains(attrs[i].Span, tok.Span) {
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

func elixirIsDiscardUnresolvedPattern(pattern string) bool {
	toks := elixirCodeTokens(pattern)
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

func elixirCallsUnwindRun(calls []elixirast.Call, funcs []elixirast.FuncDef, fn *elixirast.FuncDef, centerLine, radius uint) bool {
	for i := range calls {
		c := calls[i]
		if c.Name != "run" || (c.Receiver != "Unwind" && !strings.HasSuffix(c.Receiver, ".Unwind")) {
			continue
		}
		if fn != nil {
			if elixirSpanContains(fn.Span, c.Span) {
				return true
			}
			continue
		}
		if elixirEnclosingFunc(funcs, c.Span) == nil && elixirWithinLines(elixirSpanLine(c.Span), centerLine, radius) {
			return true
		}
	}
	return false
}

func elixirHasTerminalSeal(toks []elixirast.Token) bool {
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

func elixirIsNilImplMapArg(arg string) bool {
	toks := elixirCodeTokens(arg)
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

func elixirBodyReturnsOk(body string) bool {
	toks := elixirCodeTokens(body)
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

func elixirIsAtomArg(arg, atom string) bool {
	toks := elixirCodeTokens(arg)
	return len(toks) == 1 && toks[0].Kind == elixirast.TokAtom && toks[0].Value == atom
}

func elixirHasRejectUnresolvedCall(calls []elixirast.Call, funcs []elixirast.FuncDef, fn *elixirast.FuncDef, centerLine, radius uint) bool {
	for i := range calls {
		c := calls[i]
		if c.Receiver != "Enum" || c.Name != "reject" {
			continue
		}
		if fn != nil {
			if !elixirSpanContains(fn.Span, c.Span) {
				continue
			}
		} else if elixirEnclosingFunc(funcs, c.Span) != nil || !elixirWithinLines(elixirSpanLine(c.Span), centerLine, radius) {
			continue
		}
		for _, arg := range c.ArgsRaw {
			if elixirTokensContainMapSetMemberUnresolved(elixirCodeTokens(arg)) {
				return true
			}
		}
	}
	return false
}

func elixirTokensContainMapSetMemberUnresolved(toks []elixirast.Token) bool {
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

func elixirHasVerifiedUndone(toks []elixirast.Token) bool {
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

func normalizeSQLIdent(raw string) (schema, table string) {
	parts := strings.SplitN(strings.TrimSpace(raw), ".", 2)
	clean := func(s string) string {
		return strings.ToLower(strings.Trim(strings.TrimSpace(s), "\"`[]"))
	}
	if len(parts) == 2 {
		return clean(parts[0]), clean(parts[1])
	}
	return "", clean(parts[0])
}

func detectSQLDestructive(path string, lines []string) []llmcheat.Match {
	tempTables := map[string]bool{}
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		for _, m := range sqlCreateTempTableRe.FindAllStringSubmatch(line, -1) {
			_, tbl := normalizeSQLIdent(m[1])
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
		if dm := sqlDeleteFromRe.FindStringSubmatchIndex(line); dm != nil {
			if !negativeRe.MatchString(line) {
				rawTarget := line[dm[2]:dm[3]]
				schema, tbl := normalizeSQLIdent(rawTarget)
				isTemp := schema == "temp" || (schema == "" && tempTables[tbl])
				prefix := line[:dm[0]]
				txActive := inTx || sqlTxBeginRe.MatchString(prefix)
				stmt := sqlStatementSlice(lines, i, 4)
				hasRunID := sqlRunIDWhereRe.MatchString(stmt)
				window := joinWindow(lines, i, 6)
				if !isTemp && !txActive && !hasRunID && !recoveryRe.MatchString(window) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  category,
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
			if sqlTxBeginRe.MatchString(line) {
				inTx = true
			}
			if sqlTxEndRe.MatchString(line) {
				inTx = false
			}
			continue
		}
		if sqlTxBeginRe.MatchString(line) {
			inTx = true
		}
		if sqlTxEndRe.MatchString(line) {
			inTx = false
		}
		if !destructiveRe.MatchString(line) || negativeRe.MatchString(line) {
			continue
		}
		window := joinWindow(lines, i, 6)
		if recoveryRe.MatchString(window) {
			continue
		}
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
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

func sqlStatementSlice(lines []string, start, maxExtra int) string {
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

func stripShellComment(line string) string {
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

func hasUnescapedTrailingBackslash(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func joinLogicalShellLines(lines []string) []logicalLine {
	var out []logicalLine
	heredocEnd := ""
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		if heredocEnd != "" {
			if strings.TrimSpace(raw) == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		code := stripShellComment(raw)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		startLine := uint(i + 1)
		buf := code
		for hasUnescapedTrailingBackslash(strings.TrimRight(buf, " \t")) && i+1 < len(lines) {
			buf = strings.TrimSuffix(strings.TrimRight(buf, " \t"), "\\")
			i++
			buf += " " + stripShellComment(lines[i])
		}
		if hm := heredocStartRe.FindStringSubmatch(buf); hm != nil {
			heredocEnd = hm[1]
		}
		out = append(out, logicalLine{num: startLine, text: strings.TrimSpace(buf)})
	}
	return out
}

type shellFunc struct {
	name      string
	startLine int
	endLine   int
}

func parseTrapLine(code string) (action string, signals []string, ok bool) {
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

func classifyTrapSignals(signals []string) (hasExit, hasOther bool) {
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

func findShellFunctions(lines []string) []shellFunc {
	var funcs []shellFunc
	for i := 0; i < len(lines); i++ {
		code := stripShellComment(lines[i])
		m := shellFuncDefRe.FindStringSubmatch(code)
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
		if hm := heredocStartRe.FindStringSubmatch(code); hm != nil {
			heredocEnd = hm[1]
		}
		for j := i + 1; j < len(lines) && depth > 0; j++ {
			if heredocEnd != "" {
				if strings.TrimSpace(lines[j]) == heredocEnd {
					heredocEnd = ""
				}
				continue
			}
			jc := stripShellComment(lines[j])
			if hm := heredocStartRe.FindStringSubmatch(jc); hm != nil {
				heredocEnd = hm[1]
			}
			depth += strings.Count(jc, "{") - strings.Count(jc, "}")
			if depth <= 0 {
				end = j
			}
		}
		funcs = append(funcs, shellFunc{name: name, startLine: i, endLine: end})
		i = end
	}
	return funcs
}

func detectDoubleTriggerExitTrap(path string, lines []string) []llmcheat.Match {
	funcs := findShellFunctions(lines)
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
		code := stripShellComment(raw)
		if hm := heredocStartRe.FindStringSubmatch(code); hm != nil {
			heredocEnd = hm[1]
		}
		action, sigs, ok := parseTrapLine(code)
		if !ok {
			continue
		}
		exitSig, otherSig := classifyTrapSignals(sigs)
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
			code := stripShellComment(lines[j])
			if hm := heredocStartRe.FindStringSubmatch(code); hm != nil {
				bodyHeredoc = hm[1]
			}
			if trapClearExitRe.MatchString(code) {
				clearedExit = true
				continue
			}
			if !clearedExit && shellExitRe.MatchString(code) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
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

type ifFrame struct {
	isCommit    bool
	isNegCommit bool
}

func inCommitGuard(stack []ifFrame) bool {
	for _, f := range stack {
		if f.isCommit {
			return true
		}
	}
	return false
}

func detectUnconditionalBackupRemoval(path string, logical []logicalLine) []llmcheat.Match {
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

	var stack []ifFrame
	for _, ll := range logical {
		text := ll.text
		if fiLineRe.MatchString(text) {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		} else if elseRe.MatchString(text) {
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isNegCommit {
					top.isCommit = true
					top.isNegCommit = false
				} else if top.isCommit {
					top.isCommit = false
				}
			}
		} else if elifRe.MatchString(text) {
			if len(stack) > 0 {
				stack[len(stack)-1] = classifyIfFrame(text)
			}
		}

		for _, m := range bakMvRe.FindAllStringSubmatch(text, -1) {
			bi := ensure(m[1])
			if swallowFailRe.MatchString(text) && bi.swallowedLine == 0 {
				bi.swallowedLine = ll.num
			}
		}

		if rm := rmCmdRe.FindStringSubmatchIndex(text); rm != nil {
			prefix := text[:rm[0]]
			if !inCommitGuard(stack) && !sameLineCommitGuardRe.MatchString(prefix) {
				args := text[rm[2]:rm[3]]
				for _, vm := range shellVarRefRe.FindAllStringSubmatch(args, -1) {
					if bi, ok := info[vm[1]]; ok && bi.unguardedRmPos == 0 {
						bi.unguardedRmPos = ll.num
					}
				}
			}
		}

		if ifOpenRe.MatchString(text) && !fiEndRe.MatchString(text) {
			stack = append(stack, classifyIfFrame(text))
		}
	}

	var matches []llmcheat.Match
	for _, v := range order {
		bi := info[v]
		switch {
		case bi.swallowedLine > 0 && bi.unguardedRmPos > 0:
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
				PatternID: patternID,
				Category:  category,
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
				PatternID: patternID,
				Category:  category,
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

func classifyIfFrame(text string) ifFrame {
	if negCommitCondRe.MatchString(text) {
		return ifFrame{isNegCommit: true}
	}
	if commitCondRe.MatchString(text) || strings.HasPrefix(strings.TrimSpace(text), "if mv ") || strings.HasPrefix(strings.TrimSpace(text), "if mv\t") {
		return ifFrame{isCommit: true}
	}
	return ifFrame{}
}

func installFlagPrefix(flagName string) string {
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

func mvMatchesPrefix(mvText, prefix string) bool {
	if prefix == "" {
		return true
	}
	return strings.Contains(strings.ToUpper(mvText), prefix)
}

func detectInstallFlagRace(path string, logical []logicalLine) []llmcheat.Match {
	claimedMv := make([]bool, len(logical))
	var matches []llmcheat.Match
	for i, ll := range logical {
		if sm := sameLineInstallRaceRe.FindStringSubmatch(ll.text); sm != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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
		fm := installedFlagRe.FindStringSubmatch(ll.text)
		if fm == nil {
			continue
		}
		flagName := fm[1]
		prefix := installFlagPrefix(flagName)

		preSet := false
		for j := i + 1; j < len(logical) && j <= i+2; j++ {
			if mvCmdRe.MatchString(logical[j].text) && mvMatchesPrefix(logical[j].text, prefix) {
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
			if mvCmdRe.MatchString(logical[j].text) && mvMatchesPrefix(logical[j].text, prefix) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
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

func detectNonAtomicLockReclaim(path string, logical []logicalLine) []llmcheat.Match {
	var matches []llmcheat.Match
	for i, ll := range logical {
		rm := rmLockRe.FindStringSubmatch(ll.text)
		if rm == nil {
			continue
		}
		lockVar := rm[1]
		isLockName := strings.Contains(strings.ToLower(lockVar), "lock")
		braceDepth := 0
		for j := i + 1; j < len(logical) && j <= i+6; j++ {
			next := logical[j].text
			if shellFuncDefRe.MatchString(next) {
				break
			}
			braceDepth += strings.Count(next, "{") - strings.Count(next, "}")
			if braceDepth < 0 {
				break
			}
			mk := mkdirLockRe.FindStringSubmatch(next)
			if mk == nil || mk[2] != lockVar {
				continue
			}
			hasMkdirP := strings.Contains(mk[1], "p")
			if !isLockName && (hasMkdirP || !hasNearbyLockContext(logical, i, 6)) {
				continue
			}
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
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

func hasNearbyLockContext(logical []logicalLine, center, radius int) bool {
	start := center - radius
	if start < 0 {
		start = 0
	}
	end := center + radius
	if end >= len(logical) {
		end = len(logical) - 1
	}
	for i := start; i <= end; i++ {
		if lockContextRe.MatchString(logical[i].text) {
			return true
		}
	}
	return false
}
