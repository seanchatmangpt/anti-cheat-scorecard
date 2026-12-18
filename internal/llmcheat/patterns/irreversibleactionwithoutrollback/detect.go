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

	// Elixir rollback/compensation integrity witnesses (ash_pplan P0 findings).
	elixirDiscardUnresolvedRe = regexp.MustCompile(`\{\s*:ok\s*,\s*_[a-z0-9_]*unresolved\s*\}\s*->`)
	elixirUnwindRunRe         = regexp.MustCompile(`\bUnwind\.run\b`)
	elixirSealTerminalRe      = regexp.MustCompile(`:(?:failed|cancelled)\b|ending\b`)
	elixirUndoNilImplRe       = regexp.MustCompile(`\bdefp?\s+(?:undo|compensate|rollback)\(\s*%\{\s*impl:\s*nil\s*\}[^)]*\)\s*(?:,\s*do:\s*(?::ok|\{:ok\b)|do\s*$)`)
	elixirMintCompensatedRe   = regexp.MustCompile(`\bbuild_compensation_receipt\(\s*:compensated\b`)
	elixirRejectUnresolvedRe  = regexp.MustCompile(`Enum\.reject\(\s*&\s*MapSet\.member\?\(\s*unresolved_set\b`)
	elixirVerifiedUndoneRe    = regexp.MustCompile(`\b(?:undone_set|actually_undone|compensated_labels|undo_executed|cp\.status\s*==\s*:undone)\b`)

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

func detectElixir(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	var matches []llmcheat.Match
	inDoc := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.Count(trimmed, `"""`)%2 == 1 {
			inDoc = !inDoc
			continue
		}
		if inDoc || strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}

		// 1. Engine.rollback discarding `{:ok, _unresolved}` and sealing :failed/:cancelled.
		if elixirDiscardUnresolvedRe.MatchString(line) {
			window := joinWindow(lines, i, 12)
			if elixirUnwindRunRe.MatchString(window) && elixirSealTerminalRe.MatchString(window) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "rollback discards `{:ok, _unresolved}` and seals a terminal `:failed`/`:cancelled` state with unresolved checkpoints",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}

		// 2. Migration.apply marking `impl: nil` as compensated (`:ok`).
		if elixirUndoNilImplRe.MatchString(line) {
			if strings.Contains(line, "do:") || nextNonEmptyLineIs(lines, i, ":ok") {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "undo/compensate treats `impl: nil` as `:ok` (silently marking an un-reversible step as compensated)",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}

		// 3. Unwind.run_with_receipts minting `:compensated` without verifying undo actually ran.
		if elixirMintCompensatedRe.MatchString(line) {
			window := joinWindow(lines, i, 12)
			if elixirRejectUnresolvedRe.MatchString(window) && !elixirVerifiedUndoneRe.MatchString(window) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      uint(i + 1),
					Message:   "mints `:compensated` receipts for every checkpoint not in `unresolved_set` without verifying an undo actually ran",
					Severity:  llmcheat.SeverityHigh,
				})
			}
		}
	}

	return matches
}

func nextNonEmptyLineIs(lines []string, idx int, want string) bool {
	for j := idx + 1; j < len(lines) && j <= idx+3; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return t == want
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
