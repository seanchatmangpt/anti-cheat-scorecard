// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

// Package receiptsubjectheadmismatch detects receipt material whose subject SHA
// contradicts the head/commit SHA it purports to certify, or that declares
// sealed_inputs_differ_from_head / dirty working-tree entries.
package receiptsubjectheadmismatch

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID = "receipt-subject-head-mismatch"
	category  = "governed-execution-integrity"
)

var (
	subjectRe = regexp.MustCompile(
		`(?i)["']?\b(?:subject[_-]?sha|subject[_-]?commit|subject[_-]?head)["']?\s*[=:]\s*["']?([0-9a-f]{40,64})`,
	)
	headRe = regexp.MustCompile(
		`(?i)["']?\b(?:head[_-]?sha|commit[_-]?sha|certified[_-]?sha|release[_-]?head|git[_-]?head|parent[_-]?committed[_-]?head|base[_-]?head|parent[_-]?head)["']?\s*[=:]\s*["']?([0-9a-f]{40,64})`,
	)
	parentCommittedHeadRe = regexp.MustCompile(
		`(?i)["']?\bparent[_-]?committed[_-]?head["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	baseHeadRe = regexp.MustCompile(
		`(?i)["']?\bbase[_-]?head["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	bareHeadSHARe = regexp.MustCompile(
		`(?i)["']?\bhead["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
	sealedInputsDifferRe = regexp.MustCompile(
		`(?i)["']?\bsealed_inputs_differ_from_head["']?\s*[=:]\s*true\b`,
	)
	dirtyEntriesRe = regexp.MustCompile(
		`(?i)["']?\bworking_tree_dirty_entries["']?\s*[=:]\s*([0-9]+)\b`,
	)
	dirtyBoolRe = regexp.MustCompile(
		`(?i)["']?\bdirty["']?\s*[=:]\s*true\b`,
	)
)

var extensions = map[string]bool{
	".json": true, ".jsonl": true, ".toml": true, ".yml": true, ".yaml": true, ".txt": true, ".log": true, ".md": true,
}

type detector struct{}

func (d *detector) ID() string       { return patternID }
func (d *detector) Category() string { return category }

func lineAt(text string, offset int) uint {
	return uint(1 + strings.Count(text[:offset], "\n"))
}

func isReceiptOrSealContext(path, text string) bool {
	lowerPath := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(lowerPath, "receipt") || strings.Contains(lowerPath, "seal") {
		return true
	}
	return subjectRe.MatchString(text) ||
		headRe.MatchString(text) ||
		bareHeadSHARe.MatchString(text) ||
		sealedInputsDifferRe.MatchString(text) ||
		dirtyEntriesRe.MatchString(text)
}

const maxNarrowHardcodedSources = 8

func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if elixirast.IsElixirFile(path) {
		return detectElixirNarrowSources(path, content)
	}
	ext := strings.ToLower(filepath.Ext(path))
	if !extensions[ext] {
		return nil
	}
	text := string(content)
	var matches []llmcheat.Match

	subject := subjectRe.FindStringSubmatchIndex(text)
	head := headRe.FindStringSubmatchIndex(text)
	if subject != nil && head != nil {
		subjectSHA := strings.ToLower(text[subject[2]:subject[3]])
		headSHA := strings.ToLower(text[head[2]:head[3]])
		if subjectSHA != headSHA {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineAt(text, subject[0]),
				Message: "receipt subject SHA does not equal the head/commit SHA it claims to certify; " +
					"standing cannot cross an identity mismatch",
				Severity: llmcheat.SeverityHigh,
			})
		}
	} else {
		parentHead := parentCommittedHeadRe.FindStringSubmatchIndex(text)
		baseHead := baseHeadRe.FindStringSubmatchIndex(text)
		if parentHead != nil && baseHead != nil {
			pSHA := strings.ToLower(text[parentHead[2]:parentHead[3]])
			bSHA := strings.ToLower(text[baseHead[2]:baseHead[3]])
			if pSHA != bSHA {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID,
					Category:  category,
					Path:      path,
					Line:      lineAt(text, parentHead[0]),
					Message: "receipt parent_committed_head does not equal base_head; " +
						"standing cannot cross an identity mismatch",
					Severity: llmcheat.SeverityHigh,
				})
			}
		}
	}

	if loc := sealedInputsDifferRe.FindStringIndex(text); loc != nil {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      lineAt(text, loc[0]),
			Message:   "receipt declares sealed_inputs_differ_from_head = true; sealed evidence does not match the cited head SHA",
			Severity:  llmcheat.SeverityHigh,
		})
	}

	dirtyReported := false
	for _, loc := range dirtyEntriesRe.FindAllStringSubmatchIndex(text, -1) {
		n, err := strconv.Atoi(text[loc[2]:loc[3]])
		if err == nil && n > 0 {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineAt(text, loc[0]),
				Message:   "receipt declares working_tree_dirty_entries > 0; tested tree does not equal the committed head SHA",
				Severity:  llmcheat.SeverityHigh,
			})
			dirtyReported = true
			break
		}
	}
	if !dirtyReported && isReceiptOrSealContext(path, text) {
		if loc := dirtyBoolRe.FindStringIndex(text); loc != nil {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineAt(text, loc[0]),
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
func detectElixirNarrowSources(path string, content []byte) []llmcheat.Match {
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
		if isElixirDynamicSourceCall(call) {
			hasDynamicSrc = true
		}
	}
	if !hasHash || hasDynamicSrc {
		return nil
	}

	for _, attr := range sourcesAttrs {
		count := countElixirListEntries(attr.RawValue)
		if count == 0 || count > maxNarrowHardcodedSources {
			continue
		}
		line := uint(1)
		if attr.Span.Line > 0 {
			line = uint(attr.Span.Line)
		}
		return []llmcheat.Match{{
			PatternID: patternID,
			Category:  category,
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

func isElixirDynamicSourceCall(call elixirast.Call) bool {
	switch call.Receiver {
	case "Path":
		return call.Name == "wildcard"
	case "File":
		return call.Name == "ls" || call.Name == "ls!"
	case "System":
		return call.Name == "cmd" && isGitSystemCmd(call)
	default:
		return false
	}
}

func isGitSystemCmd(call elixirast.Call) bool {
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
func countElixirListEntries(raw string) int {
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
func init() { llmcheat.Register(&detector{}) }
