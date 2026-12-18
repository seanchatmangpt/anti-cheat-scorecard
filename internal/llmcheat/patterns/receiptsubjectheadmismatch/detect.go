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
	elixirSourcesAttrRe = regexp.MustCompile(`(?m)^[ \t]*@sources\s*\[`)
	elixirDynamicSrcRe  = regexp.MustCompile(`(?:\bPath\.wildcard\b|\bFile\.ls!?\b|\bgit\s+ls-files\b|\bSystem\.cmd\(\s*"git")`)
	elixirHashCallRe    = regexp.MustCompile(`:crypto\.hash\s*\(`)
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
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".ex" || ext == ".exs" {
		return detectElixirNarrowSources(path, content)
	}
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

// detectElixirNarrowSources flags Elixir *receipt*.ex modules that compute
// content hashes over a tiny hardcoded @sources [...] literal without dynamic
// source discovery (e.g. Path.wildcard / git ls-files), allowing edits outside
// that narrow allowlist to keep the same receipt digest.
func detectElixirNarrowSources(path string, content []byte) []llmcheat.Match {
	base := strings.ToLower(filepath.Base(path))
	if !strings.Contains(base, "receipt") {
		return nil
	}
	text := string(content)
	if !elixirHashCallRe.MatchString(text) || elixirDynamicSrcRe.MatchString(text) {
		return nil
	}
	loc := elixirSourcesAttrRe.FindStringIndex(text)
	if loc == nil {
		return nil
	}
	block, ok := extractBracketBlock(text, loc[1]-1)
	if !ok {
		return nil
	}
	count := countTopLevelEntries(block)
	if count == 0 || count > maxNarrowHardcodedSources {
		return nil
	}
	return []llmcheat.Match{{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      lineAt(text, loc[0]),
		Message: fmt.Sprintf(
			"receipt module hashes only %d hardcoded @sources entries without dynamic source discovery (Path.wildcard / git ls-files) — edits outside this narrow list leave the receipt digest unchanged",
			count,
		),
		Severity: llmcheat.SeverityMedium,
	}}
}

func extractBracketBlock(text string, openIdx int) (string, bool) {
	if openIdx < 0 || openIdx >= len(text) || text[openIdx] != '[' {
		return "", false
	}
	depth := 0
	inStr := false
	escaped := false
	for i := openIdx; i < len(text); i++ {
		c := text[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return text[openIdx+1 : i], true
			}
		}
	}
	return "", false
}

func countTopLevelEntries(interior string) int {
	depth := 0
	inStr := false
	escaped := false
	hasToken := false
	count := 0
	for i := 0; i < len(interior); i++ {
		c := interior[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			inStr = true
			hasToken = true
		case '(', '{', '[':
			depth++
			hasToken = true
		case ')', '}', ']':
			if depth > 0 {
				depth--
			}
			hasToken = true
		case ',':
			if depth == 0 && hasToken {
				count++
				hasToken = false
			}
		default:
			hasToken = true
		}
	}
	if hasToken {
		count++
	}
	return count
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&detector{}) }
