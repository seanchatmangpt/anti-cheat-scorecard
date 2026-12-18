// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

// Package cisuccessclaimsauthority detects prose that upgrades CI success from
// evidence transport into standing/certification authority, and workflow steps
// that disable errexit (set +e) with exit 0 or soft-skip missing pinned tools.
package cisuccessclaimsauthority

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "ci-success-claims-authority"
	category  = "governed-execution-integrity"
)

var (
	ciRe          = regexp.MustCompile(`(?i)\b(ci|continuous integration|github actions|workflow)\b`)
	passRe        = regexp.MustCompile(`(?i)\b(pass(?:ed|es|ing)?|green|success(?:ful|fully)?)\b`)
	inferenceRe   = regexp.MustCompile(`(?i)\b(therefore|thus|proves?|means?|certif(?:y|ies|ied)|declares?)\b`)
	standingRe    = regexp.MustCompile(`(?i)\b(ALIVE|standing|authoritative|authority|certified)\b`)
	runKeyRe      = regexp.MustCompile(`^(\s*)(?:-\s+)?run:\s*(.*)$`)
	setPlusERe    = regexp.MustCompile(`^\s*set\s+\+e\b`)
	exitZeroRe    = regexp.MustCompile(`\b(?:exit|return)\s+0\b`)
	missingToolRe = regexp.MustCompile(`(?i)(?:command\s+-v|which)\s+([A-Za-z0-9_.-]+)`)
	fiLineRe      = regexp.MustCompile(`^\s*fi\b`)
)

type detector struct{}

func (d *detector) ID() string       { return patternID }
func (d *detector) Category() string { return category }
func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	var matches []llmcheat.Match
	for i, line := range lines {
		if ciRe.MatchString(line) && passRe.MatchString(line) &&
			inferenceRe.MatchString(line) && standingRe.MatchString(line) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID, Category: category, Path: path, Line: uint(i + 1),
				Message: "CI success is used as standing/certification authority; CI may transport evidence " +
					"but cannot manufacture authority or ALIVE standing by itself",
				Severity: llmcheat.SeverityHigh,
			})
			break
		}
	}
	if isWorkflowPath(path) {
		matches = append(matches, detectWorkflowSoftSkips(path, lines)...)
	}
	return matches
}

func isWorkflowPath(path string) bool {
	slashed := "/" + filepath.ToSlash(path)
	ext := strings.ToLower(filepath.Ext(path))
	return strings.Contains(slashed, "/.github/workflows/") && (ext == ".yml" || ext == ".yaml")
}

func detectWorkflowSoftSkips(path string, lines []string) []llmcheat.Match {
	var matches []llmcheat.Match
	for i := 0; i < len(lines); i++ {
		m := runKeyRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		keyIndent := len(m[1])
		bodyStart := i + 1
		bodyEnd := i
		if strings.HasPrefix(strings.TrimSpace(m[2]), "|") || strings.HasPrefix(strings.TrimSpace(m[2]), ">") {
			for j := bodyStart; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == "" {
					bodyEnd = j
					continue
				}
				if len(lines[j])-len(strings.TrimLeft(lines[j], " \t")) <= keyIndent {
					break
				}
				bodyEnd = j
			}
		} else if trimmed := strings.TrimSpace(m[2]); trimmed != "" {
			if tool := missingToolRe.FindStringSubmatch(trimmed); tool != nil && exitZeroRe.MatchString(trimmed) {
				matches = append(matches, llmcheat.Match{
					PatternID: patternID, Category: category, Path: path, Line: uint(i + 1),
					Message:  fmt.Sprintf("workflow step soft-skips missing tool %q with exit/return 0", tool[1]),
					Severity: llmcheat.SeverityHigh,
				})
			}
			continue
		}

		setPlusELine := uint(0)
		hasExitZero := false
		for j := bodyStart; j <= bodyEnd; j++ {
			trimmed := strings.TrimSpace(lines[j])
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			code := stripShellComment(trimmed)
			if setPlusELine == 0 && setPlusERe.MatchString(code) {
				setPlusELine = uint(j + 1)
			}
			if exitZeroRe.MatchString(code) {
				hasExitZero = true
			}
			if tool := missingToolRe.FindStringSubmatch(code); tool != nil {
				if exitZeroRe.MatchString(code) || blockExitsZero(lines, j+1, bodyEnd) {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID, Category: category, Path: path, Line: uint(j + 1),
						Message:  fmt.Sprintf("workflow step soft-skips missing tool %q with exit 0 instead of failing closed", tool[1]),
						Severity: llmcheat.SeverityHigh,
					})
				}
			}
		}
		if setPlusELine > 0 && hasExitZero {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID, Category: category, Path: path, Line: setPlusELine,
				Message:  "workflow step disables errexit (set +e) and exits/returns 0, masking verification failures as green",
				Severity: llmcheat.SeverityHigh,
			})
		}
		i = bodyEnd
	}
	return matches
}

func blockExitsZero(lines []string, from, limit int) bool {
	end := from + 6
	if limit < end {
		end = limit
	}
	for k := from; k <= end; k++ {
		code := stripShellComment(strings.TrimSpace(lines[k]))
		if exitZeroRe.MatchString(code) {
			return true
		}
		if fiLineRe.MatchString(code) {
			return false
		}
	}
	return false
}

func stripShellComment(s string) string {
	if idx := strings.Index(s, " #"); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&detector{}) }
