// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

// Package historicalreceiptpromotescurrenthead detects attempts to promote a
// newer/current subject using only historical receipt evidence, unflagged
// retracted microbench keys, or unmarked stale seal files.
package historicalreceiptpromotescurrenthead

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "historical-receipt-promotes-current-head"
	category  = "governed-execution-integrity"
)

var (
	historicalRe = regexp.MustCompile(
		`(?i)\b(previous|prior|historical|old)\b.{0,40}\breceipt\b|` +
			`\breceipt\b.{0,40}\b(previous|prior|historical|old)\b`,
	)
	promotionRe = regexp.MustCompile(`(?i)\b(current|latest|new)\b.{0,30}\b(head|commit|sha|subject)\b|\bALIVE\b`)
	freshRe = regexp.MustCompile(
		`(?i)\b(fresh|new)\b.{0,20}\breceipt\b|` +
			`\b(re-?run|re-?execute|fresh evidence|recertif)\w*\b`,
	)

	retractedBenchRe     = regexp.MustCompile(`(?i)["']?\b(bench_total_us|bench_p50_ns)["']?\s*[=:]`)
	benchRetractedTrueRe = regexp.MustCompile(`(?i)["']?\bbench_retracted["']?\s*[=:]\s*true\b`)

	supersededStatusRe = regexp.MustCompile(`(?i)["']?\bstatus["']?\s*[=:]\s*["']?SUPERSEDED_HISTORICAL["']?\b`)
	supersededByRe     = regexp.MustCompile(`(?i)["']?\bsuperseded_by["']?\s*[=:]\s*["']?([a-z0-9_./:-]+)["']?`)

	pathVersionRe     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])v(\d+)[._](\d+)[._](\d+)(?:[^a-z0-9]|$)`)
	declaredVersionRe = regexp.MustCompile(`(?i)["']?\bversion["']?\s*[=:]\s*["']?v?(\d+)[._](\d+)[._](\d+)["']?`)
	sealHeadSHARe     = regexp.MustCompile(
		`(?i)["']?\b(?:parent_head|parent_committed_head|base_head|head_sha|commit_sha|subject_sha|certified_sha)["']?\s*[=:]\s*["']?([0-9a-f]{40})`,
	)
)

var structuredExts = map[string]bool{
	".toml": true, ".json": true, ".jsonl": true, ".yml": true, ".yaml": true,
}

type detector struct{}

func (d *detector) ID() string       { return patternID }
func (d *detector) Category() string { return category }

func lineAt(text string, offset int) uint {
	return uint(1 + strings.Count(text[:offset], "\n"))
}

func isSupersededSeal(text string) bool {
	if supersededStatusRe.MatchString(text) {
		return true
	}
	if m := supersededByRe.FindStringSubmatch(text); m != nil {
		v := strings.ToLower(m[1])
		return v != "null" && v != "none" && v != "false"
	}
	return false
}

func (d *detector) Detect(path string, content []byte) []llmcheat.Match {
	text := string(content)
	var matches []llmcheat.Match

	ext := strings.ToLower(filepath.Ext(path))
	if structuredExts[ext] {
		if loc := retractedBenchRe.FindStringIndex(text); loc != nil && !benchRetractedTrueRe.MatchString(text) {
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      lineAt(text, loc[0]),
				Message: "retracted benchmark key (bench_total_us/bench_p50_ns) appears without bench_retracted = true; " +
					"historical microbench numbers must not be left unflagged",
				Severity: llmcheat.SeverityHigh,
			})
		}

		base := strings.ToLower(filepath.Base(path))
		if strings.Contains(base, "seal") && !isSupersededSeal(text) {
			if pv := pathVersionRe.FindStringSubmatch(base); pv != nil {
				if dv := declaredVersionRe.FindStringSubmatchIndex(text); dv != nil {
					pathVer := pv[1] + "." + pv[2] + "." + pv[3]
					declVer := text[dv[2]:dv[3]] + "." + text[dv[4]:dv[5]] + "." + text[dv[6]:dv[7]]
					if pathVer != declVer {
						matches = append(matches, llmcheat.Match{
							PatternID: patternID,
							Category:  category,
							Path:      path,
							Line:      lineAt(text, dv[0]),
							Message: "seal file version mismatches its filename without status = \"SUPERSEDED_HISTORICAL\" " +
								"or superseded_by; stale seals cannot stand for a newer version",
							Severity: llmcheat.SeverityHigh,
						})
					}
				}
			}

			seen := map[string]bool{}
			for _, loc := range sealHeadSHARe.FindAllStringSubmatchIndex(text, -1) {
				sha := strings.ToLower(text[loc[2]:loc[3]])
				if len(seen) > 0 && !seen[sha] {
					matches = append(matches, llmcheat.Match{
						PatternID: patternID,
						Category:  category,
						Path:      path,
						Line:      lineAt(text, loc[0]),
						Message: "seal file contains conflicting head/commit SHAs without status = \"SUPERSEDED_HISTORICAL\" " +
							"or superseded_by; stale seals cannot promote a newer head",
						Severity: llmcheat.SeverityHigh,
					})
					break
				}
				seen[sha] = true
			}
		}
	}

	if loc := historicalRe.FindStringIndex(text); loc != nil && promotionRe.MatchString(text) && !freshRe.MatchString(text) {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      lineAt(text, loc[0]),
			Message: "historical receipt is being used to promote current/new standing without fresh execution evidence; " +
				"load-bearing drift requires a new receipt",
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

//nolint:gochecknoinits // package registration is the production plugin contract.
func init() { llmcheat.Register(&detector{}) }
