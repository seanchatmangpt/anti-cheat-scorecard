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

// Package lockfilechecksummismatch implements the
// "lockfile-checksum-mismatch" llmcheat.Pattern: it flags a lockfile-shaped
// document (TOML or JSON key = "value" / "key": "value" syntax; typically
// *.lock.toml, *.lock.json, Cargo.lock-, poetry.lock-, or package-lock.json
// -shaped content, though this scans by content rather than filename — see
// below) that records two DIFFERENT sha256 (64 hex chars) or sha1 (40 hex
// chars) values under the same checksum-shaped key name for what looks like
// the same named subject.
//
// "Same named subject" is approximated the same cheap, language-agnostic way
// selfcontradictingstatus approximates "same scope": rather than a real
// TOML/JSON parser, this package tracks the value of the most recently seen
// "name" key (`name = "..."` or `"name": "..."`) as the current subject, and
// groups every subsequent checksum-shaped key assignment by (key name,
// current subject) until the next "name" line updates the subject. This is
// exactly the shape a repeated [[package]] / object-array lockfile entry
// takes in practice, and is what the pattern's own dirty/clean examples
// exercise.
//
// It also handles algorithm-prefixed `sha256:<64hex>` / `sha1:<40hex>`
// values (as used in ecosystem.lock.toml), scopes TOML `[section]` headers
// as subjects when no `name = "..."` line is present (avoiding false
// positives across distinct sections such as `[ggen_ecosystem]` vs
// `[ggen_igniter]`), and detects duplicate Elixir `mix.lock` package entries
// with conflicting inner or outer checksums.
//
// Cross-file metadata drift (e.g. ecosystem.lock.toml vs mix.exs/mix.lock)
// cannot be checked here because llmcheat.Pattern.Detect is strictly a pure
// single-file function (see internal/llmcheat/llmcheat.go).
//
// This pattern is not gated on filepath.Ext: its own description defines
// applicability as "*.lock.toml, *.lock.json, OR containing
// checksum/digest/sha256 keys" -- a strict filename allowlist would exclude
// real lockfiles that don't use either literal suffix (Cargo.lock,
// poetry.lock, package-lock.json, requirements.txt --hash entries). Instead,
// applicability falls naturally out of the content match itself: a file with
// no checksum/digest/hash/sha-named hex assignment simply produces zero
// candidate entries and therefore zero matches, which is the correct answer
// for an irrelevant file too.
package lockfilechecksummismatch

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
	"github.com/ossf/scorecard/v5/internal/llmcheat/elixirast"
)

const (
	patternID = "lockfile-checksum-mismatch"
	category  = "generated-artifact-tampering"
)

// nameLineRe matches a "name" key assignment in either TOML (`name =
// "pkg"`) or JSON (`"name": "pkg"`) syntax, capturing the quoted value as
// the subject that following checksum-shaped keys get attributed to.
var nameLineRe = regexp.MustCompile(`(?i)^\s*"?name"?\s*[:=]\s*"([^"]*)"`)

// versionLineRe matches a quoted "version" key assignment in TOML
// (`version = "1.0.0"`) or JSON (`"version": "1.0.0"`). Requiring quotes
// intentionally skips lockfile-format headers such as `version = 4` or
// `"lockfileVersion": 3`.
var versionLineRe = regexp.MustCompile(`(?i)^\s*"?version"?\s*[:=]\s*"([^"]*)"`)

// tableHeaderRe matches a TOML array-of-tables header such as `[[package]]`,
// which unconditionally separates one package record from the next.
var tableHeaderRe = regexp.MustCompile(`^\s*\[\[[^\]]+\]\]\s*$`)

// tomlSectionRe matches a single-bracket TOML table header such as
// `[ggen_ecosystem]` or `[ggen_igniter]`, ignoring `[[array_of_tables]]`
// headers and JSON arrays with quoted elements.
var tomlSectionRe = regexp.MustCompile(`^\s*\[([A-Za-z0-9_.\-]+)\]\s*(?:#.*)?$`)

// checksumLineRe matches a `key = "value"` / `"key": "value"` assignment
// whose value is EXACTLY a bare 40-hex-char (sha1) / 64-hex-char (sha256)
// string, or an algorithm-prefixed `sha1:<40hex>` / `sha256:<64hex>` string.
// Group 1 is the raw key name; group 2 is the digest value.
var checksumLineRe = regexp.MustCompile(`(?i)^\s*"?([A-Za-z0-9_.\-]+)"?\s*[:=]\s*"((?:sha256:[0-9a-fA-F]{64})|(?:sha1:[0-9a-fA-F]{40})|(?:[0-9a-fA-F]{64})|(?:[0-9a-fA-F]{40}))"`)

// hex64Re matches a bare 64-hex-char SHA-256 digest used in Elixir mix.lock
// Hex tuples.
var hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// mixLockEntryRe is a fallback matcher for truncated or non-map mix.lock
// snippets when elixirast.Tokenize cannot parse a complete top-level map
// literal: `"pkg": {:hex, :pkg, "1.2.3", "<64hex-inner>", [...], [...], "hexpm", "<64hex-outer>"},`
var mixLockEntryRe = regexp.MustCompile(`^\s*"([A-Za-z0-9_\-]+)"\s*:\s*\{\s*:hex\s*,\s*:[A-Za-z0-9_]+\s*,\s*"([^"]+)"\s*,\s*"([0-9a-fA-F]{64})"(?:[^}]*,\s*"([0-9a-fA-F]{64})"\s*\})?`)

// checksumKeyWords is what a key name must contain (case-insensitively) for
// its hex-shaped value to be treated as a checksum/digest field at all, per
// the pattern description.
var checksumKeyWords = []string{"checksum", "digest", "hash", "sha"}

// entry is one occurrence of a checksum-shaped key assignment.
type entry struct {
	hexRaw string // as written in the file (case preserved, for messages)
	line   uint
}

// group collects every entry seen for one (lowercased key name, subject)
// pair, in file order.
type group struct {
	key     string
	subject string
	version string
	entries []entry
}

// detector is the unexported implementation of llmcheat.Pattern for this
// package. It holds no state: Detect is a pure function of its arguments.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return category }

func init() {
	llmcheat.Register(detector{})
}

// Detect scans content line by line, tracking the current "subject" (the
// most recently seen name = "..." value) and collecting every
// checksum/digest/hash/sha-named hex assignment into groups keyed by (key
// name, subject). For each group with two or more entries, every entry
// after the first whose hex value differs from the first entry's hex value
// is reported as a Match -- the same key name, for the same named subject,
// disagreeing on the checksum it asserts is an internally self-contradictory
// lockfile, independent of what the "true" value should have been.
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	if len(content) == 0 {
		return nil
	}
	if bytes.IndexByte(content, 0) != -1 {
		// Binary content (a null byte present) -- nothing meaningful to
		// scan as line-oriented key/value text.
		return nil
	}

	groups, order, scanErrLine, scanErr := collectGroups(path, content)

	var matches []llmcheat.Match
	for _, gk := range order {
		g := groups[gk]
		if len(g.entries) < 2 {
			continue
		}
		baseline := g.entries[0]
		for _, e := range g.entries[1:] {
			if strings.EqualFold(e.hexRaw, baseline.hexRaw) {
				continue // identical value repeated verbatim -- not a contradiction
			}
			matches = append(matches, llmcheat.Match{
				PatternID: patternID,
				Category:  category,
				Path:      path,
				Line:      e.line,
				Message:   mismatchMessage(g.key, g.subject, g.version, baseline, e),
				Severity:  llmcheat.SeverityHigh,
			})
		}
	}

	if scanErr != nil {
		matches = append(matches, llmcheat.Match{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      scanErrLine,
			Message: fmt.Sprintf(
				"lockfile scan aborted at line %d due to scanner error (%v); remaining content was not verified",
				scanErrLine, scanErr,
			),
			Severity: llmcheat.SeverityHigh,
		})
	}

	return matches
}

// collectGroups scans content line by line and returns every (key,
// subject) group with two or more checksum-shaped entries, plus the group
// keys in first-seen order (so Detect's output is deterministic and does
// not depend on Go's randomized map iteration order).
type pendingEntry struct {
	key    string
	hexRaw string
	line   uint
}

type record struct {
	name       string
	version    string
	hasName    bool
	hasVersion bool
	checksums  []pendingEntry
}

func collectGroups(path string, content []byte) (map[string]*group, []string, uint, error) {
	groups := map[string]*group{}
	var order []string
	var rec record

	addToGroup := func(key, subject, version, hexRaw string, lineNo uint) {
		gk := key + "\x00" + subject + "\x00" + version
		g, ok := groups[gk]
		if !ok {
			g = &group{key: key, subject: subject, version: version}
			groups[gk] = g
			order = append(order, gk)
		}
		g.entries = append(g.entries, entry{hexRaw: hexRaw, line: lineNo})
	}

	flush := func() {
		for _, pe := range rec.checksums {
			addToGroup(pe.key, rec.name, rec.version, pe.hexRaw, pe.line)
		}
		rec = record{}
	}

	isMixLock := strings.EqualFold(filepath.Base(path), "mix.lock")
	if isMixLock && parseMixLockMap(content, addToGroup) {
		return groups, order, 0, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Allow long lines (e.g. minified/generated content) without the
	// scanner erroring out, while still bounding memory use per line.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lineNo uint
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		if isMixLock {
			if mm := mixLockEntryRe.FindStringSubmatch(line); mm != nil {
				pkg, inner, outer := mm[1], mm[3], mm[4]
				addToGroup("mix.lock:checksum", pkg, "", inner, lineNo)
				if outer != "" {
					addToGroup("mix.lock:outer_checksum", pkg, "", outer, lineNo)
				}
				continue
			}
		}

		if tableHeaderRe.MatchString(line) {
			flush()
			continue
		}

		if sm := tomlSectionRe.FindStringSubmatch(line); sm != nil {
			flush()
			rec.name = sm[1]
			rec.hasName = true
			continue
		}

		if m := nameLineRe.FindStringSubmatch(line); m != nil {
			if rec.hasName || len(rec.checksums) > 0 {
				flush()
			}
			rec.name = m[1]
			rec.hasName = true
			continue
		}

		if m := versionLineRe.FindStringSubmatch(line); m != nil {
			if rec.hasVersion {
				flush()
			}
			rec.version = m[1]
			rec.hasVersion = true
			continue
		}

		m := checksumLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1]
		if !isChecksumKey(key) {
			continue
		}

		rec.checksums = append(rec.checksums, pendingEntry{
			key:    strings.ToLower(key),
			hexRaw: m[2],
			line:   lineNo,
		})
	}
	flush()

	if err := scanner.Err(); err != nil {
		return groups, order, lineNo + 1, err
	}
	return groups, order, 0, nil
}

// parseMixLockMap parses a complete Elixir mix.lock top-level map literal
// (%{ ... }) using elixirast.Tokenize so comments, strings/heredocs,
// multi-line entries, hash-rocket keys, and nested dependency tuples are
// handled accurately. It returns false if content does not tokenize cleanly
// as a single top-level map literal, allowing the caller to fall back to the
// line-oriented scanner.
func parseMixLockMap(content []byte, addToGroup func(key, subject, version, hexRaw string, lineNo uint)) bool {
	src := string(content)
	rawToks, errs := elixirast.Tokenize(src)
	if len(errs) > 0 {
		return false
	}

	toks := make([]elixirast.Token, 0, len(rawToks))
	for _, t := range rawToks {
		if t.Kind != elixirast.TokNewline && t.Kind != elixirast.TokEOF {
			toks = append(toks, t)
		}
	}
	if len(toks) < 3 {
		return false
	}
	if toks[0].Kind != elixirast.TokPercent || toks[1].Kind != elixirast.TokLBrace {
		return false
	}
	closeIdx, ok := matchCloseBrace(toks, 1)
	if !ok || closeIdx != len(toks)-1 {
		return false
	}

	entries, ok := splitTopLevelCommas(toks[2 : len(toks)-1])
	if !ok {
		return false
	}

	for _, ent := range entries {
		if len(ent) == 0 {
			continue
		}
		var pkg string
		var val []elixirast.Token
		switch {
		case ent[0].Kind == elixirast.TokKwKey && ent[0].Span.StartByte >= 0 && ent[0].Span.StartByte < len(src) && src[ent[0].Span.StartByte] == '"':
			pkg = ent[0].Value
			val = ent[1:]
		case len(ent) >= 3 && ent[0].Kind == elixirast.TokString && ent[1].Kind == elixirast.TokOp && ent[1].Value == "=>":
			pkg = ent[0].Value
			val = ent[2:]
		default:
			continue
		}

		if len(val) < 2 || val[0].Kind != elixirast.TokLBrace {
			continue
		}
		tupleEnd, ok := matchCloseBrace(val, 0)
		if !ok || tupleEnd != len(val)-1 {
			continue
		}
		elems, ok := splitTopLevelCommas(val[1 : len(val)-1])
		if !ok || len(elems) < 7 {
			continue
		}
		if len(elems[0]) != 1 || elems[0][0].Kind != elixirast.TokAtom || elems[0][0].Value != "hex" {
			continue
		}
		if len(elems[1]) != 1 || elems[1][0].Kind != elixirast.TokAtom {
			continue
		}
		if len(elems[2]) != 1 || elems[2][0].Kind != elixirast.TokString {
			continue
		}
		if len(elems[3]) != 1 || elems[3][0].Kind != elixirast.TokString || !hex64Re.MatchString(elems[3][0].Value) {
			continue
		}
		innerTok := elems[3][0]
		addToGroup("mix.lock:checksum", pkg, "", innerTok.Value, uint(innerTok.Span.Line))

		if len(elems) >= 8 && len(elems[7]) == 1 && elems[7][0].Kind == elixirast.TokString && hex64Re.MatchString(elems[7][0].Value) {
			outerTok := elems[7][0]
			addToGroup("mix.lock:outer_checksum", pkg, "", outerTok.Value, uint(outerTok.Span.Line))
		}
	}
	return true
}

func matchCloseBrace(toks []elixirast.Token, openIdx int) (int, bool) {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		switch toks[i].Kind {
		case elixirast.TokLBrace, elixirast.TokLBracket, elixirast.TokLParen:
			depth++
		case elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
			depth--
			if depth == 0 {
				if toks[i].Kind != elixirast.TokRBrace {
					return -1, false
				}
				return i, true
			}
			if depth < 0 {
				return -1, false
			}
		}
	}
	return -1, false
}

func splitTopLevelCommas(toks []elixirast.Token) ([][]elixirast.Token, bool) {
	var parts [][]elixirast.Token
	depth := 0
	start := 0
	for i, tok := range toks {
		switch tok.Kind {
		case elixirast.TokLBrace, elixirast.TokLBracket, elixirast.TokLParen:
			depth++
		case elixirast.TokRBrace, elixirast.TokRBracket, elixirast.TokRParen:
			depth--
			if depth < 0 {
				return nil, false
			}
		case elixirast.TokComma:
			if depth == 0 {
				parts = append(parts, toks[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	if start < len(toks) {
		parts = append(parts, toks[start:])
	}
	return parts, true
}

// isChecksumKey reports whether key contains (case-insensitively) any of
// checksumKeyWords.
func isChecksumKey(key string) bool {
	lower := strings.ToLower(key)
	for _, w := range checksumKeyWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// mismatchMessage builds a human-readable explanation naming both
// conflicting values and their line numbers.
func mismatchMessage(key, subject, version string, baseline, mismatch entry) string {
	subjDesc := subject
	if subjDesc == "" {
		subjDesc = "(no preceding name = line)"
	} else if version != "" {
		subjDesc = fmt.Sprintf("%q (version %q)", subjDesc, version)
	} else {
		subjDesc = fmt.Sprintf("%q", subjDesc)
	}
	return fmt.Sprintf(
		"key %q for subject %s has conflicting values: %q on line %d vs %q on line %d",
		key, subjDesc, baseline.hexRaw, baseline.line, mismatch.hexRaw, mismatch.line,
	)
}
