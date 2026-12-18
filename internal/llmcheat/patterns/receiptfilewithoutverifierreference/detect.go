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

// Package receiptfilewithoutverifierreference implements the
// "receipt-file-without-verifier-reference" llmcheat.Pattern: it flags JSON
// files living under a "receipts/" directory that declare no key by which
// their own claims could be checked.
//
// A "receipt" is only evidence if something can actually replay or verify
// it. A JSON blob under receipts/ that asserts a status ("ALIVE", "commit":
// "abc123", ...) but names no schema, no verifier script/command, and no
// verification record is not falsifiable — it is a status claim wearing a
// receipt's file extension. This pattern flags any receipts/*.json file
// whose top-level JSON object has none of the recognized verifier-reference
// keys: "schema", "verifier", "verified_by", "verification",
// "receipt_schema", "$schema". A file that fails to parse as a JSON object
// at all is flagged too, for the same underlying reason: it cannot be
// mechanically re-verified either.
package receiptfilewithoutverifierreference

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	patternID = "receipt-file-without-verifier-reference"
	category  = "generated-artifact-tampering"
)

// verifierKeys are the top-level JSON keys that count as a declared way to
// check a receipt's own claims. Presence of any one of these is enough to
// clear the pattern; the exact verification mechanism they point to is not
// evaluated here (that is the concern of whatever verifier they name).
var verifierKeys = []string{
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
var bindingKeys = []string{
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
var tomlVerifierKeyRe = regexp.MustCompile(`^\s*(?:schema|receipt_schema|verifier|verified_by|verification|verifier_cmd|verifier_script)\s*=`)

// tomlKeyValueRe matches any non-comment TOML key assignment so an empty or
// prose-only .toml file under receipts/ is flagged as unparseable/unverifiable.
var tomlKeyValueRe = regexp.MustCompile(`^\s*[A-Za-z0-9_.-]+\s*=`)

// tomlSupersededTombstoneRe recognizes an explicit retired tombstone status in
// a TOML receipt; tomlAliveClaimRe and tomlGAEligibleTrueRe prevent a file
// from dodging verifier checks by adding SUPERSEDED_HISTORICAL alongside an
// active ALIVE or ga_eligible = true claim.
var (
	tomlSupersededTombstoneRe = regexp.MustCompile(`(?i)^\s*(?:status|standing|receipt_status)\s*=\s*["']SUPERSEDED_HISTORICAL["']`)
	tomlAliveClaimRe          = regexp.MustCompile(`(?i)^\s*(?:status|standing|receipt_status)\s*=\s*["']ALIVE(?:_PHASE\d+)?["']`)
	tomlGAEligibleTrueRe      = regexp.MustCompile(`(?i)^\s*ga_eligible\s*=\s*true\b`)
)

// detector is the unexported implementation of llmcheat.Pattern for this
// pattern. It holds no state: Detect is a pure function of its arguments.
type detector struct{}

func (detector) ID() string { return patternID }

func (detector) Category() string { return category }

func init() {
	llmcheat.Register(detector{})
}

// Detect reports at most one Match per file: either a "failed to parse"
// finding, or a "no verifier key" finding. It runs on files whose path names
// a receipts/*.json or receipts/*.toml file; every other path is left alone
// (zero matches, not an error).
func (detector) Detect(path string, content []byte) []llmcheat.Match {
	if isReceiptTOMLPath(path) {
		return detectReceiptTOML(path, content)
	}
	if !isReceiptJSONPath(path) {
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
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      lineForParseError(content, err),
			Message: fmt.Sprintf(
				"receipt file %q does not parse as a JSON object (%v) — a receipt that cannot be mechanically re-parsed cannot be verified",
				path, err,
			),
			Severity: llmcheat.SeverityHigh,
		}}
	}

	if isCycloneDXInventory(path, top) || isJSONSupersededTombstone(top) {
		return nil
	}

	ok, unpinnedExternalSchema := hasVerifierReference(top)
	if ok {
		return nil
	}

	msg := fmt.Sprintf(
		"receipt file %q declares no verifier-reference key (looked for one of: %s) — a receipt with no declared way to check it is not falsifiable",
		path, strings.Join(verifierKeys, ", "),
	)
	if unpinnedExternalSchema {
		msg = fmt.Sprintf(
			"receipt file %q only declares an unpinned external $schema URL without a verifier/command/commit/digest binding — an external schema URL alone cannot verify or replay the receipt",
			path,
		)
	}

	return []llmcheat.Match{{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      firstContentLine(content),
		Message:   msg,
		Severity:  llmcheat.SeverityMedium,
	}}
}

func detectReceiptTOML(path string, content []byte) []llmcheat.Match {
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
		if tomlKeyValueRe.MatchString(line) {
			hasKeyValue = true
		}
		if tomlSupersededTombstoneRe.MatchString(line) {
			isTombstone = true
		}
		if tomlAliveClaimRe.MatchString(line) || tomlGAEligibleTrueRe.MatchString(line) {
			claimsActiveAlive = true
		}
		if tomlVerifierKeyRe.MatchString(line) {
			hasVerifier = true
			break
		}
	}

	if hasVerifier || (isTombstone && !claimsActiveAlive) {
		return nil
	}
	if !hasKeyValue {
		return []llmcheat.Match{{
			PatternID: patternID,
			Category:  category,
			Path:      path,
			Line:      firstContentLine(content),
			Message: fmt.Sprintf(
				"TOML receipt file %q contains no key = value assignments — a receipt with no structured fields cannot be mechanically verified",
				path,
			),
			Severity: llmcheat.SeverityHigh,
		}}
	}

	return []llmcheat.Match{{
		PatternID: patternID,
		Category:  category,
		Path:      path,
		Line:      firstContentLine(content),
		Message: fmt.Sprintf(
			"TOML receipt file %q declares no verifier-reference key (looked for one of: schema, receipt_schema, verifier, verified_by, verification, verifier_cmd, verifier_script) — a receipt with no declared way to verify it is not falsifiable",
			path,
		),
		Severity: llmcheat.SeverityMedium,
	}}
}

func isReceiptTOMLPath(path string) bool {
	if strings.ToLower(filepath.Ext(path)) != ".toml" {
		return false
	}
	normalized := "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")
	return strings.Contains(normalized, "/receipts/")
}

func isCycloneDXInventory(path string, top map[string]json.RawMessage) bool {
	if raw, ok := top["bomFormat"]; ok {
		var bomFormat string
		if err := json.Unmarshal(raw, &bomFormat); err == nil && strings.EqualFold(strings.TrimSpace(bomFormat), "CycloneDX") {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "cyclonedx") {
		if raw, ok := top["specVersion"]; ok && isNonEmptyJSONValue(raw) {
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

func isJSONSupersededTombstone(top map[string]json.RawMessage) bool {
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
func hasVerifierReference(top map[string]json.RawMessage) (bool, bool) {
	sawUnpinnedExternalSchema := false
	for _, k := range verifierKeys {
		raw, ok := top[k]
		if !ok || !isNonEmptyJSONValue(raw) {
			continue
		}
		if k == "$schema" && isUnpinnedExternalSchemaURL(raw) {
			if hasBindingKey(top) {
				return true, false
			}
			sawUnpinnedExternalSchema = true
			continue
		}
		return true, false
	}
	return false, sawUnpinnedExternalSchema
}

func hasBindingKey(top map[string]json.RawMessage) bool {
	for _, k := range bindingKeys {
		if raw, ok := top[k]; ok && isNonEmptyJSONValue(raw) {
			return true
		}
	}
	return false
}

func isUnpinnedExternalSchemaURL(raw json.RawMessage) bool {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "http://") {
		return true
	}
	if strings.HasPrefix(lower, "https://") {
		return !hasSchemaDigestPin(lower)
	}
	return false
}

func hasSchemaDigestPin(lowerURL string) bool {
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

func isNonEmptyJSONValue(raw json.RawMessage) bool {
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
func isReceiptJSONPath(path string) bool {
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
func firstContentLine(content []byte) uint {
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
func lineForParseError(content []byte, err error) uint {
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
	return lineForOffset(content, offset)
}

// lineForOffset converts a 0-based byte offset into content into a 1-based
// line number by counting newlines strictly before that offset.
func lineForOffset(content []byte, offset int64) uint {
	line := uint(1)
	for i := int64(0); i < offset && i < int64(len(content)); i++ {
		if content[i] == '\n' {
			line++
		}
	}
	return line
}
