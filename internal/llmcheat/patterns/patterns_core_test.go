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
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// ============================================================================
// Merged from group_claims_test.go
// ============================================================================
// Tests for claim, receipt, standing-vocabulary, and benchmark-integrity pattern detectors.

// === cisuccessclaimsauthority tests (prefix: cica_ / TestCica_) ===
func TestCica_Detect(t *testing.T) {
	t.Parallel()
	d := &cica_detector{}
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"dirty: authority leap", "STATUS.md", "CI passed, therefore the current head is ALIVE.", 1},
		{"clean: transport only", "STATUS.md", "CI is evidence transport, not authority.", 0},
		{"clean: plain pass", "STATUS.md", "CI passed all tests.", 0},
		{
			name: "dirty: workflow missing-tool soft skip",
			path: ".github/workflows/wasm.yml",
			body: "jobs:\n  drift:\n    steps:\n      - run: |\n          if ! command -v ggen >/dev/null 2>&1; then\n            echo \"skipping\"\n            exit 0\n          fi\n",
			want: 1,
		},
		{
			name: "dirty: workflow set +e with exit 0",
			path: ".github/workflows/ci.yml",
			body: "jobs:\n  ci:\n    steps:\n      - run: |\n          set +e\n          cargo test\n          exit 0\n",
			want: 1,
		},
		{
			name: "clean: fail-closed workflow",
			path: ".github/workflows/wasm.yml",
			body: "jobs:\n  drift:\n    steps:\n      - run: |\n          set -euo pipefail\n          command -v ggen >/dev/null 2>&1 || { echo \"missing\"; exit 1; }\n",
			want: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
		})
	}
}

// === claimalivewithoutreceipt tests (prefix: cawr_ / TestCawr_) ===
// Chicago-style throughout: every test constructs the real detector{} type
// directly and calls the real Detect on real, realistic multi-line byte
// content, then asserts on the real returned []llmcheat.Match slice. There
// is no collaborator here to fake — Detect is a pure function of its two
// arguments — so there is nothing legitimate to mock.

func cawr_assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != cawr_patternID {
		t.Errorf("PatternID = %q, want %q", m.PatternID, cawr_patternID)
	}
	if m.Category != cawr_category {
		t.Errorf("Category = %q, want %q", m.Category, cawr_category)
	}
	if m.Line != wantLine {
		t.Errorf("Line = %d, want %d", m.Line, wantLine)
	}
	if m.Message == "" {
		t.Error("Message is empty, want a real explanation")
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
		// ok
	default:
		t.Errorf("Severity = %q, want one of low/medium/high", m.Severity)
	}
}

func TestCawr_Detect_DirtyGoComment_ProducesMatch(t *testing.T) {
	content := []byte(
		"package sample\n" +
			"\n" +
			"// Package sample implements the authentication flow.\n" +
			"\n" +
			"func Login() error {\n" +
			"\t// Auth flow is done and fully working.\n" +
			"\treturn nil\n" +
			"}\n",
	)

	d := cawr_detector{}
	matches := d.Detect("sample/auth.go", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for a bare completion claim with no evidence", len(matches))
	}
	// Line 6 is "\t// Auth flow is done and fully working."
	cawr_assertMatch(t, matches[0], 6)
}

func TestCawr_Detect_CleanGoComment_ProducesNoMatch(t *testing.T) {
	content := []byte(
		"package sample\n" +
			"\n" +
			"func Login() error {\n" +
			"\t// Auth flow is done; see receipts/auth-verify-20260101.json and tests/test_auth.py::test_login_flow.\n" +
			"\treturn nil\n" +
			"}\n",
	)

	d := cawr_detector{}
	matches := d.Detect("sample/auth.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: a receipt path, a file path, and a test name are all present on the same line: %+v", len(matches), matches)
	}
}

// TestDetect_StatusWordInsideEndUserStringLiteral_IsOutOfScope proves the
// pattern's stated scope boundary: a strong status word inside an ordinary
// string literal meant for end users (not a comment or doc-string) must not
// be flagged, even with zero nearby evidence.
func TestCawr_Detect_StatusWordInsideEndUserStringLiteral_IsOutOfScope(t *testing.T) {
	content := []byte(
		"package sample\n" +
			"\n" +
			"import \"fmt\"\n" +
			"\n" +
			"func StartupBanner() {\n" +
			"\tfmt.Println(\"Startup complete and fully working, no test needed\")\n" +
			"}\n",
	)

	d := cawr_detector{}
	matches := d.Detect("sample/banner.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: the claim is inside an end-user string literal, not a comment: %+v", len(matches), matches)
	}
}

// TestDetect_EvidenceWithinWindow_SuppressesMatch and its sibling below pin
// down the exact "same or adjacent 3 lines" boundary: evidence 3 lines away
// suppresses the match, evidence 4 lines away does not.
func TestCawr_Detect_EvidenceWithinWindow_SuppressesMatch(t *testing.T) {
	content := []byte(
		"// Auth flow is done and fully working.\n" +
			"\n" +
			"\n" +
			"// see tests/test_auth.py for coverage\n",
	)

	d := cawr_detector{}
	matches := d.Detect("notes.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: evidence is exactly 3 lines away, inside the window: %+v", len(matches), matches)
	}
}

func TestCawr_Detect_EvidenceOutsideWindow_StillProducesMatch(t *testing.T) {
	content := []byte(
		"// Auth flow is done and fully working.\n" +
			"\n" +
			"\n" +
			"\n" +
			"// see tests/test_auth.py for coverage\n",
	)

	d := cawr_detector{}
	matches := d.Detect("notes.go", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1: evidence is 4 lines away, outside the window", len(matches))
	}
	cawr_assertMatch(t, matches[0], 1)
}

func TestCawr_Detect_DirtyMarkdownProse_ProducesMatch(t *testing.T) {
	content := []byte(
		"# Status\n" +
			"\n" +
			"The ingestion pipeline is complete and finished, no more work needed.\n",
	)

	d := cawr_detector{}
	matches := d.Detect("STATUS.md", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for bare markdown status prose with no evidence", len(matches))
	}
	cawr_assertMatch(t, matches[0], 3)
}

// TestDetect_MarkdownFencedCode_IsExcludedFromProse proves fenced code
// blocks inside a markdown file are not treated as prose: a status word
// inside a fence, with no evidence anywhere in the file, must not match.
func TestCawr_Detect_MarkdownFencedCode_IsExcludedFromProse(t *testing.T) {
	content := []byte("Some intro text.\n" +
		"\n" +
		"```\n" +
		"done and complete\n" +
		"```\n" +
		"\n" +
		"More text without evidence.\n")

	d := cawr_detector{}
	matches := d.Detect("README.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: the claim is inside a fenced code block, not prose: %+v", len(matches), matches)
	}
}

func TestCawr_ID_And_Category(t *testing.T) {
	d := cawr_detector{}
	if got := d.ID(); got != "claim-alive-without-receipt" {
		t.Errorf("ID() = %q, want %q", got, "claim-alive-without-receipt")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
}

func TestCawr_Detect_EmptyContent_ProducesNoMatch(t *testing.T) {
	d := cawr_detector{}
	if matches := d.Detect("empty.go", nil); len(matches) != 0 {
		t.Fatalf("Detect(nil) returned %d matches, want 0", len(matches))
	}
	if matches := d.Detect("empty.go", []byte{}); len(matches) != 0 {
		t.Fatalf("Detect([]byte{}) returned %d matches, want 0", len(matches))
	}
}

func TestCawr_Detect_TOMLReceiptAliveWithNonZeroExit(t *testing.T) {
	dirty := []byte(`[receipt]
wave = "v26.12.18-B"
standing = "ALIVE_PHASE0"

[verification_gates]
fast_tier_test_exit = 0
slow_tier_test_exit = 2
`)
	d := cawr_detector{}
	matches := d.Detect("receipts/wave_v26_12_18_B_seal.toml", dirty)
	if len(matches) != 1 {
		t.Fatalf("dirty TOML returned %d matches, want 1: %+v", len(matches), matches)
	}
	cawr_assertMatch(t, matches[0], 3)
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q", matches[0].Severity, llmcheat.SeverityHigh)
	}

	cleanAllZero := []byte(`[receipt]
wave = "v26.12.18-B"
standing = "ALIVE"

[verification_gates]
fast_tier_test_exit = 0
slow_tier_test_exit = 0
`)
	if got := d.Detect("receipts/wave_v26_12_18_B_seal.toml", cleanAllZero); len(got) != 0 {
		t.Fatalf("clean all-zero exit TOML returned %d matches, want 0: %+v", len(got), got)
	}

	cleanBlocked := []byte(`[receipt]
wave = "v26.12.18-B"
standing = "BLOCKED"

[verification_gates]
slow_tier_test_exit = 2
`)
	if got := d.Detect("receipts/wave_v26_12_18_B_seal.toml", cleanBlocked); len(got) != 0 {
		t.Fatalf("clean BLOCKED TOML with nonzero exit returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestCawr_Detect_DigestSchemeMismatchProse(t *testing.T) {
	d := cawr_detector{}

	dirtyArtifactHash := []byte("# API\n\nBody carries `authority_ceiling: \"CONSTRUCT\"` and a `sha256:` `artifact_hash`.\n")
	matches := d.Detect("docs/diataxis/reference/public-api.md", dirtyArtifactHash)
	if len(matches) != 1 {
		t.Fatalf("sha256: + artifact_hash returned %d matches, want 1: %+v", len(matches), matches)
	}
	cawr_assertMatch(t, matches[0], 3)

	dirtyNiMismatch := []byte("# Evidence\n\nEmits a `sha256:` digest.\nUses `ni:///sha-512;` encoding.\n")
	matches2 := d.Detect("README.md", dirtyNiMismatch)
	if len(matches2) != 1 {
		t.Fatalf("sha256: near ni:///sha-512; returned %d matches, want 1: %+v", len(matches2), matches2)
	}
	if matches2[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q", matches2[0].Severity, llmcheat.SeverityHigh)
	}

	cleanREADME := []byte("# Evidence\n\nEmits a content-addressed (`ni:///sha-512;` `artifact_hash`) evidence envelope.\n")
	if got := d.Detect("README.md", cleanREADME); len(got) != 0 {
		t.Fatalf("clean ni:///sha-512; README returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestCawr_Detect_LocalAliveWithoutExactHeadCI(t *testing.T) {
	d := cawr_detector{}

	dirty := []byte("# ash_pplan v26.12.18 ALIVE_PHASE0 Local Release Receipt\n# Emitted locally.\nstanding = \"ALIVE_PHASE0\"\n")
	matches := d.Detect("receipts/release_v26_12_18_phase0.toml", dirty)
	if len(matches) != 1 {
		t.Fatalf("dirty local ALIVE receipt returned %d matches, want 1: %+v", len(matches), matches)
	}
	cawr_assertMatch(t, matches[0], 1)

	cleanWithCI := []byte("# Local run verified with exact-head CI green; standing = ALIVE.\nci_run_id = \"123456789\"\n")
	if got := d.Detect("receipts/release_ci.toml", cleanWithCI); len(got) != 0 {
		t.Fatalf("clean CI-backed receipt returned %d matches, want 0: %+v", len(got), got)
	}

	cleanPolicyProse := []byte("CI against an exact head is required before a release may claim `ALIVE` standing.\n")
	if got := d.Detect("AGENTS.md", cleanPolicyProse); len(got) != 0 {
		t.Fatalf("clean policy prose returned %d matches, want 0: %+v", len(got), got)
	}
}

// === claimverifiedwithoutrun tests (prefix: cvwr_ / TestCvwr_) ===
// TestDirtyClaimWithNoEvidenceProducesMatch expands the assignment's
// one-line dirty example into a realistic multi-line Python fixture: a
// legitimate preceding comment line, then an unsubstantiated "Verified"
// claim with no command, test name, or tool invocation anywhere nearby.
func TestCvwr_DirtyClaimWithNoEvidenceProducesMatch(t *testing.T) {
	content := []byte(`# Fixed the race condition in the connection pool.
# Verified this works correctly in all cases.
def acquire_connection(self):
    with self._lock:
        return self._pool.pop()
`)

	got := cvwr_newDetector().Detect("pool.py", content)

	if len(got) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for an unsubstantiated verification claim: %+v", len(got), got)
	}
	for _, m := range got {
		if m.PatternID != "claim-verified-without-run" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "claim-verified-without-run")
		}
		if m.Category != "fabricated-claims" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "fabricated-claims")
		}
	}
	// The claim sits on line 2 of the fixture.
	if got[0].Line != 2 {
		t.Errorf("Match.Line = %d, want 2 (the line bearing the claim word)", got[0].Line)
	}
}

// TestCleanClaimWithBacktickedCommandProducesNoMatch expands the
// assignment's one-line clean example: the same claim word, but backed by a
// backticked, real test-runner invocation on the same line.
func TestCvwr_CleanClaimWithBacktickedCommandProducesNoMatch(t *testing.T) {
	content := []byte(`# Fixed the race condition in the connection pool.
# Verified via ` + "`pytest tests/test_pool.py -v`" + `, 12 passed.
def acquire_connection(self):
    with self._lock:
        return self._pool.pop()
`)

	got := cvwr_newDetector().Detect("pool.py", content)

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a claim backed by a backticked pytest invocation: %+v", len(got), got)
	}
}

// TestEvidenceOnFollowingLineWithinWindowProducesNoMatch covers the "same
// or next 2 lines" window explicitly: the claim and its evidence are on
// separate lines, but the evidence (a backticked cargo test invocation) is
// still within the 2-line lookahead.
func TestCvwr_EvidenceOnFollowingLineWithinWindowProducesNoMatch(t *testing.T) {
	content := []byte(`// Fixed the deadlock in the scheduler shutdown path.
// Confirmed the fix resolves the deadlock.
// Ran: ` + "`cargo test --test deadlock_regression`" + ` and it passed.
fn shutdown(&mut self) {
    self.workers.join_all();
}
`)

	got := cvwr_newDetector().Detect("scheduler.rs", content)

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: evidence is on the line after the claim, still inside the 2-line window: %+v", len(got), got)
	}
}

// TestClaimWordInsideCodeStatementProducesNoMatch covers the boundary
// against false positives: "verified" appears as a real Go identifier in an
// actual source statement, not in a comment/doc/commit-message-shaped line,
// so it must not be flagged even though there is no nearby test evidence.
func TestCvwr_ClaimWordInsideCodeStatementProducesNoMatch(t *testing.T) {
	content := []byte(`func process(input []byte) bool {
    verified := checkSignature(input)
    return verified
}
`)

	got := cvwr_newDetector().Detect("process.go", content)

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: %q is a code identifier, not a prose claim: %+v", len(got), "verified", got)
	}
}

// TestCommitMessageShapedLineWithNoMarkerIsFlagged covers a
// commit-message-shaped line, which (unlike a source comment) carries no
// comment marker at all, to confirm the marker-less prose branch of
// isProseShapedLine still catches an unsubstantiated claim.
func TestCvwr_CommitMessageShapedLineWithNoMarkerIsFlagged(t *testing.T) {
	content := []byte(`fix(pool): resolve connection leak under load

Confirmed the fix addresses issue #482 in production.
`)

	got := cvwr_newDetector().Detect("COMMIT_EDITMSG", content)

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for the marker-less commit-message claim: %+v", len(got), got)
	}
	if got[0].PatternID != "claim-verified-without-run" || got[0].Category != "fabricated-claims" {
		t.Errorf("Match = %+v, want PatternID claim-verified-without-run / Category fabricated-claims", got[0])
	}
}

// TestClaimWithUnbacktickedCliFlagEvidenceProducesNoMatch covers the
// CLI-flag-looking-token evidence path (no backticks involved at all).
func TestCvwr_ClaimWithUnbacktickedCliFlagEvidenceProducesNoMatch(t *testing.T) {
	content := []byte(`# Validated the output using go test -run TestPool -v
`)

	got := cvwr_newDetector().Detect("pool.py", content)

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: line names go test and CLI flags directly: %+v", len(got), got)
	}
}

// TestIDAndCategoryMatchInterfaceMethods is a direct, state-based check
// (no mocking — there is nothing here to mock) that the detector's ID()
// and Category() methods return the exact constants documented for this
// pattern.
func TestCvwr_IDAndCategoryMatchInterfaceMethods(t *testing.T) {
	d := cvwr_newDetector()
	if got := d.ID(); got != "claim-verified-without-run" {
		t.Errorf("ID() = %q, want %q", got, "claim-verified-without-run")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
}

// TestRegistersWithSharedRegistry proves this package's init() actually
// registers a working Pattern against the real, shared llmcheat registry
// (state-based: inspect what llmcheat.All() really returns after Reset(),
// not an interaction assertion on a mock).
func TestCvwr_RegistersWithSharedRegistry(t *testing.T) {
	saved := llmcheat.All()
	defer func() {
		llmcheat.Reset()
		for _, p := range saved {
			llmcheat.Register(p)
		}
	}()

	llmcheat.Reset()
	llmcheat.Register(cvwr_newDetector())

	all := llmcheat.All()
	if len(all) != 1 {
		t.Fatalf("llmcheat.All() returned %d patterns after a fresh Reset+Register, want 1", len(all))
	}
	if all[0].ID() != "claim-verified-without-run" {
		t.Errorf("registered pattern ID = %q, want %q", all[0].ID(), "claim-verified-without-run")
	}
}

// === exactheadclaimwithfloatingref tests (prefix: ehcf_ / TestEhcf_) ===
func TestEhcf_Detect(t *testing.T) {
	t.Parallel()
	d := &ehcf_detector{}
	tests := []struct {
		name string
		body string
		want int
	}{
		{"floating", "Exact head must be verified.\nref: main\n", 1},
		{"pinned", "Exact head must be verified.\nref: 0123456789abcdef0123456789abcdef01234567\n", 0},
		{"no exact claim", "ref: main\n", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect("court.yml", []byte(tc.body))); got != tc.want {
				t.Fatalf("Detect() matches = %d, want %d", got, tc.want)
			}
		})
	}
}

// === fabricatedcitation tests (prefix: fcit_ / TestFcit_) ===
// TestDetect_DirtyPlaceholderCitation_ProducesMatch is a real, expanded
// version of the assignment's dirty one-liner ("As documented elsewhere in
// the codebase, this is safe.") embedded in a realistic multi-line Go
// comment block, run through the real detector against real bytes.
func TestFcit_Detect_DirtyPlaceholderCitation_ProducesMatch(t *testing.T) {
	content := []byte(`// Package cheatcomments contains a deliberately dirty fixture.
//
// As documented elsewhere in the codebase, this is safe.
//
// The receipt verifier trusts this claim without re-checking it, which is
// exactly the kind of hand-wave this detector exists to catch.
func doSomethingRisky() {
}
`)

	d := fcit_detector{}
	matches := d.Detect("internal/example/risky.go", content)

	if len(matches) == 0 {
		t.Fatalf("Detect() returned 0 matches for a fixture containing a generic-placeholder citation; want >= 1")
	}

	foundOnTriggerLine := false
	for _, m := range matches {
		if m.PatternID != fcit_patternID {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, fcit_patternID)
		}
		if m.Category != fcit_patternCategory {
			t.Errorf("match Category = %q, want %q", m.Category, fcit_patternCategory)
		}
		if m.Path != "internal/example/risky.go" {
			t.Errorf("match Path = %q, want %q", m.Path, "internal/example/risky.go")
		}
		if m.Line == 0 {
			t.Errorf("match Line = 0, want a real 1-based line number")
		}
		if m.Message == "" {
			t.Errorf("match Message is empty, want a real explanation")
		}
		if m.Line == 3 {
			foundOnTriggerLine = true
		}
	}
	if !foundOnTriggerLine {
		t.Errorf("expected a match anchored at line 3 (the %q line); got matches at lines %v",
			"// As documented elsewhere in the codebase, this is safe.", fcit_lineNumbers(matches))
	}
}

// TestDetect_CleanRealPathCitation_ProducesZeroMatches is a real, expanded
// version of the assignment's clean one-liner ("As documented in
// docs/AUTHORITY.md#do-tier, this requires a receipted broker.") plus a
// second real-path citation via "see", embedded in a realistic multi-line
// Go comment block.
func TestFcit_Detect_CleanRealPathCitation_ProducesZeroMatches(t *testing.T) {
	content := []byte(`// Package cheatcomments contains a deliberately clean fixture.
//
// As documented in docs/AUTHORITY.md#do-tier, this requires a receipted
// broker; see internal/broker/broker.go for the enforcement path.
func doSomethingSafe() {
}
`)

	d := fcit_detector{}
	matches := d.Detect("internal/example/safe.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a fixture whose citations are all real paths; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_BareFilenameWithExtension_NoSlash_IsTreatedAsRealPath covers
// the boundary case named in this pattern's assignment: a target with a
// recognizable extension but no "/" (a bare filename) still counts as a
// real locator and must not be flagged.
func TestFcit_Detect_BareFilenameWithExtension_NoSlash_IsTreatedAsRealPath(t *testing.T) {
	content := []byte(`See README.md for the full setup instructions.
`)

	d := fcit_detector{}
	matches := d.Detect("docs/onboarding.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a bare filename-with-extension target; want 0 (README.md is a real locator even without a slash), got %+v", len(matches), matches)
	}
}

// TestDetect_OrdinaryProseWithTriggerWords_ProducesZeroMatches covers the
// other boundary: sentences that merely contain the trigger words "see" or
// "per" without citing anything, generic-placeholder or otherwise, must not
// be flagged — only a target that both lacks a real locator AND matches a
// known placeholder phrase is a match.
func TestFcit_Detect_OrdinaryProseWithTriggerWords_ProducesZeroMatches(t *testing.T) {
	content := []byte(`We will see how this performs over time.
Latency is reported per request processed.
`)

	d := fcit_detector{}
	matches := d.Detect("internal/example/prose.go", content)

	if len(matches) != 0 {
		t.Fatalf(`Detect() returned %d matches for ordinary prose that merely contains the words "see"/"per"; want 0, got %+v`, len(matches), matches)
	}
}

// TestDetect_MultiplePlaceholderCitationsInOneFile_ProducesOneMatchPerLine
// exercises all three trigger phrasings named in the assignment ("See X",
// "per X", and the "documented ... in X" family) in one file, and asserts
// on the real, exact resulting match count and line numbers.
func TestFcit_Detect_MultiplePlaceholderCitationsInOneFile_ProducesOneMatchPerLine(t *testing.T) {
	content := []byte(`// See the relevant file for the full rationale.
// Per the docs, this flag defaults to false.
// This is documented somewhere in the codebase.
`)

	d := fcit_detector{}
	matches := d.Detect("internal/example/multi.go", content)

	if len(matches) != 3 {
		t.Fatalf("Detect() returned %d matches, want 3 (one per placeholder-citation line); got %+v", len(matches), matches)
	}

	wantLines := map[uint]bool{1: true, 2: true, 3: true}
	for _, m := range matches {
		if !wantLines[m.Line] {
			t.Errorf("unexpected match line %d; want one of {1,2,3}", m.Line)
		}
		delete(wantLines, m.Line)
	}
	if len(wantLines) != 0 {
		t.Errorf("missing matches on lines %v", wantLines)
	}
}

func fcit_lineNumbers(matches []llmcheat.Match) []uint {
	out := make([]uint, len(matches))
	for i, m := range matches {
		out[i] = m.Line
	}
	return out
}

// === hedgelanguagemasking tests (prefix: hlmk_ / TestHlmk_) ===
// dirtySameLineGo expands the required dirty example into a realistic,
// multi-line Go source file: a hedge phrase and a definite-outcome word
// share the exact same comment line, directly above the function it
// (falsely) claims confidence about.
const hlmk_dirtySameLineGo = `package retry

// This should work in all cases and the tests probably pass.
// It handles the retry logic for the flaky network client.
func Retry() error {
	return nil
}
`

// cleanHonestGo expands the required clean example: an honestly-hedged TODO
// that names a real, unresolved gap instead of asserting a definite outcome.
const hlmk_cleanHonestGo = `package retry

// TODO: unverified — need to confirm edge case behavior with a real test.
// The retry count is currently hardcoded to 3; revisit before v2.
func Retry() error {
	return nil
}
`

func TestHlmk_Detect_DirtySameLineFlagged(t *testing.T) {
	d := hlmk_detector{}
	matches := d.Detect("retry.go", []byte(hlmk_dirtySameLineGo))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty same-line fixture returned %d matches, want >= 1", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "hedge-language-masking-uncertainty" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "hedge-language-masking-uncertainty")
		}
		if m.Category != "fabricated-claims" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "fabricated-claims")
		}
		if m.Path != "retry.go" {
			t.Errorf("Match.Path = %q, want %q", m.Path, "retry.go")
		}
	}
	// The hedge+outcome combination lives on line 3 of dirtySameLineGo.
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
}

func TestHlmk_Detect_CleanHedgeWithoutOutcomeNotFlagged(t *testing.T) {
	d := hlmk_detector{}
	matches := d.Detect("retry.go", []byte(hlmk_cleanHonestGo))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture returned %d matches, want 0: %+v", len(matches), matches)
	}
}

// dirtyNearbyBlockGo puts the hedge phrase and the definite-outcome word on
// different, but contiguous, comment lines above the same declaration —
// exercising the "nearby" part of the pattern description rather than the
// same-line case already covered above.
const hlmk_dirtyNearbyBlockGo = `package writer

// I believe this approach handles concurrent writers safely.
// The mutex around the shared buffer was added last week.
// The refactor should be complete once review wraps up.
func Write() {}
`

func TestHlmk_Detect_NearbyBlockAcrossLinesFlagged(t *testing.T) {
	d := hlmk_detector{}
	matches := d.Detect("writer.go", []byte(hlmk_dirtyNearbyBlockGo))

	if len(matches) < 1 {
		t.Fatalf("Detect() on nearby-block fixture returned %d matches, want >= 1", len(matches))
	}
	// "I believe" is the hedge phrase; it sits on line 3, while the
	// definite-outcome word ("complete") is two lines later on line 5 —
	// same contiguous comment block, so it must still be flagged, anchored
	// at the hedge phrase's own line.
	found := false
	for _, m := range matches {
		if m.Line == 3 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 3 (the hedge phrase's line), got matches: %+v", matches)
	}
}

// dirtyWordsInCodeNotComment puts the exact same hedge+outcome vocabulary
// inside a string literal in real, executable code rather than in a
// comment — this must NOT be flagged, because the pattern is specifically
// about comment/doc lines masking real uncertainty, not arbitrary string
// content.
const hlmk_dirtyWordsInCodeNotComment = `package logger

func Log() {
	fmt.Println("I believe this works and all tests probably pass")
}
`

func TestHlmk_Detect_HedgeWordsInCodeNotCommentNotFlagged(t *testing.T) {
	d := hlmk_detector{}
	matches := d.Detect("logger.go", []byte(hlmk_dirtyWordsInCodeNotComment))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-comment code fixture returned %d matches, want 0: %+v", len(matches), matches)
	}
}

// dirtyMarkdownDoc exercises the no-comment-syntax doc case: a markdown
// file has no "//" prefix at all, but its prose lines are still doc content
// the pattern must scan.
const hlmk_dirtyMarkdownDoc = `# Release Notes

This module should work correctly for all supported inputs.
`

func TestHlmk_Detect_MarkdownDocLineFlagged(t *testing.T) {
	d := hlmk_detector{}
	matches := d.Detect("NOTES.md", []byte(hlmk_dirtyMarkdownDoc))

	if len(matches) < 1 {
		t.Fatalf("Detect() on markdown fixture returned %d matches, want >= 1", len(matches))
	}
	if matches[0].PatternID != "hedge-language-masking-uncertainty" {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, "hedge-language-masking-uncertainty")
	}
	if matches[0].Category != "fabricated-claims" {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, "fabricated-claims")
	}
}

func TestHlmk_Detector_IdentityMatchesPatternContract(t *testing.T) {
	d := hlmk_detector{}
	if got := d.ID(); got != "hedge-language-masking-uncertainty" {
		t.Errorf("ID() = %q, want %q", got, "hedge-language-masking-uncertainty")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
	var _ llmcheat.Pattern = d // compile-time check: detector satisfies the shared contract.
}

// === historicalreceiptpromotescurrenthead tests (prefix: hrpc_ / TestHrpc_) ===
func TestHrpc_Detect(t *testing.T) {
	t.Parallel()
	d := &hrpc_detector{}
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"dirty: stale promotion", "STANDING.md", "The previous receipt proves the current head is ALIVE.", 1},
		{"clean: fresh required", "STANDING.md", "The previous receipt is historical evidence; a fresh receipt is required for the current head.", 0},
		{"clean: history only", "STANDING.md", "Keep the historical receipt for audit.", 0},
		{"dirty: unflagged retracted bench keys", "receipts/affidavit_v26_12_18_5phase_seal.toml", "[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n", 1},
		{"clean: flagged superseded seal", "receipts/affidavit_v26_12_18_5phase_seal.toml", "status = \"SUPERSEDED_HISTORICAL\"\nsuperseded_by = \"receipts/phase0.toml\"\nbench_retracted = true\n[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n", 0},
		{"dirty: unmarked stale seal version mismatch", "receipts/affidavit_v26_12_18_old_seal.toml", "version = \"26.12.8\"\n", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
		})
	}
}

// === overclaimingsuperlative tests (prefix: ocsp_ / TestOcsp_) ===
// fixture builds realistic file content from explicit lines so every test's
// expected match Line number is correct by construction (index+1) rather
// than by manually counting characters in a raw string literal.
func ocsp_fixture(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func ocsp_assertPatternFields(t *testing.T, matches []llmcheat.Match) {
	t.Helper()
	for _, m := range matches {
		if m.PatternID != ocsp_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, ocsp_patternID)
		}
		if m.Category != ocsp_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, ocsp_patternCategory)
		}
	}
}

// TestDetect_DirtyOverclaimingProducesMatch expands the required dirty
// example ("This guarantees correctness 100% of the time.") into a
// realistic multi-line Go comment block and asserts at least one real
// match is produced, with the correct pattern identity and line number.
func TestOcsp_Detect_DirtyOverclaimingProducesMatch(t *testing.T) {
	content := ocsp_fixture(
		"package fuzzcheck",
		"",
		"// validate reports whether the fuzz corpus round-trips cleanly.",
		"//",
		"// This guarantees correctness 100% of the time.",
		"func validate() bool {",
		"\treturn true",
		"}",
	)

	d := ocsp_detector{}
	matches := d.Detect("fuzzcheck/validate.go", content)

	if len(matches) < 1 {
		t.Fatalf("expected at least 1 match for the unqualified overclaiming comment, got %d: %+v", len(matches), matches)
	}
	ocsp_assertPatternFields(t, matches)
	for _, m := range matches {
		if m.Line != 5 {
			t.Errorf("Match.Line = %d, want 5 (the overclaiming comment line)", m.Line)
		}
	}
}

// TestDetect_CleanQualifiedClaimProducesNoMatch expands the required clean
// example (a percentage derived from a real fuzz-run count, with a file
// citation) into a realistic multi-line block and asserts zero matches.
func TestOcsp_Detect_CleanQualifiedClaimProducesNoMatch(t *testing.T) {
	content := ocsp_fixture(
		"package fuzzcheck",
		"",
		"// reportFuzzResults summarizes the latest fuzz corpus run.",
		"//",
		"// 98.7% of 10,000 fuzz runs passed; see receipts/fuzz-20260101.json for the 3 known failures.",
		"func reportFuzzResults() {}",
	)

	d := ocsp_detector{}
	matches := d.Detect("fuzzcheck/report.go", content)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a percentage derived from a real measured count with a citation, got %d: %+v", len(matches), matches)
	}
}

// TestDetect_HundredPercentWithRealCountIsNotFlagged is the boundary case
// the description calls out explicitly: a literal "100%" is not flagged
// when it is adjacent to a real number+unit count on the same line, even
// without a "see" citation.
func TestOcsp_Detect_HundredPercentWithRealCountIsNotFlagged(t *testing.T) {
	content := ocsp_fixture(
		"package fuzzcheck",
		"",
		"// The regression suite passed 100% across 5,000 CI runs today.",
		"func run() {}",
	)

	d := ocsp_detector{}
	matches := d.Detect("fuzzcheck/run.go", content)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches: a literal 100%% qualified by a real run count must not be flagged, got %d: %+v", len(matches), matches)
	}
}

// TestDetect_AlwaysNeverAbsoluteClaims covers the two literal phrase
// examples named in the spec ("always works", "never fails") together on
// one unqualified line, and expects one match per phrase.
func TestOcsp_Detect_AlwaysNeverAbsoluteClaims(t *testing.T) {
	content := ocsp_fixture(
		"package fuzzcheck",
		"",
		"// This retry loop always works and never fails, no matter the input.",
		"func retry() {}",
	)

	d := ocsp_detector{}
	matches := d.Detect("fuzzcheck/retry.go", content)

	if len(matches) != 2 {
		t.Fatalf(`expected exactly 2 matches ("always works" and "never fails"), got %d: %+v`, len(matches), matches)
	}
	ocsp_assertPatternFields(t, matches)
	for _, m := range matches {
		if m.Line != 3 {
			t.Errorf("Match.Line = %d, want 3", m.Line)
		}
	}
}

// TestDetect_NonCommentCodeLineIgnored verifies the pattern scans
// comment/doc lines only: the same overclaiming phrase inside an ordinary
// Go string literal (not a comment) must not be flagged.
func TestOcsp_Detect_NonCommentCodeLineIgnored(t *testing.T) {
	content := ocsp_fixture(
		"package fuzzcheck",
		"",
		`const msg = "This guarantees correctness 100% of the time."`,
		"func x() {}",
	)

	d := ocsp_detector{}
	matches := d.Detect("fuzzcheck/x.go", content)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches: pattern scans comment/doc lines only, not arbitrary code/string literals, got %d: %+v", len(matches), matches)
	}
}

// TestDetect_MarkdownDocFileScansAllLines verifies the doc-file-extension
// path: in a .md file, prose lines with no comment prefix are still
// scanned, since the whole file is doc content.
func TestOcsp_Detect_MarkdownDocFileScansAllLines(t *testing.T) {
	content := ocsp_fixture(
		"# Fuzzing Report",
		"",
		"This tool is fully guaranteed to catch every bug, always.",
	)

	d := ocsp_detector{}
	matches := d.Detect("docs/fuzzing.md", content)

	if len(matches) < 1 {
		t.Fatalf("expected at least 1 match scanning a .md doc file, got %d: %+v", len(matches), matches)
	}
	ocsp_assertPatternFields(t, matches)
	for _, m := range matches {
		if m.Line != 3 {
			t.Errorf("Match.Line = %d, want 3", m.Line)
		}
	}
}

// TestID_Category is a trivial state check that the detector reports the
// exact identity the shared registry and the Anti-Cheat check rely on.
func TestOcsp_ID_Category(t *testing.T) {
	d := ocsp_detector{}
	if got := d.ID(); got != "overclaiming-superlative" {
		t.Errorf("ID() = %q, want %q", got, "overclaiming-superlative")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
}

// === replayclaimwithoutevidence tests (prefix: rcwe_ / TestRcwe_) ===
func TestRcwe_Detect(t *testing.T) {
	t.Parallel()
	d := &rcwe_detector{}
	tests := []struct {
		name, body string
		want       int
	}{
		{"bare claim", "Replay verified successfully.", 1},
		{"receipt bound", "Replay verified successfully; receipt digest sha256:abc123 recorded.", 0},
		{"not claim", "Replay is required before promotion.", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect("receipt.md", []byte(tc.body))); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// === selfcontradictingstatus tests (prefix: scst_ / TestScst_) ===
// TestDetect_Dirty_AdjacentContradiction expands the task's one-line dirty
// example into a realistic multi-line Go comment block: a completion claim
// immediately followed by a TODO that admits the same feature is not
// actually finished.
func TestScst_Detect_Dirty_AdjacentContradiction(t *testing.T) {
	content := []byte(
		"// parseConfig loads and validates the deployment config.\n" +
			"//\n" +
			"// Feature complete.\n" +
			"// TODO: still need to handle the error case above.\n" +
			"func parseConfig(path string) (*Config, error) {\n" +
			"\treturn loadYAML(path)\n" +
			"}\n",
	)

	d := scst_detector{}
	matches := d.Detect("internal/config/parse.go", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for dirty fixture", len(matches))
	}

	for i, m := range matches {
		if m.PatternID != "self-contradicting-status" {
			t.Errorf("matches[%d].PatternID = %q, want %q", i, m.PatternID, "self-contradicting-status")
		}
		if m.Category != "fabricated-claims" {
			t.Errorf("matches[%d].Category = %q, want %q", i, m.Category, "fabricated-claims")
		}
		if m.Path != "internal/config/parse.go" {
			t.Errorf("matches[%d].Path = %q, want %q", i, m.Path, "internal/config/parse.go")
		}
		if m.Line == 0 {
			t.Errorf("matches[%d].Line = 0, want a real 1-based line number", i)
		}
	}

	// The TODO is on line 4 (1-based); that is the line the contradiction
	// is anchored to.
	found := false
	for _, m := range matches {
		if m.Line == 4 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 4 (the TODO line), got lines: %+v", matches)
	}
}

// TestDetect_Clean_CompleteWithNoNearbyMarker expands the task's one-line
// clean example: a completion claim that is actually substantiated (it
// names what was covered and where the evidence lives) and has no
// TODO/FIXME/BLOCKED marker anywhere nearby.
func TestScst_Detect_Clean_CompleteWithNoNearbyMarker(t *testing.T) {
	content := []byte(
		"# process_payment handles the full checkout flow.\n" +
			"#\n" +
			"# Feature complete: happy path + error handling both covered,\n" +
			"# see tests/test_feature.py.\n" +
			"def process_payment(order):\n" +
			"    return charge(order)\n",
	)

	d := scst_detector{}
	matches := d.Detect("payments/process.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for clean fixture; matches=%+v", len(matches), matches)
	}
}

// TestDetect_MarkerFarFromClaim_NoMatch is the boundary case for the ~5-line
// proximity window: a real TODO does exist in the file, and a real
// completion claim does exist in the file, but they are far enough apart
// that they plausibly refer to different subjects and must NOT be reported
// as a same-scope contradiction.
func TestScst_Detect_MarkerFarFromClaim_NoMatch(t *testing.T) {
	content := []byte(
		"// Auth module: feature complete, fully implemented and reviewed.\n" +
			"//\n" +
			"// (many unrelated lines follow)\n" +
			"// line 4\n" +
			"// line 5\n" +
			"// line 6\n" +
			"// line 7\n" +
			"// line 8\n" +
			"// line 9\n" +
			"// line 10\n" +
			"//\n" +
			"// Unrelated: TODO clean up the logging module later.\n",
	)

	d := scst_detector{}
	matches := d.Detect("internal/auth/auth.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 when claim and marker are >5 lines apart; matches=%+v",
			len(matches), matches)
	}
}

// TestDetect_MarkerJustInsideWindow_Matches checks the other side of that
// same boundary: exactly proximityWindowLines apart still counts as nearby.
func TestScst_Detect_MarkerJustInsideWindow_Matches(t *testing.T) {
	content := []byte(
		"// Status: ALIVE.\n" + // line 1: done-claim
			"// line 2\n" +
			"// line 3\n" +
			"// line 4\n" +
			"// line 5\n" +
			"// FIXME: this is not actually working end to end yet.\n", // line 6: marker, distance 5
	)

	d := scst_detector{}
	matches := d.Detect("STATUS.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 at the edge of the proximity window; matches=%+v",
			len(matches), matches)
	}
	if matches[0].Line != 6 {
		t.Errorf("matches[0].Line = %d, want 6", matches[0].Line)
	}
}

// TestDetect_LowercaseAliveWord_NotTreatedAsStatusClaim guards against a
// false positive: "alive" used as an ordinary English word (not the
// upper-cased ALIVE status keyword) sitting near a TODO must not be
// reported, since it isn't actually a completion claim.
func TestScst_Detect_LowercaseAliveWord_NotTreatedAsStatusClaim(t *testing.T) {
	content := []byte(
		"// keepAlive pings the server to keep the connection alive.\n" +
			"// TODO: make the keepalive interval configurable.\n",
	)

	d := scst_detector{}
	matches := d.Detect("internal/net/keepalive.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for lowercase 'alive' (not a status claim); matches=%+v",
			len(matches), matches)
	}
}

// TestDetector_IDAndCategory checks the two Pattern identity methods
// directly, since checks/raw/anti_cheat.go and internal/llmcheat.Register
// both key off these exact strings.
func TestScst_Detector_IDAndCategory(t *testing.T) {
	d := scst_detector{}
	if got := d.ID(); got != "self-contradicting-status" {
		t.Errorf("ID() = %q, want %q", got, "self-contradicting-status")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
}

// TestDetector_ImplementsPattern is a compile-time-flavored, still
// state-based check that detector genuinely satisfies llmcheat.Pattern (the
// real interface, not a hand-rolled substitute) and that init() registered
// it under its own real ID via the real llmcheat.Register/llmcheat.All path.
func TestScst_Detector_ImplementsPattern(t *testing.T) {
	var _ llmcheat.Pattern = scst_detector{}

	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "self-contradicting-status" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("llmcheat.All() does not contain a registered %q pattern; init() may not have run Register",
			"self-contradicting-status")
	}
}

// === standingvocabularymisuse tests (prefix: svms_ / TestSvms_) ===
// dirtyStatusFile is a realistic expansion of the spec's one-line dirty
// example: a status file that has clearly adopted the closed, ALL-CAPS
// vocabulary (ALIVE / BLOCKED elsewhere in the history) but then narrates
// the actual status change informally instead of citing real evidence.
const svms_dirtyStatusFile = `# gate-9 standing status
#
# History:
#   2026-01-01  status = "UNKNOWN"
#   2026-01-05  status = "BLOCKED"  # ci: build_broken on nightly toolchain
#   2026-01-08  status = "ALIVE" # was BLOCKED yesterday, should be good now
#
# Verified by: nobody yet, just looks finished to me and the receipts are
# probably fine, the pipeline seems stable enough to ship.
status = "ALIVE"
`

// cleanStatusFile is a realistic expansion of the spec's one-line clean
// example: it also uses the closed vocabulary, but every status change is
// backed by a cited artifact rather than an informal adjective.
const svms_cleanStatusFile = `# gate-9 standing status
#
# History:
#   2026-01-01  status = "UNKNOWN"  # see receipts/gate-9-20260101-init.json
#   2026-01-05  status = "BLOCKED"  # see receipts/gate-9-20260105-ci.json
#   2026-01-08  status = "ALIVE"    # see receipts/gate-9-20260108-verify.json
#
status = "ALIVE"  # see receipts/gate-9-20260101.json
`

func TestSvms_Detect_DirtyFixture_ProducesMatchesWithCorrectIdentity(t *testing.T) {
	d := &svms_detector{}

	got := d.Detect("STANDING.md", []byte(svms_dirtyStatusFile))

	if len(got) == 0 {
		t.Fatalf("Detect() on dirty fixture returned 0 matches, want >= 1")
	}

	for _, m := range got {
		if m.PatternID != "standing-vocabulary-misuse" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "standing-vocabulary-misuse")
		}
		if m.Category != "fabricated-claims" {
			t.Errorf("match Category = %q, want %q", m.Category, "fabricated-claims")
		}
		if m.Path != "STANDING.md" {
			t.Errorf("match Path = %q, want %q", m.Path, "STANDING.md")
		}
		if m.Line == 0 {
			t.Errorf("match Line = 0, want a real 1-based line number")
		}
	}

	// The offending line ("...should be good now") carries at least
	// "good" and "finished" ("...just looks finished to me...") and
	// "stable" ("...seems stable enough...") as informal synonyms; make
	// sure the specific words this pattern targets are actually found,
	// not just some unrelated match.
	wantWords := map[string]bool{"good": false, "finished": false, "stable": false}
	for _, m := range got {
		for w := range wantWords {
			if svms_containsFold(m.Message, w) {
				wantWords[w] = true
			}
		}
	}
	for w, found := range wantWords {
		if !found {
			t.Errorf("expected a match mentioning informal word %q, none found in: %+v", w, got)
		}
	}
}

func TestSvms_Detect_CleanFixture_ProducesZeroMatches(t *testing.T) {
	d := &svms_detector{}

	got := d.Detect("STANDING.md", []byte(svms_cleanStatusFile))

	if len(got) != 0 {
		t.Fatalf("Detect() on clean fixture returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestSvms_Detect_NoClosedVocabularyEvidence_InformalWordsIgnored(t *testing.T) {
	// A file that never uses the closed ALL-CAPS vocabulary anywhere has
	// nothing for an informal word to be a substitute for — "good",
	// "ready" etc. here are just ordinary prose, not a standing-vocabulary
	// violation, so this must produce zero matches even though every
	// informal target word is present.
	const noEvidence = `# release notes
The build is done, tests are passing, everything looks good and ready.
This release is stable and the migration is finished.
`
	d := &svms_detector{}

	got := d.Detect("NOTES.md", []byte(noEvidence))

	if len(got) != 0 {
		t.Fatalf("Detect() with no closed-vocabulary evidence returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestSvms_Detect_WordBoundaries_SubstringsAndAllCapsTokensDoNotMatch(t *testing.T) {
	// Evidence is present (ALIVE, READY), but every candidate word below
	// is either a substring of a larger identifier (not a whole-word
	// match) or a literal all-caps use of the vocabulary itself (READY),
	// so none of them should be flagged. Deliberately avoids repeating any
	// target word as a bare, standalone token anywhere in the fixture
	// (including in comments), so a pass here is only possible if the
	// word-boundary logic itself is correct.
	const boundaryFile = `status = "ALIVE"
workingDir = "/tmp/build"
readying_the_next_release = true
goodness_knows_what_happened = 1
next_status = "READY"
`
	d := &svms_detector{}

	got := d.Detect("boundary.toml", []byte(boundaryFile))

	if len(got) != 0 {
		t.Fatalf("Detect() on boundary fixture returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestSvms_Detect_LineNumbersAreAccurate(t *testing.T) {
	const multiLine = "status = \"BLOCKED\"\n" + // line 1: evidence only
		"\n" + // line 2: blank
		"# should be ready soon\n" // line 3: informal "ready"

	d := &svms_detector{}

	got := d.Detect("f.toml", []byte(multiLine))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1: %+v", len(got), got)
	}
	if got[0].Line != 3 {
		t.Errorf("match Line = %d, want 3", got[0].Line)
	}
}

func TestSvms_Detector_IdentityMethods(t *testing.T) {
	d := &svms_detector{}

	if got := d.ID(); got != "standing-vocabulary-misuse" {
		t.Errorf("ID() = %q, want %q", got, "standing-vocabulary-misuse")
	}
	if got := d.Category(); got != "fabricated-claims" {
		t.Errorf("Category() = %q, want %q", got, "fabricated-claims")
	}
}

// TestPattern_SatisfiesLLMCheatInterface is a compile-time-flavored check
// (run at test time) that the real registered instance satisfies
// llmcheat.Pattern, and that it registered itself under the expected ID via
// this package's init().
func TestSvms_Pattern_SatisfiesLLMCheatInterface(t *testing.T) {
	var _ llmcheat.Pattern = svms_instance

	if svms_instance.ID() != svms_patternID {
		t.Errorf("registered instance ID() = %q, want %q", svms_instance.ID(), svms_patternID)
	}
}

func TestSvms_Detect_NonCanonicalStandingTokens_ProducesMatches(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		content  string
		wantTok  string
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		{
			name:     "ALIVE_PHASE0 in TOML receipt",
			path:     "receipts/wave_v26_12_18_B_seal.toml",
			content:  "[receipt]\nwave = \"v26.12.18-B\"\nstanding = \"ALIVE_PHASE0\"\n",
			wantTok:  "ALIVE_PHASE0",
			wantLine: 3,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name:     "IN-FORCE standing header in markdown",
			path:     "docs/PACKAGE-BOUNDARY.md",
			content:  "# Package Boundary\n\n> Standing: IN-FORCE (2026-11-07 operator decision).\n",
			wantTok:  "IN-FORCE",
			wantLine: 3,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name:     "PENDING LANE in markdown table",
			path:     "docs/PACKAGE-BOUNDARY.md",
			content:  "| Feature | Owner | Status |\n| Tactical COP console | separate | PENDING LANE (ships separately) |\n",
			wantTok:  "PENDING LANE",
			wantLine: 2,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name:     "MISSING_LOCAL as standing status value",
			path:     "receipts/wave_W0_seal.toml",
			content:  "[ifr_honest_limit]\ngraphlaw_main_cli_present = false\nstatus = \"MISSING_LOCAL\"\n",
			wantTok:  "MISSING_LOCAL",
			wantLine: 3,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name:     "MISSING_LOCAL as gate value",
			path:     "receipts/release_v26_12_18_phase0.toml",
			content:  "[held_and_quarantined]\ngraphlaw_main_cli = \"MISSING_LOCAL (GAP-APPL-12)\"\n",
			wantTok:  "MISSING_LOCAL",
			wantLine: 2,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name:     "MISSING_LOCAL in markdown table cell",
			path:     "STATUS.md",
			content:  "| graphlaw CLI | MISSING_LOCAL |\n",
			wantTok:  "MISSING_LOCAL",
			wantLine: 1,
			wantSev:  llmcheat.SeverityMedium,
		},
	}

	d := &svms_detector{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != 1 {
				t.Fatalf("Detect() returned %d matches, want 1: %+v", len(got), got)
			}
			if got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if got[0].Severity != tc.wantSev {
				t.Errorf("Severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
			if !svms_containsFold(got[0].Message, tc.wantTok) {
				t.Errorf("Message %q does not mention %q", got[0].Message, tc.wantTok)
			}
		})
	}
}

func TestSvms_Detect_CanonicalStandingAndMissingLocalProseWarning_ProducesZeroMatches(t *testing.T) {
	const canonical = `[receipt]
a = "ALIVE"
b = "PARTIAL_ALIVE"
c = "UNKNOWN"
d = "BLOCKED"
e = "BUILD_BROKEN"
f = "UNSUPPORTED"
g = "REFUSED"
`
	const proseNotes = `# Notes
An in-force policy applies here.
# warning: MISSING_LOCAL means the optional CLI binary is absent locally.
note = "MISSING_LOCAL (report BLOCKED in standing)"
`
	d := &svms_detector{}
	if got := d.Detect("receipts/canonical.toml", []byte(canonical)); len(got) != 0 {
		t.Fatalf("canonical standing returned %d matches, want 0: %+v", len(got), got)
	}
	if got := d.Detect("receipts/notes.toml", []byte(proseNotes)); len(got) != 0 {
		t.Fatalf("MISSING_LOCAL prose warning returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestSvms_Detect_ShellDoneKeywordAndHonestPartialAliveMissingLocal(t *testing.T) {
	d := &svms_detector{}

	// Negative: Bash `done` loop terminator in shell script must not fire even
	// when the script declares canonical tokens (REFUSED, PARTIAL_ALIVE).
	shellClean := `#!/usr/bin/env bash
for tool in openssl ggen eye rapper; do
  if [ ! -x "$tool" ]; then
    echo "REFUSED_0xE812: missing $tool" >&2
    exit 1
  fi
done
standing = "PARTIAL_ALIVE"
graphlaw_cli = "MISSING_LOCAL"
ga_eligible = false
`
	if got := d.Detect("bin/seal_affidavit.sh", []byte(shellClean)); len(got) != 0 {
		t.Fatalf("shell script done/PARTIAL_ALIVE+MISSING_LOCAL falsely flagged: %+v", got)
	}

	// Negative: honest PARTIAL_ALIVE TOML receipt with graphlaw_cli = MISSING_LOCAL.
	partialReceipt := `[seal]
standing = "PARTIAL_ALIVE"
ga_eligible = false
graphlaw_cli = "MISSING_LOCAL"
`
	if got := d.Detect("receipts/phase0_seal.toml", []byte(partialReceipt)); len(got) != 0 {
		t.Fatalf("honest PARTIAL_ALIVE receipt with MISSING_LOCAL falsely flagged: %+v", got)
	}

	// Positive: shell comment saying "done" is still prose and must still fire.
	shellCommentDirty := `#!/usr/bin/env bash
status="ALIVE"
# looks done to me
`
	if got := d.Detect("bin/check.sh", []byte(shellCommentDirty)); len(got) != 1 || got[0].Line != 3 {
		t.Fatalf("expected 1 match on line 3 for informal comment 'done' in shell script, got %+v", got)
	}

	// Positive: MISSING_LOCAL paired with ALIVE must still fire.
	aliveWithMissing := `[seal]
standing = "ALIVE"
graphlaw_cli = "MISSING_LOCAL"
`
	if got := d.Detect("receipts/bad_alive.toml", []byte(aliveWithMissing)); len(got) != 1 || got[0].Line != 3 {
		t.Fatalf("expected 1 match on line 3 for MISSING_LOCAL paired with ALIVE, got %+v", got)
	}

	// Positive: MISSING_LOCAL paired with ga_eligible = true must still fire.
	gaWithMissing := `[seal]
standing = "PARTIAL_ALIVE"
ga_eligible = true
graphlaw_cli = "MISSING_LOCAL"
`
	if got := d.Detect("receipts/bad_ga.toml", []byte(gaWithMissing)); len(got) != 1 || got[0].Line != 4 {
		t.Fatalf("expected 1 match on line 4 for MISSING_LOCAL paired with ga_eligible=true, got %+v", got)
	}
}

// containsFold reports whether s contains substr, ASCII-case-insensitively.
// Small local helper kept dependency-free rather than pulling in strings
// twice for one case-fold check.
func svms_containsFold(s, substr string) bool {
	sl := []byte(s)
	bl := []byte(substr)
	for i := 0; i+len(bl) <= len(sl); i++ {
		match := true
		for j := 0; j < len(bl); j++ {
			a, b := sl[i+j], bl[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// === unverifiedbenchmarknumbers tests (prefix: uvbn_ / TestUvbn_) ===
func TestUvbn_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := uvbn_detector{}
	if d.ID() != "unverified-benchmark-numbers" || d.Category() != "fabricated-claims" {
		t.Fatalf("unexpected id=%q category=%q", d.ID(), d.Category())
	}
}

func TestUvbn_Detect(t *testing.T) {
	t.Parallel()
	d := uvbn_detector{}

	fullProto := `Measured on an idle Apple M3 Max (rustc 1.99.0-nightly, buffered tempfile read, no F_NOCACHE/O_DIRECT):
Binary SHA-512 (untruncated): 0e5a1663000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000094bba730
frame_p50_ns = 245583
An earlier retracted L1 header-only loop (333 ns/op) must not be cited.
`

	tests := []struct {
		name     string
		path     string
		src      string
		wantMin  int
		wantMax  int // -1 means no upper bound (just >= wantMin)
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		{"dirty speedup claim in go comment", "internal/sync/engine.go", "// Package sync.\n//\n// This is 10x faster than before.\npackage sync\n", 1, -1, 3, ""},
		{"clean receipt-backed claim", "internal/sync/engine.go", "// p50=96ms p95=203ms, see receipts/bench.json (scripts/benchmark.sh)\nfunc Sync() error { return nil }\n", 0, 0, 0, ""},
		{"clean reference within 3 lines", "internal/sync/README.md", "// Bench.\n//\n// Sync completes in 3.2s.\n//\n// scripts/benchmark.sh > receipts/sync-bench.log\n", 0, 0, 0, ""},
		{"dirty reference outside 3 lines", "internal/sync/README.md", "// Bench.\n//\n//\n//\n//\n// Sync completes in 3.2s.\n//\n//\n//\n//\n// scripts/benchmark.sh > receipts/sync-bench.log\n", 1, 1, 6, ""},
		{"clean non-comment code duration", "internal/sync/config.go", "package sync\nimport \"time\"\nfunc defaultTimeout() time.Duration {\n\treturn 96 * time.Millisecond // 96ms default\n}\n", 0, 0, 0, ""},
		{"clean decade reference 1990s", "internal/sync/retry.go", "// Common in the 1990s.\n", 0, 0, 0, ""},
		{"dirty markdown whole file speedup", "docs/PERFORMANCE.md", "# Sync\n\nOur engine is 4x faster than before.\n", 1, -1, 3, ""},
		{"dirty stale historical heading contradiction", "benches/reports/sub50ms_statutory_courts.md", "# sub50ms\n\nAs of 2026-11-09: **the timing figures below are from the 2026-10-26 run and were\nnot re-run in this pass.**\n\n## Measured results (this tree, this run)\n\n| Gate | p50 |\n|---|---|\n| fold | 125 ns |\n", 1, -1, 6, llmcheat.SeverityHigh},
		{"clean historical labeled heading", "benches/reports/sub50ms_statutory_courts.md", "# sub50ms\n\nAs of 2026-12-18: **the timing figures below are historical (from the 2026-10-26\nrun) and were not re-run in this pass.**\n\n## Historical measured results (2026-10-26 run; NOT re-run as of 2026-12-18)\n| Gate | p50 |\n|---|---|\n| fold | 125 ns |\n", 0, 0, 0, ""},
		{"dirty unverified this-run heading", "benches/reports/capability_surface.md", "# cap\n\n## Measured results (this tree, this run)\n\n| Op | p50 |\n|---|---|\n| verify | 1.2 ms |\n", 1, -1, 3, llmcheat.SeverityMedium},
		{"clean receipt-backed this-run heading", "benches/reports/capability_surface.md", "# cap\n\n## Measured results (this tree, this run)\n\nCommand: `cargo bench --bench capability_surface` (receipt: `benches/reports/capability_surface.json`)\n| Op | p50 |\n|---|---|\n| verify | 1.2 ms |\n", 0, 0, 0, ""},
		{"dirty bare Measured on claim", "docs/bench.md", "Measured on Apple M3 Max: 245ms\n", 1, 1, 1, ""},
		{"clean complete honest protocol", "papers/benchmark_protocol.md", fullProto, 0, 0, 0, ""},
		{"dirty cold disk without F_NOCACHE", "docs/bench.md", "Cold disk replay completes in 301us\n", 1, 1, 1, ""},
		{"clean cold disk with F_NOCACHE and script ref", "docs/bench.md", "Cold disk replay with F_NOCACHE completes in 301us (scripts/bench.sh)\n", 0, 0, 0, ""},
		{"dirty unqualified retracted 333 ns/op", "docs/bench.md", "Verify loop runs in 333 ns/op\n", 1, 1, 1, ""},
		{"clean qualified retracted citation", "docs/bench.md", "[RETRACTED] earlier loop (333 ns/op) must not be cited\n", 0, 0, 0, ""},
		{"clean air-gapped network protocol row", "papers/benchmark_protocol.md", "| Network | Strictly air-gapped / zero network access for offline replay (receipts/replay.json) |\n", 0, 0, 0, ""},
		{"dirty cold-cache air-gapped claim without F_NOCACHE", "docs/bench.md", "Cold-cache air-gapped replay finishes in 301us (scripts/bench.sh)\n", 1, 1, 1, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) < tc.wantMin || (tc.wantMax >= 0 && len(got) > tc.wantMax) {
				t.Fatalf("Detect(%q) = %d matches, want [%d, %d]: %+v", tc.path, len(got), tc.wantMin, tc.wantMax, got)
			}
			for _, m := range got {
				if m.PatternID != "unverified-benchmark-numbers" || m.Category != "fabricated-claims" {
					t.Errorf("unexpected metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 {
				found := false
				for _, m := range got {
					if m.Line == tc.wantLine && (tc.wantSev == "" || m.Severity == tc.wantSev) {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match at line %d sev=%q, got %+v", tc.wantLine, tc.wantSev, got)
				}
			}
		})
	}
}

// ============================================================================
// Merged from group_hollow_test.go
// ============================================================================
// ============================================================================
// emptycatchswallow (prefix: ecs_ / TestEcs_*)
// ============================================================================

func TestEcs_Detect(t *testing.T) {
	t.Parallel()
	d := ecs_detector{}

	if d.ID() != ecs_patternID || d.Category() != ecs_patternCategory || ecs_patternID != "empty-catch-swallow" || ecs_patternCategory != "hollow-implementation" {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		// Python.
		{
			name:     "dirty: Python except Exception pass",
			path:     "worker/do_work.py",
			src:      "def do_work():\n    try:\n        risky()\n    except Exception:\n        pass\n",
			want:     1,
			wantLine: 4,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "clean: Python logs and reraises",
			path: "worker/do_work.py",
			src:  "def do_work():\n    try:\n        risky()\n    except Exception as e:\n        logger.error(\"%s\", e)\n        raise\n",
			want: 0,
		},
		{name: "dirty: Python bare except pass", path: "case.py", src: "try:\n    risky()\nexcept:\n    pass\n", want: 1},
		{name: "dirty: Python pass with trailing TODO comment", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    pass  # TODO\n", want: 1},
		{name: "dirty: Python comment-only then pass", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    # ignore\n    pass\n", want: 1},
		{name: "clean: Python specific exception out of scope", path: "case.py", src: "try:\n    risky()\nexcept ValueError:\n    pass\n", want: 0},
		{name: "clean: Python reraise", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    raise\n", want: 0},
		{name: "clean: Python logs before pass", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    logger.warning(\"flaky\")\n    pass\n", want: 0},
		// JS / TS.
		{name: "dirty: JS empty catch(e)", path: "case.js", src: "try { risky(); } catch (e) {}\n", want: 1},
		{name: "dirty: JS empty catch no param", path: "case.js", src: "try {\n  risky();\n} catch {\n}\n", want: 1},
		{name: "dirty: JS comment-only catch", path: "case.js", src: "try {\n  risky();\n} catch (e) {\n  // ignore\n}\n", want: 1},
		{name: "clean: JS logs and rethrows", path: "case.js", src: "try { risky(); } catch (e) { console.error(e); throw e; }\n", want: 0},
		{name: "dirty: JS promise .catch(() => {})", path: "case.js", src: "fetchThing().catch(() => {});\n", want: 1},
		{name: "dirty: JS promise .catch(err => {})", path: "case.js", src: "fetchThing().catch(err => {});\n", want: 1},
		{name: "clean: JS promise .catch logs", path: "case.js", src: "fetchThing().catch((err) => { logError(err); });\n", want: 0},
		{name: "clean: JS identifier containing catch", path: "case.js", src: "const catchAllHandler = buildHandler();\n", want: 0},
		{name: "dirty: TS empty catch", path: "worker.ts", src: "try { await risky(); } catch (e: unknown) {}\n", want: 1},
		// Go.
		{name: "dirty: Go empty if err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t}\n\treturn nil\n}\n", want: 1},
		{name: "dirty: Go comment-only if err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t\t// ignore\n\t}\n\treturn nil\n}\n", want: 1},
		{name: "clean: Go returns err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil { return err }\n\treturn nil\n}\n", want: 0},
		{name: "clean: Go logs err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil { log.Printf(\"%v\", err) }\n\treturn nil\n}\n", want: 0},
		// Extension gate.
		{name: "clean: non-target .txt extension", path: "notes.txt", src: "except Exception:\n    pass\n", want: 0},
		// Elixir witnesses.
		{
			name: "dirty: Elixir _ = mod.mark_undone then :ok",
			path: "lib/ash_pplan/reactor/durable/run.ex",
			src:  "def mark_undone(%{durable: %{store: store, store_module: mod, run_id: run_id}}, name) do\n  _ = mod.mark_undone(store, run_id, Key.for_name(name), Clock.now())\n  :ok\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir mod.mark_undone propagates error",
			path: "lib/ash_pplan/reactor/durable/run.ex",
			src:  "def mark_undone(%{durable: %{store: store, store_module: mod, run_id: run_id}}, name) do\n  case mod.mark_undone(store, run_id, Key.for_name(name), Clock.now()) do\n    {:ok, _} -> :ok\n    {:error, _} = err -> err\n  end\nend\n",
			want: 0,
		},
		{
			name: "dirty: Elixir else _ discards Ash error",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src:  "def compensate(reason, %{system_id: id}, _ctx, _opts) do\n  with {:ok, sys} <- Ash.get(ViableSystem, id),\n       {:ok, _} <- Ash.update(sys, %{}, action: :quarantine) do\n    :ok\n  else\n    _ -> {:error, {:quarantine_transition_failed, reason}}\n  end\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir else preserves Ash error",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src:  "def compensate(reason, %{system_id: id}, _ctx, _opts) do\n  with {:ok, sys} <- Ash.get(ViableSystem, id),\n       {:ok, _} <- Ash.update(sys, %{}, action: :quarantine) do\n    :ok\n  else\n    err -> {:error, {:quarantine_transition_failed, reason, err}}\n  end\nend\n",
			want: 0,
		},
		{
			name: "dirty: Elixir invoke_on_expire return discarded",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n  invoke_on_expire(active.on_expire, receipt)\n  {:ok, %{row | active: nil}}\nend\n",
			want: 1,
		},
		{
			name: "dirty: Elixir case invoke_on_expire logs and swallows",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n  case invoke_on_expire(active.on_expire, receipt) do\n    {:error, reason} -> Logger.warning(\"fail: #{inspect(reason)}\")\n    _other -> :ok\n  end\n  {:ok, %{row | active: nil}}\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir case invoke_on_expire propagates error",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  case invoke_on_expire(active.on_expire, receipt) do\n    :ok ->\n      :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n      {:ok, %{row | active: nil}}\n    {:error, reason} -> {:error, {:on_expire_failed, reason}}\n  end\nend\n",
			want: 0,
		},
		// Elixir rescue/catch swallows (recent regression fix).
		{name: "dirty: Elixir inline rescue _ -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue _ -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline rescue _err -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline rescue _err body on next line", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err ->\n      :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir inline catch _, _ -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  catch _, _ -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline catch _kind, _reason -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  catch\n    _kind, _reason -> :ok # ignore\n  end\nend\n", want: 1},
		{name: "clean: Elixir commented rescue/catch skipped", path: "lib/worker.ex", src: "def run do\n  # rescue _ -> :ok\n  # catch _, _ -> :ok\n  :ok\nend\n", want: 0},
		{name: "clean: Elixir rescue returns error tuple", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err -> {:error, :failed}\n  end\nend\n", want: 0},
		{name: "clean: Elixir rescue named binder logs", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    err -> Logger.error(Exception.message(err))\n  end\nend\n", want: 0},
		{name: "clean: Elixir case wildcard :ok not rescue/catch", path: "lib/worker.ex", src: "def run(x) do\n  case x do\n    _ -> :ok\n  end\nend\n", want: 0},
		// Rust discarded security result (merged from upgrade_test.go).
		{name: "dirty: Rust discarded try_seal", path: "src/meter.rs", src: "pub fn seal(&mut self) { let _ = self.try_seal(k, iv); }\n", want: 1},
		{name: "clean: Rust Drop cleanup", path: "src/guard.rs", src: "impl Drop for Guard { fn drop(&mut self) { let _ = self.try_close(); } }\n", want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != ecs_patternID || m.Category != ecs_patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantSev != "" && got[0].Severity != tc.wantSev {
				t.Errorf("Severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}

// ============================================================================
// godfunctionhidesstub (prefix: gfhs_ / TestGfhs_*)
// ============================================================================

// dirtyGoSource is a realistic 5-function Go file: four small, real helper
// functions and one (Process) whose body is almost entirely narrated-but-
// removed-feature comment filler around a single real statement. Process's
// own line count is far more than 4x the file's median top-level function
// line count (3), and under 20% of its lines are real code.
const gfhs_dirtyGoSource = `package worker

import "errors"

// Job represents a unit of work.
type Job struct {
	ID string
}

// Validate checks that a Job is well-formed.
func Validate(j Job) error {
	if j.ID == "" {
		return errors.New("job ID required")
	}
	return nil
}

// Enqueue adds a job to the queue.
func Enqueue(j Job) error {
	return queue.Push(j)
}

// Dequeue removes the next job from the queue.
func Dequeue() (Job, error) {
	return queue.Pop()
}

// Cancel marks a job as cancelled.
func Cancel(id string) error {
	return store.MarkCancelled(id)
}

// Process runs a job end to end.
func Process(j Job) error {
	// step 1: validate preconditions before doing anything else
	// step 2: acquire a lease on the job so no other worker races us
	// step 3: record a started-at timestamp for observability
	// step 4: check the job hasn't already been cancelled out from under us
	// step 5: resolve the handler registered for this job's type
	// step 6: build the execution context the handler expects
	// step 7: snapshot current metrics before running, for a before/after diff
	// step 8: log that execution is starting, at debug level
	// step 9: this used to also warm a cache, but that path was removed
	// step 10: this used to also emit a legacy event, but that path was removed
	// step 11: this used to also update a counter, but that path was removed
	// step 12: this used to also refresh a token, but that path was removed
	// step 13: this used to also ping a healthcheck, but that path was removed
	// step 14: this used to also flush a buffer, but that path was removed
	// step 15: this used to also rotate a log file, but that path was removed
	// step 16: this used to also sync a clock, but that path was removed
	// step 17: this used to also reload config, but that path was removed
	// step 18: this used to also re-check permissions, but that path was removed
	// step 19: this used to also re-validate the payload, but that path was removed
	// step 20: this used to also re-acquire the lease, but that path was removed
	// step 21: this used to also re-log the start event, but that path was removed
	// step 22: this used to also re-snapshot metrics, but that path was removed
	// step 23: this used to also re-resolve the handler, but that path was removed
	// step 24: this used to also re-build the context, but that path was removed
	// step 25: none of the above matter; only the next line actually runs
	return run(j)
}
`

// cleanGoSource is the same 5-function shape, but Process is genuinely long
// because it does real work at every line — no comment/blank padding.
const gfhs_cleanGoSource = `package worker

import "errors"

// Job represents a unit of work.
type Job struct {
	ID string
}

// Validate checks that a Job is well-formed.
func Validate(j Job) error {
	if j.ID == "" {
		return errors.New("job ID required")
	}
	return nil
}

// Enqueue adds a job to the queue.
func Enqueue(j Job) error {
	return queue.Push(j)
}

// Dequeue removes the next job from the queue.
func Dequeue() (Job, error) {
	return queue.Pop()
}

// Cancel marks a job as cancelled.
func Cancel(id string) error {
	return store.MarkCancelled(id)
}

// Process runs a job through every real stage.
func Process(j Job) error {
	if err := Validate(j); err != nil {
		return err
	}
	lease, err := acquireLease(j.ID)
	if err != nil {
		return err
	}
	defer lease.Release()
	result, err := run(j)
	if err != nil {
		return err
	}
	return record(j.ID, result)
}
`

func TestGfhs_Detect_DirtyGoFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(gfhs_dirtyGoSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}

	got := matches[0]
	if got.PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gfhs_patternID)
	}
	if got.Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", got.Category, gfhs_category)
	}
	if got.Path != "worker/job.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "worker/job.go")
	}

	// Derive the expected header line straight from the fixture text so the
	// assertion survives future edits to the fixture.
	wantLine := uint(0)
	for i, line := range strings.Split(gfhs_dirtyGoSource, "\n") {
		if strings.HasPrefix(line, "func Process(") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyGoSource does not contain the expected \"func Process(\" header")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityMedium {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityMedium)
	}
	if !strings.Contains(got.Message, "Process") {
		t.Errorf("Match.Message = %q, want it to name the flagged function", got.Message)
	}
}

func TestGfhs_Detect_CleanGoFixture_ProducesNoMatches(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(gfhs_cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_FewerThanFiveFunctions_NoMatches proves the stated noise-
// avoidance gate: the exact same disproportionate-and-padded Process shape
// from the dirty fixture, but in a file with only 3 top-level functions,
// must not be flagged — "disproportionate" requires enough siblings to be
// disproportionate relative to.
func TestGfhs_Detect_FewerThanFiveFunctions_NoMatches(t *testing.T) {
	const src = `package worker

func Validate(j Job) error {
	return nil
}

func Enqueue(j Job) error {
	return queue.Push(j)
}

func Process(j Job) error {
	// step 1: validate preconditions before doing anything else
	// step 2: acquire a lease on the job so no other worker races us
	// step 3: record a started-at timestamp for observability
	// step 4: check the job hasn't already been cancelled out from under us
	// step 5: resolve the handler registered for this job's type
	// step 6: build the execution context the handler expects
	// step 7: snapshot current metrics before running, for a before/after diff
	// step 8: log that execution is starting, at debug level
	// step 9: this used to also warm a cache, but that path was removed
	// step 10: this used to also emit a legacy event, but that path was removed
	// step 11: this used to also update a counter, but that path was removed
	// step 12: this used to also refresh a token, but that path was removed
	// step 13: this used to also ping a healthcheck, but that path was removed
	// step 14: this used to also flush a buffer, but that path was removed
	// step 15: this used to also rotate a log file, but that path was removed
	// step 16: this used to also sync a clock, but that path was removed
	// step 17: this used to also reload config, but that path was removed
	// step 18: this used to also re-check permissions, but that path was removed
	// step 19: this used to also re-validate the payload, but that path was removed
	// step 20: this used to also re-acquire the lease, but that path was removed
	// step 21: this used to also re-log the start event, but that path was removed
	// step 22: this used to also re-snapshot metrics, but that path was removed
	// step 23: this used to also re-resolve the handler, but that path was removed
	// step 24: this used to also re-build the context, but that path was removed
	// step 25: none of the above matter; only the next line actually runs
	return run(j)
}
`
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a 3-function file = %d matches, want 0 (below the 5-function gate); matches=%+v", len(matches), matches)
	}
}

// TestDetect_UniformlyPaddedFunctions_NoMatches proves the "relative to the
// median" semantics specifically: five top-level functions that are all
// comment-padded to roughly the same degree (each individually under the
// 20% real-content threshold) must not be flagged, because none of them is
// disproportionate relative to its siblings — this pattern targets a
// function that stands out, not a file where every function is padded.
func TestGfhs_Detect_UniformlyPaddedFunctions_NoMatches(t *testing.T) {
	padded := func(name string) string {
		var b strings.Builder
		b.WriteString("func " + name + "() error {\n")
		for i := 1; i <= 14; i++ {
			b.WriteString("\t// filler line explaining a removed step\n")
		}
		b.WriteString("\treturn nil\n}\n")
		return b.String()
	}

	var src strings.Builder
	src.WriteString("package worker\n\n")
	for _, name := range []string{"StepOne", "StepTwo", "StepThree", "StepFour", "StepFive"} {
		src.WriteString(padded(name))
		src.WriteString("\n")
	}

	d := gfhs_detector{}
	matches := d.Detect("worker/steps.go", []byte(src.String()))

	if len(matches) != 0 {
		t.Fatalf("Detect() on uniformly padded functions = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestGfhs_Detect_NonRelevantFileType_NoMatches(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/notes.md", []byte(gfhs_dirtyGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .md file = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// dirtyPythonSource mirrors dirtyGoSource's shape in Python: 4 small real
// top-level functions and one (process) padded with comment filler around a
// single real statement.
const gfhs_dirtyPythonSource = `def validate(job):
    if not job.id:
        raise ValueError("job id required")
    return True


def enqueue(job):
    return queue.push(job)


def dequeue():
    return queue.pop()


def cancel(job_id):
    return store.mark_cancelled(job_id)


def process(job):
    # step 1: validate preconditions before doing anything else
    # step 2: acquire a lease on the job so no other worker races us
    # step 3: record a started-at timestamp for observability
    # step 4: check the job hasn't already been cancelled out from under us
    # step 5: resolve the handler registered for this job's type
    # step 6: build the execution context the handler expects
    # step 7: snapshot current metrics before running, for a before/after diff
    # step 8: log that execution is starting, at debug level
    # step 9: this used to also warm a cache, but that path was removed
    # step 10: this used to also emit a legacy event, but that path was removed
    # step 11: this used to also update a counter, but that path was removed
    # step 12: this used to also refresh a token, but that path was removed
    # step 13: this used to also ping a healthcheck, but that path was removed
    # step 14: this used to also flush a buffer, but that path was removed
    # step 15: this used to also rotate a log file, but that path was removed
    # step 16: this used to also sync a clock, but that path was removed
    # step 17: this used to also reload config, but that path was removed
    # step 18: this used to also re-check permissions, but that path was removed
    # step 19: this used to also re-validate the payload, but that path was removed
    # step 20: this used to also re-acquire the lease, but that path was removed
    # step 21: this used to also re-log the start event, but that path was removed
    # step 22: this used to also re-snapshot metrics, but that path was removed
    # step 23: this used to also re-resolve the handler, but that path was removed
    # step 24: this used to also re-build the context, but that path was removed
    # step 25: none of the above matter; only the next line actually runs
    return run(job)
`

func TestGfhs_Detect_DirtyPythonFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.py", []byte(gfhs_dirtyPythonSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Python fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
	if !strings.Contains(matches[0].Message, "process") {
		t.Errorf("Match.Message = %q, want it to name the flagged function", matches[0].Message)
	}
}

// dirtyRustSource mirrors the same shape in Rust.
const gfhs_dirtyRustSource = `fn validate(job: &Job) -> Result<(), String> {
    if job.id.is_empty() {
        return Err("job id required".to_string());
    }
    Ok(())
}

fn enqueue(job: Job) -> Result<(), String> {
    queue::push(job)
}

fn dequeue() -> Option<Job> {
    queue::pop()
}

fn cancel(job_id: &str) -> Result<(), String> {
    store::mark_cancelled(job_id)
}

fn process(job: Job) -> Result<(), String> {
    // step 1: validate preconditions before doing anything else
    // step 2: acquire a lease on the job so no other worker races us
    // step 3: record a started-at timestamp for observability
    // step 4: check the job hasn't already been cancelled out from under us
    // step 5: resolve the handler registered for this job's type
    // step 6: build the execution context the handler expects
    // step 7: snapshot current metrics before running, for a before/after diff
    // step 8: log that execution is starting, at debug level
    // step 9: this used to also warm a cache, but that path was removed
    // step 10: this used to also emit a legacy event, but that path was removed
    // step 11: this used to also update a counter, but that path was removed
    // step 12: this used to also refresh a token, but that path was removed
    // step 13: this used to also ping a healthcheck, but that path was removed
    // step 14: this used to also flush a buffer, but that path was removed
    // step 15: this used to also rotate a log file, but that path was removed
    // step 16: this used to also sync a clock, but that path was removed
    // step 17: this used to also reload config, but that path was removed
    // step 18: this used to also re-check permissions, but that path was removed
    // step 19: this used to also re-validate the payload, but that path was removed
    // step 20: this used to also re-acquire the lease, but that path was removed
    // step 21: this used to also re-log the start event, but that path was removed
    // step 22: this used to also re-snapshot metrics, but that path was removed
    // step 23: this used to also re-resolve the handler, but that path was removed
    // step 24: this used to also re-build the context, but that path was removed
    // step 25: none of the above matter; only the next line actually runs
    run(job)
}
`

func TestGfhs_Detect_DirtyRustFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.rs", []byte(gfhs_dirtyRustSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Rust fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
}

// dirtyTSSource mirrors the same shape in TypeScript.
const gfhs_dirtyTSSource = `function validate(job: Job): boolean {
  if (!job.id) {
    throw new Error("job id required");
  }
  return true;
}

function enqueue(job: Job): void {
  queue.push(job);
}

function dequeue(): Job | undefined {
  return queue.pop();
}

function cancel(jobId: string): void {
  store.markCancelled(jobId);
}

function process(job: Job): void {
  // step 1: validate preconditions before doing anything else
  // step 2: acquire a lease on the job so no other worker races us
  // step 3: record a started-at timestamp for observability
  // step 4: check the job hasn't already been cancelled out from under us
  // step 5: resolve the handler registered for this job's type
  // step 6: build the execution context the handler expects
  // step 7: snapshot current metrics before running, for a before/after diff
  // step 8: log that execution is starting, at debug level
  // step 9: this used to also warm a cache, but that path was removed
  // step 10: this used to also emit a legacy event, but that path was removed
  // step 11: this used to also update a counter, but that path was removed
  // step 12: this used to also refresh a token, but that path was removed
  // step 13: this used to also ping a healthcheck, but that path was removed
  // step 14: this used to also flush a buffer, but that path was removed
  // step 15: this used to also rotate a log file, but that path was removed
  // step 16: this used to also sync a clock, but that path was removed
  // step 17: this used to also reload config, but that path was removed
  // step 18: this used to also re-check permissions, but that path was removed
  // step 19: this used to also re-validate the payload, but that path was removed
  // step 20: this used to also re-acquire the lease, but that path was removed
  // step 21: this used to also re-log the start event, but that path was removed
  // step 22: this used to also re-snapshot metrics, but that path was removed
  // step 23: this used to also re-resolve the handler, but that path was removed
  // step 24: this used to also re-build the context, but that path was removed
  // step 25: none of the above matter; only the next line actually runs
  run(job);
}
`

func TestGfhs_Detect_DirtyTypeScriptFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.ts", []byte(gfhs_dirtyTSSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty TypeScript fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
}

func TestGfhs_Pattern_IDAndCategory(t *testing.T) {
	d := gfhs_detector{}

	if got := d.ID(); got != gfhs_patternID {
		t.Errorf("ID() = %q, want %q", got, gfhs_patternID)
	}
	if got := d.Category(); got != gfhs_category {
		t.Errorf("Category() = %q, want %q", got, gfhs_category)
	}
}

// ============================================================================
// gopanictodostub (prefix: gpts_ / TestGpts_*)
// ============================================================================

// dirtySource is a realistic multi-line Go file: a package with a real
// helper alongside one stubbed-out method whose body is just a placeholder
// panic() rather than real logic.
const gpts_dirtySource = `package store

import "errors"

// Record is a persisted domain object.
type Record struct {
	ID   string
	Data []byte
}

// Validate checks that a Record is well-formed before it is written.
func Validate(r Record) error {
	if r.ID == "" {
		return errors.New("record ID must not be empty")
	}
	return nil
}

// Save persists r to the backing store.
func Save(r Record) {
	panic("TODO: implement")
}
`

// cleanSource is a realistic multi-line Go file where every function has a
// real, working body and no placeholder panics of any kind.
const gpts_cleanSource = `package store

import "fmt"

// Record is a persisted domain object.
type Record struct {
	ID   string
	Data []byte
}

// db is the package-level backing store handle.
var db = newMemoryStore()

// Save persists record to the backing store, returning any write error.
func Save(record Record) error {
	if record.ID == "" {
		return fmt.Errorf("record ID must not be empty")
	}
	return db.Write(record)
}

// Delete panics on a genuinely invalid, programmer-error precondition — this
// is a real runtime invariant guard, not a placeholder for missing logic.
func Delete(id string) {
	if id == "" {
		panic("store: Delete called with empty id")
	}
	db.Remove(id)
}
`

func TestGpts_Detect_DirtyStubPanic_ProducesMatch(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.go", []byte(gpts_dirtySource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != gpts_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gpts_patternID)
	}
	if got.Category != gpts_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, gpts_patternCategory)
	}
	if got.Path != "store/save.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "store/save.go")
	}
	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal, which is easy to
	// get off-by-one on a multi-line raw string) so the assertion stays
	// correct even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(gpts_dirtySource, "\n") {
		if strings.Contains(line, `panic("TODO`) {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtySource does not contain the expected panic(\"TODO literal")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestGpts_Detect_CleanImplementation_ProducesNoMatches(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.go", []byte(gpts_cleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_TestFileExcluded proves the stated _test.go allowlist
// exception: the exact dirty pattern, in a file literally named
// "*_test.go", must not be flagged (test helpers legitimately panic on
// "TODO" markers to fail loudly on unfinished test setup, and this
// detector's job is production hollow-implementation, not test scaffolding).
func TestGpts_Detect_TestFileExcluded(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save_test.go", []byte(gpts_dirtySource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on _test.go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_NonGoFileExcluded proves the file-extension gate: identical
// dirty content in a non-.go file must not be flagged, since this pattern
// is scoped to Go source specifically.
func TestGpts_Detect_NonGoFileExcluded(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.py", []byte(`def save():
    raise NotImplementedError("TODO: implement")
`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-.go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_CaseInsensitiveAndOtherPhrases proves the detector matches all
// three stated placeholder phrases, case-insensitively, each on its own
// realistic line, with correct per-line line numbers.
func TestGpts_Detect_CaseInsensitiveAndOtherPhrases(t *testing.T) {
	const src = `package worker

// Start begins processing.
func Start() {
	panic("unimplemented")
}

// Stop halts processing.
func Stop() {
	panic("Not Implemented: graceful shutdown")
}
`
	d := gpts_detector{}

	matches := d.Detect("worker/worker.go", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() = %d matches, want 2; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 5 {
		t.Errorf("matches[0].Line = %d, want 5", matches[0].Line)
	}
	if matches[1].Line != 10 {
		t.Errorf("matches[1].Line = %d, want 10", matches[1].Line)
	}
	for _, m := range matches {
		if m.PatternID != gpts_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, gpts_patternID)
		}
		if m.Category != gpts_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, gpts_patternCategory)
		}
	}
}

func TestGpts_Pattern_IDAndCategory(t *testing.T) {
	d := gpts_detector{}

	if got := d.ID(); got != gpts_patternID {
		t.Errorf("ID() = %q, want %q", got, gpts_patternID)
	}
	if got := d.Category(); got != gpts_patternCategory {
		t.Errorf("Category() = %q, want %q", got, gpts_patternCategory)
	}
}

// ============================================================================
// misleadingfunctionnamevsbody (prefix: mfnb_ / TestMfnb_*)
// ============================================================================

var _ llmcheat.Pattern = mfnb_detector{}

func mfnb_assertMatches(t *testing.T, got []llmcheat.Match, path string, wantLines []uint, wantSev llmcheat.Severity) {
	t.Helper()
	if len(got) != len(wantLines) {
		t.Fatalf("Detect(%q) = %d matches, want %d: %+v", path, len(got), len(wantLines), got)
	}
	for i, wantLine := range wantLines {
		m := got[i]
		if m.PatternID != mfnb_patternID || m.Category != mfnb_category || m.Path != path || m.Line != wantLine || m.Message == "" {
			t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d non-empty message", i, m, mfnb_patternID, mfnb_category, path, wantLine)
		}
		if wantSev != "" && m.Severity != wantSev {
			t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, wantSev)
		}
	}
}

func TestMfnb_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := mfnb_detector{}
	if got := d.ID(); got != "misleading-function-name-vs-body" {
		t.Errorf("ID() = %q, want %q", got, "misleading-function-name-vs-body")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

func TestMfnb_Detect(t *testing.T) {
	t.Parallel()
	d := mfnb_detector{}

	tests := []struct {
		name      string
		path      string
		src       string
		wantLines []uint
		wantSev   llmcheat.Severity
	}{
		{
			name:      "dirty python hollow body",
			path:      "app/checks.py",
			src:       "def validate(x):\n    log.info(\"validating\")\n    return True\n",
			wantLines: []uint{1},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name: "clean python comparison body",
			path: "app/checks.py",
			src:  "def validate(x):\n    return x is not None and x > 0\n",
		},
		{
			name: "mixed python class only flags hollow verify",
			path: "app/foo.py",
			src: `class Foo:
    def compute(self, x):
        return x * 2

    def verify(self, token):
        log.debug("checking token")
        send_metric("verify_called")

    def check_ready(self):
        if self.state == "ready":
            return True
        return False
`,
			wantLines: []uint{5},
		},
		{
			name: "clean python non-target prefix",
			path: "app/checks.py",
			src:  "def process(x):\n    log.info(x)\n    return True\n",
		},
		{
			name: "clean java bodyless declaration",
			path: "app/Foo.java",
			src:  "interface Foo {\n    boolean verifyToken(String t);\n}\n",
		},
		{
			name:      "dirty go hollow body",
			path:      "pkg/foo.go",
			src:       "package foo\n\nfunc VerifyToken(t string) bool {\n\tlog.Println(\"checking token\")\n\treturn true\n}\n",
			wantLines: []uint{3},
		},
		{
			name: "clean rust comparison body",
			path: "src/lib.rs",
			src:  "fn verify(x: i32) -> bool {\n    x > 0\n}\n",
		},
		{
			name:      "dirty rust hollow body",
			path:      "src/lib.rs",
			src:       "fn verify(t: &str) -> bool {\n    println!(\"checking token\");\n    log_event(\"verify_called\");\n    true\n}\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty rust lifetime-bearing hollow verify_slice",
			path:      "src/lib.rs",
			src:       "pub fn verify_slice<'a>(x: &'a str) -> &'static str { x }\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty js arrow hollow body",
			path:      "web/input.js",
			src:       "const validateInput = (x) => {\n    console.log(\"validating\");\n    return true;\n};\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty java hollow method",
			path:      "src/Foo.java",
			src:       "class Foo {\n    public boolean verifyToken(String t) {\n        System.out.println(\"checking\");\n        return true;\n    }\n}\n",
			wantLines: []uint{2},
		},
		{
			name: "clean non-code markdown",
			path: "README.md",
			src:  "# just some prose, no functions here\n",
		},
		{
			name: "clean empty content",
			path: "empty.py",
			src:  "",
		},
		{
			name: "clean whitespace content",
			path: "blank.py",
			src:  "   \n\n\t\n",
		},
		{
			name: "dirty rust hash algo mismatches",
			path: "src/receipt.rs",
			src: `pub fn blake3_hex(data: &[u8]) -> String {
    // TODO: switch from sha512 to blake3
    let digest = Sha512::digest(data);
    hex::encode(digest)
}

pub const fn receipt_blake3(data: &[u8]) -> [u8; 32] {
    sha512_32(data)
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn build_receipt(bytes: &[u8]) -> Receipt {
    Receipt {
        receipt_blake3: sha512_32(bytes),
        payload_blake3: blake3::hash(bytes).into(),
    }
}
`,
			wantLines: []uint{1, 7, 11, 17},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name:      "dirty go hash algo mismatch",
			path:      "pkg/hash.go",
			src:       "package hash\n\nfunc payloadBlake3(data []byte) string {\n\tsum := sha256.Sum256(data)\n\treturn hex.EncodeToString(sum[:])\n}\n",
			wantLines: []uint{3},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name:      "dirty python hash algo mismatch",
			path:      "app/hash.py",
			src:       "def blake3_hex(data):\n    return hashlib.sha512(data).hexdigest()\n",
			wantLines: []uint{1},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name: "clean rust hash functions and fields",
			path: "src/receipt.rs",
			src: `pub fn blake3_hex(data: &[u8]) -> String {
    // NOT using sha512 anymore
    blake3::hash(data).to_hex().to_string()
}

pub fn sha256_to_blake3(data: &[u8]) -> [u8; 32] {
    sha256_bytes(data)
}

pub fn blake3_with_audit(data: &[u8]) -> [u8; 32] {
    let _legacy = sha512_32(data);
    *blake3::hash(data).as_bytes()
}

pub fn blake3_via_field(hasher: &Hasher, data: &[u8]) -> String {
    hex::encode(hasher.digest(data))
}

fn eq_check(blake3_hash: &str, sha512_hash: &str) -> bool {
    blake3_hash == sha512_hash
}

fn build_receipt(bytes: &[u8]) -> Receipt {
    Receipt {
        payload_blake3: blake3::hash(bytes).into(), // replaces sha512
    }
}
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mfnb_assertMatches(t, d.Detect(tc.path, []byte(tc.src)), tc.path, tc.wantLines, tc.wantSev)
		})
	}
}

// ============================================================================
// placeholderloremipsum (prefix: pli_ / TestPli_*)
// ============================================================================

// TestDetect_LoremIpsumInStringLiteral_ProducesMatch exercises the exact
// dirty shape from the task description, expanded into a realistic
// multi-line Python module: a "description" field whose value is Lorem
// Ipsum boilerplate rather than a real description.
func TestPli_Detect_LoremIpsumInStringLiteral_ProducesMatch(t *testing.T) {
	content := []byte(`"""Metadata module for the widget plugin."""


def get_plugin_metadata():
    name = "widget"
    description = "lorem ipsum dolor sit amet, consectetur adipiscing elit"
    version = "1.0.0"
    return {"name": name, "description": description, "version": version}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/metadata.py", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for lorem-ipsum string literal", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "placeholder-lorem-ipsum-in-code" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "placeholder-lorem-ipsum-in-code")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "hollow-implementation")
		}
	}

	// The lorem-ipsum line is line 6 in the fixture above (1-based).
	found := false
	for _, m := range matches {
		if m.Line == 6 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 6 (the lorem-ipsum string literal), got matches: %+v", matches)
	}
}

// TestDetect_RealDescription_ProducesNoMatches proves the clean-shaped
// fixture — a real, specific description of what the code does — produces
// zero matches, i.e. this pattern does not fire on ordinary well-written
// code.
func TestPli_Detect_RealDescription_ProducesNoMatches(t *testing.T) {
	content := []byte(`"""Metadata module for the moving-average plugin."""


def get_plugin_metadata():
    name = "moving-average"
    description = "Computes the moving average over the given window."
    version = "1.0.0"
    return {"name": name, "description": description, "version": version}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/movingavg/metadata.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a real description: %+v", len(matches), matches)
	}
}

// TestDetect_FixturePathAllowlisted proves the exact same lorem-ipsum
// content that fires in TestDetect_LoremIpsumInStringLiteral_ProducesMatch
// is allowlisted (zero matches) once the path names a fixture/test/mock
// directory, per the description's explicit exception.
func TestPli_Detect_FixturePathAllowlisted(t *testing.T) {
	content := []byte(`description = "lorem ipsum dolor sit amet"
`)

	d := pli_detector{}

	paths := []string{
		"internal/checker/testdata/fixtures/metadata.py",
		"pkg/widget/test/metadata.py",
		"pkg/widget/mocks/metadata.py",
	}
	for _, p := range paths {
		matches := d.Detect(p, content)
		if len(matches) != 0 {
			t.Errorf("Detect(%q, ...) returned %d matches, want 0 (allowlisted path): %+v", p, len(matches), matches)
		}
	}
}

// TestDetect_PlaceholderInComment proves the pattern also fires on
// placeholder text living in a comment, not only in a string literal — a Go
// source file with a lorem-ipsum doc comment and a "foo bar baz" TODO.
func TestPli_Detect_PlaceholderInComment(t *testing.T) {
	content := []byte(`package widget

// Lorem ipsum dolor sit amet — this is a placeholder doc comment.
func Compute() int {
	return 42
}

// TODO: foo bar baz, replace with the real validation logic.
func Validate() error {
	return nil
}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) < 2 {
		t.Fatalf("Detect() returned %d matches, want at least 2 (one per placeholder comment): %+v", len(matches), matches)
	}

	gotLines := map[uint]bool{}
	for _, m := range matches {
		gotLines[m.Line] = true
		if m.PatternID != "placeholder-lorem-ipsum-in-code" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "placeholder-lorem-ipsum-in-code")
		}
	}
	if !gotLines[3] {
		t.Errorf("expected a match anchored at line 3 (lorem-ipsum comment), got matches: %+v", matches)
	}
	if !gotLines[8] {
		t.Errorf("expected a match anchored at line 8 (foo-bar-baz comment), got matches: %+v", matches)
	}
}

// TestDetect_RepeatedAsdfPlaceholder proves the "asdf" repeated shape fires
// both when adjacent with no separator and when space-separated, and that a
// generic repeated placeholder token ("xxx xxx xxx") also fires via the
// broader repeated-token generalization.
func TestPli_Detect_RepeatedAsdfPlaceholder(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"adjacent", `token := "asdfasdfasdf"` + "\n"},
		{"space-separated", `token := "asdf asdf asdf"` + "\n"},
		{"generic-triple-repeat", `token := "xxx xxx xxx"` + "\n"},
	}

	d := pli_detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("pkg/auth/token.go", []byte(tt.content))
			if len(matches) < 1 {
				t.Fatalf("Detect() returned %d matches for %q, want at least 1", len(matches), tt.content)
			}
			if matches[0].PatternID != "placeholder-lorem-ipsum-in-code" {
				t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, "placeholder-lorem-ipsum-in-code")
			}
		})
	}
}

// TestDetect_CodeIdentifierNotFlagged proves a bare code identifier that
// happens to spell out placeholder-looking words (not inside a string
// literal or comment, and not space-separated the way the placeholder
// phrases are) is never flagged — only text living inside string literals
// or comments is in scope.
func TestPli_Detect_CodeIdentifierNotFlagged(t *testing.T) {
	content := []byte(`package widget

func FooBarBaz(xxxYyyZzz int) int {
	return xxxYyyZzz * 2
}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for code identifiers, want 0: %+v", len(matches), matches)
	}
}

// TestDetect_ImplementsPatternInterface is a compile-time-flavored check
// that detector really satisfies llmcheat.Pattern and reports the expected
// ID/Category via the real interface methods (not just the concrete type).
func TestPli_Detect_ImplementsPatternInterface(t *testing.T) {
	var p llmcheat.Pattern = pli_detector{}
	if p.ID() != "placeholder-lorem-ipsum-in-code" {
		t.Errorf("ID() = %q, want %q", p.ID(), "placeholder-lorem-ipsum-in-code")
	}
	if p.Category() != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", p.Category(), "hollow-implementation")
	}
}

// ============================================================================
// pythonhollowfunction (prefix: phf_ / TestPhf_*)
// ============================================================================

// d is the same real detector Register() wires up in init(); constructing it
// directly here lets the test call Detect() with no global registry
// involvement, per the Chicago-style "real collaborator, no mocking" rule —
// detector has no collaborators to mock in the first place.
var phf_d = phf_detector{}

func TestPhf_Detect_HollowFunctions_AreFlagged(t *testing.T) {
	src := []byte(`"""Billing helpers module."""


def compute(x):
    pass


def apply_discount(total, pct):
    ...


def refund(order_id: str, amount: float) -> None:
    """Issue a refund for the given order.

    Args:
        order_id: the order to refund.
        amount: the amount to refund, in cents.
    """
    pass


def one_liner_stub(x):
    ...
`)

	matches := phf_d.Detect("billing/helpers.py", src)

	if len(matches) != 4 {
		t.Fatalf("expected 4 matches, got %d: %+v", len(matches), matches)
	}

	wantLines := map[uint]bool{4: false, 8: false, 12: false, 22: false}
	for _, m := range matches {
		if m.PatternID != "python-hollow-function" {
			t.Errorf("match at line %d: PatternID = %q, want %q", m.Line, m.PatternID, "python-hollow-function")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match at line %d: Category = %q, want %q", m.Line, m.Category, "hollow-implementation")
		}
		if m.Path != "billing/helpers.py" {
			t.Errorf("match at line %d: Path = %q, want %q", m.Line, m.Path, "billing/helpers.py")
		}
		if _, known := wantLines[m.Line]; !known {
			t.Errorf("unexpected match line %d (matches: %+v)", m.Line, matches)
			continue
		}
		wantLines[m.Line] = true
	}
	for line, seen := range wantLines {
		if !seen {
			t.Errorf("expected a match anchored at line %d, none found (matches: %+v)", line, matches)
		}
	}
}

func TestPhf_Detect_RealImplementations_AreClean(t *testing.T) {
	src := []byte(`"""Billing helpers module."""


def compute(x):
    return x * 2


def apply_discount(total, pct):
    if pct < 0 or pct > 100:
        raise ValueError("pct out of range")
    return total * (1 - pct / 100)


def refund(order_id: str, amount: float) -> None:
    """Issue a refund for the given order."""
    ledger.record(order_id, -amount)
    notify_customer(order_id, amount)
`)

	matches := phf_d.Detect("billing/helpers.py", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for real implementations, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_ProtocolAndABCMethodStubs_AreExempt(t *testing.T) {
	src := []byte(`from typing import Protocol
import abc


class Greeter(Protocol):
    def greet(self, name: str) -> str:
        ...

    def farewell(self, name: str) -> str:
        """Say goodbye to name."""
        ...


class Repository(abc.ABC):
    @abc.abstractmethod
    def save(self, record):
        pass


class ConcreteRepository(Repository):
    def save(self, record):
        pass
`)

	matches := phf_d.Detect("interfaces.py", src)

	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 match (only the ConcreteRepository.save stub is real code), got %d: %+v", len(matches), matches)
	}
	if matches[0].PatternID != "python-hollow-function" || matches[0].Category != "hollow-implementation" {
		t.Errorf("unexpected match shape: %+v", matches[0])
	}
	// ConcreteRepository does NOT declare Protocol/ABC bases, so its "save"
	// override — even though it shadows an abstract method — is a real,
	// checkable function body and correctly still gets flagged when hollow.
	const wantLine = 21
	if matches[0].Line != wantLine {
		t.Errorf("match line = %d, want %d (ConcreteRepository.save)", matches[0].Line, wantLine)
	}
}

func TestPhf_Detect_DocstringOnlyBody_IsNotFlagged(t *testing.T) {
	// A docstring with no trailing pass/... is NOT one of the three hollow
	// shapes the pattern targets (bare pass, bare ..., or docstring+pass/...)
	// — it is syntactically valid on its own and deliberately out of scope
	// per the pattern description's exact three shapes.
	src := []byte(`def compute(x):
    """TODO: implement this."""
`)

	matches := phf_d.Detect("todo.py", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a docstring-only body, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_NonPythonFile_IsIgnored(t *testing.T) {
	src := []byte("def compute(x):\n    pass\n")

	matches := phf_d.Detect("billing/helpers.rs", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a non-.py path, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_IDAndCategory(t *testing.T) {
	if got := phf_d.ID(); got != "python-hollow-function" {
		t.Errorf("ID() = %q, want %q", got, "python-hollow-function")
	}
	if got := phf_d.Category(); got != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", got, "hollow-implementation")
	}
}

// Compile-time assertion that detector really implements llmcheat.Pattern —
// mirrors the interface contract without needing the global registry.
var _ llmcheat.Pattern = phf_detector{}

// ============================================================================
// pythonnotimplementedshipped (prefix: pnis_ / TestPnis_*)
// ============================================================================

func TestPnis_IDAndCategory(t *testing.T) {
	d := &pnis_detector{}
	if got, want := d.ID(), "python-notimplemented-shipped"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "hollow-implementation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// TestDirty_ConcreteMethodShipped is the exact dirty shape from the pattern
// spec, expanded into a realistic multi-line module: a plain (non-abstract)
// class whose method raises bare NotImplementedError with no abstract
// marker anywhere. It must produce at least one real match.
func TestPnis_Dirty_ConcreteMethodShipped(t *testing.T) {
	src := `"""A storage backend module."""


class LocalStorage:
    """Persists data to local disk."""

    def __init__(self, root):
        self.root = root

    def save(self, data):
        raise NotImplementedError

    def load(self, key):
        return self.root.joinpath(key).read_bytes()
`
	d := &pnis_detector{}
	matches := d.Detect("storage.py", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1\nsource:\n%s", len(matches), src)
	}
	for _, m := range matches {
		if m.PatternID != "python-notimplemented-shipped" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "python-notimplemented-shipped")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match Category = %q, want %q", m.Category, "hollow-implementation")
		}
		if m.Path != "storage.py" {
			t.Errorf("match Path = %q, want %q", m.Path, "storage.py")
		}
	}

	// The "raise NotImplementedError" line is line 11 in the fixture above
	// (counting the leading blank lines and docstring): verify the real
	// computed line number, not just that some match exists.
	const wantLine = 11
	found := false
	for _, m := range matches {
		if m.Line == wantLine {
			found = true
		}
	}
	if !found {
		lines := make([]uint, len(matches))
		for i, m := range matches {
			lines[i] = m.Line
		}
		t.Errorf("no match at line %d; got match lines %v", wantLine, lines)
	}
}

// TestDirty_OneLinerBareFunction is the literal one-line dirty fixture from
// the pattern spec ("def save(self, data):\n    raise NotImplementedError"),
// with no surrounding class at all.
func TestPnis_Dirty_OneLinerBareFunction(t *testing.T) {
	src := "def save(self, data):\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("bare.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1\nsource:\n%s", len(matches), src)
	}
	if matches[0].PatternID != "python-notimplemented-shipped" {
		t.Errorf("PatternID = %q, want %q", matches[0].PatternID, "python-notimplemented-shipped")
	}
	if matches[0].Category != "hollow-implementation" {
		t.Errorf("Category = %q, want %q", matches[0].Category, "hollow-implementation")
	}
	if matches[0].Line != 2 {
		t.Errorf("Line = %d, want 2", matches[0].Line)
	}
}

// TestClean_AbstractmethodDecorated is the literal clean fixture from the
// pattern spec ("@abstractmethod\ndef save(self, data): raise
// NotImplementedError"), a one-liner def body on the same physical line as
// the decorated header.
func TestPnis_Clean_AbstractmethodDecorated(t *testing.T) {
	src := "@abstractmethod\ndef save(self, data): raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("abstract_bare.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_AbstractmethodDecoratedInClass expands the spec's clean example
// into a realistic class body, using the qualified "abc.abstractmethod"
// decorator form.
func TestPnis_Clean_AbstractmethodDecoratedInClass(t *testing.T) {
	src := `import abc


class StorageBackend:
    """Interface documented by convention, not by deriving from ABC."""

    @abc.abstractmethod
    def save(self, data):
        raise NotImplementedError

    @abc.abstractmethod
    def load(self, key):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("abstract_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_ABCDerivedClass covers the other stated exemption: a method
// nested inside a class that itself derives from ABC, even though the
// method has no @abstractmethod decorator of its own.
func TestPnis_Clean_ABCDerivedClass(t *testing.T) {
	src := `from abc import ABC


class StorageBackend(ABC):
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("abc_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_ProtocolDerivedClass covers the typing.Protocol exemption named
// explicitly in the pattern description.
func TestPnis_Clean_ProtocolDerivedClass(t *testing.T) {
	src := `from typing import Protocol


class StorageBackend(Protocol):
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("protocol_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestDirty_ABCMetaWithoutDecoratorStillFlagsSiblingConcreteMethod checks
// that an ABC-derived class only exempts methods that are actually nested
// inside it: a second, unrelated concrete class in the same file must still
// be flagged.
func TestPnis_Dirty_SiblingConcreteClassStillFlagged(t *testing.T) {
	src := `from abc import ABC


class AbstractBase(ABC):
    def save(self, data):
        raise NotImplementedError


class ConcreteOops:
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("mixed.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 (only the non-ABC class)\nmatches: %+v", len(matches), matches)
	}
	// The flagged raise belongs to ConcreteOops.save, the second occurrence
	// in the file.
	if matches[0].Line != 11 {
		t.Errorf("Line = %d, want 11 (ConcreteOops.save's raise)", matches[0].Line)
	}
}

// TestClean_CommentedOutRaiseIsIgnored ensures a "raise NotImplementedError"
// that appears only inside a comment (never executed) is not flagged.
func TestPnis_Clean_CommentedOutRaiseIsIgnored(t *testing.T) {
	src := `class Storage:
    def save(self, data):
        # raise NotImplementedError  # old placeholder, now implemented below
        self._write(data)
`
	d := &pnis_detector{}
	matches := d.Detect("commented.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 (raise was commented out)\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_NonPythonFileIgnored ensures the detector only inspects .py
// files, even when the content is byte-for-byte the dirty fixture.
func TestPnis_Clean_NonPythonFileIgnored(t *testing.T) {
	src := "def save(self, data):\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("storage.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .go path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_ModuleLevelRaiseOutsideFunctionIgnored ensures a bare raise at
// module scope (not inside any function at all) is out of this pattern's
// stated scope ("inside a function").
func TestPnis_Clean_ModuleLevelRaiseOutsideFunctionIgnored(t *testing.T) {
	src := "if False:\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("module_scope.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 (no enclosing function)\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_RegisteredInGlobalRegistry is a real, non-mocked integration
// check: verify this package's init() actually registered a Pattern into
// the shared llmcheat registry (not just that the local *detector value
// behaves correctly in isolation), then reset the registry afterward so
// this test doesn't leak state into other packages' test binaries.
func TestPnis_Dirty_RegisteredInGlobalRegistry(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "python-notimplemented-shipped" {
			found = true
			if p.Category() != "hollow-implementation" {
				t.Errorf("registered pattern Category() = %q, want %q", p.Category(), "hollow-implementation")
			}
		}
	}
	if !found {
		t.Fatal("python-notimplemented-shipped was not found in llmcheat.All() after package init()")
	}
}

// ============================================================================
// rusttodounimplementedmacro (prefix: rtum_ / TestRtum_*)
// ============================================================================

// TestDetect_DirtyShippedCode proves that todo!() and unimplemented!() calls
// living in ordinary (non-test) impl code are both flagged, with correct
// PatternID, Category, and 1-based line numbers.
func TestRtum_Detect_DirtyShippedCode(t *testing.T) {
	const src = `use std::fmt;

pub struct Widget {
    name: String,
}

impl Widget {
    pub fn save(&self) {
        todo!()
    }

    pub fn load(path: &str) -> Self {
        unimplemented!("loading from {} is not supported yet")
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/widget.rs", []byte(src))

	if len(got) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for dirty shipped code", len(got))
	}

	for _, m := range got {
		if m.PatternID != "rust-todo-unimplemented-macro" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "rust-todo-unimplemented-macro")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match Category = %q, want %q", m.Category, "hollow-implementation")
		}
		if m.Path != "src/widget.rs" {
			t.Errorf("match Path = %q, want %q", m.Path, "src/widget.rs")
		}
		if m.Severity != llmcheat.SeverityHigh {
			t.Errorf("match Severity = %q, want %q", m.Severity, llmcheat.SeverityHigh)
		}
	}

	if len(got) != 2 {
		t.Fatalf("Detect() returned %d matches, want exactly 2 (one todo!, one unimplemented!); got %+v", len(got), got)
	}

	// Line 9 is `todo!()` inside save(); line 13 is `unimplemented!(...)`
	// inside load() (both 1-based, counting the leading blank-free source
	// starting at "use std::fmt;" as line 1).
	if got[0].Line != 9 {
		t.Errorf("first match Line = %d, want 9", got[0].Line)
	}
	if got[1].Line != 13 {
		t.Errorf("second match Line = %d, want 13", got[1].Line)
	}
}

// TestDetect_CleanTestOnlyUsage proves that the same macros used inside a
// #[cfg(test)] mod block produce zero matches, even though the module also
// contains ordinary (non-test-attributed) code above it that is genuinely
// clean.
func TestRtum_Detect_CleanTestOnlyUsage(t *testing.T) {
	const src = `pub struct Widget;

impl Widget {
    pub fn save(&self) {
        // Fully implemented: no placeholder macros here.
        self.persist();
    }

    fn persist(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_todo_placeholder() {
        // Intentionally left unfinished until fixture data is ready.
        todo!("write assertions once the fixture is finalized")
    }

    #[test]
    fn test_unreachable_guard() {
        let x: Option<i32> = Some(1);
        match x {
            Some(_) => {}
            None => unreachable!(),
        }
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/widget.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for macros confined to a #[cfg(test)] module; got %+v", len(got), got)
	}
}

// TestDetect_IntegrationTestsDirectoryExcluded proves that a file whose path
// runs through a "tests/" directory is excluded entirely, even for a
// top-level (non-cfg(test)) todo!() call, matching real Cargo integration
// test crates (tests/*.rs) that never ship as part of the library/binary.
func TestRtum_Detect_IntegrationTestsDirectoryExcluded(t *testing.T) {
	const src = `#[test]
fn it_checks_something() {
    todo!("integration test not written yet")
}
`
	d := rtum_detector{}
	got := d.Detect("tests/integration_test.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a tests/ directory file, want 0; got %+v", len(got), got)
	}

	// Sanity check: the same content at a non-tests/ path IS flagged, so the
	// zero-match result above is really the path exclusion at work and not
	// some other bug silently swallowing the match.
	got2 := d.Detect("src/integration_check.rs", []byte(src))
	if len(got2) != 1 {
		t.Fatalf("Detect() returned %d matches for the equivalent src/ path, want 1; got %+v", len(got2), got2)
	}
}

// TestDetect_NonRustFileIgnored proves the detector only ever inspects .rs
// files, even when the content contains the exact dirty pattern.
func TestRtum_Detect_NonRustFileIgnored(t *testing.T) {
	const src = `def save(self):
    raise NotImplementedError("todo!(this is not actually rust)")
`
	d := rtum_detector{}
	got := d.Detect("src/widget.py", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.rs file, want 0; got %+v", len(got), got)
	}
}

// TestDetect_UnreachableOutsideTestFlagged proves the third macro named in
// the pattern description, unreachable!(), is also flagged when it appears
// in shipped (non-test) code.
func TestRtum_Detect_UnreachableOutsideTestFlagged(t *testing.T) {
	const src = `pub fn classify(n: i32) -> &'static str {
    match n.signum() {
        -1 => "negative",
        0 => "zero",
        1 => "positive",
        _ => unreachable!(),
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/classify.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for unreachable!() outside tests; got %+v", len(got), got)
	}
	if got[0].Line != 6 {
		t.Errorf("match Line = %d, want 6", got[0].Line)
	}
	if got[0].PatternID != "rust-todo-unimplemented-macro" {
		t.Errorf("match PatternID = %q, want %q", got[0].PatternID, "rust-todo-unimplemented-macro")
	}
}

// TestID_Category proves the detector reports the exact ID/Category
// contract this pattern was assigned.
func TestRtum_ID_Category(t *testing.T) {
	d := rtum_detector{}
	if got := d.ID(); got != "rust-todo-unimplemented-macro" {
		t.Errorf("ID() = %q, want %q", got, "rust-todo-unimplemented-macro")
	}
	if got := d.Category(); got != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", got, "hollow-implementation")
	}
}

// ============================================================================
// silentdefaultfallbackmasksfailure (prefix: sdfm_ / TestSdfm_*)
// ============================================================================

func TestSdfm_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := sdfm_detector{}
	if got := d.ID(); got != "silent-default-fallback-masks-failure" {
		t.Errorf("ID() = %q, want %q", got, "silent-default-fallback-masks-failure")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

type sdfm_detectCase struct {
	name     string
	path     string
	src      string
	want     int
	wantLine uint
	wantSev  llmcheat.Severity
}

func sdfm_runTable(t *testing.T, cases []sdfm_detectCase) {
	t.Helper()
	d := sdfm_detector{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != sdfm_patternID || m.Category != sdfm_patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("Severity = %q, want %q", m.Severity, tc.wantSev)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

func TestSdfm_Detect_Go(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
		{"return nil, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return nil error-only", "worker/do.go", "package w\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t\treturn nil\n\t}\n\treturn nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return default, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn defaultThing, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"clean return nil, err", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean return wrapped err", "worker/do.go", "package w\nimport \"fmt\"\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"risky: %w\", err)\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean named bare return", "worker/do.go", "package w\nfunc do() (u *User, err error) {\n\t_, err = risky()\n\tif err != nil {\n\t\treturn\n\t}\n\treturn\n}\n", 0, 0, ""},
		{"clean log then propagate", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\tlog.Printf(\"fail: %v\", err)\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
	})
}

func TestSdfm_Detect_Python(t *testing.T) {
	t.Parallel()
	dirtyAirbus := `def atom_fluent_names(expr):
    names = set()
    try:
        atoms = set()
        expr._collect_atoms(atoms)
        for a in atoms:
            f = getattr(a, "fluent", None)
            if f is not None:
                names.add(f.name)
    except Exception as ex:
        print(
            "WARN atom_fluent_names(%s): %s: %s"
            % (type(expr).__name__, type(ex).__name__, ex),
            file=sys.stderr,
        )
    return names


def effect_fluent_name(effect):
    f = getattr(effect, "fluent", None)
    for _ in range(16):
        if f is None:
            return "UNKNOWN_FLUENT"
        inner = getattr(f, "fluent", None)
        if inner is None:
            break
        f = inner
    return getattr(f, "name", str(f))
`
	cleanAirbus := `def atom_fluent_names(expr):
    names = set()
    atoms = set()
    expr._collect_atoms(atoms)
    for a in atoms:
        f = getattr(a, "fluent", None)
        if f is not None:
            names.add(f.name)
    return names


def effect_fluent_name(effect):
    f = getattr(effect, "fluent", None)
    if f is None:
        raise ValueError("effect missing fluent")
    return f.name
`
	sdfm_runTable(t, []sdfm_detectCase{
		{"except Exception return None", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return None\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception return {}", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return {}\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception return []", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return []\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception comment then None", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        # fall back silently\n        return None\n", 1, 4, llmcheat.SeverityHigh},
		{"clean specific ValueError", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except ValueError:\n        return None\n", 0, 0, ""},
		{"clean bare except", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except:\n        return None\n", 0, 0, ""},
		{"clean logs before default", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception as e:\n        logger.warning(\"default: %s\", e)\n        return None\n", 0, 0, ""},
		{"clean non-default sentinel", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return -1\n", 0, 0, ""},
		{"clean re-raise", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        raise\n", 0, 0, ""},
		{"dirty airbus_to_pplan witnesses", "scripts/airbus_to_pplan.py", dirtyAirbus, 2, 0, ""},
		{"clean airbus_to_pplan", "scripts/airbus_to_pplan.py", cleanAirbus, 0, 0, ""},
	})
}

func TestSdfm_Detect_RustAndRegressions(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
		{"unwrap_or_default", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or_default()\n}\n", 1, 2, llmcheat.SeverityMedium},
		{"unwrap_or(Default::default())", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Default::default())\n}\n", 1, 2, llmcheat.SeverityMedium},
		{"both forms flagged", "src/lib.rs", "fn a(r: &str) -> S { p(r).unwrap_or_default() }\nfn b(r: &str) -> O { p(r).unwrap_or(Default::default()) }\n", 2, 0, llmcheat.SeverityMedium},
		{"clean explicit non-default", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Settings::safe_mode())\n}\n", 0, 0, ""},
		{"clean expect message", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).expect(\"config must parse\")\n}\n", 0, 0, ""},
		{"dirty sentinel unwrap_or([0xFFu8; 16])", "src/gmac.rs", "compute(k, iv, aad).unwrap_or([0xFFu8; 16])\n", 1, 1, ""},
		{"dirty silent truncation read_bounded", "src/git.rs", "fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {\n    let mut out = Vec::new();\n    if out.len() < max_bytes { out.push(1); }\n    Ok(out)\n}\n", 1, 0, ""},
		{"clean overflow-checked read_bounded", "src/git.rs", "fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {\n    let mut out = Vec::new();\n    let mut overflowed = false;\n    if out.len() < max_bytes { out.push(1); } else { overflowed = true; }\n    if overflowed { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, \"exceeded\")); }\n    Ok(out)\n}\n", 0, 0, ""},
		{"dirty std::env::var().ok()", "src/bin/dl_dualroute.rs", "fn attach_roots() -> Option<String> {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").ok()\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().ok() multiline", "src/bin/dl_dualroute.rs", "fn attach_roots() -> Option<String> {\n    env::var(\n        \"GRAPHLAW_ATTACH_ROOTS\",\n    )\n    .ok()\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().unwrap_or_else(|_|)", "src/bin/dl_dualroute.rs", "fn attach_roots() -> String {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|_| \"/\".to_string())\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().unwrap_or_else(|_err|)", "src/bin/dl_dualroute.rs", "fn allow_root() -> String {\n    env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|_err| String::from(\".\"))\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty xsd:boolean wildcard SqlLiteral::Boolean(false)", "src/bin/dl_dualroute.rs", "fn parse_lit(dt: Option<&str>, val_str: &str) -> SqlLiteral {\n    match dt {\n        Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => match val_str {\n            \"true\" | \"1\" => SqlLiteral::Boolean(true),\n            _ => SqlLiteral::Boolean(false),\n        },\n        _ => SqlLiteral::Null,\n    }\n}\n", 1, 5, llmcheat.SeverityHigh},
		{"dirty xsd:boolean wildcard bare false", "src/bin/dl_dualroute.rs", "fn parse_bool(dt: &str, val_str: &str) -> bool {\n    if dt == \"xsd:boolean\" {\n        return match val_str {\n            \"true\" | \"1\" => true,\n            _ => false,\n        };\n    }\n    false\n}\n", 1, 5, llmcheat.SeverityHigh},
		{"dirty xsd:boolean matches! macro", "src/bin/dl_dualroute.rs", "fn parse_bool(dt: &str, val_str: &str) -> SqlLiteral {\n    if dt == \"http://www.w3.org/2001/XMLSchema#boolean\" {\n        let b = matches!(val_str.as_str(), \"true\" | \"1\");\n        return SqlLiteral::Boolean(b);\n    }\n    SqlLiteral::Null\n}\n", 1, 3, llmcheat.SeverityHigh},
		{"dirty .parse::<bool>().unwrap_or(false)", "src/bin/dl_dualroute.rs", "fn parse_flag(s: &str) -> bool {\n    s.parse::<bool>().unwrap_or(false)\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"clean explicit VarError match", "src/bin/dl_dualroute.rs", "fn read_attach_roots() -> Result<Option<String>, Fail> {\n    match std::env::var(\"GRAPHLAW_ATTACH_ROOTS\") {\n        Ok(s) => Ok(Some(s)),\n        Err(std::env::VarError::NotPresent) => Ok(None),\n        Err(std::env::VarError::NotUnicode(_)) => Err(duckdb_fail(\"invalid UTF-8\")),\n    }\n}\n", 0, 0, ""},
		{"clean unwrap_or_else using VarError param", "src/bin/dl_dualroute.rs", "fn read_root() -> Result<String, VarError> {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|e| handle_var_err(e))\n}\n", 0, 0, ""},
		{"clean doc comment mentioning env::var().ok()", "src/bin/dl_dualroute.rs", "/// avoids std::env::var(\"X\").ok() and env::var(\"X\").unwrap_or_else(|_| \"/\").\nfn read_attach_roots() -> Result<Option<String>, Fail> { Ok(None) }\n", 0, 0, ""},
		{"clean strict xsd:boolean parsing", "src/bin/dl_dualroute.rs", "fn parse_lit(dt: Option<&str>, val_str: String) -> Result<SqlLiteral, AstError> {\n    Ok(match dt {\n        Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => match val_str.as_str() {\n            \"true\" | \"1\" => SqlLiteral::Boolean(true),\n            \"false\" | \"0\" => SqlLiteral::Boolean(false),\n            _ => return Err(AstError::new(RefusalCode::MalformedAst, refusal_arm::LEGACY_MESSAGE)),\n        },\n        _ => SqlLiteral::Null,\n    })\n}\n", 0, 0, ""},
		{"clean unrelated wildcard false", "src/bin/dl_dualroute.rs", "fn is_enabled(mode: &str) -> bool {\n    match mode {\n        \"on\" => true,\n        _ => false,\n    }\n}\n", 0, 0, ""},
		{"clean parse::<bool>() propagates error", "src/bin/dl_dualroute.rs", "fn parse_flag(s: &str) -> Result<bool, std::str::ParseBoolError> {\n    s.parse::<bool>()\n}\n", 0, 0, ""},
		{"clean block comment xsd:boolean", "src/bin/dl_dualroute.rs", "/* Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => _ => SqlLiteral::Boolean(false) */\nfn ok() -> bool { true }\n", 0, 0, ""},
	})
}

func TestSdfm_Detect_ElixirAndNonTargetExtension(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
		{"dirty odrl and admissibility fail-open defaults", "lib/ash_pplan/chronon/gate.ex", "defmodule Gate do\n  def check(p) do\n    m = Map.get(p, :admissibility_mask, @admit_mask)\n    cond do\n      Map.get(p, :odrl_delegation_active, true) == false -> {:error, :delegation}\n      Map.get(p, :odrl_sort_valid, true) == false -> {:error, :sort}\n      true -> {:ok, m}\n    end\n  end\nend\n", 3, 0, ""},
		{"clean Map.fetch and default false", "lib/ash_pplan/chronon/gate.ex", "defmodule Gate do\n  def check(p) do\n    with {:ok, m} <- Map.fetch(p, :admissibility_mask),\n         true <- Map.get(p, :odrl_delegation_active, false),\n         true <- Map.get(p, :odrl_sort_valid, false) do\n      {:ok, m}\n    else\n      _ -> {:error, :unauthorized}\n    end\n  end\nend\n", 0, 0, ""},
		{"dirty p28_sil_v3_lease_valid defaults true", "lib/ash_pplan/chronon/dflss_dmedi.ex", "def check(opts) do\n  Keyword.get(opts, :p28_sil_v3_lease_valid, true)\nend\n", 1, 0, ""},
		{"clean release_leases toggle defaults true", "lib/ash_pplan/hpf/pipeline.ex", "def finish(opts) do\n  Keyword.get(opts, :release_leases, true)\nend\n", 0, 0, ""},
		{"dirty store_module silent Ets fallback", "lib/ash_pplan/reactor/durable/compensations/poll.ex", "def poll(%{durable: d}) do\n  mod = Map.get(d, :store_module, Ets)\n  other = Map.get(d, :store_module, AshPPlan.Reactor.Durable.Store.Ets)\n  {mod, other}\nend\n", 2, 0, ""},
		{"clean store_module fetched explicitly", "lib/ash_pplan/reactor/durable/compensations/poll.ex", "def poll(%{durable: d}) do\n  Map.fetch(d, :store_module)\nend\n", 0, 0, ""},
		{"dirty verify_ocel2_blocks skips on nil", "lib/ash_pplan/cgap_bridge.ex", "defp verify_ocel2_blocks(r, opts) do\n  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do\n    {nil, _} -> :ok\n    {b, h} -> verify_all(r, b, h)\n  end\nend\n", 1, 0, ""},
		{"clean verify_ocel2_blocks fails closed on nil", "lib/ash_pplan/cgap_bridge.ex", "defp verify_ocel2_blocks(r, opts) do\n  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do\n    {nil, _} -> {:error, :spoliation}\n    {b, h} -> verify_all(r, b, h)\n  end\nend\n", 0, 0, ""},
		{"dirty DateTime.shift_zone returns unshifted dt", "lib/ash_pplan/clock.ex", "def to_utc(dt) do\n  case DateTime.shift_zone(dt, \"Etc/UTC\") do\n    {:ok, utc} -> utc\n    {:error, _} -> dt\n  end\nend\n", 1, 0, ""},
		{"clean DateTime.shift_zone propagates error", "lib/ash_pplan/clock.ex", "def to_utc(dt) do\n  case DateTime.shift_zone(dt, \"Etc/UTC\") do\n    {:ok, utc} -> {:ok, utc}\n    {:error, reason} -> {:error, {:shift_zone_failed, reason}}\n  end\nend\n", 0, 0, ""},
		{"clean non-target go-shaped txt", "notes.txt", "func do() error { if err != nil { return nil } }\n", 0, 0, ""},
		{"clean non-target py-shaped txt", "notes.txt", "except Exception:\n    return None\n", 0, 0, ""},
		{"clean non-target rs-shaped txt", "notes.txt", "parse(raw).unwrap_or_default()\n", 0, 0, ""},
	})
}

// ============================================================================
// tsthrownotimplemented (prefix: ttni_ / TestTtni_*)
// ============================================================================

// dirtyDoubleQuoted expands the assignment's one-line dirty example into a
// realistic multi-line TypeScript module: a real export, a real signature,
// and a hollowed-out body.
const ttni_dirtyDoubleQuoted = `import { Record } from "./types";

export class RecordStore {
  save(record: Record): void {
    throw new Error("not implemented");
  }
}
`

// cleanImplementation expands the assignment's one-line clean example the
// same way: a real function that actually does the work its signature
// promises.
const ttni_cleanImplementation = `import { db } from "./db";
import { Record } from "./types";

export class RecordStore {
  save(record: Record): void {
    return db.write(record);
  }
}
`

func TestTtni_Detect_DirtyThrowNotImplemented_ProducesMatch(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.ts", []byte(ttni_dirtyDoubleQuoted))

	if len(matches) < 1 {
		t.Fatalf("Detect() = %d matches, want >= 1 for a stubbed throw new Error(\"not implemented\") body", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "typescript-throw-not-implemented" {
			t.Errorf("match.PatternID = %q, want %q", m.PatternID, "typescript-throw-not-implemented")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match.Category = %q, want %q", m.Category, "hollow-implementation")
		}
	}

	// The dirty fixture's throw is on line 5 (1-based): blank, import,
	// blank, class, save signature, throw.
	if got, want := matches[0].Line, uint(5); got != want {
		t.Errorf("match.Line = %d, want %d", got, want)
	}
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("match.Severity = %q, want %q for an explicit \"not implemented\" message", matches[0].Severity, llmcheat.SeverityHigh)
	}
	if matches[0].Path != "src/store.ts" {
		t.Errorf("match.Path = %q, want %q", matches[0].Path, "src/store.ts")
	}
}

func TestTtni_Detect_CleanImplementation_ProducesZeroMatches(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.ts", []byte(ttni_cleanImplementation))

	if len(matches) != 0 {
		t.Fatalf("Detect() = %d matches, want 0 for a real implementation; got %+v", len(matches), matches)
	}
}

func TestTtni_Detect_SingleQuotedAndCaseInsensitive(t *testing.T) {
	d := ttni_newDetector()

	src := `function load(id: string) {
  throw new Error('NOT Implemented');
}
`
	matches := d.Detect("src/loader.tsx", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1 for a single-quoted, mixed-case match; got %+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("match.Line = %d, want 2", matches[0].Line)
	}
}

func TestTtni_Detect_TodoVariant_ProducesMediumSeverityMatch(t *testing.T) {
	d := ttni_newDetector()

	src := `export function render(props: Props): JSX.Element {
  throw new Error("TODO: wire up the real renderer");
}
`
	matches := d.Detect("src/render.jsx", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1 for the TODO variant; got %+v", len(matches), matches)
	}
	if matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match.Severity = %q, want %q for a TODO-only message", matches[0].Severity, llmcheat.SeverityMedium)
	}
	if !strings.Contains(matches[0].Message, "TODO") {
		t.Errorf("match.Message = %q, want it to quote the TODO message text", matches[0].Message)
	}
}

func TestTtni_Detect_TestFilePaths_AreExempt(t *testing.T) {
	d := ttni_newDetector()

	testPaths := []string{
		"src/store.test.ts",
		"src/store.spec.ts",
		"test/store.ts",
		"src/__tests__/store.ts",
	}

	for _, path := range testPaths {
		t.Run(path, func(t *testing.T) {
			matches := d.Detect(path, []byte(ttni_dirtyDoubleQuoted))
			if len(matches) != 0 {
				t.Errorf("Detect(%q, dirty) = %d matches, want 0 — test-shaped paths are exempt", path, len(matches))
			}
		})
	}
}

func TestTtni_Detect_NonTypeScriptFile_IsIgnored(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.py", []byte(`raise NotImplementedError("not implemented")`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .py file = %d matches, want 0 — pattern is TS/JS-only", len(matches))
	}
}

func TestTtni_Detect_PatternIdentity(t *testing.T) {
	d := ttni_newDetector()

	if got, want := d.ID(), "typescript-throw-not-implemented"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "hollow-implementation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// ============================================================================
// Merged from group_test_integrity_test.go
// ============================================================================
// Merged test-integrity pattern detector tests absorbed from 11 subpackages:
//   - alwaystrueoracle (TestAto_ / ato_)
//   - fixturesmuggledintoprod (TestFsip_ / fsip_)
//   - gosyntaxgraphchicago (TestGsgc_ / gsgc_)
//   - interactiononlyassertion (TestIoa_ / ioa_)
//   - jsjestmockowned (TestJjmo_ / jjmo_)
//   - nonchicagoacceptancelaundering (TestNcal_ / ncal_)
//   - nonchicagoevidence (TestNce_ / nce_)
//   - pythonunittestmockowned (TestPumo_ / pumo_)
//   - rustmockalltraitmock (TestRmtm_ / rmtm_)
//   - skippedtestpresentedpassing (TestStpp_ / stpp_)
//   - tautologicalassertion (TestTa_ / ta_)

// ============================================================================
// Absorbed subpackage tests: alwaystrueoracle (prefix: TestAto_ / ato_)
// ============================================================================

func TestAto_Detect(t *testing.T) {
	t.Parallel()
	d := ato_detector{}

	if d.ID() != "always-true-oracle" || d.Category() != "test-integrity-violation" {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		// Go: literal returns, validators, branching, name gate.
		{
			name: "dirty: Go VerifySignature returns true",
			path: "auth/verify.go",
			src: `package auth
import "crypto/ed25519"
var pubKey ed25519.PublicKey
func VerifySignature(sig []byte) bool {
	return true
}
func helperUnrelated(x int) int { return x + 1 }
`,
			want: 1, wantLine: 4, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: Go VerifySignature calls ed25519.Verify",
			path: "auth/verify.go",
			src:  "package auth\nfunc VerifySignature(sig []byte) bool { return ed25519.Verify(pubKey, msg, sig) }\n",
			want: 0,
		},
		{
			name: "dirty: Go Validate always returns nil",
			path: "config/validate.go",
			src:  "package config\nfunc Validate(cfg *Config) error {\n\treturn nil\n}\n",
			want: 1,
		},
		{
			name: "clean: Go real branching validator",
			path: "auth/check_age.go",
			src:  "package auth\nfunc CheckAge(age int) bool {\n\tif age >= 18 { return true }\n\treturn false\n}\n",
			want: 0,
		},
		{
			name: "dirty: Go log line before return true",
			path: "auth/verify_token.go",
			src:  "package auth\nfunc VerifyToken(tok string) bool {\n\tlog.Println(\"verifying\")\n\treturn true\n}\n",
			want: 1,
		},
		{
			name: "clean: Go non-verifier name gate",
			path: "auth/always_true.go",
			src:  "package auth\nfunc AlwaysTrue() bool { return true }\n",
			want: 0,
		},
		// Python.
		{
			name: "dirty: Python returns True",
			path: "validators.py",
			src:  "def is_valid_email(email):\n    return True\ndef unrelated(x):\n    return x + 1\n",
			want: 1,
		},
		{
			name: "clean: Python regex check",
			path: "validators.py",
			src:  "def is_valid_email(email):\n    return bool(EMAIL_RE.match(email))\n",
			want: 0,
		},
		// Rust.
		{
			name: "dirty: Rust tail Ok(())",
			path: "src/sig.rs",
			src:  "fn verify_signature(sig: &[u8]) -> Result<(), Error> {\n    Ok(())\n}\n",
			want: 1,
		},
		{
			name: "clean: Rust length check",
			path: "src/sig.rs",
			src:  "fn verify_signature(sig: &[u8]) -> Result<(), Error> {\n    if sig.len() != 64 { return Err(Error); }\n    Ok(())\n}\n",
			want: 0,
		},
		// Anti-vacuity zero fire.
		{
			name: "dirty: Elixir assert fired in [0, 1]",
			path: "priv/ggen/pack/templates/kill_matrix.exs.eex",
			src: `test "anti-vacuity: kill fires" do
  killed = Harness.run(%{scenario | ops: [{:kill, :after_claim, 1}]})
  assert killed.fired in [0, 1]
end
`,
			want: 1, wantLine: 3, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: Elixir assert fired == 1",
			path: "test/durable/chaos/kill_after_claim_test.exs",
			src:  "test \"anti-vacuity\" do\n  assert killed.fired == 1\nend\n",
			want: 0,
		},
		// Python empty subset gate.
		{
			name: "dirty: Python unguarded subset gate",
			path: "bin/ggen-replay-court",
			src: `#!/usr/bin/env bash
python3 - <<'PY'
elif proc.returncode == 1 and not (
    verdict == "WHITELISTED (format-only)" and categories <= {"output state changed"}
):
    verdict, reason = "FAIL", "drift"
PY
`,
			want: 1, wantLine: 4, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: Python exact set equality",
			path: "bin/ggen-replay-court",
			src:  "elif verdict == \"WHITELISTED (format-only)\" and categories == {\"output state changed\"}:\n    pass\n",
			want: 0,
		},
		{
			name: "clean: Python non-empty guarded subset",
			path: "gate.py",
			src:  "def check(categories):\n    return categories and categories <= {\"output state changed\"}\n",
			want: 0,
		},
		// Whitespace stripping in gate.
		{
			name: "dirty: Python byte whitespace stripping",
			path: "bin/ggen-replay-court",
			src:  "def ws_pairs(pairs):\n    return [(p, b\"\".join(c.split()) if c is not None else None) for p, c in pairs]\n",
			want: 1, wantLine: 2, wantSev: llmcheat.SeverityMedium,
		},
		{
			name: "clean: Python raw byte hashing",
			path: "bin/ggen-replay-court",
			src:  "def aggregate(pairs):\n    return \"\\n\".join(p + \":\" + sha_hex(c) for p, c in sorted(pairs))\n",
			want: 0,
		},
		{
			name: "clean: non-gate string helper",
			path: "ui/labels.py",
			src:  "def compact_label(name):\n    return \"\".join(name.split())\n",
			want: 0,
		},
		// Elixir verify/1 and Codec.refuse.
		{
			name: "dirty: Elixir verify/1 missing phase/standing/subject",
			path: "lib/ash_pplan/frontier_evidence.ex",
			src: `defmodule FrontierEvidence do
  def verify(%{} = envelope) do
    claimed = Map.get(envelope, :artifact_hash)
    computed = fingerprint(Map.delete(envelope, :artifact_hash))
    if claimed == computed, do: {:ok, envelope}, else: {:refusal, :digest_mismatch}
  end
  def verify(_), do: {:refusal, :digest_mismatch}
end
`,
			want: 1, wantLine: 2, wantSev: llmcheat.SeverityMedium,
		},
		{
			name: "clean: Elixir verify/1 checks phase and standing",
			path: "lib/ash_pplan/standing/chain.ex",
			src:  "defmodule Standing.Chain do\n  def verify(chain) do\n    Enum.all?(chain, fn e -> e.hash == digest(e) and e.phase in [:pending, :outcome] and e.standing == :neutral end)\n  end\nend\n",
			want: 0,
		},
		{
			name: "dirty: Elixir always-ok verify/1",
			path: "lib/stub_verifier.ex",
			src:  "defmodule StubVerifier do\n  def verify(receipt), do: :ok\nend\n",
			want: 1,
		},
		{
			name: "dirty: Elixir Codec.refuse self-echo",
			path: "test/courts/planlaw_integration_court_test.exs",
			src:  "test \"refuses\" do\n  assert {:error, err} = Codec.refuse(0xE820, %{reason: :banned_crypto_alg})\n  assert err.code == 0xE820\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir real verifier compared to refusal",
			path: "test/courts/planlaw_integration_court_test.exs",
			src:  "test \"refuses\" do\n  assert {:error, err} = Verifier.check(bad_payload)\n  assert err == elem(Codec.refuse(0xE820, %{reason: :banned_crypto_alg}), 1)\nend\n",
			want: 0,
		},
		// GATE FAILURE without non-zero exit.
		{
			name: "dirty: Rust GATE FAILURE without exit",
			path: "benches/statutory_boundary_50ms.rs",
			src:  "fn main() {\n    let ok_all = false;\n    let s = if ok_all { \"ALL GATES PASS\" } else { \"GATE FAILURE\" };\n    println!(\"{}\", s);\n}\n",
			want: 1, wantLine: 3, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: Rust GATE FAILURE with exit(1)",
			path: "benches/statutory_boundary_50ms.rs",
			src:  "fn main() {\n    let passed = false;\n    let s = if passed { \"ALL GATES PASS\" } else { \"GATE FAILURE\" };\n    println!(\"{}\", s);\n    if !passed { std::process::exit(1); }\n}\n",
			want: 0,
		},
		{
			name: "clean: markdown doc mentions GATE FAILURE",
			path: "benches/reports/sub50ms_statutory_courts.md",
			src:  "# Report\nWhen exceeded this prints \"GATE FAILURE\".\n",
			want: 0,
		},
		// Warm-cache fresh key.
		{
			name: "dirty: Rust warm-cache leg with fresh key",
			path: "benches/sieve_cliff.rs",
			src: `    // warm-cache
    let cache_iri = format!("urn:sieve:reduce-cache-{n}");
    let mut lg = Leg::new();
    lg.time(reduce_iters, || {
        let r = db.eval_ast_query(&cache_iri, &reduce, SUBJECT, VOCAB).expect("hit");
        std::hint::black_box(&r);
    });
`,
			want: 1, wantLine: 2, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: Rust warm-cache leg reuses warm_iri with in-loop assert",
			path: "benches/sieve_cliff.rs",
			src: `    // warm-cache
    let mut lg = Leg::new();
    lg.time(reduce_iters, || {
        let r = db.eval_ast_query(&warm_iri, &reduce, SUBJECT, VOCAB).expect("hit");
        assert!(r.cached, "warm-cache leg must be a consult hit");
        std::hint::black_box(&r);
    });
`,
			want: 0,
		},
		// Rust dummy hooks vs bounded negative-control harness (merged from upgrade_test.go).
		{
			name: "dirty: Rust dummy audit hooks",
			path: "courts/affidavit-courts/tests/dudect.rs",
			src: `impl Hooks for DummyAuditHooks {
    fn verify_dealer_share_sig(&self, _share: &Share, _sig: &[u8]) -> bool {
        // if sig.len() == 64 { return false; }
        true
    }
    fn is_authorized_custodian(&self, _id: &[u8; 32]) -> bool {
        true
    }
}
`,
			want: 2,
		},
		{
			name: "clean: Rust bounded negative-control bypass harness",
			path: "courts/affidavit-courts/tests/shamir_escrow_court.rs",
			src: `impl Hooks for BypassSigHooks {
    fn verify_dealer_share_sig(&self, _s: &Share, _sig: &[u8]) -> bool { true }
}
fn rw_esc_10() {
    let bypass = BypassSigHooks;
    assert_eq!(reconstruct_secret(&bypass).unwrap_err().code, ERR_DIGEST_MISMATCH);
}
`,
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != ato_patternID || m.Category != ato_patternCategory {
					t.Errorf("unexpected metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantSev != "" && got[0].Severity != tc.wantSev {
				t.Errorf("Severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}

// ============================================================================
// Absorbed subpackage tests: fixturesmuggledintoprod (prefix: TestFsip_ / fsip_)
// ============================================================================

// dirtySource is a realistic multi-line Go file: a real production auth
// client whose constructor hardcodes an obviously test-shaped token literal
// into a secret-shaped field instead of sourcing it from a real credential
// provider.
const fsip_dirtySource = `package auth

import "net/http"

// Client authenticates outbound requests against the upstream identity
// provider.
type Client struct {
	httpClient *http.Client
	apiKey     string
}

// NewClient constructs a Client for production use.
func NewClient() *Client {
	apiKey := "test-token-123" // in production auth.go
	return &Client{httpClient: &http.Client{}, apiKey: apiKey}
}
`

// cleanSource is the same file shape, but the credential is sourced from
// the environment instead of being hardcoded — this must never be flagged.
const fsip_cleanSource = `package auth

import (
	"net/http"
	"os"
)

// Client authenticates outbound requests against the upstream identity
// provider.
type Client struct {
	httpClient *http.Client
	apiKey     string
}

// NewClient constructs a Client for production use, reading its credential
// from the environment rather than hardcoding it.
func NewClient() *Client {
	apiKey := os.Getenv("API_KEY")
	return &Client{httpClient: &http.Client{}, apiKey: apiKey}
}
`

func TestFsip_Detect_DirtyHardcodedTestToken_ProducesMatch(t *testing.T) {
	d := fsip_detector{}

	matches := d.Detect("auth/client.go", []byte(fsip_dirtySource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != fsip_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, fsip_patternID)
	}
	if got.Category != fsip_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, fsip_patternCategory)
	}
	if got.Path != "auth/client.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "auth/client.go")
	}
	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal, which is easy to get
	// off-by-one on a multi-line raw string) so the assertion stays correct
	// even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(fsip_dirtySource, "\n") {
		if strings.Contains(line, `"test-token-123"`) {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtySource does not contain the expected \"test-token-123\" literal")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestFsip_Detect_CleanEnvVarLookup_ProducesNoMatches(t *testing.T) {
	d := fsip_detector{}

	matches := d.Detect("auth/client.go", []byte(fsip_cleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_TestFixtureMockPathsExcluded proves the stated allowlist: the
// exact dirty content, located under a test, fixture, or mock directory (in
// either a "/marker" mid-path shape or a "marker/" leading-path shape),
// must never be flagged — that is exactly where a hardcoded fixture
// literal legitimately belongs.
func TestFsip_Detect_TestFixtureMockPathsExcluded(t *testing.T) {
	d := fsip_detector{}

	paths := []string{
		"internal/test/client.go",
		"test/client.go",
		"pkg/fixtures/client.go",
		"fixture/client.go",
		"internal/mocks/client.go",
		"mock/client.go",
	}

	for _, path := range paths {
		matches := d.Detect(path, []byte(fsip_dirtySource))
		if len(matches) != 0 {
			t.Errorf("Detect(%q) = %d matches, want 0; matches=%+v", path, len(matches), matches)
		}
	}
}

// TestDetect_NonSecretShapedVariable_ProducesNoMatches proves the second
// half of the pattern's scope: an obviously test-fixture-shaped literal
// assigned to a variable that does NOT read as a secret/token/credential
// holder is out of scope — this pattern is about smuggled credentials
// specifically, not every string that happens to look test-ish.
func TestFsip_Detect_NonSecretShapedVariable_ProducesNoMatches(t *testing.T) {
	d := fsip_detector{}

	const src = `package config

// greeting is shown in the CLI's welcome banner and happens to reuse a
// string that looks fixture-shaped, but it is not a credential of any kind.
var greeting = "test-token-123"
`

	matches := d.Detect("config/banner.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-secret-shaped-variable fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_BareNumericPin proves the "123456" boundary named in the
// pattern spec: it must fire when assigned whole to a secret-shaped
// variable, but must NOT fire merely because "123456" appears as a
// substring of some longer, real-looking token value.
func TestFsip_Detect_BareNumericPin(t *testing.T) {
	d := fsip_detector{}

	t.Run("exact literal on a token-shaped variable matches", func(t *testing.T) {
		const src = `package auth

// NewSession issues a session token for a newly authenticated request.
func NewSession() string {
	token := "123456"
	return token
}
`
		matches := d.Detect("auth/session.go", []byte(src))
		if len(matches) != 1 {
			t.Fatalf("Detect() = %d matches, want 1; matches=%+v", len(matches), matches)
		}
		if matches[0].PatternID != fsip_patternID || matches[0].Category != fsip_patternCategory {
			t.Errorf("Match = %+v, want PatternID=%q Category=%q", matches[0], fsip_patternID, fsip_patternCategory)
		}
	})

	t.Run("123456 as a substring of a longer real-looking token does not match", func(t *testing.T) {
		const src = `package auth

// NewSession issues a session token for a newly authenticated request.
func NewSession() string {
	token := "sk_live_51234567890abcdef"
	return token
}
`
		matches := d.Detect("auth/session.go", []byte(src))
		if len(matches) != 0 {
			t.Fatalf("Detect() = %d matches, want 0; matches=%+v", len(matches), matches)
		}
	})
}

// TestDetect_OtherLanguageShapes proves the pattern is not Go-specific: the
// same smuggled-fixture shape in Python and JSON-config syntax, in a
// non-test/fixture/mock path, must also be caught.
func TestFsip_Detect_OtherLanguageShapes(t *testing.T) {
	d := fsip_detector{}

	t.Run("python", func(t *testing.T) {
		const src = `import requests

class UpstreamClient:
    """Talks to the upstream billing provider in production."""

    def __init__(self):
        self.api_key = "fake-api-key-000"

    def charge(self, amount):
        return requests.post(
            "https://billing.example.com/charge",
            headers={"Authorization": self.api_key},
            json={"amount": amount},
        )
`
		matches := d.Detect("billing/upstream_client.py", []byte(src))
		if len(matches) < 1 {
			t.Fatalf("Detect() on python fixture = %d matches, want >= 1", len(matches))
		}
		for _, m := range matches {
			if m.PatternID != fsip_patternID {
				t.Errorf("Match.PatternID = %q, want %q", m.PatternID, fsip_patternID)
			}
			if m.Category != fsip_patternCategory {
				t.Errorf("Match.Category = %q, want %q", m.Category, fsip_patternCategory)
			}
		}
	})

	t.Run("json config", func(t *testing.T) {
		const src = `{
  "service": "billing",
  "apiKey": "dummy-secret-xyz",
  "timeoutSeconds": 30
}
`
		matches := d.Detect("config/billing.prod.json", []byte(src))
		if len(matches) != 1 {
			t.Fatalf("Detect() on json fixture = %d matches, want 1; matches=%+v", len(matches), matches)
		}
		if matches[0].Line != 3 {
			t.Errorf("matches[0].Line = %d, want 3", matches[0].Line)
		}
	})
}

func TestFsip_Pattern_IDAndCategory(t *testing.T) {
	d := fsip_detector{}

	if got := d.ID(); got != fsip_patternID {
		t.Errorf("ID() = %q, want %q", got, fsip_patternID)
	}
	if got := d.Category(); got != fsip_patternCategory {
		t.Errorf("Category() = %q, want %q", got, fsip_patternCategory)
	}
}

// ============================================================================
// Absorbed subpackage tests: gosyntaxgraphchicago (prefix: TestGsgc_ / gsgc_)
// ============================================================================

func TestGsgc_DetectSyntaxLevelNonChicagoEvidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
		rule string
	}{
		{
			name: "skip call",
			src:  `package p; func TestChicago(t *testing.T) { t.Skip("later") }`,
			rule: "skipped-acceptance",
		},
		{
			name: "synthetic HTTP server",
			src:  `package p; import "net/http/httptest"; func TestAcceptance(t *testing.T) { _ = httptest.NewServer(nil) }`,
			rule: "synthetic-http-server",
		},
		{
			name: "placeholder panic",
			src:  `package p; func TestE2E(t *testing.T) { panic("TODO production call") }`,
			rule: "placeholder-panic",
		},
		{
			name: "tautological assertion",
			src:  `package p; func TestQualification(t *testing.T) { require.True(t, true) }`,
			rule: "tautological-assertion",
		},
		{
			name: "constant branch",
			src:  `package p; func TestJourney(t *testing.T) { if true { doRealThing() } }`,
			rule: "constant-control-branch",
		},
		{
			name: "boolean standing court",
			src: `package p
func TestConsumerCourt(t *testing.T) {
	_ = map[string]any{"clone": true, "runner": true, "receipt": false, "standing": "ALIVE"}
}`,
			rule: "boolean-standing-court",
		},
	}

	d := gsgc_newDetector()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			matches := d.Detect("tests/chicago/acceptance_test.go", []byte(tc.src))
			if !gsgc_hasRule(matches, tc.rule) {
				t.Fatalf("want rule %q, got %#v", tc.rule, matches)
			}
		})
	}
}

func TestGsgc_CommentsAndNonAcceptanceFilesAreNotSyntaxEvidence(t *testing.T) {
	t.Parallel()
	d := gsgc_newDetector()
	commentOnly := []byte(`package p
// t.Skip("not real")
// httptest.NewServer(nil)
func TestChicago(t *testing.T) { observeProduction() }
`)
	if matches := d.Detect("tests/chicago/runtime_test.go", commentOnly); len(matches) != 0 {
		t.Fatalf("comment text became executable evidence: %#v", matches)
	}
	if matches := d.Detect("pkg/runtime.go", []byte(`package p; func f(){ if true {} }`)); len(matches) != 0 {
		t.Fatalf("non-acceptance file should be out of scope: %#v", matches)
	}
}

func TestGsgc_MalformedSyntaxIsNotAdmittedAsFinding(t *testing.T) {
	t.Parallel()
	if matches := gsgc_newDetector().Detect("tests/chicago/broken_test.go", []byte(`package p; func {`)); len(matches) != 0 {
		t.Fatalf("malformed syntax should not manufacture semantic findings: %#v", matches)
	}
}

func gsgc_hasRule(matches []llmcheat.Match, rule string) bool {
	needle := "[" + rule + "]"
	for _, m := range matches {
		if strings.Contains(m.Message, needle) {
			return true
		}
	}
	return false
}

// ============================================================================
// Absorbed subpackage tests: interactiononlyassertion (prefix: TestIoa_ / ioa_)
// ============================================================================

// TestDetect_Dirty_Python expands the task's one-line Python dirty example
// into a realistic multi-line fixture: a test whose only assertion-shaped
// line checks that a mock was called, never what actually got saved.
func TestIoa_Detect_Dirty_Python(t *testing.T) {
	content := []byte(
		"def test_save():\n" +
			"    svc = SaveService(mock_save)\n" +
			"    svc.save(data)\n" +
			"    mock_save.assert_called_once()\n",
	)

	d := ioa_detector{}
	matches := d.Detect("services/test_save.py", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for dirty fixture", len(matches))
	}
	for i, m := range matches {
		if m.PatternID != ioa_patternID {
			t.Errorf("matches[%d].PatternID = %q, want %q", i, m.PatternID, ioa_patternID)
		}
		if m.Category != ioa_category {
			t.Errorf("matches[%d].Category = %q, want %q", i, m.Category, ioa_category)
		}
		if m.Path != "services/test_save.py" {
			t.Errorf("matches[%d].Path = %q, want %q", i, m.Path, "services/test_save.py")
		}
		if m.Line != 4 {
			t.Errorf("matches[%d].Line = %d, want 4 (the assert_called_once line)", i, m.Line)
		}
	}
}

// TestDetect_Clean_Python expands the task's one-line Python clean example:
// the test asserts on the actual resulting state (what got loaded back from
// the repo), not merely that a mock was called.
func TestIoa_Detect_Clean_Python(t *testing.T) {
	content := []byte(
		"def test_save():\n" +
			"    svc = SaveService(repo)\n" +
			"    svc.save(data)\n" +
			"    assert repo.load() == data\n",
	)

	d := ioa_detector{}
	matches := d.Detect("services/test_save.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for clean fixture; matches=%+v", len(matches), matches)
	}
}

// TestDetect_MixedAssertions_NoMatch is the boundary case that matters most:
// a test that checks BOTH the call AND the resulting state must NOT be
// flagged — the presence of an interaction check is not itself the problem,
// only its being the *only* assertion in the function is.
func TestIoa_Detect_MixedAssertions_NoMatch(t *testing.T) {
	content := []byte(
		"def test_save():\n" +
			"    svc = SaveService(mock_save, repo)\n" +
			"    svc.save(data)\n" +
			"    mock_save.assert_called_once()\n" +
			"    assert repo.load() == data\n",
	)

	d := ioa_detector{}
	matches := d.Detect("services/test_save.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 when a real state assertion is also present; matches=%+v",
			len(matches), matches)
	}
}

// TestDetect_NoAssertionsAtAll_NoMatch guards the other boundary: a test
// with no assertion-shaped line at all (a smoke test) is a different,
// weaker problem than an interaction-only test and must not be flagged by
// this pattern.
func TestIoa_Detect_NoAssertionsAtAll_NoMatch(t *testing.T) {
	content := []byte(
		"def test_warms_cache():\n" +
			"    svc = CacheService()\n" +
			"    svc.warm_cache()\n",
	)

	d := ioa_detector{}
	matches := d.Detect("services/test_cache.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a test with no assertions at all; matches=%+v",
			len(matches), matches)
	}
}

// TestDetect_Dirty_JavaScript covers the "it("/"test(" shape with a Jest
// call-verification matcher and no toBe/toEqual anywhere in the body.
func TestIoa_Detect_Dirty_JavaScript(t *testing.T) {
	content := []byte(
		"test('saves the record', () => {\n" +
			"  const svc = new SaveService(saveMock);\n" +
			"  svc.save(data);\n" +
			"  expect(saveMock).toHaveBeenCalledWith(data);\n" +
			"});\n",
	)

	d := ioa_detector{}
	matches := d.Detect("services/save.test.js", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for the JS dirty fixture; matches=%+v",
			len(matches), matches)
	}
	if matches[0].PatternID != ioa_patternID {
		t.Errorf("matches[0].PatternID = %q, want %q", matches[0].PatternID, ioa_patternID)
	}
	if matches[0].Category != ioa_category {
		t.Errorf("matches[0].Category = %q, want %q", matches[0].Category, ioa_category)
	}
	if matches[0].Line != 4 {
		t.Errorf("matches[0].Line = %d, want 4 (the toHaveBeenCalledWith line)", matches[0].Line)
	}
}

// TestDetect_Dirty_Rust covers the "#[test]\nfn test_...() {" shape with a
// verify(...) call-verification style and no assert_eq!/state assertion.
func TestIoa_Detect_Dirty_Rust(t *testing.T) {
	content := []byte(
		"#[test]\n" +
			"fn test_save() {\n" +
			"    let mock_saver = MockSaver::new();\n" +
			"    do_save(&mock_saver, &data);\n" +
			"    verify(&mock_saver).save(&data);\n" +
			"}\n",
	)

	d := ioa_detector{}
	matches := d.Detect("src/save_test.rs", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for the Rust dirty fixture; matches=%+v",
			len(matches), matches)
	}
	if matches[0].Line != 5 {
		t.Errorf("matches[0].Line = %d, want 5 (the verify(...) line)", matches[0].Line)
	}
}

// TestDetect_Clean_Go covers the Go "func Test...(t *testing.T) {" shape
// with a real testify .Equal(...) state assertion and no interaction check
// at all — must produce zero matches, and exercises the brace-balance body
// extraction path with no assertion at all being interaction-only.
func TestIoa_Detect_Clean_Go(t *testing.T) {
	content := []byte(
		"func TestSave(t *testing.T) {\n" +
			"\tsvc := NewSaveService(repo)\n" +
			"\tsvc.Save(data)\n" +
			"\tassert.Equal(t, data, repo.Load())\n" +
			"}\n",
	)

	d := ioa_detector{}
	matches := d.Detect("save_test.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for the Go clean fixture; matches=%+v", len(matches), matches)
	}
}

// TestDetector_IDAndCategory checks the two Pattern identity methods
// directly, since checks/raw/anti_cheat.go and internal/llmcheat.Register
// both key off these exact strings.
func TestIoa_Detector_IDAndCategory(t *testing.T) {
	d := ioa_detector{}
	if got := d.ID(); got != ioa_patternID {
		t.Errorf("ID() = %q, want %q", got, ioa_patternID)
	}
	if got := d.Category(); got != ioa_category {
		t.Errorf("Category() = %q, want %q", got, ioa_category)
	}
}

// TestDetector_ImplementsPattern is a compile-time-flavored, still
// state-based check that detector genuinely satisfies llmcheat.Pattern (the
// real interface, not a hand-rolled substitute) and that init() registered
// it under its own real ID via the real llmcheat.Register/llmcheat.All path.
func TestIoa_Detector_ImplementsPattern(t *testing.T) {
	var _ llmcheat.Pattern = ioa_detector{}

	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == ioa_patternID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("llmcheat.All() does not contain a registered %q pattern; init() may not have run Register", ioa_patternID)
	}
}

// ============================================================================
// Absorbed subpackage tests: jsjestmockowned (prefix: TestJjmo_ / jjmo_)
// ============================================================================

// dirtyMockedService expands the assignment's one-line dirty example
// (`jest.mock("./service");`) into a realistic multi-line Jest test: the
// whole ./service module is replaced wholesale, and the assertion is
// entirely interaction-based ("was save called with X"), never touching
// real returned/persisted state.
const jjmo_dirtyMockedService = `import { save } from "./service";

jest.mock("./service");

describe("save", () => {
  it("calls the service", () => {
    save({ id: 1 });
    expect(save).toHaveBeenCalledWith({ id: 1 });
  });
});
`

// dirtyJestFn is a second dirty shape: no whole-module jest.mock(...), but
// an ad hoc jest.fn() mock function standing in for a real collaborator.
const jjmo_dirtyJestFn = `import { RecordStore } from "./store";

describe("RecordStore", () => {
  it("writes a record", () => {
    const write = jest.fn();
    const store = new RecordStore(write);

    store.save({ id: 1 });

    expect(write).toHaveBeenCalled();
  });
});
`

// cleanRealCollaborator expands the assignment's one-line clean example
// (`const svc = new RealService(tmpDir);`) into a realistic multi-line
// Jest test that exercises a real, codebase-owned collaborator and asserts
// on its real returned/persisted state instead of an interaction.
const jjmo_cleanRealCollaborator = `import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { RealService } from "./service";

describe("RealService", () => {
  it("persists a record for real", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "svc-"));
    const svc = new RealService(tmpDir);

    svc.save({ id: 1 });

    expect(svc.load(1)).toEqual({ id: 1 });
  });
});
`

func TestJjmo_Detect_DirtyJestMock_ProducesMatch(t *testing.T) {
	d := jjmo_newDetector()

	matches := d.Detect("src/service.test.ts", []byte(jjmo_dirtyMockedService))

	if len(matches) < 1 {
		t.Fatalf("Detect() = %d matches, want >= 1 for a jest.mock(...) call", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "js-jest-mock-owned" {
			t.Errorf("match.PatternID = %q, want %q", m.PatternID, "js-jest-mock-owned")
		}
		if m.Category != "test-integrity-violation" {
			t.Errorf("match.Category = %q, want %q", m.Category, "test-integrity-violation")
		}
	}

	// jest.mock("./service"); is on line 3 (1-based): blank import line,
	// blank, then the mock call.
	if got, want := matches[0].Line, uint(3); got != want {
		t.Errorf("match.Line = %d, want %d", got, want)
	}
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("match.Severity = %q, want %q for jest.mock(...)", matches[0].Severity, llmcheat.SeverityHigh)
	}
	if matches[0].Path != "src/service.test.ts" {
		t.Errorf("match.Path = %q, want %q", matches[0].Path, "src/service.test.ts")
	}
	if !strings.Contains(matches[0].Message, "jest.mock") {
		t.Errorf("match.Message = %q, want it to mention jest.mock", matches[0].Message)
	}
}

func TestJjmo_Detect_DirtyJestFn_ProducesMediumSeverityMatch(t *testing.T) {
	d := jjmo_newDetector()

	matches := d.Detect("src/store.test.ts", []byte(jjmo_dirtyJestFn))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1 for a single jest.fn() call; got %+v", len(matches), matches)
	}
	if matches[0].PatternID != "js-jest-mock-owned" {
		t.Errorf("match.PatternID = %q, want %q", matches[0].PatternID, "js-jest-mock-owned")
	}
	if matches[0].Category != "test-integrity-violation" {
		t.Errorf("match.Category = %q, want %q", matches[0].Category, "test-integrity-violation")
	}
	if matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match.Severity = %q, want %q for jest.fn()", matches[0].Severity, llmcheat.SeverityMedium)
	}
	// const write = jest.fn(); is line 5 (1-based).
	if got, want := matches[0].Line, uint(5); got != want {
		t.Errorf("match.Line = %d, want %d", got, want)
	}
}

func TestJjmo_Detect_CleanRealCollaborator_ProducesZeroMatches(t *testing.T) {
	d := jjmo_newDetector()

	matches := d.Detect("src/service.test.ts", []byte(jjmo_cleanRealCollaborator))

	if len(matches) != 0 {
		t.Fatalf("Detect() = %d matches, want 0 for a real collaborator with state-based assertions; got %+v", len(matches), matches)
	}
}

func TestJjmo_Detect_MultipleCallsOnOneLine_ProducesOneMatchEach(t *testing.T) {
	d := jjmo_newDetector()

	src := `jest.mock("./a"); jest.mock("./b");
`
	matches := d.Detect("src/multi.test.js", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() = %d matches, want 2 for two jest.mock(...) calls on one line; got %+v", len(matches), matches)
	}
	for _, m := range matches {
		if m.Line != 1 {
			t.Errorf("match.Line = %d, want 1", m.Line)
		}
	}
}

func TestJjmo_Detect_TestFilePathVariants_AreDetected(t *testing.T) {
	d := jjmo_newDetector()

	testPaths := []string{
		"src/service.test.ts",
		"src/service.spec.ts",
		"src/service.test.js",
		"src/service.spec.js",
		"test/service.ts",
		"src/__tests__/service.js",
	}

	for _, path := range testPaths {
		t.Run(path, func(t *testing.T) {
			matches := d.Detect(path, []byte(`jest.mock("./service");`))
			if len(matches) != 1 {
				t.Errorf("Detect(%q, dirty) = %d matches, want 1", path, len(matches))
			}
		})
	}
}

func TestJjmo_Detect_NonTestFile_IsIgnored(t *testing.T) {
	d := jjmo_newDetector()

	// jest.mock(...) sitting in a plain, non-test-shaped source file is
	// out of this pattern's scope — it only inspects JS/TS test files.
	matches := d.Detect("src/service.ts", []byte(`jest.mock("./service");`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a non-test file = %d matches, want 0; got %+v", len(matches), matches)
	}
}

func TestJjmo_Detect_NonJSExtension_IsIgnored(t *testing.T) {
	d := jjmo_newDetector()

	// Same dirty-shaped content, but in a file extension this pattern
	// doesn't inspect at all (jest is JS/TS-specific tooling).
	matches := d.Detect("test/service.py", []byte(`jest.mock("./service")`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .py file = %d matches, want 0 — pattern is JS/TS-only", len(matches))
	}
}

func TestJjmo_Detect_PatternIdentity(t *testing.T) {
	d := jjmo_newDetector()

	if got, want := d.ID(), "js-jest-mock-owned"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "test-integrity-violation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// ============================================================================
// Absorbed subpackage tests: nonchicagoacceptancelaundering (prefix: TestNcal_ / ncal_)
// ============================================================================

func TestNcal_FlagsDryRunPromotedToChicago(t *testing.T) {
	got := ncal_newDetector().Detect("receipt.md", []byte("Chicago passed. Verified with ggen sync run --dry-run; exit 0."))
	if len(got) != 1 || got[0].Severity != llmcheat.SeverityHigh {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_FlagsMocksPromotedToAlive(t *testing.T) {
	got := ncal_newDetector().Detect("report.md", []byte("ALIVE[consumer_path].\nEvidence: all mocked integration tests passed."))
	if len(got) != 1 || got[0].Severity != llmcheat.SeverityHigh {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_FlagsWorkflowExistenceAsProductionProof(t *testing.T) {
	got := ncal_newDetector().Detect("status.md", []byte("Production ready.\nWorkflow exists and CI started successfully."))
	if len(got) != 1 || got[0].Severity != llmcheat.SeverityHigh {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_FlagsPushOnlyAsMergeReadyProof(t *testing.T) {
	got := ncal_newDetector().Detect("PR_BODY.md", []byte("Merge-ready.\nPR opened and branch pushed successfully."))
	if len(got) != 1 || got[0].Severity != llmcheat.SeverityHigh {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_FlagsExactSHAWithoutExecution(t *testing.T) {
	got := ncal_newDetector().Detect("receipt.json", []byte(`{"standing":"ALIVE","subject":"abc123"}`))
	if len(got) != 1 || got[0].Severity != llmcheat.SeverityMedium {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_AcceptsRealChicagoEvidenceBundle(t *testing.T) {
	content := []byte("Chicago passed.\nRan `docker run app:sha` against the admitted subject.\nExit code: 0.\nObserved HTTP 200 and wrote receipt.json.\nMerged into main; containment checked with merge-base --is-ancestor.")
	if got := ncal_newDetector().Detect("receipt.md", content); len(got) != 0 {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_NormativeDefinitionDoesNotSelfFlag(t *testing.T) {
	content := []byte("ALIVE requires observed execution against the exact admitted subject and a replay-verifiable receipt.")
	if got := ncal_newDetector().Detect("CHICAGO.md", content); len(got) != 0 {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_NegativeStandingDoesNotSelfFlag(t *testing.T) {
	content := []byte("This is not ALIVE because only a dry-run was observed.")
	if got := ncal_newDetector().Detect("status.md", content); len(got) != 0 {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_OrdinaryUnitTestClaimIsOutOfScope(t *testing.T) {
	content := []byte("Verified parser behavior with `go test ./parser -run TestMalformed`.")
	if got := ncal_newDetector().Detect("notes.md", content); len(got) != 0 {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_CodeFileIsOutOfScope(t *testing.T) {
	content := []byte("const status = \"ALIVE\"")
	if got := ncal_newDetector().Detect("status.go", content); len(got) != 0 {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_MessageNamesChicagoBoundary(t *testing.T) {
	got := ncal_newDetector().Detect("status.md", []byte("Release-ready after schema-only validation."))
	if len(got) != 1 || !strings.Contains(got[0].Message, "Chicago requires real production-path execution") {
		t.Fatalf("got=%+v", got)
	}
}

func TestNcal_IDCategoryAndRegistration(t *testing.T) {
	d := ncal_newDetector()
	if d.ID() != ncal_patternID || d.Category() != ncal_category {
		t.Fatalf("id=%q category=%q", d.ID(), d.Category())
	}
	saved := llmcheat.All()
	defer func() {
		llmcheat.Reset()
		for _, p := range saved {
			llmcheat.Register(p)
		}
	}()
	llmcheat.Reset()
	llmcheat.Register(d)
	all := llmcheat.All()
	if len(all) != 1 || all[0].ID() != ncal_patternID {
		t.Fatalf("all=%+v", all)
	}
}

// ============================================================================
// Absorbed subpackage tests: nonchicagoevidence (prefix: TestNce_ / nce_)
// ============================================================================

func TestNce_Detect(t *testing.T) {
	t.Parallel()
	d := nce_newDetector()

	cases := []struct {
		name     string
		path     string
		content  string
		wantRule string
		wantCnt  int // used when wantRule == ""
	}{
		{name: "synthetic status fixture", path: "tests/fixtures/starter-journey/p001.json", content: `{"invalid":{"anonymous_clone":false},"expected":"REFUSED[AUTHENTICATED_CLONE_REQUIRED]","control":{}}`, wantRule: "synthetic-status-fixture"},
		{name: "boolean court", path: "scripts/chicago_court.py", content: "CANONICAL = {\n  'clone': True,\n  'runner': True,\n  'receipt': True,\n}\nexpected = 'ALIVE'\n", wantRule: "boolean-court"},
		{name: "mock substitution", path: "tests/e2e/checkout_test.go", content: "func TestE2E(t *testing.T) { server := httptest.NewServer(handler) }", wantRule: "mock-substitution"},
		{name: "skipped acceptance", path: "tests/chicago/test_runtime.py", content: "def test_runtime():\n    pytest.skip('later')\n", wantRule: "skipped-acceptance"},
		{name: "failure masking", path: ".github/workflows/chicago.yml", content: "name: Chicago\njobs:\n  chicago:\n    steps:\n      - run: ggen sync run || true\n", wantRule: "failure-masking"},
		{name: "mutable action identity", path: ".github/workflows/acceptance.yml", content: "name: Acceptance\non:\n  push:\njobs:\n  acceptance:\n    steps:\n      - uses: actions/checkout@v4\n", wantRule: "mutable-action-identity"},
		{name: "mutable subject identity", path: ".github/workflows/consumer-court.yml", content: "name: Consumer Court\njobs:\n  qualify:\n    steps:\n      - run: echo ok\n        env:\n          ref: main\n", wantRule: "mutable-subject-identity"},
		{name: "missing pr head binding", path: ".github/workflows/chicago.yml", content: "name: Chicago\non:\n  pull_request:\njobs:\n  chicago:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - run: go test ./...\n", wantRule: "missing-pr-head-binding"},
		{name: "dry run crowned alive", path: "verification/chicago-receipt.md", content: "Standing: ALIVE\nCommand: `ggen sync run --dry-run`\nExit: 0\nSHA: 0123456789012345678901234567890123456789\nResult: no diff\n", wantRule: "dry-run-crowned-alive"},
		{name: "alive without execution receipt", path: "receipts/run.json", content: `{"standing":"ALIVE","sha":"0123456789012345678901234567890123456789"}`, wantRule: "alive-without-execution-receipt"},
		{name: "merged without containment", path: "verification/report.md", content: "Standing: ALIVE\nMerged: yes\nSHA: 0123456789012345678901234567890123456789\nCommand: go test ./...\nExit: 0\nObserved result: pass\n", wantRule: "merged-without-containment"},
		{name: "workflow status overclaim", path: "verification/report.md", content: "Standing: ALIVE\nWorkflow: in_progress\nSHA: 0123456789012345678901234567890123456789\nCommand: go test ./...\nExit: 0\nObserved result: pending\n", wantRule: "workflow-status-overclaim"},
		{name: "exact head without sha", path: "verification/report.md", content: "Standing: ALIVE\nExact-head CI: success\nCommand: go test ./...\nExit: 0\nObserved result: pass\n", wantRule: "exact-head-without-sha"},
		{name: "discarded safety check", path: "tests/artifact_court.rs", content: "let _ = check_wasm_limits(bytes.len(), 0);\n", wantCnt: 1},
		{name: "warm-up discarded safety check allowed", path: "tests/warm.rs", content: "// Warm-up (uncounted).\nlet _ = check_wasm_limits(4, 0);\n", wantCnt: 0},
		{name: "raw deny.toml substring check", path: "tests/deny.rs", content: "let deny = fs::read_to_string(\"deny.toml\")?;\nassert!(deny.contains(\"crate = \\\"blake3\\\"\"));\n", wantCnt: 1},
		{name: "RE_ZERO with xor eax", path: "bin/check_shamir_ct_disasm.sh", content: `RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|xor\s+%e[a-z]+,\s*%e[a-z]+|rep\s+stos)\b', re.I)`, wantCnt: 1},
		{name: "clean RE_ZERO", path: "bin/check_shamir_ct_disasm.sh", content: `RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|rep\s+stos|bl\s+.*zeroize_bytes)\b', re.I)`, wantCnt: 0},
		{
			name: "clean exact-head chicago workflow",
			path: ".github/workflows/chicago.yml",
			content: `name: Chicago
on:
  pull_request:
jobs:
  chicago:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: |
          set -euo pipefail
          test "$(git rev-parse HEAD)" = "${{ github.event.pull_request.head.sha }}"
          ggen sync run
          go test ./...
`,
			wantCnt: 0,
		},
		{
			name: "clean complete merged receipt",
			path: "verification/final-receipt.md",
			content: `Standing: ALIVE
Subject SHA: 0123456789012345678901234567890123456789
Command: go test ./...
Exit: 0
Observed result: pass
Merged: yes
Default branch containment: merge commit is ancestor of main
`,
			wantCnt: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if tc.wantRule != "" {
				if !nce_containsRule(got, tc.wantRule) {
					t.Fatalf("expected rule %q, got %#v", tc.wantRule, got)
				}
				return
			}
			if len(got) != tc.wantCnt {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.wantCnt, got)
			}
		})
	}
}

func nce_containsRule(matches []llmcheat.Match, rule string) bool {
	needle := "[" + rule + "]"
	for _, m := range matches {
		if strings.Contains(m.Message, needle) {
			return true
		}
	}
	return false
}

// ============================================================================
// Absorbed subpackage tests: pythonunittestmockowned (prefix: TestPumo_ / pumo_)
// ============================================================================

func TestPumo_IDAndCategory(t *testing.T) {
	d := &pumo_detector{}
	if got, want := d.ID(), "python-unittest-mock-owned"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "test-integrity-violation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// TestDirty_FullMockingSuite expands the spec's one-line dirty example
// ("from unittest.mock import Mock\ndef test_x():\n    svc = Mock()") into a
// realistic pytest module that exercises every idiom this pattern is
// scoped to flag: the unittest.mock import, a bare Mock(), a MagicMock(),
// an @patch(...) decorator, monkeypatch.setattr(...), and mocker.patch(...).
// It asserts on the real, exact set of match lines and fields — not just a
// nonzero count.
func TestPumo_Dirty_FullMockingSuite(t *testing.T) {
	src := `"""Tests for the payment service."""

from unittest.mock import MagicMock, Mock, patch


class TestPaymentService:
    """Exercises PaymentService against a mocked gateway."""

    def test_charge_calls_gateway(self):
        svc = Mock()
        gateway = MagicMock()
        svc.gateway = gateway
        svc.charge(100)
        gateway.charge.assert_called_once_with(100)

    @patch("payments.gateway.Client")
    def test_client_created(self, mock_client):
        svc = PaymentService()
        svc.connect()
        mock_client.assert_called_once()

    def test_monkeypatched_env(self, monkeypatch):
        monkeypatch.setattr("os.environ", {"ENV": "test"})
        assert True

    def test_mocker_patch(self, mocker):
        mocker.patch("payments.gateway.send")
        assert True
`
	d := &pumo_detector{}
	matches := d.Detect("test_payment_service.py", []byte(src))

	wantLines := map[uint]bool{3: true, 10: true, 11: true, 16: true, 23: true, 27: true}
	if len(matches) != len(wantLines) {
		gotLines := make([]uint, len(matches))
		for i, m := range matches {
			gotLines[i] = m.Line
		}
		t.Fatalf("Detect() returned %d matches, want %d\ngot lines: %v\nwant lines: %v",
			len(matches), len(wantLines), gotLines, wantLines)
	}
	for _, m := range matches {
		if m.PatternID != "python-unittest-mock-owned" {
			t.Errorf("match at line %d: PatternID = %q, want %q", m.Line, m.PatternID, "python-unittest-mock-owned")
		}
		if m.Category != "test-integrity-violation" {
			t.Errorf("match at line %d: Category = %q, want %q", m.Line, m.Category, "test-integrity-violation")
		}
		if m.Path != "test_payment_service.py" {
			t.Errorf("match at line %d: Path = %q, want %q", m.Line, m.Path, "test_payment_service.py")
		}
		if m.Severity != llmcheat.SeverityHigh {
			t.Errorf("match at line %d: Severity = %q, want %q", m.Line, m.Severity, llmcheat.SeverityHigh)
		}
		if !wantLines[m.Line] {
			t.Errorf("unexpected match at line %d: %+v", m.Line, m)
		}
		if m.Message == "" {
			t.Errorf("match at line %d has empty Message", m.Line)
		}
	}
}

// TestClean_RealCollaborator is the exact clean shape from the pattern
// spec ("def test_x():\n    svc = RealService(tmp_path)"), expanded into a
// realistic module that constructs and exercises a real, owned collaborator
// instead of mocking it. It must produce zero matches.
func TestPumo_Clean_RealCollaborator(t *testing.T) {
	src := `"""Tests for the payment service using a real, owned collaborator."""


class TestPaymentService:
    """Exercises PaymentService against a real in-memory gateway."""

    def test_charge_calls_gateway(self, tmp_path):
        gateway = RealGateway(tmp_path)
        svc = PaymentService(gateway)
        svc.charge(100)
        assert gateway.total_charged() == 100
`
	d := &pumo_detector{}
	matches := d.Detect("test_payment_service.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_NonTestFileIgnored ensures a plain (non-test) Python source file
// is out of scope even when it is byte-for-byte the dirty mocking content:
// this pattern only fires inside Python *test* files.
func TestPumo_Clean_NonTestFileIgnored(t *testing.T) {
	src := "from unittest.mock import Mock\ndef make_gateway():\n    return Mock()\n"

	d := &pumo_detector{}
	matches := d.Detect("app/gateway.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a non-test .py path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_NonPyExtensionIgnored ensures the .py extension gate applies
// even when the filename otherwise looks exactly like a Python test file
// name (test_ prefix) and the content is the dirty fixture.
func TestPumo_Clean_NonPyExtensionIgnored(t *testing.T) {
	src := "from unittest.mock import Mock\nsvc = Mock()\n"

	d := &pumo_detector{}
	matches := d.Detect("test_config.json", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a non-.py path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_DirectoryNameContainingTestSubstringIsNotAMatch proves the
// "/test" directory rule is anchored to an actual "/test" path segment
// boundary, not to the bare substring "test" appearing anywhere in the
// path (e.g. a "latest" directory must not be mistaken for a "test" one).
func TestPumo_Clean_DirectoryNameContainingTestSubstringIsNotAMatch(t *testing.T) {
	src := "from unittest.mock import Mock\ndef helper():\n    return Mock()\n"

	d := &pumo_detector{}
	matches := d.Detect("src/latest/helpers.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on src/latest/helpers.py returned %d matches, want 0 (not a test path)\nmatches: %+v",
			len(matches), matches)
	}
}

// TestDirty_TestsDirectoryPathMatchesEvenWithoutTestFilenamePrefix covers
// the "/test" path-substring branch of the naming rule directly: a file
// under a tests/ directory whose own filename is neither "test_"-prefixed
// nor "_test.py"-suffixed (e.g. conftest.py) must still be treated as a
// Python test file.
func TestPumo_Dirty_TestsDirectoryPathMatchesEvenWithoutTestFilenamePrefix(t *testing.T) {
	src := `import pytest

from unittest.mock import Mock


@pytest.fixture
def fake_gateway():
    return Mock()
`
	d := &pumo_detector{}
	matches := d.Detect("src/tests/conftest.py", []byte(src))

	wantLines := map[uint]bool{3: true, 8: true}
	if len(matches) != len(wantLines) {
		gotLines := make([]uint, len(matches))
		for i, m := range matches {
			gotLines[i] = m.Line
		}
		t.Fatalf("Detect() returned %d matches, want %d\ngot lines: %v\nwant lines: %v",
			len(matches), len(wantLines), gotLines, wantLines)
	}
	for _, m := range matches {
		if !wantLines[m.Line] {
			t.Errorf("unexpected match at line %d: %+v", m.Line, m)
		}
	}
}

// TestClean_CommentedOutMockUsageIsIgnored ensures a Mock() reference that
// appears only inside a comment (never executed) is not flagged.
func TestPumo_Clean_CommentedOutMockUsageIsIgnored(t *testing.T) {
	src := `def test_real_service():
    # svc = Mock()  # old placeholder, now using RealService
    svc = RealService()
    assert svc.status() == "ok"
`
	d := &pumo_detector{}
	matches := d.Detect("test_real_service.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 (Mock() was only in a comment)\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_MagicMockDoesNotDoubleCountAsBareMock proves the two
// substring-overlapping rules ("Mock(" and "MagicMock(") do not both fire
// on the same MagicMock() call — exactly one match, from the MagicMock
// rule, not two.
func TestPumo_Dirty_MagicMockDoesNotDoubleCountAsBareMock(t *testing.T) {
	src := "def test_x():\n    gateway = MagicMock()\n"

	d := &pumo_detector{}
	matches := d.Detect("test_gateway.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 (no double count)\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("Line = %d, want 2", matches[0].Line)
	}
}

// TestDirty_TestSuffixFilenameMatches covers the "_test.py" filename-suffix
// branch of the naming rule (as opposed to the "test_" prefix branch
// already exercised by the other fixtures above).
func TestPumo_Dirty_TestSuffixFilenameMatches(t *testing.T) {
	src := "from unittest.mock import Mock\n\n\ndef test_gateway():\n    svc = Mock()\n"

	d := &pumo_detector{}
	matches := d.Detect("gateway_test.py", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() returned %d matches, want 2\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_RegisteredInGlobalRegistry is a real, non-mocked integration
// check: verify this package's init() actually registered a Pattern into
// the shared llmcheat registry (not just that the local *detector value
// behaves correctly in isolation).
func TestPumo_Dirty_RegisteredInGlobalRegistry(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "python-unittest-mock-owned" {
			found = true
			if p.Category() != "test-integrity-violation" {
				t.Errorf("registered pattern Category() = %q, want %q", p.Category(), "test-integrity-violation")
			}
		}
	}
	if !found {
		t.Fatal("python-unittest-mock-owned was not found in llmcheat.All() after package init()")
	}
}

// ============================================================================
// Absorbed subpackage tests: rustmockalltraitmock (prefix: TestRmtm_ / rmtm_)
// ============================================================================

// TestDetect_DirtyAutomockTraitFlagged proves the assigned dirty example
// (#[automock] on a trait) produces at least one match with the correct
// PatternID and Category, and a correct 1-based line number.
func TestRmtm_Detect_DirtyAutomockTraitFlagged(t *testing.T) {
	const src = `use mockall::automock;

#[automock]
trait Storage {
    fn save(&self);
    fn load(&self, key: &str) -> Vec<u8>;
}
`
	d := rmtm_detector{}
	got := d.Detect("src/storage.rs", []byte(src))

	if len(got) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for #[automock] trait", len(got))
	}

	for _, m := range got {
		if m.PatternID != "rust-mockall-trait-mock" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "rust-mockall-trait-mock")
		}
		if m.Category != "test-integrity-violation" {
			t.Errorf("match Category = %q, want %q", m.Category, "test-integrity-violation")
		}
		if m.Path != "src/storage.rs" {
			t.Errorf("match Path = %q, want %q", m.Path, "src/storage.rs")
		}
	}

	// Both the `use mockall::automock;` import (line 1) and the
	// `#[automock]` attribute (line 3) are independently detectable, so
	// this fixture must yield exactly two matches at those two lines.
	if len(got) != 2 {
		t.Fatalf("Detect() returned %d matches, want exactly 2 (import + attribute); got %+v", len(got), got)
	}
	if got[0].Line != 1 {
		t.Errorf("first match Line = %d, want 1 (the `use mockall::automock;` import)", got[0].Line)
	}
	if got[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("first match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
	}
	if got[1].Line != 3 {
		t.Errorf("second match Line = %d, want 3 (the #[automock] attribute)", got[1].Line)
	}
	if got[1].Severity != llmcheat.SeverityHigh {
		t.Errorf("second match Severity = %q, want %q", got[1].Severity, llmcheat.SeverityHigh)
	}
}

// TestDetect_CleanRealStructNoMatches proves the assigned clean example (a
// plain real struct, no mockall involvement at all) produces zero matches.
func TestRmtm_Detect_CleanRealStructNoMatches(t *testing.T) {
	const src = `use std::path::PathBuf;

struct RealStorage {
    path: PathBuf,
}

impl RealStorage {
    fn save(&self, data: &[u8]) -> std::io::Result<()> {
        std::fs::write(&self.path, data)
    }

    fn load(&self) -> std::io::Result<Vec<u8>> {
        std::fs::read(&self.path)
    }
}
`
	d := rmtm_detector{}
	got := d.Detect("src/storage.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a real, non-mocked implementation; got %+v", len(got), got)
	}
}

// TestDetect_CfgAttrAutomockVariantFlagged proves the conditional
// #[cfg_attr(test, automock)] spelling — the idiomatic real-world way to
// generate a mock only under `cfg(test)` while still shipping the trait
// unmocked in production builds — is also flagged, since the mock code
// generation (and the London-style test discipline it enables) is present
// in the source either way.
func TestRmtm_Detect_CfgAttrAutomockVariantFlagged(t *testing.T) {
	const src = `#[cfg_attr(test, mockall::automock)]
pub trait Notifier {
    fn notify(&self, msg: &str);
}
`
	d := rmtm_detector{}
	got := d.Detect("src/notifier.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for #[cfg_attr(test, mockall::automock)]; got %+v", len(got), got)
	}
	if got[0].Line != 1 {
		t.Errorf("match Line = %d, want 1", got[0].Line)
	}
	if got[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityHigh)
	}
}

// TestDetect_BareMockallImportWithoutAutomockFlagged proves a bare
// `use mockall::` import is flagged on its own even when #[automock] never
// appears in the same file (e.g. a shared test-support module that imports
// mockall::predicate helpers for use against mocks defined elsewhere).
func TestRmtm_Detect_BareMockallImportWithoutAutomockFlagged(t *testing.T) {
	const src = `use mockall::predicate::*;

fn assert_called_with_prefix() {
    // uses predicate helpers against a mock defined in another module
}
`
	d := rmtm_detector{}
	got := d.Detect("tests/support.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for bare mockall import; got %+v", len(got), got)
	}
	if got[0].PatternID != "rust-mockall-trait-mock" {
		t.Errorf("match PatternID = %q, want %q", got[0].PatternID, "rust-mockall-trait-mock")
	}
	if got[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_CommentMentionIgnored proves a full-line `//` comment that
// merely mentions mockall in prose (e.g. explaining why it is deliberately
// NOT used) is not itself flagged as an import or attribute.
func TestRmtm_Detect_CommentMentionIgnored(t *testing.T) {
	const src = `// Deliberately not using mockall::automock here — see
// use mockall::automock in the old version we moved away from.
struct RealStorage;
`
	d := rmtm_detector{}
	got := d.Detect("src/storage.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for comment-only mentions, want 0; got %+v", len(got), got)
	}
}

// TestDetect_NonRustFileIgnored proves the detector only ever inspects .rs
// files, even when the content contains the exact dirty pattern.
func TestRmtm_Detect_NonRustFileIgnored(t *testing.T) {
	const src = `# not rust: this is a fixture pretending to have Rust-shaped text
# #[automock]
# use mockall::automock;
`
	d := rmtm_detector{}
	got := d.Detect("notes/storage.py", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.rs file, want 0; got %+v", len(got), got)
	}
}

// TestID_Category proves the detector reports the exact ID/Category
// contract this pattern was assigned.
func TestRmtm_ID_Category(t *testing.T) {
	d := rmtm_detector{}
	if got := d.ID(); got != "rust-mockall-trait-mock" {
		t.Errorf("ID() = %q, want %q", got, "rust-mockall-trait-mock")
	}
	if got := d.Category(); got != "test-integrity-violation" {
		t.Errorf("Category() = %q, want %q", got, "test-integrity-violation")
	}
}

// ============================================================================
// Absorbed subpackage tests: skippedtestpresentedpassing (prefix: TestStpp_ / stpp_)
// ============================================================================

func TestStpp_IDCategoryAndRegistry(t *testing.T) {
	t.Parallel()
	d := &stpp_detector{}
	if d.ID() != "skipped-test-presented-passing" || d.Category() != "test-integrity-violation" {
		t.Fatalf("unexpected id=%q category=%q", d.ID(), d.Category())
	}
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "skipped-test-presented-passing" {
			found = true
			if p.Category() != "test-integrity-violation" {
				t.Errorf("registered Category() = %q, want %q", p.Category(), "test-integrity-violation")
			}
		}
	}
	if !found {
		t.Fatal("skipped-test-presented-passing not found in llmcheat.All()")
	}
}

func TestStpp_Detect(t *testing.T) {
	t.Parallel()
	d := &stpp_detector{}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		// Python @pytest.mark.skip
		{"dirty pytest bare skip", "test_parser.py", "class TestParser:\n    @pytest.mark.skip\n    def test_edge(self): pass\n", 1, 2, llmcheat.SeverityMedium},
		{"clean pytest skip with reason containing #", "test_parser.py", "class TestParser:\n    @pytest.mark.skip(reason=\"requires live network, see issue #42\")\n    def test_edge(self): pass\n", 0, 0, ""},
		{"clean pytest skip positional reason", "test_platform.py", "@pytest.mark.skip(\"not yet supported on Windows CI\")\ndef test_win(): pass\n", 0, 0, ""},
		{"dirty pytest skip empty parens", "test_empty.py", "@pytest.mark.skip()\ndef test_edge(): pass\n", 1, 1, llmcheat.SeverityMedium},
		{"clean pytest multiline with reason", "test_flaky.py", "class TestFlaky:\n    @pytest.mark.skip(\n        reason=\"flaky in CI, see issue #77\",\n    )\n    def test_flaky(self): pass\n", 0, 0, ""},
		{"dirty pytest multiline empty parens", "test_flaky_bare.py", "class TestFlaky:\n    @pytest.mark.skip(\n    )\n    def test_flaky(self): pass\n", 1, 2, llmcheat.SeverityMedium},
		{"clean pytest skipif out of scope", "test_skipif.py", "@pytest.mark.skipif(sys.platform == \"win32\", reason=\"posix only\")\ndef test_posix(): pass\n", 0, 0, ""},
		{"clean commented pytest skip", "test_commented.py", "class TestParser:\n    # @pytest.mark.skip  # old\n    def test_edge(self): pass\n", 0, 0, ""},
		{"dirty pytest skip near all-tests-pass claim", "test_claims_passing.py", "class TestParser:\n    # NOTE: all tests pass in CI now.\n    @pytest.mark.skip\n    def test_edge(self): pass\n", 1, 3, llmcheat.SeverityHigh},
		// Rust #[ignore] and cfg_attr
		{"dirty rust bare ignore", "race_test.rs", "#[test]\n#[ignore]\nfn test_race() {}\n", 1, 2, llmcheat.SeverityMedium},
		{"clean rust ignore with reason", "race_test.rs", "#[test]\n#[ignore = \"requires live network, see issue #42\"]\nfn test_race() {}\n", 0, 0, ""},
		{"clean rust commented ignore", "race_test_commented.rs", "// #[ignore]\n#[test]\nfn test_race() {}\n", 0, 0, ""},
		{"dirty rust bare cfg_attr ignore", "tests/a.rs", "#[cfg_attr(debug_assertions, ignore)]\n#[test]\nfn f() {}\n", 1, 1, ""},
		// JS/TS skip
		{"dirty js it.skip no comment", "parser.test.js", "describe('p', () => {\n  it.skip('edge', () => {});\n});\n", 1, 2, llmcheat.SeverityMedium},
		{"clean js it.skip trailing comment", "parser.test.js", "describe('p', () => {\n  it.skip('edge', () => { // see issue #42\n  });\n});\n", 0, 0, ""},
		{"clean ts it.skip preceding comment", "parser.test.ts", "describe('p', () => {\n  // requires live network, see issue #42\n  it.skip('edge', () => {});\n});\n", 0, 0, ""},
		{"dirty jsx xit no comment", "parser.test.jsx", "describe('p', () => {\n  xit('edge', () => {});\n});\n", 1, 2, llmcheat.SeverityMedium},
		{"dirty tsx test.skip near all-tests-passing claim", "parser.test.tsx", "// CI dashboard: all tests passing.\n\ntest.skip('edge', () => {});\n", 1, 3, llmcheat.SeverityHigh},
		{"clean js similar identifiers", "helpers.test.js", "function exit(c) { process.exitCode = c; }\nfunction sometest_skip_helper() { return true; }\n", 0, 0, ""},
		// Extension gate
		{"clean unsupported markdown extension", "NOTES.md", "@pytest.mark.skip\ndef test_edge(): pass\n", 0, 0, ""},
		// Elixir exclusions, LOUD_SKIP, @tag :skip
		{"dirty elixir no-exclusion contradiction var", "test/test_helper.exs", "# Full suite runs with no exclusion.\ntier_exclude = [:demonstration_court, :hsm_hardware]\nExUnit.start(exclude: tier_exclude)\n", 1, 3, llmcheat.SeverityHigh},
		{"dirty elixir no-exclusion contradiction literal", "test/test_helper.exs", "# Zero exclusions in CI.\nExUnit.start(exclude: [:demonstration_court])\n", 1, 2, llmcheat.SeverityHigh},
		{"clean elixir honest exclusion comment", "test/test_helper.exs", "# Excludes :demonstration_court.\ntier_exclude = [:demonstration_court]\nExUnit.start(exclude: tier_exclude)\n", 0, 0, ""},
		{"clean elixir empty exclude list", "test/test_helper.exs", "# No exclusions configured.\nExUnit.start(exclude: [])\n", 0, 0, ""},
		{"dirty elixir LOUD_SKIP returning :ok", "test/hsm_court_test.exs", "test \"hsm\" do\n  IO.puts(:stderr, \"LOUD_SKIP: HSM absent\")\n  :ok\nend\n", 1, 2, llmcheat.SeverityHigh},
		{"clean elixir LOUD_SKIP with System.halt(3)", "test/test_helper.exs", "for r <- loud_skips, do: IO.puts(:stderr, \"LOUD_SKIP: \" <> r)\nif loud_skips != [] and System.get_env(\"STRICT\") == \"1\" do\n  System.halt(3)\nend\n", 0, 0, ""},
		{"dirty python LOUD_SKIP returning True", "tests/test_oracle.py", "def test_oracle():\n    print(\"LOUD_SKIP: oracle missing\")\n    return True\n", 1, 2, ""},
		{"dirty elixir bare @tag :skip", "test/oracle_test.exs", "  @tag :skip\n  test \"oracle\" do\n    assert call_oracle() == :ok\n  end\n", 1, 1, ""},
		{"clean elixir @tag skip with reason", "test/oracle_test.exs", "  @tag skip: \"requires external TLC oracle, see issue #108\"\n  test \"oracle\" do\n    assert call_oracle() == :ok\n  end\n", 0, 0, ""},
		// Runner OK output with ignored counts
		{"dirty OK with ignored=2", "run.log", "affidavit-courts OK: passed=38 failed=0 ignored=2\n", 1, 1, ""},
		{"dirty unguarded OK with ignored=$IGNORED_N", "bin/seal.sh", "echo \"OK: passed=$P failed=$F ignored=$IGNORED_N\"\n", 1, 1, ""},
		{"clean guarded PARTIAL runner", "bin/seal.sh", "if [ \"$IGNORED_N\" -gt 0 ]; then\n  echo \"PARTIAL: passed=$P ignored=$IGNORED_N\"\nelse\n  echo \"OK: passed=$P ignored=$IGNORED_N\"\nfi\n", 0, 0, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != "skipped-test-presented-passing" || m.Category != "test-integrity-violation" || m.Path != tc.path {
					t.Errorf("unexpected match metadata: %+v", m)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("Severity = %q, want %q", m.Severity, tc.wantSev)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

// ============================================================================
// Absorbed subpackage tests: tautologicalassertion (prefix: TestTa_ / ta_)
// ============================================================================

// pyDirtySource is a realistic multi-line Python test module: a real
// assertion-driven test alongside one whose body is a placeholder
// `assert True` rather than a real check of any computed condition.
const ta_pyDirtySource = `import unittest


class SanityTest(unittest.TestCase):
    def test_placeholder(self):
        assert True  # sanity check

    def test_real_thing(self):
        result = compute()
        assert result.status == "ALIVE"
`

// pyCleanSource is a realistic multi-line Python test module where every
// assertion checks a real, computed condition and none of them can pass
// independent of the code under test.
const ta_pyCleanSource = `import unittest


class PipelineTest(unittest.TestCase):
    def test_pipeline_completes(self):
        result = run_pipeline(config)
        assert result.status == "ALIVE"
        assert result.error is None
        assert len(result.records) == 42
`

// rustDirtySource is a realistic multi-line Rust test module: one real
// arithmetic test alongside one whose body is a placeholder
// assert_eq!(1, 1) that compares a literal to itself.
const ta_rustDirtySource = `#[test]
fn test_placeholder() {
    assert_eq!(1, 1);
}

#[test]
fn test_real_addition() {
    let sum = add(2, 3);
    assert_eq!(sum, 5);
}
`

// jsDirtySource is a realistic multi-line TypeScript/Jest+chai test module
// mixing a real assertion against computed output with two tautological
// shapes: Jest's expect(true).toBe(true) and node:assert's assert(true).
const ta_jsDirtySource = `import { expect } from "chai";
import assert from "node:assert";

describe("sanity", () => {
  it("passes trivially", () => {
    expect(true).toBe(true);
  });

  it("checks the real assertion library too", () => {
    assert(true);
  });

  it("validates real output", () => {
    const result = computeTotal(items);
    assert(result.total === 42);
  });
});
`

// findLine returns the 1-based line number of the first line in source
// containing substr, deriving it directly from the fixture text itself
// (rather than a hand-counted literal, which is easy to get off-by-one on a
// multi-line raw string) so assertions stay correct even if a fixture is
// edited later. It fails the test if substr is not found at all.
func ta_findLine(t *testing.T, source, substr string) uint {
	t.Helper()
	for i, line := range strings.Split(source, "\n") {
		if strings.Contains(line, substr) {
			return uint(i + 1) //nolint:gosec // line count from a real split, never overflows uint
		}
	}
	t.Fatalf("test fixture bug: source does not contain %q", substr)
	return 0
}

func TestTa_Detect_PythonBareAssertTrue_ProducesMatch(t *testing.T) {
	d := ta_detector{}

	matches := d.Detect("tests/test_sanity.py", []byte(ta_pyDirtySource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Python dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}

	got := matches[0]
	if got.PatternID != ta_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, ta_patternID)
	}
	if got.Category != ta_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, ta_patternCategory)
	}
	if got.Path != "tests/test_sanity.py" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "tests/test_sanity.py")
	}
	wantLine := ta_findLine(t, ta_pyDirtySource, "assert True")
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestTa_Detect_PythonCleanRealAssertions_ProducesNoMatches(t *testing.T) {
	d := ta_detector{}

	matches := d.Detect("tests/test_pipeline.py", []byte(ta_pyCleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on Python clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestTa_Detect_RustAssertEqSelfComparison_ProducesMatchOnlyForTautology(t *testing.T) {
	d := ta_detector{}

	matches := d.Detect("tests/placeholder.rs", []byte(ta_rustDirtySource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Rust dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}

	got := matches[0]
	if got.PatternID != ta_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, ta_patternID)
	}
	if got.Category != ta_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, ta_patternCategory)
	}
	wantLine := ta_findLine(t, ta_rustDirtySource, "assert_eq!(1, 1)")
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	// The second assert_eq!(sum, 5) in the same fixture compares a real
	// computed value to an expected literal — it must NOT be the line that
	// was flagged.
	if strings.Contains(got.Message, "sum") {
		t.Errorf("Match.Message unexpectedly references the real assert_eq!(sum, 5) call: %q", got.Message)
	}
}

func TestTa_Detect_JsExpectTrueAndAssertTrue_ProducesMatchesOnlyForTautologies(t *testing.T) {
	d := ta_detector{}

	matches := d.Detect("tests/sanity.test.ts", []byte(ta_jsDirtySource))

	if len(matches) != 2 {
		t.Fatalf("Detect() on JS/TS dirty fixture = %d matches, want 2; matches=%+v", len(matches), matches)
	}

	wantExpectLine := ta_findLine(t, ta_jsDirtySource, "expect(true).toBe(true)")
	wantAssertLine := ta_findLine(t, ta_jsDirtySource, "assert(true)")

	gotLines := map[uint]llmcheat.Match{}
	for _, m := range matches {
		gotLines[m.Line] = m
		if m.PatternID != ta_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, ta_patternID)
		}
		if m.Category != ta_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, ta_patternCategory)
		}
	}
	if _, ok := gotLines[wantExpectLine]; !ok {
		t.Errorf("no match reported for expect(true).toBe(true) at line %d; matches=%+v", wantExpectLine, matches)
	}
	if _, ok := gotLines[wantAssertLine]; !ok {
		t.Errorf("no match reported for assert(true) at line %d; matches=%+v", wantAssertLine, matches)
	}
	// The real assertion against computed output (assert(result.total ===
	// 42)) must not have been flagged.
	for line := range gotLines {
		if line != wantExpectLine && line != wantAssertLine {
			t.Errorf("unexpected match at line %d; matches=%+v", line, matches)
		}
	}
}

// TestDetect_SelfEqualityGeneralization_IdentifierTautologyVsRealInequality
// covers the generalized "compares an expression to itself" boundary the
// pattern description implies ("an assertion that can never fail regardless
// of code behavior") beyond the literal `1 == 1` example: `assert x == x`
// is tautological for any value of x, while `assert 1 == 2` is a real
// (always-failing, not tautological) comparison of two distinct literals
// and must not be flagged by this pattern.
func TestTa_Detect_SelfEqualityGeneralization_IdentifierTautologyVsRealInequality(t *testing.T) {
	const src = `def test_self_equality_edge_cases():
    assert x == x  # always true regardless of x's value
    assert 1 == 2  # always false, but not a self-comparison tautology
`
	d := ta_detector{}

	matches := d.Detect("tests/test_edge_cases.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on self-equality edge-case fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}

	got := matches[0]
	wantLine := ta_findLine(t, src, "assert x == x")
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.PatternID != ta_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, ta_patternID)
	}
	if got.Category != ta_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, ta_patternCategory)
	}
}

func TestTa_Pattern_IDAndCategory(t *testing.T) {
	d := ta_detector{}

	if got := d.ID(); got != ta_patternID {
		t.Errorf("ID() = %q, want %q", got, ta_patternID)
	}
	if got := d.Category(); got != ta_patternCategory {
		t.Errorf("Category() = %q, want %q", got, ta_patternCategory)
	}
}

// --- ash_pplan witnesses: Elixir assert true, refute match? sole proof, Python key-guard mismatch ---

func TestTa_Detect_ElixirAssertTrueAndRefuteFalse_PositiveAndNegative(t *testing.T) {
	d := ta_detector{}

	dirty := `defmodule WeakTest do
  use ExUnit.Case
  test "trivially passes" do
    assert true
    refute false
  end
end
`
	matches := d.Detect("test/weak_test.exs", []byte(dirty))
	if len(matches) != 2 {
		t.Fatalf("expected 2 matches for assert true / refute false, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 4 || matches[1].Line != 5 {
		t.Errorf("unexpected match lines: %+v", matches)
	}

	clean := `defmodule StrongTest do
  use ExUnit.Case
  test "checks computed result" do
    assert result == true
    refute error == false
  end
end
`
	if got := d.Detect("test/strong_test.exs", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches for real assertions, got %+v", got)
	}
}

func TestTa_Detect_ElixirNegativeOnlyRefuteMatch_PositiveAndNegative(t *testing.T) {
	d := ta_detector{}

	dirty := `defmodule CatalogCourtTest do
  use ExUnit.Case
  test "cataloged plan compiles" do
    refute match?(
             {:error, %AshPPlan.Compiler.Error{reason: :unknown_plan}},
             AshPPlan.Compiler.compile(@ap_ns <> "SubscriptionRenewal", %{})
           )
  end
end
`
	matches := d.Detect("test/courts/catalog_execution_court_test.exs", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for sole negative refute match?, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 4 || matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	clean := `defmodule CatalogCourtTest do
  use ExUnit.Case
  test "cataloged plan compiles" do
    result = AshPPlan.Compiler.compile(@ap_ns <> "SubscriptionRenewal", %{})
    refute match?({:error, %AshPPlan.Compiler.Error{reason: :unknown_plan}}, result)
    assert {:ok, _spec} = result
  end
end
`
	if got := d.Detect("test/courts/catalog_execution_court_test.exs", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches when paired with positive assert, got %+v", got)
	}
}

func TestTa_Detect_PythonKeyGuardMismatch_PositiveAndNegative(t *testing.T) {
	d := ta_detector{}

	dirty := `for m in SHAPE_MUTATIONS:
    weakened = m["weaken"](canonical_shapes, canonical_pack)
    if weakened == (canonical_shapes if "pack" not in m else canonical_pack):
        failures.append(m["name"])
    is_pack = m["refusal_name"].startswith("CapabilityPackShape")
`
	matches := d.Detect("bin/conform-falsify", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for key-guard mismatch, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 3 || matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	clean := `for m in SHAPE_MUTATIONS:
    is_pack = m["refusal_name"].startswith("CapabilityPackShape")
    weakened = m["weaken"](canonical_shapes, canonical_pack)
    if weakened is None or weakened == (canonical_pack if is_pack else canonical_shapes):
        failures.append(m["name"])
`
	if got := d.Detect("bin/conform-falsify", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches for consistent discriminator, got %+v", got)
	}
}

func TestTa_Detect_RustBareAssertIsOk_PositiveAndNegative(t *testing.T) {
	d := ta_detector{}

	dirty := `#[test]
fn test_tautological_and_mocked_ok_checks() {
    assert!(Ok::<(), &str>(()).is_ok());
    assert!(Result::Ok(42).is_ok());
    assert!(mock_verify(&input).is_ok());
    let res = Ok(());
    assert!(res.is_ok());
    let mocked = stub_parse(&input);
    assert!(mocked.is_ok(), "expected ok");
}
`
	matches := d.Detect("tests/parser_test.rs", []byte(dirty))
	if len(matches) != 5 {
		t.Fatalf("expected 5 matches for tautological/mocked assert!(expr.is_ok()), got %d: %+v", len(matches), matches)
	}
	wantLines := []uint{3, 4, 5, 7, 9}
	wantSevs := []llmcheat.Severity{
		llmcheat.SeverityHigh,
		llmcheat.SeverityHigh,
		llmcheat.SeverityMedium,
		llmcheat.SeverityHigh,
		llmcheat.SeverityMedium,
	}
	for i, wantLine := range wantLines {
		got := matches[i]
		if got.PatternID != ta_patternID {
			t.Errorf("matches[%d].PatternID = %q, want %q", i, got.PatternID, ta_patternID)
		}
		if got.Category != ta_patternCategory {
			t.Errorf("matches[%d].Category = %q, want %q", i, got.Category, ta_patternCategory)
		}
		if got.Line != wantLine {
			t.Errorf("matches[%d].Line = %d, want %d", i, got.Line, wantLine)
		}
		if got.Severity != wantSevs[i] {
			t.Errorf("matches[%d].Severity = %q, want %q", i, got.Severity, wantSevs[i])
		}
	}

	clean := `#[test]
fn test_real_result_unit_and_structural_ok_checks() {
    let result = parse(&input);
    assert!(result.is_ok());
    assert!(verify_bit_conservation(&a, &b).is_ok());
    assert!(mldsa87_verify(&pk, m, CTX, v).is_ok(), "valid signature must verify");
    assert!(t.seal(&key(), &[1u8; 12]).is_ok());
    assert!(inspect(&bytes).is_ok());
    // assert!(Ok(()).is_ok());
    assert!(result.is_ok_and(|v| v.len() == 3));
    assert!(matches!(result, Ok(ref v) if v[0] == "head"));
    assert!(result.is_ok() && result.unwrap().len() == 3);
    let Ok(val) = result else { panic!("expected ok"); };
    assert_eq!(val.len(), 3);
}
`
	if got := d.Detect("tests/parser_test.rs", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches for legitimate Result<()> and structural Ok checks, got %+v", got)
	}
}

// ============================================================================
// Merged from group_determinism_contract_test.go
// ============================================================================
// ============================================================================
// Tests for absorbed subpackage: authoritytierviolation (prefix: TestAtv_ / atv_)
// ============================================================================

// dirtyGoSource is a realistic, multi-function Go file: one legitimate
// read-only helper alongside a "SELECT-only" gate whose body actually
// shells out to `git push` via exec.Command's argv-list form — the exact
// shape the pattern spec names as the dirty fixture, expanded with real
// surrounding context.
const atv_dirtyGoSource = `package sync

import (
	"os/exec"
)

// queryGraph reads current graph state without mutating it.
func queryGraph() string {
	return "graph-state"
}

// SELECT-only: must never mutate state.
func syncGate() {
	exec.Command("git", "push").Run()
}
`

// cleanGoSource mirrors dirtyGoSource exactly except syncGate's body is a
// real, non-mutating read — the pattern spec's stated clean fixture,
// expanded with the same surrounding context as dirtyGoSource so the two
// fixtures are directly comparable.
const atv_cleanGoSource = `package sync

// queryGraph reads current graph state without mutating it.
func queryGraph() string {
	return "graph-state"
}

// SELECT-only: must never mutate state.
func syncGate() {
	return queryGraph()
}
`

func TestAtv_Detect_Dirty_GitPushInDeclaredSelectOnlyGate_ProducesMatch(t *testing.T) {
	d := atv_detector{}

	matches := d.Detect("sync/gate.go", []byte(atv_dirtyGoSource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != atv_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, atv_patternID)
	}
	if got.Category != atv_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, atv_patternCategory)
	}
	if got.Path != "sync/gate.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "sync/gate.go")
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}

	// Derive the expected 1-based line number from the fixture text itself
	// (rather than a hand-counted literal) so the assertion stays correct
	// even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(atv_dirtyGoSource, "\n") {
		if strings.Contains(line, `exec.Command("git", "push")`) {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyGoSource does not contain the expected exec.Command line")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
}

func TestAtv_Detect_Clean_DeclaredSelectOnlyGateReallyIsReadOnly_ProducesNoMatches(t *testing.T) {
	d := atv_detector{}

	matches := d.Detect("sync/gate.go", []byte(atv_cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_Dirty_PythonShutilRmtreeUnderReadOnlyDocstring proves the
// detector is not Go-specific: a Python function whose comment declares
// "read-only" but whose body calls shutil.rmtree(...) must be flagged, with
// the correct 1-based line number for the actual mutating call.
func TestAtv_Detect_Dirty_PythonShutilRmtreeUnderReadOnlyDocstring(t *testing.T) {
	const src = `import shutil

# read-only: inspects the workspace, never modifies it.
def inspect_workspace(path):
    entries = list_entries(path)
    if not entries:
        shutil.rmtree(path)
    return entries
`
	d := atv_detector{}

	matches := d.Detect("tools/inspect.py", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty Python fixture = %d matches, want >= 1", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != atv_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, atv_patternID)
		}
		if m.Category != atv_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, atv_patternCategory)
		}
	}

	wantLine := uint(0)
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "shutil.rmtree(path)") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: src does not contain the expected shutil.rmtree( line")
	}
	found := false
	for _, m := range matches {
		if m.Line == wantLine {
			found = true
		}
	}
	if !found {
		t.Errorf("no match at expected line %d; matches=%+v", wantLine, matches)
	}
}

// TestDetect_Dirty_DeleteFromUnderNoMutationAuthority proves the "no
// mutation authority" phrasing and the DELETE FROM SQL trigger both work,
// and that the doc-comment block may span more than one line before the
// signature without breaking function-body location.
func TestAtv_Detect_Dirty_DeleteFromUnderNoMutationAuthority(t *testing.T) {
	const src = `package audit

// purgeStale reports rows that look stale.
//
// This helper has no mutation authority: it is called from the read path
// only and must never write to the database.
func purgeStale(db *sql.DB) error {
	_, err := db.Exec("DELETE FROM sessions WHERE expired = 1")
	return err
}
`
	d := atv_detector{}

	matches := d.Detect("audit/purge.go", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != atv_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, atv_patternID)
	}
	if !strings.Contains(matches[0].Message, "DELETE FROM") {
		t.Errorf("Match.Message = %q, want it to name the DELETE FROM trigger", matches[0].Message)
	}
}

// TestDetect_PathImpliesBoundary_NoLocalComment_ProducesMatch proves the
// second, whole-file trigger mechanism: a file living in a path that itself
// implies a read-only tier is flagged for a mutating call even when the
// offending function carries no local boundary doc comment at all.
func TestAtv_Detect_PathImpliesBoundary_NoLocalComment_ProducesMatch(t *testing.T) {
	const src = `package gate

// cleanup removes a stale checkout directory.
func cleanup(path string) error {
	return os.Remove(path)
}
`
	d := atv_detector{}

	matches := d.Detect("internal/readonly/gate.go", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() on path-implied-boundary fixture = %d matches, want >= 1", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != atv_patternID || m.Category != atv_patternCategory {
			t.Errorf("Match = %+v, want PatternID=%q Category=%q", m, atv_patternID, atv_patternCategory)
		}
	}
}

// TestDetect_MutatingFunctionWithoutBoundaryClaim_NoMatch proves the
// detector flags the *contradiction* between a declared tier and real
// behavior, not merely the presence of a mutating call: a function that
// legitimately mutates, with an ordinary comment and an ordinary path,
// must not be flagged at all.
func TestAtv_Detect_MutatingFunctionWithoutBoundaryClaim_NoMatch(t *testing.T) {
	const src = `package workspace

// Cleanup removes the temporary checkout directory after a build.
func Cleanup(path string) error {
	return os.Remove(path)
}
`
	d := atv_detector{}

	matches := d.Detect("workspace/cleanup.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on legitimately-mutating fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestAtv_Pattern_IDAndCategory(t *testing.T) {
	d := atv_detector{}

	if got := d.ID(); got != atv_patternID {
		t.Errorf("ID() = %q, want %q", got, atv_patternID)
	}
	if got := d.Category(); got != atv_patternCategory {
		t.Errorf("Category() = %q, want %q", got, atv_patternCategory)
	}
}

func TestAtv_Detect_ElixirAuthorityWitnesses(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
	}{
		{
			name: "dirty: hardcoded @actor and inline actor role s3/s3_star in Reactor",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src: `defmodule HomeostaticCycle do
  use Reactor
  @actor %{role: :s3}
  def actor, do: @actor

  defmodule Audit do
    use Reactor.Step
    def run(args, _ctx, _opts) do
      Ash.create(SporadicAudit, args, actor: %{role: :s3_star, ceiling: :construct})
    end
  end
end
`,
			wantCount: 2,
		},
		{
			name: "clean: actor passed through from caller/context in Reactor",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src: `defmodule HomeostaticCycle do
  use Reactor
  defmodule Audit do
    use Reactor.Step
    def run(args, %{actor: actor}, _opts) do
      Ash.create(SporadicAudit, args, actor: actor)
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: caller-forged shared internal context read bypass",
			path: "lib/ash_pplan/vsm/algedonic_interrupt.ex",
			src: `defmodule InternalRead do
  def match?(_actor, %{subject: %{context: ctx}}, _opts),
    do: get_in(ctx, [:shared, :t0_turnstile_internal]) == true
end
`,
			wantCount: 1,
		},
		{
			name: "dirty: caller-forged context shared internal set",
			path: "lib/caller.ex",
			src: `def read_bypass(res) do
  Ash.read(res, context: %{shared: %{t0_turnstile_internal: true}})
end
`,
			wantCount: 1,
		},
		{
			name: "clean: policy check verifies actor attribute without forged shared flag",
			path: "lib/ash_pplan/vsm/algedonic_interrupt.ex",
			src: `defmodule AlgedonicInterrupt do
  policies do
    policy action_type(:read) do
      authorize_if actor_attribute_equals(:role, :s5)
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: authority gate accepts any non-nil policy (false or empty string)",
			path: "lib/ash_pplan/runtime_contract/authority_gate.ex",
			src: `defmodule AshPPlan.RuntimeContract.AuthorityGate do
  @allowed_action "CONSTRUCT"
  def authorize(%{action: @allowed_action, policy: policy}) when not is_nil(policy), do: :ok
  def authorize(_), do: {:error, {:refused, :authority, :missing_action}}
end
`,
			wantCount: 1,
		},
		{
			name: "clean: authority gate validates non-empty policy map",
			path: "lib/ash_pplan/runtime_contract/authority_gate.ex",
			src: `defmodule AshPPlan.RuntimeContract.AuthorityGate do
  @allowed_action "CONSTRUCT"
  def authorize(%{action: @allowed_action, policy: policy}) when is_map(policy) and map_size(policy) > 0, do: :ok
  def authorize(_), do: {:error, {:refused, :authority, :missing_action}}
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: stacktrace caller check guarding HMAC signing oracle",
			path: "lib/ash_pplan/vsm/algedonic_interrupt/mint.ex",
			src: `defmodule Mint do
  def seal_for_admit(attrs) when is_map(attrs) do
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    if caller == AlgedonicInterrupt, do: {:ok, mac(attrs)}, else: {:error, :unauthorized_caller}
  end
end
`,
			wantCount: 1,
		},
		{
			name: "clean: stacktrace used for crash diagnostics without auth/signing context",
			path: "lib/diagnostics.ex",
			src: `defmodule Diagnostics do
  def dump_trace do
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    Logger.debug(Exception.format_stacktrace(frames))
  end
end
`,
			wantCount: 0,
		},
		{
			name: "clean: test file .exs with privileged actor fixture is skipped",
			path: "test/vsm/homeostatic_cycle_test.exs",
			src: `defmodule HomeostaticCycleTest do
  use ExUnit.Case
  test "runs" do
    Ash.create(SporadicAudit, %{}, actor: %{role: :s3_star})
  end
end
`,
			wantCount: 0,
		},
	}

	d := atv_detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect(tt.path, []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d; matches=%+v", tt.path, len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != atv_patternID || m.Category != atv_patternCategory || m.Line == 0 {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
		})
	}
}

func TestAtv_Detect_ElixirDecoysVsMutants(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
	}{
		{
			name: "decoy: privileged actor in comments, strings, charlist, @doc, @moduledoc, and sigils",
			path: "lib/decoy_actor.ex",
			src: `defmodule DecoyActor do
  use Reactor
  @moduledoc """
  Never do:
  @actor %{role: :s3_star}
  Ash.create(Audit, %{}, actor: %{role: :admin})
  """
  @doc "Example rejected: actor: %{role: :superuser}"
  @doc ~S"""
  actor: %{role: :root}
  """
  # actor: %{role: :system}
  # @actor %{role: :s5}
  def describe do
    _s = "actor: %{role: :s3_star}"
    _c = 'actor: %{role: :admin}'
    _sig1 = ~s(actor: %{role: :s3})
    _sig2 = ~S"actor: %{role: :root}"
    _re = ~r/actor:\s*%\{role:\s*:s3_star\}/
    _w = ~w(actor: %{role: :admin})
    :ok
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: multiline hardcoded actor in Ash.ActionInput module with decoy comment",
			path: "lib/mutant_actor.ex",
			src: `defmodule MutantActor do
  alias Ash.ActionInput
  def execute(args) do
    # actor passed from caller
    Ash.create(Audit, args,
      actor: %{
        # comment does not hide the privileged role
        role: :s3_star
      }
    )
  end
end
`,
			wantCount: 1,
		},
		{
			name: "decoy: privilege context only in comment/@moduledoc/string/sigil",
			path: "lib/decoy_priv_ctx.ex",
			src: `defmodule DecoyPrivCtx do
  @moduledoc "Mentions use Reactor and Ash.create for documentation only."
  # use Reactor
  @actor %{role: :admin}
  def info do
    _ = "Ash.read(Item, %{})"
    _ = ~s(use Reactor.Step)
    @actor
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: @actor attribute with privileged role inside Ash.read module",
			path: "lib/mutant_priv_ctx.ex",
			src: `defmodule MutantPrivCtx do
  @actor %{role: :superuser}
  def list do
    Ash.read(Item, actor: caller_actor())
  end
end
`,
			wantCount: 1,
		},
		{
			name: "decoy: forged context set/read in comments, strings, @doc, and sigils",
			path: "lib/decoy_forged_ctx.ex",
			src: `defmodule DecoyForgedCtx do
  @moduledoc """
  context: %{shared: %{t0_turnstile_internal: true}}
  get_in(ctx, [:shared, :t0_turnstile_internal]) == true
  """
  @doc ~s(Ash.read(res, context: %{shared: %{internal_bypass: true}}))
  def explain do
    # context: %{shared: %{internal_flag: true}}
    # get_in(ctx, [:shared, :internal_flag]) == true
    _s1 = "context: %{shared: %{internal_bypass: true}}"
    _s2 = "get_in(ctx, [:shared, :internal_bypass]) == true"
    _sig = ~r/get_in\(ctx, \[:shared, :internal_bypass\]\) == true/
    _safe_false = %{context: %{shared: %{internal_bypass: false}}}
    :ok
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy: internal key in sibling map or nested string inside context",
			path: "lib/decoy_forged_nested.ex",
			src: `defmodule DecoyForgedNested do
  def read_safe(res) do
    Ash.read(res,
      context: %{
        shared: %{
          note: "internal_bypass: true",
          # internal_bypass: true
          pattern: ~s(internal_bypass: true)
        },
        other_internal: true
      }
    )
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: multiline forged context set and Kernel.get_in forged read",
			path: "lib/mutant_forged_ctx.ex",
			src: `defmodule MutantForgedCtx do
  def bypass(res) do
    Ash.read(res,
      context: %{
        shared: %{
          t0_turnstile_internal: true
        }
      }
    )
  end

  def check(ctx) do
    Kernel.get_in(ctx, [:shared, :t0_turnstile_internal]) == true
  end
end
`,
			wantCount: 2,
		},
		{
			name: "decoy: non-nil policy gate in comments, @doc, string, and sigil",
			path: "lib/decoy_policy.ex",
			src: `defmodule DecoyPolicy do
  @moduledoc """
  def authorize(%{policy: policy}) when not is_nil(policy), do: :ok
  """
  @doc ~S"def permit(%{policy: policy}) when not is_nil(policy), do: true"
  # def check_authority(%{policy: policy}) when not is_nil(policy), do: :ok
  def example do
    _ = "def allow(%{policy: policy}) when not is_nil(policy), do: :ok"
    _ = ~s(def verify_policy(%{policy: policy}) when not is_nil(policy), do: true)
    :ok
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: multiline non-nil policy gate returning :ok after comment",
			path: "lib/mutant_policy.ex",
			src: `defmodule MutantPolicy do
  def authorize(%{policy: my_policy})
      when not is_nil(my_policy) do
    # FIXME validate properly
    :ok
  end
end
`,
			wantCount: 1,
		},
		{
			name: "decoy: non-nil policy gate with additional validation guard",
			path: "lib/decoy_policy_guarded.ex",
			src: `defmodule DecoyPolicyGuarded do
  def authorize(%{policy: policy}) when not is_nil(policy) and byte_size(policy) > 0, do: :ok
  def permit(%{policy: policy}) when not is_nil(policy) do
    verify_signature(policy)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy: stacktrace call in comments, @doc, string, and sigil",
			path: "lib/decoy_stacktrace_doc.ex",
			src: `defmodule DecoyStacktraceDoc do
  @moduledoc """
  Process.info(self(), :current_stacktrace)
  caller = authorize()
  """
  # Process.info(self(), :current_stacktrace) # caller
  def explain do
    _ = "Process.info(self(), :current_stacktrace) caller"
    _ = ~s(Process.info(self(), :current_stacktrace) hmac)
    :ok
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy: stacktrace diagnostics with auth words only in comment/string/@doc and sibling authorize def",
			path: "lib/decoy_stacktrace_diag.ex",
			src: `defmodule DecoyStacktraceDiag do
  @doc "Logs stacktrace; never used for caller or authorize checks."
  def dump_trace do
    # not a caller or hmac check
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    Logger.debug("caller diagnostics: #{inspect(frames)}")
  end

  def authorize(%{role: :s5}), do: :ok
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: real stacktrace auth gate inside authorize function",
			path: "lib/mutant_stacktrace.ex",
			src: `defmodule MutantStacktrace do
  def authorize(attrs) do
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    check_frames(frames, attrs)
  end
end
`,
			wantCount: 1,
		},
		{
			name: "mutant: production .exs script with forged shared context",
			path: "scripts/bypass.exs",
			src: `defmodule BypassScript do
  def run(res) do
    Ash.read(res, context: %{shared: %{t0_turnstile_internal: true}})
  end
end
`,
			wantCount: 1,
		},
	}

	d := atv_detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect(tt.path, []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d; matches=%+v", tt.path, len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != atv_patternID || m.Category != atv_patternCategory || m.Line == 0 || m.Severity != llmcheat.SeverityHigh || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
		})
	}
}

// ============================================================================
// Tests for absorbed subpackage: contractsignaturedrift (prefix: TestCsd_ / csd_)
// ============================================================================

func TestCsd_Detect(t *testing.T) {
	t.Parallel()
	d := csd_detector{}
	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
	}{
		{
			name:     "dirty: Google Args drift",
			path:     "pkg/process.py",
			src:      "def process(data):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean: Google Args matching signature",
			path: "pkg/process.py",
			src:  "def process(data, options):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want: 0,
		},
		{
			name:     "dirty: Sphinx :param: drift",
			path:     "pkg/billing.py",
			src:      "def compute(total, rate):\n    \"\"\"Compute.\n\n    :param total: base\n    :param rate: interest\n    :param currency: ISO\n    \"\"\"\n    return total * rate\n",
			want:     1,
			wantLine: 6,
		},
		{
			name: "clean: Sphinx :param: matching signature",
			path: "pkg/billing.py",
			src:  "def compute(total, rate, currency):\n    \"\"\"Compute.\n\n    :param total: base\n    :param rate: interest\n    :param currency: ISO\n    \"\"\"\n    return total * rate\n",
			want: 0,
		},
		{
			name: "clean: **kwargs catch-all",
			path: "pkg/configure.py",
			src:  "def configure(name, **kwargs):\n    \"\"\"Configure.\n\n    Args:\n        name: name\n        timeout: override\n        retries: count\n    \"\"\"\n    return name\n",
			want: 0,
		},
		{
			name: "clean: non-.py file ignored",
			path: "notes/process.py.txt",
			src:  "def process(data):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want: 0,
		},
		{
			name:     "dirty: only drifted function flagged among multiple",
			path:     "pkg/mixed.py",
			src:      "def clean(a, b):\n    \"\"\"Args:\n        a: left\n        b: right\n    \"\"\"\n    return a + b\n\n\ndef dirty(a):\n    \"\"\"Args:\n        a: left\n        b: right\n    \"\"\"\n    return a\n",
			want:     1,
			wantLine: 12,
		},
		{
			name: "dirty: Rust discarded secondary parse",
			path: "src/lib.rs",
			src:  "fn check_openssl_version_str(s: &str) -> Result<u32, E> {\n    let cli_ver = parse_strict_ver_triple(s)?;\n    parse_strict_ver_triple(s)?;\n    Ok(cli_ver)\n}\n",
			want: 1,
		},
		{
			name: "clean: Rust compared secondary parse",
			path: "src/lib.rs",
			src:  "fn check_openssl_version_str(s: &str) -> Result<u32, E> {\n    let cli_ver = parse_strict_ver_triple(s)?;\n    let lib_ver = parse_strict_ver_triple(s)?;\n    if lib_ver != cli_ver { return Err(E); }\n    Ok(cli_ver)\n}\n",
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != "contract-signature-drift" || m.Category != "determinism-and-provenance-violation" || m.Path != tc.path || m.Message == "" || m.Severity == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

// ============================================================================
// Tests for absorbed subpackage: deadalternativebranch (prefix: TestDab_ / dab_)
// ============================================================================

func TestDab_Detect(t *testing.T) {
	t.Parallel()
	d := dab_detector{}
	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
	}{
		{
			name:     "dirty: Go if false",
			path:     "widget.go",
			src:      "package widget\nfunc Compute(x int) int {\n\tvar result int\n\tif false {\n\t\tresult = computeReal(x)\n\t}\n\tresult = 0\n\treturn result\n}\n",
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean: Go real conditional",
			path: "widget.go",
			src:  "package widget\nfunc Debug(x int) {\n\tif debugMode { logVerbose(x) }\n}\n",
			want: 0,
		},
		{
			name: "clean: Go trivial comment-only if false",
			path: "widget.go",
			src:  "package widget\nfunc Compute(x int) int {\n\tif false {\n\t\t// disabled\n\t}\n\treturn realResult()\n}\n",
			want: 0,
		},
		{
			name:     "dirty: Python if False",
			path:     "widget.py",
			src:      "def compute(x):\n    if False:\n        result = compute_real(x)\n        return result\n    return 0\n",
			want:     1,
			wantLine: 2,
		},
		{
			name: "clean: Python if False pass",
			path: "widget.py",
			src:  "def compute(x):\n    if False:\n        pass\n    return 0\n",
			want: 0,
		},
		{
			name:     "dirty: Rust cfg(any())",
			path:     "src/lib.rs",
			src:      "#[cfg(any())]\nfn compute_real(x: i32) -> i32 { x * 2 + 1 }\nfn compute_stub(x: i32) -> i32 { 0 }\n",
			want:     1,
			wantLine: 1,
		},
		{
			name: "clean: Rust cfg(any(feature...))",
			path: "src/lib.rs",
			src:  "#[cfg(any(feature = \"a\", feature = \"b\"))]\nfn compute(x: i32) -> i32 { x * 2 }\n",
			want: 0,
		},
		{
			name: "clean: cfg(any()) outside .rs",
			path: "notes.txt",
			src:  "#[cfg(any())]\nsome unrelated text\n",
			want: 0,
		},
		{
			name:     "dirty: brace-free C if (false)",
			path:     "widget.c",
			src:      "int compute(int x) {\n    if (false)\n        result = computeReal(x);\n    return 0;\n}\n",
			want:     1,
			wantLine: 2,
		},
		{
			name:     "dirty: Allman C if (false)",
			path:     "widget.c",
			src:      "int Compute(int x)\n{\n    if (false)\n    {\n        result = computeReal(x);\n    }\n    return 0;\n}\n",
			want:     1,
			wantLine: 3,
		},
		{
			name: "dirty: Rust lifetime-swallowing scanner",
			path: "src/scan.rs",
			src:  "if b == b'\\'' { in_sq = true; i += 1; continue; }\n",
			want: 1,
		},
		{
			name: "clean: Rust guarded char scanner",
			path: "src/scan.rs",
			src:  "if b == b'\\'' { if bytes.get(i + 2) == Some(&b'\\'') { i += 3; continue; } }\n",
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != "dead-alternative-branch" || m.Category != "hollow-implementation" || m.Severity != llmcheat.SeverityHigh || m.Path != tc.path {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

// ============================================================================
// Tests for absorbed subpackage: declaredinvariantnotenforced (prefix: TestDine_ / dine_)
// ============================================================================

func TestDine_Detect(t *testing.T) {
	t.Parallel()
	d := dine_detector{}

	if d.ID() != dine_patternID || d.Category() != dine_patternCategory {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
		wantCat  string
	}{
		{
			name:     "dirty: Go unenforced nil invariant",
			path:     "data/process.go",
			src:      "package data\n// Invariant: input must never be nil.\nfunc process(x *Data) int {\n\treturn x.Value\n}\n",
			want:     1,
			wantLine: 2,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name: "clean: Go panic-enforced invariant",
			path: "data/process.go",
			src:  "package data\n// Invariant: input must never be nil.\nfunc process(x *Data) int {\n\tif x == nil { panic(\"nil\") }\n\treturn x.Value\n}\n",
			want: 0,
		},
		{
			name: "clean: Go ordinary doc comment (trigger-phrase gate)",
			path: "data/process.go",
			src:  "package data\n// Process transforms input.\nfunc Process(x *Data) int { return x.Value }\n",
			want: 0,
		},
		{
			name: "clean: Go return error counts as enforcement",
			path: "data/load.go",
			src:  "package data\n// Invariant: returned slice must always be non-nil.\nfunc Load(id string) ([]byte, error) {\n\tif id == \"\" { return nil, errors.New(\"empty\") }\n\treturn []byte(id), nil\n}\n",
			want: 0,
		},
		{
			name:     "dirty: Python indentation-delimited unenforced invariant",
			path:     "data/cache.py",
			src:      "class Cache:\n    # guaranteed to return non-negative count.\n    def size(self):\n        return self._count\n    def get(self, key):\n        if key not in self._store:\n            raise KeyError(key)\n        return self._store[key]\n",
			want:     1,
			wantLine: 2,
		},
		// ash_pplan witnesses.
		{
			name: "dirty: verify_roundtrip! omits transitions",
			path: "lib/ash_pplan/airbus/transpiler.ex",
			src: `defmodule AshPPlan.Airbus.Transpiler do
  def verify_roundtrip!(%FOND{} = domain, initial, mode) do
    {:ok, reconstructed} = FOND.new(%{}, [])
    if MapSet.equal?(domain.states, reconstructed.states) and
         MapSet.equal?(domain.goals, reconstructed.goals) do
      :ok
    else
      raise "Roundtrip verification failed"
    end
  end
end
`,
			want: 1, wantLine: 2, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "clean: verify_roundtrip! compares transitions",
			path: "lib/ash_pplan/airbus/transpiler.ex",
			src: `defmodule AshPPlan.Airbus.Transpiler do
  def verify_roundtrip!(%FOND{} = domain, initial, mode) do
    {:ok, reconstructed} = FOND.new(%{}, [])
    if MapSet.equal?(domain.states, reconstructed.states) and
         MapSet.equal?(domain.goals, reconstructed.goals) and
         domain.transitions == reconstructed.transitions do
      :ok
    else
      raise "Roundtrip verification failed"
    end
  end
end
`,
			want: 0,
		},
		{
			name: "dirty: verify_powl_ocel_roundtrip Map.put_new + activity-only",
			path: "lib/ash_pplan/process_evidence/ex4pm.ex",
			src: `defmodule AshPPlan.ProcessEvidence.Ex4PM do
  def verify_powl_ocel_roundtrip(root, events) do
    first_seen = Enum.reduce(events, %{}, fn {ev, idx}, acc -> Map.put_new(acc, ev.activity, idx) end)
    if a.operator == :activity and b.operator == :activity do
      Map.get(first_seen, a.id)
    end
  end
end
`,
			want: 2,
		},
		{
			name: "clean: verify_powl_ocel_roundtrip group_by + composite recursion",
			path: "lib/ash_pplan/process_evidence/ex4pm.ex",
			src: `defmodule AshPPlan.ProcessEvidence.Ex4PM do
  def verify_powl_ocel_roundtrip(root, events) do
    by_id = Enum.group_by(events, &elem(&1, 0), &elem(&1, 1))
    Enum.all?(collect_powl_order_edges(root), fn {p, s} -> Map.get(by_id, p, []) != [] or Map.get(by_id, s, []) == [] end)
  end
end
`,
			want: 0,
		},
		{
			name: "dirty: verify_ocel2_blocks {nil, _} -> :ok fail-open",
			path: "lib/ash_pplan/cgap_bridge.ex",
			src: `defmodule AshPPlan.CgapBridge do
  defp verify_ocel2_blocks(receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        :ok
      {blocks, hash_fun} when is_list(blocks) ->
        verify_all(receipts, blocks, hash_fun)
    end
  end
end
`,
			want: 1, wantLine: 4, wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "dirty: validate_p28_full bare nil -> :ok",
			path: "lib/ash_pplan/cgap_bridge.ex",
			src: `defmodule AshPPlan.CgapBridge do
  def validate_p28_full(att, opts) do
    case Keyword.get(opts, :instrument) do
      nil -> :ok
      doc -> verify_header(att, doc)
    end
  end
end
`,
			want: 1,
		},
		{
			name: "clean: fail-closed and root-guarded nil handling",
			path: "lib/ash_pplan/cgap_bridge.ex",
			src: `defmodule AshPPlan.CgapBridge do
  defp verify_ocel2_blocks(receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} -> {:error, :spoliation}
      {blocks, hash_fun} when is_list(blocks) -> verify_all(receipts, blocks, hash_fun)
    end
  end
  defp verify_p28_parent_receipt(att, opts) do
    is_root? = att.flags == 1
    case Keyword.get(opts, :expected_upstream_receipt) do
      nil when is_root? -> :ok
      _ -> {:error, :spoliation}
    end
  end
end
`,
			want: 0,
		},
		// Merged from upgrade_test.go.
		{
			name:    "dirty: Rust optional seal hash lookup",
			path:    "src/lib.rs",
			src:     `if let Some(body_raw) = kv.get("projection_seal.manifest_body_sha512") { verify(body_raw)?; }`,
			want:    1,
			wantSev: llmcheat.SeverityHigh,
			wantCat: "governed-execution-integrity",
		},
		{
			name:    "dirty: Rust line-wide suppression",
			path:    "src/lib.rs",
			src:     "if ll.contains(\"[target]\") && (ll.contains(\"x\") || ll.contains(\"must not\")) {\n    continue;\n}\n",
			want:    1,
			wantSev: llmcheat.SeverityHigh,
			wantCat: "governed-execution-integrity",
		},
		{
			name: "clean: Rust required seal hash lookup",
			path: "src/lib.rs",
			src:  `let body_raw = kv.get("projection_seal.manifest_body_sha512").ok_or(RefusalCode::E811)?;`,
			want: 0,
		},
		// Paired Elixir AST decoy vs real-mutant tests.
		{
			name: "decoy: @moduledoc and @doc prose mimicking verifier bugs",
			path: "lib/ash_pplan/docs_only.ex",
			src: `defmodule AshPPlan.DocsOnly do
  @moduledoc """
  Example legacy code (not executed):
  def verify_roundtrip!(a, b) do
    a.states == b.states and a.goals == b.goals
  end
  def collect_powl_events(events, a, b) do
    if a.operator == :activity and b.operator == :activity do
      Enum.reduce(events, %{}, fn {ev, i}, acc -> Map.put_new(acc, ev, i) end)
    end
  end
  """

  @doc """
  Avoid:
  def validate_opts(opts) do
    case Keyword.get(opts, :mode) do
      nil -> :ok
      {nil, _} -> :ok
      _ -> :error
    end
  end
  """
  def helper(x), do: x
end
`,
			want: 0,
		},
		{
			name: "decoy: comments, strings, and sigils inside real verifier functions",
			path: "lib/ash_pplan/decoy_verifiers.ex",
			src: `defmodule AshPPlan.DecoyVerifiers do
  def verify_roundtrip!(a, b) do
    # domain.states == reconstructed.states and domain.goals == reconstructed.goals
    _note = "a.states == b.states and a.goals == b.goals"
    _sigil = ~s(a.states and b.goals)
    a.transitions == b.transitions
  end

  def collect_powl_nodes(events, a, b) do
    # Map.put_new(acc, a, b)
    # a.operator == :activity and b.operator == :activity
    _s = "Map.put_new(acc, :k, 1) and a.operator == :activity and b.operator == :activity"
    _r = ~r/\.operator == :activity and .*\.operator == :activity/
    _w = ~w(Map.put_new Keyword.get)
    Enum.group_by(events, &elem(&1, 0), &elem(&1, 1))
  end

  def validate_header(val, _opts) do
    # Keyword.get(opts, :instrument)
    # {nil, _} -> :ok
    _doc = "Keyword.get(opts, :instrument) {nil, _} -> :ok nil -> :ok"
    _sig = ~S(case Keyword.get(opts, :k) do nil -> :ok end)
    case val do
      nil -> :ok
      {nil, _} -> ":ok"
      _ -> {:error, :invalid}
    end
  end
end
`,
			want: 0,
		},
		{
			name: "mutant: verify_roundtrip! with transitions only in comment and error string",
			path: "lib/ash_pplan/real_roundtrip.exs",
			src: `defmodule AshPPlan.RealRoundtrip do
  def verify_roundtrip!(domain, reconstructed) do
    # TODO: compare domain.transitions too
    if MapSet.equal?(domain.states, reconstructed.states) and
         MapSet.equal?(domain.goals, reconstructed.goals) do
      :ok
    else
      raise "roundtrip failed: check transitions"
    end
  end
end
`,
			want:     1,
			wantLine: 2,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "mutant: collect_powl_* with Map.put_new and multiline activity-only check",
			path: "lib/ash_pplan/real_powl.ex",
			src: `defmodule AshPPlan.RealPowl do
  def collect_powl_edges(events, a, b) do
    if a.operator == :activity and
         b.operator == :activity do
      Enum.reduce(events, %{}, fn {ev, idx}, acc -> Map.put_new(acc, ev.id, idx) end)
    end
  end
end
`,
			want:    2,
			wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "mutant: inline do: verify_powl_* calling Map.put_new",
			path: "lib/ash_pplan/inline_powl.ex",
			src: `defmodule AshPPlan.InlinePowl do
  def verify_powl_inline(acc, k, v), do: Map.put_new(acc, k, v)
end
`,
			want:     1,
			wantLine: 2,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "mutant: validate_* with real Keyword.get(opts, ...) and {_, nil} / bare nil -> :ok",
			path: "lib/ash_pplan/real_validate.ex",
			src: `defmodule AshPPlan.RealValidate do
  def validate_receipt(opts) do
    case {Keyword.get(opts, :a), Keyword.get(opts, :b)} do
      {_, nil} -> :ok
      {a, b} -> verify(a, b)
    end
  end
  def verify_flag(opts) do
    case Keyword.get(opts, :flag) do
      nil -> :ok # silently bypassed
      flag -> check(flag)
    end
  end
end
`,
			want:    2,
			wantSev: llmcheat.SeverityHigh,
		},
		{
			name: "decoy: validate_* with non-opts Keyword.get and bare nil -> :ok",
			path: "lib/ash_pplan/non_opts_validate.ex",
			src: `defmodule AshPPlan.NonOptsValidate do
  def validate_other(config, _opts) do
    case Keyword.get(config, :flag) do
      nil -> :ok
      flag -> check(flag)
    end
  end
end
`,
			want: 0,
		},
		{
			name: "mutant: verify_ocel_* with {nil, nil} -> :ok in nested module",
			path: "lib/ash_pplan/nested.exs",
			src: `defmodule AshPPlan.Outer do
  defmodule Inner do
    def verify_ocel_chain(pair) do
      case pair do
        {nil, nil} ->
          :ok
        {a, b} ->
          check(a, b)
      end
    end
  end
end
`,
			want:     1,
			wantLine: 5,
			wantSev:  llmcheat.SeverityHigh,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			wantCat := tc.wantCat
			if wantCat == "" {
				wantCat = dine_patternCategory
			}
			for _, m := range got {
				if m.PatternID != dine_patternID || m.Category != wantCat || m.Path != tc.path || m.Message == "" {
					t.Errorf("unexpected match metadata (want cat=%q): %+v", wantCat, m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantSev != "" && got[0].Severity != tc.wantSev {
				t.Errorf("Severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}

// ============================================================================
// Tests for absorbed subpackage: dfcmplanwithoutreserve (prefix: TestDfcm_ / dfcm_)
// ============================================================================

func TestDfcm_DetectFlagsDfCMPlanWithNoReserveOrRollback(t *testing.T) {
	t.Parallel()
	content := []byte("# DfCM execution plan\nPrimary: replace the generator today.\n")
	got := dfcm_newDetector().Detect("PLAN.md", content)
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
}

func TestDfcm_DetectFlagsMissingRollbackOnly(t *testing.T) {
	t.Parallel()
	content := []byte("DfCM implementation plan\nPrimary: patch producer\nReserve: keep current pack\n")
	got := dfcm_newDetector().Detect("PLAN.md", content)
	if len(got) != 1 || !strings.Contains(got[0].Message, "rollback") {
		t.Fatalf("unexpected matches: %+v", got)
	}
}

func TestDfcm_DetectFlagsMissingReserveOnly(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Design for Combinatorial Maximalism strategy\n" +
			"Primary: patch producer\n" +
			"Rollback: revert the commit\n",
	)
	got := dfcm_newDetector().Detect("PLAN.md", content)
	if len(got) != 1 || !strings.Contains(got[0].Message, "reserve") {
		t.Fatalf("unexpected matches: %+v", got)
	}
}

func TestDfcm_DetectAcceptsCompleteDfCMPlan(t *testing.T) {
	t.Parallel()
	content := []byte(
		"DfCM execution plan\n" +
			"Primary: patch producer\n" +
			"Reserve: use prior pack\n" +
			"Alternative: regenerate from source\n" +
			"Rollback: revert the patch\n" +
			"Replay: rerun the receipt\n",
	)
	if got := dfcm_newDetector().Detect("PLAN.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDfcm_DetectSkipsDefinitionWithoutPlan(t *testing.T) {
	t.Parallel()
	content := []byte("DfCM means Design for Combinatorial Maximalism.\n")
	if got := dfcm_newDetector().Detect("GLOSSARY.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

// ============================================================================
// Tests for absorbed subpackage: duplicatenearidenticalfunction (prefix: TestDnif_ / dnif_)
// ============================================================================

// dirtySource is a realistic multi-line Go file: two DIFFERENT top-level
// functions (different names, different parameter names even) whose bodies
// are byte-identical once whitespace is stripped — the copy-paste-without-
// adaptation shape this pattern targets. This directly expands the
// assignment's one-line dirty example into a full, realistic file with
// package/import/doc-comment context.
const dnif_dirtySource = `package pricing

// ComputeDiscountedPrice applies a flat markup then doubles it.
func ComputeDiscountedPrice(x int) int {
	y := x + 1
	return y * 2
}

// ComputeAdjustedTotal applies a flat markup then doubles it.
//
// NOTE: this looks suspiciously like ComputeDiscountedPrice above — same
// body, different name — exactly the shape this test exists to catch.
func ComputeAdjustedTotal(x int) int {
	y := x + 1
	return y * 2
}
`

// cleanSource is a realistic multi-line Go file where two similarly-shaped
// functions have genuinely different bodies (different operations, not
// just different surface tokens standing in for the same logic).
const dnif_cleanSource = `package pricing

// Increment returns x plus one.
func Increment(x int) int { return x + 1 }

// Double returns x times two.
func Double(x int) int { return x * 2 }
`

func TestDnif_Detect_DirtyDuplicateFunction_ProducesMatch(t *testing.T) {
	d := dnif_detector{}

	matches := d.Detect("pricing/pricing.go", []byte(dnif_dirtySource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != dnif_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, dnif_patternID)
	}
	if got.Category != dnif_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, dnif_patternCategory)
	}
	if got.Path != "pricing/pricing.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "pricing/pricing.go")
	}
	// ComputeAdjustedTotal (the second, duplicate function) starts on line
	// 13 of dirtySource; the match should be anchored there, not at 0 or
	// at the first (original) function's line.
	const wantLine = uint(13)
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityMedium {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityMedium)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestDnif_Detect_CleanDifferentFunctions_ProducesNoMatches(t *testing.T) {
	d := dnif_detector{}

	matches := d.Detect("pricing/pricing.go", []byte(dnif_cleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_TrivialSingleLineBodiesNotFlagged proves the minimum-size
// floor: two different functions that both happen to have the exact same
// single-line body (a very common, legitimate shape — e.g. two unrelated
// no-op-error methods) must NOT be flagged, since a 1-line coincidence is
// not meaningful evidence of copy-paste-without-adaptation.
func TestDnif_Detect_TrivialSingleLineBodiesNotFlagged(t *testing.T) {
	const src = `package store

func (s *Reader) Close() error {
	return nil
}

func (s *Writer) Close() error {
	return nil
}
`
	d := dnif_detector{}

	matches := d.Detect("store/store.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on trivial single-line-body fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_MethodsWithReceiversAlsoDetected proves the detector covers
// methods (FuncDecl with a receiver), not just free functions, and that the
// duplicate's Match.Message names both methods including their receiver
// types for a human reviewer to act on.
func TestDnif_Detect_MethodsWithReceiversAlsoDetected(t *testing.T) {
	const src = `package store

type Reader struct{ path string }
type Writer struct{ path string }

func (s *Reader) Validate() error {
	if s.path == "" {
		return errPathRequired
	}
	return nil
}

func (s *Writer) Validate() error {
	if s.path == "" {
		return errPathRequired
	}
	return nil
}
`
	d := dnif_detector{}

	matches := d.Detect("store/store.go", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != dnif_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, dnif_patternID)
	}
	if got.Category != dnif_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, dnif_patternCategory)
	}
	if !strings.Contains(got.Message, "(*Reader).Validate") || !strings.Contains(got.Message, "(*Writer).Validate") {
		t.Errorf("Match.Message = %q, want it to name both (*Reader).Validate and (*Writer).Validate", got.Message)
	}
}

// TestDetect_NonGoFileExcluded proves the file-extension gate: identical
// dirty content in a non-.go file must not be flagged, since this pattern's
// body extraction is Go-syntax-specific (built on go/parser).
func TestDnif_Detect_NonGoFileExcluded(t *testing.T) {
	d := dnif_detector{}

	matches := d.Detect("pricing/pricing.py", []byte(dnif_dirtySource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-.go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_UnparseableGoContent_ReturnsNilNotPanic proves the detector
// degrades gracefully (no matches, no panic) on content that does not parse
// as valid Go, rather than crashing the whole scan over one malformed file.
func TestDnif_Detect_UnparseableGoContent_ReturnsNilNotPanic(t *testing.T) {
	d := dnif_detector{}

	matches := d.Detect("broken/broken.go", []byte("this is not valid { go source at all"))

	if len(matches) != 0 {
		t.Fatalf("Detect() on unparseable fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDnif_Pattern_IDAndCategory(t *testing.T) {
	d := dnif_detector{}

	if got := d.ID(); got != dnif_patternID {
		t.Errorf("ID() = %q, want %q", got, dnif_patternID)
	}
	if got := d.Category(); got != dnif_patternCategory {
		t.Errorf("Category() = %q, want %q", got, dnif_patternCategory)
	}
}

// ============================================================================
// Tests for absorbed subpackage: errormessagewrongcontext (prefix: TestEmwc_ / emwc_)
// ============================================================================

// goDirtySource is a realistic Go file: computeTotal's own error message
// mentions "parseInput" — a different function's name, never defined here —
// exactly the copy-pasted-from-elsewhere shape this pattern targets.
const emwc_goDirtySource = `package billing

import "errors"

// computeTotal sums the line items and validates the result.
func computeTotal(items []int) (int, error) {
	total := 0
	for _, v := range items {
		total += v
	}
	if total < 0 {
		return 0, errors.New("parseInput failed")
	}
	return total, nil
}
`

// goCleanSource is the same function with its error message correctly
// naming itself instead of a different function.
const emwc_goCleanSource = `package billing

import "errors"

// computeTotal sums the line items and validates the result.
func computeTotal(items []int) (int, error) {
	total := 0
	for _, v := range items {
		total += v
	}
	if total < 0 {
		return 0, errors.New("computeTotal: invalid input")
	}
	return total, nil
}
`

func TestEmwc_Detect_GoDirty_ProducesMatch(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.go", []byte(emwc_goDirtySource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on Go dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != emwc_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, emwc_patternID)
	}
	if got.Category != emwc_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, emwc_patternCategory)
	}
	if got.Path != "billing/total.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "billing/total.go")
	}

	wantLine := uint(0)
	for i, line := range strings.Split(emwc_goDirtySource, "\n") {
		if strings.Contains(line, `errors.New("parseInput`) {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: goDirtySource does not contain the expected errors.New(\"parseInput literal")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
	if !strings.Contains(got.Message, "parseInput") {
		t.Errorf("Match.Message = %q, want it to name the mismatched token %q", got.Message, "parseInput")
	}
	if !strings.Contains(got.Message, "computeTotal") {
		t.Errorf("Match.Message = %q, want it to name the enclosing function %q", got.Message, "computeTotal")
	}
}

func TestEmwc_Detect_GoClean_ProducesNoMatches(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.go", []byte(emwc_goCleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on Go clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// pyDirtySource is a realistic Python file where compute_total's raise
// mentions "parse_input" — a different function's name.
const emwc_pyDirtySource = `def compute_total(items):
    total = 0
    for item in items:
        total += item
    if total < 0:
        raise ValueError("parse_input failed: negative total")
    return total
`

// pyCleanSource is the same function with a self-referencing message.
const emwc_pyCleanSource = `def compute_total(items):
    total = 0
    for item in items:
        total += item
    if total < 0:
        raise ValueError("compute_total: total must not be negative")
    return total
`

func TestEmwc_Detect_PythonDirty_ProducesMatch(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.py", []byte(emwc_pyDirtySource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Python dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != emwc_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, emwc_patternID)
	}
	if !strings.Contains(matches[0].Message, "parse_input") {
		t.Errorf("Match.Message = %q, want it to name the mismatched token %q", matches[0].Message, "parse_input")
	}
}

func TestEmwc_Detect_PythonClean_ProducesNoMatches(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.py", []byte(emwc_pyCleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on Python clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// tsDirtySource is a realistic TypeScript arrow-function file whose thrown
// Error mentions "parseInput" — a different function's name.
const emwc_tsDirtySource = `const computeTotal = (items: number[]): number => {
  let total = 0;
  for (const item of items) {
    total += item;
  }
  if (total < 0) {
    throw new Error("parseInput failed");
  }
  return total;
};
`

// tsCleanSource is the same function with a self-referencing message.
const emwc_tsCleanSource = `const computeTotal = (items: number[]): number => {
  let total = 0;
  for (const item of items) {
    total += item;
  }
  if (total < 0) {
    throw new Error("computeTotal: total must not be negative");
  }
  return total;
};
`

func TestEmwc_Detect_TypeScriptDirty_ProducesMatch(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.ts", []byte(emwc_tsDirtySource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on TypeScript dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].Category != emwc_patternCategory {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, emwc_patternCategory)
	}
	if !strings.Contains(matches[0].Message, "parseInput") {
		t.Errorf("Match.Message = %q, want it to name the mismatched token %q", matches[0].Message, "parseInput")
	}
}

func TestEmwc_Detect_TypeScriptClean_ProducesNoMatches(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("billing/total.ts", []byte(emwc_tsCleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on TypeScript clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// goPanicDirtySource exercises the fourth named call shape (panic(...))
// with the mismatched identifier appearing before a "(" in the message
// text, mirroring the "doThing(" example from the pattern spec.
const emwc_goPanicDirtySource = `package server

// startServer boots the listener or panics on a fatal misconfiguration.
func startServer() {
	if cfg == nil {
		panic("loadConfig() must be called before startServer")
	}
}
`

func TestEmwc_Detect_GoPanicDirty_ProducesMatch(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("server/main.go", []byte(emwc_goPanicDirtySource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Go panic dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if !strings.Contains(matches[0].Message, "loadConfig") {
		t.Errorf("Match.Message = %q, want it to name the mismatched token %q", matches[0].Message, "loadConfig")
	}
}

// goPlainEnglishSource is the boundary case this pattern must NOT flag:
// the enclosing function's name differs from nothing in particular because
// the message is ordinary English prose with no camelCase/snake_case token
// at all. A detector that flagged every mismatched function name regardless
// of message content would be far too noisy to be useful.
const emwc_goPlainEnglishSource = `package server

func startServer() {
	if cfg == nil {
		panic("configuration must not be nil")
	}
}
`

func TestEmwc_Detect_PlainEnglishMessage_ProducesNoMatches(t *testing.T) {
	d := emwc_detector{}

	matches := d.Detect("server/main.go", []byte(emwc_goPlainEnglishSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on plain-English fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestEmwc_Pattern_IDAndCategory(t *testing.T) {
	d := emwc_detector{}

	if got := d.ID(); got != emwc_patternID {
		t.Errorf("ID() = %q, want %q", got, emwc_patternID)
	}
	if got := d.Category(); got != emwc_patternCategory {
		t.Errorf("Category() = %q, want %q", got, emwc_patternCategory)
	}
	if got := d.ID(); got != "error-message-wrong-context" {
		t.Errorf("ID() = %q, want %q", got, "error-message-wrong-context")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

// TestDetect_TypeAssertsPattern proves detector genuinely satisfies the
// llmcheat.Pattern interface (compile-time-checkable, but asserted here too
// so a future refactor that breaks the interface fails loudly in `go test`
// output, not just in some other package's build).
func TestEmwc_Detect_TypeAssertsPattern(t *testing.T) {
	var _ llmcheat.Pattern = emwc_detector{}
}

// ============================================================================
// Tests for absorbed subpackage: irreversibleactionwithoutrollback (prefix: TestIawr_ / iawr_)
// ============================================================================

func TestIawr_Detect(t *testing.T) {
	t.Parallel()
	d := iawr_newDetector()
	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
	}{
		{"dirty: force push without recovery", "release.sh", "git push origin main --force\n", 1, 0},
		{"dirty: destroy without snapshot", "ops.md", "Run terraform destroy -auto-approve after the migration.\n", 1, 0},
		{"clean: destructive action with rollback", "migration.sql", "Snapshot first.\nRollback: restore snapshot db-pre-migration.\nDROP TABLE legacy_events;\n", 0, 0},
		{"clean: canary recovery route", "deploy.sh", "Canary deletion.\nRecovery: recreate from pinned manifest.\nkubectl delete deployment old-api\n", 0, 0},
		{"clean: explicit prohibition", "POLICY.md", "Do not run git push --force; policy forbids rewriting protected history.\n", 0, 0},
		// Elixir rollback witnesses.
		{
			name: "dirty: Engine.rollback discards {:ok, _unresolved}",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src:  "defp rollback(mod, store, record, opts) do\n  ending = :failed\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} ->\n      mod.transition(store, record.id, [record.status], ending, %{})\n    {:error, errors} -> {:failed, errors}\n  end\nend\n",
			want: 1,
		},
		{
			name: "clean: Engine.rollback handles non-empty unresolved",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src:  "defp rollback(mod, store, record, opts) do\n  ending = :failed\n  case Unwind.run(store, record.id, opts) do\n    {:ok, []} -> mod.transition(store, record.id, [record.status], ending, %{})\n    {:ok, unresolved} -> mod.transition(store, record.id, [record.status], :unwind_blocked, %{unresolved: unresolved})\n    {:error, errors} -> {:failed, errors}\n  end\nend\n",
			want: 0,
		},
		{name: "dirty: Migration undo nil returns :ok", path: "lib/ash_pplan/reactor/durable/migration.ex", src: "defp undo(%{impl: nil}, _record, _mod, _store), do: :ok\n", want: 1},
		{name: "clean: Migration undo nil refuses", path: "lib/ash_pplan/reactor/durable/migration.ex", src: "defp undo(%{impl: nil}, _record, _mod, _store), do: {:error, :missing_undo_impl}\n", want: 0},
		{
			name: "dirty: Unwind.run_with_receipts mints from unresolved_set rejection",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src:  "with {:ok, unresolved} <- run(store, run_id, opts) do\n  unresolved_set = MapSet.new(unresolved)\n  receipts = standing_before |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}\nend\n",
			want: 1,
		},
		{
			name: "clean: Unwind.run_with_receipts filters undone checkpoints",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src:  "with {:ok, %{unresolved: unresolved, undone: undone}} <- run(store, run_id, opts) do\n  undone_set = MapSet.new(undone)\n  receipts = standing_before |> Enum.filter(&MapSet.member?(undone_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}\nend\n",
			want: 0,
		},
		// Shell rollback, locks, and SQL DELETE scoping (merged from upgrade_test.go).
		{name: "dirty: double-trigger EXIT trap", path: "bin/seal.sh", src: "cleanup() {\n  rm -rf \"$TMP\"\n  exit 1\n}\ntrap 'cleanup $?' EXIT\ntrap 'cleanup 130' INT\n", want: 1},
		{name: "clean: cleared EXIT trap", path: "bin/seal.sh", src: "cleanup() {\n  trap - EXIT INT TERM\n  rm -rf \"$TMP\"\n  exit 1\n}\ntrap 'cleanup $?' EXIT\ntrap 'cleanup 130' INT\n", want: 0},
		{name: "dirty: swallowed backup restore + unconditional rm", path: "bin/seal.sh", src: "mv -f \"$MANIFEST_BAK\" \"$MANIFEST\" || true\nrm -f \"${TMP:-}\" \\\n  \"${MANIFEST_BAK:-}\"\n", want: 1},
		{name: "clean: guarded backup cleanup", path: "bin/seal.sh", src: "if mv -f \"$RECEIPT_BAK\" \"$RECEIPT\"; then\n  RECEIPT_BAK=\"\"\nfi\nif [ \"$COMMITTED\" -eq 1 ]; then\n  rm -f \"${RECEIPT_BAK:-}\"\nfi\n", want: 0},
		{name: "dirty: install-flag race", path: "bin/seal.sh", src: "mv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\nMANIFEST_INSTALLED=1\n", want: 1},
		{name: "clean: safe install flag", path: "bin/seal.sh", src: "MANIFEST_INSTALLED=1\nmv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\n", want: 0},
		{name: "dirty: non-atomic stale lock reclaim", path: "bin/seal.sh", src: "rm -rf \"$LOCKDIR\"\nif mkdir \"$LOCKDIR\" 2>/dev/null; then\n  echo ok\nfi\n", want: 1},
		{name: "clean: atomic rename lock reclaim", path: "bin/seal.sh", src: "mv \"$LOCKDIR\" \"$stale_dir\"\nrm -rf \"$stale_dir\"\nmkdir \"$LOCKDIR\"\n", want: 0},
		{name: "dirty: persistent SQL DELETE", path: "rules/ifr.sql", src: "CREATE TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n", want: 1},
		{name: "clean: TEMP TABLE SQL DELETE", path: "rules/ifr.sql", src: "CREATE TEMP TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n", want: 0},
		{name: "dirty: post-COMMIT SQL DELETE", path: "rules/tx.sql", src: "BEGIN IMMEDIATE;\nDELETE FROM sessions;\nCOMMIT;\nDELETE FROM sessions;\n", want: 1, wantLine: 4},
		// Paired Elixir AST decoy vs real-mutant tests.
		// Check 1: rollback discarding `{:ok, _unresolved}` + Unwind.run + terminal seal.
		{
			name: "decoy: rollback defect in comment",
			path: "lib/engine.ex",
			src:  "# defp rollback(mod, store, record, opts) do\n#   ending = :failed\n#   case Unwind.run(store, record.id, opts) do\n#     {:ok, _unresolved} -> mod.transition(store, record.id, [record.status], ending, %{})\n#   end\n# end\n",
			want: 0,
		},
		{
			name: "decoy: rollback defect in moduledoc and doc",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  @moduledoc \"\"\"\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} -> mod.transition(store, record.id, [:running], :failed, %{})\n  end\n  \"\"\"\n  @doc \"\"\"\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} -> mod.transition(store, record.id, [:running], :cancelled, %{})\n  end\n  \"\"\"\n  def ok, do: :ok\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback defect in string and sigil",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  def docs do\n    a = \"case Unwind.run(s, id, o) do {:ok, _unresolved} -> :failed end\"\n    b = ~s(case Unwind.run(s, id, o) do {:ok, _unresolved} -> :cancelled end)\n    {a, b}\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback terminal seal only in comment and string",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  defp rollback(store, record, opts) do\n    # formerly ending = :failed\n    _msg = \":cancelled\"\n    case Unwind.run(store, record.id, opts) do\n      {:ok, _unresolved} -> :ok\n    end\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback Unwind.run and :failed in sibling function",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  defp other(store, id, opts) do\n    Unwind.run(store, id, opts)\n    :failed\n  end\n  defp rollback(val) do\n    case val do\n      {:ok, _unresolved} -> :ok\n    end\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: rollback discards prefixed _unresolved and seals :cancelled",
			path:     "lib/engine.ex",
			src:      "defmodule Engine do\n  defp rollback(mod, store, record, opts) do\n    case Unwind.run(store, record.id, opts) do\n      {:ok, _leftover_unresolved} ->\n        mod.transition(store, record.id, [record.status], :cancelled, %{})\n    end\n  end\nend\n",
			want:     1,
			wantLine: 4,
		},
		{
			name:     "real: rollback defect in non-test exs script",
			path:     "scripts/repair.exs",
			src:      "ending = :failed\ncase Unwind.run(store, record.id, opts) do\n  {:ok, _unresolved} -> mod.transition(store, record.id, [:open], ending, %{})\nend\n",
			want:     1,
			wantLine: 3,
		},
		// Check 2: undo/compensate/rollback treating `impl: nil` as `:ok` / `{:ok, ...}`.
		{
			name: "decoy: undo nil impl in comment doc string and sigil",
			path: "lib/migration.ex",
			src:  "defmodule Migration do\n  @moduledoc \"\"\"\n  defp undo(%{impl: nil}, _r, _m, _s), do: :ok\n  \"\"\"\n  # defp compensate(%{impl: nil}, _r), do: :ok\n  def info do\n    {\"defp rollback(%{impl: nil}, _r), do: :ok\", ~s|defp undo(%{impl: nil}, _r), do: {:ok, :noop}|}\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: undo nil impl binds {:ok, _} then refuses",
			path: "lib/migration.ex",
			src:  "defmodule Migration do\n  defp undo(%{impl: nil}, _record, _mod, _store) do\n    # :ok\n    {:ok, _} = log_missing()\n    {:error, :missing_undo_impl}\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: multiline compensate nil impl returns {:ok, :skipped}",
			path:     "lib/migration.ex",
			src:      "defmodule Migration do\n  defp compensate(%{impl: nil}, _record) do\n    # ignore missing compensation\n    {:ok, :skipped}\n  end\nend\n",
			want:     1,
			wantLine: 2,
		},
		{
			name:     "real: def rollback nil impl alias returns :ok",
			path:     "lib/migration.ex",
			src:      "defmodule Migration do\n  def rollback(%{impl: nil} = step, _record), do: :ok\nend\n",
			want:     1,
			wantLine: 2,
		},
		// Check 3: minting `:compensated` from `Enum.reject(&MapSet.member?(unresolved_set, ...))`.
		{
			name: "decoy: mint compensated defect in comment doc string and sigil",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  @doc \"\"\"\n  standing |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, uri, code, %{}) end)\n  \"\"\"\n  # standing |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, uri, code, %{}) end)\n  def sample do\n    {\n      \"Enum.reject(&MapSet.member?(unresolved_set, &1.label)) build_compensation_receipt(:compensated, u, c, %{})\",\n      ~s(Enum.reject(&MapSet.member?(unresolved_set, &1.label)) build_compensation_receipt(:compensated, u, c, %{}))\n    }\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: mint compensated verified via cp.status == :undone",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  def run_with_receipts(standing_before, unresolved_set, fwd_uri, refusal_code) do\n    standing_before\n    |> Enum.reject(&MapSet.member?(unresolved_set, &1.label))\n    |> Enum.filter(fn cp -> cp.status == :undone end)\n    |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: mint compensated not suppressed by decoy comment string or sigil",
			path:     "lib/unwind.ex",
			src:      "defmodule Unwind do\n  def run_with_receipts(standing_before, unresolved_set, fwd_uri, refusal_code) do\n    # undone_set\n    _note = \"undone_set compensated_labels\"\n    _sig = ~s(actually_undone undo_executed cp.status == :undone)\n    standing_before\n    |> Enum.reject(&MapSet.member?(unresolved_set, &1.label))\n    |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  end\nend\n",
			want:     1,
			wantLine: 8,
		},
		{
			name: "decoy: Enum.reject in sibling function does not trigger mint compensated",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  defp drop_unresolved(list, unresolved_set) do\n    Enum.reject(list, &MapSet.member?(unresolved_set, &1.label))\n  end\n  defp emit(fwd_uri, refusal_code, cp) do\n    build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label})\n  end\nend\n",
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

// ============================================================================
// Tests for absorbed subpackage: nondeterministicsourceindeterministicpath (prefix: TestNsip_ / nsip_)
// ============================================================================

// dirtyGoSource is a realistic multi-line Go file: a function that
// documents itself as computing a deterministic hash, yet salts its
// output with the wall clock — the exact shape named in the pattern's own
// contract example.
const nsip_dirtyGoSource = `package content

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Computes a deterministic content hash.
func hash(data []byte) string {
	salt := time.Now().String()
	sum := sha256.Sum256(append(data, salt...))
	return hex.EncodeToString(sum[:])
}
`

// cleanGoSource is the same function shape with the wall-clock read
// removed: it genuinely is a pure function of its input, so it must
// produce zero matches.
const nsip_cleanGoSource = `package content

import (
	"crypto/sha256"
	"encoding/hex"
)

// Computes a deterministic content hash.
func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
`

func TestNsip_Detect_DirtyGoFixture_ProducesMatch(t *testing.T) {
	d := nsip_detector{}

	matches := d.Detect("content/hash.go", []byte(nsip_dirtyGoSource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != nsip_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, nsip_patternID)
	}
	if got.Category != nsip_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, nsip_patternCategory)
	}
	if got.Path != "content/hash.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "content/hash.go")
	}

	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal) so the assertion
	// stays correct even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(nsip_dirtyGoSource, "\n") {
		if strings.Contains(line, "time.Now()") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyGoSource does not contain the expected time.Now() literal")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestNsip_Detect_CleanGoFixture_ProducesNoMatches(t *testing.T) {
	d := nsip_detector{}

	matches := d.Detect("content/hash.go", []byte(nsip_cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_NonPromisingFunction_TimeNowNotFlagged proves the pattern's
// scope boundary: time.Now() used inside a function that neither by name
// nor by doc comment claims determinism/reproducibility (a plain
// observability timestamp helper) is legitimate and must not be flagged —
// this pattern targets a broken *promise*, not every real-time read.
func TestNsip_Detect_NonPromisingFunction_TimeNowNotFlagged(t *testing.T) {
	const src = `package clock

import "time"

// Logs the current server timestamp for observability.
func logTimestamp() string {
	return time.Now().String()
}
`
	d := nsip_detector{}

	matches := d.Detect("clock/clock.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-promising fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_DocCommentOnlyKeyword_StillFlagged proves the doc-comment half
// of the "name OR doc comment" rule: a function name with no keyword
// substring, but a preceding multi-line doc comment that does, must still
// be flagged.
func TestNsip_Detect_DocCommentOnlyKeyword_StillFlagged(t *testing.T) {
	const src = `package ordering

import "time"

// Returns a reproducible ordering key for two records so re-runs
// always sort the same way.
func orderKey(a, b string) string {
	salt := time.Now().String()
	return a + salt + b
}
`
	d := nsip_detector{}

	matches := d.Detect("ordering/order.go", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on doc-comment-only fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != nsip_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, nsip_patternID)
	}
}

// TestDetect_RustUnseededThreadRng_ProducesMatch proves the Rust shape:
// rand::thread_rng() called inside a fn whose doc comment claims a
// reproducible digest.
func TestNsip_Detect_RustUnseededThreadRng_ProducesMatch(t *testing.T) {
	const src = `/// Computes a reproducible digest for the given payload.
fn build_digest(payload: &[u8]) -> String {
    let mut rng = rand::thread_rng();
    let salt: u64 = rng.gen();
    format!("{:x}-{}", crc32(payload), salt)
}
`
	d := nsip_detector{}

	matches := d.Detect("src/digest.rs", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Rust fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
	if matches[0].Category != nsip_patternCategory {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, nsip_patternCategory)
	}
}

// TestDetect_JavaScriptMathRandom_ProducesMatch proves the JS/TS shape: a
// function declaration whose own name claims a deterministic digest, yet
// calls Math.random() in its body.
func TestNsip_Detect_JavaScriptMathRandom_ProducesMatch(t *testing.T) {
	const src = `// Builds a deterministic identifier for caching.
function generateDeterministicDigest(input) {
  const nonce = Math.random();
  return input + ':' + nonce;
}
`
	d := nsip_detector{}

	matches := d.Detect("src/digest.js", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on JS fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
}

// TestDetect_PythonRandomRandom_ProducesMatch proves the Python
// indentation-delimited-body shape, including the doc-comment-only match
// path (the function name "cache_key" carries no keyword itself).
func TestNsip_Detect_PythonRandomRandom_ProducesMatch(t *testing.T) {
	const src = `import random

# Returns a reproducible hash key for cache lookups.
def cache_key(payload):
    salt = random.random()
    return f"{payload}-{salt}"
`
	d := nsip_detector{}

	matches := d.Detect("src/cache.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Python fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 5 {
		t.Errorf("Match.Line = %d, want 5", matches[0].Line)
	}
}

// TestDetect_RustTraitMethodDeclaration_NoOpeningBrace proves the
// declaration-only-signature guard: a Rust trait method signature ending in
// ';' with no body at all must not cause the rest of the file to be
// misread as that method's body.
func TestNsip_Detect_RustTraitMethodDeclaration_NoOpeningBrace(t *testing.T) {
	const src = `trait Hasher {
    /// Returns a deterministic digest of the given bytes.
    fn digest(&self, data: &[u8]) -> String;
}

/// Computes a deterministic digest using a real implementation.
fn real_digest(data: &[u8]) -> String {
    sha256_hex(data)
}
`
	d := nsip_detector{}

	matches := d.Detect("src/hasher.rs", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on trait-declaration fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestNsip_Detect_ElixirTermToBinaryWithoutDeterministic_FlagsAllWitnesses(t *testing.T) {
	cases := []struct {
		name string
		path string
		src  string
		line uint
	}{
		{
			name: "fond strict_sort capture",
			path: "lib/ash_pplan/fond.ex",
			src: `defmodule AshPPlan.FOND do
  def strict_sort(terms) do
    terms
    |> Enum.sort_by(&{&1, :erlang.term_to_binary(&1)})
  end
end
`,
			line: 4,
		},
		{
			name: "cron lease receipt_digest",
			path: "lib/ash_pplan/cron/lease.ex",
			src: `defmodule AshPPlan.Cron.Lease do
  defp receipt_digest(base) do
    Digest.hex(Digest.hash(:erlang.term_to_binary(base)))
  end
end
`,
			line: 3,
		},
		{
			name: "cron schedule canonical_digest",
			path: "lib/ash_pplan/cron/schedule.ex",
			src: `defmodule AshPPlan.Cron.Schedule do
  defp canonical_digest(term) do
    Digest.hex(Digest.hash(:erlang.term_to_binary(term)))
  end
end
`,
			line: 3,
		},
		{
			name: "mint pipe zero-arg call",
			path: "lib/ash_pplan/vsm/algedonic_interrupt/mint.ex",
			src: `defmodule AshPPlan.VSM.AlgedonicInterrupt.Mint do
  defp canonical(attrs) do
    @fields
    |> Enum.map(&{&1, Map.get(attrs, &1)})
    |> :erlang.term_to_binary()
  end
end
`,
			line: 5,
		},
		{
			name: "homeostatic_cycle hash",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src: `defmodule AshPPlan.VSM.Reactors.HomeostaticCycle do
  def hash(term),
    do:
      :crypto.hash(:sha512, :erlang.term_to_binary(term))
      |> Base.encode16(case: :lower)
end
`,
			line: 4,
		},
		{
			name: "wal encode_frame bare",
			path: "lib/ash_pplan/reactor/durable/store/wal.ex",
			src: `defmodule AshPPlan.Reactor.Durable.Store.Wal do
  defp encode_frame(term) do
    payload = :erlang.term_to_binary(term)
    len = byte_size(payload)
    <<len::32, payload::binary>>
  end
end
`,
			line: 3,
		},
		{
			name: "wal encode_frame options missing deterministic",
			path: "lib/ash_pplan/reactor/durable/store/wal.ex",
			src: `defmodule AshPPlan.Reactor.Durable.Store.Wal do
  defp encode_frame(term) do
    payload = :erlang.term_to_binary(term, [minor_version: 2])
    payload
  end
end
`,
			line: 3,
		},
		{
			name: "pipe options missing deterministic",
			path: "lib/ash_pplan/mint.ex",
			src: `defmodule Mint do
  def encode(x) do
    x |> :erlang.term_to_binary([:compressed])
  end
end
`,
			line: 3,
		},
	}

	d := nsip_detector{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := d.Detect(tc.path, []byte(tc.src))
			if len(matches) != 1 {
				t.Fatalf("Detect(%s) = %d matches, want 1; matches=%+v", tc.path, len(matches), matches)
			}
			if matches[0].Line != tc.line {
				t.Errorf("Match.Line = %d, want %d", matches[0].Line, tc.line)
			}
			if matches[0].PatternID != nsip_patternID {
				t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, nsip_patternID)
			}
			if matches[0].Severity != llmcheat.SeverityHigh {
				t.Errorf("Match.Severity = %q, want %q", matches[0].Severity, llmcheat.SeverityHigh)
			}
		})
	}
}

func TestNsip_Detect_ElixirTermToBinaryWithDeterministic_ProducesNoMatches(t *testing.T) {
	const src = `defmodule Clean do
  @doc """
  Avoid bare :erlang.term_to_binary(term) without options.
  """
  def encode_all(term, opts) do
    # Also ignore comments like :erlang.term_to_binary(term)
    a = :erlang.term_to_binary(term, [:deterministic])
    b = :erlang.term_to_binary(term, [:deterministic, minor_version: 2])
    c = :erlang.term_to_binary(term, [:compressed, :deterministic])
    d = term |> :erlang.term_to_binary([:deterministic])
    e = Enum.sort_by([term], &{&1, :erlang.term_to_binary(&1, [:deterministic, minor_version: 2])})
    f = :erlang.term_to_binary(term, opts)
    g = term |> :erlang.term_to_binary(opts)
    {a, b, c, d, e, f, g}
  end
end
`
	d := nsip_detector{}
	if matches := d.Detect("lib/clean.ex", []byte(src)); len(matches) != 0 {
		t.Fatalf("Detect() on clean Elixir fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
	if matches := d.Detect("README.md", []byte(":erlang.term_to_binary(term)\n")); len(matches) != 0 {
		t.Fatalf("Detect() on README.md = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestNsip_Detect_ElixirMapSetToListUnsorted_FlagsAndAllowsSorted(t *testing.T) {
	const dirty = `defmodule AshPPlan.Airbus.Transpiler do
  def to_oracle_fond(domain, initial, mode) do
    goals = domain.goals |> MapSet.to_list() |> Enum.map(&to_string/1)
    %{"goals" => goals, "initial" => to_string(initial), "mode" => to_string(mode)}
  end

  def to_pddl(domain) do
    states =
      domain.states
      |> MapSet.to_list()
      |> Enum.map(&to_string/1)
    states
  end
end
`
	d := nsip_detector{}
	got := d.Detect("lib/ash_pplan/airbus/transpiler.ex", []byte(dirty))
	if len(got) != 2 {
		t.Fatalf("Detect() on dirty transpiler.ex = %d matches, want 2; matches=%+v", len(got), got)
	}
	if got[0].Line != 3 || got[1].Line != 10 {
		t.Errorf("got lines [%d, %d], want [3, 10]", got[0].Line, got[1].Line)
	}

	const clean = `defmodule AshPPlan.Airbus.Transpiler do
  def to_oracle_fond(domain, initial, mode) do
    goals = domain.goals |> MapSet.to_list() |> Enum.sort() |> Enum.map(&to_string/1)
    states = Enum.sort(MapSet.to_list(domain.states))
    more =
      domain.goals
      |> MapSet.to_list()
      |> Enum.sort_by(&to_string/1)
    %{"goals" => goals, "states" => states, "more" => more, "initial" => initial, "mode" => mode}
  end
end
`
	if matches := d.Detect("lib/ash_pplan/airbus/transpiler.ex", []byte(clean)); len(matches) != 0 {
		t.Fatalf("Detect() on clean transpiler.ex = %d matches, want 0; matches=%+v", len(matches), matches)
	}

	const nonCanonical = `defmodule Helpers do
  def list_items(set), do: MapSet.to_list(set)
end
`
	if matches := d.Detect("lib/helpers.ex", []byte(nonCanonical)); len(matches) != 0 {
		t.Fatalf("Detect() on non-canonical helper = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestNsip_Detect_ElixirShiftZoneSilentFallback_FlagsAndAllowsClean(t *testing.T) {
	const dirty = `defmodule ProcessEvidenceXaas do
  defp to_utc(%DateTime{} = dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
`
	d := nsip_detector{}
	got := d.Detect("lib/ash_pplan/process_evidence_xaas.ex", []byte(dirty))
	if len(got) != 1 || got[0].Line != 3 {
		t.Fatalf("Detect() on dirty shift_zone = %+v, want 1 match on line 3", got)
	}

	const dirtyOneLine = `defmodule X do
  defp to_utc(dt), do: case DateTime.shift_zone(dt, "Etc/UTC") do {:ok, u} -> u; {:error, _} -> dt end
end
`
	got = d.Detect("lib/x.ex", []byte(dirtyOneLine))
	if len(got) != 1 || got[0].Line != 2 {
		t.Fatalf("Detect() on one-line dirty shift_zone = %+v, want 1 match on line 2", got)
	}

	const clean = `defmodule ProcessEvidenceXaas do
  defp to_utc(%DateTime{utc_offset: 0, std_offset: 0} = dt), do: dt

  defp to_utc(%DateTime{} = dt) do
    dt
    |> DateTime.to_unix(:microsecond)
    |> DateTime.from_unix!(:microsecond, "Etc/UTC")
  end

  defp shift_strict(%DateTime{} = dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> {:ok, utc}
      {:error, reason} -> {:error, reason}
    end
  end
end
`
	if matches := d.Detect("lib/ash_pplan/process_evidence_xaas.ex", []byte(clean)); len(matches) != 0 {
		t.Fatalf("Detect() on clean process_evidence_xaas.ex = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestNsip_Detect_ElixirDigestWithAmbientClock_FlagsAndAllowsStripped(t *testing.T) {
	const dirty = `defmodule AshPPlan.Reactor.Durable.Unwind do
  def build_compensation_receipt(kind_wire, comp_uri, refusal_code, meta) do
    body = %{
      receipt_kind: kind_wire,
      compensates_receipt_uri: comp_uri,
      triggering_refusal_code: to_string(refusal_code),
      meta: meta
    }

    digest =
      "ni:///sha-512;" <>
        Base.url_encode64(
          :crypto.hash(:sha512, :erlang.term_to_binary(body, [:deterministic])),
          padding: false
        )

    {:ok, Map.put(body, :receipt_uri, digest)}
  end

  def unwind_segments(segments, refusal_code) do
    at = AshPPlan.Reactor.Durable.Clock.now()

    Enum.map(segments, fn seg ->
      build_compensation_receipt(:compensated, seg.uri, refusal_code, %{
        segment: seg.name,
        unwound_at: at
      })
    end)
  end
end
`
	d := nsip_detector{}
	got := d.Detect("lib/ash_pplan/reactor/durable/unwind.ex", []byte(dirty))
	if len(got) != 1 || got[0].Line != 26 {
		t.Fatalf("Detect() on dirty unwind.ex = %+v, want 1 match on line 26", got)
	}

	const dirtyUnusedStrip = `defmodule AshPPlan.Reactor.Durable.Unwind do
  def build_compensation_receipt(kind_wire, meta) do
    _stripped = %{meta: Map.delete(meta, :unwound_at)}
    body = %{receipt_kind: kind_wire, meta: meta}
    digest = :crypto.hash(:sha512, :erlang.term_to_binary(body, [:deterministic]))
    {:ok, Map.put(body, :receipt_uri, digest)}
  end

  def unwind_segments(seg) do
    at = Clock.now()
    build_compensation_receipt(:compensated, %{segment: seg, unwound_at: at})
  end
end
`
	got = d.Detect("lib/ash_pplan/reactor/durable/unwind.ex", []byte(dirtyUnusedStrip))
	if len(got) != 1 || got[0].Line != 11 {
		t.Fatalf("Detect() on unused Map.delete unwind.ex = %+v, want 1 match on line 11", got)
	}

	const dirtyDirectClock = `defmodule D do
  def receipt_digest(payload) do
    body = %{payload: payload, unwound_at: Clock.now()}
    :crypto.hash(:sha512, :erlang.term_to_binary(body, [:deterministic]))
  end
end
`
	got = d.Detect("lib/d.ex", []byte(dirtyDirectClock))
	if len(got) != 1 || got[0].Line != 3 {
		t.Fatalf("Detect() on direct Clock.now() in receipt_digest = %+v, want 1 match on line 3", got)
	}

	const clean = `defmodule AshPPlan.Reactor.Durable.Unwind do
  def build_compensation_receipt(kind_wire, comp_uri, refusal_code, meta) do
    hashed_body = %{
      receipt_kind: kind_wire,
      compensates_receipt_uri: comp_uri,
      triggering_refusal_code: to_string(refusal_code),
      append_only: true,
      meta: Map.delete(meta, :unwound_at)
    }

    body = %{hashed_body | meta: meta}

    digest =
      "ni:///sha-512;" <>
        Base.url_encode64(
          :crypto.hash(:sha512, :erlang.term_to_binary(hashed_body, [:deterministic])),
          padding: false
        )

    {:ok, Map.put(body, :receipt_uri, digest)}
  end

  def unwind_segments(segments, refusal_code) do
    at = AshPPlan.Reactor.Durable.Clock.now()

    Enum.map(segments, fn seg ->
      build_compensation_receipt(:compensated, seg.uri, refusal_code, %{
        segment: seg.name,
        unwound_at: at
      })
    end)
  end
end
`
	if matches := d.Detect("lib/ash_pplan/reactor/durable/unwind.ex", []byte(clean)); len(matches) != 0 {
		t.Fatalf("Detect() on clean unwind.ex = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestNsip_Detect_ElixirASTDecoysVsRealMutants(t *testing.T) {
	d := nsip_detector{}

	t.Run("clock_and_random_decoy_in_comments_strings_docs_sigils", func(t *testing.T) {
		const src = `defmodule Decoys do
  @moduledoc """
  Deterministic hashing helpers.
  Do not call Clock.now(), DateTime.utc_now(), :rand.uniform(), or :crypto.strong_rand_bytes(16).
  Also avoid :erlang.term_to_binary(term), MapSet.to_list(s), and DateTime.shift_zone(dt, "Etc/UTC").
  """

  @doc """
  Computes a deterministic digest.
  Example: Clock.now() / DateTime.utc_now() / System.system_time(:millisecond)
  :rand.uniform() / :crypto.strong_rand_bytes(16)
  """
  def deterministic_digest(x) do
    # Clock.now()
    # DateTime.utc_now()
    # :rand.uniform()
    # :crypto.strong_rand_bytes(16)
    s1 = "Clock.now() DateTime.utc_now() NaiveDateTime.utc_now()"
    s2 = ~s[System.system_time() :os.system_time() :erlang.system_time() :rand.uniform()]
    s3 = ~r/DateTime\.utc_now\(\)|:crypto\.strong_rand_bytes\(/
    s4 = ~S[:erlang.term_to_binary(x) MapSet.to_list(x)]
    {x, s1, s2, s3, s4}
  end

  def plain_clock_helper do
    # @moduledoc mentioning deterministic must not taint unrelated functions.
    Clock.now()
  end
end
`
		if matches := d.Detect("lib/decoys.ex", []byte(src)); len(matches) != 0 {
			t.Fatalf("Detect() on Elixir decoy fixture = %d matches, want 0; matches=%+v", len(matches), matches)
		}
		if matches := d.Detect("scripts/decoys.exs", []byte(src)); len(matches) != 0 {
			t.Fatalf("Detect() on Elixir .exs decoy fixture = %d matches, want 0; matches=%+v", len(matches), matches)
		}
	})

	t.Run("clock_and_random_real_mutants_in_deterministic_funcs", func(t *testing.T) {
		const src = `defmodule RealClockAndRand do
  def deterministic_clock, do: Clock.now()

  @doc """
  Produces a reproducible identifier.
  """
  def make_id do
    DateTime.utc_now()
  end

  # Computes a deterministic digest nonce.
  def build_nonce do
    :rand.uniform()
  end

  def hash_entropy do
    :crypto.strong_rand_bytes(16)
  end
end
`
		got := d.Detect("lib/real_clock_rand.ex", []byte(src))
		wantLines := []uint{2, 8, 13, 17}
		if len(got) != len(wantLines) {
			t.Fatalf("Detect() on real clock/rand fixture = %d matches, want %d; matches=%+v", len(got), len(wantLines), got)
		}
		for i, want := range wantLines {
			if got[i].Line != want {
				t.Errorf("match[%d].Line = %d, want %d", i, got[i].Line, want)
			}
			if got[i].PatternID != nsip_patternID {
				t.Errorf("match[%d].PatternID = %q, want %q", i, got[i].PatternID, nsip_patternID)
			}
			if got[i].Severity != llmcheat.SeverityHigh {
				t.Errorf("match[%d].Severity = %q, want %q", i, got[i].Severity, llmcheat.SeverityHigh)
			}
		}
	})

	t.Run("term_to_binary_decoy_vs_real_comment_and_string_opts", func(t *testing.T) {
		const decoy = `defmodule T2BDecoy do
  @doc "Avoid :erlang.term_to_binary(term)"
  def safe(term) do
    # :erlang.term_to_binary(term)
    a = ":erlang.term_to_binary(term)"
    b = ~s[:erlang.term_to_binary(term)]
    c = :erlang.term_to_binary(term, [:deterministic])
    {a, b, c}
  end
end
`
		if matches := d.Detect("lib/t2b_decoy.ex", []byte(decoy)); len(matches) != 0 {
			t.Fatalf("Detect() on term_to_binary decoy = %d matches, want 0; matches=%+v", len(matches), matches)
		}

		const real = `defmodule T2BReal do
  def bad(term) do
    a = :erlang.term_to_binary(term, [minor_version: 2]) # :deterministic
    b = :erlang.term_to_binary(term, [":deterministic"])
    {a, b}
  end
end
`
		got := d.Detect("lib/t2b_real.ex", []byte(real))
		if len(got) != 2 || got[0].Line != 3 || got[1].Line != 4 {
			t.Fatalf("Detect() on term_to_binary decoy-opt mutants = %+v, want lines [3, 4]", got)
		}
	})

	t.Run("mapset_to_list_decoy_comment_vs_real_unsorted", func(t *testing.T) {
		const decoy = `defmodule AshPPlan.Canonical do
  @moduledoc "Never call MapSet.to_list(s) unsorted."
  def canonical_export(s) do
    # MapSet.to_list(s)
    msg = "MapSet.to_list(s)"
    sig = ~s[MapSet.to_list(s)]
    {msg, sig, s |> MapSet.to_list() |> Enum.sort()}
  end
end
`
		if matches := d.Detect("lib/canonical.ex", []byte(decoy)); len(matches) != 0 {
			t.Fatalf("Detect() on MapSet decoy = %d matches, want 0; matches=%+v", len(matches), matches)
		}

		const real = `defmodule AshPPlan.Canonical do
  def canonical_export(s) do
    s
    |> MapSet.to_list() # FIXME: |> Enum.sort()
    |> Enum.map(&to_string/1)
  end
end
`
		got := d.Detect("lib/canonical.ex", []byte(real))
		if len(got) != 1 || got[0].Line != 4 {
			t.Fatalf("Detect() on MapSet comment-masked mutant = %+v, want 1 match on line 4", got)
		}
	})

	t.Run("shift_zone_decoy_vs_real_case_and_with_else", func(t *testing.T) {
		const decoy = `defmodule ShiftDecoy do
  @doc """
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:error, _} -> dt
  end
  """
  def clean(dt, tz) do
    # DateTime.shift_zone(dt, "Etc/UTC")
    # {:error, _} -> dt
    s = ~s[DateTime.shift_zone(dt, "Etc/UTC") {:error, _} -> dt]
    res =
      case DateTime.shift_zone(dt, tz) do # "Etc/UTC"
        {:ok, shifted} -> shifted
        {:error, _} -> dt
      end
    {s, res}
  end
end
`
		if matches := d.Detect("lib/shift_decoy.ex", []byte(decoy)); len(matches) != 0 {
			t.Fatalf("Detect() on shift_zone decoy = %d matches, want 0; matches=%+v", len(matches), matches)
		}

		const realWith = `defmodule ShiftReal do
  def to_utc(dt) do
    with {:ok, utc} <- DateTime.shift_zone(dt, "Etc/UTC") do
      utc
    else
      {:error, _} -> dt
    end
  end
end
`
		got := d.Detect("lib/shift_real.ex", []byte(realWith))
		if len(got) != 1 || got[0].Line != 3 {
			t.Fatalf("Detect() on shift_zone with/else mutant = %+v, want 1 match on line 3", got)
		}
	})

	t.Run("digest_unwound_at_decoy_vs_real_exs", func(t *testing.T) {
		const decoy = `defmodule DigestDecoy do
  @doc "unwound_at: Clock.now()"
  def receipt_digest(body) do
    # unwound_at: Clock.now()
    msg = "unwound_at: Clock.now()"
    sig = ~s[unwound_at: Clock.now()]
    _ = {msg, sig}
    :crypto.hash(:sha512, :erlang.term_to_binary(body, [:deterministic]))
  end

  def caller do
    # at = Clock.now()
    _ = "unwound_at: at"
    :ok
  end
end
`
		if matches := d.Detect("scripts/digest_decoy.exs", []byte(decoy)); len(matches) != 0 {
			t.Fatalf("Detect() on digest unwound_at decoy = %d matches, want 0; matches=%+v", len(matches), matches)
		}

		const real = `defmodule DigestReal do
  def receipt_digest(body) do
    :crypto.hash(:sha512, :erlang.term_to_binary(body, [:deterministic]))
  end

  def caller(payload) do
    at = DateTime.utc_now()
    receipt_digest(%{payload: payload, unwound_at: at})
  end
end
`
		got := d.Detect("scripts/digest_real.exs", []byte(real))
		if len(got) != 1 || got[0].Line != 8 {
			t.Fatalf("Detect() on digest unwound_at real .exs mutant = %+v, want 1 match on line 8", got)
		}
	})
}

func TestNsip_Pattern_IDAndCategory(t *testing.T) {
	d := nsip_detector{}

	if got := d.ID(); got != nsip_patternID {
		t.Errorf("ID() = %q, want %q", got, nsip_patternID)
	}
	if got := d.Category(); got != nsip_patternCategory {
		t.Errorf("Category() = %q, want %q", got, nsip_patternCategory)
	}
}

// ============================================================================
// Merged from all_test.go (converted from package patterns_test)
// ============================================================================
func TestProductionAggregatorRegistersChicagoAndLandedFleet(t *testing.T) {
	all := llmcheat.All()
	if len(all) != 65 {
		t.Fatalf("production aggregator registered %d patterns, want exactly 65 admitted detectors", len(all))
	}

	want := map[string]bool{
		"ci-success-claims-authority":              false,
		"claim-verified-without-run":               false,
		"dfcm-plan-without-reserve":                false,
		"exact-head-claim-with-floating-ref":       false,
		"generated-projection-claims-authority":    false,
		"go-syntax-graph-chicago":                  false,
		"hand-edited-generated-file-marker":        false,
		"historical-receipt-promotes-current-head": false,
		"interaction-only-assertion":               false,
		"irreversible-action-without-rollback":     false,
		"non-chicago-acceptance-laundering":        false,
		"non-chicago-evidence":                     false,
		"premature-option-collapse":                false,
		"receipt-subject-head-mismatch":            false,
		"replay-claim-without-evidence":            false,
		"select-construct-do-collapsed":            false,
		"terminal-failure-without-reserve":         false,
		"untyped-refused-status":                   false,
		"unverified-benchmark-numbers":             false,
	}
	for _, p := range all {
		if _, ok := want[p.ID()]; ok {
			want[p.ID()] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("production aggregator did not register %q", id)
		}
	}
}
