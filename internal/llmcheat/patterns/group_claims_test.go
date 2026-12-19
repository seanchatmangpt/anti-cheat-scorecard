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

// Tests for claim, receipt, standing-vocabulary, and benchmark-integrity pattern detectors.

package patterns

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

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
