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
package patterns

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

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
