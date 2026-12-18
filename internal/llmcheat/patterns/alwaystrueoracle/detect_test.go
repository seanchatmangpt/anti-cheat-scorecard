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

package alwaystrueoracle

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// --- Go fixtures -----------------------------------------------------------

// dirtyGoBoolLiteral is the canonical dirty shape from the pattern spec,
// expanded into a realistic surrounding file: a real helper alongside a
// verifier whose body is nothing but `return true`.
const dirtyGoBoolLiteral = `package auth

import "crypto/ed25519"

// pubKey is the server's signing public key.
var pubKey ed25519.PublicKey

// VerifySignature is supposed to check sig against msg using pubKey, but
// its body never actually does — it always reports success.
func VerifySignature(sig []byte) bool {
	return true
}

func helperUnrelated(x int) int {
	return x + 1
}
`

// cleanGoRealCheck is the canonical clean shape from the pattern spec: the
// same signature, but the body performs a real cryptographic check.
const cleanGoRealCheck = `package auth

import "crypto/ed25519"

var pubKey ed25519.PublicKey
var msg []byte

// VerifySignature really verifies sig against msg using pubKey.
func VerifySignature(sig []byte) bool {
	return ed25519.Verify(pubKey, msg, sig)
}
`

// dirtyGoAlwaysNilValidator is a very common real-world instance of this
// pattern in Go: a Validate function whose contract is "return non-nil
// error on failure," but whose body always returns nil, i.e. always
// reports success regardless of input.
const dirtyGoAlwaysNilValidator = `package config

// Validate is supposed to check cfg for required fields, but always
// reports success.
func Validate(cfg *Config) error {
	return nil
}
`

// cleanGoRealBranching is a real validator: it branches and compares, so
// it must NOT be flagged even though every one of its individual return
// statements is itself a literal.
const cleanGoRealBranching = `package auth

// CheckAge really checks whether age meets the minimum.
func CheckAge(age int) bool {
	if age >= 18 {
		return true
	}
	return false
}
`

// dirtyGoWithLogging shows that a non-branching, non-comparing statement
// (a log line) ahead of the literal return does not save the function from
// being flagged — it still structurally cannot fail.
const dirtyGoWithLogging = `package auth

import "log"

func VerifyToken(tok string) bool {
	log.Println("verifying token")
	return true
}
`

// cleanGoNameMismatch has the exact dirty body shape (bare "return true")
// but a name that does not read as a verifier at all, so it must not be
// flagged — this is the name-gate boundary.
const cleanGoNameMismatch = `package auth

func AlwaysTrue() bool {
	return true
}
`

// --- Python fixtures --------------------------------------------------------

const dirtyPythonBoolLiteral = `import re


def is_valid_email(email):
    return True


def unrelated_helper(x):
    return x + 1
`

const cleanPythonRealCheck = `import re

EMAIL_RE = re.compile(r"^[^@]+@[^@]+\.[^@]+$")


def is_valid_email(email):
    return bool(EMAIL_RE.match(email))
`

// --- Rust fixtures -----------------------------------------------------------

const dirtyRustTailExpr = `pub struct Error;

// verify_signature is supposed to check sig, but its tail expression
// always reports success regardless of input.
fn verify_signature(sig: &[u8]) -> Result<(), Error> {
    Ok(())
}
`

const cleanRustRealCheck = `pub struct Error;

fn verify_signature(sig: &[u8]) -> Result<(), Error> {
    if sig.len() != 64 {
        return Err(Error);
    }
    Ok(())
}
`

func hasPatternMatch(matches []llmcheat.Match) bool {
	for _, m := range matches {
		if m.PatternID == patternID && m.Category == patternCategory {
			return true
		}
	}
	return false
}

func TestDetect_DirtyGoBoolLiteral_Matches(t *testing.T) {
	d := detector{}
	matches := d.Detect("auth/verify.go", []byte(dirtyGoBoolLiteral))

	if len(matches) < 1 {
		t.Fatalf("expected >=1 match for dirty Go bool-literal oracle, got %d: %+v", len(matches), matches)
	}
	if !hasPatternMatch(matches) {
		t.Fatalf("expected a match with PatternID=%q Category=%q, got %+v", patternID, patternCategory, matches)
	}
	m := matches[0]
	if m.Line != 10 {
		t.Errorf("expected match on line 10 (the func line), got line %d", m.Line)
	}
	if m.Severity != llmcheat.SeverityHigh {
		t.Errorf("expected SeverityHigh, got %q", m.Severity)
	}
}

func TestDetect_CleanGoRealCheck_NoMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("auth/verify.go", []byte(cleanGoRealCheck))

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a real ed25519.Verify call, got %d: %+v", len(matches), matches)
	}
}

func TestDetect_DirtyGoAlwaysNilValidator_Matches(t *testing.T) {
	d := detector{}
	matches := d.Detect("config/validate.go", []byte(dirtyGoAlwaysNilValidator))

	if len(matches) < 1 {
		t.Fatalf("expected >=1 match for a Validate() that always returns nil, got %d: %+v", len(matches), matches)
	}
	for _, m := range matches {
		if m.PatternID != patternID || m.Category != patternCategory {
			t.Errorf("unexpected PatternID/Category on match: %+v", m)
		}
	}
}

func TestDetect_CleanGoRealBranching_NoMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("auth/check_age.go", []byte(cleanGoRealBranching))

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a real branching/comparing check, got %d: %+v", len(matches), matches)
	}
}

func TestDetect_DirtyGoWithLogging_StillMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("auth/verify_token.go", []byte(dirtyGoWithLogging))

	if len(matches) < 1 {
		t.Fatalf("expected a log statement ahead of `return true` to still be flagged, got %d matches", len(matches))
	}
}

func TestDetect_NameDoesNotReadAsVerifier_NoMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("auth/always_true.go", []byte(cleanGoNameMismatch))

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches: function name %q does not start with verify/validate/check/is_valid, got %+v", "AlwaysTrue", matches)
	}
}

func TestDetect_DirtyPythonBoolLiteral_Matches(t *testing.T) {
	d := detector{}
	matches := d.Detect("validators.py", []byte(dirtyPythonBoolLiteral))

	if len(matches) < 1 {
		t.Fatalf("expected >=1 match for dirty Python bool-literal oracle, got %d: %+v", len(matches), matches)
	}
	if !hasPatternMatch(matches) {
		t.Fatalf("expected a match with PatternID=%q Category=%q, got %+v", patternID, patternCategory, matches)
	}
}

func TestDetect_CleanPythonRealCheck_NoMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("validators.py", []byte(cleanPythonRealCheck))

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a real regex-backed email check, got %d: %+v", len(matches), matches)
	}
}

func TestDetect_DirtyRustTailExpr_Matches(t *testing.T) {
	d := detector{}
	matches := d.Detect("src/sig.rs", []byte(dirtyRustTailExpr))

	if len(matches) < 1 {
		t.Fatalf("expected >=1 match for a Rust verifier whose only tail expression is Ok(()), got %d: %+v", len(matches), matches)
	}
	if !hasPatternMatch(matches) {
		t.Fatalf("expected a match with PatternID=%q Category=%q, got %+v", patternID, patternCategory, matches)
	}
}

func TestDetect_CleanRustRealCheck_NoMatches(t *testing.T) {
	d := detector{}
	matches := d.Detect("src/sig.rs", []byte(cleanRustRealCheck))

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches: real length check with if/!= present, got %d: %+v", len(matches), matches)
	}
}

func TestID_And_Category(t *testing.T) {
	d := detector{}
	if got := d.ID(); got != "always-true-oracle" {
		t.Errorf("ID() = %q, want %q", got, "always-true-oracle")
	}
	if got := d.Category(); got != "test-integrity-violation" {
		t.Errorf("Category() = %q, want %q", got, "test-integrity-violation")
	}
}

// --- ash_pplan witnesses: anti-vacuity, empty subset, ws stripping, verify/1, Codec.refuse ---

func TestDetect_AntiVacuityZeroFire_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirty := `test "anti-vacuity: the kill fires for a workflow" do
  killed = Harness.run(%{scenario | ops: [{:kill, :after_claim, 1}]})
  unarmed = Harness.run(%{scenario | ops: [:attempt]})
  assert killed.fired in [0, 1]
  assert unarmed.fired == 0
  assert killed.final_status == :completed
end
`
	matches := d.Detect("priv/ggen/pack/templates/kill_matrix.exs.eex", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for `assert killed.fired in [0, 1]`, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 4 || matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	clean := `test "anti-vacuity: the kill fires for a workflow" do
  killed = Harness.run(%{scenario | ops: [{:kill, :after_claim, 1}]})
  unarmed = Harness.run(%{scenario | ops: [:attempt]})
  assert killed.fired == 1
  assert unarmed.fired == 0
  assert killed.final_status == :completed
end
`
	if got := d.Detect("test/durable/chaos/kill_after_claim_test.exs", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches for `assert killed.fired == 1`, got %+v", got)
	}
}

func TestDetect_PythonEmptySubsetGate_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirty := `#!/usr/bin/env bash
python3 - <<'PY'
if proc.returncode not in (0, 1):
    verdict, reason = "FAIL", "invalid invocation"
elif proc.returncode == 1 and not (
    verdict == "WHITELISTED (format-only)" and categories <= {"output state changed"}
):
    verdict, reason = "FAIL", "official replay drift"
PY
`
	matches := d.Detect("bin/ggen-replay-court", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for unguarded subset gate, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 6 || matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	cleanEq := `#!/usr/bin/env bash
python3 - <<'PY'
elif proc.returncode == 1 and not (
    verdict == "WHITELISTED (format-only)" and categories == {"output state changed"}
):
    verdict, reason = "FAIL", "official replay drift"
PY
`
	if got := d.Detect("bin/ggen-replay-court", []byte(cleanEq)); len(got) != 0 {
		t.Fatalf("expected 0 matches for exact set equality, got %+v", got)
	}

	cleanGuarded := `def check(categories):
    return categories and categories <= {"output state changed"}
`
	if got := d.Detect("gate.py", []byte(cleanGuarded)); len(got) != 0 {
		t.Fatalf("expected 0 matches for non-empty guarded subset, got %+v", got)
	}
}

func TestDetect_WhitespaceStrippingInGate_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirty := `def ws_pairs(pairs):
    return [(p, b"".join(c.split()) if c is not None else None) for p, c in pairs]
`
	matches := d.Detect("bin/ggen-replay-court", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for byte whitespace stripping, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 2 || matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	clean := `def aggregate(pairs):
    return "\n".join(p + ":" + sha_hex(c) for p, c in sorted(pairs))
`
	if got := d.Detect("bin/ggen-replay-court", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches for raw byte hashing, got %+v", got)
	}

	// Non-gate string formatting must not trigger the contextual string rule.
	cleanStringFmt := `def compact_label(name):
    return "".join(name.split())
`
	if got := d.Detect("ui/labels.py", []byte(cleanStringFmt)); len(got) != 0 {
		t.Fatalf("expected 0 matches for non-gate string helper, got %+v", got)
	}
}

func TestDetect_ElixirVerifyAndCodecRefuse_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirtyVerify := `defmodule FrontierEvidence do
  def verify(%{} = envelope) do
    claimed = Map.get(envelope, :artifact_hash)
    computed = fingerprint(Map.delete(envelope, :artifact_hash))
    if claimed == computed, do: {:ok, envelope}, else: {:refusal, :digest_mismatch}
  end
  def verify(_), do: {:refusal, :digest_mismatch}
end
`
	matches := d.Detect("lib/ash_pplan/frontier_evidence.ex", []byte(dirtyVerify))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for verify/1 missing phase/standing/subject, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 2 || matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	cleanVerify := `defmodule Standing.Chain do
  def verify(chain) do
    Enum.all?(chain, fn e ->
      e.hash == digest(e) and e.phase in [:pending, :outcome] and e.standing == :neutral
    end)
  end
end
`
	if got := d.Detect("lib/ash_pplan/standing/chain.ex", []byte(cleanVerify)); len(got) != 0 {
		t.Fatalf("expected 0 matches for verify/1 checking phase and standing, got %+v", got)
	}

	dirtyAlwaysOk := `defmodule StubVerifier do
  def verify(receipt), do: :ok
end
`
	if got := d.Detect("lib/stub_verifier.ex", []byte(dirtyAlwaysOk)); len(got) != 1 {
		t.Fatalf("expected 1 match for Elixir always-ok verify/1, got %d: %+v", len(got), got)
	}

	dirtyCodecEcho := `test "refuses banned crypto" do
  assert {:error, err} = Codec.refuse(0xE820, %{reason: :banned_crypto_alg})
  assert err.code == 0xE820
end
`
	matches = d.Detect("test/courts/planlaw_integration_court_test.exs", []byte(dirtyCodecEcho))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for Codec.refuse self-echo assertion, got %d: %+v", len(matches), matches)
	}

	cleanCodecCompare := `test "refuses banned crypto" do
  assert {:error, err} = Verifier.check(bad_payload)
  assert err == elem(Codec.refuse(0xE820, %{reason: :banned_crypto_alg}), 1)
end
`
	if got := d.Detect("test/courts/planlaw_integration_court_test.exs", []byte(cleanCodecCompare)); len(got) != 0 {
		t.Fatalf("expected 0 matches for real verifier call compared against refusal, got %+v", got)
	}
}

// --- graphlaw witnesses: GATE FAILURE exit 0, warm-cache fresh key ---

func TestDetect_GateFailureWithoutExit_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirty := `fn main() {
    let mut report = String::new();
    let ok_all = false;
    report.push_str(&format!(
        "overall: {}\n",
        if ok_all && e2e < 40_000.0 {
            "ALL GATES PASS"
        } else {
            "GATE FAILURE"
        }
    ));
    println!("{}", report);
}
`
	matches := d.Detect("benches/statutory_boundary_50ms.rs", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for GATE FAILURE without non-zero exit, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 9 || matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	clean := `fn main() {
    let mut report = String::new();
    let passed = false;
    report.push_str(&format!(
        "overall: {}\n",
        if passed {
            "ALL GATES PASS"
        } else {
            "GATE FAILURE"
        }
    ));
    println!("{}", report);
    if !passed {
        std::process::exit(1);
    }
}
`
	if got := d.Detect("benches/statutory_boundary_50ms.rs", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 matches when GATE FAILURE is paired with std::process::exit(1), got %+v", got)
	}

	cleanDoc := `# Report
When the deadline is exceeded this prints "GATE FAILURE".
`
	if got := d.Detect("benches/reports/sub50ms_statutory_courts.md", []byte(cleanDoc)); len(got) != 0 {
		t.Fatalf("expected 0 matches for markdown doc mentioning GATE FAILURE, got %+v", got)
	}
}

func TestDetect_WarmCacheFreshKey_PositiveAndNegative(t *testing.T) {
	d := detector{}

	dirty := `    // Leg 3 — reduce warm-cache: the last warm-stmt iteration stored a fresh
    // entry; a plain re-eval consults without the engine.
    let cache_iri = format!("urn:sieve:reduce-cache-{n}");
    let mut lg = Leg::new();
    lg.time(reduce_iters, || {
        let r = db
            .eval_ast_query(&cache_iri, &reduce, SUBJECT, VOCAB)
            .expect("warm-cache consult");
        std::hint::black_box(&r);
    });
    let hit = db
        .eval_ast_query(&cache_iri, &reduce, SUBJECT, VOCAB)
        .expect("warm-cache consult");
    assert!(hit.cached, "warm-cache leg must be a consult hit");
`
	matches := d.Detect("benches/sieve_cliff.rs", []byte(dirty))
	if len(matches) != 1 {
		t.Fatalf("expected 1 match for warm-cache leg with fresh key and no in-loop hit assert, got %d: %+v", len(matches), matches)
	}
	if matches[0].Line != 3 || matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("unexpected match: %+v", matches[0])
	}

	cleanReused := `    // Leg 3 — reduce warm-cache: reuse warm_iri populated by warm-stmt.
    let mut lg = Leg::new();
    lg.time(reduce_iters, || {
        let r = db
            .eval_ast_query(&warm_iri, &reduce, SUBJECT, VOCAB)
            .expect("warm-cache consult");
        assert!(r.cached, "warm-cache leg must be a consult hit");
        std::hint::black_box(&r);
    });
`
	if got := d.Detect("benches/sieve_cliff.rs", []byte(cleanReused)); len(got) != 0 {
		t.Fatalf("expected 0 matches for warm-cache leg reusing warm_iri with in-loop assert, got %+v", got)
	}
}
