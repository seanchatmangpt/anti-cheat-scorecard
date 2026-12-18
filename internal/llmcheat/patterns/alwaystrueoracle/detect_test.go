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

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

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
				if m.PatternID != patternID || m.Category != patternCategory {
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
