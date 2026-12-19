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

package nondeterministicsourceindeterministicpath

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// dirtyGoSource is a realistic multi-line Go file: a function that
// documents itself as computing a deterministic hash, yet salts its
// output with the wall clock — the exact shape named in the pattern's own
// contract example.
const dirtyGoSource = `package content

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
const cleanGoSource = `package content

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

func TestDetect_DirtyGoFixture_ProducesMatch(t *testing.T) {
	d := detector{}

	matches := d.Detect("content/hash.go", []byte(dirtyGoSource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, patternID)
	}
	if got.Category != patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, patternCategory)
	}
	if got.Path != "content/hash.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "content/hash.go")
	}

	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal) so the assertion
	// stays correct even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(dirtyGoSource, "\n") {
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

func TestDetect_CleanGoFixture_ProducesNoMatches(t *testing.T) {
	d := detector{}

	matches := d.Detect("content/hash.go", []byte(cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_NonPromisingFunction_TimeNowNotFlagged proves the pattern's
// scope boundary: time.Now() used inside a function that neither by name
// nor by doc comment claims determinism/reproducibility (a plain
// observability timestamp helper) is legitimate and must not be flagged —
// this pattern targets a broken *promise*, not every real-time read.
func TestDetect_NonPromisingFunction_TimeNowNotFlagged(t *testing.T) {
	const src = `package clock

import "time"

// Logs the current server timestamp for observability.
func logTimestamp() string {
	return time.Now().String()
}
`
	d := detector{}

	matches := d.Detect("clock/clock.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-promising fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_DocCommentOnlyKeyword_StillFlagged proves the doc-comment half
// of the "name OR doc comment" rule: a function name with no keyword
// substring, but a preceding multi-line doc comment that does, must still
// be flagged.
func TestDetect_DocCommentOnlyKeyword_StillFlagged(t *testing.T) {
	const src = `package ordering

import "time"

// Returns a reproducible ordering key for two records so re-runs
// always sort the same way.
func orderKey(a, b string) string {
	salt := time.Now().String()
	return a + salt + b
}
`
	d := detector{}

	matches := d.Detect("ordering/order.go", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on doc-comment-only fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, patternID)
	}
}

// TestDetect_RustUnseededThreadRng_ProducesMatch proves the Rust shape:
// rand::thread_rng() called inside a fn whose doc comment claims a
// reproducible digest.
func TestDetect_RustUnseededThreadRng_ProducesMatch(t *testing.T) {
	const src = `/// Computes a reproducible digest for the given payload.
fn build_digest(payload: &[u8]) -> String {
    let mut rng = rand::thread_rng();
    let salt: u64 = rng.gen();
    format!("{:x}-{}", crc32(payload), salt)
}
`
	d := detector{}

	matches := d.Detect("src/digest.rs", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on Rust fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
	if matches[0].Category != patternCategory {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, patternCategory)
	}
}

// TestDetect_JavaScriptMathRandom_ProducesMatch proves the JS/TS shape: a
// function declaration whose own name claims a deterministic digest, yet
// calls Math.random() in its body.
func TestDetect_JavaScriptMathRandom_ProducesMatch(t *testing.T) {
	const src = `// Builds a deterministic identifier for caching.
function generateDeterministicDigest(input) {
  const nonce = Math.random();
  return input + ':' + nonce;
}
`
	d := detector{}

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
func TestDetect_PythonRandomRandom_ProducesMatch(t *testing.T) {
	const src = `import random

# Returns a reproducible hash key for cache lookups.
def cache_key(payload):
    salt = random.random()
    return f"{payload}-{salt}"
`
	d := detector{}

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
func TestDetect_RustTraitMethodDeclaration_NoOpeningBrace(t *testing.T) {
	const src = `trait Hasher {
    /// Returns a deterministic digest of the given bytes.
    fn digest(&self, data: &[u8]) -> String;
}

/// Computes a deterministic digest using a real implementation.
fn real_digest(data: &[u8]) -> String {
    sha256_hex(data)
}
`
	d := detector{}

	matches := d.Detect("src/hasher.rs", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on trait-declaration fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDetect_ElixirTermToBinaryWithoutDeterministic_FlagsAllWitnesses(t *testing.T) {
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

	d := detector{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := d.Detect(tc.path, []byte(tc.src))
			if len(matches) != 1 {
				t.Fatalf("Detect(%s) = %d matches, want 1; matches=%+v", tc.path, len(matches), matches)
			}
			if matches[0].Line != tc.line {
				t.Errorf("Match.Line = %d, want %d", matches[0].Line, tc.line)
			}
			if matches[0].PatternID != patternID {
				t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, patternID)
			}
			if matches[0].Severity != llmcheat.SeverityHigh {
				t.Errorf("Match.Severity = %q, want %q", matches[0].Severity, llmcheat.SeverityHigh)
			}
		})
	}
}

func TestDetect_ElixirTermToBinaryWithDeterministic_ProducesNoMatches(t *testing.T) {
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
	d := detector{}
	if matches := d.Detect("lib/clean.ex", []byte(src)); len(matches) != 0 {
		t.Fatalf("Detect() on clean Elixir fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
	if matches := d.Detect("README.md", []byte(":erlang.term_to_binary(term)\n")); len(matches) != 0 {
		t.Fatalf("Detect() on README.md = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDetect_ElixirMapSetToListUnsorted_FlagsAndAllowsSorted(t *testing.T) {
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
	d := detector{}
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

func TestDetect_ElixirShiftZoneSilentFallback_FlagsAndAllowsClean(t *testing.T) {
	const dirty = `defmodule ProcessEvidenceXaas do
  defp to_utc(%DateTime{} = dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
`
	d := detector{}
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

func TestDetect_ElixirDigestWithAmbientClock_FlagsAndAllowsStripped(t *testing.T) {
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
	d := detector{}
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

func TestDetect_ElixirASTDecoysVsRealMutants(t *testing.T) {
	d := detector{}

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
			if got[i].PatternID != patternID {
				t.Errorf("match[%d].PatternID = %q, want %q", i, got[i].PatternID, patternID)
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

func TestPattern_IDAndCategory(t *testing.T) {
	d := detector{}

	if got := d.ID(); got != patternID {
		t.Errorf("ID() = %q, want %q", got, patternID)
	}
	if got := d.Category(); got != patternCategory {
		t.Errorf("Category() = %q, want %q", got, patternCategory)
	}
}
