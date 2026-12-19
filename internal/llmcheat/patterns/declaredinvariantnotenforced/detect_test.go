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

package declaredinvariantnotenforced

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	if d.ID() != patternID || d.Category() != patternCategory {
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
				wantCat = patternCategory
			}
			for _, m := range got {
				if m.PatternID != patternID || m.Category != wantCat || m.Path != tc.path || m.Message == "" {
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
