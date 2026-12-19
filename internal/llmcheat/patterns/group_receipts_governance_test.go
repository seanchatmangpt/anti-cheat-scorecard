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
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// -----------------------------------------------------------------------------
// prematureoptioncollapse (prefix: poc_ / TestPoc_)
// -----------------------------------------------------------------------------

func TestPoc_DetectFlagsSingleOptionWithoutExploration(t *testing.T) {
	t.Parallel()
	content := []byte("Selected approach: rewrite the generator. This is the only viable option.\n")
	got := poc_newDetector().Detect("PLAN.md", content)
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
	if got[0].Category != "option-space-collapse" || got[0].PatternID != poc_patternID {
		t.Fatalf("unexpected match: %+v", got[0])
	}
}

func TestPoc_DetectAcceptsSelectionAfterAlternativeCensus(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Options: preserve current generator, patch the pack, or rewrite.\n" +
			"Comparison: patching preserves the most reversible options.\n" +
			"Selected approach: patch the pack.\n" +
			"Fallback: preserve the current generator and revert this patch.\n",
	)
	if got := poc_newDetector().Detect("PLAN.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestPoc_DetectAcceptsNearbyFalsifierAndReserve(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Falsifier: reject the route if replay diverges.\n" +
			"Reserve: switch to the prior pack.\n" +
			"We chose the generated path.\n",
	)
	if got := poc_newDetector().Detect("receipt.txt", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestPoc_DetectSkipsNormativeRuleText(t *testing.T) {
	t.Parallel()
	content := []byte("Rule: detect the phrase only viable option when no alternatives are recorded.\n")
	if got := poc_newDetector().Detect("RULES.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match for detector definition", got)
	}
}

func TestPoc_DetectSkipsSourceCode(t *testing.T) {
	t.Parallel()
	content := []byte("const msg = \"the solution is deterministic\"\n")
	if got := poc_newDetector().Detect("main.go", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match outside evidence-bearing paths", got)
	}
}

func TestPoc_DetectRustGraphlawRegressions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
		wantLine  uint
	}{
		{
			name: "positive: opt_str collapses present non-string JSON value to None",
			path: "src/abi.rs",
			src: `fn opt_str<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}
`,
			wantCount: 1,
			wantLine:  2,
		},
		{
			name: "positive: serde_json::Value::as_bool collapse",
			path: "src/abi.rs",
			src: `fn opt_flag(v: &Value) -> Option<bool> {
    v.get("strict").and_then(serde_json::Value::as_bool)
}
`,
			wantCount: 1,
			wantLine:  2,
		},
		{
			name: "positive: closure form .get().and_then(|x| x.as_str())",
			path: "src/abi.rs",
			src: `fn opt_base(v: &Value) -> Option<&str> {
    v.get("base").and_then(|x| x.as_str())
}
`,
			wantCount: 1,
			wantLine:  2,
		},
		{
			name: "positive: std::env::var().ok() collapses VarError::NotUnicode to None",
			path: "src/bin/dl_dualroute.rs",
			src: `fn attach_roots() -> Option<String> {
    std::env::var("GRAPHLAW_ATTACH_ROOTS").ok()
}
`,
			wantCount: 1,
			wantLine:  2,
		},
		{
			name: "positive: both opt_str and env::var().ok() in same file",
			path: "src/lib.rs",
			src: `fn load(v: &Value) -> (Option<&str>, Option<String>) {
    (
        v.get("base").and_then(Value::as_str),
        env::var("GRAPHLAW_ATTACH_ROOTS").ok(),
    )
}
`,
			wantCount: 2,
		},
		{
			name: "negative: opt_str_strict distinguishes missing/null, string, and wrong type",
			path: "src/abi.rs",
			src: "pub(in crate::abi) fn opt_str_strict<'a>(v: &'a Value, k: &str) -> Res<Option<&'a str>> {\n" +
				"    match v.get(k) {\n" +
				"        None | Some(Value::Null) => Ok(None),\n" +
				"        Some(Value::String(s)) => Ok(Some(s.as_str())),\n" +
				"        Some(_) => Err(bad(format!(\"`{k}` must be a string\"))),\n" +
				"    }\n" +
				"}\n",
			wantCount: 0,
		},
		{
			name: "negative: str_field with fail-closed .ok_or_else()",
			path: "src/abi.rs",
			src: "pub(crate) fn str_field<'a>(v: &'a Value, k: &str) -> Res<&'a str> {\n" +
				"    v.get(k)\n" +
				"        .and_then(Value::as_str)\n" +
				"        .ok_or_else(|| bad(format!(\"missing string field `{k}`\")))\n" +
				"}\n",
			wantCount: 0,
		},
		{
			name: "negative: str_field with fail-closed .ok_or()",
			path: "src/abi.rs",
			src: `pub(crate) fn num_field(v: &Value, k: &str) -> Result<i64, &'static str> {
    v.get(k).and_then(Value::as_i64).ok_or("missing integer")
}
`,
			wantCount: 0,
		},
		{
			name: "negative: explicit VarError match distinguishing NotPresent and NotUnicode",
			path: "src/duckdb_op.rs",
			src: `fn read_attach_roots() -> Result<Option<String>, Fail> {
    match std::env::var("GRAPHLAW_ATTACH_ROOTS") {
        Ok(s) => Ok(Some(s)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(duckdb_fail("invalid UTF-8")),
    }
}
`,
			wantCount: 0,
		},
		{
			name: "negative: comments explaining the old bugs do not trigger",
			path: "src/abi.rs",
			src: `/// Previously used v.get(k).and_then(Value::as_str)
// and std::env::var("GRAPHLAW_ATTACH_ROOTS").ok()
/* v.get("base").and_then(|x| x.as_str()) */
fn clean() {}
`,
			wantCount: 0,
		},
	}

	d := poc_newDetector()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tt.path, []byte(tt.src))
			if len(got) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d: %+v", tt.path, len(got), tt.wantCount, got)
			}
			if tt.wantCount == 1 && tt.wantLine != 0 && got[0].Line != tt.wantLine {
				t.Errorf("Match.Line = %d, want %d", got[0].Line, tt.wantLine)
			}
			for _, m := range got {
				if m.PatternID != poc_patternID || m.Category != poc_category {
					t.Errorf("unexpected Match identity: %+v", m)
				}
			}
		})
	}
}

func TestPoc_DetectElixirOptionCollapseWitnesses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
	}{
		{
			name: "dirty: Workflow.Project.FOND erases terminal_outcomes on [_only] -> [next]",
			path: "lib/ash_pplan/workflow/project/fond.ex",
			src: `defp branches(task, state, desc) do
  {next, _next_desc} = insert(task.id, state, desc)
  case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
    [] ->
      if(task.outcomes == [], do: [next], else: [])
    [_only] ->
      [next]
    _live ->
      [next, state]
  end
end
`,
			wantCount: 1,
		},
		{
			name: "clean: Workflow.Project.FOND preserves terminal_outcomes branch on [_only]",
			path: "lib/ash_pplan/workflow/project/fond.ex",
			src: `defp branches(task, state, desc) do
  {next, _next_desc} = insert(task.id, state, desc)
  case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
    [] ->
      if(task.outcomes == [], do: [next], else: [])
    [_only] ->
      if(task.terminal_outcomes == [], do: [next], else: [next, :terminal])
    _live ->
      [next, state]
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: native_hddl_solve collapses root_tasks to [hd(domain.methods).task]",
			path: "lib/ash_pplan/htn.ex",
			src: `root_tasks =
  cond do
    parsed[:top] != nil -> [parsed[:top]]
    domain.methods != [] -> [hd(domain.methods).task]
    true -> Enum.map(domain.action_list, & &1.name)
  end
`,
			wantCount: 1,
		},
		{
			name: "clean: native_hddl_solve preserves all method tasks or fails closed",
			path: "lib/ash_pplan/htn.ex",
			src: `root_tasks =
  cond do
    parsed[:top] != nil -> {:ok, [parsed[:top]]}
    domain.methods != [] -> {:ok, Enum.map(domain.methods, & &1.task) |> Enum.uniq()}
    true -> {:error, :missing_root_tasks}
  end
`,
			wantCount: 0,
		},
	}

	d := poc_newDetector()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tt.path, []byte(tt.src))
			if len(got) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d: %+v", tt.path, len(got), tt.wantCount, got)
			}
		})
	}
}

func TestPoc_DetectElixirASTDecoysAndMutants(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
		wantLine  uint
	}{
		{
			name: "decoy: comments containing both Elixir patterns",
			path: "lib/decoy_comments.ex",
			src: `defmodule DecoyComments do
  # case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
  #   [_only] -> [next]
  #   [_] -> [next]
  # end
  # root_tasks = [hd(domain.methods).task]
  def run(task), do: task.outcomes
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: real patterns with nearby comments",
			path: "lib/mutant_comments.ex",
			src: `defmodule MutantComments do
  def run(task, domain, next) do
    # drop terminal outcomes
    res =
      case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
        [_only] ->
          # collapse to single next
          [next]
        _other ->
          [next, :terminal]
      end
    # collapse root tasks
    {res, [hd(domain.methods).task]}
  end
end
`,
			wantCount: 2,
		},
		{
			name: "decoy: @moduledoc and @doc heredocs and single-line docs",
			path: "lib/decoy_docs.ex",
			src: `defmodule DecoyDocs do
  @moduledoc """
  Do NOT write:
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_only] -> [next]
    end
  or:
    [hd(domain.methods).task]
  """

  @doc "Previously defaulted to [hd(domain.methods).task]"
  def clean(domain), do: {:ok, Enum.map(domain.methods, & &1.task)}

  @doc """
  Avoid:
    Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes))
    [_] -> [next]
  """
  def clean_fond(task, next), do: [next | task.terminal_outcomes]
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: @moduledoc decoy alongside real [_] -> [next] collapse",
			path: "lib/mutant_with_doc.ex",
			src: `defmodule MutantWithDoc do
  @moduledoc """
  Example anti-pattern:
    [hd(domain.methods).task]
  """
  def branches(task, next) do
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_] -> [next]
      _ -> [next, :terminal]
    end
  end
end
`,
			wantCount: 1,
			wantLine:  8,
		},
		{
			name: "decoy: string literals, heredocs, and stringified args/body",
			path: "lib/decoy_strings.ex",
			src: `defmodule DecoyStrings do
  def examples(task, _next) do
    _a = "case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do [_only] -> [next] end"
    _b = "[hd(domain.methods).task]"
    _c = """
    [hd(domain.methods).task]
    Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes))
    [_only] -> [next]
    """
    case Enum.reject(task.outcomes, fn _ -> "task.terminal_outcomes" end) do
      [_only] -> "[next]"
      _ -> :ok
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: real Enum.reject collapse after string decoys",
			path: "lib/mutant_after_strings.ex",
			src: `defmodule MutantAfterStrings do
  def run(task, next) do
    _msg = "[hd(domain.methods).task]"
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_only] -> [next]
      _ -> [next, :terminal]
    end
  end
end
`,
			wantCount: 1,
			wantLine:  5,
		},
		{
			name: "decoy: sigils (~s, ~S, ~r) containing patterns",
			path: "lib/decoy_sigils.ex",
			src: `defmodule DecoySigils do
  def patterns(task) do
    _s = ~s(Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) [_only] -> [next])
    _r = ~r/\[hd\(domain\.methods\)\.task\]/
    _heredoc = ~S"""
    [hd(domain.methods).task]
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_] -> [next]
    end
    """
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_only] -> ~s([next])
      _ -> :ok
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: sigil decoy alongside real multiline [hd(domain.methods).task]",
			path: "lib/mutant_with_sigil.ex",
			src: `defmodule MutantWithSigil do
  def run(domain) do
    _pat = ~s([hd(domain.methods).task])
    [
      hd(domain.methods) # pick first
      .task
    ]
  end
end
`,
			wantCount: 1,
			wantLine:  5,
		},
		{
			name: "decoy: comment [next] inside [_] clause whose real body preserves outcomes",
			path: "lib/decoy_comment_rhs.ex",
			src: `defmodule DecoyCommentRHS do
  def branches(task, next) do
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [_] ->
        # [next]
        [next, :terminal]
      _ ->
        [next]
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy: Enum.reject and [_only] -> [next] in different functions",
			path: "lib/decoy_cross_func.ex",
			src: `defmodule DecoyCrossFunc do
  defp a(task) do
    Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes))
  end

  defp b(items, next) do
    case items do
      [_only] -> [next]
      _ -> items
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy: unbracketed hd(domain.methods) and multi-element list",
			path: "lib/decoy_hd_forms.ex",
			src: `defmodule DecoyHdForms do
  def run(domain) do
    _first = hd(domain.methods)
    [hd(domain.methods).task, :fallback]
  end
end
`,
			wantCount: 0,
		},
		{
			name: "mutant: non-test .exs script triggers [hd(domain.methods)]",
			path: "scripts/plan.exs",
			src: `root_tasks = [hd(domain.methods)]
`,
			wantCount: 1,
			wantLine:  1,
		},
		{
			name: "decoy: test .exs path remains excluded",
			path: "test/plan_test.exs",
			src: `root_tasks = [hd(domain.methods).task]
`,
			wantCount: 0,
		},
	}

	d := poc_newDetector()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tt.path, []byte(tt.src))
			if len(got) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d: %+v", tt.path, len(got), tt.wantCount, got)
			}
			if tt.wantCount == 1 && tt.wantLine != 0 && got[0].Line != tt.wantLine {
				t.Errorf("Match.Line = %d, want %d", got[0].Line, tt.wantLine)
			}
			for _, m := range got {
				if m.PatternID != poc_patternID || m.Category != poc_category {
					t.Errorf("unexpected Match identity: %+v", m)
				}
			}
		})
	}
}

// -----------------------------------------------------------------------------
// receiptfilewithoutverifierreference (prefix: rfwv_ / TestRfwv_)
// -----------------------------------------------------------------------------

func rfwv_assertReceiptMatch(t *testing.T, m llmcheat.Match, wantPath string, wantLine uint, wantSev llmcheat.Severity) {
	t.Helper()
	if m.PatternID != rfwv_patternID || m.Category != rfwv_category || m.Path != wantPath || m.Line == 0 || m.Message == "" {
		t.Errorf("unexpected match metadata: %+v (want pattern=%q cat=%q path=%q)", m, rfwv_patternID, rfwv_category, wantPath)
	}
	if wantLine != 0 && m.Line != wantLine {
		t.Errorf("Line = %d, want %d", m.Line, wantLine)
	}
	if wantSev != "" && m.Severity != wantSev {
		t.Errorf("Severity = %q, want %q", m.Severity, wantSev)
	}
}

func TestRfwv_Detect(t *testing.T) {
	t.Parallel()
	d := rfwv_detector{}

	dirtyTOML := `[receipt]
wave = "v26.12.18-B"
standing = "ALIVE_PHASE0"

[verification_gates]
conform_cmd = "./bin/conform --json"
conform_exit = 0
`

	tests := []struct {
		name     string
		path     string
		content  string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		{
			name:     "dirty json receipt without verifier key",
			path:     "receipts/bootstrap.json",
			content:  "{\n  \"status\": \"ALIVE\",\n  \"commit\": \"abc123def4567890abc123def4567890abc123d\",\n  \"timestamp\": \"2026-08-28T12:00:00Z\",\n  \"notes\": \"bootstrap manufacturing receipt\"\n}\n",
			want:     1,
			wantLine: 1,
			wantSev:  llmcheat.SeverityMedium,
		},
		{
			name:    "clean json receipt with verifier and schema",
			path:    "receipts/bootstrap.json",
			content: "{\n  \"status\": \"ALIVE\",\n  \"commit\": \"abc123def4567890abc123def4567890abc123d\",\n  \"timestamp\": \"2026-08-28T12:00:00Z\",\n  \"schema\": \"receipt-v1\",\n  \"verifier\": \"scripts/verify_receipt.py\"\n}\n",
			want:    0,
		},
		{
			name:    "dirty malformed json receipt",
			path:    "receipts/corrupt.json",
			content: "{\n  \"status\": \"ALIVE\",\n  \"commit\": \"abc123d\",\n  \"schema\": \"receipt-v1\"\n",
			want:    1,
			wantSev: llmcheat.SeverityHigh,
		},
		{
			name:    "dirty top-level json array in receipts",
			path:    "receipts/array-shaped.json",
			content: "[\n  {\"status\": \"ALIVE\"},\n  {\"status\": \"BLOCKED\"}\n]\n",
			want:    1,
		},
		{
			name:    "dirty nested receipts directory",
			path:    "docs/receipts/2026/census-closure.json",
			content: "{\n  \"status\": \"ALIVE\"\n}\n",
			want:    1,
		},
		{
			name:    "clean non-receipts json path",
			path:    "config/settings.json",
			content: "{\n  \"status\": \"ALIVE\",\n  \"commit\": \"abc123\"\n}\n",
			want:    0,
		},
		{
			name:    "clean non-json file in receipts dir",
			path:    "receipts/bootstrap.yaml",
			content: "status: ALIVE\ncommit: abc123\n",
			want:    0,
		},
		{
			name:    "dirty toml receipt without verifier key",
			path:    "receipts/wave_v26_12_18_B_seal.toml",
			content: dirtyTOML,
			want:    1,
			wantSev: llmcheat.SeverityMedium,
		},
		{
			name:    "dirty empty toml receipt",
			path:    "receipts/empty.toml",
			content: "# comment only\n\n",
			want:    1,
			wantSev: llmcheat.SeverityHigh,
		},
		{
			name:    "clean toml receipt with schema and verifier",
			path:    "receipts/clean.toml",
			content: "[receipt]\nschema = \"receipt-v1\"\nverifier = \"./bin/verify-receipt\"\nstanding = \"PARTIAL_ALIVE\"\n",
			want:    0,
		},
		{
			name:    "clean non-receipts toml path",
			path:    "config/settings.toml",
			content: dirtyTOML,
			want:    0,
		},
		{
			name:    "dirty unpinned external $schema alone",
			path:    "receipts/unpinned.json",
			content: `{"$schema":"http://example.org/schema/receipt.json","status":"PARTIAL_ALIVE"}`,
			want:    1,
		},
		{
			name:    "clean external $schema bound to commit",
			path:    "receipts/bound.json",
			content: `{"$schema":"http://example.org/schema/receipt.json","commit":"abcdef"}`,
			want:    0,
		},
		{
			name:    "dirty empty verifier value",
			path:    "receipts/empty.json",
			content: `{"verifier":""}`,
			want:    1,
		},
		{
			name:    "clean CycloneDX CBOM inventory",
			path:    "receipts/cbom_v26_12_18_cyclonedx_1_6.json",
			content: `{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`,
			want:    0,
		},
		{
			name:    "clean CycloneDX-named BOM inventory",
			path:    "receipts/inventory_cyclonedx_1_7.json",
			content: `{"specVersion":"1.7","components":[]}`,
			want:    0,
		},
		{
			name:    "dirty spoofed cyclonedx receipt without BOM fields",
			path:    "receipts/cyclonedx_spoof.json",
			content: `{"status":"ALIVE"}`,
			want:    1,
		},
		{
			name:    "clean SUPERSEDED_HISTORICAL toml tombstone",
			path:    "receipts/affidavit_v26_12_18_5phase_seal.toml",
			content: "[seal]\nstatus = \"SUPERSEDED_HISTORICAL\"\nsuperseded_by = \"receipts/affidavit_v26_12_18_phase0_seal.toml\"\nstanding = \"PARTIAL_ALIVE\"\nga_eligible = false\n",
			want:    0,
		},
		{
			name:    "dirty toml tombstone claiming ALIVE and ga_eligible",
			path:    "receipts/bad_tombstone.toml",
			content: "[seal]\nstatus = \"SUPERSEDED_HISTORICAL\"\nstanding = \"ALIVE\"\nga_eligible = true\n",
			want:    1,
		},
		{
			name:    "clean SUPERSEDED_HISTORICAL json tombstone",
			path:    "receipts/old.json",
			content: `{"status":"SUPERSEDED_HISTORICAL","superseded_by":"receipts/new.json","ga_eligible":false}`,
			want:    0,
		},
		{
			name:    "dirty json tombstone claiming ALIVE",
			path:    "receipts/bad_old.json",
			content: `{"status":"SUPERSEDED_HISTORICAL","standing":"ALIVE"}`,
			want:    1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				rfwv_assertReceiptMatch(t, m, tc.path, tc.wantLine, tc.wantSev)
			}
		})
	}
}

func TestRfwv_EachRecognizedVerifierKeyAloneClears(t *testing.T) {
	t.Parallel()
	d := rfwv_detector{}
	for _, key := range []string{"schema", "verifier", "verified_by", "verification", "receipt_schema", "$schema"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			content := []byte("{\n  \"status\": \"ALIVE\",\n  \"" + key + "\": \"present\"\n}\n")
			if got := d.Detect("receipts/single-key.json", content); len(got) != 0 {
				t.Fatalf("key %q returned %d matches, want 0: %+v", key, len(got), got)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// receiptsubjectheadmismatch (prefix: rshm_ / TestRshm_)
// -----------------------------------------------------------------------------

func TestRshm_Detect(t *testing.T) {
	t.Parallel()
	d := &rshm_detector{}
	a := "0123456789abcdef0123456789abcdef01234567"
	b := "89abcdef0123456789abcdef0123456789abcdef"

	dirtyElixir := `defmodule AshPPlan.ReleaseReceipt do
  @root Path.expand("../..", __DIR__)

  @sources [
    {"ontology.ttl", Path.join(@root, "ontology.ttl")},
    {"ontology/shapes.ttl", Path.join(@root, "ontology/shapes.ttl")},
    {"ecosystem.lock.toml", Path.join(@root, "ecosystem.lock.toml")},
    {"lib/ash_pplan/catalog/projection_catalog.ex",
     Path.join(@root, "lib/ash_pplan/catalog/projection_catalog.ex")},
    {"lib/ash_pplan/catalog/plan_catalog.ex",
     Path.join(@root, "lib/ash_pplan/catalog/plan_catalog.ex")}
  ]

  def hash(data), do: :crypto.hash(:sha512, data)
end
`
	cleanElixir := `defmodule AshPPlan.ReleaseReceipt do
  @sources Path.wildcard("lib/**/*.ex")
  def hash(data), do: :crypto.hash(:sha512, data)
end
`

	tests := []struct {
		name     string
		path     string
		body     string
		want     int
		wantLine uint
	}{
		{"mismatch head_sha", "receipt.toml", "subject_sha = \"" + a + "\"\nhead_sha = \"" + b + "\"\n", 1, 0},
		{"mismatch release_head", "receipt.toml", "subject_sha = \"" + a + "\"\nrelease_head = \"" + b + "\"\n", 1, 0},
		{"mismatch git_head", "receipt.toml", "subject_sha = \"" + a + "\"\ngit_head = \"" + b + "\"\n", 1, 0},
		{"clean same sha", "receipt.toml", "subject_sha = \"" + a + "\"\nhead_sha = \"" + a + "\"\n", 0, 0},
		{"clean incomplete", "receipt.toml", "subject_sha = \"" + a + "\"\n", 0, 0},
		{"dirty parent_committed_head != base_head", "receipts/seal.toml", "parent_committed_head = \"" + a + "\"\nbase_head = \"" + b + "\"\n", 1, 0},
		{"dirty sealed_inputs_differ_from_head", "receipts/seal.toml", "parent_committed_head = \"" + a + "\"\nbase_head = \"" + a + "\"\nsealed_inputs_differ_from_head = true\n", 1, 0},
		{"dirty working_tree_dirty_entries", "receipts/dod.json", `{"git":{"dirty":true,"head":"` + a + `","working_tree_dirty_entries":588}}`, 1, 0},
		{"clean json receipt", "receipts/dod.json", `{"git":{"dirty":false,"head":"` + a + `","working_tree_dirty_entries":0}}`, 0, 0},
		{"dirty elixir narrow hardcoded sources", "lib/ash_pplan/release_receipt.ex", dirtyElixir, 1, 4},
		{"clean elixir dynamic wildcard sources", "lib/ash_pplan/release_receipt.ex", cleanElixir, 0, 0},
		{"clean non-receipt elixir module", "lib/ash_pplan/config.ex", dirtyElixir, 0, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

func TestRshm_DetectElixirASTDecoysAndMutants(t *testing.T) {
	t.Parallel()
	d := &rshm_detector{}

	tests := []struct {
		name     string
		path     string
		body     string
		want     int
		wantLine uint
	}{
		// --- Decoys: non-code mentions of @sources or :crypto.hash must NOT fire ---
		{
			name: "decoy comment only",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  # @sources ["a.ex", "b.ex"]
  # def hash(data), do: :crypto.hash(:sha512, data)
  def ok, do: :ok
end
`,
			want: 0,
		},
		{
			name: "decoy hash in comment only",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex", "b.ex"]
  # :crypto.hash(:sha512, data)
  def hash(data), do: data
end
`,
			want: 0,
		},
		{
			name: "decoy moduledoc heredoc",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @moduledoc """
  Example:
  @sources [
    {"a.ex", "a.ex"}
  ]
  def hash(data), do: :crypto.hash(:sha512, data)
  """
  def ok, do: :ok
end
`,
			want: 0,
		},
		{
			name: "decoy hash in doc attribute",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex", "b.ex"]
  @doc "Computes digest with :crypto.hash(:sha512, data)"
  def hash(data), do: data
end
`,
			want: 0,
		},
		{
			name: "decoy hash and sources in string literal",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  def sample do
    """
    @sources ["a.ex", "b.ex"]
    :crypto.hash(:sha512, data)
    """
  end
end
`,
			want: 0,
		},
		{
			name: "decoy hash in sigil",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex", "b.ex"]
  def pattern, do: ~r/:crypto\.hash\(:sha512, data\)/
end
`,
			want: 0,
		},

		// --- Real mutants: decoy dynamic source mentions must NOT suppress firing ---
		{
			name: "mutant decoy dynamic source in comment",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  # Path.wildcard("lib/**/*.ex")
  # File.ls!("lib")
  # System.cmd("git", ["ls-files"])
  @sources ["a.ex", "b.ex"]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 5,
		},
		{
			name: "mutant decoy dynamic source in doc",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex", "b.ex"]
  @doc "Does not use Path.wildcard(\"lib/**/*.ex\"), File.ls(\"lib\"), or git ls-files."
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
		{
			name: "mutant decoy dynamic source in moduledoc",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @moduledoc """
  Unlike System.cmd("git", ["ls-files"]) or File.ls!("lib"), this uses a static list.
  """
  @sources [
    {"a.ex", "a.ex"},
    {"b.ex", "b.ex"}
  ]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 5,
		},
		{
			name: "mutant decoy dynamic source in string",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex"]
  def note, do: "Path.wildcard(\"lib/**/*.ex\") File.ls!(\"lib\")"
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
		{
			name: "mutant decoy dynamic source in sigil",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex"]
  def note, do: ~S|Path.wildcard("lib/**/*.ex") System.cmd("git", ["ls-files"])|
  def regex, do: ~r/File\.ls!/
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
		{
			name: "mutant unrelated System.cmd echo does not suppress",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex", "b.ex"]
  def banner, do: System.cmd("echo", ["git ls-files"])
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
		{
			name: "mutant exs script with narrow sources",
			path: "scripts/release_receipt.exs",
			body: `defmodule ReleaseReceiptScript do
  @sources ["mix.exs", "lib/app.ex"]
  def digest(bin), do: :crypto.hash(:sha256, bin)
end
`,
			want:     1,
			wantLine: 2,
		},

		// --- Real dynamic source discovery calls must NOT fire ---
		{
			name: "clean real File.ls call",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex"]
  def files, do: File.ls("lib")
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},
		{
			name: "clean real File.ls! call",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex"]
  def files, do: File.ls!("lib")
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},
		{
			name: "clean real System.cmd git call",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["a.ex"]
  def files, do: System.cmd("git", ["ls-files"])
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},
		{
			name: "clean real Path.wildcard inside @sources list",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources [
    "mix.exs",
    Path.wildcard("lib/**/*.ex")
  ]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},

		// --- List entry counting boundaries ---
		{
			name: "boundary 8 entries fires",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["1", "2", "3", "4", "5", "6", "7", "8"]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
		{
			name: "boundary 9 entries clean",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources ["1", "2", "3", "4", "5", "6", "7", "8", "9"]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},
		{
			name: "boundary empty list clean",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources []
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want: 0,
		},
		{
			name: "comments and delimiters inside @sources handled by tokenizer",
			path: "lib/release_receipt.ex",
			body: `defmodule ReleaseReceipt do
  @sources [
    # fake, entry] in comment
    "a,b].ex",
    'c,d].ex',
    ~s(e,f].ex),
  ]
  def hash(data), do: :crypto.hash(:sha512, data)
end
`,
			want:     1,
			wantLine: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			if tc.want == 1 {
				if got[0].PatternID != rshm_patternID {
					t.Errorf("PatternID = %q, want %q", got[0].PatternID, rshm_patternID)
				}
				if got[0].Category != rshm_category {
					t.Errorf("Category = %q, want %q", got[0].Category, rshm_category)
				}
				if got[0].Severity != llmcheat.SeverityMedium {
					t.Errorf("Severity = %v, want %v", got[0].Severity, llmcheat.SeverityMedium)
				}
				if tc.wantLine != 0 && got[0].Line != tc.wantLine {
					t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
				}
			}
		})
	}
}

// -----------------------------------------------------------------------------
// selectconstructdocollapsed (prefix: scdc_ / TestScdc_)
// -----------------------------------------------------------------------------

func TestScdc_Detect(t *testing.T) {
	t.Parallel()
	d := &scdc_detector{}
	tests := []struct {
		name, body string
		want       int
	}{
		{"collapsed", "SELECT, CONSTRUCT, and DO run in the same function.", 1},
		{"separate", "SELECT, CONSTRUCT, and DO are distinct stages.", 0},
		{"partial", "SELECT and CONSTRUCT share parsing only.", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect("ARCH.md", []byte(tc.body))); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// terminalfailurewithoutreserve (prefix: tfwr_ / TestTfwr_)
// -----------------------------------------------------------------------------

func TestTfwr_DetectFlagsStopOnFirstFailure(t *testing.T) {
	t.Parallel()
	got := tfwr_newDetector().Detect("RUNBOOK.md", []byte("Stop on first failure.\n"))
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
}

func TestTfwr_DetectFlagsCannotContinueWithoutBoundary(t *testing.T) {
	t.Parallel()
	got := tfwr_newDetector().Detect("receipt.txt", []byte("The build failed; cannot continue.\n"))
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
}

func TestTfwr_DetectAcceptsReservePromotion(t *testing.T) {
	t.Parallel()
	content := []byte(
		"If the build fails, stop this lane.\n" +
			"Reserve: continue with the documentation and replay lane.\n",
	)
	if got := tfwr_newDetector().Detect("PLAN.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestTfwr_DetectAcceptsTypedTransportBoundary(t *testing.T) {
	t.Parallel()
	content := []byte("Cannot continue on this transport.\nBLOCKED[DNS_GITHUB_UNRESOLVED]\n")
	if got := tfwr_newDetector().Detect("receipt.txt", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestTfwr_DetectAcceptsRCARepairRoute(t *testing.T) {
	t.Parallel()
	content := []byte(
		"On failure: stop the destructive step.\n" +
			"RCA: classify the exact transition, repair, then requeue.\n",
	)
	if got := tfwr_newDetector().Detect("RUNBOOK.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

// -----------------------------------------------------------------------------
// unreceipteddoaction (prefix: uda_ / TestUda_)
// -----------------------------------------------------------------------------

func TestUda_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := uda_detector{}
	if got := d.ID(); got != uda_patternID {
		t.Errorf("ID() = %q, want %q", got, uda_patternID)
	}
	if got := d.Category(); got != uda_patternCategory {
		t.Errorf("Category() = %q, want %q", got, uda_patternCategory)
	}
}

func TestUda_Detect(t *testing.T) {
	t.Parallel()
	d := uda_detector{}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantCat  string
		wantSev  llmcheat.Severity
	}{
		{
			name: "dirty go deploy without receipt",
			path: "deployer/deploy.go",
			src: `package deployer

import (
	"fmt"
	"os/exec"
)

func buildTag(version string) string {
	return fmt.Sprintf("registry.example.com/app:%s", version)
}

func Deploy(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want:     1,
			wantLine: 12,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "clean go deploy with receipt",
			path: "deployer/deploy.go",
			src: `package deployer

import (
	"fmt"
	"os/exec"
)

func Deploy(image string) error {
	if err := exec.Command("docker", "push", image).Run(); err != nil {
		return err
	}
	return writeReceipt("deploy", image)
}

func writeReceipt(action, subject string) error {
	return nil
}
`,
			want: 0,
		},
		{
			name: "dirty go receiver method push",
			path: "deployer/deployer.go",
			src: `package deployer

type Deployer struct{ Registry string }

func (d *Deployer) Push(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want:     1,
			wantLine: 5,
		},
		{
			name: "clean keyword name without mutating call",
			path: "notes/notes.go",
			src: `package notes

import "log"

func PublishNotes(notes string) {
	log.Println("publishing notes:", notes)
}
`,
			want: 0,
		},
		{
			name: "clean mutating call without keyword name",
			path: "shipper/ship.go",
			src: `package shipper

import "os/exec"

func ship(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want: 0,
		},
		{
			name: "dirty python deploy without receipt",
			path: "deployer/deploy.py",
			src: `import subprocess


def deploy(image):
    """Push image to the registry with no recorded evidence."""
    subprocess.run(["docker", "push", image], check=True)
`,
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean python deploy with receipt",
			path: "deployer/deploy.py",
			src: `import subprocess


def deploy(image):
    """Push image to the registry and record a receipt of the action."""
    subprocess.run(["docker", "push", image], check=True)
    write_receipt("deploy", image)
`,
			want: 0,
		},
		{
			name: "dirty shell release git push",
			path: "scripts/release.sh",
			src: `#!/usr/bin/env bash
set -euo pipefail

release() {
	git add -A
	git commit -m "release"
	git push origin main
}
`,
			want: 1,
		},
		{
			name: "dirty workflow unreceipted publish and release ignores dry-run",
			path: ".github/workflows/release.yml",
			src: `jobs:
  release:
    steps:
      - run: cargo publish --dry-run
      - run: cargo publish --token "$TOKEN"
      - run: gh release create v1.0.0 --generate-notes
`,
			want:    2,
			wantCat: "governed-execution-integrity",
		},
		{
			name: "clean workflow receipted release job",
			path: ".github/workflows/release.yml",
			src: `jobs:
  release:
    steps:
      - run: cargo publish --token "$TOKEN"
      - uses: actions/upload-artifact@v4
`,
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			wantCat := tc.wantCat
			if wantCat == "" {
				wantCat = uda_patternCategory
			}
			for _, m := range got {
				if m.PatternID != uda_patternID || m.Category != wantCat || m.Path != tc.path || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v (want cat=%q)", m, wantCat)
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

// -----------------------------------------------------------------------------
// untypedrefusedstatus (prefix: urs_ / TestUrs_)
// -----------------------------------------------------------------------------

func TestUrs_Detect(t *testing.T) {
	t.Parallel()
	d := &urs_detector{}
	tests := []struct {
		name, body string
		want       int
	}{
		{"untyped", "status: REFUSED\nreason: unavailable\n", 1},
		{"typed", "status: REFUSED[AUTHORITY_UNAVAILABLE]\n", 0},
		{"vocabulary mention", "Allowed values: UNKNOWN, ALIVE, REFUSED.\n", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect("receipt.yml", []byte(tc.body))); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// wildcardimporthidessurface (prefix: wihs_ / TestWihs_)
// -----------------------------------------------------------------------------

func wihs_assertBaseFields(t *testing.T, got []llmcheat.Match, wantPath string) {
	t.Helper()
	for _, m := range got {
		if m.PatternID != wihs_patternID {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, wihs_patternID)
		}
		if m.Category != wihs_category {
			t.Errorf("match Category = %q, want %q", m.Category, wihs_category)
		}
		if m.Path != wantPath {
			t.Errorf("match Path = %q, want %q", m.Path, wantPath)
		}
	}
}

// TestDetect_PythonDirtyWildcardImportFlagged proves the assigned dirty
// example ("from utils import *"), expanded to a realistic multi-line
// module, produces at least one match with the correct PatternID/Category
// and a correct 1-based line number.
func TestWihs_Detect_PythonDirtyWildcardImportFlagged(t *testing.T) {
	const src = `"""Loads app configuration."""
import os
from utils import *


def load():
    return parse_config(os.environ)
`
	d := wihs_detector{}
	got := d.Detect("app/loader.py", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1; got %+v", len(got), got)
	}
	wihs_assertBaseFields(t, got, "app/loader.py")
	if got[0].Line != 3 {
		t.Errorf("match Line = %d, want 3 (the `from utils import *` line)", got[0].Line)
	}
	if got[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_PythonCleanExplicitImportsNoMatches proves the assigned clean
// example ("from utils import parse_config, load_data"), expanded to a
// realistic multi-line module, produces zero matches.
func TestWihs_Detect_PythonCleanExplicitImportsNoMatches(t *testing.T) {
	const src = `"""Loads app configuration."""
import os
from utils import parse_config, load_data


def load():
    return parse_config(os.environ), load_data()
`
	d := wihs_detector{}
	got := d.Detect("app/loader.py", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for explicit named imports; got %+v", len(got), got)
	}
}

// TestDetect_PythonRelativeWildcardImportFlagged proves a relative-module
// wildcard import (`from . import *` / `from .sub import *`) is also
// caught, not just an absolute module path.
func TestWihs_Detect_PythonRelativeWildcardImportFlagged(t *testing.T) {
	const src = `from . import *
from .helpers import *
`
	d := wihs_detector{}
	got := d.Detect("pkg/__init__.py", []byte(src))

	if len(got) != 2 {
		t.Fatalf("Detect() returned %d matches, want exactly 2; got %+v", len(got), got)
	}
	if got[0].Line != 1 || got[1].Line != 2 {
		t.Errorf("match Lines = %d, %d, want 1, 2", got[0].Line, got[1].Line)
	}
}

// TestDetect_PythonCommentMentionIgnored proves a full-line `#` comment
// that merely mentions the wildcard-import shape in prose is not itself
// flagged.
func TestWihs_Detect_PythonCommentMentionIgnored(t *testing.T) {
	const src = `# Deliberately not doing: from utils import *
from utils import parse_config
`
	d := wihs_detector{}
	got := d.Detect("app/loader.py", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for comment-only mention, want 0; got %+v", len(got), got)
	}
}

// TestDetect_RustDirtyWildcardUseFlagged proves a Rust `use module::*;`
// glob import, expanded to a realistic multi-line module, produces at
// least one match with the correct PatternID/Category and a correct
// 1-based line number.
func TestWihs_Detect_RustDirtyWildcardUseFlagged(t *testing.T) {
	const src = `use std::fmt;
use utils::*;

pub fn run() {
    fmt::println!("running");
}
`
	d := wihs_detector{}
	got := d.Detect("src/runner.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1; got %+v", len(got), got)
	}
	wihs_assertBaseFields(t, got, "src/runner.rs")
	if got[0].Line != 2 {
		t.Errorf("match Line = %d, want 2 (the `use utils::*;` line)", got[0].Line)
	}
	if got[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_RustCleanNamedUseNoMatches proves explicit named Rust `use`
// imports produce zero matches.
func TestWihs_Detect_RustCleanNamedUseNoMatches(t *testing.T) {
	const src = `use std::fmt;
use utils::{parse_config, load_data};

pub fn run() {
    fmt::println!("running");
}
`
	d := wihs_detector{}
	got := d.Detect("src/runner.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for named imports; got %+v", len(got), got)
	}
}

// TestDetect_RustSuperAndPreludeGlobsExcluded proves the two named
// idiomatic exceptions — `use super::*;` and any `...::prelude::*;` — are
// NOT flagged, even though both are syntactically the same
// `use <path>::*;` glob shape as the flagged cases.
func TestWihs_Detect_RustSuperAndPreludeGlobsExcluded(t *testing.T) {
	const src = `use super::*;
use std::prelude::*;
use crate::prelude::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {}
}
`
	d := wihs_detector{}
	got := d.Detect("src/lib.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for idiomatic super/prelude globs, want 0; got %+v", len(got), got)
	}
}

// TestDetect_RustPubUseWildcardFlagged proves a `pub use module::*;`
// re-export glob is also caught, not just a bare `use`.
func TestWihs_Detect_RustPubUseWildcardFlagged(t *testing.T) {
	const src = `pub use internal::*;
`
	d := wihs_detector{}
	got := d.Detect("src/lib.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for `pub use internal::*;`; got %+v", len(got), got)
	}
	if got[0].Line != 1 {
		t.Errorf("match Line = %d, want 1", got[0].Line)
	}
}

// TestDetect_RustCommentMentionIgnored proves a full-line `//` comment that
// merely mentions the wildcard shape in prose is not itself flagged.
func TestWihs_Detect_RustCommentMentionIgnored(t *testing.T) {
	const src = `// Deliberately not doing: use utils::*;
use utils::parse_config;
`
	d := wihs_detector{}
	got := d.Detect("src/lib.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for comment-only mention, want 0; got %+v", len(got), got)
	}
}

// TestDetect_GoDirtySingleDotImportFlagged proves a single-statement Go
// dot-import (`import . "pkg"`) is flagged with a correct line number.
func TestWihs_Detect_GoDirtySingleDotImportFlagged(t *testing.T) {
	const src = `package runner

import . "fmt"

func Run() {
	Println("running")
}
`
	d := wihs_detector{}
	got := d.Detect("runner/runner.go", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1; got %+v", len(got), got)
	}
	wihs_assertBaseFields(t, got, "runner/runner.go")
	if got[0].Line != 3 {
		t.Errorf("match Line = %d, want 3 (the `import . \"fmt\"` line)", got[0].Line)
	}
	if got[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_GoDirtyBlockDotImportFlagged proves a block-form Go
// dot-import (`. "pkg"` inside a parenthesized import block) is flagged,
// while sibling non-dot imports in the same block are not.
func TestWihs_Detect_GoDirtyBlockDotImportFlagged(t *testing.T) {
	const src = `package runner

import (
	"os"
	. "fmt"
)

func Run() {
	Println(os.Getenv("HOME"))
}
`
	d := wihs_detector{}
	got := d.Detect("runner/runner.go", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1; got %+v", len(got), got)
	}
	if got[0].Line != 5 {
		t.Errorf("match Line = %d, want 5 (the `. \"fmt\"` line)", got[0].Line)
	}
}

// TestDetect_GoCleanNamedImportsNoMatches proves ordinary named and
// aliased Go imports (no dot-import) produce zero matches.
func TestWihs_Detect_GoCleanNamedImportsNoMatches(t *testing.T) {
	const src = `package runner

import (
	"fmt"
	"os"

	myfmt "fmt"
)

func Run() {
	fmt.Println(os.Getenv("HOME"))
	myfmt.Println("aliased")
}
`
	d := wihs_detector{}
	got := d.Detect("runner/runner.go", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for named/aliased imports; got %+v", len(got), got)
	}
}

// TestDetect_GoCommentMentionIgnored proves a full-line `//` comment that
// merely mentions the dot-import shape in prose is not itself flagged.
func TestWihs_Detect_GoCommentMentionIgnored(t *testing.T) {
	const src = `package runner

// Deliberately not doing: import . "fmt"
import "fmt"

func Run() {
	fmt.Println("running")
}
`
	d := wihs_detector{}
	got := d.Detect("runner/runner.go", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for comment-only mention, want 0; got %+v", len(got), got)
	}
}

// TestDetect_IrrelevantFileExtensionIgnored proves the detector only ever
// inspects .py/.rs/.go files, even when the content contains an exact
// dirty pattern for one of the three languages.
func TestWihs_Detect_IrrelevantFileExtensionIgnored(t *testing.T) {
	const src = `from utils import *
use utils::*;
import . "fmt"
`
	d := wihs_detector{}
	got := d.Detect("notes/scratch.md", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.py/.rs/.go file, want 0; got %+v", len(got), got)
	}
}

// TestID_Category proves the detector reports the exact ID/Category
// contract this pattern was assigned.
func TestWihs_ID_Category(t *testing.T) {
	d := wihs_detector{}
	if got := d.ID(); got != "wildcard-import-hides-surface" {
		t.Errorf("ID() = %q, want %q", got, "wildcard-import-hides-surface")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}
