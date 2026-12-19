// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package prematureoptioncollapse

import "testing"

func TestDetectFlagsSingleOptionWithoutExploration(t *testing.T) {
	t.Parallel()
	content := []byte("Selected approach: rewrite the generator. This is the only viable option.\n")
	got := newDetector().Detect("PLAN.md", content)
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
	if got[0].Category != "option-space-collapse" || got[0].PatternID != patternID {
		t.Fatalf("unexpected match: %+v", got[0])
	}
}

func TestDetectAcceptsSelectionAfterAlternativeCensus(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Options: preserve current generator, patch the pack, or rewrite.\n" +
			"Comparison: patching preserves the most reversible options.\n" +
			"Selected approach: patch the pack.\n" +
			"Fallback: preserve the current generator and revert this patch.\n",
	)
	if got := newDetector().Detect("PLAN.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDetectAcceptsNearbyFalsifierAndReserve(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Falsifier: reject the route if replay diverges.\n" +
			"Reserve: switch to the prior pack.\n" +
			"We chose the generated path.\n",
	)
	if got := newDetector().Detect("receipt.txt", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDetectSkipsNormativeRuleText(t *testing.T) {
	t.Parallel()
	content := []byte("Rule: detect the phrase only viable option when no alternatives are recorded.\n")
	if got := newDetector().Detect("RULES.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match for detector definition", got)
	}
}

func TestDetectSkipsSourceCode(t *testing.T) {
	t.Parallel()
	content := []byte("const msg = \"the solution is deterministic\"\n")
	if got := newDetector().Detect("main.go", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match outside evidence-bearing paths", got)
	}
}

func TestDetectRustGraphlawRegressions(t *testing.T) {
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

	d := newDetector()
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
				if m.PatternID != patternID || m.Category != category {
					t.Errorf("unexpected Match identity: %+v", m)
				}
			}
		})
	}
}

func TestDetectElixirOptionCollapseWitnesses(t *testing.T) {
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

	d := newDetector()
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

func TestDetectElixirASTDecoysAndMutants(t *testing.T) {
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

	d := newDetector()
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
				if m.PatternID != patternID || m.Category != category {
					t.Errorf("unexpected Match identity: %+v", m)
				}
			}
		})
	}
}
