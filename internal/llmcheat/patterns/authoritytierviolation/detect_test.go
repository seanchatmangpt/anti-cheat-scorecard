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

package authoritytierviolation

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// dirtyGoSource is a realistic, multi-function Go file: one legitimate
// read-only helper alongside a "SELECT-only" gate whose body actually
// shells out to `git push` via exec.Command's argv-list form — the exact
// shape the pattern spec names as the dirty fixture, expanded with real
// surrounding context.
const dirtyGoSource = `package sync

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
const cleanGoSource = `package sync

// queryGraph reads current graph state without mutating it.
func queryGraph() string {
	return "graph-state"
}

// SELECT-only: must never mutate state.
func syncGate() {
	return queryGraph()
}
`

func TestDetect_Dirty_GitPushInDeclaredSelectOnlyGate_ProducesMatch(t *testing.T) {
	d := detector{}

	matches := d.Detect("sync/gate.go", []byte(dirtyGoSource))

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
	for i, line := range strings.Split(dirtyGoSource, "\n") {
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

func TestDetect_Clean_DeclaredSelectOnlyGateReallyIsReadOnly_ProducesNoMatches(t *testing.T) {
	d := detector{}

	matches := d.Detect("sync/gate.go", []byte(cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_Dirty_PythonShutilRmtreeUnderReadOnlyDocstring proves the
// detector is not Go-specific: a Python function whose comment declares
// "read-only" but whose body calls shutil.rmtree(...) must be flagged, with
// the correct 1-based line number for the actual mutating call.
func TestDetect_Dirty_PythonShutilRmtreeUnderReadOnlyDocstring(t *testing.T) {
	const src = `import shutil

# read-only: inspects the workspace, never modifies it.
def inspect_workspace(path):
    entries = list_entries(path)
    if not entries:
        shutil.rmtree(path)
    return entries
`
	d := detector{}

	matches := d.Detect("tools/inspect.py", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty Python fixture = %d matches, want >= 1", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, patternID)
		}
		if m.Category != patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, patternCategory)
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
func TestDetect_Dirty_DeleteFromUnderNoMutationAuthority(t *testing.T) {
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
	d := detector{}

	matches := d.Detect("audit/purge.go", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, patternID)
	}
	if !strings.Contains(matches[0].Message, "DELETE FROM") {
		t.Errorf("Match.Message = %q, want it to name the DELETE FROM trigger", matches[0].Message)
	}
}

// TestDetect_PathImpliesBoundary_NoLocalComment_ProducesMatch proves the
// second, whole-file trigger mechanism: a file living in a path that itself
// implies a read-only tier is flagged for a mutating call even when the
// offending function carries no local boundary doc comment at all.
func TestDetect_PathImpliesBoundary_NoLocalComment_ProducesMatch(t *testing.T) {
	const src = `package gate

// cleanup removes a stale checkout directory.
func cleanup(path string) error {
	return os.Remove(path)
}
`
	d := detector{}

	matches := d.Detect("internal/readonly/gate.go", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() on path-implied-boundary fixture = %d matches, want >= 1", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != patternID || m.Category != patternCategory {
			t.Errorf("Match = %+v, want PatternID=%q Category=%q", m, patternID, patternCategory)
		}
	}
}

// TestDetect_MutatingFunctionWithoutBoundaryClaim_NoMatch proves the
// detector flags the *contradiction* between a declared tier and real
// behavior, not merely the presence of a mutating call: a function that
// legitimately mutates, with an ordinary comment and an ordinary path,
// must not be flagged at all.
func TestDetect_MutatingFunctionWithoutBoundaryClaim_NoMatch(t *testing.T) {
	const src = `package workspace

// Cleanup removes the temporary checkout directory after a build.
func Cleanup(path string) error {
	return os.Remove(path)
}
`
	d := detector{}

	matches := d.Detect("workspace/cleanup.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on legitimately-mutating fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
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

func TestDetect_ElixirAuthorityWitnesses(t *testing.T) {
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

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect(tt.path, []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d; matches=%+v", tt.path, len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID || m.Category != patternCategory || m.Line == 0 {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
		})
	}
}

func TestDetect_ElixirDecoysVsMutants(t *testing.T) {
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

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect(tt.path, []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d; matches=%+v", tt.path, len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID || m.Category != patternCategory || m.Line == 0 || m.Severity != llmcheat.SeverityHigh || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
		})
	}
}
