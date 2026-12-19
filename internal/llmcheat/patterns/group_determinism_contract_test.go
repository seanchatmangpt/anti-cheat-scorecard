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
