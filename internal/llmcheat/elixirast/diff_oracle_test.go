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

package elixirast

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

type oracleSummary struct {
	Name        string   `json:"name"`
	Valid       bool     `json:"valid"`
	Error       string   `json:"error,omitempty"`
	Modules     []string `json:"modules"`
	Funcs       []string `json:"funcs"`
	RemoteCalls []string `json:"remote_calls"`
	RescueCount int      `json:"rescue_count"`
	CatchCount  int      `json:"catch_count"`
	ElseCount   int      `json:"else_count"`
}

type structuralFixture struct {
	name      string
	src       string
	wantValid bool
}

func structuralOracleFixtures() []structuralFixture {
	return []structuralFixture{
		{
			name:      "pipe_chain.ex",
			wantValid: true,
			src: `defmodule PipeChain do
  def normalize(input) do
    input
    |> String.trim()
    |> String.downcase()
    |> String.split(" ")
    |> Enum.reject(&(&1 == ""))
    |> inspect
  end
end
`,
		},
		{
			name:      "pipe_into_anonymous.ex",
			wantValid: true,
			src: `defmodule PipeThen do
  def transform(value) do
    value
    |> then(fn v ->
      v
      |> String.trim()
      |> String.upcase()
    end)
    |> IO.iodata_to_binary()
  end
end
`,
		},
		{
			name:      "captures_remote_and_local.ex",
			wantValid: true,
			src: `defmodule Captures do
  def handlers do
    f1 = &String.slice/2
    f2 = &MyApp.Util.format/1
    f3 = &:erlang.term_to_binary/1
    f4 = &local_helper/1
    f5 = &(&1 + String.length(&2))
    {f1, f2, f3, f4, f5}
  end

  defp local_helper(x), do: x
end
`,
		},
		{
			name:      "heredoc_interpolation.ex",
			wantValid: true,
			src: `defmodule HeredocInterp do
  def render(name, count) do
    """
    Hello #{String.trim(name)}!
    Count: #{Integer.to_string(count)}
    """
  end
end
`,
		},
		{
			name:      "heredoc_doc_vs_expr.ex",
			wantValid: true,
			src: `defmodule HeredocDocs do
  @moduledoc """
  Decoy code in docs must not be extracted:
    def fake_fn(x), do: :erlang.term_to_binary(x)
  """

  @doc """
  Another decoy:
    :ets.new(:decoy, [:named_table])
  """
  def real_body do
    """
    plain heredoc body without interpolation
    """
  end
end
`,
		},
		{
			name:      "sigils_all_kinds.ex",
			wantValid: true,
			src: `defmodule Sigils do
  def samples(x) do
    re = ~r/hello\s+world/i
    s1 = ~s(hi #{String.upcase(x)})
    s2 = ~S[raw #{String.not_interpolated(x)}]
    ch = ~c'abc'
    wl = ~w(one two three)a
    hd = ~s"""
    sigil heredoc
    """
    {re, s1, s2, ch, wl, hd}
  end
end
`,
		},
		{
			name:      "sigil_custom_delims.ex",
			wantValid: true,
			src: `defmodule SigilDelims do
  def match_all(text) do
    a = ~r{a/b}u
    b = ~r[x+]
    c = ~r<y*>
    d = ~r|z?|
    e = ~s/escaped \/ slash/
    {Regex.match?(a, text), b, c, d, e}
  end
end
`,
		},
		{
			name:      "nested_defmodule.ex",
			wantValid: true,
			src: `defmodule Outer do
  def top(x), do: Outer.Mid.run(x)

  defmodule Mid do
    def run(x), do: Outer.Mid.Leaf.finish(x)

    defmodule Leaf do
      def finish(x), do: String.trim(x)
    end
  end
end
`,
		},
		{
			name:      "dotted_module_name.ex",
			wantValid: true,
			src: `defmodule MyApp.Domain.Service do
  def execute(id) do
    MyApp.Repo.get(id)
  end
end
`,
		},
		{
			name:      "defprotocol_and_defimpl.ex",
			wantValid: true,
			src: `defprotocol Printable do
  def show(value)
end

defimpl Printable, for: Map do
  def show(map), do: Map.keys(map)
end

defimpl Printable, for: [Integer, Float] do
  def show(num) do
    Kernel.to_string(num)
  end
end
`,
		},
		{
			name:      "inline_do_defs.ex",
			wantValid: true,
			src: `defmodule InlineDefs do
  def a, do: :ok
  def b(), do: :ok
  def c(x), do: String.trim(x)
  defp d(x, y \\ 1), do: {x, y}
  defmacro m(x), do: quote(do: unquote(x))
end
`,
		},
		{
			name:      "inline_do_module.ex",
			wantValid: true,
			src: `defmodule InlineMod, do: def(ping(x), do: {:pong, x})
`,
		},
		{
			name:      "inline_do_control.ex",
			wantValid: true,
			src: `defmodule InlineControl do
  def branch(x) do
    if x > 0, do: Integer.to_string(x), else: Atom.to_string(:neg)
  end

  def guarded(x) do
    try do
      Risky.run(x)
    rescue
      _ -> :err
    end
  end
end
`,
		},
		{
			name:      "inline_do_try.ex",
			wantValid: true,
			src: `defmodule InlineTry do
  def run(x) do
    try do: Risky.run(x), rescue: (_ -> :err), catch: (:throw, r -> r), after: Cleanup.done()
  end
end
`,
		},
		{
			name:      "erlang_term_to_binary.ex",
			wantValid: true,
			src: `defmodule ErlangCodec do
  def encode(term) do
    :erlang.term_to_binary(term, [:compressed])
  end

  def decode(bin) do
    :erlang.binary_to_term(bin, [:safe])
  end

  def digest(data) do
    :crypto.hash(:sha256, data)
  end
end
`,
		},
		{
			name:      "ets_operations.ex",
			wantValid: true,
			src: `defmodule EtsCache do
  def init do
    :ets.new(:cache, [:named_table, :public, read_concurrency: true])
  end

  def put(k, v) do
    :ets.insert(:cache, {k, v})
  end

  def get(k) do
    :ets.lookup(:cache, k)
  end
end
`,
		},
		{
			name:      "multiline_guards.ex",
			wantValid: true,
			src: `defmodule MultiGuards do
  def check(x, y)
      when is_integer(x) and
             is_binary(y) and
             byte_size(y) > 0 do
    {x, String.length(y)}
  end
end
`,
		},
		{
			name:      "multiline_guards_leading_op.ex",
			wantValid: true,
			src: `defmodule MultiGuardsLeading do
  def check(x, y)
      when is_integer(x)
      and x > 0
      or is_binary(y) do
    {x, y}
  end
end
`,
		},
		{
			name:      "with_else_clauses.ex",
			wantValid: true,
			src: `defmodule WithElse do
  def load(map) do
    with {:ok, a} <- Map.fetch(map, :a),
         {:ok, b} <- Map.fetch(map, :b) do
      {:ok, a + b}
    else
      :error ->
        {:error, :missing}
      {:bad, reason} ->
        Logger.error(inspect(reason))
        {:error, reason}
    end
  end
end
`,
		},
		{
			name:      "try_rescue_catch_after_else.ex",
			wantValid: true,
			src: `defmodule FullTry do
  def execute(fun) do
    try do
      fun.()
    rescue
      e in ArgumentError ->
        {:arg, Exception.message(e)}
      e in RuntimeError ->
        {:runtime, Exception.message(e)}
    catch
      :throw, reason ->
        {:throw, reason}
      :exit, reason ->
        {:exit, reason}
    else
      {:ok, v} ->
        {:done, v}
      other ->
        {:unexpected, other}
    after
      Cleanup.finish()
    end
  end
end
`,
		},
		{
			name:      "def_implicit_try.ex",
			wantValid: true,
			src: `defmodule ImplicitTry do
  def handle(x) do
    Work.run(x)
  rescue
    e in RuntimeError -> {:error, Exception.message(e)}
  catch
    :exit, reason -> {:exit, reason}
  else
    {:ok, v} -> v
  after
    Cleanup.run()
  end
end
`,
		},
		{
			name:      "case_and_guards.ex",
			wantValid: true,
			src: `defmodule CaseForms do
  def route(msg) do
    case msg do
      {:ok, v} when is_binary(v) ->
        case String.trim(v) do
          "" -> :empty
          clean -> {:ok, clean}
        end
      {:error, reason} ->
        Logger.warning(inspect(reason))
        :error
      _ ->
        :unknown
    end
  end
end
`,
		},
		{
			name:      "cond_and_receive_after.ex",
			wantValid: true,
			src: `defmodule CondReceive do
  def classify(x) do
    cond do
      String.valid?(x) -> :binary
      is_list(x) -> :list
      true -> :other
    end
  end

  def await_ping do
    receive do
      {:ping, from} ->
        Kernel.send(from, :pong)
    after
      500 ->
        Timeout.log()
    end
  end
end
`,
		},
		{
			name:      "anonymous_fn_multiclause.ex",
			wantValid: true,
			src: `defmodule AnonFn do
  def make_mapper(items) do
    f = fn
      x when is_binary(x) -> String.trim(x)
      x when is_integer(x) -> Integer.to_string(x)
      other -> inspect(other)
    end

    Enum.map(items, f)
  end

  def invoke(f, x), do: f.(x)
end
`,
		},
		{
			name:      "defmacro_defmacrop_defguard.ex",
			wantValid: true,
			src: `defmodule MacroSuite do
  defmacro tag(name, val) do
    quote do
      {unquote(name), unquote(val)}
    end
  end

  defmacrop internal_id, do: :ok
  defguard is_pair(x) when is_tuple(x) and tuple_size(x) == 2
  defguardp is_non_empty(s) when is_binary(s) and byte_size(s) > 0
  defdelegate fetch(map, key), to: Map

  def use_it(s) when is_non_empty(s) do
    {internal_id(), s}
  end
end
`,
		},
		{
			name:      "default_args_and_multiclause.ex",
			wantValid: true,
			src: `defmodule Defaults do
  def greet(name, greeting \\ "hi")

  def greet("", greeting) do
    String.upcase(greeting)
  end

  def greet(name, greeting) do
    greeting <> " " <> String.trim(name)
  end
end
`,
		},
		{
			name:      "struct_and_map_updates.ex",
			wantValid: true,
			src: `defmodule Structs do
  defstruct [:name, count: 0]

  def rename(%Structs{} = s, raw) do
    %{s | name: String.trim(raw)}
  end

  def merge_meta(m) do
    %{a: 1, b: Map.get(m, :b)}
  end
end
`,
		},
		{
			name:      "for_comprehension.ex",
			wantValid: true,
			src: `defmodule Comprehensions do
  def even_map do
    for x <- Enum.to_list(1..5), rem(x, 2) == 0, into: %{} do
      {x, Integer.to_string(x)}
    end
  end
end
`,
		},
		{
			name:      "nested_try_in_fn.ex",
			wantValid: true,
			src: `defmodule NestedTryInFn do
  def safe_map(items) do
    Enum.map(items, fn item ->
      try do
        Worker.process(item)
      rescue
        _ -> :skip
      catch
        :throw, reason -> {:thrown, reason}
      end
    end)
  end
end
`,
		},
		{
			name:      "remote_atom_and_nested_alias.ex",
			wantValid: true,
			src: `defmodule RemoteAtoms do
  def run(xs, m) do
    a = Foo.Bar.Baz.call(xs)
    b = :lists.reverse(xs)
    c = :maps.get(:k, m, nil)
    d = String.Chars.to_string(c)
    {a, b, c, d}
  end
end
`,
		},
		{
			name:      "rescue_list_and_stacktrace.ex",
			wantValid: true,
			src: `defmodule RescueList do
  def run(fun) do
    try do
      fun.()
    rescue
      e in [RuntimeError, ArgumentError] ->
        Logger.error(Exception.message(e))
        reraise e, __STACKTRACE__
    end
  end
end
`,
		},
		{
			name:      "operator_def_and_zero_arg.ex",
			wantValid: true,
			src: `defmodule Operators do
  def a <~> b, do: {a, b}
  def init, do: :ok
  def reset(), do: :ok
end
`,
		},
		{
			name:      "kw_call_and_pipe_with_capture.ex",
			wantValid: true,
			src: `defmodule PipeCapture do
  def build(items, opts) do
    items
    |> Enum.filter(&Valid.ok?/1)
    |> Enum.map(&Transform.run(&1, opts))
    |> Enum.into(%{})
  end
end
`,
		},
		// Invalid syntax fixtures (must be rejected by both Elixir and elixirast).
		{
			name:      "invalid/unterminated_string.ex",
			wantValid: false,
			src:       `s = "unterminated`,
		},
		{
			name:      "invalid/unterminated_heredoc.ex",
			wantValid: false,
			src:       "s = \"\"\"\nunterminated",
		},
		{
			name:      "invalid/unterminated_charlist_heredoc.ex",
			wantValid: false,
			src:       "c = '''\nunterminated",
		},
		{
			name:      "invalid/unterminated_sigil.ex",
			wantValid: false,
			src:       `r = ~r/unterminated`,
		},
		{
			name:      "invalid/unterminated_quoted_atom.ex",
			wantValid: false,
			src:       `a = :"unterminated`,
		},
		{
			name:      "invalid/unclosed_defmodule.ex",
			wantValid: false,
			src:       "defmodule Broken do\n  def f, do: :ok\n",
		},
		{
			name:      "invalid/unclosed_def_do.ex",
			wantValid: false,
			src:       "defmodule Broken do\n  def f do\n    :ok\nend\n",
		},
		{
			name:      "invalid/mismatched_paren_bracket.ex",
			wantValid: false,
			src:       "defmodule Broken do\n  def f(x] do\n    x\n  end\nend\n",
		},
	}
}

func resolveElixirForOracle(t *testing.T) string {
	t.Helper()
	elixirPath, err := exec.LookPath("elixir")
	if err != nil {
		t.Fatalf("elixir binary is required for structural differential oracle (no silent skip): %v", err)
	}
	return elixirPath
}

func runElixirStructuralOracle(t *testing.T, elixirPath string, fixtures []structuralFixture) map[string]oracleSummary {
	t.Helper()

	var stdinBuf bytes.Buffer
	for _, fx := range fixtures {
		encoded := base64.StdEncoding.EncodeToString([]byte(fx.src))
		fmt.Fprintf(&stdinBuf, "%s\t%s\n", fx.name, encoded)
	}

	script := `
defmodule OracleExtract do
  @def_kinds [:def, :defp, :defmacro, :defmacrop, :defguard, :defguardp, :defdelegate]
  @skip_attrs [:doc, :moduledoc, :typedoc, :shortdoc, :spec, :type, :typep, :opaque, :callback, :macrocallback]

  def extract(ast) do
    acc = %{modules: [], funcs: [], remote_calls: MapSet.new(), rescue_count: 0, catch_count: 0, else_count: 0}
    acc = walk(ast, acc, false)
    %{
      modules: Enum.sort(acc.modules),
      funcs: Enum.sort(acc.funcs),
      remote_calls: acc.remote_calls |> MapSet.to_list() |> Enum.sort(),
      rescue_count: acc.rescue_count,
      catch_count: acc.catch_count,
      else_count: acc.else_count
    }
  end

  defp walk({mod_kind, _meta, [name_ast | rest]}, acc, in_quote) when mod_kind in [:defmodule, :defprotocol, :defimpl] do
    acc =
      if in_quote do
        acc
      else
        %{acc | modules: [format_module(name_ast) | acc.modules]}
      end
    walk(rest, acc, in_quote)
  end

  defp walk({:@, _meta, [{attr_name, _ameta, _args}]}, acc, _in_quote) when attr_name in @skip_attrs do
    acc
  end

  defp walk({:quote, _meta, args}, acc, _in_quote) do
    walk(args, acc, true)
  end

  defp walk({kind, _meta, [head | rest]}, acc, in_quote) when kind in @def_kinds do
    acc =
      if in_quote do
        acc
      else
        {fname, arity} = extract_def_head(head)
        entry = "#{kind} #{fname}/#{arity}"
        %{acc | funcs: [entry | acc.funcs]}
      end

    acc = count_section_clauses(rest, acc, [:rescue, :catch, :else])
    walk(rest, acc, in_quote)
  end

  defp walk({:try, _meta, [kw]}, acc, in_quote) when is_list(kw) do
    acc = count_section_clauses([kw], acc, [:rescue, :catch, :else])
    walk(kw, acc, in_quote)
  end

  defp walk({:with, _meta, args}, acc, in_quote) when is_list(args) do
    acc = count_section_clauses(args, acc, [:else])
    walk(args, acc, in_quote)
  end

  defp walk({{:., _dm, [receiver, name]}, meta, args}, acc, in_quote) when is_atom(name) do
    acc =
      cond do
        Keyword.get(meta, :from_interpolation) == true ->
          acc
        receiver_str = format_receiver(receiver) ->
          %{acc | remote_calls: MapSet.put(acc.remote_calls, "#{receiver_str}.#{name}")}
        true ->
          acc
      end
    walk(args, acc, in_quote)
  end

  defp walk({_op, _meta, args}, acc, in_quote) when is_list(args) do
    walk(args, acc, in_quote)
  end

  defp walk({left, right}, acc, in_quote) do
    acc = walk(left, acc, in_quote)
    walk(right, acc, in_quote)
  end

  defp walk(list, acc, in_quote) when is_list(list) do
    Enum.reduce(list, acc, fn elem, a -> walk(elem, a, in_quote) end)
  end

  defp walk(tuple, acc, in_quote) when is_tuple(tuple) do
    tuple |> Tuple.to_list() |> Enum.reduce(acc, fn elem, a -> walk(elem, a, in_quote) end)
  end

  defp walk(_leaf, acc, _in_quote), do: acc

  defp count_section_clauses(items, acc, keys) do
    Enum.reduce(items, acc, fn
      kw, a when is_list(kw) ->
        Enum.reduce(keys, a, fn key, a2 ->
          case Keyword.get(kw, key) do
            clauses when is_list(clauses) ->
              n = Enum.count(clauses, &match?({:->, _, _}, &1))
              case key do
                :rescue -> %{a2 | rescue_count: a2.rescue_count + n}
                :catch -> %{a2 | catch_count: a2.catch_count + n}
                :else -> %{a2 | else_count: a2.else_count + n}
              end
            _ ->
              a2
          end
        end)
      _, a -> a
    end)
  end

  defp extract_def_head({:when, _meta, [inner | _]}), do: extract_def_head(inner)
  defp extract_def_head({name, _meta, args}) when is_atom(name) and is_list(args), do: {Atom.to_string(name), length(args)}
  defp extract_def_head({name, _meta, nil}) when is_atom(name), do: {Atom.to_string(name), 0}
  defp extract_def_head(other), do: {Macro.to_string(other), 0}

  defp format_module({:__aliases__, _meta, parts}) when is_list(parts) do
    Enum.map_join(parts, ".", &format_alias_part/1)
  end
  defp format_module(atom) when is_atom(atom), do: inspect(atom)
  defp format_module(other), do: Macro.to_string(other)

  defp format_alias_part(part) when is_atom(part), do: Atom.to_string(part)
  defp format_alias_part(other), do: Macro.to_string(other)

  defp format_receiver({:__aliases__, _meta, parts}) when is_list(parts) do
    Enum.map_join(parts, ".", &format_alias_part/1)
  end
  defp format_receiver(atom) when is_atom(atom), do: ":" <> Atom.to_string(atom)
  defp format_receiver(_), do: nil
end

IO.read(:eof)
|> String.split("\n", trim: true)
|> Enum.each(fn line ->
  [name, b64] = String.split(line, "\t", parts: 2)
  src = Base.decode64!(b64)

  payload =
    try do
      ast = Code.string_to_quoted!(src, file: name, columns: true, token_metadata: true)
      extracted = OracleExtract.extract(ast)
      Map.merge(%{name: name, valid: true}, extracted)
    rescue
      e ->
        %{
          name: name,
          valid: false,
          error: Exception.message(e),
          modules: [],
          funcs: [],
          remote_calls: [],
          rescue_count: 0,
          catch_count: 0,
          else_count: 0
        }
    end

  IO.puts(JSON.encode!(payload))
end)
`

	cmd := exec.Command(elixirPath, "-e", script)
	cmd.Stdin = &stdinBuf
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Elixir structural oracle failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}

	results := make(map[string]oracleSummary, len(fixtures))
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if line == "" {
			continue
		}
		var s oracleSummary
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Fatalf("failed to decode Elixir oracle JSON %q: %v", line, err)
		}
		results[s.Name] = s
	}
	return results
}

func extractGoSummary(name string, ast *AST) oracleSummary {
	s := oracleSummary{
		Name:         name,
		Valid:        IsCodeClean(ast),
		Modules:      []string{},
		Funcs:        []string{},
		RemoteCalls:  []string{},
		RescueCount:  len(AllRescues(ast)),
		CatchCount:   len(AllCatches(ast)),
		ElseCount:    len(AllClauses(ast, "else")),
	}
	if len(ast.Errors) > 0 {
		s.Error = ast.Errors[0].Error()
	}

	for _, mod := range AllModules(ast) {
		s.Modules = append(s.Modules, mod.Name)
	}
	slices.Sort(s.Modules)

	for _, fn := range AllFuncs(ast) {
		s.Funcs = append(s.Funcs, fmt.Sprintf("%s %s/%d", fn.Kind, fn.Name, fn.Arity))
	}
	slices.Sort(s.Funcs)

	seenRemote := make(map[string]struct{})
	for _, call := range AllCalls(ast) {
		if call.Receiver == "" {
			continue
		}
		key := call.Receiver + "." + call.Name
		if _, dup := seenRemote[key]; !dup {
			seenRemote[key] = struct{}{}
			s.RemoteCalls = append(s.RemoteCalls, key)
		}
	}
	slices.Sort(s.RemoteCalls)

	return s
}

// TestStructuralDifferentialOracle compares elixirast.Parse against the real
// Elixir 1.20.4 compiler parser (Code.string_to_quoted!/2) for BOTH syntax
// validity AND extracted AST structure across 30+ tricky Elixir fixtures.
func TestStructuralDifferentialOracle(t *testing.T) {
	t.Parallel()

	elixirPath := resolveElixirForOracle(t)
	fixtures := structuralOracleFixtures()
	elixirResults := runElixirStructuralOracle(t, elixirPath, fixtures)

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			want, ok := elixirResults[fx.name]
			if !ok {
				t.Fatalf("Elixir oracle did not return result for %s", fx.name)
			}
			if want.Valid != fx.wantValid {
				t.Fatalf("fixture expectation drift: wantValid=%v, Elixir returned valid=%v (err=%s)",
					fx.wantValid, want.Valid, want.Error)
			}

			ast := Parse(fx.name, fx.src)
			got := extractGoSummary(fx.name, ast)

			if got.Valid != want.Valid {
				t.Errorf("syntax validity mismatch: elixir=%v (err=%q), go=%v (err=%q)",
					want.Valid, want.Error, got.Valid, got.Error)
				return
			}
			if !want.Valid {
				return
			}

			if !slices.Equal(got.Modules, want.Modules) {
				t.Errorf("modules mismatch:\n  elixir: %v\n  go:     %v", want.Modules, got.Modules)
			}
			if !slices.Equal(got.Funcs, want.Funcs) {
				t.Errorf("funcs mismatch:\n  elixir: %v\n  go:     %v", want.Funcs, got.Funcs)
			}
			if !slices.Equal(got.RemoteCalls, want.RemoteCalls) {
				t.Errorf("remote_calls mismatch:\n  elixir: %v\n  go:     %v", want.RemoteCalls, got.RemoteCalls)
			}
			if got.RescueCount != want.RescueCount {
				t.Errorf("rescue_count mismatch: elixir=%d, go=%d", want.RescueCount, got.RescueCount)
			}
			if got.CatchCount != want.CatchCount {
				t.Errorf("catch_count mismatch: elixir=%d, go=%d", want.CatchCount, got.CatchCount)
			}
			if got.ElseCount != want.ElseCount {
				t.Errorf("else_count mismatch: elixir=%d, go=%d", want.ElseCount, got.ElseCount)
			}
		})
	}
}
