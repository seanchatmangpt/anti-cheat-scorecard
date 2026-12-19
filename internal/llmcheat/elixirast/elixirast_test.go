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
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// Shared valid Elixir 1.20.4 fixtures exercised by both the Go parser/query
// tests and the real Elixir 1.20.4 differential oracle.
const (
	fixtureNestedModules = `defmodule Outer do
  @moduledoc """
  Outer module doc.
  """

  @custom_flag true

  @spec greet(String.t()) :: {:ok, String.t()}
  @doc "Greets a caller."
  def greet(name) when is_binary(name) do
    res =
      name
      |> String.trim()
      |> String.downcase()

    {:ok, res}
  end

  defmodule Inner do
    @moduledoc "Inner module."

    def ping, do: :pong
    def ping(x), do: {:pong, x}
    defp helper(a, b \\ 1), do: a + b
    defmacro double(x), do: quote(do: unquote(x) * 2)
    defguard is_pos(n) when is_integer(n) and n > 0
    defdelegate fetch(map, key), to: Map

    def use_helper(n) when is_pos(n) do
      helper(n)
    end
  end
end
`

	fixtureTryRescueCatch = `defmodule SafeRunner do
  def run(fun) do
    try do
      fun.()
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    after
      cleanup()
    end
  end

  def run_strict(fun) do
    try do
      fun.()
    rescue
      e in RuntimeError ->
        reraise e, __STACKTRACE__
    catch
      :throw, reason ->
        {:thrown, reason}
    else
      {:ok, value} -> value
    after
      cleanup()
    end
  end

  defp cleanup, do: :ok
end
`

	fixtureControlForms = `defmodule Control do
  def dispatch(input) do
    case input do
      {:ok, v} -> v
      {:error, _} -> :err
    end
  end

  def pipeline(map) do
    with {:ok, a} <- Map.fetch(map, :a),
         {:ok, b} <- Map.fetch(map, :b) do
      cond do
        a > b -> a
        true -> b
      end
    else
      :error -> {:error, :missing}
    end
  end

  def await_msg do
    receive do
      {:msg, body} -> body
    after
      100 -> :timeout
    end
  end

  def make_adder(base) do
    fn x -> base + x end
  end

  def calls(x) do
    Logger.info "starting"
    local_op(x)
    String.trim(x)
    x |> String.trim() |> String.upcase()
  end

  defp local_op(x), do: x
end
`

	fixtureDecoyOnly = `defmodule DecoyOnly do
  @moduledoc """
  Documentation decoy examples (must never be parsed as code):
  try do
    risky()
  rescue
    _ -> :ok
  catch
    _, _ -> :ok
  end
  assert(true)
  String.to_atom("from_moduledoc")
  apply(Foo, :bar, [])
  """

  # Comment decoys:
  # rescue _ -> :ok
  # catch _, _ -> :ok
  # assert(true)
  # String.to_atom("from_comment")
  # apply(Foo, :bar, [])

  @doc """
  Docstring decoy:
  rescue _ -> :ok
  catch _, _ -> :ok
  assert(true)
  String.to_atom("from_doc_heredoc")
  apply(Foo, :bar, [])
  """
  def clean_heredoc_doc(x), do: {:ok, x}

  @doc "Single line decoy: rescue _ -> :ok assert(true) String.to_atom(\"x\") apply(Foo, :bar, [])"
  def clean_single_doc(x), do: x

  def raw_sigil_decoy do
    ~S"""
    try do
      work()
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
    assert(true)
    String.to_atom("from_sigil")
    apply(Foo, :bar, [])
    """
  end

  def plain_string_decoy do
    "rescue _ -> :ok catch _, _ -> :ok assert(true) String.to_atom(\"s\") apply(Foo, :bar, [])"
  end
end
`

	fixturePositiveControl = `defmodule RealHits do
  def run do
    assert(true)
    _a = String.to_atom("dynamic")
    _b = apply(Foo, :bar, [])

    try do
      work()
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
  end
end
`

	fixtureDedupNestedTry = `defmodule OuterDedup do
  def outer do
    try do
      work()
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end
  end

  defmodule InnerDedup do
    def inner do
      try do
        other()
      rescue
        e in ArgumentError -> {:error, e}
      catch
        kind, reason -> {:caught, kind, reason}
      end
    end
  end
end
`
)

type lexerCase struct {
	name      string
	src       string
	wantKinds []TokenKind
	check     func(t *testing.T, toks []Token)
}

func lexerCases() []lexerCase {
	return []lexerCase{
		{
			name: "hash comments skipped",
			src:  "# defmodule Fake do\nx = 1 # trailing comment\n",
			wantKinds: []TokenKind{
				TokIdent, TokOp, TokInt, TokEOF,
			},
			check: func(t *testing.T, toks []Token) {
				for _, tok := range toks {
					if strings.Contains(tok.Value, "Fake") || strings.Contains(tok.Value, "trailing") {
						t.Fatalf("comment leaked into token stream: %+v", tok)
					}
				}
			},
		},
		{
			name: "strings with escapes",
			src:  "a = \"hello \\\"world\\\"\\n\"\n",
			wantKinds: []TokenKind{
				TokIdent, TokOp, TokString, TokEOF,
			},
			check: func(t *testing.T, toks []Token) {
				str := findFirstToken(t, toks, TokString)
				if !strings.Contains(str.Value, "hello") || !strings.Contains(str.Value, "world") {
					t.Fatalf("unexpected string value: %q", str.Value)
				}
			},
		},
		{
			name: "heredoc with nested interpolation braces",
			src:  "s = \"\"\"\nhello #{%{a: 1, b: [2, 3]} |> Map.get(:a)}\nworld\n\"\"\"\n",
			wantKinds: []TokenKind{
				TokIdent, TokOp, TokString, TokEOF,
			},
			check: func(t *testing.T, toks []Token) {
				str := findFirstToken(t, toks, TokString)
				if !strings.Contains(str.Value, "hello") || !strings.Contains(str.Value, "world") {
					t.Fatalf("heredoc truncated or mis-tokenized: %q", str.Value)
				}
			},
		},
		{
			name: "triple-quoted charlist",
			src:  "c = '''\nabc\ndef\n'''\n",
			wantKinds: []TokenKind{
				TokIdent, TokOp, TokCharlist, TokEOF,
			},
			check: func(t *testing.T, toks []Token) {
				cl := findFirstToken(t, toks, TokCharlist)
				if !strings.Contains(cl.Value, "abc") || !strings.Contains(cl.Value, "def") {
					t.Fatalf("unexpected charlist value: %q", cl.Value)
				}
			},
		},
		{
			name: "sigils r s w and raw S heredoc",
			src:  "r = ~r/foo\\/bar/i\ns = ~s|hello (world)|\nw = ~w[one two three]a\nh = ~S\"\"\"\nraw #{not_interp}\n\"\"\"\n",
			check: func(t *testing.T, toks []Token) {
				sigils := filterTokens(toks, TokSigil)
				if len(sigils) != 4 {
					t.Fatalf("got %d sigil tokens, want 4: %+v", len(sigils), sigils)
				}
				want := []struct {
					name rune
					mods string
				}{
					{'r', "i"},
					{'s', ""},
					{'w', "a"},
					{'S', ""},
				}
				for i, w := range want {
					if sigils[i].SigilName != w.name {
						t.Errorf("sigil[%d].SigilName = %q, want %q", i, sigils[i].SigilName, w.name)
					}
					if sigils[i].SigilMods != w.mods {
						t.Errorf("sigil[%d].SigilMods = %q, want %q", i, sigils[i].SigilMods, w.mods)
					}
				}
				if !strings.Contains(sigils[3].Value, "#{not_interp}") {
					t.Errorf("raw ~S heredoc altered content: %q", sigils[3].Value)
				}
			},
		},
		{
			name: "atoms and quoted atoms",
			src:  "a = :ok\nb = :\"foo-bar\"\nc = :\"a\\\"b\"\n",
			check: func(t *testing.T, toks []Token) {
				atoms := filterTokens(toks, TokAtom)
				if len(atoms) != 3 {
					t.Fatalf("got %d atom tokens, want 3: %+v", len(atoms), atoms)
				}
				for i, wantSub := range []string{"ok", "foo-bar", "a"} {
					if !strings.Contains(atoms[i].Value, wantSub) {
						t.Errorf("atom[%d].Value = %q, want substring %q", i, atoms[i].Value, wantSub)
					}
				}
			},
		},
		{
			name: "keyword keys do else vs type spec double colon",
			src:  "defmodule K do\n  @type t :: integer()\n  def f, do: if(true, do: 1, else: 2)\nend\n",
			check: func(t *testing.T, toks []Token) {
				kwKeys := filterTokens(toks, TokKwKey)
				if len(kwKeys) < 3 {
					t.Fatalf("got %d keyword keys, want >=3 (do:, do:, else:): %+v", len(kwKeys), kwKeys)
				}
				foundDoubleColon := false
				for _, tok := range toks {
					if tok.Kind == TokOp && tok.Value == "::" {
						foundDoubleColon = true
					}
					if tok.Kind == TokKwKey && strings.Contains(tok.Value, "::") {
						t.Fatalf(":: mis-tokenized as keyword key: %+v", tok)
					}
				}
				if !foundDoubleColon {
					t.Fatalf("expected TokOp \"::\" in token stream: %+v", toks)
				}
			},
		},
		{
			name: "numbers hex bin oct underscore float and range not swallowed",
			src:  "x = [0x1F_A0, 0b1010_0101, 0o755, 1_000_000, 3.14, 1.0e-5, 1..5]\n",
			check: func(t *testing.T, toks []Token) {
				ints := filterTokens(toks, TokInt)
				floats := filterTokens(toks, TokFloat)
				if len(ints) != 6 {
					t.Fatalf("got %d TokInt tokens (%+v), want 6 (0x1F_A0, 0b1010_0101, 0o755, 1_000_000, 1, 5)", len(ints), ints)
				}
				if len(floats) != 2 {
					t.Fatalf("got %d TokFloat tokens (%+v), want 2 (3.14, 1.0e-5)", len(floats), floats)
				}
				foundRange := false
				for _, tok := range toks {
					if tok.Kind == TokOp && tok.Value == ".." {
						foundRange = true
					}
				}
				if !foundRange {
					t.Fatalf("range operator \"..\" was swallowed in 1..5: %+v", toks)
				}
			},
		},
		{
			name: "identifiers aliases and keywords",
			src:  "defmodule MyApp.Core do\n  def run(arg_1), do: arg_1\nend\n",
			check: func(t *testing.T, toks []Token) {
				hasKwDefmodule := false
				hasKwDef := false
				hasKwDo := false
				hasKwEnd := false
				hasAlias := false
				hasIdent := false
				for _, tok := range toks {
					switch tok.Kind {
					case TokKeyword:
						switch tok.Value {
						case "defmodule":
							hasKwDefmodule = true
						case "def":
							hasKwDef = true
						case "do":
							hasKwDo = true
						case "end":
							hasKwEnd = true
						}
					case TokAlias:
						if tok.Value == "MyApp" || tok.Value == "MyApp.Core" {
							hasAlias = true
						}
					case TokIdent:
						if tok.Value == "arg_1" {
							hasIdent = true
						}
					}
				}
				if !hasKwDefmodule || !hasKwDef || !hasKwDo || !hasKwEnd {
					t.Fatalf("missing expected keywords in %+v", toks)
				}
				if !hasAlias {
					t.Fatalf("missing alias MyApp/MyApp.Core in %+v", toks)
				}
				if !hasIdent {
					t.Fatalf("missing identifier arg_1 in %+v", toks)
				}
			},
		},
		{
			name: "multi-char operators",
			src:  "defmodule Ops do\n  def c(a, b) do\n    a |> f() == b and a !== b and a === b and a <= b and a >= b and a ++ b != a -- b\n  end\n  def s(x, y), do: x <> y =~ \"ok\"\nend\n",
			check: func(t *testing.T, toks []Token) {
				seen := map[string]bool{}
				for _, tok := range toks {
					if tok.Kind == TokOp {
						seen[tok.Value] = true
					}
				}
				for _, op := range []string{"|>", "==", "!==", "===", "<=", ">=", "++", "--", "!=", "<>", "=~"} {
					if !seen[op] {
						t.Errorf("missing multi-char operator %q in %+v", op, seen)
					}
				}
			},
		},
	}
}

func TestTokenizeValidCases(t *testing.T) {
	t.Parallel()
	for _, tc := range lexerCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			toks, errs := Tokenize(tc.src)
			if len(errs) != 0 {
				t.Fatalf("Tokenize returned unexpected errors: %+v", errs)
			}
			if len(toks) == 0 || toks[len(toks)-1].Kind != TokEOF {
				t.Fatalf("expected trailing TokEOF, got %+v", toks)
			}
			for _, tok := range toks {
				if tok.Span.StartByte < 0 || tok.Span.EndByte < tok.Span.StartByte {
					t.Fatalf("invalid byte span on token %+v", tok)
				}
				if tok.Span.Line < 1 || tok.Span.Column < 1 {
					t.Fatalf("invalid line/col span on token %+v", tok)
				}
			}
			if len(tc.wantKinds) > 0 {
				got := nonNewlineKinds(toks)
				if !equalKinds(got, tc.wantKinds) {
					t.Fatalf("token kinds = %v, want %v (tokens: %+v)", got, tc.wantKinds, toks)
				}
			}
			if tc.check != nil {
				tc.check(t, toks)
			}
		})
	}
}

func TestTokenizeUnterminatedLiterals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
	}{
		{"unterminated string", "s = \"unterminated"},
		{"unterminated heredoc", "s = \"\"\"\nunterminated"},
		{"unterminated charlist heredoc", "c = '''\nunterminated"},
		{"unterminated sigil", "r = ~r/unterminated"},
		{"unterminated quoted atom", "a = :\"unterminated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, errs := Tokenize(tc.src)
			if len(errs) == 0 {
				t.Fatalf("expected ParseError for %s, got none", tc.name)
			}
			if errs[0].Message == "" {
				t.Fatalf("expected non-empty ParseError message, got %+v", errs[0])
			}
		})
	}
}

func TestParseNestedModulesAndDefs(t *testing.T) {
	t.Parallel()
	ast := Parse("lib/outer.ex", fixtureNestedModules)
	if !IsCodeClean(ast) {
		t.Fatalf("expected clean AST, got errors: %+v", ast.Errors)
	}
	if ast.FilePath != "lib/outer.ex" {
		t.Fatalf("FilePath = %q, want %q", ast.FilePath, "lib/outer.ex")
	}

	mods := AllModules(ast)
	if len(mods) != 2 {
		t.Fatalf("AllModules count = %d, want 2: %+v", len(mods), mods)
	}
	if mods[0].Name != "Outer" {
		t.Errorf("outer module name = %q, want Outer", mods[0].Name)
	}
	if len(mods[0].NestedModules) != 1 || mods[0].NestedModules[0].Name != "Inner" {
		t.Errorf("expected NestedModules=[Inner], got %+v", mods[0].NestedModules)
	}

	attrs := AllAttrs(ast, "")
	wantAttrs := map[string]bool{"moduledoc": false, "custom_flag": false, "spec": false, "doc": false}
	for _, a := range attrs {
		name := strings.TrimPrefix(a.Name, "@")
		if _, ok := wantAttrs[name]; ok {
			wantAttrs[name] = true
		}
	}
	for name, seen := range wantAttrs {
		if !seen {
			t.Errorf("missing module attribute %q in %+v", name, attrs)
		}
	}

	funcs := AllFuncs(ast)
	type funcKey struct {
		kind  string
		name  string
		arity int
	}
	wantFuncs := map[funcKey]bool{
		{"def", "greet", 1}:         false,
		{"def", "ping", 0}:          false,
		{"def", "ping", 1}:          false,
		{"defp", "helper", 2}:       false,
		{"defmacro", "double", 1}:   false,
		{"defguard", "is_pos", 1}:   false,
		{"defdelegate", "fetch", 2}: false,
		{"def", "use_helper", 1}:    false,
	}
	for _, fn := range funcs {
		k := funcKey{fn.Kind, fn.Name, fn.Arity}
		if _, ok := wantFuncs[k]; ok {
			wantFuncs[k] = true
		}
		if fn.Name == "greet" && fn.GuardRaw == "" {
			t.Errorf("expected non-empty GuardRaw on greet/1, got %+v", fn)
		}
		if fn.Name == "use_helper" && !strings.Contains(fn.GuardRaw, "is_pos") {
			t.Errorf("expected GuardRaw containing is_pos on use_helper/1, got %+v", fn)
		}
	}
	for k, seen := range wantFuncs {
		if !seen {
			t.Errorf("missing FuncDef %+v in %+v", k, funcs)
		}
	}

	if len(FindCallsByName(ast, "", "trim")) == 0 || len(FindCallsByName(ast, "", "downcase")) == 0 {
		t.Errorf("expected pipeline calls trim/downcase, got calls=%+v", AllCalls(ast))
	}
}

func TestParseTryRescueCatchAfterElse(t *testing.T) {
	t.Parallel()
	ast := Parse("lib/safe_runner.ex", fixtureTryRescueCatch)
	if !IsCodeClean(ast) {
		t.Fatalf("expected clean AST, got errors: %+v", ast.Errors)
	}

	rescues := AllRescues(ast)
	catches := AllCatches(ast)
	if len(rescues) != 2 {
		t.Fatalf("AllRescues count = %d, want 2: %+v", len(rescues), rescues)
	}
	if len(catches) != 2 {
		t.Fatalf("AllCatches count = %d, want 2: %+v", len(catches), catches)
	}

	var sawSilentRescue, sawRealRescue bool
	for _, r := range rescues {
		if IsSilentSwallowBody(r.BodyText) {
			sawSilentRescue = true
		} else {
			sawRealRescue = true
		}
	}
	if !sawSilentRescue || !sawRealRescue {
		t.Errorf("expected 1 silent and 1 non-silent rescue clause, got %+v", rescues)
	}

	var sawSilentCatch, sawRealCatch bool
	for _, c := range catches {
		if IsSilentSwallowBody(c.BodyText) {
			sawSilentCatch = true
		} else {
			sawRealCatch = true
		}
	}
	if !sawSilentCatch || !sawRealCatch {
		t.Errorf("expected 1 silent and 1 non-silent catch clause, got %+v", catches)
	}

	var sawElseClause bool
	for _, fn := range AllFuncs(ast) {
		if fn.Name == "run_strict" && len(fn.ElseClauses) > 0 {
			sawElseClause = true
		}
	}
	if !sawElseClause {
		t.Errorf("expected ElseClauses populated on SafeRunner.run_strict/1")
	}

	if len(FindCallsByName(ast, "", "cleanup")) < 2 {
		t.Errorf("expected after cleanup() calls to be captured, got %+v", FindCallsByName(ast, "", "cleanup"))
	}
}

func TestParseControlFormsAndCalls(t *testing.T) {
	t.Parallel()
	ast := Parse("lib/control.ex", fixtureControlForms)
	if !IsCodeClean(ast) {
		t.Fatalf("expected clean AST, got errors: %+v", ast.Errors)
	}

	if len(AllClauses(ast, "")) == 0 {
		t.Fatalf("expected clauses from case/with/cond/receive/fn")
	}
	for _, wantCall := range []string{"info", "local_op", "trim", "upcase", "fetch"} {
		hits := FindCallsByName(ast, "", wantCall)
		if len(hits) == 0 {
			t.Errorf("FindCallsByName(%q) returned 0 hits; all calls=%+v", wantCall, AllCalls(ast))
		}
	}
}

func TestParseUnclosedDoProducesError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
	}{
		{"unclosed defmodule do", "defmodule Broken do\n  def f, do: :ok\n"},
		{"unclosed def do", "defmodule Broken do\n  def f do\n    :ok\nend\n"},
		{"unclosed try do", "defmodule Broken do\n  def f do\n    try do\n      :ok\n  end\nend\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ast := Parse("lib/broken.ex", tc.src)
			if IsCodeClean(ast) {
				t.Fatalf("expected IsCodeClean=false for %s", tc.name)
			}
			if len(ast.Errors) == 0 {
				t.Fatalf("expected ParseError for %s", tc.name)
			}
		})
	}
}

func TestAllRescuesAndCatchesAreDeduped(t *testing.T) {
	t.Parallel()
	ast := Parse("lib/dedup.ex", fixtureDedupNestedTry)
	if !IsCodeClean(ast) {
		t.Fatalf("expected clean AST, got errors: %+v", ast.Errors)
	}

	rescues := AllRescues(ast)
	catches := AllCatches(ast)
	if len(rescues) != 2 {
		t.Fatalf("AllRescues len = %d, want 2 (deduped): %+v", len(rescues), rescues)
	}
	if len(catches) != 2 {
		t.Fatalf("AllCatches len = %d, want 2 (deduped): %+v", len(catches), catches)
	}

	assertUniqueSpans := func(label string, clauses []Clause) {
		seen := make(map[Span]bool, len(clauses))
		for _, cl := range clauses {
			if seen[cl.Span] {
				t.Errorf("%s contains duplicate span %+v: %+v", label, cl.Span, cl)
			}
			seen[cl.Span] = true
		}
	}
	assertUniqueSpans("AllRescues", rescues)
	assertUniqueSpans("AllCatches", catches)
}

func TestDecoyImmunityAndPositiveControl(t *testing.T) {
	t.Parallel()

	decoyAST := Parse("lib/decoy_only.ex", fixtureDecoyOnly)
	if !IsCodeClean(decoyAST) {
		t.Fatalf("decoy fixture failed to parse cleanly: %+v", decoyAST.Errors)
	}
	if got := AllRescues(decoyAST); len(got) != 0 {
		t.Errorf("decoy AllRescues = %d, want 0: %+v", len(got), got)
	}
	if got := AllCatches(decoyAST); len(got) != 0 {
		t.Errorf("decoy AllCatches = %d, want 0: %+v", len(got), got)
	}
	for _, callName := range []string{"assert", "to_atom", "apply"} {
		if got := FindCallsByName(decoyAST, "", callName); len(got) != 0 {
			t.Errorf("decoy FindCallsByName(%q) = %d, want 0: %+v", callName, len(got), got)
		}
	}

	// Non-vacuity positive control: real executable forms must hit.
	posAST := Parse("lib/real_hits.ex", fixturePositiveControl)
	if !IsCodeClean(posAST) {
		t.Fatalf("positive control failed to parse cleanly: %+v", posAST.Errors)
	}
	if got := AllRescues(posAST); len(got) == 0 {
		t.Errorf("positive control AllRescues = 0, want >=1")
	}
	if got := AllCatches(posAST); len(got) == 0 {
		t.Errorf("positive control AllCatches = 0, want >=1")
	}
	for _, callName := range []string{"assert", "to_atom", "apply"} {
		if got := FindCallsByName(posAST, "", callName); len(got) == 0 {
			t.Errorf("positive control FindCallsByName(%q) = 0, want >=1", callName)
		}
	}
}

func TestIsSilentSwallowBody(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"bare ok atom", ":ok", true},
		{"padded ok atom", "  :ok  \n", true},
		{"ok with trailing comment", ":ok # ignore error", true},
		{"nil literal", "nil", true},
		{"empty body", "   \n  ", true},
		{"comment only", "# ignored", true},
		{"reraise", "reraise e, __STACKTRACE__", false},
		{"error tuple", "{:error, reason}", false},
		{"log and return error", "Logger.error(inspect(e))\n{:error, e}", false},
		{"raise new exception", "raise ArgumentError, \"bad\"", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsSilentSwallowBody(tc.body); got != tc.want {
				t.Errorf("IsSilentSwallowBody(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestIsElixirFile(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path string
		want bool
	}{
		{"lib/foo.ex", true},
		{"test/foo_test.exs", true},
		{"LIB/FOO.EX", true},
		{"SCRIPT.EXS", true},
		{"foo.ex", true},
		{"mix.exs", true},
		{"lib/foo.eex", false},
		{"lib/foo.heex", false},
		{"pkg/foo.go", false},
		{"src/lib.rs", false},
		{"app.py", false},
		{"lib/foo.ex.bak", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			if got := IsElixirFile(tc.path); got != tc.want {
				t.Errorf("IsElixirFile(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

// TestElixirDifferentialOracle validates every valid fixture against the real
// Elixir 1.20.4 compiler parser (Code.string_to_quoted!/2) and confirms that
// invalid fixtures are likewise rejected by Elixir. Missing elixir is a hard
// failure (no silent skip).
func TestElixirDifferentialOracle(t *testing.T) {
	t.Parallel()

	elixirPath, err := exec.LookPath("elixir")
	if err != nil {
		t.Fatalf("elixir 1.20.4 binary is required for differential oracle (no silent skip): %v", err)
	}

	type oracleFixture struct {
		name      string
		src       string
		wantValid bool
	}

	fixtures := []oracleFixture{
		{name: "parser/nested_modules.ex", src: fixtureNestedModules, wantValid: true},
		{name: "parser/try_rescue_catch.ex", src: fixtureTryRescueCatch, wantValid: true},
		{name: "parser/control_forms.ex", src: fixtureControlForms, wantValid: true},
		{name: "decoy/decoy_only.ex", src: fixtureDecoyOnly, wantValid: true},
		{name: "decoy/positive_control.ex", src: fixturePositiveControl, wantValid: true},
		{name: "dedup/nested_try.ex", src: fixtureDedupNestedTry, wantValid: true},
		{name: "invalid/unterminated_string.ex", src: "s = \"unterminated", wantValid: false},
		{name: "invalid/unterminated_heredoc.ex", src: "s = \"\"\"\nunterminated", wantValid: false},
		{name: "invalid/unterminated_charlist.ex", src: "c = '''\nunterminated", wantValid: false},
		{name: "invalid/unterminated_sigil.ex", src: "r = ~r/unterminated", wantValid: false},
		{name: "invalid/unterminated_atom.ex", src: "a = :\"unterminated", wantValid: false},
		{name: "invalid/unclosed_defmodule.ex", src: "defmodule Broken do\n  def f, do: :ok\n", wantValid: false},
		{name: "invalid/unclosed_def.ex", src: "defmodule Broken do\n  def f do\n    :ok\nend\n", wantValid: false},
	}
	for _, lc := range lexerCases() {
		fixtures = append(fixtures, oracleFixture{
			name:      "lexer/" + strings.ReplaceAll(lc.name, " ", "_") + ".exs",
			src:       lc.src,
			wantValid: true,
		})
	}

	var stdinBuf bytes.Buffer
	for _, fx := range fixtures {
		encoded := base64.StdEncoding.EncodeToString([]byte(fx.src))
		want := "valid"
		if !fx.wantValid {
			want = "invalid"
		}
		fmt.Fprintf(&stdinBuf, "%s\t%s\t%s\n", fx.name, want, encoded)
	}

	script := `
failures =
  IO.read(:eof)
  |> String.split("\n", trim: true)
  |> Enum.reduce([], fn line, acc ->
    [name, want, b64] = String.split(line, "\t", parts: 3)
    src = Base.decode64!(b64)

    result =
      try do
        _quoted = Code.string_to_quoted!(src, file: name, columns: true, token_metadata: true)
        :valid
      rescue
        e -> {:invalid, Exception.message(e)}
      end

    case {want, result} do
      {"valid", :valid} -> acc
      {"invalid", {:invalid, _}} -> acc
      {"valid", {:invalid, msg}} -> ["#{name}: expected valid Elixir, got: #{msg}" | acc]
      {"invalid", :valid} -> ["#{name}: expected invalid Elixir, but Code.string_to_quoted!/2 succeeded" | acc]
    end
  end)

if failures != [] do
  failures |> Enum.reverse() |> Enum.each(&IO.puts(:stderr, &1))
  System.halt(1)
end
`

	cmd := exec.Command(elixirPath, "-e", script)
	cmd.Stdin = &stdinBuf
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Elixir 1.20.4 differential oracle failed: %v\noutput:\n%s", err, string(out))
	}
}

func findFirstToken(t *testing.T, toks []Token, kind TokenKind) Token {
	t.Helper()
	for _, tok := range toks {
		if tok.Kind == kind {
			return tok
		}
	}
	t.Fatalf("token kind %v not found in %+v", kind, toks)
	return Token{}
}

func filterTokens(toks []Token, kind TokenKind) []Token {
	var out []Token
	for _, tok := range toks {
		if tok.Kind == kind {
			out = append(out, tok)
		}
	}
	return out
}

func nonNewlineKinds(toks []Token) []TokenKind {
	var out []TokenKind
	for _, tok := range toks {
		if tok.Kind == TokNewline || tok.Kind == TokSemi {
			continue
		}
		out = append(out, tok.Kind)
	}
	return out
}

func equalKinds(a, b []TokenKind) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
