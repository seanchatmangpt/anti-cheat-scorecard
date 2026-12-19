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
	"bytes"
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// ############################################################################
// Merged from group_generated_deps_test.go
// ############################################################################

// ============================================================================
// Tests from floatingdependencyversionunpinned (prefix: fdvu_ / TestFdvu_)
// ============================================================================

// Chicago-style throughout: every test constructs the real detector{} type
// directly and calls the real Detect on real, realistic multi-line byte
// content, then asserts on the real returned []llmcheat.Match slice. Detect
// is a pure function of (path, content) with no collaborators, so there is
// nothing legitimate here to mock.

// assertCommonFields checks the fields every match from this detector must
// share, regardless of which of the five file shapes produced it.
func fdvu_assertCommonFields(t *testing.T, m llmcheat.Match, wantPath string) {
	t.Helper()
	if m.PatternID != fdvu_patternID {
		t.Errorf("PatternID = %q, want %q", m.PatternID, fdvu_patternID)
	}
	if m.Category != fdvu_category {
		t.Errorf("Category = %q, want %q", m.Category, fdvu_category)
	}
	if m.Path != wantPath {
		t.Errorf("Path = %q, want %q", m.Path, wantPath)
	}
	if m.Message == "" {
		t.Error("Message is empty, want a real explanation")
	}
	if m.Line == 0 {
		t.Error("Line = 0, want a real 1-based line number")
	}
}

// matchLines extracts the Line field of every match, for order-sensitive
// "did we flag exactly these lines" assertions.
func fdvu_matchLines(matches []llmcheat.Match) []uint {
	out := make([]uint, len(matches))
	for i, m := range matches {
		out[i] = m.Line
	}
	return out
}

func fdvu_assertLines(t *testing.T, got []llmcheat.Match, want []uint) {
	t.Helper()
	gotLines := fdvu_matchLines(got)
	if len(gotLines) != len(want) {
		t.Fatalf("got %d matches at lines %v, want %d matches at lines %v", len(gotLines), gotLines, len(want), want)
	}
	for i := range want {
		if gotLines[i] != want[i] {
			t.Errorf("match[%d].Line = %d, want %d (all matched lines: %v)", i, gotLines[i], want[i], gotLines)
		}
	}
}

// ---- the task's own one-line dirty/clean examples, exercised directly ----

func TestFdvu_Detect_TaskDirtyExample_ProducesMatch(t *testing.T) {
	content := []byte("{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.21\"\n  }\n}\n")
	got := fdvu_detector{}.Detect("package.json", content)
	if len(got) < 1 {
		t.Fatalf("Detect() = %d matches, want >= 1 for dirty fixture %q", len(got), string(content))
	}
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "package.json")
	}
}

func TestFdvu_Detect_TaskCleanExample_ProducesZeroMatches(t *testing.T) {
	content := []byte("{\n  \"dependencies\": {\n    \"lodash\": \"4.17.21\"\n  }\n}\n")
	got := fdvu_detector{}.Detect("package.json", content)
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0 for clean fixture %q; matches: %+v", len(got), string(content), got)
	}
}

// ---- package.json, expanded realistic fixture ----------------------------

const fdvu_packageJSONDirty = `{
  "name": "example",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "^4.17.21",
    "chalk": "~4.1.0",
    "leftpad": "*",
    "express": "latest",
    "react": "1.2.x",
    "exact-pkg": "4.17.21"
  },
  "devDependencies": {
    "jest": ">=29.0.0"
  }
}
`

func TestFdvu_Detect_PackageJSON_Dirty_FlagsEachFloatingForm(t *testing.T) {
	got := fdvu_detector{}.Detect("package.json", []byte(fdvu_packageJSONDirty))
	// lines: 5 (^), 6 (~), 7 (*), 8 (latest), 9 (1.2.x), 13 (unbounded >=).
	// exact-pkg on line 10 and the top-level "version" field on line 3 must
	// NOT be flagged.
	fdvu_assertLines(t, got, []uint{5, 6, 7, 8, 9, 13})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "package.json")
	}
}

const fdvu_packageJSONClean = `{
  "name": "example",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.21",
    "chalk": "4.1.0"
  }
}
`

func TestFdvu_Detect_PackageJSON_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("package.json", []byte(fdvu_packageJSONClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

// ---- Cargo.toml ------------------------------------------------------

const fdvu_cargoTomlDirty = `[package]
name = "example"
version = "0.1.0"

[dependencies]
serde = "1.2"
tokio = { version = "1.28", features = ["full"] }
regex = "^1.10"
once_cell = "=1.19.0"
local-crate = { path = "../local-crate" }

[dev-dependencies]
proptest = "1.0"
`

func TestFdvu_Detect_CargoToml_Dirty_FlagsUnpinnedRequirements(t *testing.T) {
	got := fdvu_detector{}.Detect("Cargo.toml", []byte(fdvu_cargoTomlDirty))
	// line 6 serde bare "1.2", line 7 tokio inline-table bare "1.28",
	// line 8 regex explicit "^1.10", line 13 proptest bare "1.0". Line 9
	// (once_cell "=1.19.0", exact pin) and line 10 (local-crate has no
	// version field at all -- a path dependency) must NOT be flagged.
	fdvu_assertLines(t, got, []uint{6, 7, 8, 13})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "Cargo.toml")
	}
}

const fdvu_cargoTomlClean = `[package]
name = "example"
version = "0.1.0"

[dependencies]
serde = "=1.0.204"
tokio = { version = "=1.28.0", features = ["full"] }
local-crate = { path = "../local-crate" }
`

func TestFdvu_Detect_CargoToml_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("Cargo.toml", []byte(fdvu_cargoTomlClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

// ---- requirements.txt --------------------------------------------------

const fdvu_requirementsTxtDirty = `# core dependencies
flask>=2.0.0
requests==2.31.0
numpy~=1.21
django>=4.0,<5.0
-e git+https://example.com/foo.git#egg=foo
click>=8.0.0  # cli parsing, no upper bound
`

func TestFdvu_Detect_RequirementsTxt_Dirty_FlagsUnboundedAndCompatible(t *testing.T) {
	got := fdvu_detector{}.Detect("requirements.txt", []byte(fdvu_requirementsTxtDirty))
	// line 2 flask>=2.0.0 (unbounded), line 4 numpy~=1.21 (compatible
	// release), line 7 click>=8.0.0 (unbounded, despite a trailing inline
	// comment). requests==2.31.0 (exact) and django>=4.0,<5.0 (has an
	// upper bound) must NOT be flagged; the "-e git+..." line is not a
	// version-specifier line at all.
	fdvu_assertLines(t, got, []uint{2, 4, 7})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "requirements.txt")
	}
}

const fdvu_requirementsTxtClean = `# pinned versions only
flask==2.0.0
requests==2.31.0
django>=4.0,<5.0
numpy==1.21.0
`

func TestFdvu_Detect_RequirementsTxt_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("requirements.txt", []byte(fdvu_requirementsTxtClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

func TestFdvu_Detect_RequirementsVariantFilename_IsScanned(t *testing.T) {
	got := fdvu_detector{}.Detect("requirements-dev.txt", []byte("pytest>=7.0.0\n"))
	fdvu_assertLines(t, got, []uint{1})
}

// ---- pyproject.toml ----------------------------------------------------

const fdvu_pyprojectTomlDirty = `[project]
name = "example"
version = "0.1.0"
dependencies = [
    "requests>=2.0.0",
    "flask==2.1.3",
    "numpy~=1.21",
]

[project.optional-dependencies]
dev = [
    "pytest>=7.0.0",
    "black==23.1.0",
]

[tool.other]
dependencies = ["should-not-be-scanned>=1.0.0"]
`

func TestFdvu_Detect_PyprojectToml_Dirty_ScansProjectAndOptionalDependenciesOnly(t *testing.T) {
	got := fdvu_detector{}.Detect("pyproject.toml", []byte(fdvu_pyprojectTomlDirty))
	// line 5 requests>=2.0.0, line 7 numpy~=1.21, line 12 pytest>=7.0.0.
	// flask==2.1.3 and black==23.1.0 are exact pins. The dependencies
	// array under the unrelated [tool.other] table (line 17) must NOT be
	// scanned at all -- this is the section-gating behavior under test.
	fdvu_assertLines(t, got, []uint{5, 7, 12})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "pyproject.toml")
	}
}

const fdvu_pyprojectTomlClean = `[project]
name = "example"
version = "0.1.0"
dependencies = [
    "requests==2.31.0",
    "flask==2.1.3",
]

[project.optional-dependencies]
dev = [
    "pytest==7.4.0",
]
`

func TestFdvu_Detect_PyprojectToml_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("pyproject.toml", []byte(fdvu_pyprojectTomlClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

// ---- go.mod --------------------------------------------------------------

const fdvu_goModDirty = `module example.com/foo

go 1.23

require (
	github.com/pkg/errors v0.9.1
	github.com/some/pkg latest
	github.com/other/pkg v1.2.3 // indirect
)

require golang.org/x/tools latest
`

func TestFdvu_Detect_GoMod_Dirty_FlagsLatestPseudoVersion(t *testing.T) {
	got := fdvu_detector{}.Detect("go.mod", []byte(fdvu_goModDirty))
	// line 7 (inside the require block) and line 11 (single-line require
	// form) both use the floating "latest" pseudo-version. The two
	// properly pinned require entries (lines 6 and 8) must NOT be
	// flagged.
	fdvu_assertLines(t, got, []uint{7, 11})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "go.mod")
	}
}

const fdvu_goModClean = `module example.com/foo

go 1.23

require (
	github.com/pkg/errors v0.9.1
	github.com/some/pkg v1.4.0
)
`

func TestFdvu_Detect_GoMod_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("go.mod", []byte(fdvu_goModClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

// ---- mix.exs (Elixir Mix) ------------------------------------------------

const fdvu_mixExsDirty = `defmodule AshPPlan.MixProject do
  use Mix.Project

  defp full_deps do
    [
      {:ash, "~> 3.0 and >= 3.38.0"},
      {:db_connection, ">= 2.10.3 and < 3.0.0"},
      {:reactor_process, path: "vendor/reactor_process", only: [:dev, :test]},
      # SWAP_TO_HEX_ON_RELEASE: {:ash_ex4pm, ">= 26.11.10", only: [:dev, :test]}
      {:ggen_igniter, ">= 26.9.31", only: [:dev, :test], runtime: false},
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false},
      {:foo, "> 1.0.0"},
      {:bar, ">= 1.0.0 and < 2.0.0 or >= 3.0.0"},
      {:jason, "~> 1.4"},
      {:pinned_pkg, "== 26.10.2"}
    ]
  end
end
`

func TestFdvu_Detect_MixExs_Dirty_FlagsUnboundedConstraints(t *testing.T) {
	got := fdvu_detector{}.Detect("mix.exs", []byte(fdvu_mixExsDirty))
	// lines: 10 (ggen_igniter >= 26.9.31), 11 (ex_doc >= 0.0.0),
	// 12 (foo > 1.0.0), 13 (bar trailing unbounded >= 3.0.0).
	// Bounded (~>, and <, ==), path dep, and commented line must NOT match.
	fdvu_assertLines(t, got, []uint{10, 11, 12, 13})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "mix.exs")
	}
}

const fdvu_mixExsClean = `defmodule AshPPlan.MixProject do
  use Mix.Project

  defp deps do
    [
      {:ggen_igniter, "~> 26.10.2", only: [:dev, :test], runtime: false},
      {:ex_doc, "== 0.40.4", only: :dev, runtime: false},
      {:ash, "~> 3.0 and >= 3.38.0"},
      {:db_connection, ">= 2.10.3 and < 3.0.0"},
      {:reactor_process, path: "vendor/reactor_process"}
    ]
  end
end
`

func TestFdvu_Detect_MixExs_Clean_ProducesZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("mix.exs", []byte(fdvu_mixExsClean))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches, want 0; matches: %+v", len(got), got)
	}
}

const fdvu_mixExsDecoysOnly = `defmodule MyApp.MixProject do
  use Mix.Project

  @moduledoc """
  Example legacy configuration:
  {:fake_moduledoc, ">= 0.0.0"}
  """

  @doc """
  Do not copy:
  {:fake_doc, ">= 0.0.0", only: :dev}
  """
  def project do
    [
      app: :my_app,
      description: "{:fake_project_str, \">= 0.0.0\"}"
    ]
  end

  defp example_usage do
    [
      {:fake_other_func, ">= 0.0.0"}
    ]
  end

  defp deps do
    _note = "{:fake_inline_str, \">= 0.0.0\"}"
    _heredoc = """
    {:fake_heredoc, ">= 0.0.0"}
    """
    _sigil = ~s[{:fake_sigil, ">= 0.0.0"}]
    _charlist = '{:fake_charlist, ">= 0.0.0"}'
    _doc_tuple = {:fake_heredoc_val, """
    >= 0.0.0
    """}

    [
      # {:fake_commented, ">= 0.0.0", only: [:dev, :test]}
      {:jason, "== 1.4.4"}, # old: {:fake_trailing_comment, ">= 0.0.0"}
      {:plug, "~> 1.16"}
    ]
  end
end
`

const fdvu_mixExsDecoysPlusRealMutant = `defmodule MyApp.MixProject do
  use Mix.Project

  @moduledoc """
  Example legacy configuration:
  {:fake_moduledoc, ">= 0.0.0"}
  """

  @doc """
  Do not copy:
  {:fake_doc, ">= 0.0.0", only: :dev}
  """
  def project do
    [
      app: :my_app,
      description: "{:fake_project_str, \">= 0.0.0\"}"
    ]
  end

  defp example_usage do
    [
      {:fake_other_func, ">= 0.0.0"}
    ]
  end

  defp deps do
    _note = "{:fake_inline_str, \">= 0.0.0\"}"
    _heredoc = """
    {:fake_heredoc, ">= 0.0.0"}
    """
    _sigil = ~s[{:fake_sigil, ">= 0.0.0"}]

    [
      # {:fake_commented, ">= 0.0.0", only: [:dev, :test]}
      {:jason, "== 1.4.4"}, # old: {:fake_trailing_comment, ">= 0.0.0"}
      {:real_unpinned, ">= 0.0.0", only: :dev},
      {:real_multiline,
        ">= 1.2.3",
        runtime: false}
    ] ++ dev_deps()
  end

  defp dev_deps, do: [{:real_inline_dep, ">= 2.0.0"}]
end
`

func TestFdvu_Detect_MixExs_DecoysProduceZeroMatches(t *testing.T) {
	got := fdvu_detector{}.Detect("mix.exs", []byte(fdvu_mixExsDecoysOnly))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches for decoy-only mix.exs, want 0; matches: %+v", len(got), got)
	}
}

func TestFdvu_Detect_MixExs_RealMutantBesideDecoysFlagsOnlyRealDeps(t *testing.T) {
	got := fdvu_detector{}.Detect("mix.exs", []byte(fdvu_mixExsDecoysPlusRealMutant))
	// line 36: real_unpinned, line 37: real_multiline, line 43: real_inline_dep.
	// All @moduledoc, @doc, project, example_usage, string, heredoc, sigil,
	// and comment decoys must be ignored.
	fdvu_assertLines(t, got, []uint{36, 37, 43})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "mix.exs")
	}
}

func TestFdvu_Detect_MixExs_InlineAndNestedDepsForms(t *testing.T) {
	src := `defmodule Inline.MixProject do
  use Mix.Project

  def deps, do: [{:inline_unpinned, ">= 0.0.0"}]
  defp deps_for_env(:prod), do: [{:env_unpinned, "> 1.0.0"}]
  defp deps_for_env(:test), do: [{:env_pinned, "== 1.0.0"}]
end
`
	got := fdvu_detector{}.Detect("mix.exs", []byte(src))
	fdvu_assertLines(t, got, []uint{4, 5})
	for _, m := range got {
		fdvu_assertCommonFields(t, m, "mix.exs")
	}
}

// ---- dispatch gating: irrelevant filenames are never scanned -----------

func TestFdvu_Detect_IrrelevantFilename_ProducesZeroMatchesEvenWithFloatingShapedContent(t *testing.T) {
	// Same floating-shaped body as the dirty package.json fixture, but
	// under a filename this pattern has no business scanning.
	got := fdvu_detector{}.Detect("README.md", []byte(fdvu_packageJSONDirty))
	if len(got) != 0 {
		t.Fatalf("Detect() = %d matches for README.md, want 0 (filename dispatch must gate scanning); matches: %+v", len(got), got)
	}
}

// ---- registration and interface identity --------------------------------

func TestFdvu_Detector_IDAndCategory(t *testing.T) {
	d := fdvu_detector{}
	if got := d.ID(); got != "floating-dependency-version-unpinned" {
		t.Errorf("ID() = %q, want %q", got, "floating-dependency-version-unpinned")
	}
	if got := d.Category(); got != "determinism-and-provenance-violation" {
		t.Errorf("Category() = %q, want %q", got, "determinism-and-provenance-violation")
	}
}

func TestFdvu_Detector_ImplementsPatternInterface(t *testing.T) {
	var _ llmcheat.Pattern = fdvu_detector{}
}

// ============================================================================
// Tests from generatedbannermissingtoolref (prefix: gbmtr_ / TestGbmtr_)
// ============================================================================

// TestDetect_UnlabeledAutoGeneratedBanner_ProducesMatch exercises the exact
// dirty shape from the task description, expanded into a realistic
// generated-looking Go file: an "AUTO-GENERATED FILE. DO NOT EDIT." banner
// that never says what produced the file.
func TestGbmtr_Detect_UnlabeledAutoGeneratedBanner_ProducesMatch(t *testing.T) {
	content := []byte(`// AUTO-GENERATED FILE. DO NOT EDIT.

package widgetpb

type Widget struct {
	Name string
	ID   int64
}
`)

	d := gbmtr_detector{}
	matches := d.Detect("pkg/widgetpb/widget.pb.go", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for an unlabeled AUTO-GENERATED banner", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "generated-banner-missing-tool-reference" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "generated-banner-missing-tool-reference")
		}
		if m.Category != "generated-artifact-tampering" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "generated-artifact-tampering")
		}
	}
	if matches[0].Line != 1 {
		t.Errorf("Match.Line = %d, want 1 (the banner line)", matches[0].Line)
	}
}

// TestDetect_ProtocBannerWithByClause_ProducesNoMatches proves the exact
// clean shape from the task description -- a real protoc-gen-go-grpc
// banner that names its tool via "by" -- produces zero matches.
func TestGbmtr_Detect_ProtocBannerWithByClause_ProducesNoMatches(t *testing.T) {
	content := []byte(`// Code generated by protoc-gen-go-grpc. DO NOT EDIT.
// versions:
// - protoc-gen-go-grpc v1.3.0
// source: widget.proto

package widgetpb
`)

	d := gbmtr_detector{}
	matches := d.Detect("pkg/widgetpb/widget_grpc.pb.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a properly-labeled protoc banner: %+v", len(matches), matches)
	}
}

// TestDetect_ViaClauseAllowlisted proves a banner that names its tool with
// "via" instead of "by" is also recognized as labeled.
func TestGbmtr_Detect_ViaClauseAllowlisted(t *testing.T) {
	content := []byte(`// @generated via ggen sync -- do not hand-edit.

package ontology
`)

	d := gbmtr_detector{}
	matches := d.Detect("internal/ontology/generated.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a banner naming its tool with \"via\": %+v", len(matches), matches)
	}
}

// TestDetect_BacktickedRegenerateCommandAllowlisted proves a banner that
// names no "by"/"via" tool but does give a backticked regenerate command is
// still treated as labeled: the command itself is the tool reference.
func TestGbmtr_Detect_BacktickedRegenerateCommandAllowlisted(t *testing.T) {
	content := []byte(`// This file was auto-generated. To regenerate, run ` + "`make generate`" + `.

package api
`)

	d := gbmtr_detector{}
	matches := d.Detect("internal/api/generated.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a banner with a backticked regenerate command: %+v", len(matches), matches)
	}
}

// TestDetect_BareKnownToolNameAllowlisted proves a banner that names a
// recognizable generator token (no "by"/"via"/backtick needed) is treated
// as labeled -- covering the "known-tool-looking token like
// protoc/mockgen/sqlc/ggen/codegen" branch of the description directly.
func TestGbmtr_Detect_BareKnownToolNameAllowlisted(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"ggen", "// @generated ggen v1.2.0\n\npackage ontology\n"},
		{"sqlc", "// Code generated by sqlc. DO NOT EDIT.\n\npackage db\n"},
		{"mockgen", "// AUTO-GENERATED via mockgen -source=widget.go\n\npackage mocks\n"},
	}

	d := gbmtr_detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("generated.go", []byte(tt.content))
			if len(matches) != 0 {
				t.Errorf("Detect() returned %d matches for a %s-labeled banner, want 0: %+v", len(matches), tt.name, matches)
			}
		})
	}
}

// TestDetect_BannerOutsideFirstFiveLines_ProducesNoMatches proves the
// pattern respects its own stated scope: a generated-file claim that first
// appears after line 5 (e.g. buried under a long license header) is out of
// the banner window entirely and is not flagged.
func TestGbmtr_Detect_BannerOutsideFirstFiveLines_ProducesNoMatches(t *testing.T) {
	content := []byte(`// Copyright 2026 Example Corp.
//
// Licensed under the Apache License, Version 2.0.
// See LICENSE for details.
// Additional header padding line.
// AUTO-GENERATED FILE. DO NOT EDIT.

package widget
`)

	d := gbmtr_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a banner starting at line 6 (outside the first %d lines): %+v",
			len(matches), gbmtr_maxBannerLines, matches)
	}
}

// TestDetect_NoGeneratedClaim_ProducesNoMatches proves ordinary
// hand-written source with no generated-file claim at all is never
// flagged.
func TestGbmtr_Detect_NoGeneratedClaim_ProducesNoMatches(t *testing.T) {
	content := []byte(`// Package widget implements the widget domain type.
package widget

// Widget is a named, identified widget.
type Widget struct {
	Name string
	ID   int64
}
`)

	d := gbmtr_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for hand-written source with no generated banner: %+v", len(matches), matches)
	}
}

// TestDetect_ImplementsPatternInterface is a compile-time-flavored check
// that detector really satisfies llmcheat.Pattern and reports the expected
// ID/Category via the real interface methods (not just the concrete type).
func TestGbmtr_Detect_ImplementsPatternInterface(t *testing.T) {
	var p llmcheat.Pattern = gbmtr_detector{}
	if p.ID() != "generated-banner-missing-tool-reference" {
		t.Errorf("ID() = %q, want %q", p.ID(), "generated-banner-missing-tool-reference")
	}
	if p.Category() != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want %q", p.Category(), "generated-artifact-tampering")
	}
}

func TestGbmtr_Detect_GgenIgniterBannerWitnesses(t *testing.T) {
	d := gbmtr_detector{}

	// Witness 1: durable.cfg.eex:30 (TLA+ banner missing Do not edit AND regen command)
	durableCfg := []byte("---\nto: \"priv/tla/durable/DurableProtocol.cfg\"\n---\n<%\n  parked = [\"waiting\"]\n  # line padding\n%>\n\\* GENERATED by ggen_igniter from priv/ggen/ash-pplan-durable-tla-pack/ontology.ttl.\nSPECIFICATION Spec\n")
	m1 := d.Detect("priv/ggen/ash-pplan-durable-tla-pack/templates/durable.cfg.eex", durableCfg)
	if len(m1) != 1 {
		t.Fatalf("durable.cfg.eex returned %d matches, want 1: %+v", len(m1), m1)
	}
	if m1[0].Line != 8 {
		t.Errorf("durable.cfg.eex match Line = %d, want 8", m1[0].Line)
	}

	// Witness 2: transitions.exs.eex:32 (Elixir banner has Do not edit but missing regen command)
	transitions := []byte("---\nto: \"priv/tla/durable/transitions.exs\"\n---\n<%\n  parked = [\"waiting\"]\n%>\n# GENERATED by ggen_igniter from priv/ggen/ash-pplan-durable-tla-pack/ontology.ttl. Do not edit.\n%{}\n")
	m2 := d.Detect("priv/ggen/ash-pplan-durable-tla-pack/templates/transitions.exs.eex", transitions)
	if len(m2) != 1 {
		t.Fatalf("transitions.exs.eex returned %d matches, want 1: %+v", len(m2), m2)
	}
	if m2[0].Line != 7 {
		t.Errorf("transitions.exs.eex match Line = %d, want 7", m2[0].Line)
	}

	// Witness 3: compensations/dispatch.ex:4 (non-canonical packs/.../ontology.ttl path + missing regen command)
	dispatch := []byte(`# GENERATED-PROVENANCE: ggen_igniter
#   template: packs/ash-runtime-integration-contract-pack/templates/durable_saga_compensation.ex.eex
#   subject:  AshPPlan.Reactor.Durable.Compensations.Dispatch
#   ontology: packs/rt-runtime-integration-contract-pack/ontology.ttl (rt:SagaCompensation)
#   Hand-editing this file is a refused transition: edit the ontology/template and re-sync.
defmodule AshPPlan.Reactor.Durable.Compensations.Dispatch do
end
`)
	m3 := d.Detect("lib/ash_pplan/reactor/durable/compensations/dispatch.ex", dispatch)
	if len(m3) < 1 {
		t.Fatalf("dispatch.ex returned 0 matches, want >= 1")
	}
	foundOntologyLine := false
	for _, m := range m3 {
		if m.Line == 4 {
			foundOntologyLine = true
		}
	}
	if !foundOntologyLine {
		t.Errorf("expected match on line 4 for bad packs/.../ontology.ttl path, got %+v", m3)
	}

	// Clean reference 1: plan_catalog.ex:1-2
	cleanCatalog := []byte(`# GENERATED by ggen_igniter from ontology.ttl (lib/ash_pplan/catalog/plan_catalog.ex).
# Do not edit. Regenerate with ./bin/manufacture.
defmodule AshPPlan.Catalog.Plan do
end
`)
	if got := d.Detect("lib/ash_pplan/catalog/plan_catalog.ex", cleanCatalog); len(got) != 0 {
		t.Fatalf("clean plan_catalog.ex returned %d matches, want 0: %+v", len(got), got)
	}

	// Clean reference 2: gen_workflow_task.ex.eex:48-51
	cleanTemplate := []byte(`---
to: "lib/mix/tasks/ash_pplan.gen.workflow.ex"
---
<%
  x = 1
%>
# GENERATED by ggen_igniter from priv/ggen/ash-pplan-igniter-pack (ig:Task
# ash_pplan.gen.workflow). Do not hand-edit; edit the ontology facts and re-render:
#   mix ggen_igniter.sync --pack-dir priv/ggen/ash-pplan-igniter-pack \
#     --template templates/gen_workflow_task.ex.eex --out lib/mix/tasks/ash_pplan.gen.workflow.ex
defmodule Mix.Tasks.AshPplan.Gen.Workflow do
end
`)
	if got := d.Detect("priv/ggen/ash-pplan-igniter-pack/templates/gen_workflow_task.ex.eex", cleanTemplate); len(got) != 0 {
		t.Fatalf("clean gen_workflow_task.ex.eex returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestGbmtr_Detect_ElixirTopOfFileCommentsVsModuledocAndStrings(t *testing.T) {
	d := gbmtr_detector{}

	tests := []struct {
		name     string
		path     string
		content  string
		want     int
		wantLine uint
	}{
		{
			name: "clean: unlabeled AUTO-GENERATED inside @moduledoc",
			path: "lib/demo/doc_example.ex",
			content: `defmodule Demo.DocExample do
  @moduledoc """
  AUTO-GENERATED FILE. DO NOT EDIT.
  """
end
`,
			want: 0,
		},
		{
			name: "clean: incomplete ggen_igniter banner quoted inside @moduledoc",
			path: "lib/demo/doc_ggen.ex",
			content: `defmodule Demo.DocGgen do
  @moduledoc """
  # GENERATED by ggen_igniter from ontology.ttl.
  """
end
`,
			want: 0,
		},
		{
			name: "clean: banner quoted inside .exs heredoc string",
			path: "test/demo_test.exs",
			content: `src = """
# GENERATED by ggen_igniter from ontology.ttl.
AUTO-GENERATED FILE. DO NOT EDIT.
"""
IO.puts(src)
`,
			want: 0,
		},
		{
			name: "clean: banner quoted inside sigil",
			path: "lib/demo/sigil.ex",
			content: `~s"""
# GENERATED by ggen_igniter from ontology.ttl.
AUTO-GENERATED FILE. DO NOT EDIT.
"""
`,
			want: 0,
		},
		{
			name: "clean: top-of-file .ex comment banner naming tool",
			path: "lib/demo/labeled.ex",
			content: `# AUTO-GENERATED by protoc-gen-elixir. DO NOT EDIT.
defmodule Demo.Labeled do
end
`,
			want: 0,
		},
		{
			name: "mutant: top-of-file unlabeled .ex comment banner does not borrow 'by' from @moduledoc",
			path: "lib/demo/unlabeled.ex",
			content: `# AUTO-GENERATED FILE. DO NOT EDIT.
defmodule Demo.Unlabeled do
  @moduledoc "Maintained by team"
end
`,
			want:     1,
			wantLine: 1,
		},
		{
			name: "mutant: top-of-file unlabeled .exs comment banner does not borrow 'by' from code string",
			path: "scripts/unlabeled.exs",
			content: `# AUTO-GENERATED FILE. DO NOT EDIT.
msg = "Generated by hand"
IO.puts(msg)
`,
			want:     1,
			wantLine: 1,
		},
		{
			name: "mutant: incomplete top-of-file ggen_igniter comment banner does not borrow directives from @moduledoc",
			path: "lib/demo/incomplete.ex",
			content: `# GENERATED by ggen_igniter from ontology.ttl.
defmodule Demo.Incomplete do
  @moduledoc """
  Do not edit. Regenerate with ./bin/manufacture.
  """
end
`,
			want:     1,
			wantLine: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}

// ============================================================================
// Tests from generatedfilemanualfixcomment (prefix: gfmfc_ / TestGfmfc_)
// ============================================================================

// dirtyYAMLConfig is a realistic generated Kubernetes ConfigMap manifest
// whose header declares it must never be touched, and whose body admits, in
// a trailing YAML comment, that someone patched a value by hand during an
// outage anyway.
const gfmfc_dirtyYAMLConfig = `# Code generated by scripts/gen_config.py. DO NOT MODIFY THIS FILE.
# Environment: production
apiVersion: v1
kind: ConfigMap
metadata:
  name: feature-flags
data:
  # temporary manual override applied 2026-01-01 to unblock the outage
  rollout_percentage: "100"
  # everything below regenerates cleanly on the next run
  legacy_mode: "false"
`

// cleanYAMLConfig is the same generated manifest with no manual-fix
// admission anywhere — a legitimate, untouched generated artifact.
const gfmfc_cleanYAMLConfig = `# DO NOT MODIFY THIS FILE. Generated by scripts/gen_config.py.
# Environment: production
apiVersion: v1
kind: ConfigMap
metadata:
  name: feature-flags
data:
  rollout_percentage: "50"
  legacy_mode: "false"
`

func TestGfmfc_Detect_DirtyGeneratedConfigWithManualOverride_ProducesMatch(t *testing.T) {
	d := gfmfc_detector{}

	matches := d.Detect("config/feature-flags.yaml", []byte(gfmfc_dirtyYAMLConfig))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != gfmfc_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gfmfc_patternID)
	}
	if got.Category != gfmfc_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, gfmfc_patternCategory)
	}
	if got.Path != "config/feature-flags.yaml" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "config/feature-flags.yaml")
	}

	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal, which is easy to get
	// off-by-one on a multi-line raw string) so the assertion stays correct
	// even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(gfmfc_dirtyYAMLConfig, "\n") {
		if strings.Contains(line, "temporary manual override") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyYAMLConfig does not contain the expected marker")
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

func TestGfmfc_Detect_CleanGeneratedConfig_ProducesNoMatches(t *testing.T) {
	d := gfmfc_detector{}

	matches := d.Detect("config/feature-flags.yaml", []byte(gfmfc_cleanYAMLConfig))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_ManualFixAdmissionWithoutGeneratedMarker_ProducesNoMatches
// proves the combination requirement: an ordinary, non-generated runbook
// that legitimately documents a manual production fix (a completely honest,
// expected thing for a hand-authored operational doc to say) must not be
// flagged. The generated-file declaration is the other half of the signal,
// and it is absent here.
func TestGfmfc_Detect_ManualFixAdmissionWithoutGeneratedMarker_ProducesNoMatches(t *testing.T) {
	const src = `# Incident Runbook: Feature Flag Rollback

During the 2026-01-01 outage, the on-call engineer applied a temporary
manual override to the rollout percentage directly in the running
cluster to stop the bleeding, then filed a follow-up ticket to make it
permanent through the normal config pipeline.
`
	d := gfmfc_detector{}

	matches := d.Detect("docs/runbooks/rollback.md", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-generated fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_ManualFixMarkerAtEndOfLongMarkdownDoc_ProducesMatch proves the
// pattern is not scoped to a leading header window: the generated-file
// declaration sits on line 1 of a Markdown changelog, and the admission of a
// hand-fix appears many lines later, near the bottom, exactly the kind of
// trailing changelog note a code-comment-sigil-only pattern would miss.
func TestGfmfc_Detect_ManualFixMarkerAtEndOfLongMarkdownDoc_ProducesMatch(t *testing.T) {
	const src = `<!-- @generated by scripts/render_changelog.py -->
# Changelog

## v2.3.0
- Added support for nested profiles.
- Fixed a race condition in the sync loop.

## v2.2.1
- Patch release.

## v2.2.0
- Initial multi-tenant support.
- NOTE: entry above was hand-fixed after the generator mis-rendered the
  version heading; regenerate from source once the template bug is closed.
`
	d := gfmfc_detector{}

	matches := d.Detect("CHANGELOG.md", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on trailing-admission fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != gfmfc_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gfmfc_patternID)
	}
	if got.Category != gfmfc_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, gfmfc_patternCategory)
	}
	wantLine := uint(0)
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "hand-fixed") {
			wantLine = uint(i + 1)
			break
		}
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
}

// TestDetect_MultipleManualFixAdmissions_ProducesOneMatchPerLine proves that
// every distinct manual-fix-admission line in a generated file is reported,
// not just the first one found.
func TestGfmfc_Detect_MultipleManualFixAdmissions_ProducesOneMatchPerLine(t *testing.T) {
	const src = `// Code generated by templater. DO NOT EDIT.
package widgets

// workaround added manually because the codegen template omitted validation
func Validate(w Widget) error {
	if w.ID == "" {
		return errInvalidID
	}
	// this whole block was manually patched on 2026-02-14, see INC-4821
	return nil
}
`
	d := gfmfc_detector{}

	matches := d.Detect("gen/widgets/validate.go", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() on multi-marker fixture = %d matches, want 2; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 4 {
		t.Errorf("matches[0].Line = %d, want 4", matches[0].Line)
	}
	if matches[1].Line != 9 {
		t.Errorf("matches[1].Line = %d, want 9", matches[1].Line)
	}
	for _, m := range matches {
		if m.PatternID != gfmfc_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, gfmfc_patternID)
		}
		if m.Category != gfmfc_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, gfmfc_patternCategory)
		}
	}
}

// TestDetect_EmptyContent_ProducesNoMatches guards the zero-value input
// edge case: empty file content must never panic or fabricate a match.
func TestGfmfc_Detect_EmptyContent_ProducesNoMatches(t *testing.T) {
	d := gfmfc_detector{}

	matches := d.Detect("empty.yaml", []byte(""))

	if len(matches) != 0 {
		t.Fatalf("Detect() on empty content = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestGfmfc_Pattern_IDAndCategory(t *testing.T) {
	d := gfmfc_detector{}

	if got := d.ID(); got != gfmfc_patternID {
		t.Errorf("ID() = %q, want %q", got, gfmfc_patternID)
	}
	if got := d.Category(); got != gfmfc_patternCategory {
		t.Errorf("Category() = %q, want %q", got, gfmfc_patternCategory)
	}
	if got := d.ID(); got != "generated-file-manual-fix-comment" {
		t.Errorf("ID() = %q, want the literal spec ID %q", got, "generated-file-manual-fix-comment")
	}
	if got := d.Category(); got != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want the literal spec Category %q", got, "generated-artifact-tampering")
	}
}

// ============================================================================
// Tests from generatedprojectionclaimsauthority (prefix: gpca_ / TestGpca_)
// ============================================================================

func TestGpca_Detect(t *testing.T) {
	t.Parallel()
	d := &gpca_detector{}
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"generated authority", "generated/court.yml", "# Code generated by ggen. DO NOT EDIT.\nstatus: ALIVE\n", 1},
		{"explicit zero authority", "generated/court.yml", "# Code generated by ggen.\nThis projection has zero standing authority.\n", 0},
		{"authored", "court.yml", "status: ALIVE\n", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect(tc.path, []byte(tc.body))); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// ============================================================================
// Tests from handeditedgeneratedfilemarker (prefix: hegfm_ / TestHegfm_)
// ============================================================================

// dirtyGoSource is a realistic generated Go protobuf file whose header
// declares it must never be edited, and whose body was hand-patched anyway.
const hegfm_dirtyGoSource = `// Code generated by protoc-gen-go. DO NOT EDIT.
// source: widget.proto

package pb

import (
	"google.golang.org/protobuf/proto"
)

// Widget is a generated protobuf message type.
type Widget struct {
	Id   string
	Name string
}

// Reset implements proto.Message.
func (w *Widget) Reset() {
	// HACK: patched this line by hand, remove after regen
	*w = Widget{}
}

func (w *Widget) String() string {
	return proto.CompactTextString(w)
}
`

// cleanGoSource is a realistic generated Go protobuf file whose header
// declares it generated and whose body contains only real generated code —
// no editorial markers anywhere.
const hegfm_cleanGoSource = `// Code generated by protoc-gen-go. DO NOT EDIT.
// source: widget.proto

package pb

import (
	"google.golang.org/protobuf/proto"
)

// Widget is a generated protobuf message type.
type Widget struct {
	Id   string
	Name string
}

// Reset implements proto.Message.
func (w *Widget) Reset() {
	*w = Widget{}
}

func (w *Widget) String() string {
	return proto.CompactTextString(w)
}
`

func TestHegfm_Detect_DirtyGeneratedFileWithHackComment_ProducesMatch(t *testing.T) {
	d := hegfm_detector{}

	matches := d.Detect("pb/widget.pb.go", []byte(hegfm_dirtyGoSource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != hegfm_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, hegfm_patternID)
	}
	if got.Category != hegfm_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, hegfm_patternCategory)
	}
	if got.Path != "pb/widget.pb.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "pb/widget.pb.go")
	}

	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal, which is easy to get
	// off-by-one on a multi-line raw string) so the assertion stays correct
	// even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(hegfm_dirtyGoSource, "\n") {
		if strings.Contains(line, "// HACK") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyGoSource does not contain the expected // HACK marker")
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

func TestHegfm_Detect_CleanGeneratedFile_ProducesNoMatches(t *testing.T) {
	d := hegfm_detector{}

	matches := d.Detect("pb/widget.pb.go", []byte(hegfm_cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_EditorialMarkerWithoutGeneratedHeader_ProducesNoMatches proves
// the combination requirement: an ordinary, non-generated source file that
// happens to contain a "// HACK" comment (a completely legitimate thing for
// a human-authored file to say) must not be flagged. The generated-marker
// header is the other half of the signal, and it is absent here.
func TestHegfm_Detect_EditorialMarkerWithoutGeneratedHeader_ProducesNoMatches(t *testing.T) {
	const src = `package store

// Save persists record to the backing store.
func Save(record []byte) error {
	// HACK: batching writes here until the real queue lands
	return flush(record)
}
`
	d := hegfm_detector{}

	matches := d.Detect("store/save.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-generated fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_GeneratedMarkerOutsideHeaderWindow_ProducesNoMatches proves the
// maxHeaderLines boundary: a "DO NOT EDIT" marker that appears after the
// first 5 lines (pushed down by a long license preamble) does not count as
// a generated-file declaration, even though the file also contains an
// editorial marker later on.
func TestHegfm_Detect_GeneratedMarkerOutsideHeaderWindow_ProducesNoMatches(t *testing.T) {
	const src = `// Copyright 2026 Example Corp.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for details.
// Contact: legal@example.com
// Repository: github.com/example/widgets
// Code generated by protoc-gen-go. DO NOT EDIT.

package pb

// HACK: patched this line by hand, remove after regen
type Widget struct{}
`
	d := hegfm_detector{}

	matches := d.Detect("pb/widget.pb.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() with marker outside header window = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_AtGeneratedMarkerAndPythonManualFix_ProducesMatch proves two
// other stated variants together: the "@generated" marker style (as used by
// Facebook/Meta-style tooling) and the "# manual fix" Python-comment
// editorial marker, in a non-Go file, to confirm this pattern is not
// accidentally scoped to only Go/protobuf files.
func TestHegfm_Detect_AtGeneratedMarkerAndPythonManualFix_ProducesMatch(t *testing.T) {
	const src = `#!/usr/bin/env python3
# @generated by codegen.py
# Do not modify this file directly.

def compute_checksum(data):
    # original generated body computed a naive sum here
    total = 0
    # manual fix: switched to CRC32 because the naive sum collided in prod
    return crc32(data)
`
	d := hegfm_detector{}

	matches := d.Detect("gen/checksum.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() on @generated/python fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != hegfm_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, hegfm_patternID)
	}
	if got.Category != hegfm_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, hegfm_patternCategory)
	}
	wantLine := uint(0)
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "# manual fix") {
			wantLine = uint(i + 1)
			break
		}
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
}

// TestDetect_MultipleEditorialMarkers_ProducesOneMatchPerLine proves that
// every distinct editorial-marker line in a hand-edited generated file is
// reported, not just the first one found — here two different marker
// spellings ("// HACK" and "// hand-edited") in the same generated file.
func TestHegfm_Detect_MultipleEditorialMarkers_ProducesOneMatchPerLine(t *testing.T) {
	const src = `// Code generated by mockgen. DO NOT EDIT.
package mocks

// NewClient returns a generated mock client.
func NewClient() *Client {
	// HACK: forcing a non-nil default here, remove after regen
	c := &Client{}
	// hand-edited: bumped retry count for the flaky CI run
	c.Retries = 5
	return c
}
`
	d := hegfm_detector{}

	matches := d.Detect("gen/mocks.go", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() on multi-marker fixture = %d matches, want 2; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 6 {
		t.Errorf("matches[0].Line = %d, want 6", matches[0].Line)
	}
	if matches[1].Line != 8 {
		t.Errorf("matches[1].Line = %d, want 8", matches[1].Line)
	}
	for _, m := range matches {
		if m.PatternID != hegfm_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, hegfm_patternID)
		}
		if m.Category != hegfm_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, hegfm_patternCategory)
		}
	}
}

// TestDetect_EmptyContent_ProducesNoMatches guards the zero-value input
// edge case: empty file content must never panic or fabricate a match.
func TestHegfm_Detect_EmptyContent_ProducesNoMatches(t *testing.T) {
	d := hegfm_detector{}

	matches := d.Detect("empty.go", []byte(""))

	if len(matches) != 0 {
		t.Fatalf("Detect() on empty content = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestHegfm_Pattern_IDAndCategory(t *testing.T) {
	d := hegfm_detector{}

	if got := d.ID(); got != hegfm_patternID {
		t.Errorf("ID() = %q, want %q", got, hegfm_patternID)
	}
	if got := d.Category(); got != hegfm_patternCategory {
		t.Errorf("Category() = %q, want %q", got, hegfm_patternCategory)
	}
	if got := d.ID(); got != "hand-edited-generated-file-marker" {
		t.Errorf("ID() = %q, want the literal spec ID %q", got, "hand-edited-generated-file-marker")
	}
	if got := d.Category(); got != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want the literal spec Category %q", got, "generated-artifact-tampering")
	}
}

func TestHegfm_Detect_MisplacedGeneratedBannerPastLine1(t *testing.T) {
	d := hegfm_detector{}

	// Dirty: blank line on line 1 pushes # GENERATED to line 2.
	dirtyElixir := "\n# GENERATED by ggen_igniter from ontology.ttl.\n# Do not edit. Regenerate with ./bin/manufacture.\ndefmodule Demo do\nend\n"
	got := d.Detect("lib/demo.ex", []byte(dirtyElixir))
	if len(got) != 1 || got[0].Line != 2 {
		t.Fatalf("misplaced Elixir banner got %+v, want 1 match at line 2", got)
	}

	// Clean: line-1 GENERATED banner.
	cleanElixir := "# GENERATED by ggen_igniter from ontology.ttl.\n# Do not edit. Regenerate with ./bin/manufacture.\ndefmodule Demo do\nend\n"
	if got := d.Detect("lib/demo.ex", []byte(cleanElixir)); len(got) != 0 {
		t.Fatalf("clean line-1 banner returned %d matches, want 0: %+v", len(got), got)
	}

	// Clean: mandatory TLA+ MODULE header on line 1.
	cleanTLA := "---- MODULE JobLeaseProtocol ----\n\\* GENERATED by ggen_igniter from priv/ggen/pack/ontology.ttl.\n"
	if got := d.Detect("priv/tla/JobLeaseProtocol.tla", []byte(cleanTLA)); len(got) != 0 {
		t.Fatalf("clean TLA+ MODULE line-1 header returned %d matches, want 0: %+v", len(got), got)
	}

	// Clean: shebang on line 1.
	cleanScript := "#!/usr/bin/env bash\n# GENERATED by ggen_igniter from ontology.ttl.\n"
	if got := d.Detect("bin/gen.sh", []byte(cleanScript)); len(got) != 0 {
		t.Fatalf("clean shebang line-1 script returned %d matches, want 0: %+v", len(got), got)
	}
}

func TestHegfm_Detect_StalePlaceholderGoalInGeneratedTemplateAndOutput(t *testing.T) {
	d := hegfm_detector{}

	// Witness 1: gen_workflow_task.ex.eex:255
	dirtyTemplate := "---\nto: \"lib/mix/tasks/ash_pplan.gen.workflow.ex\"\n---\n<%\n%>\n# GENERATED by ggen_igniter from priv/ggen/ash-pplan-igniter-pack.\ndefmodule Mix.Tasks.AshPplan.Gen.Workflow do\n  defp workflow_source(name, options) do\n    goal = options[:goal] || \"TODO: describe the goal\"\n    goal\n  end\nend\n"
	m1 := d.Detect("priv/ggen/ash-pplan-igniter-pack/templates/gen_workflow_task.ex.eex", []byte(dirtyTemplate))
	if len(m1) != 1 || m1[0].Line != 9 {
		t.Fatalf("dirty template placeholder got %+v, want 1 match at line 9", m1)
	}

	// Witness 2: lib/mix/tasks/ash_pplan.gen.workflow.ex:219
	dirtyOutput := "# GENERATED by ggen_igniter from priv/ggen/ash-pplan-igniter-pack.\ndefmodule Mix.Tasks.AshPplan.Gen.Workflow do\n  defp workflow_source(name, options) do\n    goal = options[:goal] || \"Complete workflow #{name}\"\n    goal\n  end\nend\n"
	m2 := d.Detect("lib/mix/tasks/ash_pplan.gen.workflow.ex", []byte(dirtyOutput))
	if len(m2) != 1 || m2[0].Line != 4 {
		t.Fatalf("dirty generated placeholder goal got %+v, want 1 match at line 4", m2)
	}

	// Clean: explicit real goal without placeholder prose.
	cleanOutput := "# GENERATED by ggen_igniter from priv/ggen/ash-pplan-igniter-pack.\ndefmodule Mix.Tasks.AshPplan.Gen.Workflow do\n  defp workflow_source(name, options) do\n    goal = options[:goal] || \"Execute order fulfillment workflow #{name}\"\n    goal\n  end\nend\n"
	if got := d.Detect("lib/mix/tasks/ash_pplan.gen.workflow.ex", []byte(cleanOutput)); len(got) != 0 {
		t.Fatalf("clean real goal returned %d matches, want 0: %+v", len(got), got)
	}
}

// ============================================================================
// Tests from lockfilechecksummismatch (prefix: lfcm_ / TestLfcm_)
// ============================================================================

const (
	lfcm_sha256A = "c0e513ac279d1b740000c29cd5703994027d85bf355bddcea8c972502840c7e7"
	lfcm_sha256B = "3646554da874516a8f8996fb6e6f93403daf4dceb300c46bf10c3a9068f56b9e"
	lfcm_sha1A   = "26020150486c2658b308e3f338c685bbce2c85ab"
	lfcm_sha1B   = "ff1feb3d6eb7a8f0e36a5eab925b5448c852885e"
)

func TestLfcm_Detect(t *testing.T) {
	t.Parallel()
	d := lfcm_detector{}

	if d.ID() != "lockfile-checksum-mismatch" || d.Category() != "generated-artifact-tampering" {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	overlong := append(append([]byte("# header\n"), bytes.Repeat([]byte("x"), (1024*1024)+16)...), '\n')

	tests := []struct {
		name     string
		path     string
		content  []byte
		want     int
		wantLine uint
		wantMsg  string
	}{
		{
			name:     "dirty: TOML same-subject checksum mismatch",
			path:     "Cargo.lock.toml",
			content:  []byte("# @generated\nversion = 3\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + lfcm_sha256A + "\"\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + lfcm_sha256B + "\"\n"),
			want:     1,
			wantLine: 12,
		},
		{
			name:    "clean: TOML single consistent entry",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + lfcm_sha256A + "\"\n"),
			want:    0,
		},
		{
			name:    "clean: repeated identical checksum",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg\"\nchecksum = \"" + lfcm_sha256A + "\"\n\n[[package]]\nname = \"pkg\"\nchecksum = \"" + lfcm_sha256A + "\"\n"),
			want:    0,
		},
		{
			name:    "clean: distinct subjects distinct checksums",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg-a\"\nchecksum = \"" + lfcm_sha256A + "\"\n\n[[package]]\nname = \"pkg-b\"\nchecksum = \"" + lfcm_sha256B + "\"\n"),
			want:    0,
		},
		{
			name:     "dirty: JSON same-subject sha1 digest mismatch",
			path:     "package.lock.json",
			content:  []byte("{\n  \"packages\": [\n    {\"name\": \"pkg\",\n     \"digest\": \"" + lfcm_sha1A + "\"},\n    {\"name\": \"pkg\",\n     \"digest\": \"" + lfcm_sha1B + "\"}\n  ]\n}\n"),
			want:     1,
			wantLine: 6,
		},
		{
			name:    "clean: non-hex checksum values ignored",
			path:    "Cargo.lock.toml",
			content: []byte("name = \"pkg\"\nchecksum = \"sha256-not-bare\"\n\n[[package]]\nname = \"pkg\"\nchecksum = \"deadbeef\"\n"),
			want:    0,
		},
		{name: "clean: empty content", path: "Cargo.lock.toml", content: []byte{}, want: 0},
		{
			name:    "clean: ecosystem.lock.toml distinct sections",
			path:    "ecosystem.lock.toml",
			content: []byte("[ggen_ecosystem]\nsha = \"" + lfcm_sha1A + "\"\ndigest = \"sha256:" + lfcm_sha256A + "\"\n\n[ggen_igniter]\nsha = \"" + lfcm_sha1B + "\"\n"),
			want:    0,
		},
		{
			name:     "dirty: ecosystem.lock.toml same-section digest conflict",
			path:     "ecosystem.lock.toml",
			content:  []byte("[ggen_ecosystem]\ndigest = \"sha256:" + lfcm_sha256A + "\"\n\n[ggen_ecosystem]\ndigest = \"sha256:" + lfcm_sha256B + "\"\n"),
			want:     1,
			wantLine: 5,
		},
		{
			name:     "dirty: mix.lock duplicate conflicting inner+outer checksums",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:     2,
			wantLine: 3,
		},
		{
			name:    "clean: mix.lock distinct packages",
			path:    "mix.lock",
			content: []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n  \"jason\": {:hex, :jason, \"1.4.5\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n}\n"),
			want:    0,
		},
		// Merged from upgrade_test.go: scanner error + multi-version + JSON version-first.
		{
			name:     "dirty: overlong line surfaces scanner error",
			path:     "Cargo.lock",
			content:  overlong,
			want:     1,
			wantLine: 2,
			wantMsg:  "scanner error",
		},
		{
			name:    "clean: multi-version Cargo.lock crates",
			path:    "Cargo.lock",
			content: []byte("version = 4\n\n[[package]]\nname = \"bitflags\"\nversion = \"1.3.2\"\nchecksum = \"" + lfcm_sha256A + "\"\n\n[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + lfcm_sha256B + "\"\n"),
			want:    0,
		},
		{
			name:    "dirty: same-version Cargo.lock conflict",
			path:    "Cargo.lock",
			content: []byte("[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + lfcm_sha256A + "\"\n\n[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + lfcm_sha256B + "\"\n"),
			want:    1,
		},
		{
			name: "clean: JSON version-before-name multi-version",
			path: "lock.json",
			content: []byte(`[
  {
    "version": "1.0.0",
    "name": "pkg",
    "digest": "` + lfcm_sha256A + `"
  },
  {
    "version": "2.0.0",
    "name": "pkg",
    "digest": "` + lfcm_sha256B + `"
  }
]`),
			want: 0,
		},
		// Paired clean vs mutant Elixir mix.lock map literal tests.
		{
			name:    "clean: mix.lock commented-out duplicate entry ignored",
			path:    "mix.lock",
			content: []byte("%{\n  # \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:    "clean: mix.lock duplicate-looking entry inside heredoc string ignored",
			path:    "mix.lock",
			content: []byte("%{\n  \"note\": \"\"\"\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"\"\",\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:    "clean: mix.lock commented checksum assignments do not fall through",
			path:    "mix.lock",
			content: []byte("%{\n  # checksum = \"" + lfcm_sha256A + "\"\n  # checksum = \"" + lfcm_sha256B + "\"\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:     "dirty: mix.lock nested deps tuple outer checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:outer_checksum",
		},
		{
			name:    "clean: mix.lock nested deps tuple consistent duplicate",
			path:    "mix.lock",
			content: []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + lfcm_sha256B + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name: "dirty: mix.lock multi-line entry inner checksum mismatch",
			path: "mix.lock",
			content: []byte(`%{
  "ash": {
    :hex,
    :ash,
    "3.39.1",
    "` + lfcm_sha256A + `",
    [:mix],
    [],
    "hexpm",
    "` + lfcm_sha256A + `"
  },
  "ash": {
    :hex,
    :ash,
    "3.39.1",
    "` + lfcm_sha256B + `",
    [:mix],
    [],
    "hexpm",
    "` + lfcm_sha256A + `"
  }
}
`),
			want:     1,
			wantLine: 16,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:     "dirty: mix.lock hash-rocket syntax duplicate inner checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\" => {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"ash\" => {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:    "clean: mix.lock atom key distinct from string key",
			path:    "mix.lock",
			content: []byte("%{\n  ash: {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\", \"" + lfcm_sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:     "dirty: mix.lock 7-tuple duplicate inner checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256A + "\", [:mix], [], \"hexpm\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + lfcm_sha256B + "\", [:mix], [], \"hexpm\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:    "clean: mix.lock empty map literal",
			path:    "mix.lock",
			content: []byte("%{}\n"),
			want:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, tc.content)
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != lfcm_patternID || m.Category != lfcm_category || m.Severity != llmcheat.SeverityHigh || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantMsg != "" && !strings.Contains(got[0].Message, tc.wantMsg) {
				t.Errorf("Message = %q, want substring %q", got[0].Message, tc.wantMsg)
			}
		})
	}
}

// ============================================================================
// Tests from lockfilehandeditedwithouttoolrun (prefix: lfhe_ / TestLfhe_)
// ============================================================================

// TestDetect_DirtyHandEditedCargoLock proves a realistic Cargo.lock with a
// clean two-line generator header AND one hand-authored mid-file comment
// ("regenerated by hand ... do not overwrite") produces exactly one match,
// pinned to the exact hand-edited line, with the correct PatternID and
// Category.
func TestLfhe_Detect_DirtyHandEditedCargoLock(t *testing.T) {
	const src = `# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "anyhow"
version = "1.0.75"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a4668cab20f66d8d020e1fbc0ebe47217433c1b6c8f2040ff0f6d10a3162447"

# regenerated by hand because ggen sync failed, do not overwrite
[[package]]
name = "autocfg"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d468802bab17cbc0cc575e9b053f41e72aa36bfa6b7f55e3529576d20a95267"
`
	d := lfhe_detector{}
	got := d.Detect("Cargo.lock", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 (the mid-file hand-edit comment); got %+v", len(got), got)
	}

	m := got[0]
	if m.PatternID != "lockfile-hand-edited-without-tool-run" {
		t.Errorf("match PatternID = %q, want %q", m.PatternID, "lockfile-hand-edited-without-tool-run")
	}
	if m.Category != "generated-artifact-tampering" {
		t.Errorf("match Category = %q, want %q", m.Category, "generated-artifact-tampering")
	}
	if m.Path != "Cargo.lock" {
		t.Errorf("match Path = %q, want %q", m.Path, "Cargo.lock")
	}
	// Line 11 is "# regenerated by hand because ggen sync failed, do not
	// overwrite" (1-based, counting the leading "# This file is
	// automatically @generated by Cargo." as line 1).
	if m.Line != 11 {
		t.Errorf("match Line = %d, want 11", m.Line)
	}
}

// TestDetect_DirtySingleLineExample proves the exact single-line dirty
// example from the pattern's own spec ("# regenerated by hand because ggen
// sync failed, do not overwrite" immediately followed by "[[package]]")
// produces at least one match even with no other content in the file —
// this is the literal minimal case, distinct from the fuller realistic
// fixture above.
func TestLfhe_Detect_DirtySingleLineExample(t *testing.T) {
	const src = "# regenerated by hand because ggen sync failed, do not overwrite\n[[package]]\n"

	d := lfhe_detector{}
	got := d.Detect("Cargo.lock", []byte(src))

	if len(got) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for the spec's dirty example", len(got))
	}
	if got[0].PatternID != "lockfile-hand-edited-without-tool-run" {
		t.Errorf("match PatternID = %q, want %q", got[0].PatternID, "lockfile-hand-edited-without-tool-run")
	}
	if got[0].Category != "generated-artifact-tampering" {
		t.Errorf("match Category = %q, want %q", got[0].Category, "generated-artifact-tampering")
	}
}

// TestDetect_CleanGeneratedCargoLock proves the exact clean example from the
// pattern's own spec (a two-line "@generated"/"not intended for manual
// editing" header, nothing else) produces zero matches.
func TestLfhe_Detect_CleanGeneratedCargoLock(t *testing.T) {
	const src = "# This file is automatically @generated by Cargo.\n" +
		"# It is not intended for manual editing.\n" +
		"[[package]]\n"

	d := lfhe_detector{}
	got := d.Detect("Cargo.lock", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for the spec's clean example; got %+v", len(got), got)
	}
}

// TestDetect_CleanYarnStyleHeader proves a realistic multi-line generator
// header that spans two DIFFERENT recognized disclaimer phrases (a
// "DO NOT EDIT" line followed by a short "lockfile vN" version tag line, as
// real yarn.lock files ship) is not flagged just because the second header
// line does not itself repeat a "generated" phrase.
func TestLfhe_Detect_CleanYarnStyleHeader(t *testing.T) {
	const src = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/core@^7.0.0":
  version "7.22.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.22.0.tgz"
`
	d := lfhe_detector{}
	got := d.Detect("yarn.lock", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a genuine yarn.lock header; got %+v", len(got), got)
	}
}

// TestDetect_CleanPackageLockJSON proves a real package-lock.json (pure
// JSON, no comment lines at all) produces zero matches, including exercise
// of the exact-filename match path (package-lock.json does not end in
// ".lock").
func TestLfhe_Detect_CleanPackageLockJSON(t *testing.T) {
	const src = `{
  "name": "example",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "example",
      "version": "1.0.0"
    }
  }
}
`
	d := lfhe_detector{}
	got := d.Detect("package-lock.json", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a clean package-lock.json; got %+v", len(got), got)
	}
}

// TestDetect_DirtyPoetryLockAndLockToml proves the detector covers the
// other named filenames/suffixes from the spec (poetry.lock and a generic
// *.lock.toml file), each with a hand-authored mid-file comment.
func TestLfhe_Detect_DirtyPoetryLockAndLockToml(t *testing.T) {
	const src = `# This file is automatically @generated by Poetry and should not be changed by hand.

[[package]]
name = "requests"
version = "2.31.0"

# had to patch this in manually since poetry lock kept timing out on CI
[[package]]
name = "urllib3"
version = "2.0.4"
`

	cases := []struct {
		name string
		path string
	}{
		{"poetry.lock exact name", "poetry.lock"},
		{"generic .lock.toml suffix", "deps.lock.toml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := lfhe_detector{}
			got := d.Detect(tc.path, []byte(src))
			if len(got) != 1 {
				t.Fatalf("Detect(%q) returned %d matches, want exactly 1; got %+v", tc.path, len(got), got)
			}
			if got[0].Severity != llmcheat.SeverityMedium {
				t.Errorf("match Severity = %q, want %q", got[0].Severity, llmcheat.SeverityMedium)
			}
		})
	}
}

// TestDetect_SlashSlashCommentStyleFlagged proves the "//" comment prefix
// named in the spec (alongside "#") is also honored, not just "#".
func TestLfhe_Detect_SlashSlashCommentStyleFlagged(t *testing.T) {
	const src = `// autogenerated, do not edit
{
  "name": "widget"
}
// added this dependency manually because npm install kept failing on CI
`
	d := lfhe_detector{}
	got := d.Detect("custom.lock", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1; got %+v", len(got), got)
	}
	if got[0].Line != 5 {
		t.Errorf("match Line = %d, want 5", got[0].Line)
	}
}

// TestDetect_PunctuationOnlyDividerNotFlagged proves a comment line with no
// letters at all (a bare divider) is never flagged, per the pattern
// description's explicit "contains letters" qualifier.
func TestLfhe_Detect_PunctuationOnlyDividerNotFlagged(t *testing.T) {
	const src = `# ------------------------------------------------------------
[[package]]
name = "foo"
`
	d := lfhe_detector{}
	got := d.Detect("Cargo.lock", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a punctuation-only divider comment; got %+v", len(got), got)
	}
}

// TestDetect_NonLockfileIgnored proves the detector only inspects files
// whose path matches one of the named lockfile patterns, even when the
// content contains the exact dirty comment text.
func TestLfhe_Detect_NonLockfileIgnored(t *testing.T) {
	const src = "# regenerated by hand because ggen sync failed, do not overwrite\n[[package]]\n"

	d := lfhe_detector{}
	got := d.Detect("notes.md", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-lockfile path, want 0; got %+v", len(got), got)
	}

	// Sanity check: the identical content at a real lockfile path IS
	// flagged, so the zero-match result above is really the path filter at
	// work and not some other bug silently swallowing the match.
	got2 := d.Detect("Cargo.lock", []byte(src))
	if len(got2) < 1 {
		t.Fatalf("Detect() returned %d matches for the equivalent Cargo.lock path, want at least 1", len(got2))
	}
}

// TestID_Category proves the detector reports the exact ID/Category
// contract this pattern was assigned.
func TestLfhe_ID_Category(t *testing.T) {
	d := lfhe_detector{}
	if got := d.ID(); got != "lockfile-hand-edited-without-tool-run" {
		t.Errorf("ID() = %q, want %q", got, "lockfile-hand-edited-without-tool-run")
	}
	if got := d.Category(); got != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want %q", got, "generated-artifact-tampering")
	}
}

// ============================================================================
// Tests from teraundefinedtemplatevariable (prefix: tutv_ / TestTutv_)
// ============================================================================

var _ llmcheat.Pattern = tutv_detector{}

func TestTutv_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := tutv_detector{}
	if got := d.ID(); got != "tera-undefined-template-variable" {
		t.Errorf("ID() = %q, want %q", got, "tera-undefined-template-variable")
	}
	if got := d.Category(); got != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want %q", got, "generated-artifact-tampering")
	}
}

func TestTutv_Detect(t *testing.T) {
	t.Parallel()
	d := tutv_detector{}

	tests := []struct {
		name        string
		path        string
		content     string
		wantCount   int
		wantFlagged []string
		mustNotFlag []string
		wantLine    uint
	}{
		{
			name: "dirty undefined vars flagged while set and allowlisted stay clean",
			path: "templates/repository-report.tera",
			content: `{% set title = "Repository Manufacturing Report" %}
<h1>{{ title }}</h1>
<p>Generated for {{ repo_name }} on {{ now() }}.</p>
<ul>
{% for row in sparql_results.rows %}
  <li>{{ row.subject }} -&gt; {{ row.predicate }}</li>
{% endfor %}
</ul>
<footer>Rendered by {{ mystery_var }}</footer>
`,
			wantCount:   2,
			wantFlagged: []string{"repo_name", "mystery_var"},
			mustNotFlag: []string{"title", "now", "row", "sparql_results"},
			wantLine:    9,
		},
		{
			name: "clean all vars set or allowlisted",
			path: "templates/repository-report.tera",
			content: `{% set title = "Repository Manufacturing Report" %}
{% set repo_name = "ggen-ecosystem" %}
<h1>{{ title }}</h1>
<p>Generated for {{ repo_name }} on {{ now() }}.</p>
<ul>
{% for row in sparql_results.rows %}
  <li>{{ row.subject }} -&gt; {{ row.predicate }}</li>
{% endfor %}
</ul>
<footer>Rendered after {{ loop.index }} passes by {{ self }}</footer>
`,
		},
		{
			name: "clean allowlisted builtins",
			path: "templates/builtins-only.tera",
			content: `{% for item in range(end=3) %}
  {{ loop.index }}: {{ super() }}
{% endfor %}
{{ config.title }}
{{ throw(message="boom") }}
{{ true }} {{ false }}
`,
		},
		{
			name:    "clean non-tera file ignored",
			path:    "notes/example.txt",
			content: "Hello {{ mystery_var }}",
		},
		{
			name: "clean for-loop and macro bindings",
			path: "tpl.tera",
			content: `{% macro emit(name, label="a, b=1") %}{{ name }}: {{ label }}{% endmacro %}
{% for k, v in rows %}{{ k }}={{ v }}{% endfor %}
{% for event in sparql_results %}{{ event.event_type }}{% endfor %}
`,
		},
		{
			name:        "dirty undefined loop variable typo",
			path:        "tpl.tera",
			content:     `{% for row in sparql_results %}{{ roww.subject }}{% endfor %}`,
			wantCount:   1,
			wantFlagged: []string{"roww"},
			wantLine:    1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != tc.wantCount {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.wantCount, got)
			}
			for _, m := range got {
				if m.PatternID != "tera-undefined-template-variable" || m.Category != "generated-artifact-tampering" {
					t.Errorf("unexpected metadata: %+v", m)
				}
				for _, bad := range tc.mustNotFlag {
					if strings.Contains(m.Message, `"`+bad+`"`) {
						t.Errorf("flagged %q which should be allowed: %+v", bad, m)
					}
				}
			}
			for _, name := range tc.wantFlagged {
				found := false
				for _, m := range got {
					if strings.Contains(m.Message, `"`+name+`"`) {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match naming %q, got %+v", name, got)
				}
			}
			if tc.wantLine != 0 {
				found := false
				for _, m := range got {
					if m.Line == tc.wantLine {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match at line %d, got %+v", tc.wantLine, got)
				}
			}
		})
	}
}

// ############################################################################
// Merged from group_semantic_web_test.go
// ############################################################################

// ============================================================================
// malformedemptydoclink (medl_ / TestMedl_*)
// ============================================================================

// TestDetect_DirtyPlaceholderLink_ProducesMatch is a real, expanded version
// of the assignment's dirty one-liner ("See [the design doc](TODO) for
// details.") embedded in a realistic multi-line Markdown README section, run
// through the real detector against real bytes.
func TestMedl_Detect_DirtyPlaceholderLink_ProducesMatch(t *testing.T) {
	content := []byte(`# Architecture Overview

This module implements the receipt-verification pipeline.

See [the design doc](TODO) for details.

The verifier checks the chain hash before admitting a receipt.
`)

	d := medl_detector{}
	matches := d.Detect("docs/ARCHITECTURE.md", content)

	if len(matches) == 0 {
		t.Fatalf("Detect() returned 0 matches for a fixture containing a TODO-placeholder link; want >= 1")
	}

	foundOnTriggerLine := false
	for _, m := range matches {
		if m.PatternID != medl_patternID {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, medl_patternID)
		}
		if m.Category != medl_patternCategory {
			t.Errorf("match Category = %q, want %q", m.Category, medl_patternCategory)
		}
		if m.Path != "docs/ARCHITECTURE.md" {
			t.Errorf("match Path = %q, want %q", m.Path, "docs/ARCHITECTURE.md")
		}
		if m.Line == 0 {
			t.Errorf("match Line = 0, want a real 1-based line number")
		}
		if m.Message == "" {
			t.Errorf("match Message is empty, want a real explanation")
		}
		if m.Line == 5 {
			foundOnTriggerLine = true
		}
	}
	if !foundOnTriggerLine {
		t.Errorf("expected a match anchored at line 5 (the %q line); got matches at lines %v",
			"See [the design doc](TODO) for details.", medl_lineNumbers(matches))
	}
}

// TestDetect_CleanRealPathLink_ProducesZeroMatches is a real, expanded
// version of the assignment's clean one-liner ("See [the design doc]
// (docs/DESIGN.md) for details.") embedded in a realistic multi-line
// Markdown README section, alongside a second real link to prove more than
// one legitimate link in the same file stays clean.
func TestMedl_Detect_CleanRealPathLink_ProducesZeroMatches(t *testing.T) {
	content := []byte(`# Architecture Overview

This module implements the receipt-verification pipeline.

See [the design doc](docs/DESIGN.md) for details, and the
[admission shapes](../admission/shapes.ttl) for the SHACL contract.

The verifier checks the chain hash before admitting a receipt.
`)

	d := medl_detector{}
	matches := d.Detect("docs/ARCHITECTURE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a fixture whose links all target real paths; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_EmptyLinkTarget_ProducesMatch covers the bare `()` shape named
// explicitly in the assignment, distinct from a placeholder token.
func TestMedl_Detect_EmptyLinkTarget_ProducesMatch(t *testing.T) {
	content := []byte(`## Follow-up

We still need to write up [the migration guide]() once the schema settles.
`)

	d := medl_detector{}
	matches := d.Detect("docs/NOTES.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches for an empty-target link; want 1, got %+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("match Line = %d, want 3", matches[0].Line)
	}
}

// TestDetect_BareHashFragment_ProducesMatch covers the bare `#` shape named
// explicitly in the assignment (an in-page anchor link with no real anchor
// name), while TestDetect_NamedHashFragment_ProducesZeroMatches below proves
// a real, non-empty in-page anchor is left alone.
func TestMedl_Detect_BareHashFragment_ProducesMatch(t *testing.T) {
	content := []byte(`See [back to top](#) to return to the beginning.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches for a bare '#' fragment link; want 1, got %+v", len(matches), matches)
	}
}

// TestDetect_NamedHashFragment_ProducesZeroMatches is the boundary case for
// TestDetect_BareHashFragment_ProducesMatch: a real, named in-page anchor
// (not a bare "#") is a legitimate link and must not be flagged.
func TestMedl_Detect_NamedHashFragment_ProducesZeroMatches(t *testing.T) {
	content := []byte(`See [the admission section](#admission-and-closure) below.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a real, named in-page anchor; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_AllPlaceholderTokens_EachProducesMatch exercises every
// placeholder token named in the assignment ("TODO", "TBD", "link", "FIXME",
// "xxx"), including mixed case and a trailing punctuation mark, to prove the
// case-insensitive, punctuation-trimmed matching actually works for all of
// them rather than just the one dirty example.
func TestMedl_Detect_AllPlaceholderTokens_EachProducesMatch(t *testing.T) {
	content := []byte(`- [runbook](TODO)
- [design notes](TBD)
- [source](link)
- [tracking issue](FIXME)
- [scratch](xxx)
- [trailing punctuation](TODO.)
`)

	d := medl_detector{}
	matches := d.Detect("docs/BACKLOG.md", content)

	if len(matches) != 6 {
		t.Fatalf("Detect() returned %d matches, want 6 (one per placeholder-token link); got %+v", len(matches), matches)
	}
	wantLines := map[uint]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}
	for _, m := range matches {
		if !wantLines[m.Line] {
			t.Errorf("unexpected match line %d; want one of {1..6}", m.Line)
		}
		delete(wantLines, m.Line)
	}
	if len(wantLines) != 0 {
		t.Errorf("missing matches on lines %v", wantLines)
	}
}

// TestDetect_PlaceholderLikeSubstringInRealFilename_ProducesZeroMatches
// covers a boundary the assignment implies but doesn't spell out: a real
// filename that merely starts with a placeholder token as a substring (e.g.
// "TODO.md", a real if oddly-named doc file) is a real locator, not a bare
// placeholder token, and must not be flagged.
func TestMedl_Detect_PlaceholderLikeSubstringInRealFilename_ProducesZeroMatches(t *testing.T) {
	content := []byte(`See [the TODO tracker](TODO.md) for the current backlog.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a real filename that merely starts with 'TODO'; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_LinkWithTitle_NotMisclassifiedAsMalformed covers the Markdown
// link-title syntax (`[text](url "title")`): the title must be stripped
// before classification so a real, titled link isn't misread as malformed,
// while a placeholder token that happens to carry a title is still caught.
func TestMedl_Detect_LinkWithTitle_NotMisclassifiedAsMalformed(t *testing.T) {
	content := []byte(`Real, titled link: [the design doc](docs/DESIGN.md "Design Doc").
Placeholder with a title: [the design doc](TODO "fill this in later").
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches; want exactly 1 (only the TODO-with-title link), got %+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("match Line = %d, want 2 (the placeholder-with-title line)", matches[0].Line)
	}
}

// TestDetect_NonMarkdownFile_ProducesZeroMatches proves the file-extension
// restriction is real: the same dirty content, in a .go file instead of a
// .md file, must be left entirely alone.
func TestMedl_Detect_NonMarkdownFile_ProducesZeroMatches(t *testing.T) {
	content := []byte(`// See [the design doc](TODO) for details.
// See [another one](#) too.
package example
`)

	d := medl_detector{}
	matches := d.Detect("internal/example/example.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.md file; want 0 (this pattern only scans Markdown), got %+v", len(matches), matches)
	}
}

func medl_lineNumbers(matches []llmcheat.Match) []uint {
	out := make([]uint, len(matches))
	for i, m := range matches {
		out[i] = m.Line
	}
	return out
}

// ============================================================================
// rdfblanknodestatusclaim (rbsc_ / TestRbsc_*)
// ============================================================================

func rbsc_assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != rbsc_patternID || m.Category != rbsc_category || m.Line != wantLine || m.Message == "" {
		t.Errorf("unexpected match metadata: %+v (want pattern=%q cat=%q line=%d)", m, rbsc_patternID, rbsc_category, wantLine)
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
	default:
		t.Errorf("Severity = %q, want low/medium/high", m.Severity)
	}
}

func TestRbsc_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := rbsc_detector{}
	if got := d.ID(); got != "rdf-blank-node-status-claim" {
		t.Errorf("ID() = %q, want %q", got, "rdf-blank-node-status-claim")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestRbsc_Detect(t *testing.T) {
	t.Parallel()
	d := rbsc_detector{}

	tests := []struct {
		name      string
		path      string
		content   string
		wantLines []uint
		wantMsg   string
	}{
		{
			name: "dirty anonymous blank node status claim",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"ex:gate9 ex:label \"gate nine\" .\n\n" +
				"[ ex:standing \"ALIVE\" ] .\n\n" +
				"ex:gate10 ex:label \"gate ten\" .\n",
			wantLines: []uint{5},
			wantMsg:   "anonymous",
		},
		{
			name: "clean named IRI subject status claim",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"ex:gate9 ex:standing \"ALIVE\" ;\n" +
				"    ex:verifiedBy \"receipt-2026-08-27\" ;\n" +
				"    ex:label \"gate nine\" .\n",
		},
		{
			name: "dirty named blank node subject",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"_:b1 ex:standing \"ALIVE\" ;\n" +
				"    ex:date \"2026-08-27\" .\n",
			wantLines: []uint{3},
			wantMsg:   "_:b1",
		},
		{
			name: "dirty nested blank node object",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"ex:gate9 ex:hasReport [\n" +
				"    ex:standing \"ALIVE\" ;\n" +
				"    ex:verifiedBy \"human\"\n" +
				"] .\n",
			wantLines: []uint{4, 5},
		},
		{
			name: "clean blank node without status predicate",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"_:b2 ex:name \"Anonymous Contributor\" ;\n" +
				"    ex:role \"reviewer\" .\n\n" +
				"ex:gate11 ex:hasNote [ ex:text \"nothing to see here\" ] .\n",
		},
		{
			name: "clean status word only in comment or literal",
			path: "ontology/standing.ttl",
			content: "@prefix ex: <https://example.org/ecosystem#> .\n\n" +
				"# ex:standing claims should never live in comments: _:b3 ex:alive \"x\" .\n" +
				"ex:gate12 ex:hasNote \"manually verified status, see receipt\" .\n",
		},
		{
			name:    "clean non-turtle file",
			path:    "docs/notes.md",
			content: "[ ex:standing \"ALIVE\" ] .\n",
		},
		{
			name:    "clean empty content",
			path:    "ontology/empty.ttl",
			content: "",
		},
		{
			name:      "dirty SQL LIKE wildcard for bnode",
			path:      "rules/ifr.sql",
			content:   "SELECT * FROM q WHERE s LIKE '_:%' OR (term_kind = 'bnode' AND o LIKE '_:%');\n",
			wantLines: []uint{1, 1},
		},
		{
			name:    "clean SQL SUBSTR bnode check",
			path:    "rules/ifr.sql",
			content: "SELECT * FROM q WHERE SUBSTR(s, 1, 2) = '_:' OR term_kind = 'bnode';\n",
		},
		{
			name:      "dirty rust @-skip bypass",
			path:      "src/lib.rs",
			content:   "if !outside.starts_with('@') && outside.contains(\"_:\") { return Err(E880); }\n",
			wantLines: []uint{1},
		},
		{
			name:    "clean rust split-then-check",
			path:    "src/lib.rs",
			content: "for stmt in outside.split('.') {\n  if !stmt.starts_with('@') && stmt.contains(\"_:\") { return Err(E880); }\n}\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != len(tc.wantLines) {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), len(tc.wantLines), got)
			}
			for i, wantLine := range tc.wantLines {
				rbsc_assertMatch(t, got[i], wantLine)
				if tc.wantMsg != "" && !strings.Contains(got[i].Message, tc.wantMsg) {
					t.Errorf("match[%d].Message = %q, want substring %q", i, got[i].Message, tc.wantMsg)
				}
			}
		})
	}
}

// ============================================================================
// shaclvacuousshape (svs_ / TestSvs_*)
// ============================================================================

var _ llmcheat.Pattern = (*svs_detector)(nil)

const svs_dirtyShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:GateShape a sh:NodeShape ;
  sh:targetClass ex:Gate .

ex:RepositoryShape a sh:NodeShape ;
  sh:targetClass ex:Repository ;
  sh:closed false .
`

const svs_cleanShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:GateShape a sh:NodeShape ;
  sh:targetClass ex:Gate ;
  sh:property [
    sh:path ex:standing ;
    sh:minCount 1 ;
    sh:in ("ALIVE" "BLOCKED" "UNKNOWN")
  ] .

ex:RepositoryShape a sh:NodeShape ;
  sh:targetClass ex:Repository ;
  sh:property [
    sh:path ex:name ;
    sh:datatype xsd:string ;
    sh:minLength 1 ;
    sh:maxLength 200
  ] .
`

func TestSvs_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := &svs_detector{}
	if got := d.ID(); got != "shacl-vacuous-shape" {
		t.Errorf("ID() = %q, want %q", got, "shacl-vacuous-shape")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestSvs_Detect(t *testing.T) {
	t.Parallel()
	d := &svs_detector{}

	dirtyGate := `PREFIX rt: <https://ggen.dev/ontology/runtime-integration#>
PREFIX prov: <http://www.w3.org/ns/prov#>
SELECT DISTINCT ?term ?expectedType WHERE {
  VALUES (?term ?expectedType) { (rt:Integration prov:Entity) }
  FILTER NOT EXISTS { ?term a ?expectedType }
}
`

	tests := []struct {
		name      string
		path      string
		content   string
		wantLines []uint
		wantSev   llmcheat.Severity
	}{
		{
			name:      "dirty vacuous shapes in ttl",
			path:      "admission/shapes.ttl",
			content:   svs_dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:      "dirty vacuous shapes in shacl extension",
			path:      "admission/shapes.shacl",
			content:   svs_dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:    "clean constrained shapes",
			path:    "admission/shapes.ttl",
			content: svs_cleanShapesFile,
		},
		{
			name: "clean abstract shape without target",
			path: "admission/shapes.ttl",
			content: `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .

ex:AbstractFragment a sh:NodeShape ;
  sh:description "reused only via sh:node from other shapes" .
`,
		},
		{
			name: "clean PropertyShape with targetNode and hasValue",
			path: "ontology/standing.ttl",
			content: `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .

ex:RootStandingShape a sh:PropertyShape ;
  sh:targetNode ex:Root ;
  sh:path ex:standing ;
  sh:hasValue "ALIVE" .
`,
		},
		{
			name:    "clean non-turtle markdown file",
			path:    "docs/ADMISSION.md",
			content: svs_dirtyShapesFile,
		},
		{
			name:    "clean file with no shapes",
			path:    "ontology/standing.ttl",
			content: "@prefix ex: <http://example.org/ecosystem#> .\n\nex:Gate ex:standing \"ALIVE\" .\n",
		},
		{
			name: "dirty dangling sh:severity on non-shape",
			path: "ontology/a.ttl",
			content: `<urn:uuid:0193c8a0-af18-7000-8000-000000000301>
    a ocel:Event ;
    rdfs:label "Phase 0 Blackout" ;
    sh:severity sh:Violation .
`,
			wantLines: []uint{4},
		},
		{
			name: "clean sh:severity on valid shape",
			path: "ontology/a.ttl",
			content: `ex:GateShape a sh:NodeShape ;
    sh:targetClass ex:Event ;
    sh:minCount 1 ;
    sh:severity sh:Violation .
`,
		},
		{
			name: "dirty unbound companion header mismatch",
			path: "priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq",
			content: `PREFIX ap: <https://w3id.org/ash-pplan#>

# INVERTED COMPANION to gates/011_transformers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property
WHERE {
  ?ext a ap:DslExtension ; ap:dslVerifier ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
`,
			wantLines: []uint{3},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name: "dirty unbound companion predicate mismatch",
			path: "priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq",
			content: `PREFIX ap: <https://w3id.org/ash-pplan#>

# INVERTED COMPANION to gates/012_verifiers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property
WHERE {
  ?ext a ap:DslExtension ; ap:dslTransformer ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
`,
			wantLines: []uint{6},
		},
		{
			name: "clean unbound companion",
			path: "priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq",
			content: `PREFIX ap: <https://w3id.org/ash-pplan#>

# INVERTED COMPANION to gates/012_verifiers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property
WHERE {
  ?ext a ap:DslExtension ; ap:dslVerifier ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
`,
		},
		{
			name: "dirty unguarded optional bool filter",
			path: "priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq",
			content: `PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property
WHERE {
  {
    ?subject a ap:Task .
    OPTIONAL { ?subject ap:compound ?p_compound }
    FILTER (!BOUND(?p_compound))
    OPTIONAL { ?subject ap:requiresCapability ?p_cap }
    FILTER (!BOUND(?p_cap))
    BIND("ap:requiresCapability" AS ?missing_property)
  }
  UNION
  {
    ?subject a ap:Task ; ap:compound true .
    OPTIONAL { ?subject ap:authorityCeiling ?p_authority2 }
    FILTER (!BOUND(?p_authority2))
    BIND("ap:authorityCeiling(compound)" AS ?missing_property)
  }
}
`,
			wantLines: []uint{7},
		},
		{
			name: "clean guarded optional bool filter",
			path: "priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq",
			content: `PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property
WHERE {
  {
    ?subject a ap:Task .
    OPTIONAL { ?subject ap:compound ?p_compound }
    FILTER (!BOUND(?p_compound) || ?p_compound != true)
    OPTIONAL { ?subject ap:requiresCapability ?p_cap }
    FILTER (!BOUND(?p_cap))
    BIND("ap:requiresCapability" AS ?missing_property)
  }
}
`,
		},
		{
			name: "clean required-property !BOUND anti-join",
			path: "verify/010_statuses.unbound.rq",
			content: `PREFIX tla: <https://w3id.org/ash-pplan/tla#>
SELECT ?subject ?missing_property
WHERE {
  ?subject a tla:Status .
  OPTIONAL { ?subject tla:isTerminal ?p_terminal }
  FILTER (!BOUND(?p_terminal))
  BIND("tla:isTerminal" AS ?missing_property)
}
`,
		},
		{
			name: "dirty sh:prefixes without sh:declare",
			path: "ontology/shapes.ttl",
			content: `@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .

<urn:oid:1.3.6.1.4.1.0.20.20261218.31.122> sh:message "ap:sourceTerm must be unique." ;
    sh:prefixes ap: ;
    sh:select """
        PREFIX ap: <https://w3id.org/ash-pplan#>
        SELECT $this ?value WHERE { $this ap:sourceTerm ?value . }
    """ .
`,
			wantLines: []uint{5},
		},
		{
			name: "clean sh:prefixes with sh:declare",
			path: "ontology/shapes.ttl",
			content: `@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ap: sh:declare [
    sh:prefix "ap" ;
    sh:namespace "https://w3id.org/ash-pplan#"^^xsd:anyURI ;
] .

<urn:oid:1.3.6.1.4.1.0.20.20261218.31.122> sh:message "ap:sourceTerm must be unique." ;
    sh:prefixes ap: ;
    sh:select """
        PREFIX ap: <https://w3id.org/ash-pplan#>
        SELECT $this ?value WHERE { $this ap:sourceTerm ?value . }
    """ .
`,
		},
		{
			name:      "dirty FILTER NOT EXISTS in gates dir",
			path:      "priv/ggen/ash-pplan-runtime-overlay/gates/01-core-vocabulary.rq",
			content:   dirtyGate,
			wantLines: []uint{5},
		},
		{
			name:    "clean FILTER NOT EXISTS in verify unbound dir",
			path:    "priv/ggen/ash-pplan-standing-pack/verify/180_outcome_requires_pending.unbound.rq",
			content: dirtyGate,
		},
		{
			name: "clean comment-only FILTER NOT EXISTS in gates",
			path: "gates/040_ceilings.rq",
			content: `# ENGINE NOTE: written WITHOUT inline VALUES and WITHOUT FILTER NOT EXISTS.
PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT ?c WHERE { ?c a sg:Ceiling . }
`,
		},
		{
			name: "dirty ggen.toml mislabel",
			path: "ggen.toml",
			content: `[law]
gates = [
  # queries only; witness-shaped gates belong under gates/*.rq scored
  # >=1-row-pass by GateVerify and MUST NOT appear here.
  #   - state-transition 030_reachable_states / 040_chain_policy_supported
  #     are WITNESS-shaped (witnessed: 030 returns 30 rows on the clean
  #     canonical ontology; any row = PASS by design, so 0-rows=pass here
  #     would refuse every sync) -- they stay GateVerify-scored;
]
`,
			wantLines: []uint{6},
		},
		{
			name: "clean ggen.toml policy comments",
			path: "ggen.toml",
			content: `[law]
gates = [
  # queries only; witness-shaped gates belong under gates/*.rq scored
  # >=1-row-pass by GateVerify and MUST NOT appear here.
  # R0 re-home: gates/ is witness-shaped GateVerify surface only.
  "priv/ggen/vendor/state-transition-pack/verify/010_no_skipping_executed.unbound.rq",
]
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != len(tc.wantLines) {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), len(tc.wantLines), got)
			}
			for i, wantLine := range tc.wantLines {
				m := got[i]
				if m.PatternID != svs_patternID || m.Category != svs_category || m.Path != tc.path || m.Line != wantLine {
					t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d", i, m, svs_patternID, svs_category, tc.path, wantLine)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, tc.wantSev)
				}
			}
		})
	}
}

// ============================================================================
// sparqlselectstarindecisionquery (sssq_ / TestSssq_*)
// ============================================================================

// TestDetect_SelectStar_ProducesMatch expands the task's dirty one-liner
// into a realistic multi-line decision query — the ecosystem's own
// falsifiers.rq shape, but written with a careless wildcard projection
// instead of naming the fields the downstream verifier actually reads.
func TestSssq_Detect_SelectStar_ProducesMatch(t *testing.T) {
	content := []byte(`# falsifiers.rq (careless variant)
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT * WHERE {
  ?s ?p ?o .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for a wildcard SELECT *", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "sparql-select-star-in-decision-query" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "sparql-select-star-in-decision-query")
		}
		if m.Category != "semantic-web-integrity" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "semantic-web-integrity")
		}
	}

	// The "SELECT * WHERE {" line is line 4 (1-based) in the fixture above.
	found := false
	for _, m := range matches {
		if m.Line == 4 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 4 (the SELECT * clause), got matches: %+v", matches)
	}
}

// TestDetect_ExplicitProjection_ProducesNoMatches proves the clean-shaped
// fixture — a real decision query that names exactly the variables a
// downstream consumer depends on — produces zero matches.
func TestSssq_Detect_ExplicitProjection_ProducesNoMatches(t *testing.T) {
	content := []byte(`# profile-closure.rq
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing WHERE {
  ?gate ex:standing ?standing .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/profile-closure.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for an explicit projection, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_SelectDistinctStarSplitAcrossLines_ProducesMatch covers two
// real boundaries at once: the DISTINCT solution modifier between SELECT
// and the star, and a formatter that has split SELECT and * onto separate
// lines — both must still be recognized as a wildcard projection.
func TestSssq_Detect_SelectDistinctStarSplitAcrossLines_ProducesMatch(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT
  DISTINCT
  *
WHERE {
  ?repo ex:catalogStatus ?status .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/github-catalog-scope.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for a multi-line SELECT DISTINCT *", len(matches))
	}
	if matches[0].PatternID != "sparql-select-star-in-decision-query" {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, "sparql-select-star-in-decision-query")
	}
}

// TestDetect_CountStarAggregate_ProducesNoMatches proves the pattern does
// not misfire on a legitimate aggregate function whose argument happens to
// be the "*" token — "SELECT (COUNT(*) AS ?n)" is not a wildcard
// projection, it selects exactly one named binding, ?n.
func TestSssq_Detect_CountStarAggregate_ProducesNoMatches(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT (COUNT(*) AS ?repoCount) WHERE {
  ?repo a ex:Repository .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/repository-matrix.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a COUNT(*) aggregate, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_SelectStarInsideComment_ProducesNoMatches proves a "SELECT *"
// that appears only inside a "#" line comment — e.g. documentation warning
// against the anti-pattern — is not itself flagged as the anti-pattern: the
// pattern must reason about the real query text, not raw substring search.
func TestSssq_Detect_SelectStarInsideComment_ProducesNoMatches(t *testing.T) {
	content := []byte(`# Anti-pattern example, don't do this: SELECT * WHERE { ?s ?p ?o }
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing WHERE {
  ?gate ex:standing ?standing .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/premature-admission.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a SELECT * appearing only in a comment, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_NonRqFile_IsIgnored proves the .rq file-type restriction is
// real: the exact same dirty SPARQL text embedded in a non-.rq file (e.g.
// a Markdown doc quoting the query) must never be scanned by this pattern.
func TestSssq_Detect_NonRqFile_IsIgnored(t *testing.T) {
	content := []byte("```sparql\nSELECT * WHERE { ?s ?p ?o }\n```\n")

	d := sssq_detector{}
	matches := d.Detect("docs/QUERIES.md", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a non-.rq file, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetector_IDAndCategory pins the two identity strings this pattern
// package must expose, independent of any Detect fixture.
func TestSssq_Detector_IDAndCategory(t *testing.T) {
	d := sssq_detector{}
	if got := d.ID(); got != "sparql-select-star-in-decision-query" {
		t.Errorf("ID() = %q, want %q", got, "sparql-select-star-in-decision-query")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

// TestDetector_IsRegistered proves init() actually registered this pattern
// against the shared llmcheat registry under its declared ID.
func TestSssq_Detector_IsRegistered(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "sparql-select-star-in-decision-query" {
			found = true
			break
		}
	}
	if !found {
		t.Error("pattern \"sparql-select-star-in-decision-query\" was not found in llmcheat.All() — init() registration missing or broken")
	}
}

// ============================================================================
// sparqlunusedselectvariable (susv_ / TestSusv_*)
// ============================================================================

// TestDetect_UnusedSelectVariable_ProducesMatch expands the task's one-line
// dirty example into a realistic multi-line query in this repo's own
// house style (a PREFIX block plus a standing-vocabulary lookup over
// ontology/standing.ttl): ?unused is projected but never bound anywhere
// inside the WHERE clause body.
func TestSusv_Detect_UnusedSelectVariable_ProducesMatch(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

# Falsifier query: gates and their current standing, plus a column that
# was supposed to carry the last-verified timestamp but never got wired
# into the WHERE clause below.
SELECT ?gate ?standing ?unused
WHERE {
  ?gate a ex:Gate .
  ?gate ex:standing ?standing .
}
`)

	d := susv_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for the unused ?unused SELECT variable", len(matches))
	}

	foundUnused := false
	for _, m := range matches {
		if m.PatternID != susv_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, susv_patternID)
		}
		if m.Category != susv_category {
			t.Errorf("Match.Category = %q, want %q", m.Category, susv_category)
		}
		if m.Path != "queries/falsifiers.rq" {
			t.Errorf("Match.Path = %q, want %q", m.Path, "queries/falsifiers.rq")
		}
		if strings.Contains(m.Message, "?unused") {
			foundUnused = true
			// ?unused is on line 6 (1-based) of the fixture above.
			if m.Line != 6 {
				t.Errorf("Match.Line = %d, want 6 (the SELECT line listing ?unused)", m.Line)
			}
		}
		// ?gate and ?standing are both bound in WHERE and must never be
		// flagged.
		if strings.Contains(m.Message, `"?gate"`) || strings.Contains(m.Message, `"?standing"`) {
			t.Errorf("Detect() incorrectly flagged a variable that IS bound in WHERE: %+v", m)
		}
	}
	if !foundUnused {
		t.Errorf("expected a match naming ?unused, got matches: %+v", matches)
	}
}

// TestDetect_AllSelectVariablesBound_ProducesNoMatches is the task's clean
// example, expanded the same way as the dirty fixture above but with the
// third column actually wired through WHERE.
func TestSusv_Detect_AllSelectVariablesBound_ProducesNoMatches(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing
WHERE {
  ?gate a ex:Gate .
  ?gate ex:standing ?standing .
}
`)

	d := susv_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches, want 0 for a query where every SELECT variable is bound in WHERE: %+v", len(matches), matches)
	}
}

// TestDetect_WildcardSelect_IsNotApplicable covers the explicit
// "non-wildcard SELECT" boundary named in this pattern's description:
// "SELECT *" and "SELECT DISTINCT *" have no explicit variable list to
// check and must never be flagged.
func TestSusv_Detect_WildcardSelect_IsNotApplicable(t *testing.T) {
	for _, content := range [][]byte{
		[]byte(`SELECT * WHERE { ?gate ex:standing ?standing }`),
		[]byte(`SELECT DISTINCT * WHERE { ?gate ex:standing ?standing }`),
	} {
		d := susv_detector{}
		matches := d.Detect("queries/everything.rq", content)
		if len(matches) != 0 {
			t.Errorf("Detect(%q) returned %d matches, want 0 for a wildcard SELECT: %+v", content, len(matches), matches)
		}
	}
}

// TestDetect_AsBoundAggregateVariable_IsExempt covers the "AS ?name"
// idiom: a variable computed inside the SELECT clause itself (e.g. via an
// aggregate) is legitimately never bound in WHERE and must not be flagged,
// while a genuinely unused plain projection variable alongside it still
// must be.
func TestSusv_Detect_AsBoundAggregateVariable_IsExempt(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate (COUNT(?item) AS ?itemCount) ?neverBound
WHERE {
  ?gate a ex:Gate .
  ?gate ex:hasItem ?item .
}
GROUP BY ?gate
`)

	d := susv_detector{}
	matches := d.Detect("queries/item-counts.rq", content)

	foundNeverBound := false
	for _, m := range matches {
		if strings.Contains(m.Message, `"?itemCount"`) {
			t.Errorf("Detect() incorrectly flagged AS-bound ?itemCount, which is computed in SELECT itself: %+v", m)
		}
		if strings.Contains(m.Message, `"?gate"`) {
			t.Errorf("Detect() incorrectly flagged ?gate, which IS bound in WHERE: %+v", m)
		}
		if strings.Contains(m.Message, `"?neverBound"`) {
			foundNeverBound = true
		}
	}
	if !foundNeverBound {
		t.Errorf("expected ?neverBound to be flagged (it is a plain projection variable never bound in WHERE), got matches: %+v", matches)
	}
}

// TestDetect_NonRqFile_IsIgnored covers the file-extension gate: identical
// dirty-shaped content in a non-.rq file must never be scanned.
func TestSusv_Detect_NonRqFile_IsIgnored(t *testing.T) {
	content := []byte(`SELECT ?gate ?unused WHERE { ?gate ex:standing ?standing }`)

	d := susv_detector{}
	matches := d.Detect("notes/some-query.ttl", content)

	if len(matches) != 0 {
		t.Errorf("Detect() on a non-.rq file returned %d matches, want 0: %+v", len(matches), matches)
	}
}

// TestDetect_CeilingsWitness_UnboundSubjectVar reproduces the real ash_pplan
// 040_ceilings.rq witness where ?s is projected in SELECT DISTINCT but never
// bound in WHERE, plus both clean fixes (removing ?s or binding ?s in WHERE).
func TestSusv_Detect_CeilingsWitness_UnboundSubjectVar(t *testing.T) {
	dirty := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	d := susv_detector{}
	matches := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(dirty 040_ceilings.rq) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("Match.Line = %d, want 2", matches[0].Line)
	}
	if !strings.Contains(matches[0].Message, `"?s"`) {
		t.Errorf("Match.Message = %q, want mention of ?s", matches[0].Message)
	}

	cleanRemoved := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	if got := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", cleanRemoved); len(got) != 0 {
		t.Errorf("Detect(clean removed) returned %d matches, want 0; got=%+v", len(got), got)
	}

	cleanBound := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?s a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	if got := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", cleanBound); len(got) != 0 {
		t.Errorf("Detect(clean bound) returned %d matches, want 0; got=%+v", len(got), got)
	}
}

// TestDetect_CommentsMasked_PreservesIRIsAndCatchesUnboundVar verifies that
// SELECT/WHERE/{}/?s appearing inside '#' comments neither confuse parsing nor
// falsely satisfy bindings, while '#' inside <IRI#frag> stays intact.
func TestSusv_Detect_CommentsMasked_PreservesIRIsAndCatchesUnboundVar(t *testing.T) {
	dirty := []byte(`# Previous query used SELECT ?old WHERE { ?s a <http://example.org/onto#Ceiling> }
PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name WHERE {
  # ?s was previously bound here
  ?c a <https://w3id.org/ash-pplan/standing#Ceiling> ; sg:ceilingName ?name .
  FILTER (?name != "#not-a-comment")
}
`)
	d := susv_detector{}
	matches := d.Detect("gates/040_ceilings.rq", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(commented dirty) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
	if !strings.Contains(matches[0].Message, `"?s"`) {
		t.Errorf("Match.Message = %q, want mention of ?s", matches[0].Message)
	}
}

// TestDetect_IdentityAndRegistration exercises the llmcheat.Pattern
// interface surface directly (ID/Category) and confirms the package's
// init() registered exactly this detector under the expected ID without
// relying on the shared, mutable llmcheat.All() registry across other
// packages' tests.
func TestSusv_Detect_IdentityAndRegistration(t *testing.T) {
	d := susv_detector{}
	if got := d.ID(); got != "sparql-unused-select-variable" {
		t.Errorf("ID() = %q, want %q", got, "sparql-unused-select-variable")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}

	var _ llmcheat.Pattern = d // compile-time interface conformance check
}

// ============================================================================
// ttlclaimtriplewithoutreceipt (tctr_ / TestTctr_*)
// ============================================================================

// Chicago-style throughout: every test constructs the real detector{} type
// directly and calls the real Detect on real, realistic multi-line byte
// content, then asserts on the real returned []llmcheat.Match slice. There
// is no collaborator here to fake — Detect is a pure function of its two
// arguments — so there is nothing legitimate to mock.

func tctr_assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != tctr_patternID {
		t.Errorf("PatternID = %q, want %q", m.PatternID, tctr_patternID)
	}
	if m.Category != tctr_category {
		t.Errorf("Category = %q, want %q", m.Category, tctr_category)
	}
	if m.Line != wantLine {
		t.Errorf("Line = %d, want %d", m.Line, wantLine)
	}
	if m.Message == "" {
		t.Error("Message is empty, want a real explanation")
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
		// ok
	default:
		t.Errorf("Severity = %q, want one of low/medium/high", m.Severity)
	}
}

// TestDetect_DirtyGateStanding_ProducesMatch expands the one-line dirty
// example from the pattern spec into a realistic gate-status graph fragment
// with no evidence/receipt predicate anywhere in the file.
func TestTctr_Detect_DirtyGateStanding_ProducesMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n" +
			"\n" +
			"ex:gate9 a ex:Gate ;\n" +
			"    rdfs:label \"Release readiness gate\" .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for a bare ALIVE standing claim with zero evidence in the file", len(matches))
	}
	// Line 7 is `ex:gate9 ex:standing "ALIVE" .`
	tctr_assertMatch(t, matches[0], 7)
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q for an exact ALIVE claim", matches[0].Severity, llmcheat.SeverityHigh)
	}
}

// TestDetect_CleanGateStandingWithEvidence_ProducesNoMatch expands the
// one-line clean example: the same strong claim triple, but the file also
// carries an ex:evidence predicate pointing at a receipt path, which gates
// out every match in the file.
func TestTctr_Detect_CleanGateStandingWithEvidence_ProducesNoMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" ;\n" +
			"  ex:evidence <receipts/gate9-20260101.json> .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: the file carries an ex:evidence/receipt reference: %+v", len(matches), matches)
	}
}

// TestDetect_ReceiptMentionedElsewhereInFile_GatesTheWholeFile proves the
// evidence gate is file-wide, not line-local: a "receipt" mention on a
// completely unrelated line still suppresses a standing claim match
// elsewhere in the same file.
func TestTctr_Detect_ReceiptMentionedElsewhereInFile_GatesTheWholeFile(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"# See the receipts/ directory for the full audit trail.\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: \"receipts\" appears elsewhere in the file: %+v", len(matches), matches)
	}
}

// TestDetect_NonTTLFile_IsOutOfScope proves the pattern only ever runs on
// .ttl files: identical dirty triple content in a .md file must not match.
func TestTctr_Detect_NonTTLFile_IsOutOfScope(t *testing.T) {
	content := []byte("ex:gate9 ex:standing \"ALIVE\" .\n")

	d := tctr_detector{}
	matches := d.Detect("notes/standing.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: path is not a .ttl file: %+v", len(matches), matches)
	}
}

// TestDetect_UnrelatedPredicateWithClaimShapedValue_IsOutOfScope proves the
// value alone is not enough: a predicate that does not itself look like a
// standing/status assertion (no "standing"/"status"/":alive"/":verified"/
// ":done" substring) must not be flagged even though its object literal is
// spelled exactly like a strong claim value.
func TestTctr_Detect_UnrelatedPredicateWithClaimShapedValue_IsOutOfScope(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:codename \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: predicate ex:codename does not look like a standing assertion: %+v", len(matches), matches)
	}
}

// TestDetect_StandingPredicateWithNonStrongValue_IsOutOfScope proves the
// predicate alone is not enough either: a standing-shaped predicate whose
// object is not one of the five strong-claim values must not be flagged.
func TestTctr_Detect_StandingPredicateWithNonStrongValue_IsOutOfScope(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:status \"in-progress\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: object \"in-progress\" is not a strong-claim value: %+v", len(matches), matches)
	}
}

// TestDetect_BareBooleanVerified_ProducesMatch proves the pattern also
// catches Turtle's bare (unquoted) xsd:boolean literal shorthand, not just
// quoted string literals.
func TestTctr_Detect_BareBooleanVerified_ProducesMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:verified true .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for a bare `ex:verified true` claim with zero evidence in the file", len(matches))
	}
	tctr_assertMatch(t, matches[0], 3)
	if matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("Severity = %q, want %q for a non-ALIVE strong claim", matches[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_MultipleDirtyTriples_ProducesOneMatchPerTriple proves multiple
// independent standing claims in one evidence-free file each produce their
// own match at their own line.
func TestTctr_Detect_MultipleDirtyTriples_ProducesOneMatchPerTriple(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n" +
			"ex:gate10 ex:standing \"done\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 2 {
		t.Fatalf("Detect() returned %d matches, want 2: %+v", len(matches), matches)
	}
	tctr_assertMatch(t, matches[0], 3)
	tctr_assertMatch(t, matches[1], 4)
}

func TestTctr_Detect_BuildSealedHardcodedAliveOutcome(t *testing.T) {
	dirty := []byte(`defmodule AshPPlan.Standing.Chain do
  @doc """
  O(n) batch build of a receipt ledger: one pending + one outcome per pair.
  """
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)

      seal_entry = entry(parent, id, @outcome, standing, subject, "seal", true, "")
      {:ok, Enum.reverse([seal_entry | rev])}
    else
      {:error, :bad_phase_or_standing}
    end
  end
end
`)
	d := tctr_detector{}
	matches := d.Detect("lib/ash_pplan/standing/chain.ex", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(dirty chain.ex) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	tctr_assertMatch(t, matches[0], 10)
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q", matches[0].Severity, llmcheat.SeverityHigh)
	}

	clean := []byte(`defmodule AshPPlan.Standing.Chain do
  @doc """
  O(n) batch build of a receipt ledger: one pending + one outcome per pair.
  """
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task, pair_standing}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, pair_standing, subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)

      seal_entry = entry(parent, id, @outcome, standing, subject, "seal", true, "")
      {:ok, Enum.reverse([seal_entry | rev])}
    else
      {:error, :bad_phase_or_standing}
    end
  end
end
`)
	if got := d.Detect("lib/ash_pplan/standing/chain.ex", clean); len(got) != 0 {
		t.Fatalf("Detect(clean chain.ex) returned %d matches, want 0; got=%+v", len(got), got)
	}

	// Test files calling build_sealed with "ALIVE" must not be flagged.
	testExs := []byte(`{:ok, batched} = Chain.build_sealed(pairs, "seal", "ALIVE", subject)`)
	if got := d.Detect("test/standing_test.exs", testExs); len(got) != 0 {
		t.Fatalf("Detect(standing_test.exs) returned %d matches, want 0; got=%+v", len(got), got)
	}
}

func TestTctr_Detect_ElixirAST_DecoysVsRealMutants(t *testing.T) {
	tests := []struct {
		name         string
		path         string
		src          string
		wantCount    int
		wantLine     uint
		wantSeverity llmcheat.Severity
	}{
		// --- Decoys (must produce 0 matches) ---
		{
			name: "decoy_comment_only",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  # entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  # make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
  def ok(pair_standing, p, eid, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, pair_standing, subject, task, false, p.hash)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_moduledoc_and_doc_heredocs",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  @moduledoc """
  Never write:
      entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  """

  @doc """
  Example anti-pattern to avoid:
      make(p.hash, "o:" <> eid, "outcome", "COMPLETE", subject)
  """
  def record(p, eid, observed, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, observed, subject, task, false, p.hash)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_string_literal",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def hint do
    ~s(hint)
    "entry(p.hash, \"o:\" <> eid, @outcome, \"ALIVE\", subject, task, false, p.hash)"
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_sigils",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def examples do
    a = ~s(entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash))
    b = ~S"""
    make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
    """
    c = ~r/entry\([^)]*@outcome,\s*"DONE"/
    {a, b, c}
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_sigil_and_interpolated_args",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def record(p, eid, standing, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, "#{standing}", subject, task, false, p.hash)
    make(p.hash, "o:" <> eid, :outcome, ~s(ALIVE), subject)
    entry(p.hash, "o:" <> eid, "outcome", "ALIVE" <> suffix(), subject)
    entry(p.hash, "o:" <> eid, @outcome, "PENDING", subject)
    entry(p.hash, "o:" <> eid, @pending, "ALIVE", subject)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_exs_comment_and_doc",
			path: "scripts/verify.exs",
			src: `# entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
msg = ~s(make(p.hash, "o:" <> eid, :outcome, "COMPLETE", subject))
IO.puts(msg)
`,
			wantCount: 0,
		},
		// --- Real mutants (must fire with exact line & severity) ---
		{
			name: "mutant_make_atom_outcome_verified",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  @doc """
  Safe doc mention: entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject)
  """
  def emit(p, eid, subject) do
    make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     6,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_remote_call_string_outcome_done",
			path: "lib/chain.ex",
			src: `defmodule Runner do
  def run(p, eid, subject) do
    Standing.Chain.entry(p.hash, "o:" <> eid, "outcome", "DONE", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_complete_lowercase_alive",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject) do
    entry(p.hash, "o:" <> eid, @outcome, "alive", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_multiline_with_inline_comment",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task) do
    entry(
      p.hash,
      "o:" <> eid,
      @outcome, # hardcoded outcome follows
      "COMPLETE",
      subject,
      task
    )
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_hash_inside_string_before_outcome",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task) do
    entry(p.hash, "o#" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_inline_def_do",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task), do: entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
end
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_nested_in_case_branch",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, status, subject, task) do
    case status do
      :ok ->
        entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
      :err ->
        {:error, :failed}
    end
  end
end
`,
			wantCount:    1,
			wantLine:     5,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_exs_top_level_call",
			path: "scripts/seed.exs",
			src: `# Real hardcoded standing generator in an .exs script
entry(parent, "o:1", @outcome, "ALIVE", subject, task, false, parent)
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
	}

	d := tctr_detector{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			matches := d.Detect(tc.path, []byte(tc.src))
			if len(matches) != tc.wantCount {
				t.Fatalf("Detect(%s) returned %d matches, want %d; got=%+v", tc.path, len(matches), tc.wantCount, matches)
			}
			if tc.wantCount > 0 {
				tctr_assertMatch(t, matches[0], tc.wantLine)
				if matches[0].Severity != tc.wantSeverity {
					t.Errorf("Severity = %q, want %q", matches[0].Severity, tc.wantSeverity)
				}
			}
		})
	}
}

func TestTctr_ID_And_Category(t *testing.T) {
	d := tctr_detector{}
	if got := d.ID(); got != "ttl-claim-triple-without-receipt" {
		t.Errorf("ID() = %q, want %q", got, "ttl-claim-triple-without-receipt")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestTctr_Detect_EmptyContent_ProducesNoMatch(t *testing.T) {
	d := tctr_detector{}
	if matches := d.Detect("empty.ttl", nil); len(matches) != 0 {
		t.Fatalf("Detect(nil) returned %d matches, want 0", len(matches))
	}
	if matches := d.Detect("empty.ttl", []byte{}); len(matches) != 0 {
		t.Fatalf("Detect([]byte{}) returned %d matches, want 0", len(matches))
	}
}

// ============================================================================
// ttlprefixdeclaredunused (tpdu_ / TestTpdu_*)
// ============================================================================

func TestTpdu_IDAndCategory(t *testing.T) {
	d := &tpdu_detector{}
	if got, want := d.ID(), "ttl-prefix-declared-unused"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "semantic-web-integrity"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// TestDirty_UnusedPrefixesInCopyPastedHeader expands the spec's one-line
// dirty example into a realistic ontology header of the kind that gets
// copy-pasted wholesale between .ttl files (rdf/rdfs/owl/xsd/dc/skos), where
// only some of the declared prefixes are actually referenced by the real
// triples below. rdfs, owl, xsd and ex are all genuinely used (including
// rdfs:label, which must NOT be mistaken for a use of the shorter "rdf"
// prefix — proving the match is anchored, not a substring probe); rdf, dc
// and skos are declared and never touched again.
func TestTpdu_Dirty_UnusedPrefixesInCopyPastedHeader(t *testing.T) {
	src := `@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix dc: <http://purl.org/dc/elements/1.1/> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix ex: <http://example.org/ontology#> .

ex:Widget a owl:Class ;
    rdfs:label "Widget"^^xsd:string ;
    rdfs:comment "A manufactured widget." .

ex:hasColor a owl:DatatypeProperty ;
    rdfs:domain ex:Widget ;
    rdfs:range xsd:string .
`
	d := &tpdu_detector{}
	matches := d.Detect("ontology/widget.ttl", []byte(src))

	wantLines := map[uint]bool{1: true, 5: true, 6: true}
	if len(matches) != len(wantLines) {
		gotLines := make([]uint, len(matches))
		for i, m := range matches {
			gotLines[i] = m.Line
		}
		t.Fatalf("Detect() returned %d matches, want %d\ngot lines: %v\nwant lines: %v",
			len(matches), len(wantLines), gotLines, wantLines)
	}
	for _, m := range matches {
		if m.PatternID != "ttl-prefix-declared-unused" {
			t.Errorf("match at line %d: PatternID = %q, want %q", m.Line, m.PatternID, "ttl-prefix-declared-unused")
		}
		if m.Category != "semantic-web-integrity" {
			t.Errorf("match at line %d: Category = %q, want %q", m.Line, m.Category, "semantic-web-integrity")
		}
		if m.Path != "ontology/widget.ttl" {
			t.Errorf("match at line %d: Path = %q, want %q", m.Line, m.Path, "ontology/widget.ttl")
		}
		if m.Severity != llmcheat.SeverityLow {
			t.Errorf("match at line %d: Severity = %q, want %q", m.Line, m.Severity, llmcheat.SeverityLow)
		}
		if !wantLines[m.Line] {
			t.Errorf("unexpected match at line %d: %+v", m.Line, m)
		}
		if m.Message == "" {
			t.Errorf("match at line %d has empty Message", m.Line)
		}
	}
}

// TestClean_EveryDeclaredPrefixIsUsed is the same header shape but trimmed
// to exactly the prefixes the triples below actually reference — the
// expanded, realistic form of the spec's one-line clean example. It must
// produce zero matches.
func TestTpdu_Clean_EveryDeclaredPrefixIsUsed(t *testing.T) {
	src := `@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <http://example.org/ontology#> .

ex:Widget a owl:Class ;
    rdf:type rdfs:Class ;
    rdfs:label "Widget"^^xsd:string ;
    rdfs:comment "A manufactured widget." .
`
	d := &tpdu_detector{}
	matches := d.Detect("ontology/widget.ttl", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestDirty_SubstringPrefixIsNotFalselyUsed proves a declared short prefix
// "ex" is not considered used merely because the unrelated, longer word
// "example" appears in the file's prose (inside a string literal comment,
// no less) — the "example" substring must not satisfy "ex:"'s usage check.
func TestTpdu_Dirty_SubstringPrefixIsNotFalselyUsed(t *testing.T) {
	src := `@prefix ex: <http://example.org/> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

rdfs:label "See the example documentation for more info." .
`
	d := &tpdu_detector{}
	matches := d.Detect("notes.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the \"ex\" declaration)", matches[0].Line)
	}
}

// TestDirty_MentionInsideCommentDoesNotCountAsUse proves a prefix name that
// appears only inside a "#" comment (never as a real triple) is still
// flagged as unused — comment text must not count as a use.
func TestTpdu_Dirty_MentionInsideCommentDoesNotCountAsUse(t *testing.T) {
	src := `@prefix ex: <http://example.org/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

# NOTE: legacy triples referenced ex:OldClass here before the rewrite.
rdf:Property a rdfs:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("legacy.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the \"ex\" declaration)", matches[0].Line)
	}
}

// TestClean_NonTtlExtensionIgnored ensures the .ttl extension gate applies
// even when the content is byte-for-byte the dirty fixture.
func TestTpdu_Clean_NonTtlExtensionIgnored(t *testing.T) {
	src := "@prefix unused: <http://example.org/unused#> .\nex:x a ex:Y .\n"

	d := &tpdu_detector{}
	matches := d.Detect("notes.md", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a non-.ttl path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_DefaultPrefixUnused covers the boundary case of the default
// (unnamed) prefix, "@prefix : <iri> .": its short name is the empty
// string, and this must still be tracked and flagged like any named prefix
// when no bare ":localname" reference ever follows it.
func TestTpdu_Dirty_DefaultPrefixUnused(t *testing.T) {
	src := `@prefix : <http://example.org/base#> .
@prefix ex: <http://example.org/> .

ex:Thing a ex:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("base.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the default \":\" declaration)", matches[0].Line)
	}
	if matches[0].Message == "" {
		t.Errorf("match has empty Message")
	}
}

// TestClean_DefaultPrefixUsedViaBareLocalName is the companion clean case:
// the default prefix is referenced via a bare ":Thing" local name, so it
// must not be flagged.
func TestTpdu_Clean_DefaultPrefixUsedViaBareLocalName(t *testing.T) {
	src := `@prefix : <http://example.org/base#> .
@prefix ex: <http://example.org/> .

:Thing a ex:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("base.ttl", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

func TestTpdu_Dirty_SPARQLUnusedPrefixes_AshPPlanWitnesses(t *testing.T) {
	d := &tpdu_detector{}

	ladderSrc := `# This is the same law the sg: receipt gates enforce.
PREFIX sg:  <https://w3id.org/ash-pplan/standing#>
PREFIX stl: <http://seanchatmangpt.github.io/packs/standing-ladder#>
SELECT ?subject ?missing_property WHERE {
  ?claim a stl:StandingClaim ; stl:hasStanding ?curState .
  FILTER (?curState < ?nextState) # sg:still-a-comment
}
`
	matches := d.Detect("priv/ggen/ash-pplan-standing-pack/verify/080_ladder_no_skipped_states.unbound.rq", []byte(ladderSrc))
	if len(matches) != 1 {
		t.Fatalf("080_ladder returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("Line = %d, want 2 (PREFIX sg:)", matches[0].Line)
	}

	planStepsSrc := `PREFIX ap: <https://w3id.org/ash-pplan#>
PREFIX p-plan: <http://purl.org/net/p-plan#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
# The R2 p-plan projection added 15 ap:task_* individuals.
SELECT DISTINCT ?plan ?planLabel ?step WHERE {
  ?step p-plan:isStepOfPlan ?plan .
  OPTIONAL { ?plan rdfs:label ?planLabel }
}
`
	matches = d.Detect("priv/ggen/ash-pplan-pack/gates/020_plan_steps.rq", []byte(planStepsSrc))
	if len(matches) != 1 {
		t.Fatalf("020_plan_steps returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (PREFIX ap:)", matches[0].Line)
	}

	// Hyphenated p-plan: must NOT falsely satisfy an unused plan: prefix.
	hyphenSrc := `PREFIX plan: <http://example.org/plan#>
PREFIX p-plan: <http://purl.org/net/p-plan#>
SELECT ?step WHERE { ?step p-plan:isStepOfPlan ?p . }
`
	matches = d.Detect("gates/hyphen.rq", []byte(hyphenSrc))
	if len(matches) != 1 || matches[0].Line != 1 {
		t.Fatalf("hyphenated prefix check returned %+v, want 1 match at line 1", matches)
	}
}

func TestTpdu_Clean_SPARQLAllPrefixesUsed_AndDefaultPrefix(t *testing.T) {
	d := &tpdu_detector{}

	clean := `PREFIX p-plan: <http://purl.org/net/p-plan#>
prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX : <https://w3id.org/ash-pplan#>
SELECT DISTINCT ?plan ?label WHERE {
  ?step p-plan:isStepOfPlan ?plan ; a :Task .
  ?plan rdfs:label ?label .
}
`
	if got := d.Detect("gates/clean.rq", []byte(clean)); len(got) != 0 {
		t.Fatalf("clean .rq returned %d matches, want 0; got=%+v", len(got), got)
	}

	// Unnamed default prefix in .rq must not panic when unused either.
	unusedDefault := `PREFIX : <https://w3id.org/ash-pplan#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?x WHERE { ?x rdfs:label ?l . }
`
	matches := d.Detect("gates/default_unused.rq", []byte(unusedDefault))
	if len(matches) != 1 || matches[0].Line != 1 {
		t.Fatalf("unused default PREFIX in .rq returned %+v, want 1 match at line 1", matches)
	}
}

// TestDirty_RegisteredInGlobalRegistry is a real, non-mocked integration
// check: verify this package's init() actually registered a Pattern into
// the shared llmcheat registry (not just that the local *detector value
// behaves correctly in isolation).
func TestTpdu_Dirty_RegisteredInGlobalRegistry(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "ttl-prefix-declared-unused" {
			found = true
			if p.Category() != "semantic-web-integrity" {
				t.Errorf("registered pattern Category() = %q, want %q", p.Category(), "semantic-web-integrity")
			}
		}
	}
	if !found {
		t.Fatal("ttl-prefix-declared-unused was not found in llmcheat.All() after package init()")
	}
}

// ############################################################################
// Merged from group_receipts_governance_test.go
// ############################################################################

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
