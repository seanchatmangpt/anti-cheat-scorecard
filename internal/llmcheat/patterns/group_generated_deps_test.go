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
