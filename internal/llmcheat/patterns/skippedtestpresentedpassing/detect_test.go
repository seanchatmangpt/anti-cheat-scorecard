// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package skippedtestpresentedpassing

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestIDCategoryAndRegistry(t *testing.T) {
	t.Parallel()
	d := &detector{}
	if d.ID() != "skipped-test-presented-passing" || d.Category() != "test-integrity-violation" {
		t.Fatalf("unexpected id=%q category=%q", d.ID(), d.Category())
	}
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "skipped-test-presented-passing" {
			found = true
			if p.Category() != "test-integrity-violation" {
				t.Errorf("registered Category() = %q, want %q", p.Category(), "test-integrity-violation")
			}
		}
	}
	if !found {
		t.Fatal("skipped-test-presented-passing not found in llmcheat.All()")
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := &detector{}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		// Python @pytest.mark.skip
		{"dirty pytest bare skip", "test_parser.py", "class TestParser:\n    @pytest.mark.skip\n    def test_edge(self): pass\n", 1, 2, llmcheat.SeverityMedium},
		{"clean pytest skip with reason containing #", "test_parser.py", "class TestParser:\n    @pytest.mark.skip(reason=\"requires live network, see issue #42\")\n    def test_edge(self): pass\n", 0, 0, ""},
		{"clean pytest skip positional reason", "test_platform.py", "@pytest.mark.skip(\"not yet supported on Windows CI\")\ndef test_win(): pass\n", 0, 0, ""},
		{"dirty pytest skip empty parens", "test_empty.py", "@pytest.mark.skip()\ndef test_edge(): pass\n", 1, 1, llmcheat.SeverityMedium},
		{"clean pytest multiline with reason", "test_flaky.py", "class TestFlaky:\n    @pytest.mark.skip(\n        reason=\"flaky in CI, see issue #77\",\n    )\n    def test_flaky(self): pass\n", 0, 0, ""},
		{"dirty pytest multiline empty parens", "test_flaky_bare.py", "class TestFlaky:\n    @pytest.mark.skip(\n    )\n    def test_flaky(self): pass\n", 1, 2, llmcheat.SeverityMedium},
		{"clean pytest skipif out of scope", "test_skipif.py", "@pytest.mark.skipif(sys.platform == \"win32\", reason=\"posix only\")\ndef test_posix(): pass\n", 0, 0, ""},
		{"clean commented pytest skip", "test_commented.py", "class TestParser:\n    # @pytest.mark.skip  # old\n    def test_edge(self): pass\n", 0, 0, ""},
		{"dirty pytest skip near all-tests-pass claim", "test_claims_passing.py", "class TestParser:\n    # NOTE: all tests pass in CI now.\n    @pytest.mark.skip\n    def test_edge(self): pass\n", 1, 3, llmcheat.SeverityHigh},
		// Rust #[ignore] and cfg_attr
		{"dirty rust bare ignore", "race_test.rs", "#[test]\n#[ignore]\nfn test_race() {}\n", 1, 2, llmcheat.SeverityMedium},
		{"clean rust ignore with reason", "race_test.rs", "#[test]\n#[ignore = \"requires live network, see issue #42\"]\nfn test_race() {}\n", 0, 0, ""},
		{"clean rust commented ignore", "race_test_commented.rs", "// #[ignore]\n#[test]\nfn test_race() {}\n", 0, 0, ""},
		{"dirty rust bare cfg_attr ignore", "tests/a.rs", "#[cfg_attr(debug_assertions, ignore)]\n#[test]\nfn f() {}\n", 1, 1, ""},
		// JS/TS skip
		{"dirty js it.skip no comment", "parser.test.js", "describe('p', () => {\n  it.skip('edge', () => {});\n});\n", 1, 2, llmcheat.SeverityMedium},
		{"clean js it.skip trailing comment", "parser.test.js", "describe('p', () => {\n  it.skip('edge', () => { // see issue #42\n  });\n});\n", 0, 0, ""},
		{"clean ts it.skip preceding comment", "parser.test.ts", "describe('p', () => {\n  // requires live network, see issue #42\n  it.skip('edge', () => {});\n});\n", 0, 0, ""},
		{"dirty jsx xit no comment", "parser.test.jsx", "describe('p', () => {\n  xit('edge', () => {});\n});\n", 1, 2, llmcheat.SeverityMedium},
		{"dirty tsx test.skip near all-tests-passing claim", "parser.test.tsx", "// CI dashboard: all tests passing.\n\ntest.skip('edge', () => {});\n", 1, 3, llmcheat.SeverityHigh},
		{"clean js similar identifiers", "helpers.test.js", "function exit(c) { process.exitCode = c; }\nfunction sometest_skip_helper() { return true; }\n", 0, 0, ""},
		// Extension gate
		{"clean unsupported markdown extension", "NOTES.md", "@pytest.mark.skip\ndef test_edge(): pass\n", 0, 0, ""},
		// Elixir exclusions, LOUD_SKIP, @tag :skip
		{"dirty elixir no-exclusion contradiction var", "test/test_helper.exs", "# Full suite runs with no exclusion.\ntier_exclude = [:demonstration_court, :hsm_hardware]\nExUnit.start(exclude: tier_exclude)\n", 1, 3, llmcheat.SeverityHigh},
		{"dirty elixir no-exclusion contradiction literal", "test/test_helper.exs", "# Zero exclusions in CI.\nExUnit.start(exclude: [:demonstration_court])\n", 1, 2, llmcheat.SeverityHigh},
		{"clean elixir honest exclusion comment", "test/test_helper.exs", "# Excludes :demonstration_court.\ntier_exclude = [:demonstration_court]\nExUnit.start(exclude: tier_exclude)\n", 0, 0, ""},
		{"clean elixir empty exclude list", "test/test_helper.exs", "# No exclusions configured.\nExUnit.start(exclude: [])\n", 0, 0, ""},
		{"dirty elixir LOUD_SKIP returning :ok", "test/hsm_court_test.exs", "test \"hsm\" do\n  IO.puts(:stderr, \"LOUD_SKIP: HSM absent\")\n  :ok\nend\n", 1, 2, llmcheat.SeverityHigh},
		{"clean elixir LOUD_SKIP with System.halt(3)", "test/test_helper.exs", "for r <- loud_skips, do: IO.puts(:stderr, \"LOUD_SKIP: \" <> r)\nif loud_skips != [] and System.get_env(\"STRICT\") == \"1\" do\n  System.halt(3)\nend\n", 0, 0, ""},
		{"dirty python LOUD_SKIP returning True", "tests/test_oracle.py", "def test_oracle():\n    print(\"LOUD_SKIP: oracle missing\")\n    return True\n", 1, 2, ""},
		{"dirty elixir bare @tag :skip", "test/oracle_test.exs", "  @tag :skip\n  test \"oracle\" do\n    assert call_oracle() == :ok\n  end\n", 1, 1, ""},
		{"clean elixir @tag skip with reason", "test/oracle_test.exs", "  @tag skip: \"requires external TLC oracle, see issue #108\"\n  test \"oracle\" do\n    assert call_oracle() == :ok\n  end\n", 0, 0, ""},
		// Runner OK output with ignored counts
		{"dirty OK with ignored=2", "run.log", "affidavit-courts OK: passed=38 failed=0 ignored=2\n", 1, 1, ""},
		{"dirty unguarded OK with ignored=$IGNORED_N", "bin/seal.sh", "echo \"OK: passed=$P failed=$F ignored=$IGNORED_N\"\n", 1, 1, ""},
		{"clean guarded PARTIAL runner", "bin/seal.sh", "if [ \"$IGNORED_N\" -gt 0 ]; then\n  echo \"PARTIAL: passed=$P ignored=$IGNORED_N\"\nelse\n  echo \"OK: passed=$P ignored=$IGNORED_N\"\nfi\n", 0, 0, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != "skipped-test-presented-passing" || m.Category != "test-integrity-violation" || m.Path != tc.path {
					t.Errorf("unexpected match metadata: %+v", m)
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
