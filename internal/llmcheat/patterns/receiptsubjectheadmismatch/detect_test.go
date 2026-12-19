// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package receiptsubjectheadmismatch

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	d := &detector{}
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

func TestDetectElixirASTDecoysAndMutants(t *testing.T) {
	t.Parallel()
	d := &detector{}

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
				if got[0].PatternID != patternID {
					t.Errorf("PatternID = %q, want %q", got[0].PatternID, patternID)
				}
				if got[0].Category != category {
					t.Errorf("Category = %q, want %q", got[0].Category, category)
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
