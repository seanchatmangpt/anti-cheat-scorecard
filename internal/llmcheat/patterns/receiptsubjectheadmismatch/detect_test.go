// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package receiptsubjectheadmismatch

import "testing"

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
