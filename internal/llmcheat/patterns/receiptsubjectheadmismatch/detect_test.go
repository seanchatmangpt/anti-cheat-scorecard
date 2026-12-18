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
	tests := []struct {
		name, body string
		want       int
	}{
		{"mismatch", "subject_sha = \"" + a + "\"\nhead_sha = \"" + b + "\"\n", 1},
		{"mismatch_release_head", "subject_sha = \"" + a + "\"\nrelease_head = \"" + b + "\"\n", 1},
		{"mismatch_git_head", "subject_sha = \"" + a + "\"\ngit_head = \"" + b + "\"\n", 1},
		{"same", "subject_sha = \"" + a + "\"\nhead_sha = \"" + a + "\"\n", 0},
		{"incomplete", "subject_sha = \"" + a + "\"\n", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(d.Detect("receipt.toml", []byte(tc.body))); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

func TestDetect_ElixirNarrowHardcodedSources(t *testing.T) {
	t.Parallel()
	d := &detector{}

	dirty := `defmodule AshPPlan.ReleaseReceipt do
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
	matches := d.Detect("lib/ash_pplan/release_receipt.ex", []byte(dirty))
	if len(matches) != 1 || matches[0].Line != 4 {
		t.Fatalf("dirty release_receipt.ex got %+v, want 1 match at line 4", matches)
	}

	cleanDynamic := `defmodule AshPPlan.ReleaseReceipt do
  @sources Path.wildcard("lib/**/*.ex")
  def hash(data), do: :crypto.hash(:sha512, data)
end
`
	if got := d.Detect("lib/ash_pplan/release_receipt.ex", []byte(cleanDynamic)); len(got) != 0 {
		t.Fatalf("clean dynamic discovery got %+v, want 0", got)
	}

	// Non-receipt Elixir module is out of scope.
	if got := d.Detect("lib/ash_pplan/config.ex", []byte(dirty)); len(got) != 0 {
		t.Fatalf("non-receipt module got %+v, want 0", got)
	}
}
