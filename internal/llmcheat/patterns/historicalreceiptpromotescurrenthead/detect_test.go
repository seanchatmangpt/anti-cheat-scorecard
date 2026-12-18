// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package historicalreceiptpromotescurrenthead

import "testing"

func TestDetect(t *testing.T) {
	t.Parallel()
	d := &detector{}
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"dirty: stale promotion", "STANDING.md", "The previous receipt proves the current head is ALIVE.", 1},
		{"clean: fresh required", "STANDING.md", "The previous receipt is historical evidence; a fresh receipt is required for the current head.", 0},
		{"clean: history only", "STANDING.md", "Keep the historical receipt for audit.", 0},
		{"dirty: unflagged retracted bench keys", "receipts/affidavit_v26_12_18_5phase_seal.toml", "[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n", 1},
		{"clean: flagged superseded seal", "receipts/affidavit_v26_12_18_5phase_seal.toml", "status = \"SUPERSEDED_HISTORICAL\"\nsuperseded_by = \"receipts/phase0.toml\"\nbench_retracted = true\n[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n", 0},
		{"dirty: unmarked stale seal version mismatch", "receipts/affidavit_v26_12_18_old_seal.toml", "version = \"26.12.8\"\n", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
		})
	}
}
