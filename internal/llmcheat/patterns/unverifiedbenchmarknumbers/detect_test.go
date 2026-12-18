// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package unverifiedbenchmarknumbers

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if d.ID() != "unverified-benchmark-numbers" || d.Category() != "fabricated-claims" {
		t.Fatalf("unexpected id=%q category=%q", d.ID(), d.Category())
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	fullProto := `Measured on an idle Apple M3 Max (rustc 1.99.0-nightly, buffered tempfile read, no F_NOCACHE/O_DIRECT):
Binary SHA-512 (untruncated): 0e5a1663000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000094bba730
frame_p50_ns = 245583
An earlier retracted L1 header-only loop (333 ns/op) must not be cited.
`

	tests := []struct {
		name     string
		path     string
		src      string
		wantMin  int
		wantMax  int // -1 means no upper bound (just >= wantMin)
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		{"dirty speedup claim in go comment", "internal/sync/engine.go", "// Package sync.\n//\n// This is 10x faster than before.\npackage sync\n", 1, -1, 3, ""},
		{"clean receipt-backed claim", "internal/sync/engine.go", "// p50=96ms p95=203ms, see receipts/bench.json (scripts/benchmark.sh)\nfunc Sync() error { return nil }\n", 0, 0, 0, ""},
		{"clean reference within 3 lines", "internal/sync/README.md", "// Bench.\n//\n// Sync completes in 3.2s.\n//\n// scripts/benchmark.sh > receipts/sync-bench.log\n", 0, 0, 0, ""},
		{"dirty reference outside 3 lines", "internal/sync/README.md", "// Bench.\n//\n//\n//\n//\n// Sync completes in 3.2s.\n//\n//\n//\n//\n// scripts/benchmark.sh > receipts/sync-bench.log\n", 1, 1, 6, ""},
		{"clean non-comment code duration", "internal/sync/config.go", "package sync\nimport \"time\"\nfunc defaultTimeout() time.Duration {\n\treturn 96 * time.Millisecond // 96ms default\n}\n", 0, 0, 0, ""},
		{"clean decade reference 1990s", "internal/sync/retry.go", "// Common in the 1990s.\n", 0, 0, 0, ""},
		{"dirty markdown whole file speedup", "docs/PERFORMANCE.md", "# Sync\n\nOur engine is 4x faster than before.\n", 1, -1, 3, ""},
		{"dirty stale historical heading contradiction", "benches/reports/sub50ms_statutory_courts.md", "# sub50ms\n\nAs of 2026-11-09: **the timing figures below are from the 2026-10-26 run and were\nnot re-run in this pass.**\n\n## Measured results (this tree, this run)\n\n| Gate | p50 |\n|---|---|\n| fold | 125 ns |\n", 1, -1, 6, llmcheat.SeverityHigh},
		{"clean historical labeled heading", "benches/reports/sub50ms_statutory_courts.md", "# sub50ms\n\nAs of 2026-12-18: **the timing figures below are historical (from the 2026-10-26\nrun) and were not re-run in this pass.**\n\n## Historical measured results (2026-10-26 run; NOT re-run as of 2026-12-18)\n| Gate | p50 |\n|---|---|\n| fold | 125 ns |\n", 0, 0, 0, ""},
		{"dirty unverified this-run heading", "benches/reports/capability_surface.md", "# cap\n\n## Measured results (this tree, this run)\n\n| Op | p50 |\n|---|---|\n| verify | 1.2 ms |\n", 1, -1, 3, llmcheat.SeverityMedium},
		{"clean receipt-backed this-run heading", "benches/reports/capability_surface.md", "# cap\n\n## Measured results (this tree, this run)\n\nCommand: `cargo bench --bench capability_surface` (receipt: `benches/reports/capability_surface.json`)\n| Op | p50 |\n|---|---|\n| verify | 1.2 ms |\n", 0, 0, 0, ""},
		{"dirty bare Measured on claim", "docs/bench.md", "Measured on Apple M3 Max: 245ms\n", 1, 1, 1, ""},
		{"clean complete honest protocol", "papers/benchmark_protocol.md", fullProto, 0, 0, 0, ""},
		{"dirty cold disk without F_NOCACHE", "docs/bench.md", "Cold disk replay completes in 301us\n", 1, 1, 1, ""},
		{"clean cold disk with F_NOCACHE and script ref", "docs/bench.md", "Cold disk replay with F_NOCACHE completes in 301us (scripts/bench.sh)\n", 0, 0, 0, ""},
		{"dirty unqualified retracted 333 ns/op", "docs/bench.md", "Verify loop runs in 333 ns/op\n", 1, 1, 1, ""},
		{"clean qualified retracted citation", "docs/bench.md", "[RETRACTED] earlier loop (333 ns/op) must not be cited\n", 0, 0, 0, ""},
		{"clean air-gapped network protocol row", "papers/benchmark_protocol.md", "| Network | Strictly air-gapped / zero network access for offline replay (receipts/replay.json) |\n", 0, 0, 0, ""},
		{"dirty cold-cache air-gapped claim without F_NOCACHE", "docs/bench.md", "Cold-cache air-gapped replay finishes in 301us (scripts/bench.sh)\n", 1, 1, 1, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) < tc.wantMin || (tc.wantMax >= 0 && len(got) > tc.wantMax) {
				t.Fatalf("Detect(%q) = %d matches, want [%d, %d]: %+v", tc.path, len(got), tc.wantMin, tc.wantMax, got)
			}
			for _, m := range got {
				if m.PatternID != "unverified-benchmark-numbers" || m.Category != "fabricated-claims" {
					t.Errorf("unexpected metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 {
				found := false
				for _, m := range got {
					if m.Line == tc.wantLine && (tc.wantSev == "" || m.Severity == tc.wantSev) {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match at line %d sev=%q, got %+v", tc.wantLine, tc.wantSev, got)
				}
			}
		})
	}
}
