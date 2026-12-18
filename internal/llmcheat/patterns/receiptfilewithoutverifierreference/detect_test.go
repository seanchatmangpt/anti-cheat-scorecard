// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package receiptfilewithoutverifierreference

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func assertReceiptMatch(t *testing.T, m llmcheat.Match, wantPath string, wantLine uint, wantSev llmcheat.Severity) {
	t.Helper()
	if m.PatternID != patternID || m.Category != category || m.Path != wantPath || m.Line == 0 || m.Message == "" {
		t.Errorf("unexpected match metadata: %+v (want pattern=%q cat=%q path=%q)", m, patternID, category, wantPath)
	}
	if wantLine != 0 && m.Line != wantLine {
		t.Errorf("Line = %d, want %d", m.Line, wantLine)
	}
	if wantSev != "" && m.Severity != wantSev {
		t.Errorf("Severity = %q, want %q", m.Severity, wantSev)
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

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
			name:     "dirty malformed json receipt",
			path:     "receipts/corrupt.json",
			content:  "{\n  \"status\": \"ALIVE\",\n  \"commit\": \"abc123d\",\n  \"schema\": \"receipt-v1\"\n",
			want:     1,
			wantSev:  llmcheat.SeverityHigh,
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
				assertReceiptMatch(t, m, tc.path, tc.wantLine, tc.wantSev)
			}
		})
	}
}

func TestEachRecognizedVerifierKeyAloneClears(t *testing.T) {
	t.Parallel()
	d := detector{}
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
