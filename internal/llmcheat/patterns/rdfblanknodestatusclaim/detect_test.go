// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package rdfblanknodestatusclaim

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != patternID || m.Category != category || m.Line != wantLine || m.Message == "" {
		t.Errorf("unexpected match metadata: %+v (want pattern=%q cat=%q line=%d)", m, patternID, category, wantLine)
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
	default:
		t.Errorf("Severity = %q, want low/medium/high", m.Severity)
	}
}

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if got := d.ID(); got != "rdf-blank-node-status-claim" {
		t.Errorf("ID() = %q, want %q", got, "rdf-blank-node-status-claim")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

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
				assertMatch(t, got[i], wantLine)
				if tc.wantMsg != "" && !strings.Contains(got[i].Message, tc.wantMsg) {
					t.Errorf("match[%d].Message = %q, want substring %q", i, got[i].Message, tc.wantMsg)
				}
			}
		})
	}
}
