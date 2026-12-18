// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package shaclvacuousshape

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

var _ llmcheat.Pattern = (*detector)(nil)

const dirtyShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:GateShape a sh:NodeShape ;
  sh:targetClass ex:Gate .

ex:RepositoryShape a sh:NodeShape ;
  sh:targetClass ex:Repository ;
  sh:closed false .
`

const cleanShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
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

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := &detector{}
	if got := d.ID(); got != "shacl-vacuous-shape" {
		t.Errorf("ID() = %q, want %q", got, "shacl-vacuous-shape")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := &detector{}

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
			content:   dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:      "dirty vacuous shapes in shacl extension",
			path:      "admission/shapes.shacl",
			content:   dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:    "clean constrained shapes",
			path:    "admission/shapes.ttl",
			content: cleanShapesFile,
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
			content: dirtyShapesFile,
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
				if m.PatternID != patternID || m.Category != category || m.Path != tc.path || m.Line != wantLine {
					t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d", i, m, patternID, category, tc.path, wantLine)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, tc.wantSev)
				}
			}
		})
	}
}
