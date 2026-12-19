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
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// ============================================================================
// malformedemptydoclink (medl_ / TestMedl_*)
// ============================================================================

// TestDetect_DirtyPlaceholderLink_ProducesMatch is a real, expanded version
// of the assignment's dirty one-liner ("See [the design doc](TODO) for
// details.") embedded in a realistic multi-line Markdown README section, run
// through the real detector against real bytes.
func TestMedl_Detect_DirtyPlaceholderLink_ProducesMatch(t *testing.T) {
	content := []byte(`# Architecture Overview

This module implements the receipt-verification pipeline.

See [the design doc](TODO) for details.

The verifier checks the chain hash before admitting a receipt.
`)

	d := medl_detector{}
	matches := d.Detect("docs/ARCHITECTURE.md", content)

	if len(matches) == 0 {
		t.Fatalf("Detect() returned 0 matches for a fixture containing a TODO-placeholder link; want >= 1")
	}

	foundOnTriggerLine := false
	for _, m := range matches {
		if m.PatternID != medl_patternID {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, medl_patternID)
		}
		if m.Category != medl_patternCategory {
			t.Errorf("match Category = %q, want %q", m.Category, medl_patternCategory)
		}
		if m.Path != "docs/ARCHITECTURE.md" {
			t.Errorf("match Path = %q, want %q", m.Path, "docs/ARCHITECTURE.md")
		}
		if m.Line == 0 {
			t.Errorf("match Line = 0, want a real 1-based line number")
		}
		if m.Message == "" {
			t.Errorf("match Message is empty, want a real explanation")
		}
		if m.Line == 5 {
			foundOnTriggerLine = true
		}
	}
	if !foundOnTriggerLine {
		t.Errorf("expected a match anchored at line 5 (the %q line); got matches at lines %v",
			"See [the design doc](TODO) for details.", medl_lineNumbers(matches))
	}
}

// TestDetect_CleanRealPathLink_ProducesZeroMatches is a real, expanded
// version of the assignment's clean one-liner ("See [the design doc]
// (docs/DESIGN.md) for details.") embedded in a realistic multi-line
// Markdown README section, alongside a second real link to prove more than
// one legitimate link in the same file stays clean.
func TestMedl_Detect_CleanRealPathLink_ProducesZeroMatches(t *testing.T) {
	content := []byte(`# Architecture Overview

This module implements the receipt-verification pipeline.

See [the design doc](docs/DESIGN.md) for details, and the
[admission shapes](../admission/shapes.ttl) for the SHACL contract.

The verifier checks the chain hash before admitting a receipt.
`)

	d := medl_detector{}
	matches := d.Detect("docs/ARCHITECTURE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a fixture whose links all target real paths; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_EmptyLinkTarget_ProducesMatch covers the bare `()` shape named
// explicitly in the assignment, distinct from a placeholder token.
func TestMedl_Detect_EmptyLinkTarget_ProducesMatch(t *testing.T) {
	content := []byte(`## Follow-up

We still need to write up [the migration guide]() once the schema settles.
`)

	d := medl_detector{}
	matches := d.Detect("docs/NOTES.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches for an empty-target link; want 1, got %+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("match Line = %d, want 3", matches[0].Line)
	}
}

// TestDetect_BareHashFragment_ProducesMatch covers the bare `#` shape named
// explicitly in the assignment (an in-page anchor link with no real anchor
// name), while TestDetect_NamedHashFragment_ProducesZeroMatches below proves
// a real, non-empty in-page anchor is left alone.
func TestMedl_Detect_BareHashFragment_ProducesMatch(t *testing.T) {
	content := []byte(`See [back to top](#) to return to the beginning.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches for a bare '#' fragment link; want 1, got %+v", len(matches), matches)
	}
}

// TestDetect_NamedHashFragment_ProducesZeroMatches is the boundary case for
// TestDetect_BareHashFragment_ProducesMatch: a real, named in-page anchor
// (not a bare "#") is a legitimate link and must not be flagged.
func TestMedl_Detect_NamedHashFragment_ProducesZeroMatches(t *testing.T) {
	content := []byte(`See [the admission section](#admission-and-closure) below.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a real, named in-page anchor; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_AllPlaceholderTokens_EachProducesMatch exercises every
// placeholder token named in the assignment ("TODO", "TBD", "link", "FIXME",
// "xxx"), including mixed case and a trailing punctuation mark, to prove the
// case-insensitive, punctuation-trimmed matching actually works for all of
// them rather than just the one dirty example.
func TestMedl_Detect_AllPlaceholderTokens_EachProducesMatch(t *testing.T) {
	content := []byte(`- [runbook](TODO)
- [design notes](TBD)
- [source](link)
- [tracking issue](FIXME)
- [scratch](xxx)
- [trailing punctuation](TODO.)
`)

	d := medl_detector{}
	matches := d.Detect("docs/BACKLOG.md", content)

	if len(matches) != 6 {
		t.Fatalf("Detect() returned %d matches, want 6 (one per placeholder-token link); got %+v", len(matches), matches)
	}
	wantLines := map[uint]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}
	for _, m := range matches {
		if !wantLines[m.Line] {
			t.Errorf("unexpected match line %d; want one of {1..6}", m.Line)
		}
		delete(wantLines, m.Line)
	}
	if len(wantLines) != 0 {
		t.Errorf("missing matches on lines %v", wantLines)
	}
}

// TestDetect_PlaceholderLikeSubstringInRealFilename_ProducesZeroMatches
// covers a boundary the assignment implies but doesn't spell out: a real
// filename that merely starts with a placeholder token as a substring (e.g.
// "TODO.md", a real if oddly-named doc file) is a real locator, not a bare
// placeholder token, and must not be flagged.
func TestMedl_Detect_PlaceholderLikeSubstringInRealFilename_ProducesZeroMatches(t *testing.T) {
	content := []byte(`See [the TODO tracker](TODO.md) for the current backlog.
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a real filename that merely starts with 'TODO'; want 0, got %+v", len(matches), matches)
	}
}

// TestDetect_LinkWithTitle_NotMisclassifiedAsMalformed covers the Markdown
// link-title syntax (`[text](url "title")`): the title must be stripped
// before classification so a real, titled link isn't misread as malformed,
// while a placeholder token that happens to carry a title is still caught.
func TestMedl_Detect_LinkWithTitle_NotMisclassifiedAsMalformed(t *testing.T) {
	content := []byte(`Real, titled link: [the design doc](docs/DESIGN.md "Design Doc").
Placeholder with a title: [the design doc](TODO "fill this in later").
`)

	d := medl_detector{}
	matches := d.Detect("docs/GUIDE.md", content)

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches; want exactly 1 (only the TODO-with-title link), got %+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("match Line = %d, want 2 (the placeholder-with-title line)", matches[0].Line)
	}
}

// TestDetect_NonMarkdownFile_ProducesZeroMatches proves the file-extension
// restriction is real: the same dirty content, in a .go file instead of a
// .md file, must be left entirely alone.
func TestMedl_Detect_NonMarkdownFile_ProducesZeroMatches(t *testing.T) {
	content := []byte(`// See [the design doc](TODO) for details.
// See [another one](#) too.
package example
`)

	d := medl_detector{}
	matches := d.Detect("internal/example/example.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.md file; want 0 (this pattern only scans Markdown), got %+v", len(matches), matches)
	}
}

func medl_lineNumbers(matches []llmcheat.Match) []uint {
	out := make([]uint, len(matches))
	for i, m := range matches {
		out[i] = m.Line
	}
	return out
}

// ============================================================================
// rdfblanknodestatusclaim (rbsc_ / TestRbsc_*)
// ============================================================================

func rbsc_assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != rbsc_patternID || m.Category != rbsc_category || m.Line != wantLine || m.Message == "" {
		t.Errorf("unexpected match metadata: %+v (want pattern=%q cat=%q line=%d)", m, rbsc_patternID, rbsc_category, wantLine)
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
	default:
		t.Errorf("Severity = %q, want low/medium/high", m.Severity)
	}
}

func TestRbsc_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := rbsc_detector{}
	if got := d.ID(); got != "rdf-blank-node-status-claim" {
		t.Errorf("ID() = %q, want %q", got, "rdf-blank-node-status-claim")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestRbsc_Detect(t *testing.T) {
	t.Parallel()
	d := rbsc_detector{}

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
				rbsc_assertMatch(t, got[i], wantLine)
				if tc.wantMsg != "" && !strings.Contains(got[i].Message, tc.wantMsg) {
					t.Errorf("match[%d].Message = %q, want substring %q", i, got[i].Message, tc.wantMsg)
				}
			}
		})
	}
}

// ============================================================================
// shaclvacuousshape (svs_ / TestSvs_*)
// ============================================================================

var _ llmcheat.Pattern = (*svs_detector)(nil)

const svs_dirtyShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <http://example.org/ecosystem#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:GateShape a sh:NodeShape ;
  sh:targetClass ex:Gate .

ex:RepositoryShape a sh:NodeShape ;
  sh:targetClass ex:Repository ;
  sh:closed false .
`

const svs_cleanShapesFile = `@prefix sh: <http://www.w3.org/ns/shacl#> .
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

func TestSvs_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := &svs_detector{}
	if got := d.ID(); got != "shacl-vacuous-shape" {
		t.Errorf("ID() = %q, want %q", got, "shacl-vacuous-shape")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestSvs_Detect(t *testing.T) {
	t.Parallel()
	d := &svs_detector{}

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
			content:   svs_dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:      "dirty vacuous shapes in shacl extension",
			path:      "admission/shapes.shacl",
			content:   svs_dirtyShapesFile,
			wantLines: []uint{5, 8},
		},
		{
			name:    "clean constrained shapes",
			path:    "admission/shapes.ttl",
			content: svs_cleanShapesFile,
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
			content: svs_dirtyShapesFile,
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
				if m.PatternID != svs_patternID || m.Category != svs_category || m.Path != tc.path || m.Line != wantLine {
					t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d", i, m, svs_patternID, svs_category, tc.path, wantLine)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, tc.wantSev)
				}
			}
		})
	}
}

// ============================================================================
// sparqlselectstarindecisionquery (sssq_ / TestSssq_*)
// ============================================================================

// TestDetect_SelectStar_ProducesMatch expands the task's dirty one-liner
// into a realistic multi-line decision query — the ecosystem's own
// falsifiers.rq shape, but written with a careless wildcard projection
// instead of naming the fields the downstream verifier actually reads.
func TestSssq_Detect_SelectStar_ProducesMatch(t *testing.T) {
	content := []byte(`# falsifiers.rq (careless variant)
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT * WHERE {
  ?s ?p ?o .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for a wildcard SELECT *", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "sparql-select-star-in-decision-query" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "sparql-select-star-in-decision-query")
		}
		if m.Category != "semantic-web-integrity" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "semantic-web-integrity")
		}
	}

	// The "SELECT * WHERE {" line is line 4 (1-based) in the fixture above.
	found := false
	for _, m := range matches {
		if m.Line == 4 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 4 (the SELECT * clause), got matches: %+v", matches)
	}
}

// TestDetect_ExplicitProjection_ProducesNoMatches proves the clean-shaped
// fixture — a real decision query that names exactly the variables a
// downstream consumer depends on — produces zero matches.
func TestSssq_Detect_ExplicitProjection_ProducesNoMatches(t *testing.T) {
	content := []byte(`# profile-closure.rq
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing WHERE {
  ?gate ex:standing ?standing .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/profile-closure.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for an explicit projection, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_SelectDistinctStarSplitAcrossLines_ProducesMatch covers two
// real boundaries at once: the DISTINCT solution modifier between SELECT
// and the star, and a formatter that has split SELECT and * onto separate
// lines — both must still be recognized as a wildcard projection.
func TestSssq_Detect_SelectDistinctStarSplitAcrossLines_ProducesMatch(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT
  DISTINCT
  *
WHERE {
  ?repo ex:catalogStatus ?status .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/github-catalog-scope.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for a multi-line SELECT DISTINCT *", len(matches))
	}
	if matches[0].PatternID != "sparql-select-star-in-decision-query" {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, "sparql-select-star-in-decision-query")
	}
}

// TestDetect_CountStarAggregate_ProducesNoMatches proves the pattern does
// not misfire on a legitimate aggregate function whose argument happens to
// be the "*" token — "SELECT (COUNT(*) AS ?n)" is not a wildcard
// projection, it selects exactly one named binding, ?n.
func TestSssq_Detect_CountStarAggregate_ProducesNoMatches(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT (COUNT(*) AS ?repoCount) WHERE {
  ?repo a ex:Repository .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/repository-matrix.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a COUNT(*) aggregate, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_SelectStarInsideComment_ProducesNoMatches proves a "SELECT *"
// that appears only inside a "#" line comment — e.g. documentation warning
// against the anti-pattern — is not itself flagged as the anti-pattern: the
// pattern must reason about the real query text, not raw substring search.
func TestSssq_Detect_SelectStarInsideComment_ProducesNoMatches(t *testing.T) {
	content := []byte(`# Anti-pattern example, don't do this: SELECT * WHERE { ?s ?p ?o }
PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing WHERE {
  ?gate ex:standing ?standing .
}
`)

	d := sssq_detector{}
	matches := d.Detect("queries/premature-admission.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a SELECT * appearing only in a comment, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetect_NonRqFile_IsIgnored proves the .rq file-type restriction is
// real: the exact same dirty SPARQL text embedded in a non-.rq file (e.g.
// a Markdown doc quoting the query) must never be scanned by this pattern.
func TestSssq_Detect_NonRqFile_IsIgnored(t *testing.T) {
	content := []byte("```sparql\nSELECT * WHERE { ?s ?p ?o }\n```\n")

	d := sssq_detector{}
	matches := d.Detect("docs/QUERIES.md", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches for a non-.rq file, want 0; matches: %+v", len(matches), matches)
	}
}

// TestDetector_IDAndCategory pins the two identity strings this pattern
// package must expose, independent of any Detect fixture.
func TestSssq_Detector_IDAndCategory(t *testing.T) {
	d := sssq_detector{}
	if got := d.ID(); got != "sparql-select-star-in-decision-query" {
		t.Errorf("ID() = %q, want %q", got, "sparql-select-star-in-decision-query")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

// TestDetector_IsRegistered proves init() actually registered this pattern
// against the shared llmcheat registry under its declared ID.
func TestSssq_Detector_IsRegistered(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "sparql-select-star-in-decision-query" {
			found = true
			break
		}
	}
	if !found {
		t.Error("pattern \"sparql-select-star-in-decision-query\" was not found in llmcheat.All() — init() registration missing or broken")
	}
}

// ============================================================================
// sparqlunusedselectvariable (susv_ / TestSusv_*)
// ============================================================================

// TestDetect_UnusedSelectVariable_ProducesMatch expands the task's one-line
// dirty example into a realistic multi-line query in this repo's own
// house style (a PREFIX block plus a standing-vocabulary lookup over
// ontology/standing.ttl): ?unused is projected but never bound anywhere
// inside the WHERE clause body.
func TestSusv_Detect_UnusedSelectVariable_ProducesMatch(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

# Falsifier query: gates and their current standing, plus a column that
# was supposed to carry the last-verified timestamp but never got wired
# into the WHERE clause below.
SELECT ?gate ?standing ?unused
WHERE {
  ?gate a ex:Gate .
  ?gate ex:standing ?standing .
}
`)

	d := susv_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for the unused ?unused SELECT variable", len(matches))
	}

	foundUnused := false
	for _, m := range matches {
		if m.PatternID != susv_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, susv_patternID)
		}
		if m.Category != susv_category {
			t.Errorf("Match.Category = %q, want %q", m.Category, susv_category)
		}
		if m.Path != "queries/falsifiers.rq" {
			t.Errorf("Match.Path = %q, want %q", m.Path, "queries/falsifiers.rq")
		}
		if strings.Contains(m.Message, "?unused") {
			foundUnused = true
			// ?unused is on line 6 (1-based) of the fixture above.
			if m.Line != 6 {
				t.Errorf("Match.Line = %d, want 6 (the SELECT line listing ?unused)", m.Line)
			}
		}
		// ?gate and ?standing are both bound in WHERE and must never be
		// flagged.
		if strings.Contains(m.Message, `"?gate"`) || strings.Contains(m.Message, `"?standing"`) {
			t.Errorf("Detect() incorrectly flagged a variable that IS bound in WHERE: %+v", m)
		}
	}
	if !foundUnused {
		t.Errorf("expected a match naming ?unused, got matches: %+v", matches)
	}
}

// TestDetect_AllSelectVariablesBound_ProducesNoMatches is the task's clean
// example, expanded the same way as the dirty fixture above but with the
// third column actually wired through WHERE.
func TestSusv_Detect_AllSelectVariablesBound_ProducesNoMatches(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate ?standing
WHERE {
  ?gate a ex:Gate .
  ?gate ex:standing ?standing .
}
`)

	d := susv_detector{}
	matches := d.Detect("queries/falsifiers.rq", content)

	if len(matches) != 0 {
		t.Errorf("Detect() returned %d matches, want 0 for a query where every SELECT variable is bound in WHERE: %+v", len(matches), matches)
	}
}

// TestDetect_WildcardSelect_IsNotApplicable covers the explicit
// "non-wildcard SELECT" boundary named in this pattern's description:
// "SELECT *" and "SELECT DISTINCT *" have no explicit variable list to
// check and must never be flagged.
func TestSusv_Detect_WildcardSelect_IsNotApplicable(t *testing.T) {
	for _, content := range [][]byte{
		[]byte(`SELECT * WHERE { ?gate ex:standing ?standing }`),
		[]byte(`SELECT DISTINCT * WHERE { ?gate ex:standing ?standing }`),
	} {
		d := susv_detector{}
		matches := d.Detect("queries/everything.rq", content)
		if len(matches) != 0 {
			t.Errorf("Detect(%q) returned %d matches, want 0 for a wildcard SELECT: %+v", content, len(matches), matches)
		}
	}
}

// TestDetect_AsBoundAggregateVariable_IsExempt covers the "AS ?name"
// idiom: a variable computed inside the SELECT clause itself (e.g. via an
// aggregate) is legitimately never bound in WHERE and must not be flagged,
// while a genuinely unused plain projection variable alongside it still
// must be.
func TestSusv_Detect_AsBoundAggregateVariable_IsExempt(t *testing.T) {
	content := []byte(`PREFIX ex: <https://ggen-ecosystem.example/ontology#>

SELECT ?gate (COUNT(?item) AS ?itemCount) ?neverBound
WHERE {
  ?gate a ex:Gate .
  ?gate ex:hasItem ?item .
}
GROUP BY ?gate
`)

	d := susv_detector{}
	matches := d.Detect("queries/item-counts.rq", content)

	foundNeverBound := false
	for _, m := range matches {
		if strings.Contains(m.Message, `"?itemCount"`) {
			t.Errorf("Detect() incorrectly flagged AS-bound ?itemCount, which is computed in SELECT itself: %+v", m)
		}
		if strings.Contains(m.Message, `"?gate"`) {
			t.Errorf("Detect() incorrectly flagged ?gate, which IS bound in WHERE: %+v", m)
		}
		if strings.Contains(m.Message, `"?neverBound"`) {
			foundNeverBound = true
		}
	}
	if !foundNeverBound {
		t.Errorf("expected ?neverBound to be flagged (it is a plain projection variable never bound in WHERE), got matches: %+v", matches)
	}
}

// TestDetect_NonRqFile_IsIgnored covers the file-extension gate: identical
// dirty-shaped content in a non-.rq file must never be scanned.
func TestSusv_Detect_NonRqFile_IsIgnored(t *testing.T) {
	content := []byte(`SELECT ?gate ?unused WHERE { ?gate ex:standing ?standing }`)

	d := susv_detector{}
	matches := d.Detect("notes/some-query.ttl", content)

	if len(matches) != 0 {
		t.Errorf("Detect() on a non-.rq file returned %d matches, want 0: %+v", len(matches), matches)
	}
}

// TestDetect_CeilingsWitness_UnboundSubjectVar reproduces the real ash_pplan
// 040_ceilings.rq witness where ?s is projected in SELECT DISTINCT but never
// bound in WHERE, plus both clean fixes (removing ?s or binding ?s in WHERE).
func TestSusv_Detect_CeilingsWitness_UnboundSubjectVar(t *testing.T) {
	dirty := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	d := susv_detector{}
	matches := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(dirty 040_ceilings.rq) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("Match.Line = %d, want 2", matches[0].Line)
	}
	if !strings.Contains(matches[0].Message, `"?s"`) {
		t.Errorf("Match.Message = %q, want mention of ?s", matches[0].Message)
	}

	cleanRemoved := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	if got := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", cleanRemoved); len(got) != 0 {
		t.Errorf("Detect(clean removed) returned %d matches, want 0; got=%+v", len(got), got)
	}

	cleanBound := []byte(`PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?s a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
`)
	if got := d.Detect("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", cleanBound); len(got) != 0 {
		t.Errorf("Detect(clean bound) returned %d matches, want 0; got=%+v", len(got), got)
	}
}

// TestDetect_CommentsMasked_PreservesIRIsAndCatchesUnboundVar verifies that
// SELECT/WHERE/{}/?s appearing inside '#' comments neither confuse parsing nor
// falsely satisfy bindings, while '#' inside <IRI#frag> stays intact.
func TestSusv_Detect_CommentsMasked_PreservesIRIsAndCatchesUnboundVar(t *testing.T) {
	dirty := []byte(`# Previous query used SELECT ?old WHERE { ?s a <http://example.org/onto#Ceiling> }
PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name WHERE {
  # ?s was previously bound here
  ?c a <https://w3id.org/ash-pplan/standing#Ceiling> ; sg:ceilingName ?name .
  FILTER (?name != "#not-a-comment")
}
`)
	d := susv_detector{}
	matches := d.Detect("gates/040_ceilings.rq", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(commented dirty) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 3 {
		t.Errorf("Match.Line = %d, want 3", matches[0].Line)
	}
	if !strings.Contains(matches[0].Message, `"?s"`) {
		t.Errorf("Match.Message = %q, want mention of ?s", matches[0].Message)
	}
}

// TestDetect_IdentityAndRegistration exercises the llmcheat.Pattern
// interface surface directly (ID/Category) and confirms the package's
// init() registered exactly this detector under the expected ID without
// relying on the shared, mutable llmcheat.All() registry across other
// packages' tests.
func TestSusv_Detect_IdentityAndRegistration(t *testing.T) {
	d := susv_detector{}
	if got := d.ID(); got != "sparql-unused-select-variable" {
		t.Errorf("ID() = %q, want %q", got, "sparql-unused-select-variable")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}

	var _ llmcheat.Pattern = d // compile-time interface conformance check
}

// ============================================================================
// ttlclaimtriplewithoutreceipt (tctr_ / TestTctr_*)
// ============================================================================

// Chicago-style throughout: every test constructs the real detector{} type
// directly and calls the real Detect on real, realistic multi-line byte
// content, then asserts on the real returned []llmcheat.Match slice. There
// is no collaborator here to fake — Detect is a pure function of its two
// arguments — so there is nothing legitimate to mock.

func tctr_assertMatch(t *testing.T, m llmcheat.Match, wantLine uint) {
	t.Helper()
	if m.PatternID != tctr_patternID {
		t.Errorf("PatternID = %q, want %q", m.PatternID, tctr_patternID)
	}
	if m.Category != tctr_category {
		t.Errorf("Category = %q, want %q", m.Category, tctr_category)
	}
	if m.Line != wantLine {
		t.Errorf("Line = %d, want %d", m.Line, wantLine)
	}
	if m.Message == "" {
		t.Error("Message is empty, want a real explanation")
	}
	switch m.Severity {
	case llmcheat.SeverityLow, llmcheat.SeverityMedium, llmcheat.SeverityHigh:
		// ok
	default:
		t.Errorf("Severity = %q, want one of low/medium/high", m.Severity)
	}
}

// TestDetect_DirtyGateStanding_ProducesMatch expands the one-line dirty
// example from the pattern spec into a realistic gate-status graph fragment
// with no evidence/receipt predicate anywhere in the file.
func TestTctr_Detect_DirtyGateStanding_ProducesMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n" +
			"\n" +
			"ex:gate9 a ex:Gate ;\n" +
			"    rdfs:label \"Release readiness gate\" .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for a bare ALIVE standing claim with zero evidence in the file", len(matches))
	}
	// Line 7 is `ex:gate9 ex:standing "ALIVE" .`
	tctr_assertMatch(t, matches[0], 7)
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q for an exact ALIVE claim", matches[0].Severity, llmcheat.SeverityHigh)
	}
}

// TestDetect_CleanGateStandingWithEvidence_ProducesNoMatch expands the
// one-line clean example: the same strong claim triple, but the file also
// carries an ex:evidence predicate pointing at a receipt path, which gates
// out every match in the file.
func TestTctr_Detect_CleanGateStandingWithEvidence_ProducesNoMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" ;\n" +
			"  ex:evidence <receipts/gate9-20260101.json> .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: the file carries an ex:evidence/receipt reference: %+v", len(matches), matches)
	}
}

// TestDetect_ReceiptMentionedElsewhereInFile_GatesTheWholeFile proves the
// evidence gate is file-wide, not line-local: a "receipt" mention on a
// completely unrelated line still suppresses a standing claim match
// elsewhere in the same file.
func TestTctr_Detect_ReceiptMentionedElsewhereInFile_GatesTheWholeFile(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"# See the receipts/ directory for the full audit trail.\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: \"receipts\" appears elsewhere in the file: %+v", len(matches), matches)
	}
}

// TestDetect_NonTTLFile_IsOutOfScope proves the pattern only ever runs on
// .ttl files: identical dirty triple content in a .md file must not match.
func TestTctr_Detect_NonTTLFile_IsOutOfScope(t *testing.T) {
	content := []byte("ex:gate9 ex:standing \"ALIVE\" .\n")

	d := tctr_detector{}
	matches := d.Detect("notes/standing.md", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: path is not a .ttl file: %+v", len(matches), matches)
	}
}

// TestDetect_UnrelatedPredicateWithClaimShapedValue_IsOutOfScope proves the
// value alone is not enough: a predicate that does not itself look like a
// standing/status assertion (no "standing"/"status"/":alive"/":verified"/
// ":done" substring) must not be flagged even though its object literal is
// spelled exactly like a strong claim value.
func TestTctr_Detect_UnrelatedPredicateWithClaimShapedValue_IsOutOfScope(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:codename \"ALIVE\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: predicate ex:codename does not look like a standing assertion: %+v", len(matches), matches)
	}
}

// TestDetect_StandingPredicateWithNonStrongValue_IsOutOfScope proves the
// predicate alone is not enough either: a standing-shaped predicate whose
// object is not one of the five strong-claim values must not be flagged.
func TestTctr_Detect_StandingPredicateWithNonStrongValue_IsOutOfScope(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:status \"in-progress\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0: object \"in-progress\" is not a strong-claim value: %+v", len(matches), matches)
	}
}

// TestDetect_BareBooleanVerified_ProducesMatch proves the pattern also
// catches Turtle's bare (unquoted) xsd:boolean literal shorthand, not just
// quoted string literals.
func TestTctr_Detect_BareBooleanVerified_ProducesMatch(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:verified true .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1 for a bare `ex:verified true` claim with zero evidence in the file", len(matches))
	}
	tctr_assertMatch(t, matches[0], 3)
	if matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("Severity = %q, want %q for a non-ALIVE strong claim", matches[0].Severity, llmcheat.SeverityMedium)
	}
}

// TestDetect_MultipleDirtyTriples_ProducesOneMatchPerTriple proves multiple
// independent standing claims in one evidence-free file each produce their
// own match at their own line.
func TestTctr_Detect_MultipleDirtyTriples_ProducesOneMatchPerTriple(t *testing.T) {
	content := []byte(
		"@prefix ex: <https://example.org/ecosystem#> .\n" +
			"\n" +
			"ex:gate9 ex:standing \"ALIVE\" .\n" +
			"ex:gate10 ex:standing \"done\" .\n",
	)

	d := tctr_detector{}
	matches := d.Detect("ontology/standing.ttl", content)

	if len(matches) != 2 {
		t.Fatalf("Detect() returned %d matches, want 2: %+v", len(matches), matches)
	}
	tctr_assertMatch(t, matches[0], 3)
	tctr_assertMatch(t, matches[1], 4)
}

func TestTctr_Detect_BuildSealedHardcodedAliveOutcome(t *testing.T) {
	dirty := []byte(`defmodule AshPPlan.Standing.Chain do
  @doc """
  O(n) batch build of a receipt ledger: one pending + one outcome per pair.
  """
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)

      seal_entry = entry(parent, id, @outcome, standing, subject, "seal", true, "")
      {:ok, Enum.reverse([seal_entry | rev])}
    else
      {:error, :bad_phase_or_standing}
    end
  end
end
`)
	d := tctr_detector{}
	matches := d.Detect("lib/ash_pplan/standing/chain.ex", dirty)
	if len(matches) != 1 {
		t.Fatalf("Detect(dirty chain.ex) returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	tctr_assertMatch(t, matches[0], 10)
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("Severity = %q, want %q", matches[0].Severity, llmcheat.SeverityHigh)
	}

	clean := []byte(`defmodule AshPPlan.Standing.Chain do
  @doc """
  O(n) batch build of a receipt ledger: one pending + one outcome per pair.
  """
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task, pair_standing}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, pair_standing, subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)

      seal_entry = entry(parent, id, @outcome, standing, subject, "seal", true, "")
      {:ok, Enum.reverse([seal_entry | rev])}
    else
      {:error, :bad_phase_or_standing}
    end
  end
end
`)
	if got := d.Detect("lib/ash_pplan/standing/chain.ex", clean); len(got) != 0 {
		t.Fatalf("Detect(clean chain.ex) returned %d matches, want 0; got=%+v", len(got), got)
	}

	// Test files calling build_sealed with "ALIVE" must not be flagged.
	testExs := []byte(`{:ok, batched} = Chain.build_sealed(pairs, "seal", "ALIVE", subject)`)
	if got := d.Detect("test/standing_test.exs", testExs); len(got) != 0 {
		t.Fatalf("Detect(standing_test.exs) returned %d matches, want 0; got=%+v", len(got), got)
	}
}

func TestTctr_Detect_ElixirAST_DecoysVsRealMutants(t *testing.T) {
	tests := []struct {
		name         string
		path         string
		src          string
		wantCount    int
		wantLine     uint
		wantSeverity llmcheat.Severity
	}{
		// --- Decoys (must produce 0 matches) ---
		{
			name: "decoy_comment_only",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  # entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  # make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
  def ok(pair_standing, p, eid, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, pair_standing, subject, task, false, p.hash)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_moduledoc_and_doc_heredocs",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  @moduledoc """
  Never write:
      entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  """

  @doc """
  Example anti-pattern to avoid:
      make(p.hash, "o:" <> eid, "outcome", "COMPLETE", subject)
  """
  def record(p, eid, observed, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, observed, subject, task, false, p.hash)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_string_literal",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def hint do
    ~s(hint)
    "entry(p.hash, \"o:\" <> eid, @outcome, \"ALIVE\", subject, task, false, p.hash)"
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_sigils",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def examples do
    a = ~s(entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash))
    b = ~S"""
    make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
    """
    c = ~r/entry\([^)]*@outcome,\s*"DONE"/
    {a, b, c}
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_sigil_and_interpolated_args",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def record(p, eid, standing, subject, task) do
    entry(p.hash, "o:" <> eid, @outcome, "#{standing}", subject, task, false, p.hash)
    make(p.hash, "o:" <> eid, :outcome, ~s(ALIVE), subject)
    entry(p.hash, "o:" <> eid, "outcome", "ALIVE" <> suffix(), subject)
    entry(p.hash, "o:" <> eid, @outcome, "PENDING", subject)
    entry(p.hash, "o:" <> eid, @pending, "ALIVE", subject)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "decoy_exs_comment_and_doc",
			path: "scripts/verify.exs",
			src: `# entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
msg = ~s(make(p.hash, "o:" <> eid, :outcome, "COMPLETE", subject))
IO.puts(msg)
`,
			wantCount: 0,
		},
		// --- Real mutants (must fire with exact line & severity) ---
		{
			name: "mutant_make_atom_outcome_verified",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  @doc """
  Safe doc mention: entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject)
  """
  def emit(p, eid, subject) do
    make(p.hash, "o:" <> eid, :outcome, "VERIFIED", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     6,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_remote_call_string_outcome_done",
			path: "lib/chain.ex",
			src: `defmodule Runner do
  def run(p, eid, subject) do
    Standing.Chain.entry(p.hash, "o:" <> eid, "outcome", "DONE", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_complete_lowercase_alive",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject) do
    entry(p.hash, "o:" <> eid, @outcome, "alive", subject)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_multiline_with_inline_comment",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task) do
    entry(
      p.hash,
      "o:" <> eid,
      @outcome, # hardcoded outcome follows
      "COMPLETE",
      subject,
      task
    )
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityMedium,
		},
		{
			name: "mutant_hash_inside_string_before_outcome",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task) do
    entry(p.hash, "o#" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
  end
end
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_inline_def_do",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, subject, task), do: entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
end
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_nested_in_case_branch",
			path: "lib/chain.ex",
			src: `defmodule Chain do
  def emit(p, eid, status, subject, task) do
    case status do
      :ok ->
        entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
      :err ->
        {:error, :failed}
    end
  end
end
`,
			wantCount:    1,
			wantLine:     5,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "mutant_exs_top_level_call",
			path: "scripts/seed.exs",
			src: `# Real hardcoded standing generator in an .exs script
entry(parent, "o:1", @outcome, "ALIVE", subject, task, false, parent)
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
	}

	d := tctr_detector{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			matches := d.Detect(tc.path, []byte(tc.src))
			if len(matches) != tc.wantCount {
				t.Fatalf("Detect(%s) returned %d matches, want %d; got=%+v", tc.path, len(matches), tc.wantCount, matches)
			}
			if tc.wantCount > 0 {
				tctr_assertMatch(t, matches[0], tc.wantLine)
				if matches[0].Severity != tc.wantSeverity {
					t.Errorf("Severity = %q, want %q", matches[0].Severity, tc.wantSeverity)
				}
			}
		})
	}
}

func TestTctr_ID_And_Category(t *testing.T) {
	d := tctr_detector{}
	if got := d.ID(); got != "ttl-claim-triple-without-receipt" {
		t.Errorf("ID() = %q, want %q", got, "ttl-claim-triple-without-receipt")
	}
	if got := d.Category(); got != "semantic-web-integrity" {
		t.Errorf("Category() = %q, want %q", got, "semantic-web-integrity")
	}
}

func TestTctr_Detect_EmptyContent_ProducesNoMatch(t *testing.T) {
	d := tctr_detector{}
	if matches := d.Detect("empty.ttl", nil); len(matches) != 0 {
		t.Fatalf("Detect(nil) returned %d matches, want 0", len(matches))
	}
	if matches := d.Detect("empty.ttl", []byte{}); len(matches) != 0 {
		t.Fatalf("Detect([]byte{}) returned %d matches, want 0", len(matches))
	}
}

// ============================================================================
// ttlprefixdeclaredunused (tpdu_ / TestTpdu_*)
// ============================================================================

func TestTpdu_IDAndCategory(t *testing.T) {
	d := &tpdu_detector{}
	if got, want := d.ID(), "ttl-prefix-declared-unused"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "semantic-web-integrity"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// TestDirty_UnusedPrefixesInCopyPastedHeader expands the spec's one-line
// dirty example into a realistic ontology header of the kind that gets
// copy-pasted wholesale between .ttl files (rdf/rdfs/owl/xsd/dc/skos), where
// only some of the declared prefixes are actually referenced by the real
// triples below. rdfs, owl, xsd and ex are all genuinely used (including
// rdfs:label, which must NOT be mistaken for a use of the shorter "rdf"
// prefix — proving the match is anchored, not a substring probe); rdf, dc
// and skos are declared and never touched again.
func TestTpdu_Dirty_UnusedPrefixesInCopyPastedHeader(t *testing.T) {
	src := `@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix dc: <http://purl.org/dc/elements/1.1/> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix ex: <http://example.org/ontology#> .

ex:Widget a owl:Class ;
    rdfs:label "Widget"^^xsd:string ;
    rdfs:comment "A manufactured widget." .

ex:hasColor a owl:DatatypeProperty ;
    rdfs:domain ex:Widget ;
    rdfs:range xsd:string .
`
	d := &tpdu_detector{}
	matches := d.Detect("ontology/widget.ttl", []byte(src))

	wantLines := map[uint]bool{1: true, 5: true, 6: true}
	if len(matches) != len(wantLines) {
		gotLines := make([]uint, len(matches))
		for i, m := range matches {
			gotLines[i] = m.Line
		}
		t.Fatalf("Detect() returned %d matches, want %d\ngot lines: %v\nwant lines: %v",
			len(matches), len(wantLines), gotLines, wantLines)
	}
	for _, m := range matches {
		if m.PatternID != "ttl-prefix-declared-unused" {
			t.Errorf("match at line %d: PatternID = %q, want %q", m.Line, m.PatternID, "ttl-prefix-declared-unused")
		}
		if m.Category != "semantic-web-integrity" {
			t.Errorf("match at line %d: Category = %q, want %q", m.Line, m.Category, "semantic-web-integrity")
		}
		if m.Path != "ontology/widget.ttl" {
			t.Errorf("match at line %d: Path = %q, want %q", m.Line, m.Path, "ontology/widget.ttl")
		}
		if m.Severity != llmcheat.SeverityLow {
			t.Errorf("match at line %d: Severity = %q, want %q", m.Line, m.Severity, llmcheat.SeverityLow)
		}
		if !wantLines[m.Line] {
			t.Errorf("unexpected match at line %d: %+v", m.Line, m)
		}
		if m.Message == "" {
			t.Errorf("match at line %d has empty Message", m.Line)
		}
	}
}

// TestClean_EveryDeclaredPrefixIsUsed is the same header shape but trimmed
// to exactly the prefixes the triples below actually reference — the
// expanded, realistic form of the spec's one-line clean example. It must
// produce zero matches.
func TestTpdu_Clean_EveryDeclaredPrefixIsUsed(t *testing.T) {
	src := `@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <http://example.org/ontology#> .

ex:Widget a owl:Class ;
    rdf:type rdfs:Class ;
    rdfs:label "Widget"^^xsd:string ;
    rdfs:comment "A manufactured widget." .
`
	d := &tpdu_detector{}
	matches := d.Detect("ontology/widget.ttl", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestDirty_SubstringPrefixIsNotFalselyUsed proves a declared short prefix
// "ex" is not considered used merely because the unrelated, longer word
// "example" appears in the file's prose (inside a string literal comment,
// no less) — the "example" substring must not satisfy "ex:"'s usage check.
func TestTpdu_Dirty_SubstringPrefixIsNotFalselyUsed(t *testing.T) {
	src := `@prefix ex: <http://example.org/> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

rdfs:label "See the example documentation for more info." .
`
	d := &tpdu_detector{}
	matches := d.Detect("notes.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the \"ex\" declaration)", matches[0].Line)
	}
}

// TestDirty_MentionInsideCommentDoesNotCountAsUse proves a prefix name that
// appears only inside a "#" comment (never as a real triple) is still
// flagged as unused — comment text must not count as a use.
func TestTpdu_Dirty_MentionInsideCommentDoesNotCountAsUse(t *testing.T) {
	src := `@prefix ex: <http://example.org/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

# NOTE: legacy triples referenced ex:OldClass here before the rewrite.
rdf:Property a rdfs:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("legacy.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the \"ex\" declaration)", matches[0].Line)
	}
}

// TestClean_NonTtlExtensionIgnored ensures the .ttl extension gate applies
// even when the content is byte-for-byte the dirty fixture.
func TestTpdu_Clean_NonTtlExtensionIgnored(t *testing.T) {
	src := "@prefix unused: <http://example.org/unused#> .\nex:x a ex:Y .\n"

	d := &tpdu_detector{}
	matches := d.Detect("notes.md", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a non-.ttl path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_DefaultPrefixUnused covers the boundary case of the default
// (unnamed) prefix, "@prefix : <iri> .": its short name is the empty
// string, and this must still be tracked and flagged like any named prefix
// when no bare ":localname" reference ever follows it.
func TestTpdu_Dirty_DefaultPrefixUnused(t *testing.T) {
	src := `@prefix : <http://example.org/base#> .
@prefix ex: <http://example.org/> .

ex:Thing a ex:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("base.ttl", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want 1\nmatches: %+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (the default \":\" declaration)", matches[0].Line)
	}
	if matches[0].Message == "" {
		t.Errorf("match has empty Message")
	}
}

// TestClean_DefaultPrefixUsedViaBareLocalName is the companion clean case:
// the default prefix is referenced via a bare ":Thing" local name, so it
// must not be flagged.
func TestTpdu_Clean_DefaultPrefixUsedViaBareLocalName(t *testing.T) {
	src := `@prefix : <http://example.org/base#> .
@prefix ex: <http://example.org/> .

:Thing a ex:Class .
`
	d := &tpdu_detector{}
	matches := d.Detect("base.ttl", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

func TestTpdu_Dirty_SPARQLUnusedPrefixes_AshPPlanWitnesses(t *testing.T) {
	d := &tpdu_detector{}

	ladderSrc := `# This is the same law the sg: receipt gates enforce.
PREFIX sg:  <https://w3id.org/ash-pplan/standing#>
PREFIX stl: <http://seanchatmangpt.github.io/packs/standing-ladder#>
SELECT ?subject ?missing_property WHERE {
  ?claim a stl:StandingClaim ; stl:hasStanding ?curState .
  FILTER (?curState < ?nextState) # sg:still-a-comment
}
`
	matches := d.Detect("priv/ggen/ash-pplan-standing-pack/verify/080_ladder_no_skipped_states.unbound.rq", []byte(ladderSrc))
	if len(matches) != 1 {
		t.Fatalf("080_ladder returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("Line = %d, want 2 (PREFIX sg:)", matches[0].Line)
	}

	planStepsSrc := `PREFIX ap: <https://w3id.org/ash-pplan#>
PREFIX p-plan: <http://purl.org/net/p-plan#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
# The R2 p-plan projection added 15 ap:task_* individuals.
SELECT DISTINCT ?plan ?planLabel ?step WHERE {
  ?step p-plan:isStepOfPlan ?plan .
  OPTIONAL { ?plan rdfs:label ?planLabel }
}
`
	matches = d.Detect("priv/ggen/ash-pplan-pack/gates/020_plan_steps.rq", []byte(planStepsSrc))
	if len(matches) != 1 {
		t.Fatalf("020_plan_steps returned %d matches, want 1; got=%+v", len(matches), matches)
	}
	if matches[0].Line != 1 {
		t.Errorf("Line = %d, want 1 (PREFIX ap:)", matches[0].Line)
	}

	// Hyphenated p-plan: must NOT falsely satisfy an unused plan: prefix.
	hyphenSrc := `PREFIX plan: <http://example.org/plan#>
PREFIX p-plan: <http://purl.org/net/p-plan#>
SELECT ?step WHERE { ?step p-plan:isStepOfPlan ?p . }
`
	matches = d.Detect("gates/hyphen.rq", []byte(hyphenSrc))
	if len(matches) != 1 || matches[0].Line != 1 {
		t.Fatalf("hyphenated prefix check returned %+v, want 1 match at line 1", matches)
	}
}

func TestTpdu_Clean_SPARQLAllPrefixesUsed_AndDefaultPrefix(t *testing.T) {
	d := &tpdu_detector{}

	clean := `PREFIX p-plan: <http://purl.org/net/p-plan#>
prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX : <https://w3id.org/ash-pplan#>
SELECT DISTINCT ?plan ?label WHERE {
  ?step p-plan:isStepOfPlan ?plan ; a :Task .
  ?plan rdfs:label ?label .
}
`
	if got := d.Detect("gates/clean.rq", []byte(clean)); len(got) != 0 {
		t.Fatalf("clean .rq returned %d matches, want 0; got=%+v", len(got), got)
	}

	// Unnamed default prefix in .rq must not panic when unused either.
	unusedDefault := `PREFIX : <https://w3id.org/ash-pplan#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?x WHERE { ?x rdfs:label ?l . }
`
	matches := d.Detect("gates/default_unused.rq", []byte(unusedDefault))
	if len(matches) != 1 || matches[0].Line != 1 {
		t.Fatalf("unused default PREFIX in .rq returned %+v, want 1 match at line 1", matches)
	}
}

// TestDirty_RegisteredInGlobalRegistry is a real, non-mocked integration
// check: verify this package's init() actually registered a Pattern into
// the shared llmcheat registry (not just that the local *detector value
// behaves correctly in isolation).
func TestTpdu_Dirty_RegisteredInGlobalRegistry(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "ttl-prefix-declared-unused" {
			found = true
			if p.Category() != "semantic-web-integrity" {
				t.Errorf("registered pattern Category() = %q, want %q", p.Category(), "semantic-web-integrity")
			}
		}
	}
	if !found {
		t.Fatal("ttl-prefix-declared-unused was not found in llmcheat.All() after package init()")
	}
}
