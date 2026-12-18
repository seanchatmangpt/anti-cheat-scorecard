// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package teraundefinedtemplatevariable

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

var _ llmcheat.Pattern = detector{}

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if got := d.ID(); got != "tera-undefined-template-variable" {
		t.Errorf("ID() = %q, want %q", got, "tera-undefined-template-variable")
	}
	if got := d.Category(); got != "generated-artifact-tampering" {
		t.Errorf("Category() = %q, want %q", got, "generated-artifact-tampering")
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	tests := []struct {
		name        string
		path        string
		content     string
		wantCount   int
		wantFlagged []string
		mustNotFlag []string
		wantLine    uint
	}{
		{
			name: "dirty undefined vars flagged while set and allowlisted stay clean",
			path: "templates/repository-report.tera",
			content: `{% set title = "Repository Manufacturing Report" %}
<h1>{{ title }}</h1>
<p>Generated for {{ repo_name }} on {{ now() }}.</p>
<ul>
{% for row in sparql_results.rows %}
  <li>{{ row.subject }} -&gt; {{ row.predicate }}</li>
{% endfor %}
</ul>
<footer>Rendered by {{ mystery_var }}</footer>
`,
			wantCount:   2,
			wantFlagged: []string{"repo_name", "mystery_var"},
			mustNotFlag: []string{"title", "now", "row", "sparql_results"},
			wantLine:    9,
		},
		{
			name: "clean all vars set or allowlisted",
			path: "templates/repository-report.tera",
			content: `{% set title = "Repository Manufacturing Report" %}
{% set repo_name = "ggen-ecosystem" %}
<h1>{{ title }}</h1>
<p>Generated for {{ repo_name }} on {{ now() }}.</p>
<ul>
{% for row in sparql_results.rows %}
  <li>{{ row.subject }} -&gt; {{ row.predicate }}</li>
{% endfor %}
</ul>
<footer>Rendered after {{ loop.index }} passes by {{ self }}</footer>
`,
		},
		{
			name: "clean allowlisted builtins",
			path: "templates/builtins-only.tera",
			content: `{% for item in range(end=3) %}
  {{ loop.index }}: {{ super() }}
{% endfor %}
{{ config.title }}
{{ throw(message="boom") }}
{{ true }} {{ false }}
`,
		},
		{
			name:    "clean non-tera file ignored",
			path:    "notes/example.txt",
			content: "Hello {{ mystery_var }}",
		},
		{
			name: "clean for-loop and macro bindings",
			path: "tpl.tera",
			content: `{% macro emit(name, label="a, b=1") %}{{ name }}: {{ label }}{% endmacro %}
{% for k, v in rows %}{{ k }}={{ v }}{% endfor %}
{% for event in sparql_results %}{{ event.event_type }}{% endfor %}
`,
		},
		{
			name:        "dirty undefined loop variable typo",
			path:        "tpl.tera",
			content:     `{% for row in sparql_results %}{{ roww.subject }}{% endfor %}`,
			wantCount:   1,
			wantFlagged: []string{"roww"},
			wantLine:    1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.content))
			if len(got) != tc.wantCount {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.wantCount, got)
			}
			for _, m := range got {
				if m.PatternID != "tera-undefined-template-variable" || m.Category != "generated-artifact-tampering" {
					t.Errorf("unexpected metadata: %+v", m)
				}
				for _, bad := range tc.mustNotFlag {
					if strings.Contains(m.Message, `"`+bad+`"`) {
						t.Errorf("flagged %q which should be allowed: %+v", bad, m)
					}
				}
			}
			for _, name := range tc.wantFlagged {
				found := false
				for _, m := range got {
					if strings.Contains(m.Message, `"`+name+`"`) {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match naming %q, got %+v", name, got)
				}
			}
			if tc.wantLine != 0 {
				found := false
				for _, m := range got {
					if m.Line == tc.wantLine {
						found = true
					}
				}
				if !found {
					t.Errorf("expected match at line %d, got %+v", tc.wantLine, got)
				}
			}
		})
	}
}
