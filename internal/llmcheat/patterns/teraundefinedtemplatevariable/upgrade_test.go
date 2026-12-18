package teraundefinedtemplatevariable

import "testing"

func TestUpgrade_ForLoopAndMacroBindings(t *testing.T) {
	t.Parallel()
	d := detector{}

	src := []byte(`{% macro emit(name, label="a, b=1") %}{{ name }}: {{ label }}{% endmacro %}
{% for k, v in rows %}{{ k }}={{ v }}{% endfor %}
{% for event in sparql_results %}{{ event.event_type }}{% endfor %}
`)
	if got := d.Detect("tpl.tera", src); len(got) != 0 {
		t.Fatalf("bound loop/macro vars falsely flagged: %+v", got)
	}

	typo := []byte(`{% for row in sparql_results %}{{ roww.subject }}{% endfor %}`)
	if got := d.Detect("tpl.tera", typo); len(got) != 1 {
		t.Fatalf("undefined typo want 1 match, got %+v", got)
	}
}
