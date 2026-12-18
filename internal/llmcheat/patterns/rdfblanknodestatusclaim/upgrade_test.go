package rdfblanknodestatusclaim

import "testing"

func TestUpgrade_SQLLikeWildcardAndPrefixLineSkip(t *testing.T) {
	t.Parallel()
	d := detector{}

	sqlBad := []byte("SELECT * FROM q WHERE s LIKE '_:%' OR (term_kind = 'bnode' AND o LIKE '_:%');\n")
	if got := d.Detect("rules/ifr.sql", sqlBad); len(got) != 2 {
		t.Fatalf("SQL LIKE '_:%%' want 2, got %+v", got)
	}
	sqlGood := []byte("SELECT * FROM q WHERE SUBSTR(s, 1, 2) = '_:' OR term_kind = 'bnode';\n")
	if got := d.Detect("rules/ifr.sql", sqlGood); len(got) != 0 {
		t.Fatalf("SUBSTR SQL falsely flagged: %+v", got)
	}
	rsBad := []byte("if !outside.starts_with('@') && outside.contains(\"_:\") { return Err(E880); }\n")
	if got := d.Detect("src/lib.rs", rsBad); len(got) != 1 {
		t.Fatalf("Rust @-skip bypass want 1, got %+v", got)
	}
	rsGood := []byte("for stmt in outside.split('.') {\n  if !stmt.starts_with('@') && stmt.contains(\"_:\") { return Err(E880); }\n}\n")
	if got := d.Detect("src/lib.rs", rsGood); len(got) != 0 {
		t.Fatalf("split-then-check Rust falsely flagged: %+v", got)
	}
}
