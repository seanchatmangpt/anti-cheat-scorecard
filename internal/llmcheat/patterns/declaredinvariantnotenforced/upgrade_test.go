package declaredinvariantnotenforced

import "testing"

func TestUpgrade_OptionalSealHashAndLineWideSuppression(t *testing.T) {
	t.Parallel()
	d := detector{}

	opt := []byte(`if let Some(body_raw) = kv.get("projection_seal.manifest_body_sha512") { verify(body_raw)?; }`)
	if got := d.Detect("src/lib.rs", opt); len(got) != 1 {
		t.Fatalf("optional seal hash lookup want 1, got %+v", got)
	}
	supp := []byte(`if ll.contains("[target]") && (ll.contains("x") || ll.contains("must not")) {
    continue;
}
`)
	if got := d.Detect("src/lib.rs", supp); len(got) != 1 {
		t.Fatalf("line-wide suppression want 1, got %+v", got)
	}
	clean := []byte(`let body_raw = kv.get("projection_seal.manifest_body_sha512").ok_or(RefusalCode::E811)?;`)
	if got := d.Detect("src/lib.rs", clean); len(got) != 0 {
		t.Fatalf("required seal hash falsely flagged: %+v", got)
	}
}
