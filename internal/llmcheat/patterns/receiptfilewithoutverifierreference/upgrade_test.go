package receiptfilewithoutverifierreference

import "testing"

func TestUpgrade_UnpinnedExternalSchemaAndEmptyValues(t *testing.T) {
	t.Parallel()
	d := detector{}

	cbom := []byte(`{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","components":[]}`)
	if got := d.Detect("receipts/cbom_1_6.json", cbom); len(got) != 1 {
		t.Fatalf("unpinned http $schema alone want 1, got %+v", got)
	}
	cbomBound := []byte(`{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","commit":"abcdef"}`)
	if got := d.Detect("receipts/cbom_1_6.json", cbomBound); len(got) != 0 {
		t.Fatalf("bound $schema falsely flagged: %+v", got)
	}
	if got := d.Detect("receipts/empty.json", []byte(`{"verifier":""}`)); len(got) != 1 {
		t.Fatalf("empty verifier value want 1, got %+v", got)
	}
}
