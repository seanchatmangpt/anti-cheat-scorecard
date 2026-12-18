package receiptfilewithoutverifierreference

import "testing"

func TestUpgrade_UnpinnedExternalSchemaAndEmptyValues(t *testing.T) {
	t.Parallel()
	d := detector{}

	unpinned := []byte(`{"$schema":"http://example.org/schema/receipt.json","status":"PARTIAL_ALIVE"}`)
	if got := d.Detect("receipts/unpinned.json", unpinned); len(got) != 1 {
		t.Fatalf("unpinned http $schema alone want 1, got %+v", got)
	}
	bound := []byte(`{"$schema":"http://example.org/schema/receipt.json","commit":"abcdef"}`)
	if got := d.Detect("receipts/bound.json", bound); len(got) != 0 {
		t.Fatalf("bound $schema falsely flagged: %+v", got)
	}
	if got := d.Detect("receipts/empty.json", []byte(`{"verifier":""}`)); len(got) != 1 {
		t.Fatalf("empty verifier value want 1, got %+v", got)
	}
}

func TestUpgrade_CycloneDXAndSupersededHistoricalTombstone(t *testing.T) {
	t.Parallel()
	d := detector{}

	// Negative: CycloneDX CBOM inventory with bomFormat: "CycloneDX" is not a Gall receipt.
	cbom := []byte(`{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	if got := d.Detect("receipts/cbom_v26_12_18_cyclonedx_1_6.json", cbom); len(got) != 0 {
		t.Fatalf("CycloneDX CBOM inventory falsely flagged: %+v", got)
	}

	// Negative: CycloneDX filename with specVersion + components.
	cbomByName := []byte(`{"specVersion":"1.7","components":[]}`)
	if got := d.Detect("receipts/inventory_cyclonedx_1_7.json", cbomByName); len(got) != 0 {
		t.Fatalf("CycloneDX-named BOM inventory falsely flagged: %+v", got)
	}

	// Positive: spoofed cyclonedx filename containing only a receipt claim must still flag.
	spoofed := []byte(`{"status":"ALIVE"}`)
	if got := d.Detect("receipts/cyclonedx_spoof.json", spoofed); len(got) != 1 {
		t.Fatalf("spoofed cyclonedx receipt without BOM fields want 1, got %+v", got)
	}

	// Negative: retired SUPERSEDED_HISTORICAL TOML tombstone receipt.
	tombstoneTOML := []byte(`[seal]
status = "SUPERSEDED_HISTORICAL"
superseded_by = "receipts/affidavit_v26_12_18_phase0_seal.toml"
standing = "PARTIAL_ALIVE"
ga_eligible = false
`)
	if got := d.Detect("receipts/affidavit_v26_12_18_5phase_seal.toml", tombstoneTOML); len(got) != 0 {
		t.Fatalf("SUPERSEDED_HISTORICAL TOML tombstone falsely flagged: %+v", got)
	}

	// Positive: tombstone cannot launder active ALIVE or ga_eligible = true.
	badTombstoneTOML := []byte(`[seal]
status = "SUPERSEDED_HISTORICAL"
standing = "ALIVE"
ga_eligible = true
`)
	if got := d.Detect("receipts/bad_tombstone.toml", badTombstoneTOML); len(got) != 1 {
		t.Fatalf("tombstone claiming ALIVE/ga_eligible=true want 1, got %+v", got)
	}

	// Negative: retired SUPERSEDED_HISTORICAL JSON tombstone.
	tombstoneJSON := []byte(`{"status":"SUPERSEDED_HISTORICAL","superseded_by":"receipts/new.json","ga_eligible":false}`)
	if got := d.Detect("receipts/old.json", tombstoneJSON); len(got) != 0 {
		t.Fatalf("SUPERSEDED_HISTORICAL JSON tombstone falsely flagged: %+v", got)
	}

	// Positive: JSON tombstone claiming ALIVE must still flag.
	badTombstoneJSON := []byte(`{"status":"SUPERSEDED_HISTORICAL","standing":"ALIVE"}`)
	if got := d.Detect("receipts/bad_old.json", badTombstoneJSON); len(got) != 1 {
		t.Fatalf("JSON tombstone claiming ALIVE want 1, got %+v", got)
	}
}
