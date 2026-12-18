package historicalreceiptpromotescurrenthead

import "testing"

func TestUpgrade_RetractedBenchAndStaleSeal(t *testing.T) {
	t.Parallel()
	d := &detector{}

	if got := d.Detect("receipts/affidavit_v26_12_18_5phase_seal.toml", []byte("[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n")); len(got) != 1 {
		t.Fatalf("unflagged bench keys want 1, got %+v", got)
	}
	clean := []byte("status = \"SUPERSEDED_HISTORICAL\"\nsuperseded_by = \"receipts/phase0.toml\"\nbench_retracted = true\n[measured]\nbench_total_us = 351\nbench_p50_ns = 333\n")
	if got := d.Detect("receipts/affidavit_v26_12_18_5phase_seal.toml", clean); len(got) != 0 {
		t.Fatalf("flagged superseded seal falsely flagged: %+v", got)
	}
	if got := d.Detect("receipts/affidavit_v26_12_18_old_seal.toml", []byte("version = \"26.12.8\"\n")); len(got) != 1 {
		t.Fatalf("unmarked stale seal version mismatch want 1, got %+v", got)
	}
}
