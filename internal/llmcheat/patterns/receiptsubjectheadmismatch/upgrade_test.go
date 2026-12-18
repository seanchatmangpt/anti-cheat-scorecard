package receiptsubjectheadmismatch

import "testing"

func TestUpgrade_SealedInputsDirtyAndParentHead(t *testing.T) {
	t.Parallel()
	d := &detector{}
	shaA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	if got := d.Detect("receipts/seal.toml", []byte("parent_committed_head = \""+shaA+"\"\nbase_head = \""+shaB+"\"\n")); len(got) != 1 {
		t.Fatalf("parent_committed_head != base_head want 1, got %+v", got)
	}
	if got := d.Detect("receipts/seal.toml", []byte("parent_committed_head = \""+shaA+"\"\nbase_head = \""+shaA+"\"\nsealed_inputs_differ_from_head = true\n")); len(got) != 1 {
		t.Fatalf("sealed_inputs_differ_from_head=true want 1, got %+v", got)
	}
	if got := d.Detect("receipts/dod.json", []byte(`{"git":{"dirty":true,"head":"`+shaA+`","working_tree_dirty_entries":588}}`)); len(got) != 1 {
		t.Fatalf("working_tree_dirty_entries=588 want 1, got %+v", got)
	}
	if got := d.Detect("receipts/dod.json", []byte(`{"git":{"dirty":false,"head":"`+shaA+`","working_tree_dirty_entries":0}}`)); len(got) != 0 {
		t.Fatalf("clean receipt falsely flagged: %+v", got)
	}
}
