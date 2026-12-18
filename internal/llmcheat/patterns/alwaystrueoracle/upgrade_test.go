package alwaystrueoracle

import "testing"

func TestUpgrade_RustDummyHooksAndBoundedNegativeControl(t *testing.T) {
	t.Parallel()
	d := detector{}

	dummy := []byte(`impl Hooks for DummyAuditHooks {
    fn verify_dealer_share_sig(&self, _share: &Share, _sig: &[u8]) -> bool {
        // if sig.len() == 64 { return false; }
        true
    }
    fn is_authorized_custodian(&self, _id: &[u8; 32]) -> bool {
        true
    }
}
`)
	if got := d.Detect("courts/affidavit-courts/tests/dudect.rs", dummy); len(got) != 2 {
		t.Fatalf("dummy hooks want 2, got %+v", got)
	}

	harness := []byte(`impl Hooks for BypassSigHooks {
    fn verify_dealer_share_sig(&self, _s: &Share, _sig: &[u8]) -> bool { true }
}
fn rw_esc_10() {
    let bypass = BypassSigHooks;
    assert_eq!(reconstruct_secret(&bypass).unwrap_err().code, ERR_DIGEST_MISMATCH);
}
`)
	if got := d.Detect("courts/affidavit-courts/tests/shamir_escrow_court.rs", harness); len(got) != 0 {
		t.Fatalf("bounded negative-control harness falsely flagged: %+v", got)
	}
}
