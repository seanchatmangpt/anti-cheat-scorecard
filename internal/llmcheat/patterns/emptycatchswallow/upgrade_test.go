package emptycatchswallow

import "testing"

func TestUpgrade_RustDiscardedSecurityResult(t *testing.T) {
	t.Parallel()
	d := detector{}

	if got := d.Detect("src/meter.rs", []byte("pub fn seal(&mut self) { let _ = self.try_seal(k, iv); }\n")); len(got) != 1 {
		t.Fatalf("discarded try_seal want 1, got %+v", got)
	}
	dropClean := []byte("impl Drop for Guard { fn drop(&mut self) { let _ = self.try_close(); } }\n")
	if got := d.Detect("src/guard.rs", dropClean); len(got) != 0 {
		t.Fatalf("Drop cleanup falsely flagged: %+v", got)
	}
}
