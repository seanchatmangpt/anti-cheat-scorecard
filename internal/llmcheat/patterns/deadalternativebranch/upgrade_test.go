package deadalternativebranch

import "testing"

func TestUpgrade_RustLifetimeSwallowingScanner(t *testing.T) {
	t.Parallel()
	d := detector{}

	bad := []byte("if b == b'\\'' { in_sq = true; i += 1; continue; }\n")
	if got := d.Detect("src/scan.rs", bad); len(got) != 1 {
		t.Fatalf("lifetime-swallowing scanner want 1, got %+v", got)
	}
	good := []byte("if b == b'\\'' { if bytes.get(i + 2) == Some(&b'\\'') { i += 3; continue; } }\n")
	if got := d.Detect("src/scan.rs", good); len(got) != 0 {
		t.Fatalf("guarded char scanner falsely flagged: %+v", got)
	}
}
