package skippedtestpresentedpassing

import "testing"

func TestUpgrade_RunnerOKIgnoredAndCfgAttrIgnore(t *testing.T) {
	t.Parallel()
	d := &detector{}

	if got := d.Detect("run.log", []byte("affidavit-courts OK: passed=38 failed=0 ignored=2\n")); len(got) != 1 {
		t.Fatalf("OK with ignored=2 want 1, got %+v", got)
	}
	if got := d.Detect("bin/seal.sh", []byte("echo \"OK: passed=$P failed=$F ignored=$IGNORED_N\"\n")); len(got) != 1 {
		t.Fatalf("unguarded OK with ignored=$IGNORED_N want 1, got %+v", got)
	}
	guarded := []byte("if [ \"$IGNORED_N\" -gt 0 ]; then\n  echo \"PARTIAL: passed=$P ignored=$IGNORED_N\"\nelse\n  echo \"OK: passed=$P ignored=$IGNORED_N\"\nfi\n")
	if got := d.Detect("bin/seal.sh", guarded); len(got) != 0 {
		t.Fatalf("guarded PARTIAL runner falsely flagged: %+v", got)
	}
	if got := d.Detect("tests/a.rs", []byte("#[cfg_attr(debug_assertions, ignore)]\n#[test]\nfn f() {}\n")); len(got) != 1 {
		t.Fatalf("bare cfg_attr ignore want 1, got %+v", got)
	}
}
