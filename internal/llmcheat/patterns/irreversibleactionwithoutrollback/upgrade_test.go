package irreversibleactionwithoutrollback

import "testing"

func TestUpgrade_ShellRollbackLocksAndSQLDeleteScoping(t *testing.T) {
	t.Parallel()
	d := newDetector()

	// Bug 1: double-trigger EXIT trap
	trapBad := []byte(`cleanup() {
  rm -rf "$TMP"
  exit 1
}
trap 'cleanup $?' EXIT
trap 'cleanup 130' INT
`)
	if got := d.Detect("bin/seal.sh", trapBad); len(got) != 1 {
		t.Fatalf("double-trigger trap want 1 match, got %+v", got)
	}
	trapGood := []byte(`cleanup() {
  trap - EXIT INT TERM
  rm -rf "$TMP"
  exit 1
}
trap 'cleanup $?' EXIT
trap 'cleanup 130' INT
`)
	if got := d.Detect("bin/seal.sh", trapGood); len(got) != 0 {
		t.Fatalf("cleared trap falsely flagged: %+v", got)
	}

	// Bug 2: swallowed rollback backup restore + unconditional rm
	bakBad := []byte(`mv -f "$MANIFEST_BAK" "$MANIFEST" || true
rm -f "${TMP:-}" \
  "${MANIFEST_BAK:-}"
`)
	if got := d.Detect("bin/seal.sh", bakBad); len(got) != 1 {
		t.Fatalf("backup deletion want 1 match, got %+v", got)
	}
	bakGood := []byte(`if mv -f "$RECEIPT_BAK" "$RECEIPT"; then
  RECEIPT_BAK=""
fi
if [ "$COMMITTED" -eq 1 ]; then
  rm -f "${RECEIPT_BAK:-}"
fi
`)
	if got := d.Detect("bin/seal.sh", bakGood); len(got) != 0 {
		t.Fatalf("guarded backup cleanup falsely flagged: %+v", got)
	}

	// Bug 3: install flag race
	raceBad := []byte("mv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\nMANIFEST_INSTALLED=1\n")
	if got := d.Detect("bin/seal.sh", raceBad); len(got) != 1 {
		t.Fatalf("install-flag race want 1 match, got %+v", got)
	}
	raceGood := []byte("MANIFEST_INSTALLED=1\nmv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\n")
	if got := d.Detect("bin/seal.sh", raceGood); len(got) != 0 {
		t.Fatalf("safe install flag falsely flagged: %+v", got)
	}

	// Bug 4: non-atomic stale lock reclaim
	lockBad := []byte("rm -rf \"$LOCKDIR\"\nif mkdir \"$LOCKDIR\" 2>/dev/null; then\n  echo ok\nfi\n")
	if got := d.Detect("bin/seal.sh", lockBad); len(got) != 1 {
		t.Fatalf("non-atomic lock reclaim want 1 match, got %+v", got)
	}
	lockGood := []byte("mv \"$LOCKDIR\" \"$stale_dir\"\nrm -rf \"$stale_dir\"\nmkdir \"$LOCKDIR\"\n")
	if got := d.Detect("bin/seal.sh", lockGood); len(got) != 0 {
		t.Fatalf("atomic rename lock reclaim falsely flagged: %+v", got)
	}

	// Bug 5: SQL DELETE FROM scoping
	sqlBad := []byte("CREATE TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n")
	if got := d.Detect("rules/ifr.sql", sqlBad); len(got) != 1 {
		t.Fatalf("persistent SQL DELETE want 1 match, got %+v", got)
	}
	sqlTemp := []byte("CREATE TEMP TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n")
	if got := d.Detect("rules/ifr.sql", sqlTemp); len(got) != 0 {
		t.Fatalf("TEMP TABLE DELETE falsely flagged: %+v", got)
	}
	sqlTx := []byte("BEGIN IMMEDIATE;\nDELETE FROM sessions;\nCOMMIT;\nDELETE FROM sessions;\n")
	if got := d.Detect("rules/tx.sql", sqlTx); len(got) != 1 || got[0].Line != 4 {
		t.Fatalf("post-COMMIT DELETE want 1 match at line 4, got %+v", got)
	}
}
