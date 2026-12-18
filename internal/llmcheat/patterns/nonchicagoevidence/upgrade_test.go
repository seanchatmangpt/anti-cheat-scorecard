package nonchicagoevidence

import "testing"

func TestUpgrade_DiscardedSafetyRawTomlAndDisasmReZero(t *testing.T) {
	t.Parallel()
	d := newDetector()

	if got := d.Detect("tests/artifact_court.rs", []byte("let _ = check_wasm_limits(bytes.len(), 0);\n")); len(got) != 1 {
		t.Fatalf("discarded safety check want 1, got %+v", got)
	}
	if got := d.Detect("tests/warm.rs", []byte("// Warm-up (uncounted).\nlet _ = check_wasm_limits(4, 0);\n")); len(got) != 0 {
		t.Fatalf("warm-up falsely flagged: %+v", got)
	}
	if got := d.Detect("tests/deny.rs", []byte("let deny = fs::read_to_string(\"deny.toml\")?;\nassert!(deny.contains(\"crate = \\\"blake3\\\"\"));\n")); len(got) != 1 {
		t.Fatalf("raw deny.toml substring check want 1, got %+v", got)
	}
	reZeroBad := []byte(`RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|xor\s+%e[a-z]+,\s*%e[a-z]+|rep\s+stos)\b', re.I)`)
	if got := d.Detect("bin/check_shamir_ct_disasm.sh", reZeroBad); len(got) != 1 {
		t.Fatalf("RE_ZERO with xor %%eax want 1, got %+v", got)
	}
	reZeroGood := []byte(`RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|rep\s+stos|bl\s+.*zeroize_bytes)\b', re.I)`)
	if got := d.Detect("bin/check_shamir_ct_disasm.sh", reZeroGood); len(got) != 0 {
		t.Fatalf("clean RE_ZERO falsely flagged: %+v", got)
	}
}
