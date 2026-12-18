package silentdefaultfallbackmasksfailure

import "testing"

func TestUpgrade_RustSentinelAndBoundedReadTruncation(t *testing.T) {
	t.Parallel()
	d := detector{}

	if got := d.Detect("src/gmac.rs", []byte("compute(k, iv, aad).unwrap_or([0xFFu8; 16])\n")); len(got) != 1 {
		t.Fatalf("unwrap_or([0xFFu8; 16]) want 1, got %+v", got)
	}
	badRead := []byte(`fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    if out.len() < max_bytes { out.push(1); }
    Ok(out)
}
`)
	if got := d.Detect("src/git.rs", badRead); len(got) != 1 {
		t.Fatalf("silent truncation read_bounded want 1, got %+v", got)
	}
	goodRead := []byte(`fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut overflowed = false;
    if out.len() < max_bytes { out.push(1); } else { overflowed = true; }
    if overflowed { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "exceeded")); }
    Ok(out)
}
`)
	if got := d.Detect("src/git.rs", goodRead); len(got) != 0 {
		t.Fatalf("overflow-checked read_bounded falsely flagged: %+v", got)
	}
}
