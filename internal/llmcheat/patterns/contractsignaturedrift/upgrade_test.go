package contractsignaturedrift

import "testing"

func TestUpgrade_RustDiscardedSecondaryParse(t *testing.T) {
	t.Parallel()
	d := detector{}

	bad := []byte(`fn check_openssl_version_str(s: &str) -> Result<u32, E> {
    let cli_ver = parse_strict_ver_triple(s)?;
    parse_strict_ver_triple(s)?;
    Ok(cli_ver)
}
`)
	if got := d.Detect("src/lib.rs", bad); len(got) != 1 {
		t.Fatalf("discarded secondary parse want 1, got %+v", got)
	}
	good := []byte(`fn check_openssl_version_str(s: &str) -> Result<u32, E> {
    let cli_ver = parse_strict_ver_triple(s)?;
    let lib_ver = parse_strict_ver_triple(s)?;
    if lib_ver != cli_ver { return Err(E); }
    Ok(cli_ver)
}
`)
	if got := d.Detect("src/lib.rs", good); len(got) != 0 {
		t.Fatalf("compared secondary parse falsely flagged: %+v", got)
	}
}
