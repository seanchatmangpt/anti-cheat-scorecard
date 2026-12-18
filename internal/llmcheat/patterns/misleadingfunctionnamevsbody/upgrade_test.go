package misleadingfunctionnamevsbody

import "testing"

func TestUpgrade_RustLifetimeDoesNotSwallowBody(t *testing.T) {
	t.Parallel()
	d := detector{}

	src := []byte("pub fn verify_slice<'a>(x: &'a str) -> &'static str { x }\n")
	if got := d.Detect("src/lib.rs", src); len(got) != 1 {
		t.Fatalf("lifetime-bearing hollow verify_slice want 1, got %+v", got)
	}
}
