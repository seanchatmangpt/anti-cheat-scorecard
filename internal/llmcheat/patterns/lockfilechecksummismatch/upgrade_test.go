package lockfilechecksummismatch

import "testing"

func TestUpgrade_MultiVersionAndHeaderScoping(t *testing.T) {
	t.Parallel()
	d := detector{}

	multiVer := []byte(`version = 4

[[package]]
name = "bitflags"
version = "1.3.2"
checksum = "bef38d45163c2f1dde094a7dfd33ccf595c92905c8f8f4fdc18d06fb1037718a"

[[package]]
name = "bitflags"
version = "2.13.0"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
`)
	if got := d.Detect("Cargo.lock", multiVer); len(got) != 0 {
		t.Fatalf("multi-version crates falsely flagged: %+v", got)
	}

	sameVerConflict := []byte(`[[package]]
name = "bitflags"
version = "2.13.0"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "bitflags"
version = "2.13.0"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
`)
	if got := d.Detect("Cargo.lock", sameVerConflict); len(got) != 1 {
		t.Fatalf("same-version conflict want 1 match, got %+v", got)
	}

	jsonVerFirst := []byte(`[
  {
    "version": "1.0.0",
    "name": "pkg",
    "digest": "1111111111111111111111111111111111111111111111111111111111111111"
  },
  {
    "version": "2.0.0",
    "name": "pkg",
    "digest": "2222222222222222222222222222222222222222222222222222222222222222"
  }
]`)
	if got := d.Detect("lock.json", jsonVerFirst); len(got) != 0 {
		t.Fatalf("JSON version-before-name falsely flagged: %+v", got)
	}
}
