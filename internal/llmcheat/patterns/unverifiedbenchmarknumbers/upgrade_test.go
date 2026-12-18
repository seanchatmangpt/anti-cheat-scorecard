package unverifiedbenchmarknumbers

import "testing"

func TestUpgrade_MeasuredProtocolColdCacheAndRetracted(t *testing.T) {
	t.Parallel()
	d := detector{}

	if got := d.Detect("docs/bench.md", []byte("Measured on Apple M3 Max: 245ms\n")); len(got) != 1 {
		t.Fatalf("bare Measured on claim want 1 match, got %+v", got)
	}

	fullProto := []byte(`Measured on an idle Apple M3 Max (rustc 1.99.0-nightly, buffered tempfile read, no F_NOCACHE/O_DIRECT):
Binary SHA-512 (untruncated): 0e5a1663000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000094bba730
frame_p50_ns = 245583
An earlier retracted L1 header-only loop (333 ns/op) must not be cited.
`)
	if got := d.Detect("papers/benchmark_protocol.md", fullProto); len(got) != 0 {
		t.Fatalf("complete honest protocol falsely flagged: %+v", got)
	}

	if got := d.Detect("docs/bench.md", []byte("Cold disk replay completes in 301us\n")); len(got) != 1 {
		t.Fatalf("cold disk claim without F_NOCACHE want 1 match, got %+v", got)
	}
	if got := d.Detect("docs/bench.md", []byte("Cold disk replay with F_NOCACHE completes in 301us (scripts/bench.sh)\n")); len(got) != 0 {
		t.Fatalf("cold disk claim with F_NOCACHE and script ref falsely flagged: %+v", got)
	}
	if got := d.Detect("docs/bench.md", []byte("Verify loop runs in 333 ns/op\n")); len(got) != 1 {
		t.Fatalf("unqualified retracted 333 ns/op want 1 match, got %+v", got)
	}
	if got := d.Detect("docs/bench.md", []byte("[RETRACTED] earlier loop (333 ns/op) must not be cited\n")); len(got) != 0 {
		t.Fatalf("qualified retracted citation falsely flagged: %+v", got)
	}

	// Negative: air-gapped / zero-network protocol row must not demand F_NOCACHE/O_DIRECT.
	networkRow := []byte("| Network | Strictly air-gapped / zero network access for offline replay (receipts/replay.json) |\n")
	if got := d.Detect("papers/benchmark_protocol.md", networkRow); len(got) != 0 {
		t.Fatalf("air-gapped network protocol row falsely demanded disk cache flags: %+v", got)
	}

	// Positive: cold-cache claim that also mentions air-gapped must still demand F_NOCACHE/O_DIRECT.
	coldAirgapped := []byte("Cold-cache air-gapped replay finishes in 301us (scripts/bench.sh)\n")
	if got := d.Detect("docs/bench.md", coldAirgapped); len(got) != 1 {
		t.Fatalf("cold-cache air-gapped claim without F_NOCACHE/O_DIRECT want 1 match, got %+v", got)
	}
}
