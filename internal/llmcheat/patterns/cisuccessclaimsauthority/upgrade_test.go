package cisuccessclaimsauthority

import "testing"

func TestUpgrade_WorkflowSoftSkipAndSetPlusE(t *testing.T) {
	t.Parallel()
	d := &detector{}

	softSkip := []byte(`jobs:
  drift:
    steps:
      - run: |
          if ! command -v ggen >/dev/null 2>&1; then
            echo "skipping"
            exit 0
          fi
`)
	if got := d.Detect(".github/workflows/wasm.yml", softSkip); len(got) != 1 {
		t.Fatalf("missing-tool soft skip want 1, got %+v", got)
	}

	setPlusE := []byte(`jobs:
  ci:
    steps:
      - run: |
          set +e
          cargo test
          exit 0
`)
	if got := d.Detect(".github/workflows/ci.yml", setPlusE); len(got) != 1 {
		t.Fatalf("set +e with exit 0 want 1, got %+v", got)
	}

	clean := []byte(`jobs:
  drift:
    steps:
      - run: |
          set -euo pipefail
          command -v ggen >/dev/null 2>&1 || { echo "missing"; exit 1; }
`)
	if got := d.Detect(".github/workflows/wasm.yml", clean); len(got) != 0 {
		t.Fatalf("fail-closed workflow falsely flagged: %+v", got)
	}
}
