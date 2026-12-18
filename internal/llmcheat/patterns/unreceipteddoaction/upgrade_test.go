package unreceipteddoaction

import "testing"

func TestUpgrade_WorkflowUnreceiptedPublishAndRelease(t *testing.T) {
	t.Parallel()
	d := detector{}

	wf := []byte(`jobs:
  release:
    steps:
      - run: cargo publish --dry-run
      - run: cargo publish --token "$TOKEN"
      - run: gh release create v1.0.0 --generate-notes
`)
	if got := d.Detect(".github/workflows/release.yml", wf); len(got) != 2 {
		t.Fatalf("unreceipted publish+release (ignoring dry-run) want 2, got %+v", got)
	}

	clean := []byte(`jobs:
  release:
    steps:
      - run: cargo publish --token "$TOKEN"
      - uses: actions/upload-artifact@v4
`)
	if got := d.Detect(".github/workflows/release.yml", clean); len(got) != 0 {
		t.Fatalf("receipted release job falsely flagged: %+v", got)
	}
}
