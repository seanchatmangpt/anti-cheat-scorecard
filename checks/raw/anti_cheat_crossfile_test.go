package raw

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestCrossFile_WorkspacePathsAndSealKeys(t *testing.T) {
	t.Parallel()
	xf := &crossFileInputs{
		rootCargoTOML: []byte(`[workspace]
members = ["affidavit-core", "crates/affidavit-cli"]
`),
		workflows: map[string][]byte{
			".github/workflows/rust.yml": []byte(`on:
  push:
    paths:
      - "affidavit-core/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --workspace
`),
		},
		templates: map[string][]byte{
			"templates/m.toml.tera": []byte(`[projection_seal]
manifest_body_sha512 = "{{ manifest_body_sha512 }}"
graphlaw_rules_sha512 = "{{ graphlaw_rules_sha512 }}"
`),
		},
		verifiedKeys: map[string]bool{
			"manifest_body_sha512": true,
		},
	}

	matches := checkCrossFile(xf)
	if len(matches) != 2 {
		t.Fatalf("want 2 cross-file matches, got %+v", matches)
	}
	if matches[0].PatternID != "workspace-member-bypassed-by-ci-paths" || matches[0].Severity != string(llmcheat.SeverityHigh) {
		t.Errorf("unexpected match[0]: %+v", matches[0])
	}
	if matches[1].PatternID != "declared-seal-key-never-verified" || matches[1].Severity != string(llmcheat.SeverityHigh) {
		t.Errorf("unexpected match[1]: %+v", matches[1])
	}
}
