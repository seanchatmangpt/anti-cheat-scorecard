// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package raw

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/ossf/scorecard/v5/checker"
	"github.com/ossf/scorecard/v5/clients"
	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

type antiCheatTestRepo struct {
	clients.RepoClient
	files    map[string][]byte
	errs     map[string]error
	openErrs map[string]error
}

func (r *antiCheatTestRepo) ListFiles(pred func(string) (bool, error)) ([]string, error) {
	var out []string
	add := func(p string) error {
		ok, err := pred(p)
		if err != nil {
			return err
		}
		if ok {
			out = append(out, p)
		}
		return nil
	}
	for p := range r.files {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	for p := range r.errs {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	for p := range r.openErrs {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type failingReadCloser struct{ err error }

func (f failingReadCloser) Read([]byte) (int, error) { return 0, f.err }
func (f failingReadCloser) Close() error             { return nil }

func (r *antiCheatTestRepo) GetFileReader(filename string) (io.ReadCloser, error) {
	if err, ok := r.openErrs[filename]; ok {
		return nil, err
	}
	if err, ok := r.errs[filename]; ok {
		return failingReadCloser{err: err}, nil
	}
	return io.NopCloser(bytes.NewReader(r.files[filename])), nil
}

func TestAntiCheat_TruncationAndReadErrorSurfaced(t *testing.T) {
	t.Parallel()
	exact := bytes.Repeat([]byte("a"), maxAntiCheatFileBytes)
	overLimit := append(bytes.Repeat([]byte("a"), maxAntiCheatFileBytes), 'b')
	binaryOver := append([]byte{0}, bytes.Repeat([]byte("a"), maxAntiCheatFileBytes)...)

	repo := &antiCheatTestRepo{
		files: map[string][]byte{
			"docs/exact.txt":  exact,
			"docs/huge.txt":   overLimit,
			"docs/binary.txt": binaryOver,
		},
		errs:     map[string]error{"docs/broken.txt": errors.New("simulated read failure")},
		openErrs: map[string]error{"docs/unopenable.txt": errors.New("simulated open failure")},
	}

	data, err := AntiCheat(&checker.CheckRequest{RepoClient: repo})
	if err != nil {
		t.Fatalf("AntiCheat returned unexpected error: %v", err)
	}

	var sawTruncated, sawReadErr, sawOpenErr, sawBinarySkip bool
	for _, m := range data.Matches {
		switch m.Path {
		case "docs/exact.txt":
			if m.PatternID == "scan-file-truncated" {
				t.Errorf("exact maxAntiCheatFileBytes file falsely flagged as truncated: %+v", m)
			}
		case "docs/binary.txt":
			if m.PatternID == "scan-file-truncated" {
				t.Errorf("binary file falsely flagged as truncated: %+v", m)
			}
			if m.PatternID == "scan-file-skipped-binary" && m.Category == "governed-execution-integrity" && m.Severity == "low" {
				sawBinarySkip = true
			}
		case "docs/huge.txt":
			if m.PatternID == "scan-file-truncated" && m.Category == "governed-execution-integrity" {
				sawTruncated = true
			}
		case "docs/broken.txt":
			if m.PatternID == "scan-file-read-error" && m.Category == "governed-execution-integrity" {
				sawReadErr = true
			}
		case "docs/unopenable.txt":
			if m.PatternID == "scan-file-read-error" && m.Category == "governed-execution-integrity" && m.Severity == "low" {
				sawOpenErr = true
			}
		}
	}
	for name, ok := range map[string]bool{
		"scan-file-truncated (docs/huge.txt)":         sawTruncated,
		"scan-file-read-error (docs/broken.txt)":      sawReadErr,
		"scan-file-read-error (docs/unopenable.txt)":  sawOpenErr,
		"scan-file-skipped-binary (docs/binary.txt)":  sawBinarySkip,
	} {
		if !ok {
			t.Errorf("missing expected match %s; got %+v", name, data.Matches)
		}
	}
}

func TestAntiCheat_CrossFileWorkspaceAndSealKeys(t *testing.T) {
	t.Parallel()
	const (
		cargoTOML = `[workspace]
members = ["affidavit-core", "crates/affidavit-cli"]
`
		tpl = `[projection_seal]
manifest_body_sha512 = "{{ manifest_body_sha512 }}"
graphlaw_rules_sha512 = "{{ graphlaw_rules_sha512 }}"
`
	)
	tests := []struct {
		name      string
		workflow  string
		verifier  string
		wantCount int
	}{
		{
			name: "dirty: omitted workspace member and unverified seal key",
			workflow: `on:
  push:
    paths:
      - "affidavit-core/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --workspace
`,
			verifier:  `let _ = kv.get("manifest_body_sha512");`,
			wantCount: 2,
		},
		{
			name: "clean: all workspace members covered and all seal keys verified",
			workflow: `on:
  push:
    paths:
      - "affidavit-core/**"
      - "crates/affidavit-cli/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --workspace
`,
			verifier:  `let _ = kv.get("manifest_body_sha512"); let _ = kv.get("graphlaw_rules_sha512");`,
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := &antiCheatTestRepo{
				files: map[string][]byte{
					"Cargo.toml":               []byte(cargoTOML),
					".github/workflows/ci.yml": []byte(tc.workflow),
					"templates/m.toml.tera":    []byte(tpl),
					"src/verify.rs":            []byte(tc.verifier),
				},
			}
			data, err := AntiCheat(&checker.CheckRequest{RepoClient: repo})
			if err != nil {
				t.Fatalf("AntiCheat returned unexpected error: %v", err)
			}
			var got []checker.AntiCheatMatch
			for _, m := range data.Matches {
				if m.PatternID == "workspace-member-bypassed-by-ci-paths" || m.PatternID == "declared-seal-key-never-verified" {
					got = append(got, m)
				}
			}
			if len(got) != tc.wantCount {
				t.Fatalf("got %d cross-file matches, want %d: %+v", len(got), tc.wantCount, got)
			}
			for _, m := range got {
				if m.Severity != string(llmcheat.SeverityHigh) {
					t.Errorf("expected high severity, got %+v", m)
				}
			}
		})
	}
}

func TestShouldScanForAntiCheat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want bool
	}{
		// Evidence and source formats admitted.
		{"tests/fixtures/chicago.json", true},
		{"receipts/chicago.json", true},
		{"receipts/chicago.jsonl", true},
		{"evidence/run.log", true},
		{"evidence/summary.txt", true},
		{"verification/chicago.txt", true},
		{"verification/chicago.log", true},
		{"verification/chicago.sarif", true},
		{"results/findings.sarif", true},
		{"docs/status.md", true},
		{".github/workflows/chicago.yml", true},
		{"scripts/chicago.py", true},
		{".claude/settings.json", true},
		// Authored subdirs whose basename happens to match build/target/dist.
		{"src/target/check.ex", true},
		{"app/build/bench.exs", true},
		{"lib/dist/router.go", true},
		// Non-subject noise rejected.
		{"vendor/fake.json", false},
		{"vendor/evidence/run.log", false},
		{"target/receipt.jsonl", false},
		{"build/output.go", false},
		{"dist/bundle.js", false},
		{"node_modules/fake.js", false},
		{"node_modules/report.json", false},
		{"artifacts/image.png", false},
		{"packages/app/_build/dev.ex", false},
		{"packages/app/deps/dep.ex", false},
		{"sub/.git/config.yml", false},
		{".claude/worktrees/session-1/src/main.go", false},
		{".claude/worktrees/session-1/vendor/ggen/pack.toml", false},
		{"nested/.claude/worktrees/old/check.py", false},
		{"sub/.claude/worktrees/w1/check.go", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			got, err := shouldScanForAntiCheat(tt.path)
			if err != nil {
				t.Fatalf("shouldScanForAntiCheat(%q): %v", tt.path, err)
			}
			if got != tt.want {
				t.Fatalf("shouldScanForAntiCheat(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
