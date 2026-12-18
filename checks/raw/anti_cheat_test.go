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
)

type antiCheatTestRepo struct {
	clients.RepoClient
	files    map[string][]byte
	errs     map[string]error
	openErrs map[string]error
}

func (r *antiCheatTestRepo) ListFiles(pred func(string) (bool, error)) ([]string, error) {
	var out []string
	for p := range r.files {
		ok, err := pred(p)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	for p := range r.errs {
		ok, err := pred(p)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	for p := range r.openErrs {
		ok, err := pred(p)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

type failingReadCloser struct {
	err error
}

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
	exact := bytes.Repeat([]byte("a"), maxAntiCheatFileBytes)
	overLimit := append(bytes.Repeat([]byte("a"), maxAntiCheatFileBytes), 'b')
	binaryOver := append([]byte{0}, bytes.Repeat([]byte("a"), maxAntiCheatFileBytes)...)

	repo := &antiCheatTestRepo{
		files: map[string][]byte{
			"docs/exact.txt":  exact,
			"docs/huge.txt":   overLimit,
			"docs/binary.txt": binaryOver,
		},
		errs: map[string]error{
			"docs/broken.txt": errors.New("simulated read failure"),
		},
		openErrs: map[string]error{
			"docs/unopenable.txt": errors.New("simulated open failure"),
		},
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
	if !sawTruncated {
		t.Errorf("expected scan-file-truncated match for docs/huge.txt, got %+v", data.Matches)
	}
	if !sawReadErr {
		t.Errorf("expected scan-file-read-error match for docs/broken.txt, got %+v", data.Matches)
	}
	if !sawOpenErr {
		t.Errorf("expected scan-file-read-error match for docs/unopenable.txt, got %+v", data.Matches)
	}
	if !sawBinarySkip {
		t.Errorf("expected scan-file-skipped-binary match for docs/binary.txt, got %+v", data.Matches)
	}
}

func TestAntiCheatScansChicagoEvidenceFormats(t *testing.T) {
	for _, path := range []string{
		"tests/fixtures/chicago.json",
		"receipts/chicago.jsonl",
		"verification/chicago.txt",
		"verification/chicago.log",
		"verification/chicago.sarif",
		".github/workflows/chicago.yml",
		"scripts/chicago.py",
	} {
		got, err := shouldScanForAntiCheat(path)
		if err != nil {
			t.Fatalf("shouldScanForAntiCheat(%q): %v", path, err)
		}
		if !got {
			t.Errorf("Chicago evidence format was not admitted for scanning: %s", path)
		}
	}
}

func TestAntiCheatStillRejectsBuildAndVendorNoise(t *testing.T) {
	for _, path := range []string{
		"vendor/fake.json",
		"target/receipt.jsonl",
		"build/output.go",
		"dist/bundle.js",
		"node_modules/fake.js",
		"packages/app/_build/dev.ex",
		"packages/app/deps/dep.ex",
		"sub/.git/config.yml",
		"sub/.claude/worktrees/w1/check.go",
	} {
		got, err := shouldScanForAntiCheat(path)
		if err != nil {
			t.Fatalf("shouldScanForAntiCheat(%q): %v", path, err)
		}
		if got {
			t.Errorf("non-subject build/vendor path unexpectedly admitted: %s", path)
		}
	}
	for _, path := range []string{
		"src/target/check.ex",
		"app/build/bench.exs",
		"lib/dist/router.go",
	} {
		got, err := shouldScanForAntiCheat(path)
		if err != nil {
			t.Fatalf("shouldScanForAntiCheat(%q): %v", path, err)
		}
		if !got {
			t.Errorf("authored subdir path unexpectedly skipped: %s", path)
		}
	}
}
