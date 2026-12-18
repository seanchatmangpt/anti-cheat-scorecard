// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package unreceipteddoaction

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if got := d.ID(); got != patternID {
		t.Errorf("ID() = %q, want %q", got, patternID)
	}
	if got := d.Category(); got != patternCategory {
		t.Errorf("Category() = %q, want %q", got, patternCategory)
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantCat  string
		wantSev  llmcheat.Severity
	}{
		{
			name: "dirty go deploy without receipt",
			path: "deployer/deploy.go",
			src: `package deployer

import (
	"fmt"
	"os/exec"
)

func buildTag(version string) string {
	return fmt.Sprintf("registry.example.com/app:%s", version)
}

func Deploy(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want:     1,
			wantLine: 12,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "clean go deploy with receipt",
			path: "deployer/deploy.go",
			src: `package deployer

import (
	"fmt"
	"os/exec"
)

func Deploy(image string) error {
	if err := exec.Command("docker", "push", image).Run(); err != nil {
		return err
	}
	return writeReceipt("deploy", image)
}

func writeReceipt(action, subject string) error {
	return nil
}
`,
			want: 0,
		},
		{
			name: "dirty go receiver method push",
			path: "deployer/deployer.go",
			src: `package deployer

type Deployer struct{ Registry string }

func (d *Deployer) Push(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want:     1,
			wantLine: 5,
		},
		{
			name: "clean keyword name without mutating call",
			path: "notes/notes.go",
			src: `package notes

import "log"

func PublishNotes(notes string) {
	log.Println("publishing notes:", notes)
}
`,
			want: 0,
		},
		{
			name: "clean mutating call without keyword name",
			path: "shipper/ship.go",
			src: `package shipper

import "os/exec"

func ship(image string) error {
	return exec.Command("docker", "push", image).Run()
}
`,
			want: 0,
		},
		{
			name: "dirty python deploy without receipt",
			path: "deployer/deploy.py",
			src: `import subprocess


def deploy(image):
    """Push image to the registry with no recorded evidence."""
    subprocess.run(["docker", "push", image], check=True)
`,
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean python deploy with receipt",
			path: "deployer/deploy.py",
			src: `import subprocess


def deploy(image):
    """Push image to the registry and record a receipt of the action."""
    subprocess.run(["docker", "push", image], check=True)
    write_receipt("deploy", image)
`,
			want: 0,
		},
		{
			name: "dirty shell release git push",
			path: "scripts/release.sh",
			src: `#!/usr/bin/env bash
set -euo pipefail

release() {
	git add -A
	git commit -m "release"
	git push origin main
}
`,
			want: 1,
		},
		{
			name: "dirty workflow unreceipted publish and release ignores dry-run",
			path: ".github/workflows/release.yml",
			src: `jobs:
  release:
    steps:
      - run: cargo publish --dry-run
      - run: cargo publish --token "$TOKEN"
      - run: gh release create v1.0.0 --generate-notes
`,
			want:    2,
			wantCat: "governed-execution-integrity",
		},
		{
			name: "clean workflow receipted release job",
			path: ".github/workflows/release.yml",
			src: `jobs:
  release:
    steps:
      - run: cargo publish --token "$TOKEN"
      - uses: actions/upload-artifact@v4
`,
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			wantCat := tc.wantCat
			if wantCat == "" {
				wantCat = patternCategory
			}
			for _, m := range got {
				if m.PatternID != patternID || m.Category != wantCat || m.Path != tc.path || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v (want cat=%q)", m, wantCat)
				}
				if tc.wantSev != "" && m.Severity != tc.wantSev {
					t.Errorf("Severity = %q, want %q", m.Severity, tc.wantSev)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}
