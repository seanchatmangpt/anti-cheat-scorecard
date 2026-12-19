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

package lockfilechecksummismatch

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

const (
	sha256A = "c0e513ac279d1b740000c29cd5703994027d85bf355bddcea8c972502840c7e7"
	sha256B = "3646554da874516a8f8996fb6e6f93403daf4dceb300c46bf10c3a9068f56b9e"
	sha1A   = "26020150486c2658b308e3f338c685bbce2c85ab"
	sha1B   = "ff1feb3d6eb7a8f0e36a5eab925b5448c852885e"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	if d.ID() != "lockfile-checksum-mismatch" || d.Category() != "generated-artifact-tampering" {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	overlong := append(append([]byte("# header\n"), bytes.Repeat([]byte("x"), (1024*1024)+16)...), '\n')

	tests := []struct {
		name     string
		path     string
		content  []byte
		want     int
		wantLine uint
		wantMsg  string
	}{
		{
			name:     "dirty: TOML same-subject checksum mismatch",
			path:     "Cargo.lock.toml",
			content:  []byte("# @generated\nversion = 3\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + sha256A + "\"\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + sha256B + "\"\n"),
			want:     1,
			wantLine: 12,
		},
		{
			name:    "clean: TOML single consistent entry",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg\"\nversion = \"1.0.0\"\nchecksum = \"" + sha256A + "\"\n"),
			want:    0,
		},
		{
			name:    "clean: repeated identical checksum",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg\"\nchecksum = \"" + sha256A + "\"\n\n[[package]]\nname = \"pkg\"\nchecksum = \"" + sha256A + "\"\n"),
			want:    0,
		},
		{
			name:    "clean: distinct subjects distinct checksums",
			path:    "Cargo.lock.toml",
			content: []byte("[[package]]\nname = \"pkg-a\"\nchecksum = \"" + sha256A + "\"\n\n[[package]]\nname = \"pkg-b\"\nchecksum = \"" + sha256B + "\"\n"),
			want:    0,
		},
		{
			name:     "dirty: JSON same-subject sha1 digest mismatch",
			path:     "package.lock.json",
			content:  []byte("{\n  \"packages\": [\n    {\"name\": \"pkg\",\n     \"digest\": \"" + sha1A + "\"},\n    {\"name\": \"pkg\",\n     \"digest\": \"" + sha1B + "\"}\n  ]\n}\n"),
			want:     1,
			wantLine: 6,
		},
		{
			name:    "clean: non-hex checksum values ignored",
			path:    "Cargo.lock.toml",
			content: []byte("name = \"pkg\"\nchecksum = \"sha256-not-bare\"\n\n[[package]]\nname = \"pkg\"\nchecksum = \"deadbeef\"\n"),
			want:    0,
		},
		{name: "clean: empty content", path: "Cargo.lock.toml", content: []byte{}, want: 0},
		{
			name:    "clean: ecosystem.lock.toml distinct sections",
			path:    "ecosystem.lock.toml",
			content: []byte("[ggen_ecosystem]\nsha = \"" + sha1A + "\"\ndigest = \"sha256:" + sha256A + "\"\n\n[ggen_igniter]\nsha = \"" + sha1B + "\"\n"),
			want:    0,
		},
		{
			name:     "dirty: ecosystem.lock.toml same-section digest conflict",
			path:     "ecosystem.lock.toml",
			content:  []byte("[ggen_ecosystem]\ndigest = \"sha256:" + sha256A + "\"\n\n[ggen_ecosystem]\ndigest = \"sha256:" + sha256B + "\"\n"),
			want:     1,
			wantLine: 5,
		},
		{
			name:     "dirty: mix.lock duplicate conflicting inner+outer checksums",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:     2,
			wantLine: 3,
		},
		{
			name:    "clean: mix.lock distinct packages",
			path:    "mix.lock",
			content: []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n  \"jason\": {:hex, :jason, \"1.4.5\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n}\n"),
			want:    0,
		},
		// Merged from upgrade_test.go: scanner error + multi-version + JSON version-first.
		{
			name:     "dirty: overlong line surfaces scanner error",
			path:     "Cargo.lock",
			content:  overlong,
			want:     1,
			wantLine: 2,
			wantMsg:  "scanner error",
		},
		{
			name:    "clean: multi-version Cargo.lock crates",
			path:    "Cargo.lock",
			content: []byte("version = 4\n\n[[package]]\nname = \"bitflags\"\nversion = \"1.3.2\"\nchecksum = \"" + sha256A + "\"\n\n[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + sha256B + "\"\n"),
			want:    0,
		},
		{
			name:    "dirty: same-version Cargo.lock conflict",
			path:    "Cargo.lock",
			content: []byte("[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + sha256A + "\"\n\n[[package]]\nname = \"bitflags\"\nversion = \"2.13.0\"\nchecksum = \"" + sha256B + "\"\n"),
			want:    1,
		},
		{
			name: "clean: JSON version-before-name multi-version",
			path: "lock.json",
			content: []byte(`[
  {
    "version": "1.0.0",
    "name": "pkg",
    "digest": "` + sha256A + `"
  },
  {
    "version": "2.0.0",
    "name": "pkg",
    "digest": "` + sha256B + `"
  }
]`),
			want: 0,
		},
		// Paired clean vs mutant Elixir mix.lock map literal tests.
		{
			name:    "clean: mix.lock commented-out duplicate entry ignored",
			path:    "mix.lock",
			content: []byte("%{\n  # \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:    "clean: mix.lock duplicate-looking entry inside heredoc string ignored",
			path:    "mix.lock",
			content: []byte("%{\n  \"note\": \"\"\"\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n  \"\"\",\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:    "clean: mix.lock commented checksum assignments do not fall through",
			path:    "mix.lock",
			content: []byte("%{\n  # checksum = \"" + sha256A + "\"\n  # checksum = \"" + sha256B + "\"\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:     "dirty: mix.lock nested deps tuple outer checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:outer_checksum",
		},
		{
			name:    "clean: mix.lock nested deps tuple consistent duplicate",
			path:    "mix.lock",
			content: []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + sha256B + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [{:crux, \"~> 0.1\", [hex: :crux, repo: \"hexpm\", optional: true]}], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name: "dirty: mix.lock multi-line entry inner checksum mismatch",
			path: "mix.lock",
			content: []byte(`%{
  "ash": {
    :hex,
    :ash,
    "3.39.1",
    "` + sha256A + `",
    [:mix],
    [],
    "hexpm",
    "` + sha256A + `"
  },
  "ash": {
    :hex,
    :ash,
    "3.39.1",
    "` + sha256B + `",
    [:mix],
    [],
    "hexpm",
    "` + sha256A + `"
  }
}
`),
			want:     1,
			wantLine: 16,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:     "dirty: mix.lock hash-rocket syntax duplicate inner checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\" => {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n  \"ash\" => {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:    "clean: mix.lock atom key distinct from string key",
			path:    "mix.lock",
			content: []byte("%{\n  ash: {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\", \"" + sha256A + "\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\", \"" + sha256B + "\"},\n}\n"),
			want:    0,
		},
		{
			name:     "dirty: mix.lock 7-tuple duplicate inner checksum mismatch",
			path:     "mix.lock",
			content:  []byte("%{\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256A + "\", [:mix], [], \"hexpm\"},\n  \"ash\": {:hex, :ash, \"3.39.1\", \"" + sha256B + "\", [:mix], [], \"hexpm\"},\n}\n"),
			want:     1,
			wantLine: 3,
			wantMsg:  "mix.lock:checksum",
		},
		{
			name:    "clean: mix.lock empty map literal",
			path:    "mix.lock",
			content: []byte("%{}\n"),
			want:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, tc.content)
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != patternID || m.Category != category || m.Severity != llmcheat.SeverityHigh || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantMsg != "" && !strings.Contains(got[0].Message, tc.wantMsg) {
				t.Errorf("Message = %q, want substring %q", got[0].Message, tc.wantMsg)
			}
		})
	}
}
