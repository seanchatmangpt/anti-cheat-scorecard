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

package deadalternativebranch

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}
	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
	}{
		{
			name:     "dirty: Go if false",
			path:     "widget.go",
			src:      "package widget\nfunc Compute(x int) int {\n\tvar result int\n\tif false {\n\t\tresult = computeReal(x)\n\t}\n\tresult = 0\n\treturn result\n}\n",
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean: Go real conditional",
			path: "widget.go",
			src:  "package widget\nfunc Debug(x int) {\n\tif debugMode { logVerbose(x) }\n}\n",
			want: 0,
		},
		{
			name: "clean: Go trivial comment-only if false",
			path: "widget.go",
			src:  "package widget\nfunc Compute(x int) int {\n\tif false {\n\t\t// disabled\n\t}\n\treturn realResult()\n}\n",
			want: 0,
		},
		{
			name:     "dirty: Python if False",
			path:     "widget.py",
			src:      "def compute(x):\n    if False:\n        result = compute_real(x)\n        return result\n    return 0\n",
			want:     1,
			wantLine: 2,
		},
		{
			name: "clean: Python if False pass",
			path: "widget.py",
			src:  "def compute(x):\n    if False:\n        pass\n    return 0\n",
			want: 0,
		},
		{
			name:     "dirty: Rust cfg(any())",
			path:     "src/lib.rs",
			src:      "#[cfg(any())]\nfn compute_real(x: i32) -> i32 { x * 2 + 1 }\nfn compute_stub(x: i32) -> i32 { 0 }\n",
			want:     1,
			wantLine: 1,
		},
		{
			name: "clean: Rust cfg(any(feature...))",
			path: "src/lib.rs",
			src:  "#[cfg(any(feature = \"a\", feature = \"b\"))]\nfn compute(x: i32) -> i32 { x * 2 }\n",
			want: 0,
		},
		{
			name: "clean: cfg(any()) outside .rs",
			path: "notes.txt",
			src:  "#[cfg(any())]\nsome unrelated text\n",
			want: 0,
		},
		{
			name:     "dirty: brace-free C if (false)",
			path:     "widget.c",
			src:      "int compute(int x) {\n    if (false)\n        result = computeReal(x);\n    return 0;\n}\n",
			want:     1,
			wantLine: 2,
		},
		{
			name:     "dirty: Allman C if (false)",
			path:     "widget.c",
			src:      "int Compute(int x)\n{\n    if (false)\n    {\n        result = computeReal(x);\n    }\n    return 0;\n}\n",
			want:     1,
			wantLine: 3,
		},
		{
			name: "dirty: Rust lifetime-swallowing scanner",
			path: "src/scan.rs",
			src:  "if b == b'\\'' { in_sq = true; i += 1; continue; }\n",
			want: 1,
		},
		{
			name: "clean: Rust guarded char scanner",
			path: "src/scan.rs",
			src:  "if b == b'\\'' { if bytes.get(i + 2) == Some(&b'\\'') { i += 3; continue; } }\n",
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != "dead-alternative-branch" || m.Category != "hollow-implementation" || m.Severity != llmcheat.SeverityHigh || m.Path != tc.path {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}
