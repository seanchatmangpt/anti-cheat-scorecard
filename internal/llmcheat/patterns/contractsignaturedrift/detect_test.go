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

package contractsignaturedrift

import "testing"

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
			name:     "dirty: Google Args drift",
			path:     "pkg/process.py",
			src:      "def process(data):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want:     1,
			wantLine: 4,
		},
		{
			name: "clean: Google Args matching signature",
			path: "pkg/process.py",
			src:  "def process(data, options):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want: 0,
		},
		{
			name:     "dirty: Sphinx :param: drift",
			path:     "pkg/billing.py",
			src:      "def compute(total, rate):\n    \"\"\"Compute.\n\n    :param total: base\n    :param rate: interest\n    :param currency: ISO\n    \"\"\"\n    return total * rate\n",
			want:     1,
			wantLine: 6,
		},
		{
			name: "clean: Sphinx :param: matching signature",
			path: "pkg/billing.py",
			src:  "def compute(total, rate, currency):\n    \"\"\"Compute.\n\n    :param total: base\n    :param rate: interest\n    :param currency: ISO\n    \"\"\"\n    return total * rate\n",
			want: 0,
		},
		{
			name: "clean: **kwargs catch-all",
			path: "pkg/configure.py",
			src:  "def configure(name, **kwargs):\n    \"\"\"Configure.\n\n    Args:\n        name: name\n        timeout: override\n        retries: count\n    \"\"\"\n    return name\n",
			want: 0,
		},
		{
			name: "clean: non-.py file ignored",
			path: "notes/process.py.txt",
			src:  "def process(data):\n    \"\"\"Args:\n        data: input\n        options: config dict\n    \"\"\"\n    return data\n",
			want: 0,
		},
		{
			name:     "dirty: only drifted function flagged among multiple",
			path:     "pkg/mixed.py",
			src:      "def clean(a, b):\n    \"\"\"Args:\n        a: left\n        b: right\n    \"\"\"\n    return a + b\n\n\ndef dirty(a):\n    \"\"\"Args:\n        a: left\n        b: right\n    \"\"\"\n    return a\n",
			want:     1,
			wantLine: 12,
		},
		{
			name: "dirty: Rust discarded secondary parse",
			path: "src/lib.rs",
			src:  "fn check_openssl_version_str(s: &str) -> Result<u32, E> {\n    let cli_ver = parse_strict_ver_triple(s)?;\n    parse_strict_ver_triple(s)?;\n    Ok(cli_ver)\n}\n",
			want: 1,
		},
		{
			name: "clean: Rust compared secondary parse",
			path: "src/lib.rs",
			src:  "fn check_openssl_version_str(s: &str) -> Result<u32, E> {\n    let cli_ver = parse_strict_ver_triple(s)?;\n    let lib_ver = parse_strict_ver_triple(s)?;\n    if lib_ver != cli_ver { return Err(E); }\n    Ok(cli_ver)\n}\n",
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
				if m.PatternID != "contract-signature-drift" || m.Category != "determinism-and-provenance-violation" || m.Path != tc.path || m.Message == "" || m.Severity == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}
