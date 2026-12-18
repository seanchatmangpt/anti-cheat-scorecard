// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package cisuccessclaimsauthority

import "testing"

func TestDetect(t *testing.T) {
	t.Parallel()
	d := &detector{}
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"dirty: authority leap", "STATUS.md", "CI passed, therefore the current head is ALIVE.", 1},
		{"clean: transport only", "STATUS.md", "CI is evidence transport, not authority.", 0},
		{"clean: plain pass", "STATUS.md", "CI passed all tests.", 0},
		{
			name: "dirty: workflow missing-tool soft skip",
			path: ".github/workflows/wasm.yml",
			body: "jobs:\n  drift:\n    steps:\n      - run: |\n          if ! command -v ggen >/dev/null 2>&1; then\n            echo \"skipping\"\n            exit 0\n          fi\n",
			want: 1,
		},
		{
			name: "dirty: workflow set +e with exit 0",
			path: ".github/workflows/ci.yml",
			body: "jobs:\n  ci:\n    steps:\n      - run: |\n          set +e\n          cargo test\n          exit 0\n",
			want: 1,
		},
		{
			name: "clean: fail-closed workflow",
			path: ".github/workflows/wasm.yml",
			body: "jobs:\n  drift:\n    steps:\n      - run: |\n          set -euo pipefail\n          command -v ggen >/dev/null 2>&1 || { echo \"missing\"; exit 1; }\n",
			want: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.body))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
		})
	}
}
