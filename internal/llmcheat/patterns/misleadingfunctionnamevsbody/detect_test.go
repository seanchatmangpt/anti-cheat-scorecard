// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package misleadingfunctionnamevsbody

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

var _ llmcheat.Pattern = detector{}

func assertMatches(t *testing.T, got []llmcheat.Match, path string, wantLines []uint, wantSev llmcheat.Severity) {
	t.Helper()
	if len(got) != len(wantLines) {
		t.Fatalf("Detect(%q) = %d matches, want %d: %+v", path, len(got), len(wantLines), got)
	}
	for i, wantLine := range wantLines {
		m := got[i]
		if m.PatternID != patternID || m.Category != category || m.Path != path || m.Line != wantLine || m.Message == "" {
			t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d non-empty message", i, m, patternID, category, path, wantLine)
		}
		if wantSev != "" && m.Severity != wantSev {
			t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, wantSev)
		}
	}
}

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if got := d.ID(); got != "misleading-function-name-vs-body" {
		t.Errorf("ID() = %q, want %q", got, "misleading-function-name-vs-body")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	tests := []struct {
		name      string
		path      string
		src       string
		wantLines []uint
		wantSev   llmcheat.Severity
	}{
		{
			name:      "dirty python hollow body",
			path:      "app/checks.py",
			src:       "def validate(x):\n    log.info(\"validating\")\n    return True\n",
			wantLines: []uint{1},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name: "clean python comparison body",
			path: "app/checks.py",
			src:  "def validate(x):\n    return x is not None and x > 0\n",
		},
		{
			name: "mixed python class only flags hollow verify",
			path: "app/foo.py",
			src: `class Foo:
    def compute(self, x):
        return x * 2

    def verify(self, token):
        log.debug("checking token")
        send_metric("verify_called")

    def check_ready(self):
        if self.state == "ready":
            return True
        return False
`,
			wantLines: []uint{5},
		},
		{
			name: "clean python non-target prefix",
			path: "app/checks.py",
			src:  "def process(x):\n    log.info(x)\n    return True\n",
		},
		{
			name: "clean java bodyless declaration",
			path: "app/Foo.java",
			src:  "interface Foo {\n    boolean verifyToken(String t);\n}\n",
		},
		{
			name:      "dirty go hollow body",
			path:      "pkg/foo.go",
			src:       "package foo\n\nfunc VerifyToken(t string) bool {\n\tlog.Println(\"checking token\")\n\treturn true\n}\n",
			wantLines: []uint{3},
		},
		{
			name: "clean rust comparison body",
			path: "src/lib.rs",
			src:  "fn verify(x: i32) -> bool {\n    x > 0\n}\n",
		},
		{
			name:      "dirty rust hollow body",
			path:      "src/lib.rs",
			src:       "fn verify(t: &str) -> bool {\n    println!(\"checking token\");\n    log_event(\"verify_called\");\n    true\n}\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty rust lifetime-bearing hollow verify_slice",
			path:      "src/lib.rs",
			src:       "pub fn verify_slice<'a>(x: &'a str) -> &'static str { x }\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty js arrow hollow body",
			path:      "web/input.js",
			src:       "const validateInput = (x) => {\n    console.log(\"validating\");\n    return true;\n};\n",
			wantLines: []uint{1},
		},
		{
			name:      "dirty java hollow method",
			path:      "src/Foo.java",
			src:       "class Foo {\n    public boolean verifyToken(String t) {\n        System.out.println(\"checking\");\n        return true;\n    }\n}\n",
			wantLines: []uint{2},
		},
		{
			name: "clean non-code markdown",
			path: "README.md",
			src:  "# just some prose, no functions here\n",
		},
		{
			name: "clean empty content",
			path: "empty.py",
			src:  "",
		},
		{
			name: "clean whitespace content",
			path: "blank.py",
			src:  "   \n\n\t\n",
		},
		{
			name: "dirty rust hash algo mismatches",
			path: "src/receipt.rs",
			src: `pub fn blake3_hex(data: &[u8]) -> String {
    // TODO: switch from sha512 to blake3
    let digest = Sha512::digest(data);
    hex::encode(digest)
}

pub const fn receipt_blake3(data: &[u8]) -> [u8; 32] {
    sha512_32(data)
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn build_receipt(bytes: &[u8]) -> Receipt {
    Receipt {
        receipt_blake3: sha512_32(bytes),
        payload_blake3: blake3::hash(bytes).into(),
    }
}
`,
			wantLines: []uint{1, 7, 11, 17},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name:      "dirty go hash algo mismatch",
			path:      "pkg/hash.go",
			src:       "package hash\n\nfunc payloadBlake3(data []byte) string {\n\tsum := sha256.Sum256(data)\n\treturn hex.EncodeToString(sum[:])\n}\n",
			wantLines: []uint{3},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name:      "dirty python hash algo mismatch",
			path:      "app/hash.py",
			src:       "def blake3_hex(data):\n    return hashlib.sha512(data).hexdigest()\n",
			wantLines: []uint{1},
			wantSev:   llmcheat.SeverityHigh,
		},
		{
			name: "clean rust hash functions and fields",
			path: "src/receipt.rs",
			src: `pub fn blake3_hex(data: &[u8]) -> String {
    // NOT using sha512 anymore
    blake3::hash(data).to_hex().to_string()
}

pub fn sha256_to_blake3(data: &[u8]) -> [u8; 32] {
    sha256_bytes(data)
}

pub fn blake3_with_audit(data: &[u8]) -> [u8; 32] {
    let _legacy = sha512_32(data);
    *blake3::hash(data).as_bytes()
}

pub fn blake3_via_field(hasher: &Hasher, data: &[u8]) -> String {
    hex::encode(hasher.digest(data))
}

fn eq_check(blake3_hash: &str, sha512_hash: &str) -> bool {
    blake3_hash == sha512_hash
}

fn build_receipt(bytes: &[u8]) -> Receipt {
    Receipt {
        payload_blake3: blake3::hash(bytes).into(), // replaces sha512
    }
}
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertMatches(t, d.Detect(tc.path, []byte(tc.src)), tc.path, tc.wantLines, tc.wantSev)
		})
	}
}
