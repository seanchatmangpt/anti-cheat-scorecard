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

package silentdefaultfallbackmasksfailure

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// --- Go: the pattern description's own dirty/clean example, expanded into
// realistic function bodies. ---

const dirtyGoSource = `package worker

func fetchUser(id string) (*User, error) {
	result, err := risky()
	if err != nil {
		return nil, nil
	}
	return result, nil
}
`

const cleanGoSource = `package worker

import "fmt"

func fetchUser(id string) (*User, error) {
	result, err := risky()
	if err != nil {
		return nil, fmt.Errorf("risky: %w", err)
	}
	return result, nil
}
`

func TestDetect_GoReturnNilNil_ProducesMatch(t *testing.T) {
	d := detector{}

	matches := d.Detect("worker/fetch_user.go", []byte(dirtyGoSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Go fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, patternID)
	}
	if got.Category != patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, patternCategory)
	}
	if got.Path != "worker/fetch_user.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "worker/fetch_user.go")
	}
	if got.Line != 5 {
		t.Errorf("Match.Line = %d, want 5 (the `if err != nil {` line)", got.Line)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestDetect_GoReturnErrWrapped_ProducesNoMatches(t *testing.T) {
	d := detector{}

	matches := d.Detect("worker/fetch_user.go", []byte(cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean Go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDetect_GoTable(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		wantCount int
	}{
		{
			name: "return nil, nil discards both the result and the error",
			src: `package worker

func do() (*Thing, error) {
	result, err := risky()
	if err != nil {
		return nil, nil
	}
	return result, nil
}
`,
			wantCount: 1,
		},
		{
			name: "return nil for a single error-only return value",
			src: `package worker

func do() error {
	err := risky()
	if err != nil {
		return nil
	}
	return nil
}
`,
			wantCount: 1,
		},
		{
			name: "return count, nil substitutes a default result but still reports success",
			src: `package worker

func do() (*Thing, error) {
	result, err := risky()
	if err != nil {
		return defaultThing, nil
	}
	return result, nil
}
`,
			wantCount: 1,
		},
		{
			name: "return nil, err propagates the real error",
			src: `package worker

func do() (*Thing, error) {
	result, err := risky()
	if err != nil {
		return nil, err
	}
	return result, nil
}
`,
			wantCount: 0,
		},
		{
			name: "return nil, fmt.Errorf wraps and propagates the real error",
			src: `package worker

import "fmt"

func do() (*Thing, error) {
	result, err := risky()
	if err != nil {
		return nil, fmt.Errorf("risky: %w", err)
	}
	return result, nil
}
`,
			wantCount: 0,
		},
		{
			name: "bare return with named return values already set is out of this heuristic's scope",
			src: `package worker

func do() (user *User, err error) {
	_, err = risky()
	if err != nil {
		return
	}
	return
}
`,
			wantCount: 0,
		},
		{
			name: "log then propagate is not a silent default fallback",
			src: `package worker

func do() (*Thing, error) {
	result, err := risky()
	if err != nil {
		log.Printf("risky failed: %v", err)
		return nil, err
	}
	return result, nil
}
`,
			wantCount: 0,
		},
	}

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("worker/do.go", []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect() = %d matches, want %d; matches=%+v", len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID {
					t.Errorf("Match.PatternID = %q, want %q", m.PatternID, patternID)
				}
				if m.Category != patternCategory {
					t.Errorf("Match.Category = %q, want %q", m.Category, patternCategory)
				}
				if m.Line == 0 {
					t.Error("Match.Line = 0, want a real 1-based line number")
				}
			}
		})
	}
}

// --- Python: except Exception clauses whose whole body is a default return. ---

const dirtyPythonSource = `import logging

logger = logging.getLogger(__name__)


def load_config(path):
    try:
        return parse(path)
    except Exception:
        return None
`

const cleanPythonSource = `import logging

logger = logging.getLogger(__name__)


def load_config(path):
    try:
        return parse(path)
    except Exception as e:
        logger.error("failed to load config: %s", e)
        raise
`

func TestDetect_PythonExceptExceptionReturnNone_ProducesMatch(t *testing.T) {
	d := detector{}

	matches := d.Detect("worker/load_config.py", []byte(dirtyPythonSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Python fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, patternID)
	}
	if got.Category != patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, patternCategory)
	}
	if got.Path != "worker/load_config.py" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "worker/load_config.py")
	}
	if got.Line != 9 {
		t.Errorf("Match.Line = %d, want 9 (the `except Exception:` line)", got.Line)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestDetect_PythonLoggedAndReraised_ProducesNoMatches(t *testing.T) {
	d := detector{}

	matches := d.Detect("worker/load_config.py", []byte(cleanPythonSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean Python fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDetect_PythonTable(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		wantCount int
	}{
		{
			name: "except Exception: return None",
			src: `def load(path):
    try:
        return parse(path)
    except Exception:
        return None
`,
			wantCount: 1,
		},
		{
			name: "except Exception: return {}",
			src: `def load_settings(path):
    try:
        return parse_settings(path)
    except Exception:
        return {}
`,
			wantCount: 1,
		},
		{
			name: "except Exception: return []",
			src: `def load_items(path):
    try:
        return parse_items(path)
    except Exception:
        return []
`,
			wantCount: 1,
		},
		{
			name: "except Exception with a comment-only line before the default return still swallows",
			src: `def load(path):
    try:
        return parse(path)
    except Exception:
        # fall back silently
        return None
`,
			wantCount: 1,
		},
		{
			name: "except with a specific exception type is out of this pattern's scope",
			src: `def load(path):
    try:
        return parse(path)
    except ValueError:
        return None
`,
			wantCount: 0,
		},
		{
			name: "bare except is out of this pattern's scope",
			src: `def load(path):
    try:
        return parse(path)
    except:
        return None
`,
			wantCount: 0,
		},
		{
			name: "except Exception that logs before returning a default is not a silent swallow",
			src: `def load(path):
    try:
        return parse(path)
    except Exception as e:
        logger.warning("using default config: %s", e)
        return None
`,
			wantCount: 0,
		},
		{
			name: "except Exception that returns a non-default sentinel is not this pattern's shape",
			src: `def load(path):
    try:
        return parse(path)
    except Exception:
        return -1
`,
			wantCount: 0,
		},
		{
			name: "except Exception that re-raises is not a swallow",
			src: `def load(path):
    try:
        return parse(path)
    except Exception:
        raise
`,
			wantCount: 0,
		},
	}

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("case.py", []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect() = %d matches, want %d; matches=%+v", len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID {
					t.Errorf("Match.PatternID = %q, want %q", m.PatternID, patternID)
				}
				if m.Category != patternCategory {
					t.Errorf("Match.Category = %q, want %q", m.Category, patternCategory)
				}
			}
		})
	}
}

// --- Rust: .unwrap_or_default() / .unwrap_or(Default::default()). ---

const dirtyRustSource = `use std::collections::HashMap;

fn load_config(raw: &str) -> HashMap<String, String> {
    parse_config(raw).unwrap_or_default()
}
`

const cleanRustSource = `use std::collections::HashMap;

fn load_config(raw: &str) -> Result<HashMap<String, String>, ConfigError> {
    parse_config(raw).map_err(ConfigError::Parse)
}
`

func TestDetect_RustUnwrapOrDefault_ProducesMatch(t *testing.T) {
	d := detector{}

	matches := d.Detect("src/config.rs", []byte(dirtyRustSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Rust fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	got := matches[0]
	if got.PatternID != patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, patternID)
	}
	if got.Category != patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, patternCategory)
	}
	if got.Path != "src/config.rs" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "src/config.rs")
	}
	if got.Line != 4 {
		t.Errorf("Match.Line = %d, want 4 (the `.unwrap_or_default()` line)", got.Line)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestDetect_RustPropagatesResult_ProducesNoMatches(t *testing.T) {
	d := detector{}

	matches := d.Detect("src/config.rs", []byte(cleanRustSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean Rust fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestDetect_RustTable(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		wantCount int
	}{
		{
			name:      "unwrap_or_default",
			src:       "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or_default()\n}\n",
			wantCount: 1,
		},
		{
			name:      "unwrap_or(Default::default())",
			src:       "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Default::default())\n}\n",
			wantCount: 1,
		},
		{
			name:      "both forms in the same file are each flagged",
			src:       "fn load_a(raw: &str) -> Settings {\n    parse(raw).unwrap_or_default()\n}\n\nfn load_b(raw: &str) -> Options {\n    parse_opts(raw).unwrap_or(Default::default())\n}\n",
			wantCount: 2,
		},
		{
			name:      "unwrap_or with an explicit non-default fallback is not this pattern's shape",
			src:       "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Settings::safe_mode())\n}\n",
			wantCount: 0,
		},
		{
			name:      "expect with a message is real error surfacing, not a silent default",
			src:       "fn load(raw: &str) -> Settings {\n    parse(raw).expect(\"config must parse\")\n}\n",
			wantCount: 0,
		},
	}

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("src/lib.rs", []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect() = %d matches, want %d; matches=%+v", len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID {
					t.Errorf("Match.PatternID = %q, want %q", m.PatternID, patternID)
				}
				if m.Category != patternCategory {
					t.Errorf("Match.Category = %q, want %q", m.Category, patternCategory)
				}
				if m.Severity != llmcheat.SeverityMedium {
					t.Errorf("Match.Severity = %q, want %q", m.Severity, llmcheat.SeverityMedium)
				}
			}
		})
	}
}

func TestDetect_RustGraphlawRegressions(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		wantCount    int
		wantLine     uint
		wantSeverity llmcheat.Severity
	}{
		{
			name: "positive: std::env::var().ok() collapses VarError::NotUnicode to None",
			src: `fn attach_roots() -> Option<String> {
    std::env::var("GRAPHLAW_ATTACH_ROOTS").ok()
}
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: env::var().ok() multiline",
			src: `fn attach_roots() -> Option<String> {
    env::var(
        "GRAPHLAW_ATTACH_ROOTS",
    )
    .ok()
}
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: std::env::var().unwrap_or_else(|_| ...) falls open discarding VarError",
			src: `fn attach_roots() -> String {
    std::env::var("GRAPHLAW_ATTACH_ROOTS").unwrap_or_else(|_| "/".to_string())
}
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: env::var().unwrap_or_else(|_err| ...) falls open discarding VarError",
			src: `fn allow_root() -> String {
    env::var("GRAPHLAW_ATTACH_ROOTS").unwrap_or_else(|_err| String::from("."))
}
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: xsd:boolean wildcard arm silently coerces invalid lexical to SqlLiteral::Boolean(false)",
			src: `fn parse_lit(dt: Option<&str>, val_str: &str) -> SqlLiteral {
    match dt {
        Some("http://www.w3.org/2001/XMLSchema#boolean") => match val_str {
            "true" | "1" => SqlLiteral::Boolean(true),
            _ => SqlLiteral::Boolean(false),
        },
        _ => SqlLiteral::Null,
    }
}
`,
			wantCount:    1,
			wantLine:     5,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: xsd:boolean wildcard arm silently coerces to bare false",
			src: `fn parse_bool(dt: &str, val_str: &str) -> bool {
    if dt == "xsd:boolean" {
        return match val_str {
            "true" | "1" => true,
            _ => false,
        };
    }
    false
}
`,
			wantCount:    1,
			wantLine:     5,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: xsd:boolean matches! macro silently coerces \"true OR 1=1\" to false",
			src: `fn parse_bool(dt: &str, val_str: &str) -> SqlLiteral {
    if dt == "http://www.w3.org/2001/XMLSchema#boolean" {
        let b = matches!(val_str.as_str(), "true" | "1");
        return SqlLiteral::Boolean(b);
    }
    SqlLiteral::Null
}
`,
			wantCount:    1,
			wantLine:     3,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "positive: .parse::<bool>().unwrap_or(false)",
			src: `fn parse_flag(s: &str) -> bool {
    s.parse::<bool>().unwrap_or(false)
}
`,
			wantCount:    1,
			wantLine:     2,
			wantSeverity: llmcheat.SeverityHigh,
		},
		{
			name: "negative: explicit VarError match distinguishing NotPresent and NotUnicode",
			src: `fn read_attach_roots() -> Result<Option<String>, Fail> {
    match std::env::var("GRAPHLAW_ATTACH_ROOTS") {
        Ok(s) => Ok(Some(s)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(duckdb_fail("GRAPHLAW_ATTACH_ROOTS contains invalid UTF-8"))
        }
    }
}
`,
			wantCount: 0,
		},
		{
			name: "negative: unwrap_or_else inspecting VarError parameter e",
			src: `fn read_root() -> Result<String, VarError> {
    std::env::var("GRAPHLAW_ATTACH_ROOTS").unwrap_or_else(|e| handle_var_err(e))
}
`,
			wantCount: 0,
		},
		{
			name: "negative: doc comment mentioning std::env::var().ok()",
			src: `/// invalid UTF-8 fails closed immediately instead of being collapsed via std::env::var("X").ok().
/// also avoids env::var("X").unwrap_or_else(|_| "/").
fn read_attach_roots() -> Result<Option<String>, Fail> {
    Ok(None)
}
`,
			wantCount: 0,
		},
		{
			name: "negative: strict xsd:boolean parsing rejecting invalid lexical forms",
			src: `fn parse_lit(dt: Option<&str>, val_str: String, node: &str) -> Result<SqlLiteral, AstError> {
    Ok(match dt {
        Some("http://www.w3.org/2001/XMLSchema#boolean") => match val_str.as_str() {
            "true" | "1" => SqlLiteral::Boolean(true),
            "false" | "0" => SqlLiteral::Boolean(false),
            _ => {
                return Err(AstError::new(
                    RefusalCode::MalformedAst,
                    refusal_arm::LEGACY_MESSAGE,
                ));
            }
        },
        _ => SqlLiteral::Null,
    })
}
`,
			wantCount: 0,
		},
		{
			name: "negative: unrelated match wildcard returning false outside xsd:boolean context",
			src: `fn is_enabled(mode: &str) -> bool {
    match mode {
        "on" => true,
        _ => false,
    }
}
`,
			wantCount: 0,
		},
		{
			name: "negative: .parse::<bool>() propagating error with ?",
			src: `fn parse_flag(s: &str) -> Result<bool, std::str::ParseBoolError> {
    s.parse::<bool>()
}
`,
			wantCount: 0,
		},
		{
			name: "negative: block comment containing xsd:boolean wildcard arm",
			src: `/*
 * Previously:
 * Some("http://www.w3.org/2001/XMLSchema#boolean") => _ => SqlLiteral::Boolean(false)
 */
fn ok() -> bool {
    true
}
`,
			wantCount: 0,
		},
	}

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("src/bin/dl_dualroute.rs", []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect() = %d matches, want %d; matches=%+v", len(matches), tt.wantCount, matches)
			}
			if tt.wantCount == 1 {
				got := matches[0]
				if got.Line != tt.wantLine {
					t.Errorf("Match.Line = %d, want %d", got.Line, tt.wantLine)
				}
				if got.Severity != tt.wantSeverity {
					t.Errorf("Match.Severity = %q, want %q", got.Severity, tt.wantSeverity)
				}
				if got.PatternID != patternID {
					t.Errorf("Match.PatternID = %q, want %q", got.PatternID, patternID)
				}
				if got.Category != patternCategory {
					t.Errorf("Match.Category = %q, want %q", got.Category, patternCategory)
				}
			}
		})
	}
}

// TestDetect_NonTargetFileExtension proves the extension gate: identical
// dirty-shaped text in a file whose extension this pattern doesn't cover
// must not be flagged, for all three covered languages.
func TestDetect_NonTargetFileExtension(t *testing.T) {
	d := detector{}

	tests := []struct {
		name string
		src  string
	}{
		{name: "go-shaped", src: dirtyGoSource},
		{name: "python-shaped", src: dirtyPythonSource},
		{name: "rust-shaped", src: dirtyRustSource},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("notes.txt", []byte(tt.src))
			if len(matches) != 0 {
				t.Fatalf("Detect() on non-target extension = %d matches, want 0; matches=%+v", len(matches), matches)
			}
		})
	}
}

func TestPattern_IDAndCategory(t *testing.T) {
	d := detector{}

	if got := d.ID(); got != patternID {
		t.Errorf("ID() = %q, want %q", got, patternID)
	}
	if got := d.Category(); got != patternCategory {
		t.Errorf("Category() = %q, want %q", got, patternCategory)
	}
	if patternID != "silent-default-fallback-masks-failure" {
		t.Errorf("patternID const = %q, want %q", patternID, "silent-default-fallback-masks-failure")
	}
	if patternCategory != "complexity-and-surface-obfuscation" {
		t.Errorf("patternCategory const = %q, want %q", patternCategory, "complexity-and-surface-obfuscation")
	}
}

func TestDetect_ElixirFailOpenDefaultsAndSkips(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
	}{
		{
			name: "dirty: odrl_delegation_active, odrl_sort_valid, and admissibility_mask fail-open defaults",
			path: "lib/ash_pplan/chronon/gate.ex",
			src: `defmodule Gate do
  def check(proposal) do
    mask = Map.get(proposal, :admissibility_mask, @admit_mask)
    cond do
      Map.get(proposal, :odrl_delegation_active, true) == false -> {:error, :delegation}
      Map.get(proposal, :odrl_sort_valid, true) == false -> {:error, :sort}
      true -> {:ok, mask}
    end
  end
end
`,
			wantCount: 3,
		},
		{
			name: "clean: Map.fetch or default false fails closed",
			path: "lib/ash_pplan/chronon/gate.ex",
			src: `defmodule Gate do
  def check(proposal) do
    with {:ok, mask} <- Map.fetch(proposal, :admissibility_mask),
         true <- Map.get(proposal, :odrl_delegation_active, false),
         true <- Map.get(proposal, :odrl_sort_valid, false) do
      {:ok, mask}
    else
      _ -> {:error, :unauthorized}
    end
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: p28_sil_v3_lease_valid defaults true",
			path: "lib/ash_pplan/chronon/dflss_dmedi.ex",
			src: `def check(opts) do
  p28_lease? = Keyword.get(opts, :p28_sil_v3_lease_valid, true)
  p28_lease?
end
`,
			wantCount: 1,
		},
		{
			name: "clean: benign release_leases cleanup toggle defaults true",
			path: "lib/ash_pplan/hpf/pipeline.ex",
			src: `def finish(opts) do
  release? = Keyword.get(opts, :release_leases, true)
  release?
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: store_module defaults silently to Store.Ets / Ets",
			path: "lib/ash_pplan/reactor/durable/compensations/poll.ex",
			src: `def poll(%{durable: durable}) do
  mod = Map.get(durable, :store_module, Ets)
  other = Map.get(durable, :store_module, AshPPlan.Reactor.Durable.Store.Ets)
  {mod, other}
end
`,
			wantCount: 2,
		},
		{
			name: "clean: store_module fetched explicitly",
			path: "lib/ash_pplan/reactor/durable/compensations/poll.ex",
			src: `def poll(%{durable: durable}) do
  Map.fetch(durable, :store_module)
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: verify_ocel2_blocks skips verification on {nil, _} -> :ok",
			path: "lib/ash_pplan/cgap_bridge.ex",
			src: `defp verify_ocel2_blocks(receipts, opts) do
  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
    {nil, _} ->
      :ok
    {blocks, hash_fun} -> verify_all(receipts, blocks, hash_fun)
  end
end
`,
			wantCount: 1,
		},
		{
			name: "clean: verify_ocel2_blocks fails closed on {nil, _}",
			path: "lib/ash_pplan/cgap_bridge.ex",
			src: `defp verify_ocel2_blocks(receipts, opts) do
  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
    {nil, _} -> {:error, :spoliation}
    {blocks, hash_fun} -> verify_all(receipts, blocks, hash_fun)
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: DateTime.shift_zone error branch returns unshifted dt",
			path: "lib/ash_pplan/clock.ex",
			src: `def to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> utc
    {:error, _} -> dt
  end
end
`,
			wantCount: 1,
		},
		{
			name: "clean: DateTime.shift_zone propagates error",
			path: "lib/ash_pplan/clock.ex",
			src: `def to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> {:ok, utc}
    {:error, reason} -> {:error, {:shift_zone_failed, reason}}
  end
end
`,
			wantCount: 0,
		},
	}

	d := detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect(tt.path, []byte(tt.src))
			if len(matches) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d; matches=%+v", tt.path, len(matches), tt.wantCount, matches)
			}
			for _, m := range matches {
				if m.PatternID != patternID || m.Category != patternCategory || m.Line == 0 {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
		})
	}
}

func TestDetect_PythonAirbusToPPlanWitnesses(t *testing.T) {
	dirty := `def atom_fluent_names(expr):
    names = set()
    try:
        atoms = set()
        expr._collect_atoms(atoms)
        for a in atoms:
            f = getattr(a, "fluent", None)
            if f is not None:
                names.add(f.name)
    except Exception as ex:
        print(
            "WARN atom_fluent_names(%s): %s: %s"
            % (type(expr).__name__, type(ex).__name__, ex),
            file=sys.stderr,
        )
    return names


def effect_fluent_name(effect):
    f = getattr(effect, "fluent", None)
    for _ in range(16):
        if f is None:
            return "UNKNOWN_FLUENT"
        inner = getattr(f, "fluent", None)
        if inner is None:
            break
        f = inner
    return getattr(f, "name", str(f))
`
	clean := `def atom_fluent_names(expr):
    names = set()
    atoms = set()
    expr._collect_atoms(atoms)
    for a in atoms:
        f = getattr(a, "fluent", None)
        if f is not None:
            names.add(f.name)
    return names


def effect_fluent_name(effect):
    f = getattr(effect, "fluent", None)
    if f is None:
        raise ValueError("effect missing fluent")
    return f.name
`
	d := detector{}
	if got := d.Detect("scripts/airbus_to_pplan.py", []byte(dirty)); len(got) != 2 {
		t.Fatalf("Detect(dirty airbus_to_pplan.py) = %d matches, want 2; matches=%+v", len(got), got)
	}
	if got := d.Detect("scripts/airbus_to_pplan.py", []byte(clean)); len(got) != 0 {
		t.Fatalf("Detect(clean airbus_to_pplan.py) = %d matches, want 0; matches=%+v", len(got), got)
	}
}
