// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package silentdefaultfallbackmasksfailure

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestIDAndCategory(t *testing.T) {
	t.Parallel()
	d := detector{}
	if got := d.ID(); got != "silent-default-fallback-masks-failure" {
		t.Errorf("ID() = %q, want %q", got, "silent-default-fallback-masks-failure")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

type detectCase struct {
	name     string
	path     string
	src      string
	want     int
	wantLine uint
	wantSev  llmcheat.Severity
}

func runTable(t *testing.T, cases []detectCase) {
	t.Helper()
	d := detector{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != patternID || m.Category != patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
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

func TestDetect_Go(t *testing.T) {
	t.Parallel()
	runTable(t, []detectCase{
		{"return nil, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return nil error-only", "worker/do.go", "package w\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t\treturn nil\n\t}\n\treturn nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return default, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn defaultThing, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"clean return nil, err", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean return wrapped err", "worker/do.go", "package w\nimport \"fmt\"\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"risky: %w\", err)\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean named bare return", "worker/do.go", "package w\nfunc do() (u *User, err error) {\n\t_, err = risky()\n\tif err != nil {\n\t\treturn\n\t}\n\treturn\n}\n", 0, 0, ""},
		{"clean log then propagate", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\tlog.Printf(\"fail: %v\", err)\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
	})
}

func TestDetect_Python(t *testing.T) {
	t.Parallel()
	dirtyAirbus := `def atom_fluent_names(expr):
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
	cleanAirbus := `def atom_fluent_names(expr):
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
	runTable(t, []detectCase{
		{"except Exception return None", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return None\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception return {}", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return {}\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception return []", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return []\n", 1, 4, llmcheat.SeverityHigh},
		{"except Exception comment then None", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        # fall back silently\n        return None\n", 1, 4, llmcheat.SeverityHigh},
		{"clean specific ValueError", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except ValueError:\n        return None\n", 0, 0, ""},
		{"clean bare except", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except:\n        return None\n", 0, 0, ""},
		{"clean logs before default", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception as e:\n        logger.warning(\"default: %s\", e)\n        return None\n", 0, 0, ""},
		{"clean non-default sentinel", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        return -1\n", 0, 0, ""},
		{"clean re-raise", "case.py", "def load(p):\n    try:\n        return parse(p)\n    except Exception:\n        raise\n", 0, 0, ""},
		{"dirty airbus_to_pplan witnesses", "scripts/airbus_to_pplan.py", dirtyAirbus, 2, 0, ""},
		{"clean airbus_to_pplan", "scripts/airbus_to_pplan.py", cleanAirbus, 0, 0, ""},
	})
}

func TestDetect_RustAndRegressions(t *testing.T) {
	t.Parallel()
	runTable(t, []detectCase{
		{"unwrap_or_default", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or_default()\n}\n", 1, 2, llmcheat.SeverityMedium},
		{"unwrap_or(Default::default())", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Default::default())\n}\n", 1, 2, llmcheat.SeverityMedium},
		{"both forms flagged", "src/lib.rs", "fn a(r: &str) -> S { p(r).unwrap_or_default() }\nfn b(r: &str) -> O { p(r).unwrap_or(Default::default()) }\n", 2, 0, llmcheat.SeverityMedium},
		{"clean explicit non-default", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).unwrap_or(Settings::safe_mode())\n}\n", 0, 0, ""},
		{"clean expect message", "src/lib.rs", "fn load(raw: &str) -> Settings {\n    parse(raw).expect(\"config must parse\")\n}\n", 0, 0, ""},
		{"dirty sentinel unwrap_or([0xFFu8; 16])", "src/gmac.rs", "compute(k, iv, aad).unwrap_or([0xFFu8; 16])\n", 1, 1, ""},
		{"dirty silent truncation read_bounded", "src/git.rs", "fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {\n    let mut out = Vec::new();\n    if out.len() < max_bytes { out.push(1); }\n    Ok(out)\n}\n", 1, 0, ""},
		{"clean overflow-checked read_bounded", "src/git.rs", "fn read_bounded<R: Read>(mut r: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {\n    let mut out = Vec::new();\n    let mut overflowed = false;\n    if out.len() < max_bytes { out.push(1); } else { overflowed = true; }\n    if overflowed { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, \"exceeded\")); }\n    Ok(out)\n}\n", 0, 0, ""},
		{"dirty std::env::var().ok()", "src/bin/dl_dualroute.rs", "fn attach_roots() -> Option<String> {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").ok()\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().ok() multiline", "src/bin/dl_dualroute.rs", "fn attach_roots() -> Option<String> {\n    env::var(\n        \"GRAPHLAW_ATTACH_ROOTS\",\n    )\n    .ok()\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().unwrap_or_else(|_|)", "src/bin/dl_dualroute.rs", "fn attach_roots() -> String {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|_| \"/\".to_string())\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty env::var().unwrap_or_else(|_err|)", "src/bin/dl_dualroute.rs", "fn allow_root() -> String {\n    env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|_err| String::from(\".\"))\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"dirty xsd:boolean wildcard SqlLiteral::Boolean(false)", "src/bin/dl_dualroute.rs", "fn parse_lit(dt: Option<&str>, val_str: &str) -> SqlLiteral {\n    match dt {\n        Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => match val_str {\n            \"true\" | \"1\" => SqlLiteral::Boolean(true),\n            _ => SqlLiteral::Boolean(false),\n        },\n        _ => SqlLiteral::Null,\n    }\n}\n", 1, 5, llmcheat.SeverityHigh},
		{"dirty xsd:boolean wildcard bare false", "src/bin/dl_dualroute.rs", "fn parse_bool(dt: &str, val_str: &str) -> bool {\n    if dt == \"xsd:boolean\" {\n        return match val_str {\n            \"true\" | \"1\" => true,\n            _ => false,\n        };\n    }\n    false\n}\n", 1, 5, llmcheat.SeverityHigh},
		{"dirty xsd:boolean matches! macro", "src/bin/dl_dualroute.rs", "fn parse_bool(dt: &str, val_str: &str) -> SqlLiteral {\n    if dt == \"http://www.w3.org/2001/XMLSchema#boolean\" {\n        let b = matches!(val_str.as_str(), \"true\" | \"1\");\n        return SqlLiteral::Boolean(b);\n    }\n    SqlLiteral::Null\n}\n", 1, 3, llmcheat.SeverityHigh},
		{"dirty .parse::<bool>().unwrap_or(false)", "src/bin/dl_dualroute.rs", "fn parse_flag(s: &str) -> bool {\n    s.parse::<bool>().unwrap_or(false)\n}\n", 1, 2, llmcheat.SeverityHigh},
		{"clean explicit VarError match", "src/bin/dl_dualroute.rs", "fn read_attach_roots() -> Result<Option<String>, Fail> {\n    match std::env::var(\"GRAPHLAW_ATTACH_ROOTS\") {\n        Ok(s) => Ok(Some(s)),\n        Err(std::env::VarError::NotPresent) => Ok(None),\n        Err(std::env::VarError::NotUnicode(_)) => Err(duckdb_fail(\"invalid UTF-8\")),\n    }\n}\n", 0, 0, ""},
		{"clean unwrap_or_else using VarError param", "src/bin/dl_dualroute.rs", "fn read_root() -> Result<String, VarError> {\n    std::env::var(\"GRAPHLAW_ATTACH_ROOTS\").unwrap_or_else(|e| handle_var_err(e))\n}\n", 0, 0, ""},
		{"clean doc comment mentioning env::var().ok()", "src/bin/dl_dualroute.rs", "/// avoids std::env::var(\"X\").ok() and env::var(\"X\").unwrap_or_else(|_| \"/\").\nfn read_attach_roots() -> Result<Option<String>, Fail> { Ok(None) }\n", 0, 0, ""},
		{"clean strict xsd:boolean parsing", "src/bin/dl_dualroute.rs", "fn parse_lit(dt: Option<&str>, val_str: String) -> Result<SqlLiteral, AstError> {\n    Ok(match dt {\n        Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => match val_str.as_str() {\n            \"true\" | \"1\" => SqlLiteral::Boolean(true),\n            \"false\" | \"0\" => SqlLiteral::Boolean(false),\n            _ => return Err(AstError::new(RefusalCode::MalformedAst, refusal_arm::LEGACY_MESSAGE)),\n        },\n        _ => SqlLiteral::Null,\n    })\n}\n", 0, 0, ""},
		{"clean unrelated wildcard false", "src/bin/dl_dualroute.rs", "fn is_enabled(mode: &str) -> bool {\n    match mode {\n        \"on\" => true,\n        _ => false,\n    }\n}\n", 0, 0, ""},
		{"clean parse::<bool>() propagates error", "src/bin/dl_dualroute.rs", "fn parse_flag(s: &str) -> Result<bool, std::str::ParseBoolError> {\n    s.parse::<bool>()\n}\n", 0, 0, ""},
		{"clean block comment xsd:boolean", "src/bin/dl_dualroute.rs", "/* Some(\"http://www.w3.org/2001/XMLSchema#boolean\") => _ => SqlLiteral::Boolean(false) */\nfn ok() -> bool { true }\n", 0, 0, ""},
	})
}

func TestDetect_ElixirAndNonTargetExtension(t *testing.T) {
	t.Parallel()
	runTable(t, []detectCase{
		{"dirty odrl and admissibility fail-open defaults", "lib/ash_pplan/chronon/gate.ex", "defmodule Gate do\n  def check(p) do\n    m = Map.get(p, :admissibility_mask, @admit_mask)\n    cond do\n      Map.get(p, :odrl_delegation_active, true) == false -> {:error, :delegation}\n      Map.get(p, :odrl_sort_valid, true) == false -> {:error, :sort}\n      true -> {:ok, m}\n    end\n  end\nend\n", 3, 0, ""},
		{"clean Map.fetch and default false", "lib/ash_pplan/chronon/gate.ex", "defmodule Gate do\n  def check(p) do\n    with {:ok, m} <- Map.fetch(p, :admissibility_mask),\n         true <- Map.get(p, :odrl_delegation_active, false),\n         true <- Map.get(p, :odrl_sort_valid, false) do\n      {:ok, m}\n    else\n      _ -> {:error, :unauthorized}\n    end\n  end\nend\n", 0, 0, ""},
		{"dirty p28_sil_v3_lease_valid defaults true", "lib/ash_pplan/chronon/dflss_dmedi.ex", "def check(opts) do\n  Keyword.get(opts, :p28_sil_v3_lease_valid, true)\nend\n", 1, 0, ""},
		{"clean release_leases toggle defaults true", "lib/ash_pplan/hpf/pipeline.ex", "def finish(opts) do\n  Keyword.get(opts, :release_leases, true)\nend\n", 0, 0, ""},
		{"dirty store_module silent Ets fallback", "lib/ash_pplan/reactor/durable/compensations/poll.ex", "def poll(%{durable: d}) do\n  mod = Map.get(d, :store_module, Ets)\n  other = Map.get(d, :store_module, AshPPlan.Reactor.Durable.Store.Ets)\n  {mod, other}\nend\n", 2, 0, ""},
		{"clean store_module fetched explicitly", "lib/ash_pplan/reactor/durable/compensations/poll.ex", "def poll(%{durable: d}) do\n  Map.fetch(d, :store_module)\nend\n", 0, 0, ""},
		{"dirty verify_ocel2_blocks skips on nil", "lib/ash_pplan/cgap_bridge.ex", "defp verify_ocel2_blocks(r, opts) do\n  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do\n    {nil, _} -> :ok\n    {b, h} -> verify_all(r, b, h)\n  end\nend\n", 1, 0, ""},
		{"clean verify_ocel2_blocks fails closed on nil", "lib/ash_pplan/cgap_bridge.ex", "defp verify_ocel2_blocks(r, opts) do\n  case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do\n    {nil, _} -> {:error, :spoliation}\n    {b, h} -> verify_all(r, b, h)\n  end\nend\n", 0, 0, ""},
		{"dirty DateTime.shift_zone returns unshifted dt", "lib/ash_pplan/clock.ex", "def to_utc(dt) do\n  case DateTime.shift_zone(dt, \"Etc/UTC\") do\n    {:ok, utc} -> utc\n    {:error, _} -> dt\n  end\nend\n", 1, 0, ""},
		{"clean DateTime.shift_zone propagates error", "lib/ash_pplan/clock.ex", "def to_utc(dt) do\n  case DateTime.shift_zone(dt, \"Etc/UTC\") do\n    {:ok, utc} -> {:ok, utc}\n    {:error, reason} -> {:error, {:shift_zone_failed, reason}}\n  end\nend\n", 0, 0, ""},
		{"clean non-target go-shaped txt", "notes.txt", "func do() error { if err != nil { return nil } }\n", 0, 0, ""},
		{"clean non-target py-shaped txt", "notes.txt", "except Exception:\n    return None\n", 0, 0, ""},
		{"clean non-target rs-shaped txt", "notes.txt", "parse(raw).unwrap_or_default()\n", 0, 0, ""},
	})
}
