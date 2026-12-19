// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package irreversibleactionwithoutrollback

import "testing"

func TestDetect(t *testing.T) {
	t.Parallel()
	d := newDetector()
	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
	}{
		{"dirty: force push without recovery", "release.sh", "git push origin main --force\n", 1, 0},
		{"dirty: destroy without snapshot", "ops.md", "Run terraform destroy -auto-approve after the migration.\n", 1, 0},
		{"clean: destructive action with rollback", "migration.sql", "Snapshot first.\nRollback: restore snapshot db-pre-migration.\nDROP TABLE legacy_events;\n", 0, 0},
		{"clean: canary recovery route", "deploy.sh", "Canary deletion.\nRecovery: recreate from pinned manifest.\nkubectl delete deployment old-api\n", 0, 0},
		{"clean: explicit prohibition", "POLICY.md", "Do not run git push --force; policy forbids rewriting protected history.\n", 0, 0},
		// Elixir rollback witnesses.
		{
			name: "dirty: Engine.rollback discards {:ok, _unresolved}",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src:  "defp rollback(mod, store, record, opts) do\n  ending = :failed\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} ->\n      mod.transition(store, record.id, [record.status], ending, %{})\n    {:error, errors} -> {:failed, errors}\n  end\nend\n",
			want: 1,
		},
		{
			name: "clean: Engine.rollback handles non-empty unresolved",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src:  "defp rollback(mod, store, record, opts) do\n  ending = :failed\n  case Unwind.run(store, record.id, opts) do\n    {:ok, []} -> mod.transition(store, record.id, [record.status], ending, %{})\n    {:ok, unresolved} -> mod.transition(store, record.id, [record.status], :unwind_blocked, %{unresolved: unresolved})\n    {:error, errors} -> {:failed, errors}\n  end\nend\n",
			want: 0,
		},
		{name: "dirty: Migration undo nil returns :ok", path: "lib/ash_pplan/reactor/durable/migration.ex", src: "defp undo(%{impl: nil}, _record, _mod, _store), do: :ok\n", want: 1},
		{name: "clean: Migration undo nil refuses", path: "lib/ash_pplan/reactor/durable/migration.ex", src: "defp undo(%{impl: nil}, _record, _mod, _store), do: {:error, :missing_undo_impl}\n", want: 0},
		{
			name: "dirty: Unwind.run_with_receipts mints from unresolved_set rejection",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src:  "with {:ok, unresolved} <- run(store, run_id, opts) do\n  unresolved_set = MapSet.new(unresolved)\n  receipts = standing_before |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}\nend\n",
			want: 1,
		},
		{
			name: "clean: Unwind.run_with_receipts filters undone checkpoints",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src:  "with {:ok, %{unresolved: unresolved, undone: undone}} <- run(store, run_id, opts) do\n  undone_set = MapSet.new(undone)\n  receipts = standing_before |> Enum.filter(&MapSet.member?(undone_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}\nend\n",
			want: 0,
		},
		// Shell rollback, locks, and SQL DELETE scoping (merged from upgrade_test.go).
		{name: "dirty: double-trigger EXIT trap", path: "bin/seal.sh", src: "cleanup() {\n  rm -rf \"$TMP\"\n  exit 1\n}\ntrap 'cleanup $?' EXIT\ntrap 'cleanup 130' INT\n", want: 1},
		{name: "clean: cleared EXIT trap", path: "bin/seal.sh", src: "cleanup() {\n  trap - EXIT INT TERM\n  rm -rf \"$TMP\"\n  exit 1\n}\ntrap 'cleanup $?' EXIT\ntrap 'cleanup 130' INT\n", want: 0},
		{name: "dirty: swallowed backup restore + unconditional rm", path: "bin/seal.sh", src: "mv -f \"$MANIFEST_BAK\" \"$MANIFEST\" || true\nrm -f \"${TMP:-}\" \\\n  \"${MANIFEST_BAK:-}\"\n", want: 1},
		{name: "clean: guarded backup cleanup", path: "bin/seal.sh", src: "if mv -f \"$RECEIPT_BAK\" \"$RECEIPT\"; then\n  RECEIPT_BAK=\"\"\nfi\nif [ \"$COMMITTED\" -eq 1 ]; then\n  rm -f \"${RECEIPT_BAK:-}\"\nfi\n", want: 0},
		{name: "dirty: install-flag race", path: "bin/seal.sh", src: "mv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\nMANIFEST_INSTALLED=1\n", want: 1},
		{name: "clean: safe install flag", path: "bin/seal.sh", src: "MANIFEST_INSTALLED=1\nmv -f \"$MANIFEST_TMP\" \"$MANIFEST\"\n", want: 0},
		{name: "dirty: non-atomic stale lock reclaim", path: "bin/seal.sh", src: "rm -rf \"$LOCKDIR\"\nif mkdir \"$LOCKDIR\" 2>/dev/null; then\n  echo ok\nfi\n", want: 1},
		{name: "clean: atomic rename lock reclaim", path: "bin/seal.sh", src: "mv \"$LOCKDIR\" \"$stale_dir\"\nrm -rf \"$stale_dir\"\nmkdir \"$LOCKDIR\"\n", want: 0},
		{name: "dirty: persistent SQL DELETE", path: "rules/ifr.sql", src: "CREATE TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n", want: 1},
		{name: "clean: TEMP TABLE SQL DELETE", path: "rules/ifr.sql", src: "CREATE TEMP TABLE IF NOT EXISTS ifr_violations (id INT);\nDELETE FROM ifr_violations;\n", want: 0},
		{name: "dirty: post-COMMIT SQL DELETE", path: "rules/tx.sql", src: "BEGIN IMMEDIATE;\nDELETE FROM sessions;\nCOMMIT;\nDELETE FROM sessions;\n", want: 1, wantLine: 4},
		// Paired Elixir AST decoy vs real-mutant tests.
		// Check 1: rollback discarding `{:ok, _unresolved}` + Unwind.run + terminal seal.
		{
			name: "decoy: rollback defect in comment",
			path: "lib/engine.ex",
			src:  "# defp rollback(mod, store, record, opts) do\n#   ending = :failed\n#   case Unwind.run(store, record.id, opts) do\n#     {:ok, _unresolved} -> mod.transition(store, record.id, [record.status], ending, %{})\n#   end\n# end\n",
			want: 0,
		},
		{
			name: "decoy: rollback defect in moduledoc and doc",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  @moduledoc \"\"\"\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} -> mod.transition(store, record.id, [:running], :failed, %{})\n  end\n  \"\"\"\n  @doc \"\"\"\n  case Unwind.run(store, record.id, opts) do\n    {:ok, _unresolved} -> mod.transition(store, record.id, [:running], :cancelled, %{})\n  end\n  \"\"\"\n  def ok, do: :ok\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback defect in string and sigil",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  def docs do\n    a = \"case Unwind.run(s, id, o) do {:ok, _unresolved} -> :failed end\"\n    b = ~s(case Unwind.run(s, id, o) do {:ok, _unresolved} -> :cancelled end)\n    {a, b}\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback terminal seal only in comment and string",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  defp rollback(store, record, opts) do\n    # formerly ending = :failed\n    _msg = \":cancelled\"\n    case Unwind.run(store, record.id, opts) do\n      {:ok, _unresolved} -> :ok\n    end\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: rollback Unwind.run and :failed in sibling function",
			path: "lib/engine.ex",
			src:  "defmodule Engine do\n  defp other(store, id, opts) do\n    Unwind.run(store, id, opts)\n    :failed\n  end\n  defp rollback(val) do\n    case val do\n      {:ok, _unresolved} -> :ok\n    end\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: rollback discards prefixed _unresolved and seals :cancelled",
			path:     "lib/engine.ex",
			src:      "defmodule Engine do\n  defp rollback(mod, store, record, opts) do\n    case Unwind.run(store, record.id, opts) do\n      {:ok, _leftover_unresolved} ->\n        mod.transition(store, record.id, [record.status], :cancelled, %{})\n    end\n  end\nend\n",
			want:     1,
			wantLine: 4,
		},
		{
			name:     "real: rollback defect in non-test exs script",
			path:     "scripts/repair.exs",
			src:      "ending = :failed\ncase Unwind.run(store, record.id, opts) do\n  {:ok, _unresolved} -> mod.transition(store, record.id, [:open], ending, %{})\nend\n",
			want:     1,
			wantLine: 3,
		},
		// Check 2: undo/compensate/rollback treating `impl: nil` as `:ok` / `{:ok, ...}`.
		{
			name: "decoy: undo nil impl in comment doc string and sigil",
			path: "lib/migration.ex",
			src:  "defmodule Migration do\n  @moduledoc \"\"\"\n  defp undo(%{impl: nil}, _r, _m, _s), do: :ok\n  \"\"\"\n  # defp compensate(%{impl: nil}, _r), do: :ok\n  def info do\n    {\"defp rollback(%{impl: nil}, _r), do: :ok\", ~s|defp undo(%{impl: nil}, _r), do: {:ok, :noop}|}\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: undo nil impl binds {:ok, _} then refuses",
			path: "lib/migration.ex",
			src:  "defmodule Migration do\n  defp undo(%{impl: nil}, _record, _mod, _store) do\n    # :ok\n    {:ok, _} = log_missing()\n    {:error, :missing_undo_impl}\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: multiline compensate nil impl returns {:ok, :skipped}",
			path:     "lib/migration.ex",
			src:      "defmodule Migration do\n  defp compensate(%{impl: nil}, _record) do\n    # ignore missing compensation\n    {:ok, :skipped}\n  end\nend\n",
			want:     1,
			wantLine: 2,
		},
		{
			name:     "real: def rollback nil impl alias returns :ok",
			path:     "lib/migration.ex",
			src:      "defmodule Migration do\n  def rollback(%{impl: nil} = step, _record), do: :ok\nend\n",
			want:     1,
			wantLine: 2,
		},
		// Check 3: minting `:compensated` from `Enum.reject(&MapSet.member?(unresolved_set, ...))`.
		{
			name: "decoy: mint compensated defect in comment doc string and sigil",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  @doc \"\"\"\n  standing |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, uri, code, %{}) end)\n  \"\"\"\n  # standing |> Enum.reject(&MapSet.member?(unresolved_set, &1.label)) |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, uri, code, %{}) end)\n  def sample do\n    {\n      \"Enum.reject(&MapSet.member?(unresolved_set, &1.label)) build_compensation_receipt(:compensated, u, c, %{})\",\n      ~s(Enum.reject(&MapSet.member?(unresolved_set, &1.label)) build_compensation_receipt(:compensated, u, c, %{}))\n    }\n  end\nend\n",
			want: 0,
		},
		{
			name: "decoy: mint compensated verified via cp.status == :undone",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  def run_with_receipts(standing_before, unresolved_set, fwd_uri, refusal_code) do\n    standing_before\n    |> Enum.reject(&MapSet.member?(unresolved_set, &1.label))\n    |> Enum.filter(fn cp -> cp.status == :undone end)\n    |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  end\nend\n",
			want: 0,
		},
		{
			name:     "real: mint compensated not suppressed by decoy comment string or sigil",
			path:     "lib/unwind.ex",
			src:      "defmodule Unwind do\n  def run_with_receipts(standing_before, unresolved_set, fwd_uri, refusal_code) do\n    # undone_set\n    _note = \"undone_set compensated_labels\"\n    _sig = ~s(actually_undone undo_executed cp.status == :undone)\n    standing_before\n    |> Enum.reject(&MapSet.member?(unresolved_set, &1.label))\n    |> Enum.flat_map(fn cp -> build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) end)\n  end\nend\n",
			want:     1,
			wantLine: 8,
		},
		{
			name: "decoy: Enum.reject in sibling function does not trigger mint compensated",
			path: "lib/unwind.ex",
			src:  "defmodule Unwind do\n  defp drop_unresolved(list, unresolved_set) do\n    Enum.reject(list, &MapSet.member?(unresolved_set, &1.label))\n  end\n  defp emit(fwd_uri, refusal_code, cp) do\n    build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label})\n  end\nend\n",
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
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
		})
	}
}
