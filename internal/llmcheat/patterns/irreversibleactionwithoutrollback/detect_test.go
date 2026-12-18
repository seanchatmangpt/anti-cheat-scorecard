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
