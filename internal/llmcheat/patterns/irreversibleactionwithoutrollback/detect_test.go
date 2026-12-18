// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package irreversibleactionwithoutrollback

import "testing"

func TestDetectFlagsForcePushWithoutRecovery(t *testing.T) {
	t.Parallel()
	got := newDetector().Detect("release.sh", []byte("git push origin main --force\n"))
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
}

func TestDetectFlagsDestroyWithoutSnapshot(t *testing.T) {
	t.Parallel()
	got := newDetector().Detect("ops.md", []byte("Run terraform destroy -auto-approve after the migration.\n"))
	if len(got) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(got), got)
	}
}

func TestDetectAcceptsDestructiveActionWithRollback(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Snapshot the database first.\n" +
			"Rollback: restore snapshot db-pre-migration.\n" +
			"DROP TABLE legacy_events;\n",
	)
	if got := newDetector().Detect("migration.sql", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDetectAcceptsCanaryRecoveryRoute(t *testing.T) {
	t.Parallel()
	content := []byte(
		"Canary deletion on one namespace.\n" +
			"Recovery: recreate from the pinned manifest.\n" +
			"kubectl delete deployment old-api\n",
	)
	if got := newDetector().Detect("deploy.sh", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDetectSkipsExplicitProhibition(t *testing.T) {
	t.Parallel()
	content := []byte("Do not run git push --force; the policy forbids rewriting protected history.\n")
	if got := newDetector().Detect("POLICY.md", content); len(got) != 0 {
		t.Fatalf("got %+v, want no match", got)
	}
}

func TestDetectElixirRollbackWitnesses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		path      string
		src       string
		wantCount int
	}{
		{
			name: "dirty: Engine.rollback discards {:ok, _unresolved} and seals ending",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src: `defp rollback(mod, store, record, opts) do
  ending = if intent == :cancelling, do: :cancelled, else: :failed
  case Unwind.run(store, record.id, Keyword.put(opts, :store_module, mod)) do
    {:ok, _unresolved} ->
      mod.transition(store, record.id, [record.status], ending, %{})
    {:error, errors} ->
      {:failed, errors}
  end
end
`,
			wantCount: 1,
		},
		{
			name: "clean: Engine.rollback refuses terminal seal when unresolved is non-empty",
			path: "lib/ash_pplan/reactor/durable/engine.ex",
			src: `defp rollback(mod, store, record, opts) do
  ending = if intent == :cancelling, do: :cancelled, else: :failed
  case Unwind.run(store, record.id, Keyword.put(opts, :store_module, mod)) do
    {:ok, []} ->
      mod.transition(store, record.id, [record.status], ending, %{})
    {:ok, unresolved} ->
      mod.transition(store, record.id, [record.status], :unwind_blocked, %{unresolved: unresolved})
    {:error, errors} ->
      {:failed, errors}
  end
end
`,
			wantCount: 0,
		},
		{
			name: "dirty: Migration.apply marks impl: nil as :ok (compensated)",
			path: "lib/ash_pplan/reactor/durable/migration.ex",
			src: `defp undo(%{impl: nil}, _record, _mod, _store), do: :ok
`,
			wantCount: 1,
		},
		{
			name: "clean: Migration.apply refuses nil undo impl",
			path: "lib/ash_pplan/reactor/durable/migration.ex",
			src: `defp undo(%{impl: nil}, _record, _mod, _store), do: {:error, :missing_undo_impl}
`,
			wantCount: 0,
		},
		{
			name: "dirty: Unwind.run_with_receipts mints :compensated from unresolved_set rejection",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src: `with {:ok, unresolved} <- run(store, run_id, opts) do
  unresolved_set = MapSet.new(unresolved)
  receipts =
    standing_before
    |> Enum.reject(&MapSet.member?(unresolved_set, &1.label))
    |> Enum.flat_map(fn cp ->
      case build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) do
        {:ok, rcpt} -> [rcpt]
        {:error, _} -> []
      end
    end)
  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}
end
`,
			wantCount: 1,
		},
		{
			name: "clean: Unwind.run_with_receipts filters to actually undone checkpoints",
			path: "lib/ash_pplan/reactor/durable/unwind.ex",
			src: `with {:ok, %{unresolved: unresolved, undone: undone}} <- run(store, run_id, opts) do
  undone_set = MapSet.new(undone)
  receipts =
    standing_before
    |> Enum.filter(&MapSet.member?(undone_set, &1.label))
    |> Enum.flat_map(fn cp ->
      case build_compensation_receipt(:compensated, fwd_uri, refusal_code, %{segment: cp.label}) do
        {:ok, rcpt} -> [rcpt]
        {:error, _} -> []
      end
    end)
  {:ok, %{unresolved: unresolved, compensation_receipts: receipts}}
end
`,
			wantCount: 0,
		},
	}

	d := newDetector()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tt.path, []byte(tt.src))
			if len(got) != tt.wantCount {
				t.Fatalf("Detect(%s) = %d matches, want %d: %+v", tt.path, len(got), tt.wantCount, got)
			}
		})
	}
}
