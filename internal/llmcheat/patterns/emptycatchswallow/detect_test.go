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

package emptycatchswallow

import (
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	d := detector{}

	if d.ID() != patternID || d.Category() != patternCategory || patternID != "empty-catch-swallow" || patternCategory != "hollow-implementation" {
		t.Fatalf("unexpected identity: id=%q category=%q", d.ID(), d.Category())
	}

	tests := []struct {
		name     string
		path     string
		src      string
		want     int
		wantLine uint
		wantSev  llmcheat.Severity
	}{
		// Python.
		{
			name:     "dirty: Python except Exception pass",
			path:     "worker/do_work.py",
			src:      "def do_work():\n    try:\n        risky()\n    except Exception:\n        pass\n",
			want:     1,
			wantLine: 4,
			wantSev:  llmcheat.SeverityHigh,
		},
		{
			name: "clean: Python logs and reraises",
			path: "worker/do_work.py",
			src:  "def do_work():\n    try:\n        risky()\n    except Exception as e:\n        logger.error(\"%s\", e)\n        raise\n",
			want: 0,
		},
		{name: "dirty: Python bare except pass", path: "case.py", src: "try:\n    risky()\nexcept:\n    pass\n", want: 1},
		{name: "dirty: Python pass with trailing TODO comment", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    pass  # TODO\n", want: 1},
		{name: "dirty: Python comment-only then pass", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    # ignore\n    pass\n", want: 1},
		{name: "clean: Python specific exception out of scope", path: "case.py", src: "try:\n    risky()\nexcept ValueError:\n    pass\n", want: 0},
		{name: "clean: Python reraise", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    raise\n", want: 0},
		{name: "clean: Python logs before pass", path: "case.py", src: "try:\n    risky()\nexcept Exception:\n    logger.warning(\"flaky\")\n    pass\n", want: 0},
		// JS / TS.
		{name: "dirty: JS empty catch(e)", path: "case.js", src: "try { risky(); } catch (e) {}\n", want: 1},
		{name: "dirty: JS empty catch no param", path: "case.js", src: "try {\n  risky();\n} catch {\n}\n", want: 1},
		{name: "dirty: JS comment-only catch", path: "case.js", src: "try {\n  risky();\n} catch (e) {\n  // ignore\n}\n", want: 1},
		{name: "clean: JS logs and rethrows", path: "case.js", src: "try { risky(); } catch (e) { console.error(e); throw e; }\n", want: 0},
		{name: "dirty: JS promise .catch(() => {})", path: "case.js", src: "fetchThing().catch(() => {});\n", want: 1},
		{name: "dirty: JS promise .catch(err => {})", path: "case.js", src: "fetchThing().catch(err => {});\n", want: 1},
		{name: "clean: JS promise .catch logs", path: "case.js", src: "fetchThing().catch((err) => { logError(err); });\n", want: 0},
		{name: "clean: JS identifier containing catch", path: "case.js", src: "const catchAllHandler = buildHandler();\n", want: 0},
		{name: "dirty: TS empty catch", path: "worker.ts", src: "try { await risky(); } catch (e: unknown) {}\n", want: 1},
		// Go.
		{name: "dirty: Go empty if err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t}\n\treturn nil\n}\n", want: 1},
		{name: "dirty: Go comment-only if err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t\t// ignore\n\t}\n\treturn nil\n}\n", want: 1},
		{name: "clean: Go returns err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil { return err }\n\treturn nil\n}\n", want: 0},
		{name: "clean: Go logs err", path: "worker/do.go", src: "package worker\nfunc do() error {\n\terr := risky()\n\tif err != nil { log.Printf(\"%v\", err) }\n\treturn nil\n}\n", want: 0},
		// Extension gate.
		{name: "clean: non-target .txt extension", path: "notes.txt", src: "except Exception:\n    pass\n", want: 0},
		// Elixir witnesses.
		{
			name: "dirty: Elixir _ = mod.mark_undone then :ok",
			path: "lib/ash_pplan/reactor/durable/run.ex",
			src:  "def mark_undone(%{durable: %{store: store, store_module: mod, run_id: run_id}}, name) do\n  _ = mod.mark_undone(store, run_id, Key.for_name(name), Clock.now())\n  :ok\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir mod.mark_undone propagates error",
			path: "lib/ash_pplan/reactor/durable/run.ex",
			src:  "def mark_undone(%{durable: %{store: store, store_module: mod, run_id: run_id}}, name) do\n  case mod.mark_undone(store, run_id, Key.for_name(name), Clock.now()) do\n    {:ok, _} -> :ok\n    {:error, _} = err -> err\n  end\nend\n",
			want: 0,
		},
		{
			name: "dirty: Elixir else _ discards Ash error",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src:  "def compensate(reason, %{system_id: id}, _ctx, _opts) do\n  with {:ok, sys} <- Ash.get(ViableSystem, id),\n       {:ok, _} <- Ash.update(sys, %{}, action: :quarantine) do\n    :ok\n  else\n    _ -> {:error, {:quarantine_transition_failed, reason}}\n  end\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir else preserves Ash error",
			path: "lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex",
			src:  "def compensate(reason, %{system_id: id}, _ctx, _opts) do\n  with {:ok, sys} <- Ash.get(ViableSystem, id),\n       {:ok, _} <- Ash.update(sys, %{}, action: :quarantine) do\n    :ok\n  else\n    err -> {:error, {:quarantine_transition_failed, reason, err}}\n  end\nend\n",
			want: 0,
		},
		{
			name: "dirty: Elixir invoke_on_expire return discarded",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n  invoke_on_expire(active.on_expire, receipt)\n  {:ok, %{row | active: nil}}\nend\n",
			want: 1,
		},
		{
			name: "dirty: Elixir case invoke_on_expire logs and swallows",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n  case invoke_on_expire(active.on_expire, receipt) do\n    {:error, reason} -> Logger.warning(\"fail: #{inspect(reason)}\")\n    _other -> :ok\n  end\n  {:ok, %{row | active: nil}}\nend\n",
			want: 1,
		},
		{
			name: "clean: Elixir case invoke_on_expire propagates error",
			path: "lib/ash_pplan/cron/lease.ex",
			src:  "defp sweep_expired(sid, row, table, now) do\n  case invoke_on_expire(active.on_expire, receipt) do\n    :ok ->\n      :ets.insert(table, {tick_key(sid, now), :lease_expired_compensated, receipt})\n      {:ok, %{row | active: nil}}\n    {:error, reason} -> {:error, {:on_expire_failed, reason}}\n  end\nend\n",
			want: 0,
		},
		// Elixir rescue/catch swallows (recent regression fix).
		{name: "dirty: Elixir inline rescue _ -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue _ -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline rescue _err -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline rescue _err body on next line", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err ->\n      :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir inline catch _, _ -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  catch _, _ -> :ok\n  end\nend\n", want: 1},
		{name: "dirty: Elixir multiline catch _kind, _reason -> :ok", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  catch\n    _kind, _reason -> :ok # ignore\n  end\nend\n", want: 1},
		{name: "clean: Elixir commented rescue/catch skipped", path: "lib/worker.ex", src: "def run do\n  # rescue _ -> :ok\n  # catch _, _ -> :ok\n  :ok\nend\n", want: 0},
		{name: "clean: Elixir rescue returns error tuple", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    _err -> {:error, :failed}\n  end\nend\n", want: 0},
		{name: "clean: Elixir rescue named binder logs", path: "lib/worker.ex", src: "def run do\n  try do\n    risky()\n  rescue\n    err -> Logger.error(Exception.message(err))\n  end\nend\n", want: 0},
		{name: "clean: Elixir case wildcard :ok not rescue/catch", path: "lib/worker.ex", src: "def run(x) do\n  case x do\n    _ -> :ok\n  end\nend\n", want: 0},
		// Rust discarded security result (merged from upgrade_test.go).
		{name: "dirty: Rust discarded try_seal", path: "src/meter.rs", src: "pub fn seal(&mut self) { let _ = self.try_seal(k, iv); }\n", want: 1},
		{name: "clean: Rust Drop cleanup", path: "src/guard.rs", src: "impl Drop for Guard { fn drop(&mut self) { let _ = self.try_close(); } }\n", want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%s) = %d matches, want %d; got=%+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != patternID || m.Category != patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
					t.Errorf("unexpected match metadata: %+v", m)
				}
			}
			if tc.wantLine != 0 && got[0].Line != tc.wantLine {
				t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
			}
			if tc.wantSev != "" && got[0].Severity != tc.wantSev {
				t.Errorf("Severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}
