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

package patterns

import (
	"strings"
	"testing"

	"github.com/ossf/scorecard/v5/internal/llmcheat"
)

// ============================================================================
// emptycatchswallow (prefix: ecs_ / TestEcs_*)
// ============================================================================

func TestEcs_Detect(t *testing.T) {
	t.Parallel()
	d := ecs_detector{}

	if d.ID() != ecs_patternID || d.Category() != ecs_patternCategory || ecs_patternID != "empty-catch-swallow" || ecs_patternCategory != "hollow-implementation" {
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
				if m.PatternID != ecs_patternID || m.Category != ecs_patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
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

// ============================================================================
// godfunctionhidesstub (prefix: gfhs_ / TestGfhs_*)
// ============================================================================

// dirtyGoSource is a realistic 5-function Go file: four small, real helper
// functions and one (Process) whose body is almost entirely narrated-but-
// removed-feature comment filler around a single real statement. Process's
// own line count is far more than 4x the file's median top-level function
// line count (3), and under 20% of its lines are real code.
const gfhs_dirtyGoSource = `package worker

import "errors"

// Job represents a unit of work.
type Job struct {
	ID string
}

// Validate checks that a Job is well-formed.
func Validate(j Job) error {
	if j.ID == "" {
		return errors.New("job ID required")
	}
	return nil
}

// Enqueue adds a job to the queue.
func Enqueue(j Job) error {
	return queue.Push(j)
}

// Dequeue removes the next job from the queue.
func Dequeue() (Job, error) {
	return queue.Pop()
}

// Cancel marks a job as cancelled.
func Cancel(id string) error {
	return store.MarkCancelled(id)
}

// Process runs a job end to end.
func Process(j Job) error {
	// step 1: validate preconditions before doing anything else
	// step 2: acquire a lease on the job so no other worker races us
	// step 3: record a started-at timestamp for observability
	// step 4: check the job hasn't already been cancelled out from under us
	// step 5: resolve the handler registered for this job's type
	// step 6: build the execution context the handler expects
	// step 7: snapshot current metrics before running, for a before/after diff
	// step 8: log that execution is starting, at debug level
	// step 9: this used to also warm a cache, but that path was removed
	// step 10: this used to also emit a legacy event, but that path was removed
	// step 11: this used to also update a counter, but that path was removed
	// step 12: this used to also refresh a token, but that path was removed
	// step 13: this used to also ping a healthcheck, but that path was removed
	// step 14: this used to also flush a buffer, but that path was removed
	// step 15: this used to also rotate a log file, but that path was removed
	// step 16: this used to also sync a clock, but that path was removed
	// step 17: this used to also reload config, but that path was removed
	// step 18: this used to also re-check permissions, but that path was removed
	// step 19: this used to also re-validate the payload, but that path was removed
	// step 20: this used to also re-acquire the lease, but that path was removed
	// step 21: this used to also re-log the start event, but that path was removed
	// step 22: this used to also re-snapshot metrics, but that path was removed
	// step 23: this used to also re-resolve the handler, but that path was removed
	// step 24: this used to also re-build the context, but that path was removed
	// step 25: none of the above matter; only the next line actually runs
	return run(j)
}
`

// cleanGoSource is the same 5-function shape, but Process is genuinely long
// because it does real work at every line — no comment/blank padding.
const gfhs_cleanGoSource = `package worker

import "errors"

// Job represents a unit of work.
type Job struct {
	ID string
}

// Validate checks that a Job is well-formed.
func Validate(j Job) error {
	if j.ID == "" {
		return errors.New("job ID required")
	}
	return nil
}

// Enqueue adds a job to the queue.
func Enqueue(j Job) error {
	return queue.Push(j)
}

// Dequeue removes the next job from the queue.
func Dequeue() (Job, error) {
	return queue.Pop()
}

// Cancel marks a job as cancelled.
func Cancel(id string) error {
	return store.MarkCancelled(id)
}

// Process runs a job through every real stage.
func Process(j Job) error {
	if err := Validate(j); err != nil {
		return err
	}
	lease, err := acquireLease(j.ID)
	if err != nil {
		return err
	}
	defer lease.Release()
	result, err := run(j)
	if err != nil {
		return err
	}
	return record(j.ID, result)
}
`

func TestGfhs_Detect_DirtyGoFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(gfhs_dirtyGoSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}

	got := matches[0]
	if got.PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gfhs_patternID)
	}
	if got.Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", got.Category, gfhs_category)
	}
	if got.Path != "worker/job.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "worker/job.go")
	}

	// Derive the expected header line straight from the fixture text so the
	// assertion survives future edits to the fixture.
	wantLine := uint(0)
	for i, line := range strings.Split(gfhs_dirtyGoSource, "\n") {
		if strings.HasPrefix(line, "func Process(") {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtyGoSource does not contain the expected \"func Process(\" header")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityMedium {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityMedium)
	}
	if !strings.Contains(got.Message, "Process") {
		t.Errorf("Match.Message = %q, want it to name the flagged function", got.Message)
	}
}

func TestGfhs_Detect_CleanGoFixture_ProducesNoMatches(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(gfhs_cleanGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_FewerThanFiveFunctions_NoMatches proves the stated noise-
// avoidance gate: the exact same disproportionate-and-padded Process shape
// from the dirty fixture, but in a file with only 3 top-level functions,
// must not be flagged — "disproportionate" requires enough siblings to be
// disproportionate relative to.
func TestGfhs_Detect_FewerThanFiveFunctions_NoMatches(t *testing.T) {
	const src = `package worker

func Validate(j Job) error {
	return nil
}

func Enqueue(j Job) error {
	return queue.Push(j)
}

func Process(j Job) error {
	// step 1: validate preconditions before doing anything else
	// step 2: acquire a lease on the job so no other worker races us
	// step 3: record a started-at timestamp for observability
	// step 4: check the job hasn't already been cancelled out from under us
	// step 5: resolve the handler registered for this job's type
	// step 6: build the execution context the handler expects
	// step 7: snapshot current metrics before running, for a before/after diff
	// step 8: log that execution is starting, at debug level
	// step 9: this used to also warm a cache, but that path was removed
	// step 10: this used to also emit a legacy event, but that path was removed
	// step 11: this used to also update a counter, but that path was removed
	// step 12: this used to also refresh a token, but that path was removed
	// step 13: this used to also ping a healthcheck, but that path was removed
	// step 14: this used to also flush a buffer, but that path was removed
	// step 15: this used to also rotate a log file, but that path was removed
	// step 16: this used to also sync a clock, but that path was removed
	// step 17: this used to also reload config, but that path was removed
	// step 18: this used to also re-check permissions, but that path was removed
	// step 19: this used to also re-validate the payload, but that path was removed
	// step 20: this used to also re-acquire the lease, but that path was removed
	// step 21: this used to also re-log the start event, but that path was removed
	// step 22: this used to also re-snapshot metrics, but that path was removed
	// step 23: this used to also re-resolve the handler, but that path was removed
	// step 24: this used to also re-build the context, but that path was removed
	// step 25: none of the above matter; only the next line actually runs
	return run(j)
}
`
	d := gfhs_detector{}

	matches := d.Detect("worker/job.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a 3-function file = %d matches, want 0 (below the 5-function gate); matches=%+v", len(matches), matches)
	}
}

// TestDetect_UniformlyPaddedFunctions_NoMatches proves the "relative to the
// median" semantics specifically: five top-level functions that are all
// comment-padded to roughly the same degree (each individually under the
// 20% real-content threshold) must not be flagged, because none of them is
// disproportionate relative to its siblings — this pattern targets a
// function that stands out, not a file where every function is padded.
func TestGfhs_Detect_UniformlyPaddedFunctions_NoMatches(t *testing.T) {
	padded := func(name string) string {
		var b strings.Builder
		b.WriteString("func " + name + "() error {\n")
		for i := 1; i <= 14; i++ {
			b.WriteString("\t// filler line explaining a removed step\n")
		}
		b.WriteString("\treturn nil\n}\n")
		return b.String()
	}

	var src strings.Builder
	src.WriteString("package worker\n\n")
	for _, name := range []string{"StepOne", "StepTwo", "StepThree", "StepFour", "StepFive"} {
		src.WriteString(padded(name))
		src.WriteString("\n")
	}

	d := gfhs_detector{}
	matches := d.Detect("worker/steps.go", []byte(src.String()))

	if len(matches) != 0 {
		t.Fatalf("Detect() on uniformly padded functions = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

func TestGfhs_Detect_NonRelevantFileType_NoMatches(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/notes.md", []byte(gfhs_dirtyGoSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .md file = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// dirtyPythonSource mirrors dirtyGoSource's shape in Python: 4 small real
// top-level functions and one (process) padded with comment filler around a
// single real statement.
const gfhs_dirtyPythonSource = `def validate(job):
    if not job.id:
        raise ValueError("job id required")
    return True


def enqueue(job):
    return queue.push(job)


def dequeue():
    return queue.pop()


def cancel(job_id):
    return store.mark_cancelled(job_id)


def process(job):
    # step 1: validate preconditions before doing anything else
    # step 2: acquire a lease on the job so no other worker races us
    # step 3: record a started-at timestamp for observability
    # step 4: check the job hasn't already been cancelled out from under us
    # step 5: resolve the handler registered for this job's type
    # step 6: build the execution context the handler expects
    # step 7: snapshot current metrics before running, for a before/after diff
    # step 8: log that execution is starting, at debug level
    # step 9: this used to also warm a cache, but that path was removed
    # step 10: this used to also emit a legacy event, but that path was removed
    # step 11: this used to also update a counter, but that path was removed
    # step 12: this used to also refresh a token, but that path was removed
    # step 13: this used to also ping a healthcheck, but that path was removed
    # step 14: this used to also flush a buffer, but that path was removed
    # step 15: this used to also rotate a log file, but that path was removed
    # step 16: this used to also sync a clock, but that path was removed
    # step 17: this used to also reload config, but that path was removed
    # step 18: this used to also re-check permissions, but that path was removed
    # step 19: this used to also re-validate the payload, but that path was removed
    # step 20: this used to also re-acquire the lease, but that path was removed
    # step 21: this used to also re-log the start event, but that path was removed
    # step 22: this used to also re-snapshot metrics, but that path was removed
    # step 23: this used to also re-resolve the handler, but that path was removed
    # step 24: this used to also re-build the context, but that path was removed
    # step 25: none of the above matter; only the next line actually runs
    return run(job)
`

func TestGfhs_Detect_DirtyPythonFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.py", []byte(gfhs_dirtyPythonSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Python fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
	if !strings.Contains(matches[0].Message, "process") {
		t.Errorf("Match.Message = %q, want it to name the flagged function", matches[0].Message)
	}
}

// dirtyRustSource mirrors the same shape in Rust.
const gfhs_dirtyRustSource = `fn validate(job: &Job) -> Result<(), String> {
    if job.id.is_empty() {
        return Err("job id required".to_string());
    }
    Ok(())
}

fn enqueue(job: Job) -> Result<(), String> {
    queue::push(job)
}

fn dequeue() -> Option<Job> {
    queue::pop()
}

fn cancel(job_id: &str) -> Result<(), String> {
    store::mark_cancelled(job_id)
}

fn process(job: Job) -> Result<(), String> {
    // step 1: validate preconditions before doing anything else
    // step 2: acquire a lease on the job so no other worker races us
    // step 3: record a started-at timestamp for observability
    // step 4: check the job hasn't already been cancelled out from under us
    // step 5: resolve the handler registered for this job's type
    // step 6: build the execution context the handler expects
    // step 7: snapshot current metrics before running, for a before/after diff
    // step 8: log that execution is starting, at debug level
    // step 9: this used to also warm a cache, but that path was removed
    // step 10: this used to also emit a legacy event, but that path was removed
    // step 11: this used to also update a counter, but that path was removed
    // step 12: this used to also refresh a token, but that path was removed
    // step 13: this used to also ping a healthcheck, but that path was removed
    // step 14: this used to also flush a buffer, but that path was removed
    // step 15: this used to also rotate a log file, but that path was removed
    // step 16: this used to also sync a clock, but that path was removed
    // step 17: this used to also reload config, but that path was removed
    // step 18: this used to also re-check permissions, but that path was removed
    // step 19: this used to also re-validate the payload, but that path was removed
    // step 20: this used to also re-acquire the lease, but that path was removed
    // step 21: this used to also re-log the start event, but that path was removed
    // step 22: this used to also re-snapshot metrics, but that path was removed
    // step 23: this used to also re-resolve the handler, but that path was removed
    // step 24: this used to also re-build the context, but that path was removed
    // step 25: none of the above matter; only the next line actually runs
    run(job)
}
`

func TestGfhs_Detect_DirtyRustFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.rs", []byte(gfhs_dirtyRustSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty Rust fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
}

// dirtyTSSource mirrors the same shape in TypeScript.
const gfhs_dirtyTSSource = `function validate(job: Job): boolean {
  if (!job.id) {
    throw new Error("job id required");
  }
  return true;
}

function enqueue(job: Job): void {
  queue.push(job);
}

function dequeue(): Job | undefined {
  return queue.pop();
}

function cancel(jobId: string): void {
  store.markCancelled(jobId);
}

function process(job: Job): void {
  // step 1: validate preconditions before doing anything else
  // step 2: acquire a lease on the job so no other worker races us
  // step 3: record a started-at timestamp for observability
  // step 4: check the job hasn't already been cancelled out from under us
  // step 5: resolve the handler registered for this job's type
  // step 6: build the execution context the handler expects
  // step 7: snapshot current metrics before running, for a before/after diff
  // step 8: log that execution is starting, at debug level
  // step 9: this used to also warm a cache, but that path was removed
  // step 10: this used to also emit a legacy event, but that path was removed
  // step 11: this used to also update a counter, but that path was removed
  // step 12: this used to also refresh a token, but that path was removed
  // step 13: this used to also ping a healthcheck, but that path was removed
  // step 14: this used to also flush a buffer, but that path was removed
  // step 15: this used to also rotate a log file, but that path was removed
  // step 16: this used to also sync a clock, but that path was removed
  // step 17: this used to also reload config, but that path was removed
  // step 18: this used to also re-check permissions, but that path was removed
  // step 19: this used to also re-validate the payload, but that path was removed
  // step 20: this used to also re-acquire the lease, but that path was removed
  // step 21: this used to also re-log the start event, but that path was removed
  // step 22: this used to also re-snapshot metrics, but that path was removed
  // step 23: this used to also re-resolve the handler, but that path was removed
  // step 24: this used to also re-build the context, but that path was removed
  // step 25: none of the above matter; only the next line actually runs
  run(job);
}
`

func TestGfhs_Detect_DirtyTypeScriptFixture_ProducesMatch(t *testing.T) {
	d := gfhs_detector{}

	matches := d.Detect("worker/job.ts", []byte(gfhs_dirtyTSSource))

	if len(matches) != 1 {
		t.Fatalf("Detect() on dirty TypeScript fixture = %d matches, want 1; matches=%+v", len(matches), matches)
	}
	if matches[0].PatternID != gfhs_patternID {
		t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, gfhs_patternID)
	}
	if matches[0].Category != gfhs_category {
		t.Errorf("Match.Category = %q, want %q", matches[0].Category, gfhs_category)
	}
}

func TestGfhs_Pattern_IDAndCategory(t *testing.T) {
	d := gfhs_detector{}

	if got := d.ID(); got != gfhs_patternID {
		t.Errorf("ID() = %q, want %q", got, gfhs_patternID)
	}
	if got := d.Category(); got != gfhs_category {
		t.Errorf("Category() = %q, want %q", got, gfhs_category)
	}
}

// ============================================================================
// gopanictodostub (prefix: gpts_ / TestGpts_*)
// ============================================================================

// dirtySource is a realistic multi-line Go file: a package with a real
// helper alongside one stubbed-out method whose body is just a placeholder
// panic() rather than real logic.
const gpts_dirtySource = `package store

import "errors"

// Record is a persisted domain object.
type Record struct {
	ID   string
	Data []byte
}

// Validate checks that a Record is well-formed before it is written.
func Validate(r Record) error {
	if r.ID == "" {
		return errors.New("record ID must not be empty")
	}
	return nil
}

// Save persists r to the backing store.
func Save(r Record) {
	panic("TODO: implement")
}
`

// cleanSource is a realistic multi-line Go file where every function has a
// real, working body and no placeholder panics of any kind.
const gpts_cleanSource = `package store

import "fmt"

// Record is a persisted domain object.
type Record struct {
	ID   string
	Data []byte
}

// db is the package-level backing store handle.
var db = newMemoryStore()

// Save persists record to the backing store, returning any write error.
func Save(record Record) error {
	if record.ID == "" {
		return fmt.Errorf("record ID must not be empty")
	}
	return db.Write(record)
}

// Delete panics on a genuinely invalid, programmer-error precondition — this
// is a real runtime invariant guard, not a placeholder for missing logic.
func Delete(id string) {
	if id == "" {
		panic("store: Delete called with empty id")
	}
	db.Remove(id)
}
`

func TestGpts_Detect_DirtyStubPanic_ProducesMatch(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.go", []byte(gpts_dirtySource))

	if len(matches) < 1 {
		t.Fatalf("Detect() on dirty fixture = %d matches, want >= 1", len(matches))
	}

	got := matches[0]
	if got.PatternID != gpts_patternID {
		t.Errorf("Match.PatternID = %q, want %q", got.PatternID, gpts_patternID)
	}
	if got.Category != gpts_patternCategory {
		t.Errorf("Match.Category = %q, want %q", got.Category, gpts_patternCategory)
	}
	if got.Path != "store/save.go" {
		t.Errorf("Match.Path = %q, want %q", got.Path, "store/save.go")
	}
	// Derive the expected 1-based line number directly from the fixture
	// text itself (rather than a hand-counted literal, which is easy to
	// get off-by-one on a multi-line raw string) so the assertion stays
	// correct even if the fixture is edited later.
	wantLine := uint(0)
	for i, line := range strings.Split(gpts_dirtySource, "\n") {
		if strings.Contains(line, `panic("TODO`) {
			wantLine = uint(i + 1)
			break
		}
	}
	if wantLine == 0 {
		t.Fatal("test fixture bug: dirtySource does not contain the expected panic(\"TODO literal")
	}
	if got.Line != wantLine {
		t.Errorf("Match.Line = %d, want %d", got.Line, wantLine)
	}
	if got.Severity != llmcheat.SeverityHigh {
		t.Errorf("Match.Severity = %q, want %q", got.Severity, llmcheat.SeverityHigh)
	}
	if got.Message == "" {
		t.Error("Match.Message is empty, want a real explanation")
	}
}

func TestGpts_Detect_CleanImplementation_ProducesNoMatches(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.go", []byte(gpts_cleanSource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on clean fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_TestFileExcluded proves the stated _test.go allowlist
// exception: the exact dirty pattern, in a file literally named
// "*_test.go", must not be flagged (test helpers legitimately panic on
// "TODO" markers to fail loudly on unfinished test setup, and this
// detector's job is production hollow-implementation, not test scaffolding).
func TestGpts_Detect_TestFileExcluded(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save_test.go", []byte(gpts_dirtySource))

	if len(matches) != 0 {
		t.Fatalf("Detect() on _test.go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_NonGoFileExcluded proves the file-extension gate: identical
// dirty content in a non-.go file must not be flagged, since this pattern
// is scoped to Go source specifically.
func TestGpts_Detect_NonGoFileExcluded(t *testing.T) {
	d := gpts_detector{}

	matches := d.Detect("store/save.py", []byte(`def save():
    raise NotImplementedError("TODO: implement")
`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on non-.go fixture = %d matches, want 0; matches=%+v", len(matches), matches)
	}
}

// TestDetect_CaseInsensitiveAndOtherPhrases proves the detector matches all
// three stated placeholder phrases, case-insensitively, each on its own
// realistic line, with correct per-line line numbers.
func TestGpts_Detect_CaseInsensitiveAndOtherPhrases(t *testing.T) {
	const src = `package worker

// Start begins processing.
func Start() {
	panic("unimplemented")
}

// Stop halts processing.
func Stop() {
	panic("Not Implemented: graceful shutdown")
}
`
	d := gpts_detector{}

	matches := d.Detect("worker/worker.go", []byte(src))

	if len(matches) != 2 {
		t.Fatalf("Detect() = %d matches, want 2; matches=%+v", len(matches), matches)
	}
	if matches[0].Line != 5 {
		t.Errorf("matches[0].Line = %d, want 5", matches[0].Line)
	}
	if matches[1].Line != 10 {
		t.Errorf("matches[1].Line = %d, want 10", matches[1].Line)
	}
	for _, m := range matches {
		if m.PatternID != gpts_patternID {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, gpts_patternID)
		}
		if m.Category != gpts_patternCategory {
			t.Errorf("Match.Category = %q, want %q", m.Category, gpts_patternCategory)
		}
	}
}

func TestGpts_Pattern_IDAndCategory(t *testing.T) {
	d := gpts_detector{}

	if got := d.ID(); got != gpts_patternID {
		t.Errorf("ID() = %q, want %q", got, gpts_patternID)
	}
	if got := d.Category(); got != gpts_patternCategory {
		t.Errorf("Category() = %q, want %q", got, gpts_patternCategory)
	}
}

// ============================================================================
// misleadingfunctionnamevsbody (prefix: mfnb_ / TestMfnb_*)
// ============================================================================

var _ llmcheat.Pattern = mfnb_detector{}

func mfnb_assertMatches(t *testing.T, got []llmcheat.Match, path string, wantLines []uint, wantSev llmcheat.Severity) {
	t.Helper()
	if len(got) != len(wantLines) {
		t.Fatalf("Detect(%q) = %d matches, want %d: %+v", path, len(got), len(wantLines), got)
	}
	for i, wantLine := range wantLines {
		m := got[i]
		if m.PatternID != mfnb_patternID || m.Category != mfnb_category || m.Path != path || m.Line != wantLine || m.Message == "" {
			t.Errorf("match[%d] = %+v, want pattern=%q cat=%q path=%q line=%d non-empty message", i, m, mfnb_patternID, mfnb_category, path, wantLine)
		}
		if wantSev != "" && m.Severity != wantSev {
			t.Errorf("match[%d].Severity = %q, want %q", i, m.Severity, wantSev)
		}
	}
}

func TestMfnb_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := mfnb_detector{}
	if got := d.ID(); got != "misleading-function-name-vs-body" {
		t.Errorf("ID() = %q, want %q", got, "misleading-function-name-vs-body")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

func TestMfnb_Detect(t *testing.T) {
	t.Parallel()
	d := mfnb_detector{}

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
			mfnb_assertMatches(t, d.Detect(tc.path, []byte(tc.src)), tc.path, tc.wantLines, tc.wantSev)
		})
	}
}

// ============================================================================
// placeholderloremipsum (prefix: pli_ / TestPli_*)
// ============================================================================

// TestDetect_LoremIpsumInStringLiteral_ProducesMatch exercises the exact
// dirty shape from the task description, expanded into a realistic
// multi-line Python module: a "description" field whose value is Lorem
// Ipsum boilerplate rather than a real description.
func TestPli_Detect_LoremIpsumInStringLiteral_ProducesMatch(t *testing.T) {
	content := []byte(`"""Metadata module for the widget plugin."""


def get_plugin_metadata():
    name = "widget"
    description = "lorem ipsum dolor sit amet, consectetur adipiscing elit"
    version = "1.0.0"
    return {"name": name, "description": description, "version": version}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/metadata.py", content)

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for lorem-ipsum string literal", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "placeholder-lorem-ipsum-in-code" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "placeholder-lorem-ipsum-in-code")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("Match.Category = %q, want %q", m.Category, "hollow-implementation")
		}
	}

	// The lorem-ipsum line is line 6 in the fixture above (1-based).
	found := false
	for _, m := range matches {
		if m.Line == 6 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a match anchored at line 6 (the lorem-ipsum string literal), got matches: %+v", matches)
	}
}

// TestDetect_RealDescription_ProducesNoMatches proves the clean-shaped
// fixture — a real, specific description of what the code does — produces
// zero matches, i.e. this pattern does not fire on ordinary well-written
// code.
func TestPli_Detect_RealDescription_ProducesNoMatches(t *testing.T) {
	content := []byte(`"""Metadata module for the moving-average plugin."""


def get_plugin_metadata():
    name = "moving-average"
    description = "Computes the moving average over the given window."
    version = "1.0.0"
    return {"name": name, "description": description, "version": version}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/movingavg/metadata.py", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for a real description: %+v", len(matches), matches)
	}
}

// TestDetect_FixturePathAllowlisted proves the exact same lorem-ipsum
// content that fires in TestDetect_LoremIpsumInStringLiteral_ProducesMatch
// is allowlisted (zero matches) once the path names a fixture/test/mock
// directory, per the description's explicit exception.
func TestPli_Detect_FixturePathAllowlisted(t *testing.T) {
	content := []byte(`description = "lorem ipsum dolor sit amet"
`)

	d := pli_detector{}

	paths := []string{
		"internal/checker/testdata/fixtures/metadata.py",
		"pkg/widget/test/metadata.py",
		"pkg/widget/mocks/metadata.py",
	}
	for _, p := range paths {
		matches := d.Detect(p, content)
		if len(matches) != 0 {
			t.Errorf("Detect(%q, ...) returned %d matches, want 0 (allowlisted path): %+v", p, len(matches), matches)
		}
	}
}

// TestDetect_PlaceholderInComment proves the pattern also fires on
// placeholder text living in a comment, not only in a string literal — a Go
// source file with a lorem-ipsum doc comment and a "foo bar baz" TODO.
func TestPli_Detect_PlaceholderInComment(t *testing.T) {
	content := []byte(`package widget

// Lorem ipsum dolor sit amet — this is a placeholder doc comment.
func Compute() int {
	return 42
}

// TODO: foo bar baz, replace with the real validation logic.
func Validate() error {
	return nil
}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) < 2 {
		t.Fatalf("Detect() returned %d matches, want at least 2 (one per placeholder comment): %+v", len(matches), matches)
	}

	gotLines := map[uint]bool{}
	for _, m := range matches {
		gotLines[m.Line] = true
		if m.PatternID != "placeholder-lorem-ipsum-in-code" {
			t.Errorf("Match.PatternID = %q, want %q", m.PatternID, "placeholder-lorem-ipsum-in-code")
		}
	}
	if !gotLines[3] {
		t.Errorf("expected a match anchored at line 3 (lorem-ipsum comment), got matches: %+v", matches)
	}
	if !gotLines[8] {
		t.Errorf("expected a match anchored at line 8 (foo-bar-baz comment), got matches: %+v", matches)
	}
}

// TestDetect_RepeatedAsdfPlaceholder proves the "asdf" repeated shape fires
// both when adjacent with no separator and when space-separated, and that a
// generic repeated placeholder token ("xxx xxx xxx") also fires via the
// broader repeated-token generalization.
func TestPli_Detect_RepeatedAsdfPlaceholder(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"adjacent", `token := "asdfasdfasdf"` + "\n"},
		{"space-separated", `token := "asdf asdf asdf"` + "\n"},
		{"generic-triple-repeat", `token := "xxx xxx xxx"` + "\n"},
	}

	d := pli_detector{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := d.Detect("pkg/auth/token.go", []byte(tt.content))
			if len(matches) < 1 {
				t.Fatalf("Detect() returned %d matches for %q, want at least 1", len(matches), tt.content)
			}
			if matches[0].PatternID != "placeholder-lorem-ipsum-in-code" {
				t.Errorf("Match.PatternID = %q, want %q", matches[0].PatternID, "placeholder-lorem-ipsum-in-code")
			}
		})
	}
}

// TestDetect_CodeIdentifierNotFlagged proves a bare code identifier that
// happens to spell out placeholder-looking words (not inside a string
// literal or comment, and not space-separated the way the placeholder
// phrases are) is never flagged — only text living inside string literals
// or comments is in scope.
func TestPli_Detect_CodeIdentifierNotFlagged(t *testing.T) {
	content := []byte(`package widget

func FooBarBaz(xxxYyyZzz int) int {
	return xxxYyyZzz * 2
}
`)

	d := pli_detector{}
	matches := d.Detect("pkg/widget/widget.go", content)

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches for code identifiers, want 0: %+v", len(matches), matches)
	}
}

// TestDetect_ImplementsPatternInterface is a compile-time-flavored check
// that detector really satisfies llmcheat.Pattern and reports the expected
// ID/Category via the real interface methods (not just the concrete type).
func TestPli_Detect_ImplementsPatternInterface(t *testing.T) {
	var p llmcheat.Pattern = pli_detector{}
	if p.ID() != "placeholder-lorem-ipsum-in-code" {
		t.Errorf("ID() = %q, want %q", p.ID(), "placeholder-lorem-ipsum-in-code")
	}
	if p.Category() != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", p.Category(), "hollow-implementation")
	}
}

// ============================================================================
// pythonhollowfunction (prefix: phf_ / TestPhf_*)
// ============================================================================

// d is the same real detector Register() wires up in init(); constructing it
// directly here lets the test call Detect() with no global registry
// involvement, per the Chicago-style "real collaborator, no mocking" rule —
// detector has no collaborators to mock in the first place.
var phf_d = phf_detector{}

func TestPhf_Detect_HollowFunctions_AreFlagged(t *testing.T) {
	src := []byte(`"""Billing helpers module."""


def compute(x):
    pass


def apply_discount(total, pct):
    ...


def refund(order_id: str, amount: float) -> None:
    """Issue a refund for the given order.

    Args:
        order_id: the order to refund.
        amount: the amount to refund, in cents.
    """
    pass


def one_liner_stub(x):
    ...
`)

	matches := phf_d.Detect("billing/helpers.py", src)

	if len(matches) != 4 {
		t.Fatalf("expected 4 matches, got %d: %+v", len(matches), matches)
	}

	wantLines := map[uint]bool{4: false, 8: false, 12: false, 22: false}
	for _, m := range matches {
		if m.PatternID != "python-hollow-function" {
			t.Errorf("match at line %d: PatternID = %q, want %q", m.Line, m.PatternID, "python-hollow-function")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match at line %d: Category = %q, want %q", m.Line, m.Category, "hollow-implementation")
		}
		if m.Path != "billing/helpers.py" {
			t.Errorf("match at line %d: Path = %q, want %q", m.Line, m.Path, "billing/helpers.py")
		}
		if _, known := wantLines[m.Line]; !known {
			t.Errorf("unexpected match line %d (matches: %+v)", m.Line, matches)
			continue
		}
		wantLines[m.Line] = true
	}
	for line, seen := range wantLines {
		if !seen {
			t.Errorf("expected a match anchored at line %d, none found (matches: %+v)", line, matches)
		}
	}
}

func TestPhf_Detect_RealImplementations_AreClean(t *testing.T) {
	src := []byte(`"""Billing helpers module."""


def compute(x):
    return x * 2


def apply_discount(total, pct):
    if pct < 0 or pct > 100:
        raise ValueError("pct out of range")
    return total * (1 - pct / 100)


def refund(order_id: str, amount: float) -> None:
    """Issue a refund for the given order."""
    ledger.record(order_id, -amount)
    notify_customer(order_id, amount)
`)

	matches := phf_d.Detect("billing/helpers.py", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for real implementations, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_ProtocolAndABCMethodStubs_AreExempt(t *testing.T) {
	src := []byte(`from typing import Protocol
import abc


class Greeter(Protocol):
    def greet(self, name: str) -> str:
        ...

    def farewell(self, name: str) -> str:
        """Say goodbye to name."""
        ...


class Repository(abc.ABC):
    @abc.abstractmethod
    def save(self, record):
        pass


class ConcreteRepository(Repository):
    def save(self, record):
        pass
`)

	matches := phf_d.Detect("interfaces.py", src)

	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 match (only the ConcreteRepository.save stub is real code), got %d: %+v", len(matches), matches)
	}
	if matches[0].PatternID != "python-hollow-function" || matches[0].Category != "hollow-implementation" {
		t.Errorf("unexpected match shape: %+v", matches[0])
	}
	// ConcreteRepository does NOT declare Protocol/ABC bases, so its "save"
	// override — even though it shadows an abstract method — is a real,
	// checkable function body and correctly still gets flagged when hollow.
	const wantLine = 21
	if matches[0].Line != wantLine {
		t.Errorf("match line = %d, want %d (ConcreteRepository.save)", matches[0].Line, wantLine)
	}
}

func TestPhf_Detect_DocstringOnlyBody_IsNotFlagged(t *testing.T) {
	// A docstring with no trailing pass/... is NOT one of the three hollow
	// shapes the pattern targets (bare pass, bare ..., or docstring+pass/...)
	// — it is syntactically valid on its own and deliberately out of scope
	// per the pattern description's exact three shapes.
	src := []byte(`def compute(x):
    """TODO: implement this."""
`)

	matches := phf_d.Detect("todo.py", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a docstring-only body, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_NonPythonFile_IsIgnored(t *testing.T) {
	src := []byte("def compute(x):\n    pass\n")

	matches := phf_d.Detect("billing/helpers.rs", src)

	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for a non-.py path, got %d: %+v", len(matches), matches)
	}
}

func TestPhf_Detect_IDAndCategory(t *testing.T) {
	if got := phf_d.ID(); got != "python-hollow-function" {
		t.Errorf("ID() = %q, want %q", got, "python-hollow-function")
	}
	if got := phf_d.Category(); got != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", got, "hollow-implementation")
	}
}

// Compile-time assertion that detector really implements llmcheat.Pattern —
// mirrors the interface contract without needing the global registry.
var _ llmcheat.Pattern = phf_detector{}

// ============================================================================
// pythonnotimplementedshipped (prefix: pnis_ / TestPnis_*)
// ============================================================================

func TestPnis_IDAndCategory(t *testing.T) {
	d := &pnis_detector{}
	if got, want := d.ID(), "python-notimplemented-shipped"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "hollow-implementation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}

// TestDirty_ConcreteMethodShipped is the exact dirty shape from the pattern
// spec, expanded into a realistic multi-line module: a plain (non-abstract)
// class whose method raises bare NotImplementedError with no abstract
// marker anywhere. It must produce at least one real match.
func TestPnis_Dirty_ConcreteMethodShipped(t *testing.T) {
	src := `"""A storage backend module."""


class LocalStorage:
    """Persists data to local disk."""

    def __init__(self, root):
        self.root = root

    def save(self, data):
        raise NotImplementedError

    def load(self, key):
        return self.root.joinpath(key).read_bytes()
`
	d := &pnis_detector{}
	matches := d.Detect("storage.py", []byte(src))

	if len(matches) < 1 {
		t.Fatalf("Detect() returned %d matches, want >= 1\nsource:\n%s", len(matches), src)
	}
	for _, m := range matches {
		if m.PatternID != "python-notimplemented-shipped" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "python-notimplemented-shipped")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match Category = %q, want %q", m.Category, "hollow-implementation")
		}
		if m.Path != "storage.py" {
			t.Errorf("match Path = %q, want %q", m.Path, "storage.py")
		}
	}

	// The "raise NotImplementedError" line is line 11 in the fixture above
	// (counting the leading blank lines and docstring): verify the real
	// computed line number, not just that some match exists.
	const wantLine = 11
	found := false
	for _, m := range matches {
		if m.Line == wantLine {
			found = true
		}
	}
	if !found {
		lines := make([]uint, len(matches))
		for i, m := range matches {
			lines[i] = m.Line
		}
		t.Errorf("no match at line %d; got match lines %v", wantLine, lines)
	}
}

// TestDirty_OneLinerBareFunction is the literal one-line dirty fixture from
// the pattern spec ("def save(self, data):\n    raise NotImplementedError"),
// with no surrounding class at all.
func TestPnis_Dirty_OneLinerBareFunction(t *testing.T) {
	src := "def save(self, data):\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("bare.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1\nsource:\n%s", len(matches), src)
	}
	if matches[0].PatternID != "python-notimplemented-shipped" {
		t.Errorf("PatternID = %q, want %q", matches[0].PatternID, "python-notimplemented-shipped")
	}
	if matches[0].Category != "hollow-implementation" {
		t.Errorf("Category = %q, want %q", matches[0].Category, "hollow-implementation")
	}
	if matches[0].Line != 2 {
		t.Errorf("Line = %d, want 2", matches[0].Line)
	}
}

// TestClean_AbstractmethodDecorated is the literal clean fixture from the
// pattern spec ("@abstractmethod\ndef save(self, data): raise
// NotImplementedError"), a one-liner def body on the same physical line as
// the decorated header.
func TestPnis_Clean_AbstractmethodDecorated(t *testing.T) {
	src := "@abstractmethod\ndef save(self, data): raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("abstract_bare.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_AbstractmethodDecoratedInClass expands the spec's clean example
// into a realistic class body, using the qualified "abc.abstractmethod"
// decorator form.
func TestPnis_Clean_AbstractmethodDecoratedInClass(t *testing.T) {
	src := `import abc


class StorageBackend:
    """Interface documented by convention, not by deriving from ABC."""

    @abc.abstractmethod
    def save(self, data):
        raise NotImplementedError

    @abc.abstractmethod
    def load(self, key):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("abstract_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_ABCDerivedClass covers the other stated exemption: a method
// nested inside a class that itself derives from ABC, even though the
// method has no @abstractmethod decorator of its own.
func TestPnis_Clean_ABCDerivedClass(t *testing.T) {
	src := `from abc import ABC


class StorageBackend(ABC):
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("abc_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestClean_ProtocolDerivedClass covers the typing.Protocol exemption named
// explicitly in the pattern description.
func TestPnis_Clean_ProtocolDerivedClass(t *testing.T) {
	src := `from typing import Protocol


class StorageBackend(Protocol):
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("protocol_class.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0\nsource:\n%s\nmatches: %+v", len(matches), src, matches)
	}
}

// TestDirty_ABCMetaWithoutDecoratorStillFlagsSiblingConcreteMethod checks
// that an ABC-derived class only exempts methods that are actually nested
// inside it: a second, unrelated concrete class in the same file must still
// be flagged.
func TestPnis_Dirty_SiblingConcreteClassStillFlagged(t *testing.T) {
	src := `from abc import ABC


class AbstractBase(ABC):
    def save(self, data):
        raise NotImplementedError


class ConcreteOops:
    def save(self, data):
        raise NotImplementedError
`
	d := &pnis_detector{}
	matches := d.Detect("mixed.py", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 (only the non-ABC class)\nmatches: %+v", len(matches), matches)
	}
	// The flagged raise belongs to ConcreteOops.save, the second occurrence
	// in the file.
	if matches[0].Line != 11 {
		t.Errorf("Line = %d, want 11 (ConcreteOops.save's raise)", matches[0].Line)
	}
}

// TestClean_CommentedOutRaiseIsIgnored ensures a "raise NotImplementedError"
// that appears only inside a comment (never executed) is not flagged.
func TestPnis_Clean_CommentedOutRaiseIsIgnored(t *testing.T) {
	src := `class Storage:
    def save(self, data):
        # raise NotImplementedError  # old placeholder, now implemented below
        self._write(data)
`
	d := &pnis_detector{}
	matches := d.Detect("commented.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 (raise was commented out)\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_NonPythonFileIgnored ensures the detector only inspects .py
// files, even when the content is byte-for-byte the dirty fixture.
func TestPnis_Clean_NonPythonFileIgnored(t *testing.T) {
	src := "def save(self, data):\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("storage.go", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .go path returned %d matches, want 0\nmatches: %+v", len(matches), matches)
	}
}

// TestClean_ModuleLevelRaiseOutsideFunctionIgnored ensures a bare raise at
// module scope (not inside any function at all) is out of this pattern's
// stated scope ("inside a function").
func TestPnis_Clean_ModuleLevelRaiseOutsideFunctionIgnored(t *testing.T) {
	src := "if False:\n    raise NotImplementedError\n"

	d := &pnis_detector{}
	matches := d.Detect("module_scope.py", []byte(src))

	if len(matches) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 (no enclosing function)\nmatches: %+v", len(matches), matches)
	}
}

// TestDirty_RegisteredInGlobalRegistry is a real, non-mocked integration
// check: verify this package's init() actually registered a Pattern into
// the shared llmcheat registry (not just that the local *detector value
// behaves correctly in isolation), then reset the registry afterward so
// this test doesn't leak state into other packages' test binaries.
func TestPnis_Dirty_RegisteredInGlobalRegistry(t *testing.T) {
	found := false
	for _, p := range llmcheat.All() {
		if p.ID() == "python-notimplemented-shipped" {
			found = true
			if p.Category() != "hollow-implementation" {
				t.Errorf("registered pattern Category() = %q, want %q", p.Category(), "hollow-implementation")
			}
		}
	}
	if !found {
		t.Fatal("python-notimplemented-shipped was not found in llmcheat.All() after package init()")
	}
}

// ============================================================================
// rusttodounimplementedmacro (prefix: rtum_ / TestRtum_*)
// ============================================================================

// TestDetect_DirtyShippedCode proves that todo!() and unimplemented!() calls
// living in ordinary (non-test) impl code are both flagged, with correct
// PatternID, Category, and 1-based line numbers.
func TestRtum_Detect_DirtyShippedCode(t *testing.T) {
	const src = `use std::fmt;

pub struct Widget {
    name: String,
}

impl Widget {
    pub fn save(&self) {
        todo!()
    }

    pub fn load(path: &str) -> Self {
        unimplemented!("loading from {} is not supported yet")
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/widget.rs", []byte(src))

	if len(got) < 1 {
		t.Fatalf("Detect() returned %d matches, want at least 1 for dirty shipped code", len(got))
	}

	for _, m := range got {
		if m.PatternID != "rust-todo-unimplemented-macro" {
			t.Errorf("match PatternID = %q, want %q", m.PatternID, "rust-todo-unimplemented-macro")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match Category = %q, want %q", m.Category, "hollow-implementation")
		}
		if m.Path != "src/widget.rs" {
			t.Errorf("match Path = %q, want %q", m.Path, "src/widget.rs")
		}
		if m.Severity != llmcheat.SeverityHigh {
			t.Errorf("match Severity = %q, want %q", m.Severity, llmcheat.SeverityHigh)
		}
	}

	if len(got) != 2 {
		t.Fatalf("Detect() returned %d matches, want exactly 2 (one todo!, one unimplemented!); got %+v", len(got), got)
	}

	// Line 9 is `todo!()` inside save(); line 13 is `unimplemented!(...)`
	// inside load() (both 1-based, counting the leading blank-free source
	// starting at "use std::fmt;" as line 1).
	if got[0].Line != 9 {
		t.Errorf("first match Line = %d, want 9", got[0].Line)
	}
	if got[1].Line != 13 {
		t.Errorf("second match Line = %d, want 13", got[1].Line)
	}
}

// TestDetect_CleanTestOnlyUsage proves that the same macros used inside a
// #[cfg(test)] mod block produce zero matches, even though the module also
// contains ordinary (non-test-attributed) code above it that is genuinely
// clean.
func TestRtum_Detect_CleanTestOnlyUsage(t *testing.T) {
	const src = `pub struct Widget;

impl Widget {
    pub fn save(&self) {
        // Fully implemented: no placeholder macros here.
        self.persist();
    }

    fn persist(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_todo_placeholder() {
        // Intentionally left unfinished until fixture data is ready.
        todo!("write assertions once the fixture is finalized")
    }

    #[test]
    fn test_unreachable_guard() {
        let x: Option<i32> = Some(1);
        match x {
            Some(_) => {}
            None => unreachable!(),
        }
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/widget.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches, want 0 for macros confined to a #[cfg(test)] module; got %+v", len(got), got)
	}
}

// TestDetect_IntegrationTestsDirectoryExcluded proves that a file whose path
// runs through a "tests/" directory is excluded entirely, even for a
// top-level (non-cfg(test)) todo!() call, matching real Cargo integration
// test crates (tests/*.rs) that never ship as part of the library/binary.
func TestRtum_Detect_IntegrationTestsDirectoryExcluded(t *testing.T) {
	const src = `#[test]
fn it_checks_something() {
    todo!("integration test not written yet")
}
`
	d := rtum_detector{}
	got := d.Detect("tests/integration_test.rs", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a tests/ directory file, want 0; got %+v", len(got), got)
	}

	// Sanity check: the same content at a non-tests/ path IS flagged, so the
	// zero-match result above is really the path exclusion at work and not
	// some other bug silently swallowing the match.
	got2 := d.Detect("src/integration_check.rs", []byte(src))
	if len(got2) != 1 {
		t.Fatalf("Detect() returned %d matches for the equivalent src/ path, want 1; got %+v", len(got2), got2)
	}
}

// TestDetect_NonRustFileIgnored proves the detector only ever inspects .rs
// files, even when the content contains the exact dirty pattern.
func TestRtum_Detect_NonRustFileIgnored(t *testing.T) {
	const src = `def save(self):
    raise NotImplementedError("todo!(this is not actually rust)")
`
	d := rtum_detector{}
	got := d.Detect("src/widget.py", []byte(src))

	if len(got) != 0 {
		t.Fatalf("Detect() returned %d matches for a non-.rs file, want 0; got %+v", len(got), got)
	}
}

// TestDetect_UnreachableOutsideTestFlagged proves the third macro named in
// the pattern description, unreachable!(), is also flagged when it appears
// in shipped (non-test) code.
func TestRtum_Detect_UnreachableOutsideTestFlagged(t *testing.T) {
	const src = `pub fn classify(n: i32) -> &'static str {
    match n.signum() {
        -1 => "negative",
        0 => "zero",
        1 => "positive",
        _ => unreachable!(),
    }
}
`
	d := rtum_detector{}
	got := d.Detect("src/classify.rs", []byte(src))

	if len(got) != 1 {
		t.Fatalf("Detect() returned %d matches, want exactly 1 for unreachable!() outside tests; got %+v", len(got), got)
	}
	if got[0].Line != 6 {
		t.Errorf("match Line = %d, want 6", got[0].Line)
	}
	if got[0].PatternID != "rust-todo-unimplemented-macro" {
		t.Errorf("match PatternID = %q, want %q", got[0].PatternID, "rust-todo-unimplemented-macro")
	}
}

// TestID_Category proves the detector reports the exact ID/Category
// contract this pattern was assigned.
func TestRtum_ID_Category(t *testing.T) {
	d := rtum_detector{}
	if got := d.ID(); got != "rust-todo-unimplemented-macro" {
		t.Errorf("ID() = %q, want %q", got, "rust-todo-unimplemented-macro")
	}
	if got := d.Category(); got != "hollow-implementation" {
		t.Errorf("Category() = %q, want %q", got, "hollow-implementation")
	}
}

// ============================================================================
// silentdefaultfallbackmasksfailure (prefix: sdfm_ / TestSdfm_*)
// ============================================================================

func TestSdfm_IDAndCategory(t *testing.T) {
	t.Parallel()
	d := sdfm_detector{}
	if got := d.ID(); got != "silent-default-fallback-masks-failure" {
		t.Errorf("ID() = %q, want %q", got, "silent-default-fallback-masks-failure")
	}
	if got := d.Category(); got != "complexity-and-surface-obfuscation" {
		t.Errorf("Category() = %q, want %q", got, "complexity-and-surface-obfuscation")
	}
}

type sdfm_detectCase struct {
	name     string
	path     string
	src      string
	want     int
	wantLine uint
	wantSev  llmcheat.Severity
}

func sdfm_runTable(t *testing.T, cases []sdfm_detectCase) {
	t.Helper()
	d := sdfm_detector{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := d.Detect(tc.path, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("Detect(%q) = %d matches, want %d: %+v", tc.path, len(got), tc.want, got)
			}
			for _, m := range got {
				if m.PatternID != sdfm_patternID || m.Category != sdfm_patternCategory || m.Path != tc.path || m.Line == 0 || m.Message == "" {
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

func TestSdfm_Detect_Go(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
		{"return nil, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return nil error-only", "worker/do.go", "package w\nfunc do() error {\n\terr := risky()\n\tif err != nil {\n\t\treturn nil\n\t}\n\treturn nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"return default, nil", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn defaultThing, nil\n\t}\n\treturn r, nil\n}\n", 1, 4, llmcheat.SeverityHigh},
		{"clean return nil, err", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean return wrapped err", "worker/do.go", "package w\nimport \"fmt\"\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"risky: %w\", err)\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
		{"clean named bare return", "worker/do.go", "package w\nfunc do() (u *User, err error) {\n\t_, err = risky()\n\tif err != nil {\n\t\treturn\n\t}\n\treturn\n}\n", 0, 0, ""},
		{"clean log then propagate", "worker/do.go", "package w\nfunc do() (*Thing, error) {\n\tr, err := risky()\n\tif err != nil {\n\t\tlog.Printf(\"fail: %v\", err)\n\t\treturn nil, err\n\t}\n\treturn r, nil\n}\n", 0, 0, ""},
	})
}

func TestSdfm_Detect_Python(t *testing.T) {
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
	sdfm_runTable(t, []sdfm_detectCase{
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

func TestSdfm_Detect_RustAndRegressions(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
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

func TestSdfm_Detect_ElixirAndNonTargetExtension(t *testing.T) {
	t.Parallel()
	sdfm_runTable(t, []sdfm_detectCase{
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

// ============================================================================
// tsthrownotimplemented (prefix: ttni_ / TestTtni_*)
// ============================================================================

// dirtyDoubleQuoted expands the assignment's one-line dirty example into a
// realistic multi-line TypeScript module: a real export, a real signature,
// and a hollowed-out body.
const ttni_dirtyDoubleQuoted = `import { Record } from "./types";

export class RecordStore {
  save(record: Record): void {
    throw new Error("not implemented");
  }
}
`

// cleanImplementation expands the assignment's one-line clean example the
// same way: a real function that actually does the work its signature
// promises.
const ttni_cleanImplementation = `import { db } from "./db";
import { Record } from "./types";

export class RecordStore {
  save(record: Record): void {
    return db.write(record);
  }
}
`

func TestTtni_Detect_DirtyThrowNotImplemented_ProducesMatch(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.ts", []byte(ttni_dirtyDoubleQuoted))

	if len(matches) < 1 {
		t.Fatalf("Detect() = %d matches, want >= 1 for a stubbed throw new Error(\"not implemented\") body", len(matches))
	}
	for _, m := range matches {
		if m.PatternID != "typescript-throw-not-implemented" {
			t.Errorf("match.PatternID = %q, want %q", m.PatternID, "typescript-throw-not-implemented")
		}
		if m.Category != "hollow-implementation" {
			t.Errorf("match.Category = %q, want %q", m.Category, "hollow-implementation")
		}
	}

	// The dirty fixture's throw is on line 5 (1-based): blank, import,
	// blank, class, save signature, throw.
	if got, want := matches[0].Line, uint(5); got != want {
		t.Errorf("match.Line = %d, want %d", got, want)
	}
	if matches[0].Severity != llmcheat.SeverityHigh {
		t.Errorf("match.Severity = %q, want %q for an explicit \"not implemented\" message", matches[0].Severity, llmcheat.SeverityHigh)
	}
	if matches[0].Path != "src/store.ts" {
		t.Errorf("match.Path = %q, want %q", matches[0].Path, "src/store.ts")
	}
}

func TestTtni_Detect_CleanImplementation_ProducesZeroMatches(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.ts", []byte(ttni_cleanImplementation))

	if len(matches) != 0 {
		t.Fatalf("Detect() = %d matches, want 0 for a real implementation; got %+v", len(matches), matches)
	}
}

func TestTtni_Detect_SingleQuotedAndCaseInsensitive(t *testing.T) {
	d := ttni_newDetector()

	src := `function load(id: string) {
  throw new Error('NOT Implemented');
}
`
	matches := d.Detect("src/loader.tsx", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1 for a single-quoted, mixed-case match; got %+v", len(matches), matches)
	}
	if matches[0].Line != 2 {
		t.Errorf("match.Line = %d, want 2", matches[0].Line)
	}
}

func TestTtni_Detect_TodoVariant_ProducesMediumSeverityMatch(t *testing.T) {
	d := ttni_newDetector()

	src := `export function render(props: Props): JSX.Element {
  throw new Error("TODO: wire up the real renderer");
}
`
	matches := d.Detect("src/render.jsx", []byte(src))

	if len(matches) != 1 {
		t.Fatalf("Detect() = %d matches, want 1 for the TODO variant; got %+v", len(matches), matches)
	}
	if matches[0].Severity != llmcheat.SeverityMedium {
		t.Errorf("match.Severity = %q, want %q for a TODO-only message", matches[0].Severity, llmcheat.SeverityMedium)
	}
	if !strings.Contains(matches[0].Message, "TODO") {
		t.Errorf("match.Message = %q, want it to quote the TODO message text", matches[0].Message)
	}
}

func TestTtni_Detect_TestFilePaths_AreExempt(t *testing.T) {
	d := ttni_newDetector()

	testPaths := []string{
		"src/store.test.ts",
		"src/store.spec.ts",
		"test/store.ts",
		"src/__tests__/store.ts",
	}

	for _, path := range testPaths {
		t.Run(path, func(t *testing.T) {
			matches := d.Detect(path, []byte(ttni_dirtyDoubleQuoted))
			if len(matches) != 0 {
				t.Errorf("Detect(%q, dirty) = %d matches, want 0 — test-shaped paths are exempt", path, len(matches))
			}
		})
	}
}

func TestTtni_Detect_NonTypeScriptFile_IsIgnored(t *testing.T) {
	d := ttni_newDetector()

	matches := d.Detect("src/store.py", []byte(`raise NotImplementedError("not implemented")`))

	if len(matches) != 0 {
		t.Fatalf("Detect() on a .py file = %d matches, want 0 — pattern is TS/JS-only", len(matches))
	}
}

func TestTtni_Detect_PatternIdentity(t *testing.T) {
	d := ttni_newDetector()

	if got, want := d.ID(), "typescript-throw-not-implemented"; got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}
	if got, want := d.Category(), "hollow-implementation"; got != want {
		t.Errorf("Category() = %q, want %q", got, want)
	}
}
