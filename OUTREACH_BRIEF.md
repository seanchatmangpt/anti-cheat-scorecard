# anti-cheat-scorecard — Outreach Brief

## What It Is

`anti-cheat-scorecard` (`seanchatmangpt/anti-cheat-scorecard`) is a Go fork of [`ossf/scorecard`](https://github.com/ossf/scorecard) (`go.mod`: `module github.com/ossf/scorecard/v5`, `go 1.25.6`). It adds one check — **Anti-Cheat** (risk: Medium, registered as `CommitBased` and `FileBased`) — to OpenSSF Scorecard's supply-chain scanner.

Upstream Scorecard evaluates whether a repository's supply chain is secured. Anti-Cheat evaluates whether the repository's own code and history contain known patterns of fabricated, hollow, or unfalsifiable claims of correctness, reusing Scorecard's existing `def.yml` / `impl.go` / probe / scoring / output architecture rather than introducing a separate CLI or runtime.

**Affiliation notice:** This fork is not affiliated with or endorsed by the OpenSSF. Upstream badges, `ghcr.io/ossf/scorecard` images, upstream release binaries, `api.scorecard.dev`, and the OpenSSF BigQuery dataset reflect `ossf/scorecard`, not this repository. Anti-Cheat is only available by building from source.

## Verified Capabilities

- **Full upstream Scorecard check suite inherited unchanged**, alongside Anti-Cheat: 18 default upstream checks (`Binary-Artifacts`, `Branch-Protection`, `CI-Tests`, `CII-Best-Practices`, `Code-Review`, `Contributors`, `Dangerous-Workflow`, `Dependency-Update-Tool`, `Fuzzing`, `License`, `Maintained`, `Pinned-Dependencies`, `Packaging`, `SAST`, `Security-Policy`, `Signed-Releases`, `Token-Permissions`, `Vulnerabilities`), excluding experimental `Webhooks` and `SBOM`. Each check scores 0–10; aggregate scores use a risk-weighted average (Critical 10, High 7.5, Medium 5, Low 2.5).
- **65 registered Anti-Cheat detector packages across 9 categories** (`internal/llmcheat/patterns/<id>/detect.go`, each paired with a `detect_test.go`, blank-imported via `all.go`; counted at HEAD `26dc685` per `README.md`):
  - `fabricated-claims` (9)
  - `hollow-implementation` (8)
  - `test-integrity-violation` (10)
  - `generated-artifact-tampering` (7)
  - `semantic-web-integrity` (6)
  - `determinism-and-provenance-violation` (7)
  - `complexity-and-surface-obfuscation` (6)
  - `option-space-collapse` (4)
  - `governed-execution-integrity` (8)
- **Clean, decoupled detector interface:** `internal/llmcheat/llmcheat.go` defines `Pattern` as a pure `(path, file content) -> matches` interface (`ID()`, `Category()`, `Detect()`) with zero dependency on `checker` or `checks`.
- **Category-level probe scoring:** Each of the 9 probes under `probes/entries.go` (`AntiCheat`) wraps one category; a probe is clean when it produces zero `OutcomeFalse` findings, and the check score is the proportion of clean categories (`checks/evaluation/anti_cheat.go`).
- **Multi-target scanning & formats:** Walks repositories via Scorecard's `RepoClient` (`--local` directory, GitHub with PAT/App token or `GH_HOST`, GitLab with `GITLAB_AUTH_TOKEN` or `GL_HOST`). Output formats in `options/options.go`: `default`, `json`, `probe`, `sarif`, `raw`, and `intoto` (`sarif` and `raw` require feature enablement via flags/env vars).
- **Recorded local benchmark runs** (`BENCHMARKS.md`, Apple Silicon, `go1.25.6`, build time excluded, `--local ... --checks Anti-Cheat --format json`):
  - `anti-cheat-scorecard` (~1,042 in-scope files): 8.16s cold; **~6.9s** warm steady-state across 4 runs (6.83s–6.90s).
  - `~/ggen-ecosystem` (~38,600 in-scope files): **41.27s** wall-clock; handled dangling symlinks by logging and skipping instead of crashing.
- **CI gate for Anti-Cheat:** `.github/workflows/anti-cheat-chicago.yml` runs tests under `./internal/llmcheat/patterns/...` and `TestAntiCheat` in `./checks/raw` with `-count=1` and cleared test cache, then vets `./internal/llmcheat/...`.
- **Build & run:** `make build-scorecard` builds `./scorecard` (`CGO_ENABLED=0`). Example: `./scorecard --local /path/to/repo --checks Anti-Cheat --format json`.

## Honest Limits

- **Heuristic pattern matching, not proof of correctness:** A clean Anti-Cheat result means *"no known cheat pattern was found,"* not that the code is correct. Like all Scorecard checks, it produces false positives and false negatives and complements rather than replaces supply-chain checks or human review.
- **Scan-scope boundaries (`checks/raw/anti_cheat.go`):**
  - Skips `vendor`, `node_modules`, `.git`, `dist`, `build`, `target`, `.next`, `venv`, `.venv`, `__pycache__`, and `.claude/worktrees` paths.
  - Reads at most **2 MiB** per file.
  - Only scans extensions listed in `antiCheatScanExtensions` (Go, Python, Rust, TypeScript, JavaScript, Elixir, Java, Ruby, Turtle, SPARQL, SHACL, Tera, shell, TOML, YAML, Markdown, text, logs, JSON, JSONL, SARIF).
  - Local directory walk still stats `.claude/worktrees/` directories (walk-level pruning was not done when `BENCHMARKS.md` recorded the skip fix).
- **Benchmarks lag current HEAD and have coverage gaps (`BENCHMARKS.md`):**
  - Recorded timings ran against **52** registered patterns, whereas `README.md` at HEAD `26dc685` counts **65**.
  - The 41.27s large-repo run predates the `.claude/worktrees/` exclusion and has not been re-measured.
  - No `--repo` / GitHub-API-backed timings (network-bound).
  - No RSS / memory-usage profiling (`/usr/bin/time -p` only).
  - No side-by-side timing comparison with upstream Scorecard's other checks in the same invocation.
  - Per-file scaling difference (~6.6ms/file small vs. ~1.07ms/file large) has not been isolated with a controlled corpus.
- **Source-only distribution & environment:** No prebuilt fork release binaries or container images are published by this repo. Upstream supports macOS and Linux; Windows may have issues.
- **Upstream module path retained:** `go.mod` still declares `module github.com/ossf/scorecard/v5`.

## Key Repo Facts (from `README.md` as of 2026-12-08)

| Field | Value |
| --- | --- |
| As-of commit / branch | `26dc685` (`26dc6857ec`) on `main` |
| Primary language | Go (751 `.go` files; 127,621 non-testdata Go lines: 59,141 non-test + 68,480 `_test.go`) |
| Repo history | 148 commits on `main`; Anti-Cheat scaffold landed 2026-08-29 (`cdd9c17`); subtree last changed 2026-09-29 (`d783165`) |
| Build tool | `Makefile` (no `Justfile`, `package.json`, `mix.exs`, or `pyproject.toml`) |
