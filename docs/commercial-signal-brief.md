# Commercial Enforcement-Signal Brief — `anti-cheat-scorecard`

> **Repo:** `seanchatmangpt/anti-cheat-scorecard` (Go `1.25.6`, module `github.com/ossf/scorecard/v5`, fork of `ossf/scorecard`)  
> **Scope:** Independent fork adding one check (**Anti-Cheat**, Medium risk) to OpenSSF Scorecard's automated supply-chain scanner. Not affiliated with or endorsed by the OpenSSF.

## Target Buyer

- **Audit Committee / Internal Audit:** Needs repeatable, evidence-backed checks for whether codebases contain fabricated, hollow, or unfalsifiable correctness claims alongside supply-chain posture.
- **CISO / Application Security:** Needs automated heuristic scoring integrated into existing Scorecard workflows and output formats rather than a standalone script suite.
- **Engineering Executive:** Needs CI-enforced integrity visibility across multi-language repositories (Go, Python, Rust, TS/JS, Elixir, Java, Ruby, RDF/SHACL/SPARQL, shell, config, docs, JSON/SARIF).

## Live Enforcement Signals Answered

1. **Automated Assurance Scoring:** Evaluates 19 default checks (18 inherited upstream supply-chain checks plus **Anti-Cheat**) on a 0–10 scale with a risk-weighted aggregate (Critical 10, High 7.5, Medium 5, Low 2.5).
2. **Integrity & Drift Reporting:** Tracks repository-level Anti-Cheat findings on every push/PR via `.github/workflows/anti-cheat-chicago.yml` (runs with cleared test cache and `-count=1` on `./internal/llmcheat/patterns/...` and `TestAntiCheat` in `./checks/raw`, plus `go vet ./internal/llmcheat/...`). Supports `--repo` (GitHub/GitLab, GHES via `GH_HOST`, self-hosted GitLab via `GL_HOST`) and `--local` scans with `default`, `json`, `probe`, `sarif`, `raw`, and `intoto` output formats.

## Verified Capabilities (at HEAD `26dc685`, as of 2026-12-08)

- **65 Pattern Detectors across 9 Probe Categories:** Pure `(path, file content) -> matches` detectors under `internal/llmcheat/patterns/<id>/detect.go` (each with a sibling `detect_test.go`), scored as the proportion of clean categories with zero `OutcomeFalse` findings:
  - `test-integrity-violation` (10), `fabricated-claims` (9), `hollow-implementation` (8), `governed-execution-integrity` (8), `generated-artifact-tampering` (7), `determinism-and-provenance-violation` (7), `semantic-web-integrity` (6), `complexity-and-surface-obfuscation` (6), `option-space-collapse` (4).
- **Real Repository Clients & Probe Pipeline:** `checks/raw/anti_cheat.go` walks repositories via `RepoClient` (GitHub, GitLab, local directory), evaluates via `zrunner.Run(pRawResults, probes.AntiCheat)`, and registers `Anti-Cheat` as both `CommitBased` and `FileBased`.
- **Bounded, Deterministic Scan Scope:** Skips `vendor`, `node_modules`, `.git`, `dist`, `build`, `target`, `.next`, `venv`, `.venv`, `__pycache__`, and `.claude/worktrees`; caps reads at 2 MiB per file; filters to `antiCheatScanExtensions`.
- **Consolidation & Buildability:** Replaces ad hoc per-repo scripts with a single `CGO_ENABLED=0` Go binary (`make build-scorecard`); includes `make all`, `make check-linter`, `make generate-docs`, and `make scorecard-docker`.
- **Codebase Scale:** 751 `.go` files (127,621 non-`testdata/` lines: 59,141 non-test + 68,480 `_test.go`), 148 commits on `main`.

## Honest Limits & Non-Claims

- **Heuristic, Not Proof of Correctness:** A clean Anti-Cheat score means *no known cheat pattern was found*, not that the code is correct. All Scorecard checks produce false positives and false negatives, and an aggregate score does not identify which individual behaviors are practiced.
- **No Upstream Hosted Distribution or Badges:** Upstream badges, `ghcr.io/ossf/scorecard`, release binaries, `api.scorecard.dev`, and the OpenSSF BigQuery dataset come from `ossf/scorecard` and do **not** include the Anti-Cheat check. Users must build from this source tree.
- **Feature-Gated Output Formats:** `sarif` and `raw` formats are rejected unless explicitly enabled via flags or environment variables in `options/options.go`.
- **Size & Scope Ceilings:** Files larger than 2 MiB and extensions outside `antiCheatScanExtensions` are not scanned. Experimental upstream `Webhooks` and `SBOM` checks are excluded from the default check set.
- **No Commercial SLA, Telemetry, or Efficacy Metrics:** This repository contains no benchmarked false-positive/false-negative rates, customer adoption counts, compliance certifications, or revenue/ROI claims. Scan timings are documented separately in `BENCHMARKS.md`.
- **Go Module Path Retained:** `go.mod` still declares `module github.com/ossf/scorecard/v5` rather than a fork-specific module path.
