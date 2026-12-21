> **ARCHIVED:** Consolidated into [`seanchatmangpt/anti-cheat`](https://github.com/seanchatmangpt/anti-cheat). Retained read-only as rollback history.

# anti-cheat-scorecard

`anti-cheat-scorecard` is a Go fork of [`ossf/scorecard`](https://github.com/ossf/scorecard) that adds one
check, **Anti-Cheat**, to the OpenSSF Scorecard supply-chain scanner. `go.mod` still declares the upstream
module path (`module github.com/ossf/scorecard/v5`, `go 1.25.6`), `main.go` is "Package main of OSSF
Scorecard", and `checks/anti_cheat.go` holds the fork's rationale in the `CheckAntiCheat` doc comment:
upstream Scorecard evaluates whether a repository's supply chain is secured, while Anti-Cheat evaluates
whether the repository's own code and history contain a fabricated, hollow, or unfalsifiable claim of
correctness. It does this by repurposing Scorecard's probe architecture rather than by adding a separate
tool.

## Fork notice

This repository is `seanchatmangpt/anti-cheat-scorecard`. It is not affiliated with or endorsed by the
OpenSSF. Everything upstream is inherited unchanged (scanner, cron, attestor, GitHub Action plumbing,
docs) except where this README says otherwise. Upstream's artifacts do not come from this fork:

- The badges at the top of upstream's README (scorecard.dev, bestpractices.dev, upstream CI, pkg.go.dev,
  goreportcard, codecov) report the status of `ossf/scorecard`, not of this repository.
- The Docker image `ghcr.io/ossf/scorecard` and the binaries on upstream's release page are built from
  upstream. The Anti-Cheat check is only available by building from this source tree (see
  [Getting started](#getting-started)).

## What Scorecard does

Scorecard is an automated tool that assesses a number of heuristics ("checks") associated with software
security and assigns each check a score of 0-10. The aggregate score is a risk-weighted average
(Critical 10, High 7.5, Medium 5, Low 2.5). The checks are heuristics and produce false positives and
false negatives; an aggregate score says nothing about which individual behaviors a repository does or
does not practice, and Scorecard is not intended to be a definitive report or requirement that all
projects should follow. Its goals are to automate analysis of the security posture of open source
projects, use that data to improve the projects the world depends on, and act as a measurement tool for
existing policies.

### Checks at HEAD

`checks/all_checks.go` registers the checks; `getAll` excludes only the experimental `Webhooks` and
`SBOM` checks from the default set. Risk levels for the upstream checks are from upstream's table;
Anti-Cheat's risk is from `docs/checks/internal/checks.yaml`.

| Check | Risk | Question |
| --- | --- | --- |
| Anti-Cheat | Medium | Does the code contain fabricated, hollow, or unfalsifiable claims of correctness? (this fork) |
| Binary-Artifacts | High | Is the project free of checked-in binaries? |
| Branch-Protection | High | Does the project use branch protection? |
| CI-Tests | Low | Does the project run tests in CI? |
| CII-Best-Practices | Low | Has the project earned an OpenSSF Best Practices badge? |
| Code-Review | High | Does the project practice code review before code is merged? |
| Contributors | Low | Does the project have contributors from at least two organizations? |
| Dangerous-Workflow | Critical | Does the project avoid dangerous patterns in GitHub Action workflows? |
| Dependency-Update-Tool | High | Does the project use tools to help update its dependencies? |
| Fuzzing | Medium | Does the project use fuzzing tools? |
| License | Low | Does the project declare a license? |
| Maintained | High | Is the project at least 90 days old, and maintained? |
| Pinned-Dependencies | Medium | Does the project declare and pin dependencies? |
| Packaging | Medium | Does the project build and publish official packages from CI/CD? |
| SAST | Medium | Does the project use static analysis tools? |
| Security-Policy | Medium | Does the project contain a security policy? |
| Signed-Releases | High | Does the project cryptographically sign releases? |
| Token-Permissions | High | Does the project declare GitHub workflow tokens as read only? |
| Vulnerabilities | High | Does the project have unfixed vulnerabilities (via OSV)? |

Scoring criteria, risks and remediation for every check, including Anti-Cheat, are in
[`docs/checks.md`](docs/checks.md). Beginner guidance is in [`docs/beginner-checks.md`](docs/beginner-checks.md).

## The Anti-Cheat check

Anti-Cheat is the fork's whole reason for existing. It consolidates what the `CheckAntiCheat` doc comment
describes as roughly 177 files across about 31 sibling repositories (ad hoc `scripts/*.py` variants of the
same idea) and a separate, narrower Rust LSP tool
([`anti-llm-cheat-lsp`](https://github.com/seanchatmangpt/anti-llm-cheat-lsp)) into one tool that reuses
Scorecard's own `def.yml` / `impl.go` / generated-docs / SARIF / OIDC-publish conventions.

### Shape of the implementation

- `internal/llmcheat/llmcheat.go` defines the `Pattern` interface: a pure `(path, file content) -> matches`
  detector with an `ID()`, a `Category()`, and `Detect()`. It has zero dependency on the `checker` or
  `checks` packages so detectors stay independently unit-testable with fixture strings and no mocking.
- `internal/llmcheat/patterns/<id>/detect.go` holds one detector per subpackage; `all.go` is the single
  registration bridge that blank-imports every one of them.
- `checks/raw/anti_cheat.go` walks the repository through the real `RepoClient` (GitHub, GitLab or local
  directory) and runs every registered pattern against each in-scope file.
- `checks/evaluation/anti_cheat.go` applies the score: each of the nine probes wraps one category, a
  probe is clean when it produced zero `OutcomeFalse` findings, and the score is the proportion of clean
  categories.
- `checks/anti_cheat.go` registers the check as `CommitBased` and `FileBased` and wires raw collection,
  probe evaluation (`zrunner.Run(pRawResults, probes.AntiCheat)`) and scoring together.

### Detectors and categories at HEAD

Counts below are re-derived from the HEAD tree, not from prose. The category table is produced by:

```
git ls-tree -r --name-only HEAD | grep -E '^internal/llmcheat/patterns/[^/]+/detect\.go$' \
  | while read f; do git show HEAD:"$f" \
      | grep -oE '"(fabricated-claims|hollow-implementation|test-integrity-violation|generated-artifact-tampering|semantic-web-integrity|determinism-and-provenance-violation|complexity-and-surface-obfuscation|option-space-collapse|governed-execution-integrity)"' \
      | head -1; done | sort | uniq -c
```

| Category (probe under `probes/`) | Detectors |
| --- | --- |
| `fabricated-claims` (`llmCheatFabricatedClaims`) | 9 |
| `hollow-implementation` (`llmCheatHollowImplementation`) | 8 |
| `test-integrity-violation` (`llmCheatTestIntegrityViolation`) | 10 |
| `generated-artifact-tampering` (`llmCheatGeneratedArtifactTampering`) | 7 |
| `semantic-web-integrity` (`llmCheatSemanticWebIntegrity`) | 6 |
| `determinism-and-provenance-violation` (`llmCheatDeterminismViolation`) | 7 |
| `complexity-and-surface-obfuscation` (`llmCheatComplexityObfuscation`) | 6 |
| `option-space-collapse` (`llmCheatOptionSpaceCollapse`) | 4 |
| `governed-execution-integrity` (`llmCheatGovernedExecutionIntegrity`) | 8 |
| Total | 65 |

Total detector packages: `git ls-tree -d --name-only HEAD internal/llmcheat/patterns/ | wc -l` gives 65,
and each has a `detect_test.go` beside its `detect.go`. The nine probes are listed in
`probes/entries.go` under `AntiCheat`.

### Scan scope

`checks/raw/anti_cheat.go` skips `vendor`, `node_modules`, `.git`, `dist`, `build`, `target`, `.next`,
`venv`, `.venv`, `__pycache__` and `.claude/worktrees` paths, reads at most 2 MiB of any single file, and
only scans files whose extension is in `antiCheatScanExtensions` (Go, Python, Rust, TypeScript, JavaScript,
Elixir, Java, Ruby, Turtle, SPARQL, SHACL, Tera, shell, TOML, YAML, Markdown, text, logs, JSON, JSONL
and SARIF).

A clean result means "no known cheat pattern was found", not "this code is correct". The check only finds
what it has a pattern for; it complements the supply-chain checks rather than replacing them.

Real scan timings against several repositories are recorded in [`BENCHMARKS.md`](BENCHMARKS.md).

## Getting started

### Prerequisites

Go at the version in `go.mod` (`go 1.25.6`). Upstream supports macOS and Linux; Windows may have issues.
There is no `Justfile`, `package.json`, `mix.exs` or `pyproject.toml`; the task runner is the `Makefile`.

### Build and run locally

From the module root, `make build-scorecard` builds the `./scorecard` binary (the `scorecard` Makefile
target, built with `CGO_ENABLED=0`). `BENCHMARKS.md` records the same scan invocation against this
repository's own tree:

```shell
./scorecard --local /path/to/repo --checks Anti-Cheat --format json
```

`--local`, `--checks` and `--format` are defined in `options/flags.go`; flag validation and the format
list live in `options/options.go`. Formats are `default`, `json`, `probe`, `sarif`, `raw` and `intoto`;
`sarif` and `raw` are rejected unless the corresponding feature is enabled through the flags or
environment variables read in `options/options.go`.

### Run against a hosted repository

Scanning a GitHub or GitLab repository needs an API token. For GitHub set `GITHUB_AUTH_TOKEN`,
`GITHUB_TOKEN`, `GH_AUTH_TOKEN` or `GH_TOKEN` to a personal access token (upstream suggests the
`public_repo` scope), or set `GITHUB_APP_KEY_PATH`, `GITHUB_APP_INSTALLATION_ID` and `GITHUB_APP_ID` for a
GitHub App installation. For GitLab set `GITLAB_AUTH_TOKEN` to a token with `read_api`, `read_user` and
`read_repository`; for self-hosted GitLab set `GL_HOST`, and for GitHub Enterprise Server set `GH_HOST`.

```shell
export GITHUB_AUTH_TOKEN=<your access token>
./scorecard --repo=github.com/<owner>/<repo> --checks Anti-Cheat --show-details
./scorecard --repo=github.com/<owner>/<repo>            # every default check
```

`--show-details` prints why a check fails and `--show-annotations` prints maintainer annotations (see
[`config/README.md`](config/README.md)).

### Makefile targets

Targets named below are read from the `Makefile` at HEAD:

| Target | Purpose |
| --- | --- |
| `make build-scorecard` | Build the `scorecard` CLI binary |
| `make all` | Run build, test and verify |
| `make check-linter` | Install and run the Go linter |
| `make generate-docs` | Regenerate `docs/checks.md` from `docs/checks/internal/checks.yaml` and `docs/probes.md` from probe `def.yml` files |
| `make scorecard-docker` | Build the CLI Docker image from the local `Dockerfile` |

### Tests

`.github/workflows/anti-cheat-chicago.yml` runs on every push and pull request to `main` and is the
check's CI gate. With the test cache cleared and `-count=1`, it runs the tests under
`./internal/llmcheat/patterns/...` and `TestAntiCheat` in `./checks/raw`, then vets
`./internal/llmcheat/...`; the exact commands are in that workflow file.

## Upstream Scorecard usage

These are upstream's interfaces, inherited unchanged. Their servers, datasets and images are run by the
OpenSSF, not by this fork.

- **GitHub Action**: [`ossf/scorecard-action`](https://github.com/ossf/scorecard-action) runs Scorecard on
  repository changes and reports into the Security tab. Setting `publish_results: true` also makes the
  project's results available on the REST API and lets the repository display a Scorecard badge.
- **REST API and web viewer**: <https://api.scorecard.dev> and <https://scorecard.dev/viewer/?uri=> serve
  upstream's weekly scan results. That scan omits `CI-Tests`, `Contributors` and `Dependency-Update-Tool`.
- **Public dataset**: results are published to the BigQuery public dataset
  `openssf:scorecardcron.scorecard-v2` (latest view `scorecard-v2_latest`). The scanned project list is
  `cron/internal/data/projects.csv`.
- **Scorecard for GitLab, GitHub Enterprise Server and package ecosystems**: see the `--repo`,
  `--npm`, `--pypi`, `--rubygems` and `--nuget` flags in `options/flags.go`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `main.go`, `cmd/`, `options/` | CLI entry point, cobra commands and flags |
| `checks/` | One file per check plus `checks/raw/` (data collection), `checks/evaluation/` (scoring) |
| `probes/` | Composable probe units (`def.yml`, `impl.go`, `impl_test.go`), `probes/zrunner`, `probes/README.md` |
| `internal/llmcheat/` | Anti-Cheat pattern interface and the 65 detector packages |
| `clients/` | GitHub, GitLab, Azure DevOps and local-directory repo clients |
| `finding/`, `policy/`, `remediation/`, `stats/` | Findings model, policy evaluation, remediation text, metrics |
| `attestor/`, `cron/`, `e2e/`, `utests/` | Upstream attestor, scheduled-scan workers, end-to-end and unit tests |
| `docs/` | `checks.md`, `probes.md`, `faq.md`, `repositories.md`, design notes, `jira/` working notes |
| `openspec/` | Upstream change proposals (`osps-baseline-conformance`) |

## Contributing

Upstream's [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and
[`SECURITY.md`](SECURITY.md) apply. [`checks/write.md`](checks/write.md) explains how a check is laid
out: `registerCheck`, logging with `checker.DetailLogger`, a scoring result, unit and e2e tests, and an
entry in `docs/checks/internal/checks.yaml`. Probe layout (`def.yml`, `impl.go`, `impl_test.go`) is
described in `probes/README.md`. `internal/llmcheat/patterns/all.go` notes that new detector packages
must be blank-imported there or their `init()` never runs. `docs/checks.md` is generated from
`docs/checks/internal/checks.yaml` via `make generate-docs`; `checks.yaml` is the hand-edited source of
truth (its header: "This is the source of truth for all check descriptions").

## Repository status

Facts below are read from the HEAD tree of `https://github.com/seanchatmangpt/anti-cheat-scorecard.git`
on 2026-12-08. Every count is re-derived with the command shown beneath the table.

| Field | Value |
| --- | --- |
| As-of commit | `26dc685` (`26dc6857ec`) |
| Branch | `main` |
| Primary language | Go (751 `.go` files, the most of any extension; 127,621 non-testdata lines) |
| Active source lines | 127,621 Go lines (59,141 non-test + 68,480 `_test.go`), excluding `testdata/` |
| Last commit | 2026-12-05 (`chore: preserve in-flight work (sweep 2026-12-05)`) |
| Status | active |
| Evidence | HEAD commit is three days before this draft; the Anti-Cheat subtree last changed 2026-09-29 (`d783165`) |

Commands (run against the repository; counts are from HEAD blobs, not the working tree). The fourth
command counts Go lines at HEAD while excluding `testdata/` directories; for the non-test figure, add a
`grep -v '_test\.go$'` before the `while` loop. The `.go` file count (751, ahead of `.yaml` at 182 and
`.yml` at 103) comes from the per-extension command at the end of the block. `.csv` files total 1,331,494 lines,
1,310,428 of them in `cron/internal/data/projects.csv` (the same loop with `grep -E '\.csv$'`), so Go
leads by file count, not by raw line count:

```
git -C <repo> rev-parse HEAD && git -C <repo> rev-parse --abbrev-ref HEAD
git -C <repo> log -1 --format='%h %cI %s'
git -C <repo> log -1 --format='%h %cI %s' -- internal/llmcheat checks/anti_cheat.go checks/raw/anti_cheat.go
git -C <repo> ls-tree -r --name-only HEAD | grep -E '\.go$' | grep -v '/testdata/' \
  | while read f; do git -C <repo> show HEAD:"$f" | wc -l; done | awk '{s+=$1} END{print s}'
git -C <repo> ls-tree -r --name-only HEAD | awk -F/ '{print $NF}' | awk -F. 'NF>1{print $NF}' \
  | sort | uniq -c | sort -rn | head -3
```

History: 148 commits on `main` (`git rev-list --count HEAD`); the Anti-Cheat scaffold landed 2026-08-29
(`cdd9c17`), and the README was last changed the same day (`5271351`). Two commits since 2026-09-08 touch
the Anti-Cheat subtree (`git log --since='2026-09-08' --oneline -- internal/llmcheat checks/anti_cheat.go
checks/raw/anti_cheat.go`).
