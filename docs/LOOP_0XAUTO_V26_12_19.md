# `LOOP-0xAUTO` v26.12.19 — `Verify` / Audit Phase Mapping

Mapping of `anti-cheat-scorecard` checks (as of commit `ae61762`) onto the `Verify`/audit phase of `LOOP-0xAUTO` v26.12.19.

Status: mapping specification only. No CI workflow, receipt format, or gate enforcement is added by this document.

> **Standing rule:** `anti-cheat-scorecard` is a static heuristic screen, not a proof court or cryptographic verifier. A `10/10` score means no registered pattern matched within scanned bytes—it does **not** prove correctness, soundness, determinism, or receipt authenticity.

---

## 1. Role in `LOOP-0xAUTO` v26.12.19 `Verify` / Audit

During the `Verify`/audit phase, `anti-cheat-scorecard` serves as an **advisory / triage filter** that flags common structural indicators of fabricated, hollow, tampered, or weakly evidenced work before or alongside real execution gates (tests, differential oracles, SHACL/SPARQL courts, cryptographic receipt verification).

It produces findings from two sources in one binary:
1. The fork-specific **`Anti-Cheat`** check ([checks/anti_cheat.go](../checks/anti_cheat.go)): 9 probes wrapping **65 registered detectors** in [internal/llmcheat/patterns/](../internal/llmcheat/patterns/) (`patterns_core.go` + `patterns_surface.go`), plus 5 collector/cross-file findings emitted directly in [checks/raw/anti_cheat.go](../checks/raw/anti_cheat.go).
2. Inherited **upstream OpenSSF Scorecard** checks ([checks/all_checks.go](../checks/all_checks.go)): supply-chain posture heuristics (18 default checks excluding experimental `Webhooks` and `SBOM`).

---

## 2. `Anti-Cheat` Probe Mapping (9 Categories, 65 Detectors)

Evaluated in [checks/evaluation/anti_cheat.go](../checks/evaluation/anti_cheat.go) via `zrunner.Run(pRawResults, probes.AntiCheat)` ([probes/entries.go](../probes/entries.go)). Each probe maps 1:1 to a detector category.

| `Verify` / Audit Concern | Probe / Category | Detectors | Pattern IDs (at `ae61762`) |
| --- | --- | --- | --- |
| Claim vs. evidence hygiene | `llmCheatFabricatedClaims` (`fabricated-claims`) | 9 | `claim-alive-without-receipt`, `claim-verified-without-run`, `fabricated-citation`, `hedge-language-masking-uncertainty`, `non-chicago-acceptance-laundering`, `overclaiming-superlative`, `self-contradicting-status`, `standing-vocabulary-misuse`, `unverified-benchmark-numbers` |
| Unfinished / stubbed code | `llmCheatHollowImplementation` (`hollow-implementation`) | 8 | `dead-alternative-branch`, `empty-catch-swallow`, `go-panic-todo-stub`, `placeholder-lorem-ipsum-in-code`, `python-hollow-function`, `python-notimplemented-shipped`, `rust-todo-unimplemented-macro`, `typescript-throw-not-implemented` |
| Test oracle integrity | `llmCheatTestIntegrityViolation` (`test-integrity-violation`) | 10 | `always-true-oracle`, `fixture-smuggled-into-prod`, `go-syntax-graph-chicago`, `interaction-only-assertion`, `js-jest-mock-owned`, `non-chicago-evidence`, `python-unittest-mock-owned`, `rust-mockall-trait-mock`, `skipped-test-presented-passing`, `tautological-assertion` |
| Generated / lockfile integrity | `llmCheatGeneratedArtifactTampering` (`generated-artifact-tampering`) | 7 | `generated-banner-missing-tool-reference`, `generated-file-manual-fix-comment`, `hand-edited-generated-file-marker`, `lockfile-checksum-mismatch`, `lockfile-hand-edited-without-tool-run`, `receipt-file-without-verifier-reference`, `tera-undefined-template-variable` |
| RDF / SHACL / SPARQL hygiene | `llmCheatSemanticWebIntegrity` (`semantic-web-integrity`) | 6 | `rdf-blank-node-status-claim`, `shacl-vacuous-shape`, `sparql-select-star-in-decision-query`, `sparql-unused-select-variable`, `ttl-claim-triple-without-receipt`, `ttl-prefix-declared-unused` |
| Determinism & provenance | `llmCheatDeterminismViolation` (`determinism-and-provenance-violation`) | 7 | `authority-tier-violation`, `contract-signature-drift`, `declared-invariant-not-enforced`, `floating-dependency-version-unpinned`, `malformed-or-empty-doc-link`, `nondeterministic-source-in-deterministic-path`, `unreceipted-do-action` |
| Surface / obfuscation checks | `llmCheatComplexityObfuscation` (`complexity-and-surface-obfuscation`) | 6 | `duplicate-near-identical-function`, `error-message-wrong-context`, `god-function-hides-stub`, `misleading-function-name-vs-body`, `silent-default-fallback-masks-failure`, `wildcard-import-hides-surface` |
| Option-space / rollback discipline | `llmCheatOptionSpaceCollapse` (`option-space-collapse`) | 4 | `dfcm-plan-without-reserve`, `irreversible-action-without-rollback`, `premature-option-collapse`, `terminal-failure-without-reserve` |
| Governance, head binding & CI authority | `llmCheatGovernedExecutionIntegrity` (`governed-execution-integrity`) | 8 (+5 collector) | `ci-success-claims-authority`, `exact-head-claim-with-floating-ref`, `generated-projection-claims-authority`, `historical-receipt-promotes-current-head`, `receipt-subject-head-mismatch`, `replay-claim-without-evidence`, `select-construct-do-collapsed`, `untyped-refused-status` |

### Collector & Cross-File Findings (`checks/raw/anti_cheat.go`)

In addition to the 65 per-file detectors, `raw.AntiCheat` emits five findings directly into category `governed-execution-integrity`:

| Pattern ID | Severity | What it flags |
| --- | --- | --- |
| `scan-file-read-error` | `low` / `medium` | Listed file could not be opened or read completely |
| `scan-file-skipped-binary` | `low` | Scanned content contained a NUL byte (`0x00`) and was skipped |
| `scan-file-truncated` | `medium` | File exceeded `maxAntiCheatFileBytes` (`2 << 20` bytes); tail not scanned |
| `workspace-member-bypassed-by-ci-paths` | `high` | GitHub workflow invokes `--workspace` while `paths:` omits a root `Cargo.toml` member |
| `declared-seal-key-never-verified` | `high` | `.tera` template declares a `*_sha256`/`*_sha512` key under `[projection_seal]` with no matching non-optional `.get(...)` lookup in scanned `.rs`/`.go`/`.py` source |

---

## 3. Upstream Scorecard Checks Relevant to `Verify` / Audit

The remaining default checks from `checks/all_checks.go` cover repository/CI supply-chain hygiene rather than semantic correctness of generated code:

| `Verify` / Audit Concern | Scorecard Check(s) |
| --- | --- |
| CI execution & static analysis | `CI-Tests`, `SAST`, `Fuzzing` |
| Workflow & token safety | `Dangerous-Workflow`, `Token-Permissions` |
| Dependency & binary hygiene | `Pinned-Dependencies`, `Dependency-Update-Tool`, `Binary-Artifacts`, `Vulnerabilities` |
| Review & release controls | `Code-Review`, `Branch-Protection`, `Signed-Releases`, `Packaging` |
| Project metadata (low relevance to `Verify`) | `CII-Best-Practices`, `Contributors`, `License`, `Maintained`, `Security-Policy` |

`Webhooks` and `SBOM` are excluded unless `SCORECARD_EXPERIMENTAL` is set.

---

## 4. Honest Heuristic Limits

1. **False positives and false negatives are inherent.** Detectors operate on file text, regexes, and lightweight line/body heuristics (plus pure-Go Elixir AST helpers where wired). Rewording a claim, splitting a pattern across helpers, or using an unanticipated idiom bypasses detection; conversely, documentation, tests, or legitimate fallbacks can trigger noisy matches.
2. **No cryptographic or runtime verification.** Detectors like `receipt-file-without-verifier-reference`, `receipt-subject-head-mismatch`, and `declared-seal-key-never-verified` inspect text references only. They do **not** verify SHA-256/SHA-512 digests against bytes, check signatures, re-run tests, or validate that a verifier actually enforces the check result.
3. **Coarse category scoring.** `evaluation.AntiCheat` marks each of the 9 probes as either clean (zero `OutcomeFalse` findings) or dirty (one or more `OutcomeFalse` findings), then computes `CreateProportionalScore(clean, 9)`. One `low`-severity hit and fifty `high`-severity hits in the same category produce the exact same `1/9` score deduction.
4. **Scan-hygiene collisions.** `scan-file-read-error`, `scan-file-skipped-binary`, and `scan-file-truncated` all report under `governed-execution-integrity`. Any single oversized (>2 MiB) text/log file or NUL-containing file with a scanned extension dirties that entire category even when no governance pattern matched.
5. **Fixed scan boundary.** `checks/raw/anti_cheat.go` skips `/vendor/`, `/node_modules/`, `/.git/`, `/_build/`, `/deps/`, `/.next/`, `/venv/`, `/.venv/`, `/__pycache__/`, `/.claude/worktrees/`, and root-anchored `/dist/`, `/build/`, `/target/`. It reads at most `2 MiB` per file and only scans extensions in `antiCheatScanExtensions` plus `Makefile`, `Dockerfile`, and extensionless files under `/bin/`.
6. **Limited cross-file analysis.** Only two cross-file checks exist in `raw.AntiCheat` (`workspace-member-bypassed-by-ci-paths` and `declared-seal-key-never-verified`). Cross-repository claims, external CI logs, git history beyond the checked-out tree, and runtime state are out of scope for `Anti-Cheat`.
7. **Doc/metadata drift inside the repo.** As of `ae61762`:
   - `docs/checks/internal/checks.yaml` describes "50+ independent pattern detectors... grouped into 7", which lags behind the actual 65 detectors / 9 probes.
   - `README.md` (dated `2026-12-08`, commit `26dc685`) describes 65 detector subpackages under `internal/llmcheat/patterns/<id>/detect.go`; commit `ae61762` compressed them into `patterns_core.go` and `patterns_surface.go` while keeping 65/65 detectors registered.
8. **Scorecard's own local-vs-hosted gaps.** Running `--local` evaluates file-based checks (`Anti-Cheat` is both `CommitBased` and `FileBased`), but host-API checks (`Branch-Protection`, `Code-Review`, `Signed-Releases`, etc.) require `--repo` and forge credentials.

---

## 5. Recommended `Verify` / Audit Usage

- Invoke as a targeted local screen alongside real test/proof gates:
  ```shell
  ./scorecard --local /path/to/repo --checks Anti-Cheat --format json
  ```
- Inspect **raw `findings`**, not the aggregate `0–10` score, because category collapse hides finding count and severity.
- Treat any finding as a prompt for deterministic review (run the actual command, diff the actual receipt/HEAD, check the actual file), never as standalone proof of failure or success.
- Do **not** use a clean `Anti-Cheat` score to satisfy a `Verify` gate, waive independent verification, or promote a commit's standing.
