# anti-cheat-scorecard migration plan v26.11.16

Standing: UNVERIFIED

## Identity
- Path: /Users/sac/anti-cheat-scorecard
- Remote: https://github.com/seanchatmangpt/anti-cheat-scorecard.git
- Branch: main@d783165 (tracks origin/main, 0 ahead / 0 behind)
- Last commit: 2026-09-29; commits: 146; size: 106 MB
- Languages/build: Go (go.mod, go.sum, Makefile, Dockerfile)
- Nested repos: none

## Observed state
- Dirty: 2 modified — docs/probes.md, probes/llmCheatGovernedExecutionIntegrity/def.yml
- Untracked: 3 — docs/jira/v26.9.19/{000-survey,001-local-main-unpushed,002-local-exp-...}.md
- Ahead/behind: 0/0 on main
- Stash: 0
- Unpushed local branches: 1 — exp/skip-claude-worktrees@a4eb663 (no upstream; content
  already merged into main at 453549d)
- Build dirs: none present
- Submodules: none

## What it is
Fork of ossf/scorecard adding one extra check, `Anti-Cheat` (checks/anti_cheat.go and
friends), plus local probes/policy/governance dirs. README is upstream's, prefixed with a fork
notice.

## Classification
ACTIVE (census agrees; last touched 2026-09-29, remote tracked).

## Migration risk
- Uncommitted: 2 modified probe/doc files and 3 untracked v26.9.19 jira docs.
- Unpushed: exp/skip-claude-worktrees (already merged; branch itself is the only loss).
- No local-only data files found (.env/db absent).
Rate: LOW

## Recommended action
COMMIT-PUSH
1. `cd /Users/sac/anti-cheat-scorecard && git status --porcelain`
2. `git add docs/probes.md probes/llmCheatGovernedExecutionIntegrity/def.yml docs/jira/`
3. `git commit -m "docs(v26.11.16): probe def + jira receipts carried to migration"`
4. `git push origin main` then verify `git ls-remote origin | grep $(git rev-parse HEAD)`
5. DECISION: push `exp/skip-claude-worktrees` for history or drop it (merged at 453549d):
   `git push origin exp/skip-claude-worktrees`
6. Re-clone on the new machine; do not rsync this directory.

## First commands on the new machine
`git clone https://github.com/seanchatmangpt/anti-cheat-scorecard.git && cd anti-cheat-scorecard`
`go build ./... && go vet ./...` (stated, not run)

## See Also
- ../v26.9.19/
- /Users/sac/docs/jira/v26.11.16/README.md
