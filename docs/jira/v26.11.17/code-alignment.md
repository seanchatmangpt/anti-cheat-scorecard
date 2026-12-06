# code-alignment — anti-cheat-scorecard v26.11.17

Standing: PASS

## Identity
- Path: `/Users/sac/anti-cheat-scorecard`
- Branch at generation: main
- HEAD: 9c3ba49e1c4bc10b4674a0a5f9b8cdff02601af0
- Tracked files: 1331
- Tracked docs markdown: 16

## Build manifests (tracked at the commit above)
- `go.mod`
- `Makefile`
- `Dockerfile`
- `README.md`

## Top-level layout (tracked file counts)
- `.`: 22
- `.github`: 21
- `artwork`: 6
- `attestor`: 14
- `checker`: 12
- `checks`: 333
- `clients`: 194
- `cloudbuild`: 3
- `cmd`: 54
- `config`: 10
- `cron`: 128
- `docs`: 30
- `e2e`: 24
- `errors`: 5
- `finding`: 14
- `governance`: 5
- `internal`: 146
- `log`: 2
- `openspec`: 2
- `options`: 4
- `pkg`: 41
- `policy`: 11
- `probes`: 238
- `remediation`: 2
- `scripts`: 3
- `stats`: 3
- `tools`: 3
- `utests`: 1

## Prior doc waves
- `docs/jira/v26.9.19`
- `docs/jira/v26.11.16`

## Falsifiers
- Any tracked path above absent at HEAD, or a count differing from `git ls-files`.
- HEAD sha not equal to or an ancestor of the live HEAD.

## Acceptance
```bash
python3 ~/zcode-cli/scripts/docs_v261117.py validate /Users/sac/anti-cheat-scorecard
```
Expected: exit 0 and `PASS`.

## See Also
- `~/zcode-cli/scripts/docs_v261117.py`
