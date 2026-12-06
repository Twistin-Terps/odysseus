# Twistin-Terps fork: owner, checks and evidence

For `Twistin-Terps/odysseus`, a public fork of `odysseus-dev/odysseus`. The rest of this handbook
describes the upstream project; this page says what applies to the fork.

| Item | Value |
|---|---|
| Owner and merge approval | `@addinesen-prog` |
| Default and integration branch | `dev` |
| Setup and test | [CONTRIBUTING.md](../../CONTRIBUTING.md); every CI check locally: `python3 scripts/ci_local.py` (Linux or WSL) |
| Release | [Testing and releases](testing-and-releases.md) |
| Dependency updates | `.github/dependabot.yml` |

`.github/CODEOWNERS` is deliberately empty, so code-owner review cannot be required.

## Required checks for `dev`

These run on every pull request, whatever it changes:

- `Python syntax (compileall)`
- `JS syntax (node --check)`
- `Python tests (pytest 1/4)`, `(pytest 2/4)`, `(pytest 3/4)`, `(pytest 4/4)`
- `Benchmark GFM rendering security`
- `gitleaks`
- `actionlint`
- `zizmor (Actions SAST)`
- `hadolint (Dockerfile lint)`

The pytest shards pass without running tests when a pull request changes only documentation
outside `website/` and `assets/branding/`.

Do not require these:

| Check | Why |
|---|---|
| `dependency-review (PR gate)` | skipped outside the upstream repository, so it proves nothing here |
| `pip-audit (advisory)`, `Trivy (image scan, advisory)` | advisory; Trivy is also path-filtered |
| `SearXNG validate (...)` | path-filtered |
| `ci / PR checks` jobs | `startup_failure` since 2026-12-04; confirmed by the run annotation: GitHub's [default block on `pull_request_target`](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2) in public repositories from 2026-12-02. Allowing it needs an Actions event policy, an owner security decision |
| CodeQL | disabled on this fork |

## Evidence is bound to a commit

1. Note the head SHA of the pull request.
2. Every required check is `SUCCESS` on that SHA. A check that did not start is not a pass.
3. Someone other than the author reviews that SHA. GitHub cannot enforce this with one owner.
4. After the owner's approval: `gh pr merge <n> --squash --match-head-commit <sha>`.

A merge into `dev` publishes the `:dev` container image unless only documentation changed.
