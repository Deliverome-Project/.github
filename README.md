# Deliverome-Project/.github

Shared GitHub configuration for Deliverome repositories.

## Bump Python or pin a security fix: one change for every repo

`standards.toml` is the single place that says which Python every project targets, the
lowest uv allowed, and the security floors no lockfile may sit below.

1. Edit `standards.toml` (e.g. `[python] version = "3.15"`, or a new `[[floors]]` entry) in a
   pull request here, and merge it. From then on the dependency guard fails any pull request,
   in any repo, whose branch disagrees.
2. `python scripts/standards.py fanout --dry-run` lists every long-lived branch it found and,
   for each, what it would change, what the re-lock moved, and which checks passed.
3. `python scripts/standards.py fanout` opens one pull request per branch (`build(deps): apply
   Deliverome standards (...)`), with `allow-fresh:` lines for any floor still under a week old.
4. Merge them. `python scripts/standards.py report` shows what is left.

Fan-out runs locally with your `gh` login, `uv`, and `cargo` for Rust floors; it pushes only
`standards/<date>-<branch>` branches and never touches settings.

**What it changes.** The `requires-python` floor, `.python-version`, ruff `target-version`,
mypy `python_version`, `setup-python` versions and CI Python matrices (collapsed to the one
standard version), `[tool.uv] required-version`, `setup-uv` `version:` pins below the minimum,
and lockfiles below a floor (`uv lock --upgrade-package <pkg>==<floor>`, `cargo update
--precise`). While a floor is under 7 days old it adds `exclude-newer-package = { <pkg> = false
}` to the projects whose lock contains it, so `exclude-newer = "7 days"` lets uv pick it; once
the floor is a week old the next fan-out removes that exception.

It also keeps the Claude Code cloud hook in every repository with a `uv.lock`: cloud sessions
ship an older uv than `required-version` allows, so `.claude/hooks/ensure-uv.sh` (no-op locally)
installs the exact `[uv] cloud` release at session start. The script is rendered from
`managed/claude/ensure-uv.sh` with `MIN` = `[uv] minimum` and `PIN` = `[uv] cloud`, and its
SessionStart entry is added to `.claude/settings.json` if missing. Repositories keep a reviewed
copy rather than downloading the script at startup; drift fails a copy that is missing, edited,
or on other versions. `[uv] cloud` must be at least the minimum and at least 7 days old (unless it is
exactly the uv security floor), or fan-out refuses to run.

**What it refuses.** A branch is reported and left alone when the re-lock moves any package
other than the floors (a lock that re-resolves, as deliverome-internal's pandas/anndata did),
when `uv lock --check`, the repository's own age check (`scripts/check-fresh-deps.py`,
`scripts/check_dependency_age.py`) or the shared guard fails, or when a pin is in a form it
cannot rewrite. Packages that disappear are allowed, because a Python bump drops backports.

**What it only reports.** Required status checks whose names carry another Python version
(`test (3.12)`): rename the job or update the branch protection. Open pull requests by people
that already touch the same files.

**Which branches.** Discovered on every run, never listed: each Python repository's default
branch, protected branches, branches a ruleset covers, and any branch that was the base of at
least two merged pull requests in the last 90 days, which is what finds an unprotected
integration branch such as a `dev` that PRs merge into. `[discovery] include` / `exclude` in
`standards.toml` correct it by hand.

**Exceptions.** A project that must stay on another Python is an `[[exceptions]]` entry with
its reason (deliverome-internal `envs/census` stays on 3.13 until tiledbsoma ships 3.14 wheels).

**Quiet branches.** A branch nobody opens pull requests against never meets the guard, so
deliverome-internal runs `standards.py report` every Monday (`standards-drift.yml`) and emails
security@deliverome.org through the security digest's topic when anything drifts.

**Auto-synced `v1` tag.** The guard workflow reads `standards.toml` from `main` and runs script code from tag `v1`. `.github/workflows/sync-v1-tag.yml` runs `pytest -q tests` on every push to `main` and automatically fast-forwards `v1` to `main`, so new rules take effect across all repos without a manual tag move.

## Shared tool standards (`ty`, `node`, `ruff`, `modal`)

- `[ty] version`: exact [ty](https://github.com/astral-sh/ty) release pinned in every `pyproject.toml` that depends on `ty` (`ty==<version>`). Individual repositories must ignore `ty` under their `uv` entry in `.github/dependabot.yml` (enforced by `standards.py drift` and added automatically by `fanout`), so Dependabot never opens competing per-repo `ty` PRs that fight `standards.toml`. Instead, `.github/workflows/ty-standards-update.yml` runs weekly here, checks PyPI for the newest `ty` release at least 7 days old, and opens a single PR bumping `standards.toml`; once merged, `python scripts/standards.py fanout` rolls the new pin and `uv.lock` update out across every repository.
- `[node] major`: major Node.js version enforced across `.nvmrc` files and `setup-node` `node-version:` pins.
- `[ruff] minimum` & `[modal] minimum`: minimum locked versions enforced against `uv.lock` whenever a repo locks `ruff` or `modal`.

## Terraform (`[terraform]`)

`[terraform] version` is the exact Terraform CLI. `standards.py drift`, which the dependency
guard runs on every pull request, fails a repository where:

- a module's `required_version` is anything but that exact version, or a
  `.terraform-version` file disagrees;
- a provider in `required_providers` is not pinned to one exact version, or its
  `.terraform.lock.hcl` records a different one;
- `[terraform.providers]` lists versions and a module pins a provider or version not in
  that list (a pin and lock bumped together still fail);
- CI runs `hashicorp/setup-terraform` from a tag instead of a commit SHA, or with another
  `terraform_version`;
- a repository that uses setup-terraform lets Dependabot update it.

`scripts/terraform_standards.py` holds the rules. Fan-out does not rewrite Terraform:
findings are listed as "fix by hand", since a new pin needs `terraform init` and a re-lock.

**Freeze (HCSEC-2026-64, 2026-12-08).** HashiCorp's CI was compromised on 2026-12-05,
possibly including the credentials that sign Terraform and its providers. `reason` records
it, and `[terraform.providers]` allows only the versions locked before then. Lift it once
HashiCorp confirms its signing keys are rotated: add the new versions (or drop the table),
clear `reason`, and bump `version` if needed. Every repository's next pull request then
enforces the new pins.

## Dependency guard & Modal secret hygiene

A reusable workflow that fails a pull request when it

1. **silently downgrades** a package (a new or re-pinned dependency caps a version and the
   resolver goes backwards; this took deliverome-analysis from pandas 3.0.3 to 2.3.3 on
   2026-09-10 without anyone noticing), or
2. **newly locks a version under 7 days old**, transitive dependencies included (supply-chain
   attacks are most dangerous in their first week; Dependabot's cooldown only covers the
   package it bumps, and Dependabot security updates skip the cooldown).

3. **keeps a known-vulnerable version** anywhere in a lockfile, whether or not the PR touched
   it. `[[floors]]` in `standards.toml` lists each floor with its reason; raising one there
   reaches every calling repo on its next pull request. A version exactly on a floor is
   exempt from the age rule, since the fix may be days old.
4. **drifts from the standard Python, uv, ty, Node, ruff, or Modal versions** (see above). `with: check-standards: false`
   turns this off for a repository that cannot follow it yet.
5. **bakes local secrets into a Modal image**: statically parses tracked `.py` files and fails
   if any `add_local_dir` copies the repo root without ignoring `.env`, `.env.*`, and
   `**/wrangler.toml`, or if `add_local_file` copies `.env` or `wrangler.toml`.
6. **pins an outdated Python in a newly added or modified Modal image**: statically parses
   added/modified `.py` files and fails if `modal.Image.debian_slim(python_version=...)` or
   `modal.Image.from_registry(..., add_python=...)` disagrees with `[python] version` in
   `standards.toml` (honoring `[[exceptions]]`). Keeping Modal containers on Python 3.14+
   (OpenSSL 3.5+) ensures post-quantum TLS (`X25519MLKEM768`) with Modal and AWS.
7. **adds or modifies a pickle-based model file** (`.joblib`, `.pkl`, `.pickle`, `.dill`,
   `.cloudpickle`): blocks unsafe/unreviewable serialized models in Git (existing historical
   files on `main` are grandfathered so unrelated PRs stay unblocked). Store trained models
   in versioned S3 with a JSON manifest in Git, or use safe formats (`skops`, ONNX,
   `safetensors`, XGBoost `.ubj`/`.json`).

It reads every `uv.lock` (PyPI), `Cargo.lock` (crates.io), `package-lock.json` (npm) and
`renv.lock` (R: CRAN and Bioconductor) in the repository, compares each with the pull
request's base, and looks up release dates from the registries. `renv.lock` gets the
downgrade and floor checks but no age check: renv resolves CRAN against a Posit Package
Manager snapshot dated 7 days back, which is its week of quarantine. Standard-library
Python; no dependencies.

### Use

```yaml
# .github/workflows/dependency-guard.yml in the calling repo
name: dependency-guard
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]  # edited: re-check after an allow line
permissions:
  contents: read
jobs:
  guard:
    uses: Deliverome-Project/.github/.github/workflows/dependency-guard.yml@v1
```

Make `guard / dependency-guard` a required status check on `main` so a failure blocks
merging.

### Deliberate exceptions

Write them in the pull request description, one per line; the check re-runs when the
description is edited:

```
allow-downgrade: pandas
allow-fresh: openssl-sys
```

### Security floors in force

See `[[floors]]` in `standards.toml`; each entry carries its reason.

### Run locally

```bash
BASE_SHA=origin/main python scripts/dependency_guard.py
```

### Policy alongside it

- Dependabot version updates: weekly, grouped minor/patch, majors separate, `cooldown:
  default-days: 7`.
- Python resolvers: `[tool.uv] exclude-newer = "7 days"` so uv itself never picks a version
  under a week old.

## Trust-store check (pre-push hook)

`scripts/trust_store_check.py` blocks a push while the machine still trusts a compromised CA
root (matched by SHA-256, in the macOS, Homebrew, Linux and repo `.venv` certifi bundles),
runs a uv older than its fixed release, or has a repo `.venv` linking OpenSSL < 3.5.0 (which
lacks post-quantum TLS `X25519MLKEM768` support). It prints the fix for each finding. Add it to a
repo's `.pre-commit-config.yaml`:

```yaml
- repo: https://github.com/Deliverome-Project/.github
  rev: <commit sha>  # v1
  hooks:
    - id: trust-store-check
```

and make sure contributors run `pre-commit install --hook-type pre-push`.

## PR title check

A composite action that fails a pull request whose title is not
`<type>(<optional-scope>): <subject>`. Types are `feat`, `fix`, `refactor`, `perf`, `docs`,
`test`, `build`, `ci` and `chore`. The scopes `data`, `docs`, `ci`, `deps`, `deps-dev` and
`infra` are allowed in every repo, and each repo adds its own through `extra-scopes`. A scope
is optional.

It is a step, not a reusable workflow, so the calling job keeps its name and the required
`lint` check is unchanged. Callers pin `@main`: adding a shared scope here applies to every
repo as soon as it merges.

```yaml
# .github/workflows/lint-pr-title.yml in the calling repo
name: Validate PR Title
on:
  pull_request:
    types: [opened, edited, synchronize, reopened]
permissions:
  contents: read
  pull-requests: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: Deliverome-Project/.github/actions/pr-title@main
        with:
          extra-scopes: |
            site
            hooks
```

## Python release reminder

A reusable workflow that keeps one open issue, titled `Python upgrade: ...`, in the calling
repository while it targets an older Python than the newest release cycle that is at least
90 days old, or while its own cycle is under a year from end of life. The 90 days give
compiled scientific packages time to publish wheels: tiledbsoma still had none for 3.14 a
year after 3.14.0. The target is read from `.python-version`, then ruff's `target-version`,
then the `requires-python` floor; release dates come from endoflife.date. The issue lists the
cycles' support dates, every pin found, and a checklist for the move.

```yaml
# .github/workflows/python-release-check.yml in the calling repo
name: python-release-check
on:
  schedule:
    - cron: "0 14 1 * *"  # monthly
  workflow_dispatch:
permissions:
  contents: read
  issues: write
jobs:
  python-release:
    uses: Deliverome-Project/.github/.github/workflows/python-release-check.yml@<commit sha>
```

```bash
python scripts/python_release_check.py --dry-run --root ../some-repo
```

## Reusable Actions hardening & secret scan (`security.yml@v1`)

A reusable workflow that audits a repository's GitHub Actions workflows with
[zizmor](https://github.com/zizmorcore/zizmor) (enforcing full 40-character commit SHA pins on
all third-party Actions via `managed/zizmor.yml`, minimal permissions, and no template
injection) and scans PR commits + the HEAD working tree with checksum-verified
[gitleaks](https://github.com/gitleaks/gitleaks).

```yaml
# .github/workflows/security.yml in the calling repo
name: Security

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "29 8 * * 1"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  security:
    uses: Deliverome-Project/.github/.github/workflows/security.yml@v1
```

Optional inputs (`with:`):

- `zizmor-paths` (default `.github/workflows`): space-separated paths to audit (e.g. `.github/workflows actions`).
- `zizmor-config` (default `.github/zizmor.yml`): caller override; falls back to `managed/zizmor.yml` from `main`.
- `zizmor-min-severity` (default `medium`): minimum severity to fail on.
- `run-gitleaks` (default `true`): set to `false` if the repo already runs a dedicated required gitleaks workflow.
- `gitleaks-mode` (default `diff-and-dir`): `diff-and-dir` (PR commits + HEAD tree) or `all` (full history).
- `gitleaks-config` (default `.gitleaks.toml`): auto-used if present in the caller repo.
