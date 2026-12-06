"""Dependency guard for Deliverome repos: no silent downgrades, no versions under 7 days old.

Compares every lockfile in the repository at HEAD with the pull request's base:

* ``uv.lock``            (Python, PyPI)
* ``Cargo.lock``         (Rust, crates.io)
* ``package-lock.json``  (JavaScript, npm; lockfile v2/v3)
* ``renv.lock``          (R, CRAN and Bioconductor; downgrades and floors only)

and fails when a PR

1. moves any package to an **older** version (a dependency's cap made the resolver go
   backwards, e.g. pandas 3.0.3 -> 2.3.3 on 2026-09-10 in deliverome-analysis), or
2. newly locks a version released **less than MIN_AGE_DAYS** (default 7) ago, transitive
   dependencies included. Supply-chain attacks are most dangerous in their first week, and
   Dependabot's cooldown only covers the package it bumps, not what the lockfile re-resolves;
   Dependabot *security* updates skip the cooldown entirely. R has no age check here: the
   monthly renv update takes CRAN from a Posit Package Manager snapshot dated 7 days back,
   which is the R side of the quarantine.

It also fails while any lockfile at HEAD, changed or not, still pins a package below a
**security floor**: a known-vulnerable version that no repo may keep. Floors live in
``standards.toml`` (``STANDARDS_FILE``; the workflow reads it from ``main``), so raising one
reaches every calling repo on its next pull request. A version that sits exactly on a floor
is exempt from the age rule, since the fix may be days old.

And it fails when the repository's Python or uv pins drift from that standard
(``standards.py drift``: requires-python, .python-version, ruff/mypy targets, CI Python
versions, uv required-version, setup-uv pins). Set CHECK_STANDARDS=false to skip.

Deliberate exceptions are written in the PR description, one per line, so they are reviewed
and recorded:

    allow-downgrade: pandas
    allow-fresh: openssl-sys

Standard library only (Python >= 3.11). Environment: BASE_SHA (default ``origin/main``),
PR_BODY, MIN_AGE_DAYS, plus ALLOW_DOWNGRADE / ALLOW_FRESH (comma-separated) for local runs.
Exit status 1 on any unallowed violation.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

LOCKFILES = {"uv.lock": "pypi", "Cargo.lock": "crates", "package-lock.json": "npm",
             "renv.lock": "cran"}
# Ecosystems whose new versions are held for MIN_AGE_DAYS; renv gets its week from the
# dated package-manager snapshot it resolves against instead.
AGE_CHECKED = {"pypi", "crates", "npm"}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
USER_AGENT = "deliverome-dependency-guard/1.0 (+https://github.com/Deliverome-Project/.github)"
TIMEOUT = 20

# ------------------------------------------------------------------------------------------
# lockfile parsing: {key: (name, version)}; key distinguishes nested npm copies
# ------------------------------------------------------------------------------------------


def parse_uv(text: str) -> dict[str, tuple[str, str]]:
    out = {}
    for p in tomllib.loads(text).get("package", []):
        src = p.get("source", {})
        if "registry" in src and p.get("version"):  # skip git, path, editable, the project
            out[p["name"]] = (p["name"], p["version"])
    return out


def parse_cargo(text: str) -> dict[str, tuple[str, str]]:
    out = {}
    for p in tomllib.loads(text).get("package", []):
        if p.get("source") == CRATES_IO:
            # several semver-incompatible versions of one crate can coexist: key by the
            # compatibility line (major for >= 1, 0.minor for 0.x, as Cargo does)
            major, minor = _semver(p["version"])[:2]
            line = f"{major}" if major else f"0.{minor}"
            out[f"{p['name']}@{line}"] = (p["name"], p["version"])
    return out


def parse_npm(text: str) -> dict[str, tuple[str, str]]:
    out = {}
    data = json.loads(text)
    for path, p in data.get("packages", {}).items():
        if not path or p.get("link") or not p.get("version") or "resolved" not in p:
            continue  # root project, workspace links, local paths
        resolved = p["resolved"]
        if not resolved.startswith("https://registry.npmjs.org/"):
            continue
        name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
        out[path] = (name, p["version"])
    return out


def parse_renv(text: str) -> dict[str, tuple[str, str]]:
    # every package renv pins (CRAN, Bioconductor, GitHub): the Version field is what installs
    return {name: (name, p["Version"])
            for name, p in json.loads(text).get("Packages", {}).items() if p.get("Version")}


PARSERS = {"pypi": parse_uv, "crates": parse_cargo, "npm": parse_npm, "cran": parse_renv}

# ------------------------------------------------------------------------------------------
# security floors: the lowest version any Deliverome lockfile may pin, with the reason
# ------------------------------------------------------------------------------------------

# The floors and their reasons are [[floors]] in standards.toml.
STANDARDS_FILE = Path(os.environ.get("STANDARDS_FILE")
                      or Path(__file__).resolve().parents[1] / "standards.toml")


def load_floors(path: Path = STANDARDS_FILE) -> dict[tuple[str, str], tuple[str, str]]:
    data = tomllib.loads(path.read_text())
    return {(f["ecosystem"], f["package"].lower()): (f["version"], f["reason"])
            for f in data.get("floors", [])}


SECURITY_FLOORS: dict[tuple[str, str], tuple[str, str]] = load_floors()


def below_floor(head: dict, ecosystem: str) -> list[tuple[str, str, str, str]]:
    """(name, pinned, floor, reason) for every package pinned below its security floor."""
    out = []
    for name, version in sorted(set(head.values())):
        floor = SECURITY_FLOORS.get((ecosystem, name.lower()))
        if floor and version_key(ecosystem, version) < version_key(ecosystem, floor[0]):
            out.append((name, version, *floor))
    return out


def on_floor(ecosystem: str, name: str, version: str) -> bool:
    floor = SECURITY_FLOORS.get((ecosystem, name.lower()))
    return bool(floor) and version_key(ecosystem, version) == version_key(ecosystem, floor[0])

# ------------------------------------------------------------------------------------------
# version ordering
# ------------------------------------------------------------------------------------------


def _pep440(version: str) -> tuple:
    v = version.lower().split("+", 1)[0]
    m = re.match(r"^(?:\d+!)?(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((0,), (0, 0))
    release = tuple(int(x) for x in m.group(1).split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    rest = m.group(2)
    pre = re.search(r"(a|b|rc|alpha|beta|c|pre|preview)\.?(\d*)", rest)
    post = re.search(r"(?:post|rev|r)\.?(\d*)|-(\d+)", rest)
    dev = re.search(r"dev\.?(\d*)", rest)
    if pre:
        order = {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(pre.group(1), 2)
        phase = (0, order, int(pre.group(2) or 0))
    elif post:
        phase = (2, int(post.group(1) or post.group(2) or 0))
    elif dev:
        phase = (-1, int(dev.group(1) or 0))
    else:
        phase = (1, 0)
    return (release, phase)


def _semver(version: str) -> tuple:
    core, _, pre = version.split("+", 1)[0].partition("-")
    nums = tuple(int(x) if x.isdigit() else 0 for x in (core.split(".") + ["0", "0"])[:3])
    if not pre:
        return (*nums, 1, ())
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split("."))
    return (*nums, 0, ids)


def _r_version(version: str) -> tuple:
    # R versions are integers separated by '.' or '-' (1.4-2); the '-' is not a pre-release
    return tuple(int(x) for x in re.split(r"[.-]", version) if x.isdigit())


def version_key(ecosystem: str, version: str) -> tuple:
    if ecosystem == "pypi":
        return _pep440(version)
    if ecosystem == "cran":
        return _r_version(version)
    return _semver(version)


# ------------------------------------------------------------------------------------------
# release dates
# ------------------------------------------------------------------------------------------


def _get_json(url: str) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.load(resp)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError):
        return None


def _iso(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def release_time(ecosystem: str, name: str, version: str) -> datetime | None:
    if ecosystem == "pypi":
        d = _get_json(f"https://pypi.org/pypi/{name}/{version}/json")
        times = [_iso(f.get("upload_time_iso_8601")) for f in (d or {}).get("urls", [])]
        times = [t for t in times if t]
        return min(times) if times else None
    if ecosystem == "npm":
        d = _get_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
        return _iso((d or {}).get("time", {}).get(version))
    if ecosystem == "crates":
        d = _get_json(f"https://crates.io/api/v1/crates/{name}/{version}")
        return _iso((d or {}).get("version", {}).get("created_at"))
    return None


# ------------------------------------------------------------------------------------------
# main
# ------------------------------------------------------------------------------------------


def _allowed(kind: str) -> set[str]:
    names = set(os.environ.get(f"ALLOW_{kind.upper()}", "").lower().split(","))
    for line in os.environ.get("PR_BODY", "").splitlines():
        m = re.match(rf"\s*allow-{kind}:\s*(.+)$", line, re.IGNORECASE)
        if m:
            names |= {n.lower() for n in re.split(r"[,\s]+", m.group(1))}
    return names - {""}


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=False)


def lockfiles() -> list[tuple[str, str]]:
    files = _git("ls-files").stdout.splitlines()
    return [
        (f, LOCKFILES[Path(f).name])
        for f in files
        if Path(f).name in LOCKFILES and "node_modules/" not in f
    ]


def compare(base: dict, head: dict, ecosystem: str):
    """(downgrades, new_or_changed) between two parsed lockfiles."""
    down, changed = [], []
    for key, (name, new) in head.items():
        old = base.get(key, (None, None))[1]
        if old == new:
            continue
        changed.append((name, new))
        if old and version_key(ecosystem, new) < version_key(ecosystem, old):
            down.append((name, old, new))
    return down, changed


_MODAL_REQUIRED_IGNORES = {".env", ".env.*", "**/wrangler.toml"}
_MODAL_ROOT_NAMES = {"REPO", "ROOT", "REPO_ROOT", "PROJECT_ROOT", "BASE_DIR"}
_MODAL_FORBIDDEN_FILES = (".env", "wrangler.toml")
_UNSAFE_MODEL_SUFFIXES = {".joblib", ".pkl", ".pickle", ".dill", ".cloudpickle"}


def pickle_model_violations(base_ref: str) -> list[str]:
    """Fail if a PR adds or modifies pickle-based model files (.joblib/.pkl/etc.).

    Only checks files added or modified relative to ``base_ref`` so historical files
    already on main do not block unrelated PRs.
    """
    diff = _git("diff", "--name-only", "--diff-filter=AM", base_ref, "HEAD")
    if diff.returncode != 0:
        return []
    violations: list[str] = []
    for rel in sorted(diff.stdout.splitlines()):
        if Path(rel).suffix.lower() in _UNSAFE_MODEL_SUFFIXES:
            violations.append(
                f"unsafe serialized model: {rel}: pickle-based files (.joblib/.pkl/.pickle/.dill/"
                ".cloudpickle) execute arbitrary code on load and bloat Git; keep training code + "
                "S3 manifest in Git or use a safe format (skops, ONNX, safetensors, XGBoost .ubj/.json)"
            )
    return violations


def _string_collection(node: ast.AST | None) -> set[str]:
    if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return set()
    return {
        elt.value
        for elt in node.elts
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
    }


def _is_repo_root_expr(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip().rstrip("/") in {".", ""}
    if isinstance(node, ast.Name):
        return node.id in _MODAL_ROOT_NAMES
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id == "Path" and len(node.args) == 1:
            return _is_repo_root_expr(node.args[0])
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
        if node.value.attr == "parents":
            return True
    return False


def _copies_secret_file(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        name = Path(node.value).name
        if name == ".env" or name.startswith(".env.") or name == "wrangler.toml":
            if name != ".env.example":
                return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _copies_secret_file(node.right)
    return None


def modal_hygiene_violations(root: Path = Path("."), tracked: list[str] | None = None) -> list[str]:
    """Fail if any Modal Image.add_local_dir/add_local_file can bake local secrets."""
    if tracked is None:
        tracked = _git("ls-files").stdout.splitlines()
    violations: list[str] = []
    for rel in sorted(tracked):
        if not rel.endswith(".py"):
            continue
        p = root / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "add_local_dir" not in text and "add_local_file" not in text:
            continue
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            attr = node.func.attr
            src = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg in {"local_path", "local_dir"}), None
            )
            if attr == "add_local_dir" and _is_repo_root_expr(src):
                ignore_kw = next((kw.value for kw in node.keywords if kw.arg == "ignore"), None)
                ignored = _string_collection(ignore_kw)
                missing = sorted(_MODAL_REQUIRED_IGNORES - ignored)
                if missing:
                    violations.append(
                        f"modal hygiene: {rel}:{node.lineno}: add_local_dir copies repo root "
                        f"without ignoring {missing} (Modal does not read .gitignore)"
                    )
            elif attr == "add_local_file":
                bad = _copies_secret_file(src)
                if bad:
                    violations.append(
                        f"modal hygiene: {rel}:{node.lineno}: add_local_file copies secret file {bad!r}"
                    )
    return violations


def _xy_version(raw: str) -> str | None:
    m = re.match(r"^\s*(3\.\d+)(?:\.\d+)?\s*$", raw)
    return m.group(1) if m else None


def modal_image_python_violations(
    base_ref: str,
    root: Path = Path("."),
    changed: list[str] | None = None,
    repo: str | None = None,
) -> list[str]:
    """Fail if an added/modified Modal app pins a container Python older than standards.toml.

    Older Debian/Python Modal base images (e.g. 3.11/3.12 on Bookworm) ship OpenSSL 3.0 without
    post-quantum TLS (X25519MLKEM768). Only checks files added or modified relative to
    ``base_ref`` so historical scripts already on main do not block unrelated PRs, and honors
    ``[[exceptions]]`` in ``standards.toml``.
    """
    if changed is None:
        diff = _git("diff", "--name-only", "--diff-filter=AM", base_ref, "HEAD")
        if diff.returncode != 0:
            return []
        changed = diff.stdout.splitlines()

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import standards

    std = standards.load(STANDARDS_FILE)
    repo_name = repo or os.environ.get("GITHUB_REPOSITORY", "").rsplit("/", 1)[-1] or root.resolve().name
    violations: list[str] = []

    for rel in sorted(changed):
        if not rel.endswith(".py"):
            continue
        p = root / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "debian_slim" not in text and "add_python" not in text:
            continue
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            continue
        expected = std.python_for(repo_name, rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            attr = node.func.attr
            arg_node: ast.AST | None = None
            arg_label = ""
            if attr == "debian_slim":
                arg_node = next((kw.value for kw in node.keywords if kw.arg == "python_version"), None)
                if arg_node is None and node.args:
                    arg_node = node.args[0]
                arg_label = "python_version"
            elif attr == "from_registry":
                arg_node = next((kw.value for kw in node.keywords if kw.arg == "add_python"), None)
                arg_label = "add_python"
            else:
                continue
            if not (isinstance(arg_node, ast.Constant) and isinstance(arg_node.value, str)):
                continue
            found = _xy_version(arg_node.value)
            if found and found != expected:
                violations.append(
                    f"modal python version: {rel}:{node.lineno}: {attr}({arg_label}={arg_node.value!r}) "
                    f"targets Python {found}, expected {expected} (Python {std.python} / OpenSSL 3.5+ "
                    "required for post-quantum TLS X25519MLKEM768 with Modal; add an [[exceptions]] "
                    "entry in Deliverome-Project/.github standards.toml if an older Python is required)"
                )
    return violations


def standards_drift() -> list[str]:
    """Python/uv pins that disagree with standards.toml, as error lines."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import standards

    std = standards.load(STANDARDS_FILE)
    repo = os.environ.get("GITHUB_REPOSITORY", "").rsplit("/", 1)[-1] or Path.cwd().name
    return [f"standards drift: {f}" for f in standards.drift(standards.local_files(Path(".")),
                                                             std, repo)]


def main() -> int:
    base_ref = os.environ.get("BASE_SHA") or "origin/main"
    min_age = timedelta(days=float(os.environ.get("MIN_AGE_DAYS") or 7))
    allow_down, allow_fresh = _allowed("downgrade"), _allowed("fresh")
    now = datetime.now(tz=UTC)
    errors, notes = [], []

    for path, eco in lockfiles():
        head_text = Path(path).read_text()
        parse = PARSERS[eco]
        for name, version, floor, reason in below_floor(parse(head_text), eco):
            errors.append(f"{path}: {name} {version} is below the security floor {floor} ({reason})")
        base = _git("show", f"{base_ref}:{path}")
        if base.returncode != 0:
            notes.append(f"{path}: new lockfile, skipped (no base to compare)")
            continue
        down, changed = compare(parse(base.stdout), parse(head_text), eco)
        for name, old, new in down:
            ok = name.lower() in allow_down
            line = f"{path}: {name} downgraded {old} -> {new}"
            (notes if ok else errors).append(line + (" (allowed)" if ok else ""))
        uniq = sorted(set(changed))
        if eco not in AGE_CHECKED:
            notes.append(f"{path}: {len(uniq)} new/changed versions, {len(down)} downgraded"
                         " (no age check for this ecosystem)")
            continue
        with ThreadPoolExecutor(max_workers=10) as pool:
            times = list(pool.map(lambda nv: release_time(eco, *nv), uniq))
        unknown = 0
        for (name, version), t in zip(uniq, times, strict=True):
            if t is None:
                unknown += 1
                continue
            age = now - t
            if age < min_age and not on_floor(eco, name, version):
                ok = name.lower() in allow_fresh
                line = f"{path}: {name} {version} is {age.total_seconds() / 86400:.1f} days old"
                (notes if ok else errors).append(line + (" (allowed)" if ok else ""))
        notes.append(f"{path}: {len(uniq)} new/changed versions checked, {len(down)} downgraded"
                     + (f", {unknown} without a registry date" if unknown else ""))

    if os.environ.get("CHECK_STANDARDS", "true").lower() != "false":
        errors += standards_drift()
        errors += modal_image_python_violations(base_ref)
    errors += modal_hygiene_violations(Path("."))
    errors += pickle_model_violations(base_ref)

    for n in notes:
        print(n)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write("## Dependency guard\n\n" + "\n".join(f"- {x}" for x in errors + notes) + "\n")
    if not errors:
        print("Dependency guard passed.")
        return 0
    print()
    for e in errors:
        print(f"::error::{e}")
    print()
    print("A security floor means a known-vulnerable version: upgrade it, e.g.")
    print("`uv lock --upgrade-package certifi`. Floors and their reasons are in")
    print("Deliverome-Project/.github standards.toml. Drift from its Python or uv versions is")
    print("fixed by `python scripts/standards.py fanout --repo <this repo>` there, or by hand.")
    print("Downgrades usually mean a new or re-pinned dependency caps a version and the resolver")
    print("went backwards. Fresh versions are held for a week as supply-chain protection. If the")
    print("change is intended, add `allow-downgrade: <name>` or `allow-fresh: <name>` to the PR")
    print("description and re-run.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
