"""standards: drift detection, rewrites, lock policing and branch discovery (offline)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import standards as st  # noqa: E402

STD = st.Standards(
    python="3.14",
    uv_minimum="0.13.4",
    floors=(st.Floor("pypi", "certifi", "2026.10.19", "eMudhra"),
            st.Floor("pypi", "pip", "26.2.2", "eMudhra"),
            st.Floor("crates", "webpki-roots", "1.0.10", "eMudhra")),
    exceptions=({"repo": "deliverome-internal", "path": "envs/census", "python": "3.13",
                 "reason": "tiledbsoma"},),
    discovery={},
    uv_cloud="0.13.4",
    hook_template=(ROOT / "managed" / "claude" / "ensure-uv.sh").read_text(),
)
SETTINGS_OK = json.dumps({"hooks": {"SessionStart": [st.HOOK_ENTRY]}})
CLOUD = {st.HOOK: STD.ensure_uv(), st.SETTINGS: SETTINGS_OK}

PYPROJECT = """[project]
name = "x"
requires-python = ">=3.12"

[tool.uv]
required-version = ">=0.11.10"
exclude-newer = "7 days"

[tool.ruff]
target-version = "py312"
"""

WORKFLOW = """jobs:
  test:
    strategy:
      matrix:
        python: ['3.11', '3.12']
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - uses: astral-sh/setup-uv@c18668ad3cf93ea998bef934396af7bb5c839dc7 # v10.2.0
        with:
          version: "0.11.10"
      - run: echo version: 0.1
  other:
    strategy:
      matrix:
        python-version:
          - "3.11"
          - "3.12"
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - uses: astral-sh/setup-uv@v7
"""


def lock(**pins):
    blocks = "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\n'
                     'source = { registry = "https://pypi.org/simple" }\n' for n, v in pins.items())
    return "version = 1\nrevision = 3\n" + blocks


def test_shipped_standards_file_loads():
    std = st.load(ROOT / "standards.toml")
    assert std.python and std.uv_minimum and std.floors
    assert std.python_for("deliverome-internal", "envs/alphadia/pyproject.toml") == "3.12"


def test_exception_covers_path_and_below_only():
    assert STD.python_for("deliverome-internal", "envs/census/.python-version") == "3.13"
    assert STD.python_for("deliverome-internal", "envs/census") == "3.13"
    assert STD.python_for("deliverome-internal", "envs/census2/pyproject.toml") == "3.14"
    assert STD.python_for("other", "envs/census/pyproject.toml") == "3.14"


def test_drift_finds_every_pin():
    files = {"pyproject.toml": PYPROJECT, "uv.lock": lock(), ".python-version": "3.12\n",
             ".github/workflows/ci.yml": WORKFLOW, **CLOUD}
    found = {(f.path, f.what, f.found) for f in st.drift(files, STD, "agentflow")}
    assert found == {
        ("pyproject.toml", "requires-python floor", "3.12"),
        ("pyproject.toml", "uv required-version", ">=0.11.10"),
        ("pyproject.toml", "ruff target-version", "3.12"),
        (".python-version", ".python-version", "3.12"),
        (".github/workflows/ci.yml", "Python matrix", "3.11, 3.12"),
        (".github/workflows/ci.yml", "setup-python version", "3.12"),
        (".github/workflows/ci.yml", "setup-uv version", "0.11.10"),
    } | {(".github/workflows/ci.yml", "Python matrix", "3.11, 3.12")}
    assert sum(f.what == "Python matrix" for f in st.drift(files, STD, "agentflow")) == 2


def test_missing_required_version_only_matters_with_a_lock():
    text = '[project]\nrequires-python = ">=3.14"\n'
    assert st.drift({"pyproject.toml": text}, STD, "r") == []
    found = st.drift({"pyproject.toml": text, "uv.lock": lock(), **CLOUD}, STD, "r")
    assert [(f.what, f.found) for f in found] == [("uv required-version", "missing")]


def test_conforming_tree_and_exception_have_no_drift():
    census = PYPROJECT.replace(">=3.12", ">=3.13,<3.14").replace("0.11.10", "0.13.4") \
        .replace("py312", "py313")
    files = {"envs/census/pyproject.toml": census, "envs/census/uv.lock": lock(),
             "envs/census/.python-version": "3.13\n", **CLOUD}
    assert st.drift(files, STD, "deliverome-internal") == []
    assert st.drift(files, STD, "flashdia")  # the exception is per repository


def test_rewrite_workflow_scalars_matrices_and_uv_pins():
    out = st.rewrite_workflow(WORKFLOW, "3.14", "0.13.4")
    assert "python: ['3.14']" in out
    assert 'python-version: "3.14"' in out
    assert 'version: "0.13.4"' in out
    assert "echo version: 0.1" in out  # a run line is not a setup-uv pin
    assert '- "3.14"\n' in out and '"3.11"' not in out and '"3.12"' not in out
    assert "${{ matrix.python-version }}" in out
    assert st.drift({".github/workflows/ci.yml": out}, STD, "r") == []


def test_rewrite_workflow_keeps_newer_uv_pin():
    text = "    steps:\n      - uses: astral-sh/setup-uv@v7\n        with:\n          version: '0.14.0'\n"
    assert st.rewrite_workflow(text, "3.14", "0.13.4") == text


def test_rewrite_pyproject_and_quarantine_exceptions():
    out = st.rewrite_pyproject(PYPROJECT, "3.14", "0.13.4", True, {"certifi"}, set())
    assert 'requires-python = ">=3.14"' in out
    assert 'required-version = ">=0.13.4"' in out
    assert 'target-version = "py314"' in out
    assert 'exclude-newer = "7 days"\nexclude-newer-package = { certifi = false }\n' in out
    # a week later the exception goes; unrelated entries stay as written
    later = out.replace("{ certifi = false }", "{ certifi = false, torch = false }")
    after = st.rewrite_pyproject(later, "3.14", "0.13.4", True, set(), {"certifi"})
    assert "exclude-newer-package = { torch = false }" in after
    gone = st.rewrite_pyproject(out, "3.14", "0.13.4", True, set(), {"certifi"})
    assert "exclude-newer-package" not in gone
    assert st.drift({"pyproject.toml": out, "uv.lock": lock(), **CLOUD}, STD, "r") == []


def test_rewrite_pyproject_adds_required_version_when_missing():
    text = '[project]\nrequires-python = ">=3.14"\n'
    out = st.rewrite_pyproject(text, "3.14", "0.13.4", True, set(), set())
    assert out.endswith('[tool.uv]\n\nrequired-version = ">=0.13.4"')
    assert st.rewrite_pyproject(text, "3.14", "0.13.4", False, set(), set()) == text


def test_rewrite_python_version_keeps_patch_form():
    assert st.rewrite_python_version("3.12.4\n", "3.14") == "3.14\n"
    assert st.rewrite_python_version("3.12\n", "3.14") == "3.14\n"


def test_apply_adds_exception_only_where_the_lock_has_the_package():
    files = {"pyproject.toml": PYPROJECT, "uv.lock": lock(certifi="2026.5.20"),
             "sub/pyproject.toml": PYPROJECT, "sub/uv.lock": lock(numpy="2.0.0")}
    out = st.apply(files, STD, "r", {"certifi", "pip"}, set())
    assert "exclude-newer-package = { certifi = false }" in out["pyproject.toml"]
    assert "exclude-newer-package" not in out["sub/pyproject.toml"]
    assert "uv.lock" not in out


def test_apply_respects_exception():
    census = PYPROJECT.replace(">=3.12", ">=3.13,<3.14")
    out = st.apply({"envs/census/pyproject.toml": census}, STD, "deliverome-internal", set(), set())
    assert 'requires-python = ">=3.13,<3.14"' in out["envs/census/pyproject.toml"]


def test_below_floors_and_lock_changes():
    old = lock(certifi="2026.5.20", numpy="2.0.0", tomli="2.0.1")
    assert [(n, v) for n, v, _ in st.below_floors(old, "pypi", STD)] == [("certifi", "2026.5.20")]
    good = lock(certifi="2026.10.19", numpy="2.0.0")
    assert st.lock_changes(old, good, "pypi", {"certifi"}) == (
        [("certifi", "2026.5.20", "2026.10.19")], [], [("tomli", "2.0.1")])
    drifted = lock(certifi="2026.10.19", numpy="2.1.0", pytz="2025.1")
    _, unexpected, _ = st.lock_changes(old, drifted, "pypi", {"certifi"})
    assert unexpected == [("numpy", "2.0.0", "2.1.0"), ("pytz", None, "2025.1")]


@pytest.mark.parametrize("include, exclude, expect", [
    (["~DEFAULT_BRANCH"], [], {"main"}),
    (["refs/heads/main", "refs/heads/dev"], [], {"main", "dev"}),
    (["refs/heads/release/*"], [], {"release/1"}),
    (["~ALL"], ["refs/heads/claude/*"], {"main", "dev", "release/1"}),
])
def test_ruleset_branches(include, exclude, expect):
    branches = ["main", "dev", "release/1", "claude/x"]
    assert st.ruleset_branches(include, exclude, branches, "main") == expect


def test_discover_finds_unprotected_integration_branch(monkeypatch):
    """An unprotected, non-default integration branch that PRs merge into is found."""
    def fake_gh(*args, check=True):
        a = " ".join(args)
        if "git/trees/main" in a:
            return "pyproject.toml\nuv.lock\n"
        if a.startswith("pr list"):
            return "main\nmain\ndev\ndev\nstacked\n"
        return ""

    def fake_lines(path, jq):
        if path.startswith("orgs/"):
            return ["somerepo main"]
        if "protected=true" in path:
            return ["main"]
        if "/branches" in path:
            return ["main", "dev", "stacked", "claude/x"]
        return []

    monkeypatch.setattr(st, "gh", fake_gh)
    monkeypatch.setattr(st, "gh_lines", fake_lines)
    std = st.Standards("3.14", "0.13.4", (), (), {"min_merged_prs": 2, "include": ["somerepo:x"],
                                                  "exclude": ["somerepo:x"]})
    got = {t.branch: t.reasons for t in st.discover(std, log=lambda m: None)}
    assert set(got) == {"main", "dev"}
    assert got["main"][:2] == ["default", "protected"]
    assert got["dev"][0].startswith("base of 2 merged PRs")


def test_stale_exceptions():
    text = PYPROJECT.replace('exclude-newer = "7 days"\n',
                             'exclude-newer = "7 days"\nexclude-newer-package = { certifi = false }\n')
    assert st.stale_exceptions({"pyproject.toml": text}, {"certifi"})
    assert not st.stale_exceptions({"pyproject.toml": text}, {"pip"})


def test_guard_reads_floors_and_reports_drift(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(PYPROJECT)
    (repo / "uv.lock").write_text(lock(certifi="2026.10.19"))
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GITHUB_REPOSITORY", "Deliverome-Project/r")
    spec = importlib.util.spec_from_file_location("dg2", ROOT / "scripts" / "dependency_guard.py")
    dg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dg)
    assert dg.SECURITY_FLOORS[("pypi", "certifi")][0] == st.load(ROOT / "standards.toml").floor(
        "pypi", "certifi").version
    errors = dg.standards_drift()
    assert any("requires-python floor is 3.12" in e for e in errors)


def test_stale_check_names():
    checks = ["test (3.14)", "test (3.12)", "lint", "guard / dependency-guard", "py 3.13 + 3.14"]
    assert st.stale_check_names(checks, "3.14") == ["test (3.12)", "py 3.13 + 3.14"]


def test_python_on_command_lines():
    text = ("      - run: uv sync --locked --python 3.12\n"
            "      - run: uv python install 3.12\n"
            "      - run: uv sync --python ${{ matrix.python }}\n"
            "      - run: uv run --python=3.12 x\n")
    found = st.drift({".github/workflows/ci.yml": text}, STD, "r")
    assert [(f.what, f.line) for f in found] == [("Python on a command line", 1),
                                                 ("Python on a command line", 2),
                                                 ("Python on a command line", 4)]
    out = st.rewrite_workflow(text, "3.14", "0.13.4")
    assert "--python 3.14" in out and "install 3.14" in out and "--python=3.14" in out
    assert st.drift({".github/workflows/ci.yml": out}, STD, "r") == []


def test_cloud_hook_template_renders_both_pins():
    assert "@UV_" not in STD.ensure_uv()
    assert "\nMIN=0.13.4\n" in STD.ensure_uv() and "\nPIN=0.13.4  #" in STD.ensure_uv()
    shipped = st.load(ROOT / "standards.toml")
    assert f"\nPIN={shipped.uv_cloud}  #" in shipped.ensure_uv()


def test_cloud_hook_drift():
    base = {"pyproject.toml": '[project]\nrequires-python = ">=3.14"\n[tool.uv]\n'
            'required-version = ">=0.13.4"\n', "uv.lock": lock()}
    assert st.drift({**base, **CLOUD}, STD, "r") == []
    assert st.drift({"pyproject.toml": base["pyproject.toml"]}, STD, "r") == []  # no uv, no hook
    missing = st.drift(base, STD, "r")
    assert [(f.path, f.found) for f in missing] == [(st.HOOK, "missing"), (st.SETTINGS, "missing")]
    old = STD.ensure_uv().replace("PIN=0.13.4", "PIN=0.13.3")
    found = st.drift({**base, **CLOUD, st.HOOK: old}, STD, "r")
    assert [f.found for f in found] == ["MIN=0.13.4 PIN=0.13.3"]
    edited = STD.ensure_uv() + "echo hi\n"
    assert [f.found for f in st.drift({**base, **CLOUD, st.HOOK: edited}, STD, "r")] == [
        "edited away from the managed copy"]
    other_hook = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"command": "x.sh"}]}]}})
    assert st.drift({**base, **CLOUD, st.SETTINGS: other_hook}, STD, "r")


def test_apply_writes_cloud_hook_and_keeps_other_settings():
    files = {"pyproject.toml": '[project]\nrequires-python = ">=3.14"\n[tool.uv]\n'
             'required-version = ">=0.13.4"\n', "uv.lock": lock(),
             st.SETTINGS: json.dumps({"permissions": {"allow": ["Bash(ls)"]},
                                      "hooks": {"SessionStart": [{"hooks": [{"command": "x"}]}]}})}
    out = st.apply(files, STD, "r", set(), set())
    assert out[st.HOOK] == STD.ensure_uv()
    settings = json.loads(out[st.SETTINGS])
    assert settings["permissions"] == {"allow": ["Bash(ls)"]}
    assert len(settings["hooks"]["SessionStart"]) == 2
    assert st.drift({**files, **out}, STD, "r") == []
    assert st.apply({**files, **out}, STD, "r", set(), set()) == {}  # idempotent


def test_cloud_pin_rules(monkeypatch):
    from datetime import UTC, datetime, timedelta
    fresh = datetime.now(tz=UTC) - timedelta(days=2)
    monkeypatch.setattr(st._guard(), "release_time", lambda *a: fresh)
    import dataclasses
    on_floor = dataclasses.replace(STD, floors=(st.Floor("pypi", "uv", "0.13.4", "x"),))
    assert st.cloud_pin_problems(on_floor) == []
    assert "under 7 days" in st.cloud_pin_problems(dataclasses.replace(STD, uv_cloud="0.13.5"))[0]
    assert "below" in st.cloud_pin_problems(dataclasses.replace(STD, uv_cloud="0.13.3"))[0]


def test_fanout_target_end_to_end_dry_run(tmp_path, monkeypatch):
    """The whole per-branch path, with the GitHub reads faked: snapshot -> scratch repo ->
    rewrite -> checks, and nothing pushed."""
    snapshot = {"pyproject.toml": '[project]\nname = "x"\nrequires-python = ">=3.12"\n',
                ".python-version": "3.12\n",
                ".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n"
                                           "      - run: uv sync --python 3.12\n"}
    monkeypatch.setattr(st, "head_sha", lambda *a: "abc123")
    monkeypatch.setattr(st, "remote_files", lambda *a, **k: dict(snapshot))
    monkeypatch.setattr(st, "required_checks", lambda *a: ["test (3.12)"])
    monkeypatch.setattr(st, "open_prs_touching", lambda *a: [])
    pushed = []
    monkeypatch.setattr(st, "open_pr", lambda *a: pushed.append(a))
    monkeypatch.setenv("STANDARDS_FILE", str(ROOT / "standards.toml"))
    t = st.Target("r", "main", ["default"])
    plan = st.fanout_target("org", t, STD, set(), set(), tmp_path, True, "deadbeef")
    assert plan.refusals == []
    assert sorted(plan.edits) == [".github/workflows/ci.yml", ".python-version", "pyproject.toml"]
    assert "shared dependency guard passed" in plan.checks
    assert any("test (3.12)" in n for n in plan.notes)
    assert pushed == [] and plan.base_sha == "abc123"
    root = tmp_path / "r@main"
    assert (root / ".python-version").read_text() == "3.14\n"
    assert sorted(st.changed_files(root)) == sorted(plan.edits)
    # the same run without --dry-run reaches open_pr
    plan = st.fanout_target("org", t, STD, set(), set(), tmp_path / "2", False, "deadbeef")
    assert len(pushed) == 1


def test_ty_pin_must_match_the_standard():
    import dataclasses

    std = dataclasses.replace(STD, ty="0.0.102")
    base = PYPROJECT.replace('requires-python = ">=3.12"', 'requires-python = ">=3.14"')
    ok = base + '\n[dependency-groups]\ndev = ["pytest>=8", "ty==0.0.102", "typer>=0.12"]\n'
    assert [f for f in st.drift_pyproject("pyproject.toml", ok, std, "x", False)
            if f.what == "ty pin"] == []
    for dep, found in (('"ty>=0.0.90"', "ty>=0.0.90"), ('"ty"', "ty (unpinned)"),
                       ('"ty==0.0.99"', "ty==0.0.99")):
        text = base + f"\n[dependency-groups]\ndev = [{dep}]\n"
        pins = [f for f in st.drift_pyproject("pyproject.toml", text, std, "x", False)
                if f.what == "ty pin"]
        assert [(p.found, p.expected) for p in pins] == [(found, "ty==0.0.102")]


def test_no_ty_standard_means_no_ty_findings():
    text = PYPROJECT + '\n[dependency-groups]\ndev = ["ty>=0.0.1"]\n'
    assert not [f for f in st.drift_pyproject("pyproject.toml", text, STD, "x", False)
                if f.what == "ty pin"]


def test_shipped_standard_pins_ty():
    assert st.load(ROOT / "standards.toml").ty


def test_rewrite_pyproject_updates_ty_pin_only():
    import dataclasses

    std = dataclasses.replace(STD, ty="0.0.109")
    text = (
        '[project]\nrequires-python = ">=3.14"\n\n'
        '[dependency-groups]\n'
        'dev = [\n'
        '    "pytest>=8",\n'
        '    "ty==0.0.102",\n'
        '    "ty>=0.0.90",\n'
        '    "ty",\n'
        '    \'ty[extra]==0.0.100; sys_platform == "linux"\',\n'
        '    "typer>=0.12",\n'
        '    "types-requests>=2",\n'
        ']\n'
    )
    out = st.rewrite_pyproject(text, "3.14", "0.13.4", False, set(), set(), ty=std.ty)
    assert '"ty==0.0.109"' in out
    assert '\'ty[extra]==0.0.109; sys_platform == "linux"\'' in out
    assert '"typer>=0.12"' in out
    assert '"types-requests>=2"' in out
    assert "0.0.102" not in out and "0.0.90" not in out and "0.0.100" not in out
    assert [f for f in st.drift_pyproject("pyproject.toml", out, std, "x", False)
            if f.what == "ty pin"] == []


def test_dependabot_ty_ignore_drift_and_rewrite():
    import dataclasses

    std = dataclasses.replace(STD, ty="0.0.109")
    py_with_ty = (
        '[project]\nrequires-python = ">=3.14"\n'
        '[dependency-groups]\ndev = ["ty==0.0.109"]\n'
    )
    dep_no_ignore = (
        "version: 2\n"
        "updates:\n"
        "  - package-ecosystem: uv\n"
        "    directory: /\n"
        "    schedule:\n"
        "      interval: monthly\n"
        "    open-pull-requests-limit: 5\n"
        "\n"
        "  - package-ecosystem: uv\n"
        "    directory: /envs/alphadia\n"
        "    schedule:\n"
        "      interval: weekly\n"
        "\n"
        "  - package-ecosystem: github-actions\n"
        "    directory: /\n"
        "    schedule:\n"
        "      interval: monthly\n"
    )
    files = {"pyproject.toml": py_with_ty, ".github/dependabot.yml": dep_no_ignore}
    findings = st.drift(files, std, "demo")
    assert [(f.path, f.what, f.found) for f in findings] == [
        (".github/dependabot.yml", "dependabot uv (/) ignore", "missing ty")
    ]

    edits = st.apply(files, std, "demo", set(), set())
    assert ".github/dependabot.yml" in edits
    rewritten = edits[".github/dependabot.yml"]
    assert "    ignore:\n      - dependency-name: ty\n" in rewritten
    # /envs/alphadia does not pin ty so only one ignore block is added
    assert rewritten.count("dependency-name: ty") == 1
    assert st.drift({**files, **edits}, std, "demo") == []
    assert st.apply({**files, **edits}, std, "demo", set(), set()) == {}  # idempotent

    # Appends cleanly when an ignore: section already exists
    dep_existing_ignore = (
        "version: 2\n"
        "updates:\n"
        "  - package-ecosystem: uv\n"
        "    directory: /\n"
        "    ignore:\n"
        "      - dependency-name: numpy\n"
    )
    out2 = st.rewrite_dependabot(dep_existing_ignore, std, {"/"})
    assert "      - dependency-name: numpy\n      - dependency-name: ty" in out2
    assert st.drift_dependabot(".github/dependabot.yml", out2, std, {"/"}) == []

    # A version-scoped ignore on ty does not satisfy the unconditional ignore requirement
    dep_scoped_ignore = (
        "version: 2\n"
        "updates:\n"
        "  - package-ecosystem: uv\n"
        "    directory: /\n"
        "    ignore:\n"
        "      - dependency-name: ty\n"
        "        versions: ['>=1']\n"
    )
    assert st.drift_dependabot(".github/dependabot.yml", dep_scoped_ignore, std, {"/"})


def test_ty_pin_quarantine_check(monkeypatch):
    import dataclasses
    from datetime import UTC, datetime, timedelta

    fresh = datetime.now(tz=UTC) - timedelta(days=2)
    old = datetime.now(tz=UTC) - timedelta(days=10)
    monkeypatch.setattr(st._guard(), "release_time", lambda *a: fresh)
    assert "under 7 days" in st.ty_pin_problems(dataclasses.replace(STD, ty="0.0.115"))[0]
    monkeypatch.setattr(st._guard(), "release_time", lambda *a: old)
    assert st.ty_pin_problems(dataclasses.replace(STD, ty="0.0.109")) == []


def test_node_ruff_and_modal_standards():
    std = st.Standards("3.14", "0.13.4", (), (), {}, node_major="26", ruff_minimum="0.17.2", modal_minimum="1.6.0")
    uv_lock_bad = (
        '[[package]]\nname = "ruff"\nversion = "0.16.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "modal"\nversion = "1.4.2"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    uv_lock_ok = (
        '[[package]]\nname = "ruff"\nversion = "0.17.2"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "modal"\nversion = "1.6.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    bad = st.drift(
        {
            ".nvmrc": "22.14.0\n",
            ".github/workflows/ci.yml": "      - uses: actions/setup-node@v4\n        with:\n          node-version: \"22\"\n",
            "uv.lock": uv_lock_bad,
        },
        std,
        "demo",
    )
    whats = {f.what for f in bad}
    assert {".nvmrc Node major", "setup-node version", "ruff lock version", "modal lock version"} <= whats

    ok = st.drift(
        {
            ".nvmrc": "26.12.1\n",
            ".github/workflows/ci.yml": "      - uses: actions/setup-node@v4\n        with:\n          node-version: \"26\"\n",
            "uv.lock": uv_lock_ok,
        },
        std,
        "demo",
    )
    assert ok == []
    loaded = st.load(ROOT / "standards.toml")
    assert loaded.node_major == "26"
    assert loaded.ruff_minimum
    assert loaded.modal_minimum
