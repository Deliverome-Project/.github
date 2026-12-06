"""dependency_guard: lockfile parsing, version ordering and the downgrade/fresh rules (offline)."""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "dependency_guard", Path(__file__).resolve().parents[1] / "scripts" / "dependency_guard.py"
)
dg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dg)

UV = """version = 1
revision = 3
[[package]]
name = "pandas"
version = "{pandas}"
source = {{ registry = "https://pypi.org/simple" }}
[[package]]
name = "agentflow-cytometry"
version = "0.7.1"
source = {{ git = "https://github.com/Deliverome-Project/agentflow.git?rev=abc" }}
"""
CARGO = """version = 4
[[package]]
name = "rand"
version = "{rand}"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "rand"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "limpa-rs"
version = "0.1.0"
"""


def npm(lodash, nested="4.0.0"):
    return json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "site"},
        "node_modules/lodash": {"version": lodash,
                                "resolved": "https://registry.npmjs.org/lodash/-/x.tgz"},
        "node_modules/a/node_modules/lodash": {"version": nested,
                                               "resolved": "https://registry.npmjs.org/lodash/-/y.tgz"},
        "packages/local": {"version": "1.0.0"},
        "node_modules/local": {"link": True, "resolved": "packages/local"},
    }})


@pytest.mark.parametrize("eco, older, newer", [
    ("pypi", "2.3.3", "3.0.3"), ("pypi", "3.0.0rc1", "3.0.0"), ("pypi", "1.0", "1.0.post1"),
    ("npm", "4.17.9", "4.17.21"), ("npm", "1.0.0-beta.2", "1.0.0-beta.11"),
    ("npm", "1.0.0-rc.1", "1.0.0"), ("crates", "0.8.5", "0.9.0"),
    ("cran", "1.4-1", "1.4-2"), ("cran", "2.23-26", "2.23.27"), ("cran", "0.9.1", "1.0.0"),
])
def test_version_order(eco, older, newer):
    assert dg.version_key(eco, older) < dg.version_key(eco, newer)


def test_uv_registry_only_and_downgrade():
    base, head = dg.parse_uv(UV.format(pandas="3.0.3")), dg.parse_uv(UV.format(pandas="2.3.3"))
    assert set(head) == {"pandas"}  # the git-pinned package is not a registry version
    down, changed = dg.compare(base, head, "pypi")
    assert down == [("pandas", "3.0.3", "2.3.3")] and changed == [("pandas", "2.3.3")]


def test_cargo_compatibility_lines_compared_separately():
    base = dg.parse_cargo(CARGO.format(rand="0.8.5"))
    head = dg.parse_cargo(CARGO.format(rand="0.8.4"))
    assert set(head) == {"rand@0.8", "rand@0.7"}  # local crate skipped, 0.7 and 0.8 apart
    assert dg.compare(base, head, "crates")[0] == [("rand", "0.8.5", "0.8.4")]


def test_npm_paths_links_and_nested_copies():
    base, head = dg.parse_npm(npm("4.17.21")), dg.parse_npm(npm("4.17.21", nested="3.10.1"))
    assert set(head) == {"node_modules/lodash", "node_modules/a/node_modules/lodash"}
    assert dg.compare(base, head, "npm")[0] == [("lodash", "4.0.0", "3.10.1")]


def test_allow_lines(monkeypatch):
    monkeypatch.setenv("PR_BODY", "Bumps x.\nallow-downgrade: pandas, matplotlib\nallow-fresh: rand")
    assert dg._allowed("downgrade") == {"pandas", "matplotlib"}
    assert dg._allowed("fresh") == {"rand"}


def test_main_end_to_end(tmp_path, monkeypatch):
    import subprocess

    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "uv.lock").write_text(UV.format(pandas="3.0.3"))
    git("add", ".")
    git("commit", "-qm", "base")
    (tmp_path / "uv.lock").write_text(UV.format(pandas="2.3.3"))
    git("add", ".")
    git("commit", "-qm", "head")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BASE_SHA", "HEAD~1")
    monkeypatch.setenv("CHECK_STANDARDS", "false")  # drift has its own tests
    monkeypatch.setattr(dg, "release_time", lambda *a: datetime.now(tz=UTC) - timedelta(days=400))
    assert dg.main() == 1  # silent downgrade fails
    monkeypatch.setenv("PR_BODY", "allow-downgrade: pandas")
    assert dg.main() == 0
    monkeypatch.setattr(dg, "release_time", lambda *a: datetime.now(tz=UTC) - timedelta(days=2))
    assert dg.main() == 1  # still under 7 days old
    monkeypatch.setenv("PR_BODY", "allow-downgrade: pandas\nallow-fresh: pandas")
    assert dg.main() == 0


CERTIFI = """version = 1
revision = 3
[[package]]
name = "certifi"
version = "{certifi}"
source = {{ registry = "https://pypi.org/simple" }}
"""


# fixed floors, so raising one in standards.toml does not break these tests
FLOORS = {("pypi", "certifi"): ("2026.10.19", "eMudhra"),
          ("crates", "webpki-roots"): ("1.0.10", "eMudhra")}


def test_floors_load_from_standards_file():
    assert dg.SECURITY_FLOORS == dg.load_floors(dg.STANDARDS_FILE)
    assert all(eco in dg.PARSERS for eco, _ in dg.SECURITY_FLOORS)


def test_below_floor_flags_vulnerable_pins_only(monkeypatch):
    monkeypatch.setattr(dg, "SECURITY_FLOORS", FLOORS)
    assert dg.below_floor(dg.parse_uv(CERTIFI.format(certifi="2026.5.20")), "pypi") == [
        ("certifi", "2026.5.20", "2026.10.19", "eMudhra")
    ]
    for ok in ("2026.10.19", "2026.11.1"):
        assert dg.below_floor(dg.parse_uv(CERTIFI.format(certifi=ok)), "pypi") == []
    head = dg.parse_cargo(CARGO.format(rand="0.8.5").replace('"rand"', '"webpki-roots"', 1)
                          .replace('"0.8.5"', '"1.0.9"'))
    assert [r[:3] for r in dg.below_floor(head, "crates")] == [("webpki-roots", "1.0.9", "1.0.10")]


def test_floor_fails_an_unrelated_pr_until_fixed(tmp_path, monkeypatch):
    import subprocess

    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "uv.lock").write_text(CERTIFI.format(certifi="2026.5.20"))
    (tmp_path / "README.md").write_text("a")
    git("add", ".")
    git("commit", "-qm", "base")
    (tmp_path / "README.md").write_text("b")  # the PR does not touch the lockfile
    git("commit", "-qam", "head")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BASE_SHA", "HEAD~1")
    monkeypatch.delenv("PR_BODY", raising=False)
    monkeypatch.setattr(dg, "release_time", lambda *a: datetime.now(tz=UTC) - timedelta(days=2))
    monkeypatch.setattr(dg, "SECURITY_FLOORS", FLOORS)
    monkeypatch.setenv("CHECK_STANDARDS", "false")  # drift has its own tests
    assert dg.main() == 1  # a vulnerable pin fails every PR, changed or not
    # the fix: bump to the floor, which is days old but exempt from the age rule
    (tmp_path / "uv.lock").write_text(CERTIFI.format(certifi="2026.10.19"))
    git("commit", "-qam", "fix")
    assert dg.main() == 0
    # a fresh version above the floor still needs allow-fresh
    (tmp_path / "uv.lock").write_text(CERTIFI.format(certifi="2026.10.21"))
    git("commit", "-qam", "newer")
    assert dg.main() == 1


def renv(limpa, bioc="3.23.1"):
    return json.dumps({"R": {"Version": "4.6.0"}, "Packages": {
        "limpa": {"Package": "limpa", "Version": limpa, "Source": "Bioconductor"},
        "BiocVersion": {"Package": "BiocVersion", "Version": bioc, "Source": "Bioconductor"},
        "KernSmooth": {"Package": "KernSmooth", "Version": "2.23-26", "Source": "Repository"},
    }})


def test_renv_dash_is_not_a_prerelease():
    # semver would read 1.4-2 as a pre-release of 1.4.0; R means patch level 2 of 1.4
    assert dg.version_key("cran", "1.4-2") > dg.version_key("cran", "1.4.0")
    assert dg.parse_renv(renv("1.4.2"))["KernSmooth"] == ("KernSmooth", "2.23-26")


def test_renv_downgrade_fails_without_an_age_lookup(tmp_path, monkeypatch):
    import subprocess

    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "renv.lock").write_text(renv("1.4.2"))
    git("add", ".")
    git("commit", "-qm", "base")
    (tmp_path / "renv.lock").write_text(renv("1.4.1", bioc="3.23.2"))
    git("add", ".")
    git("commit", "-qm", "head")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BASE_SHA", "HEAD~1")
    monkeypatch.setenv("CHECK_STANDARDS", "false")

    def no_lookup(*a):
        raise AssertionError("renv versions must not be looked up for age")

    monkeypatch.setattr(dg, "release_time", no_lookup)
    assert dg.main() == 1  # limpa 1.4.2 -> 1.4.1 is a silent downgrade
    monkeypatch.setenv("PR_BODY", "allow-downgrade: limpa")
    assert dg.main() == 0  # the BiocVersion upgrade alone passes


def test_modal_hygiene_blocks_unignored_repo_root_and_secret_files(tmp_path):
    (tmp_path / "bad_root.py").write_text(
        'image = modal.Image.debian_slim().add_local_dir(".", "/repo", copy=True, ignore=[".venv"])\n'
    )
    (tmp_path / "bad_file.py").write_text(
        'image = modal.Image.debian_slim().add_local_file(".env", "/repo/.env", copy=True)\n'
    )
    (tmp_path / "good_root.py").write_text(
        'image = modal.Image.debian_slim().add_local_dir(".", "/repo", copy=True, '
        'ignore=[".env", ".env.*", "**/wrangler.toml", ".venv"])\n'
    )
    (tmp_path / "good_subdir.py").write_text(
        'image = modal.Image.debian_slim().add_local_dir(REPO / "src" / "pkg", "/root/pkg")\n'
    )
    (tmp_path / "good_example.py").write_text(
        'image = modal.Image.debian_slim().add_local_file(".env.example", "/repo/.env.example")\n'
    )

    tracked = ["bad_root.py", "bad_file.py", "good_root.py", "good_subdir.py", "good_example.py"]
    violations = dg.modal_hygiene_violations(tmp_path, tracked=tracked)
    assert len(violations) == 2
    assert any("bad_root.py" in v and ".env" in v for v in violations)
    assert any("bad_file.py" in v and ".env" in v for v in violations)
    assert dg.modal_hygiene_violations(
        tmp_path, tracked=["good_root.py", "good_subdir.py", "good_example.py"]
    ) == []


def test_pickle_models_blocked_when_added_or_modified_not_legacy(tmp_path, monkeypatch):
    import subprocess

    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "legacy.joblib").write_bytes(b"old-model")
    git("add", ".")
    git("commit", "-qm", "base")

    # Unrelated PR touching a safe JSON manifest passes despite legacy.joblib on main.
    (tmp_path / "model_manifest.json").write_text('{"sha256": "abc"}\n')
    git("add", ".")
    git("commit", "-qm", "safe manifest")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BASE_SHA", "HEAD~1")
    monkeypatch.setenv("CHECK_STANDARDS", "false")
    assert dg.main() == 0

    # Adding a new .joblib or .pkl file fails.
    (tmp_path / "new_model.joblib").write_bytes(b"pickle-bytes")
    git("add", ".")
    git("commit", "-qm", "add joblib")
    assert dg.main() == 1

    # Modifying even a legacy .joblib file fails.
    git("reset", "--hard", "HEAD~1")
    (tmp_path / "legacy.joblib").write_bytes(b"retrained")
    git("add", ".")
    git("commit", "-qm", "modify legacy joblib")
    assert dg.main() == 1


def test_modal_image_python_violations_enforces_standard_and_honors_exceptions(tmp_path):
    (tmp_path / "bad_slim.py").write_text(
        'import modal\nimage = modal.Image.debian_slim(python_version="3.12")\n'
    )
    (tmp_path / "bad_pos.py").write_text(
        'import modal\nimage = modal.Image.debian_slim("3.11.9")\n'
    )
    (tmp_path / "bad_registry.py").write_text(
        'import modal\nimage = modal.Image.from_registry("rocker/r-ver:4.6.1", add_python="3.12")\n'
    )
    (tmp_path / "good_314.py").write_text(
        'import modal\nimage = modal.Image.debian_slim(python_version="3.14")\n'
    )
    (tmp_path / "good_default.py").write_text(
        'import modal\nimage = modal.Image.debian_slim()\n'
    )
    (tmp_path / "good_registry.py").write_text(
        'import modal\nimage = modal.Image.from_registry("rocker/r-ver:4.6.1", add_python="3.14")\n'
    )
    # Exempted path under deliverome-internal envs/alphadia (3.12 exception in standards.toml)
    exempt_dir = tmp_path / "envs" / "alphadia"
    exempt_dir.mkdir(parents=True)
    (exempt_dir / "modal_app.py").write_text(
        'import modal\nimage = modal.Image.debian_slim(python_version="3.12")\n'
    )

    changed = [
        "bad_slim.py",
        "bad_pos.py",
        "bad_registry.py",
        "good_314.py",
        "good_default.py",
        "good_registry.py",
        "envs/alphadia/modal_app.py",
    ]
    violations = dg.modal_image_python_violations(
        "HEAD~1", root=tmp_path, changed=changed, repo="deliverome-internal"
    )
    assert len(violations) == 3
    assert any("bad_slim.py" in v and "3.12" in v and "3.14" in v for v in violations)
    assert any("bad_pos.py" in v and "3.11" in v and "3.14" in v for v in violations)
    assert any("bad_registry.py" in v and "add_python" in v for v in violations)
    assert not any("envs/alphadia/modal_app.py" in v for v in violations)

    assert dg.modal_image_python_violations(
        "HEAD~1",
        root=tmp_path,
        changed=["good_314.py", "good_default.py", "good_registry.py", "envs/alphadia/modal_app.py"],
        repo="deliverome-internal",
    ) == []
