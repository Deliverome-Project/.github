"""Tests for scripts/ty_standards_update.py (offline)."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ty_standards_update as tsu  # noqa: E402


def _pypi_payload(releases: dict[str, list[dict]]) -> dict:
    return {"releases": releases}


def test_newest_quarantined_version_respects_7d_age_yanked_and_prereleases():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    data = _pypi_payload({
        "0.0.115": [{"upload_time_iso_8601": "2026-11-30T12:00:00Z", "yanked": False}],  # 1d old
        "0.0.110": [{"upload_time_iso_8601": "2026-11-25T12:00:00Z", "yanked": False}],  # 6d old
        "0.0.109a1": [{"upload_time_iso_8601": "2026-11-20T12:00:00Z", "yanked": False}],  # prerelease
        "0.0.109": [{"upload_time_iso_8601": "2026-11-23T12:00:00Z", "yanked": True}],  # yanked
        "0.0.108": [{"upload_time_iso_8601": "2026-11-22T12:00:00Z", "yanked": False}],  # 9d old
        "0.0.102": [{"upload_time_iso_8601": "2026-11-01T12:00:00Z", "yanked": False}],
    })
    got = tsu.newest_quarantined_version(data, min_age_days=7, now=now)
    assert got is not None
    assert got[0] == "0.0.108"


def test_rewrite_standards_ty_touches_only_ty_section():
    sample = (
        '[python]\nversion = "3.14"\n\n'
        '[ty]\n# comment\nversion = "0.0.102"\n\n'
        '[ruff]\nminimum = "0.17.2"\n'
    )
    out = tsu.rewrite_standards_ty(sample, "0.0.109")
    assert '[python]\nversion = "3.14"' in out
    assert '[ty]\n# comment\nversion = "0.0.109"' in out
    assert "0.0.102" not in out


def test_main_apply_and_noop(tmp_path, monkeypatch):
    std_file = tmp_path / "standards.toml"
    std_file.write_text(
        '[python]\nversion = "3.14"\n\n'
        '[uv]\nminimum = "0.13.4"\n\n'
        '[ty]\nversion = "0.0.102"\n',
        encoding="utf-8",
    )
    gh_out = tmp_path / "gh_output.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setattr(
        tsu,
        "fetch_pypi_releases",
        lambda: _pypi_payload({
            "0.0.109": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z", "yanked": False}],
        }),
    )
    assert tsu.main(["--standards", str(std_file), "--apply"]) == 0
    assert 'version = "0.0.109"' in std_file.read_text(encoding="utf-8")
    out_text = gh_out.read_text(encoding="utf-8")
    assert "updated=true" in out_text and "latest=0.0.109" in out_text

    # Second run is a clean no-op
    gh_out.write_text("", encoding="utf-8")
    assert tsu.main(["--standards", str(std_file), "--apply"]) == 0
    assert "updated=false" in gh_out.read_text(encoding="utf-8")


def test_rewrite_standards_ty_errors_without_section():
    with pytest.raises(ValueError):
        tsu.rewrite_standards_ty('[python]\nversion = "3.14"\n', "0.0.109")
