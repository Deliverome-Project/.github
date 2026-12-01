"""Check PyPI for a newer quarantined `ty` release and update `[ty] version` in standards.toml.

Replaces per-repo Dependabot updates for `ty` (which is exact-pinned across repos in
`standards.toml`): individual repositories ignore `ty` in `.github/dependabot.yml`, and this
script runs centrally in `Deliverome-Project/.github` on a schedule to open one PR whenever a
newer `ty` release has cleared the 7-day supply-chain quarantine.

Standard library only (Python >= 3.11).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dependency_guard as dg  # noqa: E402
import standards as st  # noqa: E402

PYPI_TY_URL = "https://pypi.org/pypi/ty/json"
STABLE_VERSION = re.compile(r"^\d+(?:\.\d+)+$")
TY_VERSION_LINE = re.compile(r'(?m)^(version\s*=\s*")([^"]+)(")')


def fetch_pypi_releases(url: str = PYPI_TY_URL, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "deliverome-standards-updater/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def newest_quarantined_version(
    pypi_data: dict,
    *,
    min_age_days: int = 7,
    now: datetime | None = None,
) -> tuple[str, datetime] | None:
    """Return `(version, release_dt)` for the newest stable, non-yanked release >= min_age_days old."""
    now = now or datetime.now(tz=UTC)
    cutoff = now - timedelta(days=min_age_days)
    candidates: list[tuple[tuple, str, datetime]] = []
    for version, files in (pypi_data.get("releases") or {}).items():
        if not files or not STABLE_VERSION.match(version):
            continue
        active = [f for f in files if not f.get("yanked")]
        if not active:
            continue
        times = []
        for f in active:
            ts = f.get("upload_time_iso_8601")
            if ts:
                times.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
        if not times:
            continue
        released = min(times)
        if released <= cutoff:
            candidates.append((dg.version_key("pypi", version), version, released))
    if not candidates:
        return None
    _, best_ver, best_dt = max(candidates, key=lambda item: item[0])
    return best_ver, best_dt


def rewrite_standards_ty(text: str, new_version: str) -> str:
    """Update `version = "..."` inside `[ty]` without touching any other table."""
    span = st._section(text, "ty")
    if not span:
        raise ValueError("No [ty] section found in standards.toml")
    a, b = span
    body = text[a:b]
    new_body, count = TY_VERSION_LINE.subn(rf"\g<1>{new_version}\g<3>", body, count=1)
    if count != 1:
        raise ValueError("No version = \"...\" line found in [ty] section")
    return text[:a] + new_body + text[b:]


def _write_github_output(values: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as fh:
        for k, v in values.items():
            fh.write(f"{k}={v}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--standards", default=str(st.DEFAULT_STANDARDS), help="Path to standards.toml")
    ap.add_argument("--min-age-days", type=int, default=7, help="Minimum release age in days")
    ap.add_argument("--apply", action="store_true", help="Write the updated version to standards.toml")
    args = ap.parse_args(argv)

    std_path = Path(args.standards)
    std = st.load(std_path)
    if not std.ty:
        print("No [ty] version set in standards.toml; nothing to check.")
        _write_github_output({"updated": "false"})
        return 0

    best = newest_quarantined_version(fetch_pypi_releases(), min_age_days=args.min_age_days)
    if not best:
        print(f"No stable ty release >= {args.min_age_days} days old found on PyPI.")
        _write_github_output({"updated": "false", "current": std.ty})
        return 0

    latest, released = best
    if dg.version_key("pypi", latest) <= dg.version_key("pypi", std.ty):
        print(f"standards.toml [ty] {std.ty} is already up to date (newest >= {args.min_age_days}d: {latest}).")
        _write_github_output({"updated": "false", "current": std.ty, "latest": latest})
        return 0

    released_date = released.strftime("%Y-%m-%d")
    print(f"Newer quarantined ty release available: {std.ty} -> {latest} (released {released_date})")
    if args.apply:
        original = std_path.read_text(encoding="utf-8")
        std_path.write_text(rewrite_standards_ty(original, latest), encoding="utf-8")
    _write_github_output({
        "updated": "true",
        "current": std.ty,
        "latest": latest,
        "released": released_date,
    })
    return 0


if __name__ == "__main__":
    sys.exit(main())
