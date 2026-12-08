"""Terraform pins against standards.toml ``[terraform]``: the drift rules standards.py runs.

Every Terraform module requires exactly the standard Terraform version and pins each
provider to one exact version that its ``.terraform.lock.hcl`` also records. When
``[terraform.providers]`` lists versions, a provider version outside that list (or a
provider not listed) is drift: that is how a freeze such as HCSEC-2026-64 is expressed
once, here, for every repository. CI installs the same Terraform from a SHA-pinned
``hashicorp/setup-terraform``, and Dependabot ignores that action, since its version is
set here.

Findings are plain tuples ``(path, line, what, found, expected)``; standards.py wraps them.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

SETUP_ACTION = "hashicorp/setup-terraform"
LOCK_NAME = ".terraform.lock.hcl"
VERSION_FILE = ".terraform-version"
DEPENDABOT_FILES = {".github/dependabot.yml", ".github/dependabot.yaml"}

REQUIRED_VERSION = re.compile(r'required_version\s*=\s*"([^"]*)"')
PROVIDER_BLOCK = re.compile(r'(?m)^\s*([\w-]+)\s*=\s*\{([^{}]*)\}')
SOURCE = re.compile(r'source\s*=\s*"([^"]+)"')
VERSION = re.compile(r'version\s*=\s*"([^"]+)"')
LOCKED = re.compile(r'provider\s+"([^"]+)"\s*\{\s*version\s*=\s*"([^"]+)"')
EXACT = re.compile(r"^=?\s*(\d+\.\d+\.\d+)$")
USES_SETUP = re.compile(r"uses:\s*" + re.escape(SETUP_ACTION) + r"@([^\s#]+)")
TF_VERSION_INPUT = re.compile(r'terraform_version:\s*["\']?([^"\'\s#]+)')
SHA = re.compile(r"^[0-9a-f]{40}$")


def relevant(path: str) -> bool:
    name = PurePosixPath(path).name
    return name.endswith(".tf") or name in {LOCK_NAME, VERSION_FILE}


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _source(raw: str) -> str:
    """'registry.terraform.io/hashicorp/aws' and 'hashicorp/aws' are the same provider."""
    parts = raw.strip().lower().split("/")
    return "/".join(parts[-2:])


def _required_providers(text: str) -> list[tuple[int, str, str]]:
    """(offset, source, version constraint) for each entry of required_providers."""
    start = text.find("required_providers")
    if start < 0:
        return []
    brace = text.find("{", start)
    depth, end = 0, brace
    for end in range(brace, len(text)):
        depth += {"{": 1, "}": -1}.get(text[end], 0)
        if depth == 0:
            break
    body = text[brace + 1 : end]
    out = []
    for m in PROVIDER_BLOCK.finditer(body):
        source, version = SOURCE.search(m.group(2)), VERSION.search(m.group(2))
        if source:
            out.append((brace + 1 + m.start(), _source(source.group(1)),
                        version.group(1) if version else ""))
    return out


def locked_versions(lock_text: str) -> dict[str, str]:
    return {_source(s): v for s, v in LOCKED.findall(lock_text)}


def drift_module(path: str, text: str, lock_text: str | None, version: str,
                 providers: dict[str, tuple[str, ...]], reason: str) -> list[tuple]:
    out = []
    why = f" ({reason})" if reason else ""
    for m in REQUIRED_VERSION.finditer(text):
        exact = EXACT.match(m.group(1).strip())
        if not exact or exact.group(1) != version:
            out.append((path, _line(text, m.start()), "Terraform required_version",
                        m.group(1), f'"{version}"{why}'))
    locked = locked_versions(lock_text) if lock_text is not None else None
    for pos, source, constraint in _required_providers(text):
        line = _line(text, pos)
        exact = EXACT.match(constraint.strip())
        if not exact:
            out.append((path, line, f"provider {source} version", constraint or "(unpinned)",
                        "an exact version, e.g. \"6.71.0\""))
            continue
        pinned = exact.group(1)
        if providers:
            allowed = providers.get(source)
            if allowed is None:
                out.append((path, line, f"provider {source}", "not in standards.toml",
                            f"one of {sorted(providers)}{why}"))
            elif pinned not in allowed:
                out.append((path, line, f"provider {source} version", pinned,
                            f"one of {', '.join(allowed)}{why}"))
        if locked is None:
            out.append((path, line, f"provider {source} lock", f"no {LOCK_NAME}",
                        f"{LOCK_NAME} committed beside it"))
        elif locked.get(source) != pinned:
            out.append((path, line, f"provider {source} lock",
                        locked.get(source, "missing"), pinned))
    return out


def drift_workflow(path: str, text: str, version: str) -> list[tuple]:
    out = []
    for m in USES_SETUP.finditer(text):
        if not SHA.match(m.group(1)):
            out.append((path, _line(text, m.start()), f"{SETUP_ACTION} ref", m.group(1),
                        "a full commit SHA"))
    if USES_SETUP.search(text):
        for m in TF_VERSION_INPUT.finditer(text):
            value = m.group(1)
            if not value.startswith("${{") and value != version:
                out.append((path, _line(text, m.start()), "setup-terraform terraform_version",
                            value, version))
    return out


def _actions_blocks(text: str) -> list[str]:
    """The text of each github-actions update entry in a dependabot.yml."""
    entries = re.split(r"(?m)^(?=\s*-\s*package-ecosystem:)", text)
    return [e for e in entries if re.match(r"\s*-\s*package-ecosystem:\s*[\"']?github-actions", e)]


def drift_dependabot(path: str, text: str) -> list[tuple]:
    out = []
    pattern = re.compile(r"dependency-name:\s*[\"']?" + re.escape(SETUP_ACTION) + r"[\"']?\s*(#|$)",
                         re.M)
    for block in _actions_blocks(text):
        if not pattern.search(block):
            out.append((path, _line(text, text.find(block)), "dependabot github-actions ignore",
                        f"missing {SETUP_ACTION}",
                        f"ignore {SETUP_ACTION} (Terraform is pinned in standards.toml)"))
    return out


def drift(files: dict[str, str], version: str, providers: dict[str, tuple[str, ...]],
          reason: str) -> list[tuple]:
    """Every Terraform pin in ``files`` that disagrees with the standard."""
    if not version:
        return []
    out: list[tuple] = []
    uses_setup = False
    for path, text in sorted(files.items()):
        p = PurePosixPath(path)
        if p.name.endswith(".tf") and ("required_version" in text or "required_providers" in text):
            lock = str(p.parent / LOCK_NAME) if str(p.parent) != "." else LOCK_NAME
            out += drift_module(path, text, files.get(lock), version, providers, reason)
        elif p.name == VERSION_FILE and text.strip() != version:
            out.append((path, 1, "Terraform version file", text.strip() or "(empty)", version))
        elif path.startswith(".github/workflows/") and p.suffix in {".yml", ".yaml"}:
            uses_setup |= bool(USES_SETUP.search(text))
            out += drift_workflow(path, text, version)
    if uses_setup:
        for path in sorted(DEPENDABOT_FILES & files.keys()):
            out += drift_dependabot(path, files[path])
    return out
