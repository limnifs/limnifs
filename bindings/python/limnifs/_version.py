"""Package version resolution for the LimniFS Python bindings.

The workspace version in the repository-root ``Cargo.toml`` is the single
source of truth: it is what ``limnifs_version()`` in ``liblimnifs``
reports and what the release tag is cut from. Resolution order:

1. the repository checkout (``bindings/python/limnifs/_version.py`` →
   ``Cargo.toml`` ``[workspace.package].version``);
2. an unpacked sdist's ``PKG-INFO`` (same directory as ``pyproject.toml``);
3. the installed distribution metadata (``importlib.metadata``).

Keeping the version derived means the Python wheel, the bundled native
library and the release tag stay in lockstep across workspace version
bumps without a second hand-maintained copy.
"""

from __future__ import annotations

import re
from pathlib import Path

_FALLBACK = "0.0.0"


def _cargo_workspace_version(text: str) -> str | None:
    header = re.search(r"(?m)^\[workspace\.package\]\s*$", text)
    if not header:
        return None
    section = text[header.end():]
    next_section = re.search(r"(?m)^\[", section)
    if next_section:
        section = section[: next_section.start()]
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', section)
    return match.group(1) if match else None


def _from_cargo_toml(here: Path) -> str | None:
    # bindings/python/limnifs/_version.py -> repo root is four levels up.
    if len(here.parents) < 4:
        return None
    try:
        text = (here.parents[3] / "Cargo.toml").read_text(encoding="utf-8")
    except OSError:
        return None
    return _cargo_workspace_version(text)


def _from_sdist_pkg_info(here: Path) -> str | None:
    # bindings/python/limnifs/_version.py -> bindings/python is two levels up.
    if len(here.parents) < 2:
        return None
    try:
        text = (here.parents[1] / "PKG-INFO").read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r"(?m)^Version:\s*(\S+)\s*$", text)
    return match.group(1) if match else None


def _from_metadata() -> str | None:
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - Python < 3.8
        return None
    try:
        return version("limnifs")
    except PackageNotFoundError:
        return None


def _resolve() -> str:
    here = Path(__file__).resolve()
    return (
        _from_cargo_toml(here)
        or _from_sdist_pkg_info(here)
        or _from_metadata()
        or _FALLBACK
    )


__version__ = _resolve()
