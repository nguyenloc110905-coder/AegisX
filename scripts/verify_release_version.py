#!/usr/bin/env python3
"""Fail a release when a vX.Y.Z tag and package metadata disagree."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path


SEMVER_TAG = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
VERSION_FILES = (
    ("apps/api/pyproject.toml", "project"),
    ("apps/agent/pyproject.toml", "project"),
    ("tools/launcher/pyproject.toml", "project"),
    ("components/ebpf-helper/Cargo.toml", "package"),
)


def version_from_tag(tag: str) -> str:
    match = SEMVER_TAG.fullmatch(tag)
    if match is None:
        raise ValueError(f"tag must match vX.Y.Z with canonical integers; got {tag!r}")
    return ".".join(match.groups())


def read_versions(root: Path) -> dict[str, str]:
    versions: dict[str, str] = {}
    for relative, table in VERSION_FILES:
        path = root / relative
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            value = data[table]["version"]
        except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as error:
            raise ValueError(f"cannot read version from {relative}: {error}") from error
        if not isinstance(value, str) or not value:
            raise ValueError(f"invalid version in {relative}: {value!r}")
        versions[relative] = value
    return versions


def verify(root: Path, tag: str) -> str:
    expected = version_from_tag(tag)
    mismatches = [
        f"{path}={actual}"
        for path, actual in read_versions(root).items()
        if actual != expected
    ]
    if mismatches:
        joined = ", ".join(mismatches)
        raise ValueError(f"release tag {tag} expects {expected}; version mismatch: {joined}")
    return expected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="Git tag in canonical vX.Y.Z form")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        version = verify(args.root.resolve(), args.tag)
    except ValueError as error:
        print(f"release version check failed: {error}", file=sys.stderr)
        return 1
    print(f"release version verified: {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
