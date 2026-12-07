"""Verify a generated dependency-policy bundle without importing its policy code."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

BUNDLE_DIRECTORY = ".github/dependabot-policy"
MANIFEST_PATH = f"{BUNDLE_DIRECTORY}/manifest.json"
WORKFLOW_PATHS = frozenset(
    f".github/workflows/{name}.yml"
    for name in (
        "dependabot-eligibility",
        "dependabot-auto-merge",
        "dependabot-policy-handler",
        "dependabot-policy-integrity",
    )
)


def managed_path(name: str) -> bool:
    """Return whether a normalized relative path belongs to the generated bundle."""
    path = Path(name)
    return (
        not path.is_absolute()
        and "\\" not in name
        and path.as_posix() == name
        and ".." not in path.parts
        and (name in WORKFLOW_PATHS or path.parent.as_posix() == BUNDLE_DIRECTORY)
        and name != MANIFEST_PATH
    )


def safe_path(root: Path, name: str) -> Path:
    """Resolve a bundle path without allowing symlinks in any path component."""
    relative = Path(name)
    path = root / relative
    if (
        path.is_symlink()
        or any((root / parent).is_symlink() for parent in relative.parents)
        or not path.resolve().is_relative_to(root.resolve())
    ):
        raise ValueError(f"Unsafe policy bundle path: {name}")
    return path


def bundle_files(root: Path) -> dict[str, str]:
    """Read and validate the manifest, raising ValueError for an invalid contract."""
    path = safe_path(root, MANIFEST_PATH)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        raise ValueError("Unsupported policy bundle manifest")
    revision = manifest.get("source_commit")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid policy source revision")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("Missing policy bundle files")
    result: dict[str, str] = {}
    for name, digest in files.items():
        if (
            not isinstance(name, str)
            or not managed_path(name)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError("Invalid policy bundle file entry")
        result[name] = digest
    required = WORKFLOW_PATHS | {
        f"{BUNDLE_DIRECTORY}/{name}"
        for name in (
            "action.yml",
            "dependabot_policy.py",
            "verify_bundle.py",
            "README.md",
        )
    }
    if not required.issubset(result):
        raise ValueError("Policy bundle is missing a required file")
    return result


def verify_bundle(root: Path) -> dict[str, str]:
    """Verify all managed files and reject edits, symlinks, and unlisted files.

    Args:
        root: Repository containing the generated bundle.

    Returns:
        Validated relative paths and their expected SHA-256 digests.

    Raises:
        OSError: A bundle file cannot be read.
        ValueError: The manifest or generated files have been changed.
    """
    files = bundle_files(root)
    for name, expected in files.items():
        path = safe_path(root, name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Generated policy file was edited: {name}")
    directory = root / BUNDLE_DIRECTORY
    for path in directory.iterdir():
        if path.name == "__pycache__" and path.is_dir() and not path.is_symlink():
            continue
        name = path.relative_to(root).as_posix()
        if name != MANIFEST_PATH and name not in files:
            raise ValueError(f"Unlisted policy bundle file: {name}")
    return files


def verify_candidate(candidate: Path, trusted: Path, approved: bool) -> bool:
    """Check candidate data using trusted code and reviewed expected policy inputs.

    Args:
        candidate: Separate checkout of the proposed head; never executed.
        trusted: Default-branch checkout supplying this verifier and manifest.
        approved: Whether GitHub confirms approval of this exact current PR head.

    Returns:
        True for a complete authorized snapshot, or False while a changed
        manifest awaits review. Unchanged snapshots need no additional approval.

    Raises:
        OSError: A file cannot be read.
        ValueError: A snapshot is incomplete, redirected, or inconsistent.
    """
    verify_bundle(trusted)
    verify_bundle(candidate)
    changed = (candidate / MANIFEST_PATH).read_bytes() != (
        trusted / MANIFEST_PATH
    ).read_bytes()
    return not changed or approved


def main() -> int:
    """Verify the bundle containing this script and report an actionable failure."""
    try:
        verify_bundle(Path(__file__).resolve().parents[2])
    except (OSError, ValueError) as exc:
        print(f"Policy bundle verification failed: {exc}", file=sys.stderr)
        return 1
    print("Generated policy bundle integrity verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
