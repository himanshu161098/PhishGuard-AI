"""
PhishGuard AI — Safe Source & Release Archive Packager
=====================================================

Creates a clean shareable project ZIP archive while strictly excluding
secrets, environment files, private keys, keystores, local databases,
logs, and build artifacts containing sensitive state, while preserving
``.env.example`` and public documentation.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import zipfile

ALLOWED_HIDDEN_NAMES = {".env.example", ".gitignore", ".gitkeep"}

EXCLUDED_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    ".gradle",
    "venv",
    ".venv",
    "build",
    "dist",
    "DerivedData",
    "Pods",
}

EXCLUDED_EXACT_NAMES = {
    ".env",
    "phishguard.db",
    "phishguard.log",
    "keystore.properties",
    "local.properties",
    "config.json",
}

EXCLUDED_EXTENSIONS = {
    ".pem",
    ".crt",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".log",
    ".bak",
    ".cred",
    ".zip",
    ".apk",
    ".exe",
}


def is_excluded_path(rel_path: Path) -> bool:
    """Return True if *rel_path* (relative to project root) must not be archived."""
    parts = rel_path.parts
    if any(part in EXCLUDED_DIRS for part in parts):
        return True

    name = rel_path.name
    lower_name = name.lower()

    if name in ALLOWED_HIDDEN_NAMES:
        return False

    if lower_name in EXCLUDED_EXACT_NAMES:
        return True

    if lower_name == ".env" or lower_name.startswith(".env.") or ".env." in lower_name:
        return True

    if "credentials" in lower_name and lower_name.endswith(".json"):
        return True

    if rel_path.suffix.lower() in EXCLUDED_EXTENSIONS:
        return True

    return False


def create_safe_archive(project_root: Path, output_zip: Path) -> list[str]:
    """Package *project_root* into *output_zip* excluding all sensitive files."""
    archived: list[str] = []
    output_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(project_root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(project_root)
            if path.resolve() == output_zip.resolve():
                continue
            if is_excluded_path(rel):
                continue
            zf.write(path, arcname=rel.as_posix())
            archived.append(rel.as_posix())

    return archived


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a secrets-free PhishGuard AI ZIP archive.")
    parser.add_argument(
        "--output",
        default="deployment/packaging/phishguard-ai-clean.zip",
        help="Destination ZIP path relative to project root.",
    )
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent.parent
    out = Path(args.output)
    if not out.is_absolute():
        out = project_root / out

    files = create_safe_archive(project_root, out)
    print(f"Created safe archive: {out} ({len(files)} files included)")


if __name__ == "__main__":
    main()
