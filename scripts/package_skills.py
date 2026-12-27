"""Deterministic Agent Skill packager and verifier for Google Cloud Agent Registry.

Discovers standalone Agent Skills under ``<skills-dir>/*/SKILL.md``, validates
YAML frontmatter and reference playbooks, builds reproducible ZIP archives with
fixed timestamps and sorted archive entries, writes a SHA-256 ``manifest.json``,
and optionally verifies archive integrity and digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

FIXED_ZIP_TIMESTAMP: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
SKILL_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
FRONTMATTER_PATTERN = re.compile(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", re.DOTALL)

ACRONYM_MAP: dict[str, str] = {
    "gcp": "GCP",
    "gke": "GKE",
    "gce": "GCE",
    "sre": "SRE",
    "mcp": "MCP",
    "iam": "IAM",
    "sql": "SQL",
}


class SkillPackagingError(ValueError):
    """Raised when a skill directory or packaged artifact fails validation."""


@dataclass(frozen=True)
class SkillPackageEntry:
    """Metadata recorded for a single packaged Agent Skill."""

    skill_id: str
    display_name: str
    description: str
    version: str
    architecture: str
    sha256: str
    zip_path: str
    zip_filename: str
    file_count: int
    files: list[str]


def _format_display_name(skill_id: str) -> str:
    """Convert a kebab-case skill ID into a human-readable display name."""
    parts = [ACRONYM_MAP.get(part.lower(), part.capitalize()) for part in skill_id.split("-")]
    return " ".join(parts)


def parse_skill_markdown(skill_md_path: Path) -> tuple[dict[str, Any], str]:
    """Parse YAML frontmatter and Markdown body from a SKILL.md file."""
    raw_text = skill_md_path.read_text(encoding="utf-8")
    match = FRONTMATTER_PATTERN.match(raw_text)
    if match is None:
        raise SkillPackagingError(
            f"{skill_md_path}: missing YAML frontmatter delimited by '---' lines."
        )

    frontmatter_raw, body = match.group(1), match.group(2).strip()
    loaded: Any = yaml.safe_load(frontmatter_raw)
    if not isinstance(loaded, dict):
        raise SkillPackagingError(f"{skill_md_path}: YAML frontmatter must be a mapping.")

    if not body:
        raise SkillPackagingError(f"{skill_md_path}: Markdown instruction body cannot be empty.")

    return loaded, body


def _ensure_contained_non_symlink(path: Path, root_resolved: Path) -> Path:
    """Reject symlinks and verify that the resolved path stays inside root_resolved."""
    if path.is_symlink():
        raise SkillPackagingError(
            f"Security error: refusing to package symlink {path!s} inside skill directory "
            f"{root_resolved!s}."
        )
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise SkillPackagingError(f"Unable to resolve skill path {path!s}: {exc}") from exc

    if not resolved.is_relative_to(root_resolved):
        raise SkillPackagingError(
            f"Security error: path {path!s} resolves outside skill directory {root_resolved!s}."
        )
    return resolved


def validate_skill_directory(skill_dir: Path) -> tuple[str, str, str, str, str, list[Path]]:
    """Validate skill structure, symlink containment, frontmatter fields, and references."""
    if skill_dir.is_symlink():
        raise SkillPackagingError(
            f"Security error: refusing to package symlinked skill directory {skill_dir!s}."
        )
    skill_dir_resolved = skill_dir.resolve(strict=True)

    skill_md_path = skill_dir / "SKILL.md"
    if skill_md_path.is_symlink():
        raise SkillPackagingError(
            f"Security error: refusing to package symlinked SKILL.md at {skill_md_path!s}."
        )
    if not skill_md_path.is_file():
        raise SkillPackagingError(f"{skill_dir}: missing required SKILL.md file.")
    _ensure_contained_non_symlink(skill_md_path, skill_dir_resolved)

    frontmatter, _ = parse_skill_markdown(skill_md_path)

    name = frontmatter.get("name")
    if not isinstance(name, str) or not SKILL_ID_PATTERN.match(name):
        raise SkillPackagingError(
            f"{skill_md_path}: 'name' must match {SKILL_ID_PATTERN.pattern!r}, got {name!r}."
        )
    if name != skill_dir.name:
        raise SkillPackagingError(
            f"{skill_md_path}: frontmatter name {name!r} must match directory name {skill_dir.name!r}."
        )

    description = frontmatter.get("description")
    if not isinstance(description, str) or len(description.strip()) < 10:
        raise SkillPackagingError(
            f"{skill_md_path}: 'description' must be a non-empty string (>= 10 chars)."
        )

    metadata = frontmatter.get("metadata")
    if not isinstance(metadata, dict):
        raise SkillPackagingError(
            f"{skill_md_path}: 'metadata' must be a mapping containing 'architecture' and 'version'."
        )

    architecture = metadata.get("architecture")
    if not isinstance(architecture, str) or not architecture.strip():
        raise SkillPackagingError(
            f"{skill_md_path}: 'metadata.architecture' must be a non-empty string."
        )

    version_val = metadata.get("version")
    version = str(version_val).strip() if version_val is not None else ""
    if not version:
        raise SkillPackagingError(f"{skill_md_path}: 'metadata.version' must be non-empty.")

    display_name_val = metadata.get("display_name")
    if isinstance(display_name_val, str) and display_name_val.strip():
        display_name = display_name_val.strip()
    else:
        display_name = _format_display_name(name)

    included_files: list[Path] = []
    for entry in sorted(
        skill_dir.rglob("*"),
        key=lambda p: p.relative_to(skill_dir).as_posix(),
    ):
        rel_parts = entry.relative_to(skill_dir).parts
        if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
            continue
        _ensure_contained_non_symlink(entry, skill_dir_resolved)
        if entry.is_file():
            included_files.append(entry)

    reference_files = [
        p
        for p in included_files
        if len(p.relative_to(skill_dir).parts) >= 2
        and p.relative_to(skill_dir).parts[0] == "references"
        and p.suffix.lower() == ".md"
    ]
    if not reference_files:
        raise SkillPackagingError(
            f"{skill_dir}: expected at least one non-empty reference Markdown file under references/."
        )

    for file_path in included_files:
        if file_path.suffix.lower() == ".md":
            content = file_path.read_text(encoding="utf-8").strip()
            if not content:
                raise SkillPackagingError(f"{file_path}: Markdown file cannot be empty.")

    return (
        name,
        display_name,
        description.strip(),
        version,
        architecture.strip(),
        included_files,
    )


def compute_sha256(file_path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_deterministic_zip(skill_dir: Path, files: list[Path], output_zip: Path) -> list[str]:
    """Create a reproducible ZIP archive with fixed timestamps and sorted paths."""
    skill_dir_resolved = skill_dir.resolve(strict=True)
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    archive_paths: list[str] = []

    with zipfile.ZipFile(output_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(files, key=lambda p: p.relative_to(skill_dir).as_posix()):
            _ensure_contained_non_symlink(file_path, skill_dir_resolved)
            rel_posix = file_path.relative_to(skill_dir).as_posix()
            data = file_path.read_bytes()
            info = zipfile.ZipInfo(filename=rel_posix, date_time=FIXED_ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o100644 << 16
            zf.writestr(info, data)
            archive_paths.append(rel_posix)

    return archive_paths


def package_skills(skills_dir: Path, output_dir: Path) -> dict[str, Any]:
    """Discover, validate, and package all Agent Skills into ZIPs and manifest.json."""
    if not skills_dir.is_dir():
        raise SkillPackagingError(f"Skills directory does not exist: {skills_dir}")

    skills_dir_resolved = skills_dir.resolve(strict=True)
    skill_dirs: list[Path] = []
    for candidate in sorted(skills_dir.iterdir(), key=lambda p: p.name):
        if candidate.name.startswith("."):
            continue
        if candidate.is_symlink():
            raise SkillPackagingError(
                f"Security error: refusing to package symlinked entry {candidate!s} under "
                f"{skills_dir_resolved!s}."
            )
        if candidate.is_dir():
            _ensure_contained_non_symlink(candidate, skills_dir_resolved)
            skill_dirs.append(candidate)

    if not skill_dirs:
        raise SkillPackagingError(f"No skill subdirectories found under: {skills_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)
    entries: list[SkillPackageEntry] = []

    for skill_dir in skill_dirs:
        skill_id, display_name, description, version, architecture, files = (
            validate_skill_directory(skill_dir)
        )
        zip_filename = f"{skill_id}.zip"
        output_zip = output_dir / zip_filename
        archive_files = write_deterministic_zip(skill_dir, files, output_zip)
        digest = compute_sha256(output_zip)

        entries.append(
            SkillPackageEntry(
                skill_id=skill_id,
                display_name=display_name,
                description=description,
                version=version,
                architecture=architecture,
                sha256=digest,
                zip_path=output_zip.as_posix(),
                zip_filename=zip_filename,
                file_count=len(archive_files),
                files=archive_files,
            )
        )

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "skills_dir": skills_dir.as_posix(),
        "skill_count": len(entries),
        "skills": [asdict(entry) for entry in entries],
    }

    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def verify_packaged_skills(output_dir: Path) -> int:
    """Verify manifest.json schema, ZIP archive integrity, and SHA-256 digests."""
    manifest_path = output_dir / "manifest.json"
    if not manifest_path.is_file():
        raise SkillPackagingError(f"Missing manifest.json at {manifest_path}")

    loaded: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict) or not isinstance(loaded.get("skills"), list):
        raise SkillPackagingError(f"{manifest_path}: invalid manifest format.")

    skills_list: list[Any] = loaded["skills"]
    if not skills_list:
        raise SkillPackagingError(f"{manifest_path}: manifest contains zero packaged skills.")

    required_keys = {
        "skill_id",
        "display_name",
        "description",
        "version",
        "architecture",
        "sha256",
        "zip_path",
    }

    for entry in skills_list:
        if not isinstance(entry, dict):
            raise SkillPackagingError(f"{manifest_path}: each skill entry must be an object.")
        missing = required_keys - set(entry.keys())
        if missing:
            raise SkillPackagingError(
                f"{manifest_path}: skill entry missing keys {sorted(missing)}."
            )

        zip_candidate = Path(str(entry["zip_path"]))
        if not zip_candidate.is_file():
            fallback = output_dir / str(entry.get("zip_filename", f"{entry['skill_id']}.zip"))
            if fallback.is_file():
                zip_candidate = fallback
            else:
                raise SkillPackagingError(f"Missing packaged ZIP archive: {zip_candidate}")

        actual_sha256 = compute_sha256(zip_candidate)
        expected_sha256 = str(entry["sha256"])
        if actual_sha256 != expected_sha256:
            raise SkillPackagingError(
                f"SHA-256 mismatch for {zip_candidate}: expected {expected_sha256}, got {actual_sha256}."
            )

        with zipfile.ZipFile(zip_candidate, mode="r") as zf:
            corrupt_member = zf.testzip()
            if corrupt_member is not None:
                raise SkillPackagingError(
                    f"Corrupt ZIP member {corrupt_member!r} inside {zip_candidate}."
                )
            names = zf.namelist()
            if "SKILL.md" not in names:
                raise SkillPackagingError(f"{zip_candidate}: missing top-level SKILL.md.")
            if names != sorted(names):
                raise SkillPackagingError(f"{zip_candidate}: archive entries are not deterministically sorted.")

    return len(skills_list)


def build_argument_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for skill packaging."""
    parser = argparse.ArgumentParser(
        description="Package Agent Skills into deterministic ZIP archives and SHA-256 manifest."
    )
    parser.add_argument(
        "--skills-dir",
        type=Path,
        default=Path("skills"),
        help="Directory containing standalone <skill-id>/SKILL.md subdirectories.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dist/skills"),
        help="Output directory for packaged ZIP archives and manifest.json.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify packaged ZIP archive integrity and SHA-256 digests after packaging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    try:
        manifest = package_skills(args.skills_dir, args.output_dir)
        skill_count = int(manifest["skill_count"])
        sys.stdout.write(
            f"Packaged {skill_count} skill(s) into {args.output_dir.as_posix()} "
            f"(manifest: {(args.output_dir / 'manifest.json').as_posix()}).\n"
        )
        if args.verify:
            verified = verify_packaged_skills(args.output_dir)
            sys.stdout.write(
                f"Verified {verified} skill archive(s): ZIP integrity and SHA-256 digests OK.\n"
            )
    except (SkillPackagingError, OSError, yaml.YAMLError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
