"""
Discovery of concrete installed distribution instances.

Unlike ``pip list``-style discovery, this module does not key distributions by
name: two ``foo-1.0.dist-info`` directories in different locations are two
different identities, even when their name and version are identical.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path

from packaging.version import InvalidVersion, Version

from pip_audit._service.interface import (
    ResolvedDependency,
    SkippedDependency,
    SourceCategory,
    is_public_artifact_url,
)
from pip_audit._state import AuditState

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DirectUrl:
    """A parsed ``direct_url.json`` record."""

    url: str
    vcs: str | None = None
    commit_id: str | None = None
    requested_revision: str | None = None
    editable: bool | None = None
    archive_hash: str | None = None
    subdirectory: str | None = None


def _normalize_hash(value: object) -> str | None:
    """Normalize a PEP 610 / PEP 751 hash into ``algorithm:hexdigest`` form."""

    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None
        if "=" in value and ":" not in value:
            algorithm, _, digest = value.partition("=")
            return f"{algorithm.lower()}:{digest}"
        return value
    if isinstance(value, dict):
        for algorithm in ("sha512", "sha384", "sha256", "sha1", "md5"):
            digest = value.get(algorithm)
            if isinstance(digest, str) and digest:
                return f"{algorithm}:{digest}"
    return None


def _parse_direct_url(path: Path) -> DirectUrl | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.debug(f"could not read direct_url metadata at {path}: {exc}")
        return None

    if not isinstance(data, dict):
        return None
    url = data.get("url")
    if not isinstance(url, str) or not url:
        return None

    vcs_info = data.get("vcs_info") if isinstance(data.get("vcs_info"), dict) else {}
    dir_info = data.get("dir_info") if isinstance(data.get("dir_info"), dict) else {}
    archive_info = data.get("archive_info") if isinstance(data.get("archive_info"), dict) else {}

    archive_hash = archive_info.get("hash")
    if archive_hash is None:
        archive_hash = archive_info.get("hashes")

    commit_id = vcs_info.get("commit_id")
    if not isinstance(commit_id, str) or not commit_id:
        commit_id = None

    requested_revision = vcs_info.get("requested_revision")
    if not isinstance(requested_revision, str):
        requested_revision = None

    vcs = vcs_info.get("vcs")
    if not isinstance(vcs, str):
        vcs = None

    editable = dir_info.get("editable")
    if not isinstance(editable, bool):
        editable = None

    subdirectory = data.get("subdirectory")
    if not isinstance(subdirectory, str):
        subdirectory = None

    return DirectUrl(
        url=url,
        vcs=vcs,
        commit_id=commit_id,
        requested_revision=requested_revision,
        editable=editable,
        archive_hash=_normalize_hash(archive_hash),
        subdirectory=subdirectory,
    )


def _read_metadata(dist_info: Path) -> tuple[str | None, str | None]:
    metadata_path = dist_info / "METADATA"
    try:
        text = metadata_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None

    metadata = Parser().parsestr(text)
    name = metadata.get("Name")
    version = metadata.get("Version")
    return (name.strip() if name else None, version.strip() if version else None)


def _source_from_direct_url(direct: DirectUrl) -> tuple[str, dict[str, object]]:
    """Map a parsed direct URL to a recorded source category and extra fields."""

    if direct.vcs:
        return SourceCategory.VCS.value, {"vcs_commit": direct.commit_id}
    if direct.editable is not None:
        category = (
            SourceCategory.EDITABLE.value if direct.editable else SourceCategory.DIRECTORY.value
        )
        return category, {}
    if direct.archive_hash or (direct.url and not direct.url.startswith("file:")):
        if is_public_artifact_url(direct.url):
            return SourceCategory.PUBLIC_INDEX.value, {}
        return SourceCategory.URL.value, {}
    if direct.url.startswith("file:"):
        return SourceCategory.LOCAL_FILE.value, {}
    return SourceCategory.UNKNOWN.value, {}


def _dependency_from_dist_info(
    dist_info: Path, *, skip_editable: bool
) -> ResolvedDependency | SkippedDependency:
    name, raw_version = _read_metadata(dist_info)
    if name is None:
        # Fall back to the directory name, but record the name as unverified.
        stem = dist_info.name[: -len(".dist-info")]
        possible_name, _, possible_version = stem.rpartition("-")
        name = possible_name or stem
        if raw_version is None:
            raw_version = possible_version or None

    direct = _parse_direct_url(dist_info / "direct_url.json")
    location = str(dist_info.resolve())
    source = SourceCategory.UNKNOWN.value
    source_url: str | None = None
    artifact_digest: str | None = None
    vcs_commit: str | None = None
    editable = False
    unverified: set[str] = set()

    if raw_version is None:
        unverified.add("version")

    if direct is not None:
        source_url = direct.url
        source, extra = _source_from_direct_url(direct)
        vcs_commit = extra.get("vcs_commit") if isinstance(extra.get("vcs_commit"), str) else None
        editable = bool(direct.editable)
        artifact_digest = direct.archive_hash

        if source == SourceCategory.VCS.value:
            if not vcs_commit:
                unverified.add("vcs-commit")
            if direct.subdirectory:
                unverified.add("subdirectory")
        elif source in {SourceCategory.DIRECTORY.value, SourceCategory.EDITABLE.value}:
            # Directory contents are mutable; the version in METADATA is only a
            # declaration and is not tied to immutable bytes.
            unverified.add("version")
            unverified.add("artifact-digest")
        elif not artifact_digest:
            unverified.add("artifact-digest")
    else:
        # pip does not write direct_url.json for ordinary index installs. We
        # know it came from *an* index, but not whether that index is public or
        # private, and we do not have the original artifact digest.
        source = SourceCategory.INDEX.value
        unverified.update({"source", "artifact-digest"})

    if editable and skip_editable:
        return SkippedDependency(
            name=name,
            skip_reason="distribution marked as editable",
            raw_version=raw_version,
            location=location,
            location_kind="install",
            source=source,
            source_url=source_url,
            artifact_digest=artifact_digest,
            vcs_commit=vcs_commit,
            editable=editable,
            unverified=frozenset(unverified),
        )

    if raw_version is None:
        return SkippedDependency(
            name=name,
            skip_reason="distribution has no version metadata",
            raw_version=None,
            location=location,
            location_kind="install",
            source=source,
            source_url=source_url,
            artifact_digest=artifact_digest,
            vcs_commit=vcs_commit,
            editable=editable,
            unverified=frozenset(unverified),
        )

    try:
        version = Version(raw_version)
    except InvalidVersion:
        unverified.add("version")
        return SkippedDependency(
            name=name,
            skip_reason=(
                "Package has invalid version and could not be audited: "
                f"{name} ({raw_version})"
            ),
            raw_version=raw_version,
            location=location,
            location_kind="install",
            source=source,
            source_url=source_url,
            artifact_digest=artifact_digest,
            vcs_commit=vcs_commit,
            editable=editable,
            unverified=frozenset(unverified),
        )

    return ResolvedDependency(
        name=name,
        version=version,
        location=location,
        location_kind="install",
        source=source,
        source_url=source_url,
        artifact_digest=artifact_digest,
        vcs_commit=vcs_commit,
        editable=editable,
        unverified=frozenset(unverified),
    )


def discover_distributions(
    paths: Sequence[Path],
    *,
    skip_editable: bool = False,
    state: AuditState | None = None,
) -> Iterator[ResolvedDependency | SkippedDependency]:
    """
    Yield one dependency per ``*.dist-info`` directory found under ``paths``.

    Duplicate distributions (same name and version) are never collapsed.
    """

    for path in paths:
        base = Path(path)
        if not base.exists():
            logger.debug(f"distribution discovery path does not exist: {base}")
            continue
        for dist_info in sorted(base.glob("*.dist-info")):
            if not dist_info.is_dir():
                continue
            dep = _dependency_from_dist_info(dist_info, skip_editable=skip_editable)
            if state is not None and isinstance(dep, ResolvedDependency):
                state.update_state(f"Collecting {dep.name} ({dep.version})")
            yield dep
