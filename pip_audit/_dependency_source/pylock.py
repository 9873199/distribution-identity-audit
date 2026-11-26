"""
Collect dependencies from `pylock.toml` files.
"""

import logging
from collections.abc import Iterator
from pathlib import Path

import tomli
from packaging.version import InvalidVersion, Version

from pip_audit._dependency_source import DependencyFixError, DependencySource, DependencySourceError
from pip_audit._fix import ResolvedFixVersion
from pip_audit._service import Dependency, ResolvedDependency
from pip_audit._service.interface import SkippedDependency, SourceCategory, is_public_artifact_url

logger = logging.getLogger(__name__)


class PyLockSource(DependencySource):
    """
    Wraps `pylock.*.toml` dependency collection as a dependency source.
    """

    def __init__(self, filenames: list[Path]) -> None:
        """
        Create a new `PyLockSource`.

        `filenames` provides a list of `pylock.*.toml` files to parse.
        """

        self._filenames = filenames

    def collect(self) -> Iterator[Dependency]:
        """
        Collect all of the dependencies discovered by this `PyLockSource`.

        Raises a `PyLockSourceError` on any errors.
        """
        for filename in self._filenames:
            yield from self._collect_from_file(filename)

    def _collect_from_file(self, filename: Path) -> Iterator[Dependency]:
        """
        Collect dependencies from a single `pylock.*.toml` file.

        Raises a `PyLockSourceError` on any errors.
        """
        try:
            with filename.open(mode="rb") as f:
                pylock = tomli.load(f)
        except tomli.TOMLDecodeError as e:
            raise PyLockSourceError(f"{filename}: invalid TOML in lockfile") from e

        lock_version = pylock.get("lock-version")
        if not lock_version:
            raise PyLockSourceError(f"{filename}: missing lock-version in lockfile")

        lock_version = Version(lock_version)
        if lock_version.major != 1:
            raise PyLockSourceError(f"{filename}: lockfile version {lock_version} is not supported")

        packages = pylock.get("packages")
        if not packages:
            raise PyLockSourceError(f"{filename}: missing packages in lockfile")

        try:
            yield from self._collect_from_packages(packages, filename)
        except PyLockSourceError as e:
            raise PyLockSourceError(f"{filename}: {e}") from e

    def _collect_from_packages(self, packages: list[dict], filename: Path) -> Iterator[Dependency]:
        """
        Collect dependencies from a list of packages.

        Raises a `PyLockSourceError` on any errors.
        """
        for idx, package in enumerate(packages):
            name = package.get("name")
            if not name:
                raise PyLockSourceError(f"invalid package #{idx}: no name")

            locator = f"{filename}#packages[{idx}]"
            version = package.get("version")
            raw_version = str(version) if version is not None else None
            source, source_url, artifact_digest, vcs_commit, editable, unverified = (
                self._identity_from_package(package)
            )

            if raw_version is None:
                # Versions are optional in PEP 751, e.g. for source tree specifiers.
                # We mark these as skipped.
                yield SkippedDependency(
                    name,
                    "no version specified",
                    raw_version=None,
                    location=locator,
                    location_kind="lock",
                    source=source,
                    source_url=source_url,
                    artifact_digest=artifact_digest,
                    vcs_commit=vcs_commit,
                    editable=editable,
                    unverified=frozenset({*unverified, "version"}),
                )
                continue

            try:
                parsed_version = Version(raw_version)
            except InvalidVersion:
                unverified.add("version")
                yield SkippedDependency(
                    name,
                    f"Package has invalid version and could not be audited: {name} ({raw_version})",
                    raw_version=raw_version,
                    location=locator,
                    location_kind="lock",
                    source=source,
                    source_url=source_url,
                    artifact_digest=artifact_digest,
                    vcs_commit=vcs_commit,
                    editable=editable,
                    unverified=frozenset(unverified),
                )
                continue

            yield ResolvedDependency(
                name,
                parsed_version,
                location=locator,
                location_kind="lock",
                source=source,
                source_url=source_url,
                artifact_digest=artifact_digest,
                vcs_commit=vcs_commit,
                editable=editable,
                unverified=frozenset(unverified),
            )

    def _identity_from_package(
        self, package: dict
    ) -> tuple[str, str | None, str | None, str | None, bool, set[str]]:
        """
        Extract recorded provenance from one PEP 751 package entry.

        Returns ``(source, source_url, artifact_digest, vcs_commit, editable,
        unverified)``. Absent information is recorded as unverified rather
        than inferred from the package name.
        """

        source = SourceCategory.UNKNOWN.value
        source_url: str | None = None
        artifact_digest: str | None = None
        vcs_commit: str | None = None
        editable = False
        unverified: set[str] = set()

        vcs = package.get("vcs")
        directory = package.get("directory")
        archive = package.get("archive")

        if isinstance(vcs, dict):
            source = SourceCategory.VCS.value
            url = vcs.get("url")
            if isinstance(url, str):
                source_url = url
            commit = vcs.get("commit_id")
            if isinstance(commit, str) and commit:
                vcs_commit = commit
            else:
                unverified.add("vcs-commit")
            if vcs.get("subdirectory"):
                unverified.add("subdirectory")
        elif isinstance(directory, dict):
            editable = bool(directory.get("editable"))
            source = (
                SourceCategory.EDITABLE.value if editable else SourceCategory.DIRECTORY.value
            )
            path = directory.get("path")
            if isinstance(path, str):
                source_url = path
            unverified.update({"version", "artifact-digest"})
        elif isinstance(archive, dict):
            url = archive.get("url")
            if isinstance(url, str):
                source_url = url
            digest = archive.get("hash")
            if digest is None:
                digest = archive.get("hashes")
            artifact_digest = self._normalize_hash(digest)
            if is_public_artifact_url(source_url):
                source = SourceCategory.PUBLIC_INDEX.value
            elif source_url is not None:
                source = SourceCategory.URL.value
            if artifact_digest is None:
                unverified.add("artifact-digest")
        elif (artifacts := self._lock_artifacts(package)):
            url, digest = artifacts[0]
            source_url = url
            artifact_digest = self._normalize_hash(digest)
            if is_public_artifact_url(source_url):
                source = SourceCategory.PUBLIC_INDEX.value
            elif source_url is not None:
                source = SourceCategory.URL.value
            if artifact_digest is None:
                unverified.add("artifact-digest")
            if len(artifacts) > 1:
                unverified.add("artifact-selection")
        elif isinstance(package.get("url"), str):
            source = SourceCategory.URL.value
            source_url = package["url"]
            unverified.add("artifact-digest")
        elif isinstance(package.get("index"), str):
            source_url = package["index"]
            lowered = source_url.lower().rstrip("/")
            if is_public_artifact_url(source_url) or lowered in {"pypi", "pypi.org"}:
                source = SourceCategory.PUBLIC_INDEX.value
            elif "://" in source_url:
                source = SourceCategory.PRIVATE_INDEX.value
            else:
                source = SourceCategory.INDEX.value
            unverified.add("artifact-digest")
        else:
            # Some locks only record the package name/version. Do not pretend
            # that this came from a public index.
            source = SourceCategory.UNKNOWN.value
            unverified.update({"source", "artifact-digest"})

        return source, source_url, artifact_digest, vcs_commit, editable, unverified

    @staticmethod
    def _lock_artifacts(package: dict) -> list[tuple[str, object]]:
        """Return ``(url, hashes)`` for PEP 751 wheels/sdist entries."""

        artifacts: list[dict] = []
        wheels = package.get("wheels")
        if isinstance(wheels, list):
            artifacts.extend(wheel for wheel in wheels if isinstance(wheel, dict))
        sdist = package.get("sdist")
        if isinstance(sdist, dict):
            artifacts.append(sdist)

        result: list[tuple[str, object]] = []
        for artifact in artifacts:
            url = artifact.get("url")
            if isinstance(url, str) and url:
                result.append((url, artifact.get("hashes", artifact.get("hash"))))
        return result

    @staticmethod
    def _normalize_hash(value: object) -> str | None:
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

    def fix(self, fix_version: ResolvedFixVersion) -> None:  # pragma: no cover
        """
        Raises `NotImplementedError` if called.

        We don't support fixing dependencies in lockfiles, since
        lockfiles should be managed/updated by their packaging tool.
        """

        raise NotImplementedError(
            "lockfiles cannot be fixed directly; use your packaging tool to perform upgrades"
        )


class PyLockSourceError(DependencySourceError):
    """A pylock-parsing specific `DependencySourceError`."""

    pass


class PyLockFixError(DependencyFixError):
    """A pylock-fizing specific `DependencyFixError`."""

    pass
