"""
Interfaces for interacting with vulnerability services, i.e. sources
of vulnerability information for fully resolved Python packages.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Any, NewType
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from packaging.version import Version

VulnerabilityID = NewType("VulnerabilityID", str)


class SourceCategory(str, Enum):
    """
    A coarse, *recorded* category for where a distribution came from.

    These categories describe what the local metadata actually says; they are
    not an inference from the package name. In particular, :attr:`INDEX` means
    "installed from an index, but the index provenance was not recorded",
    whereas :attr:`PUBLIC_INDEX` means the metadata pinned the artifact to a
    public index/artifact host.
    """

    PUBLIC_INDEX = "public-index"
    INDEX = "index"
    PRIVATE_INDEX = "private-index"
    VCS = "vcs"
    DIRECTORY = "directory"
    EDITABLE = "editable"
    URL = "url"
    LOCAL_FILE = "local-file"
    UNKNOWN = "unknown"


class QueryStatus(str, Enum):
    """The outcome of a single dependency/vulnerability-service query."""

    MATCHED = "matched"
    """The service returned at least one advisory that it claims matches."""

    NO_MATCH = "no-match"
    """The query succeeded and the service had no matching advisory in its scope."""

    INDETERMINATE = "indeterminate"
    """The source or version could not be determined well enough to query."""

    QUERY_FAILED = "query-failed"
    """The service failed (timeout, transport error, malformed response, ...)."""


APPLICABILITY_NAME_VERSION = "name-version"
APPLICABILITY_EXACT_IDENTITY = "exact-identity"

_PUBLIC_ARTIFACT_HOSTS = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "pythonhosted.org",
    }
)


def artifact_host(url: str | None) -> str | None:
    """Return the lower-cased host for an artifact URL, if one is present."""

    if not url:
        return None
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def is_public_artifact_url(url: str | None) -> bool:
    """Whether an artifact URL is a known public PyPI artifact host."""

    host = artifact_host(url)
    return host in _PUBLIC_ARTIFACT_HOSTS


def skipped_from(spec: Dependency, reason: str) -> SkippedDependency:
    """Build a skipped dependency that preserves ``spec``'s known identity."""

    raw_version: str | None = None
    if isinstance(spec, ResolvedDependency):
        raw_version = str(spec.version)
    elif isinstance(spec, SkippedDependency):
        raw_version = spec.raw_version

    return SkippedDependency(
        name=spec.name,
        skip_reason=reason,
        raw_version=raw_version,
        location=getattr(spec, "location", None),
        location_kind=getattr(spec, "location_kind", None),
        source=getattr(spec, "source", SourceCategory.UNKNOWN.value),
        source_url=getattr(spec, "source_url", None),
        artifact_digest=getattr(spec, "artifact_digest", None),
        vcs_commit=getattr(spec, "vcs_commit", None),
        editable=getattr(spec, "editable", False),
        unverified=getattr(spec, "unverified", frozenset()),
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, frozenset | set | tuple):
        return sorted(str(v) for v in value)
    if isinstance(value, Version):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


@dataclass(frozen=True)
class DependencyIdentity:
    """
    A traceable identity for one concrete distribution instance.

    ``location`` is either an installation location (for example the absolute
    ``*.dist-info`` directory) or a lockfile locator. ``location_kind`` says
    which one it is. ``unverified`` names fields that were retained but could
    not be independently verified from authoritative local metadata.
    """

    canonical_name: str
    version: str | None = None
    location: str | None = None
    location_kind: str | None = None
    source: str = SourceCategory.UNKNOWN.value
    source_url: str | None = None
    artifact_digest: str | None = None
    vcs_commit: str | None = None
    editable: bool = False
    unverified: frozenset[str] = frozenset()

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of this identity."""

        return {
            "canonical_name": self.canonical_name,
            "version": self.version,
            "location": self.location,
            "location_kind": self.location_kind,
            "source": self.source,
            "source_url": self.source_url,
            "artifact_digest": self.artifact_digest,
            "vcs_commit": self.vcs_commit,
            "editable": self.editable,
            "unverified": sorted(self.unverified),
        }

    @property
    def install_location(self) -> str | None:
        """The install location when this identity came from installed metadata."""

        return self.location if self.location_kind == "install" else None

    @property
    def lock_location(self) -> str | None:
        """The locator when this identity came from a lockfile."""

        return self.location if self.location_kind == "lock" else None

    @property
    def source_category(self) -> str:
        """The recorded provenance category."""

        return self.source

    @property
    def artifact_hash(self) -> str | None:
        """The recorded artifact digest, if any."""

        return self.artifact_digest

    @property
    def unverified_fields(self) -> frozenset[str]:
        """Identity fields that could not be verified."""

        return self.unverified

    def fingerprint_material(self) -> dict[str, Any]:
        """Return the stable material used to scope caches and merges."""

        return self.as_dict()

    def fingerprint(self) -> str:
        """Return a stable, opaque fingerprint for cache and merge keys."""

        material = json.dumps(
            self.fingerprint_material(), sort_keys=True, separators=(",", ":"), default=_jsonable
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def audit_blockers(self) -> tuple[str, ...]:
        """Return reasons this identity cannot be meaningfully matched."""

        blockers: list[str] = []
        if self.source == SourceCategory.VCS.value and not self.vcs_commit:
            blockers.append("VCS dependency is not pinned to an immutable commit")
        if self.source in {SourceCategory.DIRECTORY.value, SourceCategory.EDITABLE.value}:
            if not self.artifact_digest:
                blockers.append(
                    "local directory dependency is not pinned by an artifact digest"
                )
        if "version" in self.unverified:
            blockers.append("distribution version could not be verified")
        return tuple(dict.fromkeys(blockers))

    def is_public_release(self) -> bool:
        """Whether the recorded provenance is a public package artifact."""

        return self.source == SourceCategory.PUBLIC_INDEX.value

    def limitations(self) -> tuple[str, ...]:
        """Human-readable evidence limitations for advisories about this identity."""

        limitations: list[str] = []
        if self.source == SourceCategory.INDEX.value:
            limitations.append(
                "installed from an index whose public/private provenance was not recorded"
            )
        elif self.source in {
            SourceCategory.PRIVATE_INDEX.value,
            SourceCategory.VCS.value,
            SourceCategory.DIRECTORY.value,
            SourceCategory.EDITABLE.value,
            SourceCategory.URL.value,
            SourceCategory.LOCAL_FILE.value,
        }:
            limitations.append(
                f"distribution provenance is {self.source}, not a verified public package artifact"
            )
        elif self.source == SourceCategory.UNKNOWN.value:
            limitations.append("distribution provenance could not be determined")

        if self.unverified:
            limitations.append(
                "unverified identity fields: " + ", ".join(sorted(self.unverified))
            )
        return tuple(limitations)


def _id_comparison_key(id: str) -> int:
    if id.startswith("PYSEC"):
        return 1
    elif id.startswith("CVE"):
        return 2
    return 3


@dataclass(frozen=True)
class Dependency:
    """
    Represents an abstract Python package.

    This class cannot be constructed directly.
    """

    name: str
    """
    The package's **uncanonicalized** name.

    Use the `canonicalized_name` property when a canonicalized form is necessary.
    """

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        """
        A stub constructor that always fails.
        """
        raise NotImplementedError

    # TODO(ww): Use functools.cached_property when supported Python is 3.8+.
    @property
    def canonical_name(self) -> str:
        """
        The `Dependency`'s PEP-503 canonicalized name.
        """
        return canonicalize_name(self.name)

    def is_skipped(self) -> bool:
        """
        Check whether the `Dependency` was skipped by the audit.
        """
        return self.__class__ is SkippedDependency

    def _identity_fields(self) -> tuple[Any, ...]:
        """Return the identity-defining fields for equality and hashing."""

        return ()

    def has_identity(self) -> bool:
        """Whether this dependency carries per-instance provenance."""

        return False

    @property
    def install_location(self) -> str | None:
        """The install location when this identity came from installed metadata."""

        location = getattr(self, "location", None)
        return location if getattr(self, "location_kind", None) == "install" else None

    @property
    def lock_location(self) -> str | None:
        """The locator when this identity came from a lockfile."""

        location = getattr(self, "location", None)
        return location if getattr(self, "location_kind", None) == "lock" else None

    @property
    def source_category(self) -> str:
        """The recorded provenance category."""

        return getattr(self, "source", SourceCategory.UNKNOWN.value)

    @property
    def artifact_hash(self) -> str | None:
        """The recorded artifact digest, if any."""

        return getattr(self, "artifact_digest", None)

    @property
    def unverified_fields(self) -> frozenset[str]:
        """Identity fields that could not be verified."""

        return getattr(self, "unverified", frozenset())


@dataclass(frozen=True, eq=False)
class ResolvedDependency(Dependency):
    """
    Represents a fully resolved Python package.
    """

    version: Version
    location: str | None = None
    location_kind: str | None = None
    source: str = SourceCategory.UNKNOWN.value
    source_url: str | None = None
    artifact_digest: str | None = None
    vcs_commit: str | None = None
    editable: bool = False
    unverified: frozenset[str] = frozenset()

    def _identity_fields(self) -> tuple[Any, ...]:
        return (
            self.location,
            self.location_kind,
            self.source,
            self.source_url,
            self.artifact_digest,
            self.vcs_commit,
            self.editable,
            tuple(sorted(self.unverified)),
        )

    def has_identity(self) -> bool:
        return any(
            (
                self.location is not None,
                self.location_kind is not None,
                self.source != SourceCategory.UNKNOWN.value,
                self.source_url is not None,
                self.artifact_digest is not None,
                self.vcs_commit is not None,
                self.editable,
                bool(self.unverified),
            )
        )

    @property
    def identity(self) -> DependencyIdentity:
        """Return this dependency's traceable identity."""

        return DependencyIdentity(
            canonical_name=self.canonical_name,
            version=str(self.version),
            location=self.location,
            location_kind=self.location_kind,
            source=self.source,
            source_url=self.source_url,
            artifact_digest=self.artifact_digest,
            vcs_commit=self.vcs_commit,
            editable=self.editable,
            unverified=self.unverified,
        )

    def audit_blockers(self) -> tuple[str, ...]:
        """Return reasons this dependency cannot be meaningfully audited."""

        return self.identity.audit_blockers()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ResolvedDependency):
            return NotImplemented
        if self.canonical_name != other.canonical_name or self.version != other.version:
            return False
        # If either side lacks provenance, retain the historical name/version
        # equality semantics. If both sides carry provenance, identities must
        # match exactly so two same-name/same-version instances stay distinct.
        if not self.has_identity() or not other.has_identity():
            return True
        return self._identity_fields() == other._identity_fields()

    def __hash__(self) -> int:
        # Deliberately coarser than __eq__: equal objects must share a hash,
        # including the legacy "one side has no identity" case.
        return hash((ResolvedDependency, self.canonical_name, self.version))


@dataclass(frozen=True, eq=False)
class SkippedDependency(Dependency):
    """
    Represents a Python package that was unable to be audited and therefore, skipped.
    """

    skip_reason: str
    raw_version: str | None = None
    location: str | None = None
    location_kind: str | None = None
    source: str = SourceCategory.UNKNOWN.value
    source_url: str | None = None
    artifact_digest: str | None = None
    vcs_commit: str | None = None
    editable: bool = False
    unverified: frozenset[str] = frozenset()

    def _identity_fields(self) -> tuple[Any, ...]:
        return (
            self.raw_version,
            self.location,
            self.location_kind,
            self.source,
            self.source_url,
            self.artifact_digest,
            self.vcs_commit,
            self.editable,
            tuple(sorted(self.unverified)),
        )

    def has_identity(self) -> bool:
        return any(
            (
                self.raw_version is not None,
                self.location is not None,
                self.location_kind is not None,
                self.source != SourceCategory.UNKNOWN.value,
                self.source_url is not None,
                self.artifact_digest is not None,
                self.vcs_commit is not None,
                self.editable,
                bool(self.unverified),
            )
        )

    @property
    def identity(self) -> DependencyIdentity:
        """Return this dependency's traceable identity."""

        return DependencyIdentity(
            canonical_name=self.canonical_name,
            version=self.raw_version,
            location=self.location,
            location_kind=self.location_kind,
            source=self.source,
            source_url=self.source_url,
            artifact_digest=self.artifact_digest,
            vcs_commit=self.vcs_commit,
            editable=self.editable,
            unverified=self.unverified,
        )

    def audit_blockers(self) -> tuple[str, ...]:
        return (self.skip_reason,)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SkippedDependency):
            return NotImplemented
        if self.canonical_name != other.canonical_name or self.skip_reason != other.skip_reason:
            return False
        if not self.has_identity() or not other.has_identity():
            return True
        return self._identity_fields() == other._identity_fields()

    def __hash__(self) -> int:
        return hash((SkippedDependency, self.canonical_name, self.skip_reason))


@dataclass(frozen=True, eq=False)
class VulnerabilityResult:
    """
    Represents a "result" from a vulnerability service, indicating a vulnerability
    in some Python package.
    """

    id: VulnerabilityID
    """
    A service-provided identifier for the vulnerability.
    """

    description: str
    """
    A human-readable description of the vulnerability.
    """

    fix_versions: list[Version]
    """
    A list of versions that can be upgraded to that resolve the vulnerability.
    """

    aliases: set[VulnerabilityID]
    """
    A set of aliases (alternative identifiers) for this result.
    """

    published: datetime | None = None
    """
    When the vulnerability was first published.
    """

    service: str | None = None
    """
    The vulnerability service that produced this result.
    """

    applicability: str = APPLICABILITY_NAME_VERSION
    """
    How the advisory was matched to the dependency identity.

    Public services currently match on ecosystem package name and version, so
    their results are :data:`APPLICABILITY_NAME_VERSION` rather than proof that
    a particular private fork or directory artifact is the same package.
    """

    identity_scope: str | None = None
    """
    The service/ecosystem/name/version scope in which this advisory applies.
    """

    evidence_limitations: tuple[str, ...] = ()
    """
    Evidence limitations that must travel with this result, e.g. that a
    public name/version match does not attest a private fork's provenance.
    """

    @classmethod
    def create(
        cls,
        ids: list[VulnerabilityID],
        description: str,
        fix_versions: list[Version],
        published: datetime | None,
        service: str | None = None,
        applicability: str = APPLICABILITY_NAME_VERSION,
        identity_scope: str | None = None,
        evidence_limitations: tuple[str, ...] = (),
    ) -> VulnerabilityResult:
        """
        Instantiates a `VulnerabilityResult` with the given data, prioritizing
        PYSEC and CVE vulnerability IDs for the primary identifier.
        """

        ids.sort(key=_id_comparison_key)
        return cls(
            ids[0],
            description,
            fix_versions,
            set(ids[1:]),
            published,
            service,
            applicability,
            identity_scope,
            evidence_limitations,
        )

    def alias_of(self, other: VulnerabilityResult) -> bool:
        """
        Returns whether this result is an "alias" of another result.

        Two results are said to be aliases if their respective sets of
        `{id, *aliases}` intersect at all. A result is therefore its own alias.
        """
        return bool((self.aliases | {self.id}).intersection(other.aliases | {other.id}))

    def merge_aliases(self, other: VulnerabilityResult) -> VulnerabilityResult:
        """
        Merge `other`'s aliases into this result, returning a new result.
        """

        # Our own ID should never occur in the alias set.
        aliases = self.aliases | other.aliases - {self.id}
        return replace(self, aliases=aliases)

    def has_any_id(self, ids: set[str]) -> bool:
        """
        Returns whether ids intersects with {id} | aliases.
        """
        return bool(ids & (self.aliases | {self.id}))

    def _core(self) -> tuple[Any, ...]:
        return (
            self.id,
            self.description,
            tuple(self.fix_versions),
            frozenset(self.aliases),
            self.published,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VulnerabilityResult):
            return NotImplemented
        # Applicability/evidence are presentation and provenance metadata; the
        # identity of a vulnerability result remains its id/aliases/ranges.
        return self._core() == other._core()

    def __hash__(self) -> int:
        return hash(self._core())


class QueryResult(list):
    """
    The vulnerabilities for one dependency instance, plus query metadata.

    This intentionally subclasses ``list`` so existing callers that treat
    service results as plain vulnerability lists keep working, while the
    auditor and output formats can retain the more precise outcome.
    """

    def __init__(
        self,
        vulnerabilities: list[VulnerabilityResult] | None = None,
        *,
        status: QueryStatus | None = None,
        service: str | None = None,
        evidence: tuple[str, ...] = (),
        error: str | None = None,
    ) -> None:
        vulns = list(vulnerabilities or [])
        super().__init__(vulns)
        if status is None:
            status = QueryStatus.MATCHED if vulns else QueryStatus.NO_MATCH
        self.status = status
        self.service = service
        self.evidence = tuple(evidence)
        self.error = error

    @property
    def is_detailed(self) -> bool:
        """Whether this result carries explicit query/outcome metadata."""

        return True

    def with_status(self, status: QueryStatus, evidence: tuple[str, ...] = ()) -> QueryResult:
        """Return a copy with a replaced status and appended evidence."""

        merged = tuple(dict.fromkeys((*self.evidence, *evidence)))
        return QueryResult(
            list(self),
            status=status,
            service=self.service,
            evidence=merged,
            error=self.error,
        )


class VulnerabilityService(ABC):
    """
    Represents an abstract provider of Python package vulnerability information.
    """

    @abstractmethod
    def query(
        self, spec: Dependency
    ) -> tuple[Dependency, list[VulnerabilityResult]]:  # pragma: no cover
        """
        Query the `VulnerabilityService` for information about the given `Dependency`,
        returning a list of `VulnerabilityResult`.
        """
        raise NotImplementedError

    @property
    def name(self) -> str:
        """A stable name for this service, used in cache and result scope keys."""

        return self.__class__.__name__

    def scope(self, spec: Dependency, *, ecosystem: str = "PyPI") -> str:
        """Return the service/ecosystem/name/version scope for a query."""

        version = getattr(spec, "version", None)
        return f"{self.name}:{ecosystem}:{spec.canonical_name}=={version}"

    def advisory_limitations(self, spec: Dependency) -> tuple[str, ...]:
        """
        Return limitations that must accompany advisories matched for ``spec``.

        Public services match ecosystem package names and versions. That is a
        useful signal, but it is not evidence that a same-named private fork,
        editable tree, or VCS checkout is the public package (or has been
        fixed by a public fix version).
        """

        limitations = [
            "advisory matched by public ecosystem package name and version only; "
            "it does not attest that this distribution's artifact/source is the public package"
        ]
        if isinstance(spec, ResolvedDependency):
            limitations.extend(spec.identity.limitations())
        return tuple(dict.fromkeys(limitations))

    def query_all(
        self, specs: Iterator[Dependency]
    ) -> Iterator[tuple[Dependency, list[VulnerabilityResult]]]:
        """
        Query the vulnerability service for information on multiple dependencies.

        `VulnerabilityService` implementations can override this implementation with
        a more optimized one, if they support batched or bulk requests.
        """
        for spec in specs:
            yield self.query(spec)

    def query_all_continuing(
        self, specs: Iterator[Dependency]
    ) -> Iterator[tuple[Dependency, QueryResult]]:
        """
        Query multiple dependencies, converting per-dependency failures into
        explicit ``QUERY_FAILED`` results instead of aborting the whole audit.

        This preserves successful results for every other dependency while
        making it impossible for a partial failure to look like a clean audit.
        """

        for spec in specs:
            blockers = spec.audit_blockers() if hasattr(spec, "audit_blockers") else ()
            if blockers:
                yield spec, QueryResult(
                    [],
                    status=QueryStatus.INDETERMINATE,
                    service=self.name,
                    evidence=tuple(blockers),
                )
                continue

            try:
                dep, result = self.query(spec)
            except ServiceError as exc:
                yield spec, QueryResult(
                    [],
                    status=QueryStatus.QUERY_FAILED,
                    service=self.name,
                    error=str(exc) or exc.__class__.__name__,
                )
            except Exception as exc:  # noqa: BLE001 - isolate one dependency's failure
                # A malformed response, transport timeout, or adapter bug for
                # one dependency must not discard every other result.
                yield spec, QueryResult(
                    [],
                    status=QueryStatus.QUERY_FAILED,
                    service=self.name,
                    error=str(exc) or exc.__class__.__name__,
                )
            else:
                if not isinstance(result, QueryResult):
                    result = QueryResult(
                        list(result),
                        status=QueryStatus.MATCHED if result else QueryStatus.NO_MATCH,
                        service=self.name,
                    )
                yield dep, result

    @staticmethod
    def _parse_rfc3339(dt: str | None) -> datetime | None:
        if dt is None:
            return None

        # NOTE: OSV's schema says timestamps are RFC3339 but strptime
        # has no way to indicate an optional field (like `%f`), so
        # we have to try-and-retry with the two different expected formats.
        # See: https://github.com/google/osv.dev/issues/857
        try:
            return datetime.strptime(dt, "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError:
            return datetime.strptime(dt, "%Y-%m-%dT%H:%M:%SZ")


class ServiceError(Exception):
    """
    Raised when a `VulnerabilityService` fails, for any reason.

    Concrete implementations of `VulnerabilityService` are expected to subclass
    this exception to provide more context.
    """

    pass


class ConnectionError(ServiceError):
    """
    A specialization of `ServiceError` specifically for cases where the
    vulnerability service is unreachable or offline.
    """

    pass
