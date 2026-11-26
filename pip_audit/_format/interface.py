"""
Interfaces for formatting vulnerability results into a string representation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import pip_audit._fix as fix
import pip_audit._service as service


def vuln_id_url(vuln_id: str) -> str:
    """Return the OSV URL for a vulnerability ID."""
    return f"https://osv.dev/vulnerability/{vuln_id}"


def pypi_url(name: str) -> str:
    """Return the PyPI URL for a package."""
    return f"https://pypi.org/project/{name}/"


def has_detailed_result(value: Any) -> bool:
    """Whether a format input carries explicit query/outcome metadata."""

    return bool(getattr(value, "is_detailed", False))


def is_enriched(dep: service.Dependency, value: Any) -> bool:
    """Whether output for this dependency must retain identity/outcome fields."""

    return has_detailed_result(value) or dep_has_identity(dep)


def dep_has_identity(dep: service.Dependency) -> bool:
    """Whether a dependency exposes per-instance provenance."""

    predicate = getattr(dep, "has_identity", None)
    return bool(predicate()) if callable(predicate) else False


def result_status(value: Any) -> service.QueryStatus:
    """Return an explicit status, or derive one for legacy list inputs."""

    status = getattr(value, "status", None)
    if isinstance(status, service.QueryStatus):
        return status
    return service.QueryStatus.MATCHED if value else service.QueryStatus.NO_MATCH


def result_evidence(value: Any) -> tuple[str, ...]:
    """Return evidence/error notes for a query result."""

    evidence = list(getattr(value, "evidence", ()) or ())
    error = getattr(value, "error", None)
    if error:
        evidence.append(f"query failed: {error}")
    return tuple(dict.fromkeys(evidence))


def identity_dict(dep: service.Dependency) -> dict[str, Any] | None:
    """Return the dependency's recorded identity, if it has one."""

    identity = getattr(dep, "identity", None)
    if identity is None:
        return None
    return identity.as_dict()


class VulnerabilityFormat(ABC):
    """
    Represents an abstract string representation for vulnerability results.
    """

    @property
    @abstractmethod
    def is_manifest(self) -> bool:  # pragma: no cover
        """
        Is this format a "manifest" format, i.e. one that prints a summary
        of all results?

        Manifest formats are always rendered emitted unconditionally, even
        if the audit results contain nothing out of the ordinary
        (no vulnerabilities, skips, or fixes).
        """
        raise NotImplementedError

    @abstractmethod
    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:  # pragma: no cover
        """
        Convert a mapping of dependencies to vulnerabilities into a string.
        """
        raise NotImplementedError
