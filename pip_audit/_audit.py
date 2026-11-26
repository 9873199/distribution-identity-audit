"""
Core auditing APIs.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from pip_audit._cache import IdentityResultCache
from pip_audit._dependency_source import DependencySource
from pip_audit._service import (
    Dependency,
    QueryResult,
    QueryStatus,
    ResolvedDependency,
    SourceCategory,
    VulnerabilityResult,
    VulnerabilityService,
)

logger = logging.getLogger(__name__)


def _add_unique_vulnerability(
    unique_vulns: list[VulnerabilityResult],
    seen_aliases: set[str],
    vuln: VulnerabilityResult,
) -> None:
    """
    Add a vulnerability result, merging it with an existing alias match.
    """

    if seen_aliases.intersection(vuln.aliases | {vuln.id}):
        idx, previous = next((i, p) for (i, p) in enumerate(unique_vulns) if p.alias_of(vuln))
        unique_vulns[idx] = previous.merge_aliases(vuln)
        return

    seen_aliases.update(vuln.aliases | {vuln.id})
    unique_vulns.append(vuln)


def _public_scope_is_conclusive(dep: Dependency) -> bool:
    """
    Whether a public-service "no match" is meaningful for this identity.

    A public name/version lookup cannot establish anything about an explicitly
    private, local, editable, URL, or VCS distribution. For an ordinary index
    install we do not know whether the index was public or private, so the
    result remains a no-match but carries a provenance warning.
    """

    if not isinstance(dep, ResolvedDependency) or not dep.has_identity():
        return True
    return dep.source in {
        SourceCategory.PUBLIC_INDEX.value,
        SourceCategory.INDEX.value,
    }


def _annotate_result(dep: Dependency, result: QueryResult) -> QueryResult:
    """Attach identity scope/evidence limits and refine the query status."""

    if isinstance(dep, ResolvedDependency):
        scope = result.service or "unknown"
        scope = f"{scope}:PyPI:{dep.canonical_name}=={dep.version}"
        generic = (
            "advisory matched by public ecosystem package name and version only; "
            "it does not attest that this distribution's artifact/source is the public package"
        )
        has_identity = dep.has_identity()
        annotated: list[VulnerabilityResult] = []
        for vuln in result:
            limitations = list(vuln.evidence_limitations)
            if has_identity:
                limitations.append(generic)
                limitations.extend(dep.identity.limitations())
            annotated.append(
                replace(
                    vuln,
                    service=vuln.service or result.service,
                    identity_scope=vuln.identity_scope or scope,
                    evidence_limitations=tuple(dict.fromkeys(limitations)),
                )
            )
        result = QueryResult(
            annotated,
            status=result.status,
            service=result.service,
            evidence=result.evidence,
            error=result.error,
        )

        if (
            result.status is QueryStatus.NO_MATCH
            and dep.has_identity()
            and not _public_scope_is_conclusive(dep)
        ):
            result = result.with_status(
                QueryStatus.INDETERMINATE,
                (
                    "the public service's name/version scope does not cover this "
                    "distribution's recorded provenance; no match is not evidence of safety",
                ),
            )
        elif result.status is QueryStatus.NO_MATCH and dep.has_identity():
            notes = [
                "absence of a matching advisory in the public service's name/version "
                "scope is not proof of safety"
            ]
            if dep.source == SourceCategory.INDEX.value:
                notes.append(
                    "the distribution was installed from an index whose public/private "
                    "provenance was not recorded"
                )
            result = result.with_status(QueryStatus.NO_MATCH, tuple(notes))
        elif result.status is QueryStatus.MATCHED and dep.has_identity():
            result = result.with_status(
                QueryStatus.MATCHED,
                (
                    "a public name/version advisory does not by itself prove this "
                    "distribution is affected or fixed",
                ),
            )

    return result


def merge_query_results(
    results: Iterator[tuple[Dependency, QueryResult]],
) -> dict[tuple[str, str], tuple[Dependency, QueryResult]]:
    """
    Merge query results under ``(service, identity fingerprint)`` keys.

    This is the identity-safe equivalent of keying results by name/version:
    two same-name/same-version instances remain separate, and results from
    different services never overwrite each other.
    """

    merged: dict[tuple[str, str], tuple[Dependency, QueryResult]] = {}
    for dep, result in results:
        identity = getattr(dep, "identity", None)
        if identity is not None:
            fingerprint = identity.fingerprint()
        else:
            fingerprint = f"{dep.canonical_name}=={getattr(dep, 'version', None)}"
        merged[(getattr(result, "service", None) or "", fingerprint)] = (dep, result)
    return merged


@dataclass(frozen=True)
class AuditOptions:
    """
    Settings the control the behavior of an `Auditor` instance.
    """

    dry_run: bool = False
    cache_dir: Path | None = None


class Auditor:
    """
    The core class of the `pip-audit` API.

    For a given dependency source and vulnerability service, supply a mapping of dependencies to
    known vulnerabilities.
    """

    def __init__(
        self,
        service: VulnerabilityService,
        options: AuditOptions = AuditOptions(),
    ):
        """
        Create a new auditor. Auditors start with no dependencies to audit;
        each `audit` step is fed a `DependencySource`.

        The behavior of the auditor can be optionally tweaked with the `options`
        parameter.
        """
        self._service = service
        self._options = options
        self._result_cache = (
            IdentityResultCache(options.cache_dir, service.name)
            if options.cache_dir is not None
            else None
        )

    def _query_with_cache(
        self, specs: Iterator[Dependency]
    ) -> Iterator[tuple[Dependency, QueryResult]]:
        """Query specs, reusing identity/service-scoped cached outcomes."""

        assert self._result_cache is not None
        for spec in specs:
            cached = self._result_cache.get(spec)
            if cached is not None:
                yield spec, cached
                continue
            for dep, outcome in self._service.query_all_continuing(iter([spec])):
                self._result_cache.set(dep, outcome)
                yield dep, outcome

    def audit(
        self, source: DependencySource
    ) -> Iterator[tuple[Dependency, list[VulnerabilityResult]]]:
        """
        Perform the auditing step, collecting dependencies from `source`.

        Individual vulnerability results are uniqued based on their `aliases` sets:
        any two results for the same dependency that share an alias are collapsed
        into a single result with a union of all aliases.

        `PYSEC`-identified results are given priority over other results.
        """
        specs = source.collect()

        if self._options.dry_run:
            # Drain the iterator in dry-run mode.
            logger.info(f"Dry run: would have audited {len(list(specs))} packages")
            yield from ()
        else:
            outcomes = (
                self._query_with_cache(specs)
                if self._result_cache is not None
                else self._service.query_all_continuing(specs)
            )
            for dep, outcome in outcomes:
                if not isinstance(outcome, QueryResult):
                    outcome = QueryResult(
                        list(outcome),
                        status=QueryStatus.MATCHED if outcome else QueryStatus.NO_MATCH,
                        service=self._service.name,
                    )
                outcome = _annotate_result(dep, outcome)

                unique_vulns: list[VulnerabilityResult] = []
                seen_aliases: set[str] = set()

                # First pass, add all PYSEC vulnerabilities and track their
                # alias sets.
                for v in outcome:
                    if not v.id.startswith("PYSEC"):
                        continue

                    _add_unique_vulnerability(unique_vulns, seen_aliases, v)

                # Second pass: add any non-PYSEC vulnerabilities.
                for v in outcome:
                    # If we've already seen this vulnerability by another name,
                    # don't add it. Instead, find the previous result and update
                    # its alias set.
                    _add_unique_vulnerability(unique_vulns, seen_aliases, v)

                yield dep, QueryResult(
                    unique_vulns,
                    status=outcome.status,
                    service=outcome.service,
                    evidence=outcome.evidence,
                    error=outcome.error,
                )
