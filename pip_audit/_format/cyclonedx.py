"""
Functionality for formatting vulnerability results using the CycloneDX SBOM format.
"""

from __future__ import annotations

import enum
import logging
from typing import cast

from cyclonedx import output
from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.vulnerability import BomTarget, Vulnerability

import pip_audit._fix as fix
import pip_audit._service as service

from .interface import (
    VulnerabilityFormat,
    identity_dict,
    is_enriched,
    result_evidence,
    result_status,
)

logger = logging.getLogger(__name__)


def _pip_audit_result_to_bom(
    result: dict[service.Dependency, list[service.VulnerabilityResult]],
) -> Bom:
    vulnerabilities = []
    components = []
    enriched = any(is_enriched(dep, vulns) for dep, vulns in result.items())

    for dep, vulns in result.items():
        # TODO(alex): Is there anything interesting we can do with skipped dependencies in
        # the CycloneDX format?
        if dep.is_skipped() and not enriched:
            continue

        properties = _component_properties(dep, vulns) if enriched else []
        bom_ref = None
        if enriched:
            version_for_ref = (
                getattr(cast(service.SkippedDependency, dep), "raw_version", None)
                if dep.is_skipped()
                else str(cast(service.ResolvedDependency, dep).version)
            )
            identity_obj = getattr(dep, "identity", None)
            ref_material = (
                identity_obj.fingerprint()
                if identity_obj is not None
                else f"{dep.canonical_name}@{version_for_ref}"
            )
            bom_ref = f"pip-audit:{dep.canonical_name}@{version_for_ref}:{ref_material[:16]}"
        if dep.is_skipped():
            skipped = cast(service.SkippedDependency, dep)
            c = Component(
                name=dep.name,
                version=getattr(skipped, "raw_version", None) or "unknown",
                bom_ref=bom_ref,
                properties=properties,
            )
        else:
            resolved = cast(service.ResolvedDependency, dep)
            c = Component(
                name=dep.name,
                version=str(resolved.version),
                bom_ref=bom_ref,
                properties=properties,
            )
        vuln_list = [
            Vulnerability(
                id=vuln.id,
                description=vuln.description,
                recommendation="Upgrade",
                # BomTarget expects str in type hints, but accepts BomRef at runtime
                affects=[BomTarget(ref=c.bom_ref)],  # type: ignore[arg-type]
                properties=_vulnerability_properties(vuln) if enriched else None,
            )
            for vuln in vulns
        ]
        vulnerabilities.extend(vuln_list)
        components.append(c)

    return Bom(components=components, vulnerabilities=vulnerabilities)


def _component_properties(
    dep: service.Dependency, outcome: list[service.VulnerabilityResult]
) -> list[Property]:
    properties = [
        Property(name="pip-audit:status", value=result_status(outcome).value),
    ]
    service_name = getattr(outcome, "service", None)
    if service_name:
        properties.append(Property(name="pip-audit:service", value=str(service_name)))

    identity = identity_dict(dep)
    if identity is not None:
        for key in (
            "source",
            "location",
            "location_kind",
            "source_url",
            "artifact_digest",
            "vcs_commit",
        ):
            value = identity.get(key)
            if value:
                properties.append(
                    Property(
                        name=f"pip-audit:{key.replace('_', '-')}",
                        value=str(value),
                    )
                )
        if identity.get("editable"):
            properties.append(Property(name="pip-audit:editable", value="true"))
        unverified = identity.get("unverified") or []
        if unverified:
            properties.append(
                Property(name="pip-audit:unverified", value=",".join(str(v) for v in unverified))
            )

    if dep.is_skipped():
        properties.append(
            Property(
                name="pip-audit:skip-reason",
                value=cast(service.SkippedDependency, dep).skip_reason,
            )
        )

    evidence = result_evidence(outcome)
    if evidence:
        properties.append(Property(name="pip-audit:evidence", value="; ".join(evidence)))
    error = getattr(outcome, "error", None)
    if error:
        properties.append(Property(name="pip-audit:error", value=str(error)))
    return properties


def _vulnerability_properties(vuln: service.VulnerabilityResult) -> list[Property]:
    properties = [
        Property(name="pip-audit:applicability", value=vuln.applicability),
    ]
    if vuln.service:
        properties.append(Property(name="pip-audit:service", value=vuln.service))
    if vuln.identity_scope:
        properties.append(Property(name="pip-audit:identity-scope", value=vuln.identity_scope))
    if vuln.evidence_limitations:
        properties.append(
            Property(
                name="pip-audit:evidence-limitations",
                value="; ".join(vuln.evidence_limitations),
            )
        )
    return properties


class CycloneDxFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results using CycloneDX.
    The container format used by CycloneDX can be additionally configured.
    """

    @enum.unique
    class InnerFormat(enum.Enum):
        """
        Valid container formats for CycloneDX.
        """

        Json = output.OutputFormat.JSON
        Xml = output.OutputFormat.XML

    def __init__(self, inner_format: CycloneDxFormat.InnerFormat):
        """
        Create a new `CycloneDxFormat`.

        `inner_format` determines the container format used by CycloneDX.
        """

        self._inner_format = inner_format

    @property
    def is_manifest(self) -> bool:
        """
        See `VulnerabilityFormat.is_manifest`.
        """
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """
        Returns a CycloneDX formatted string for a given mapping of dependencies to vulnerability
        results.

        See `VulnerabilityFormat.format`.
        """
        if fixes:
            logger.warning("--fix output is unsupported by CycloneDX formats")

        bom = _pip_audit_result_to_bom(result)
        formatter = output.make_outputter(
            bom=bom,
            output_format=self._inner_format.value,
            schema_version=output.SchemaVersion.V1_4,
        )

        return formatter.output_as_string()
