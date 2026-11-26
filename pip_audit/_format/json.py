"""
Functionality for formatting vulnerability results as an array of JSON objects.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pip_audit._fix as fix
import pip_audit._service as service

from .interface import (
    VulnerabilityFormat,
    identity_dict,
    is_enriched,
    result_evidence,
    result_status,
)


class JsonFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as an array of
    JSON objects.
    """

    def __init__(self, output_desc: bool, output_aliases: bool):
        """
        Create a new `JsonFormat`.

        `output_desc` is a flag to determine whether descriptions for each vulnerability should be
        included in the output as they can be quite long and make the output difficult to read.

        `output_aliases` is a flag to determine whether aliases (such as CVEs) for each
        vulnerability should be included in the output.
        """
        self.output_desc = output_desc
        self.output_aliases = output_aliases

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
        Returns a JSON formatted string for a given mapping of dependencies to vulnerability
        results.

        See `VulnerabilityFormat.format`.
        """
        output_json = {
            "dependencies": [self._format_dep(dep, vulns) for dep, vulns in result.items()],
            "fixes": [self._format_fix(f) for f in fixes],
        }
        return json.dumps(output_json)

    def _format_dep(
        self, dep: service.Dependency, vulns: list[service.VulnerabilityResult]
    ) -> dict[str, Any]:
        enriched = is_enriched(dep, vulns)
        if dep.is_skipped():
            dep = cast(service.SkippedDependency, dep)
            output = {
                "name": dep.canonical_name,
                "skip_reason": dep.skip_reason,
            }
            if enriched:
                output["status"] = result_status(vulns).value
                raw_version = getattr(dep, "raw_version", None)
                if raw_version is not None:
                    output["version"] = raw_version
                service_name = getattr(vulns, "service", None)
                if service_name:
                    output["service"] = service_name
                identity = identity_dict(dep)
                if identity is not None:
                    output["identity"] = identity
                evidence = result_evidence(vulns)
                if evidence:
                    output["evidence"] = list(evidence)
                error = getattr(vulns, "error", None)
                if error:
                    output["error"] = error
            return output

        dep = cast(service.ResolvedDependency, dep)
        output = {
            "name": dep.canonical_name,
            "version": str(dep.version),
            "vulns": [self._format_vuln(vuln, enriched=enriched) for vuln in vulns],
        }
        if enriched:
            output["status"] = result_status(vulns).value
            service_name = getattr(vulns, "service", None)
            if service_name:
                output["service"] = service_name
            identity = identity_dict(dep)
            if identity is not None:
                output["identity"] = identity
            evidence = result_evidence(vulns)
            if evidence:
                output["evidence"] = list(evidence)
            error = getattr(vulns, "error", None)
            if error:
                output["error"] = error
        return output

    def _format_vuln(
        self, vuln: service.VulnerabilityResult, *, enriched: bool = False
    ) -> dict[str, Any]:
        vuln_json = {
            "id": vuln.id,
            "fix_versions": [str(version) for version in vuln.fix_versions],
        }
        if self.output_aliases:
            vuln_json["aliases"] = list(vuln.aliases)
        if self.output_desc:
            vuln_json["description"] = vuln.description
        if enriched:
            vuln_json["service"] = vuln.service
            vuln_json["applicability"] = vuln.applicability
            vuln_json["identity_scope"] = vuln.identity_scope
            vuln_json["evidence_limitations"] = list(vuln.evidence_limitations)
        return vuln_json

    def _format_fix(self, fix_version: fix.FixVersion) -> dict[str, Any]:
        if fix_version.is_skipped():
            fix_version = cast(fix.SkippedFixVersion, fix_version)
            return {
                "name": fix_version.dep.canonical_name,
                "version": str(fix_version.dep.version),
                "skip_reason": fix_version.skip_reason,
            }
        fix_version = cast(fix.ResolvedFixVersion, fix_version)
        return {
            "name": fix_version.dep.canonical_name,
            "old_version": str(fix_version.dep.version),
            "new_version": str(fix_version.version),
        }
