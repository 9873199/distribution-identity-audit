"""
Vulnerability service interfaces and implementations for `pip-audit`.
"""

from .esms import EcosystemsService
from .interface import (
    APPLICABILITY_EXACT_IDENTITY,
    APPLICABILITY_NAME_VERSION,
    ConnectionError,
    Dependency,
    DependencyIdentity,
    QueryResult,
    QueryStatus,
    ResolvedDependency,
    ServiceError,
    SkippedDependency,
    SourceCategory,
    VulnerabilityResult,
    VulnerabilityService,
)
from .osv import OsvService
from .pypi import PyPIService

__all__ = [
    "APPLICABILITY_EXACT_IDENTITY",
    "APPLICABILITY_NAME_VERSION",
    "EcosystemsService",
    "ConnectionError",
    "Dependency",
    "DependencyIdentity",
    "QueryResult",
    "QueryStatus",
    "ResolvedDependency",
    "ServiceError",
    "SkippedDependency",
    "SourceCategory",
    "VulnerabilityResult",
    "VulnerabilityService",
    "OsvService",
    "PyPIService",
]
