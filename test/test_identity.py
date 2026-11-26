from __future__ import annotations

import json
from pathlib import Path

import pretend  # type: ignore
import pytest
from packaging.version import Version

import pip_audit._cli
from pip_audit._audit import AuditOptions, Auditor, merge_query_results
from pip_audit._cache import identity_cache_key, scoped_url
from pip_audit._dependency_source import PipSource, PyLockSource
from pip_audit._format import ColumnsFormat, CycloneDxFormat, JsonFormat
from pip_audit._service import (
    QueryResult,
    QueryStatus,
    ResolvedDependency,
    SkippedDependency,
    SourceCategory,
    VulnerabilityResult,
    VulnerabilityService,
)


def _dist_info(
    root: Path,
    name: str,
    version: str,
    *,
    direct_url: dict | None = None,
    directory: str | None = None,
) -> Path:
    dirname = directory or f"{name.replace('-', '_')}-{version}.dist-info"
    path = root / dirname
    path.mkdir(parents=True)
    (path / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8"
    )
    if direct_url is not None:
        (path / "direct_url.json").write_text(json.dumps(direct_url), encoding="utf-8")
    return path


class RecordingService(VulnerabilityService):
    def __init__(self, results: dict[str, list[VulnerabilityResult]] | None = None):
        self.calls: list[str] = []
        self._results = results or {}

    def query(self, spec):
        self.calls.append(spec.canonical_name)
        if spec.canonical_name in self._results:
            return spec, QueryResult(
                self._results[spec.canonical_name],
                status=QueryStatus.MATCHED,
                service=self.name,
            )
        return spec, QueryResult([], status=QueryStatus.NO_MATCH, service=self.name)


class TimeoutService(VulnerabilityService):
    def query(self, spec):
        if spec.canonical_name == "timeout":
            raise TimeoutError("simulated timeout")
        return spec, QueryResult(
            [
                VulnerabilityResult(
                    id="VULN-OK",
                    description="ok",
                    fix_versions=[],
                    aliases=set(),
                )
            ],
            status=QueryStatus.MATCHED,
            service=self.name,
        )


def test_pip_duplicate_name_version_keeps_distinct_instances(tmp_path):
    _dist_info(
        tmp_path,
        "foo",
        "1.0",
        direct_url={
            "url": "https://files.pythonhosted.org/packages/foo-1.0-py3-none-any.whl",
            "archive_info": {"hash": "sha256=aaaa"},
        },
        directory="foo-1.0-public.dist-info",
    )
    _dist_info(
        tmp_path,
        "Foo",
        "1.0",
        direct_url={
            "url": "file:///work/foo",
            "dir_info": {"editable": True},
        },
        directory="foo-1.0-private.dist-info",
    )

    deps = list(PipSource(paths=[tmp_path]).collect())
    foos = [dep for dep in deps if dep.canonical_name == "foo"]

    assert len(foos) == 2
    assert {dep.version for dep in foos} == {Version("1.0")}
    assert len({dep.location for dep in foos}) == 2
    assert len(set(foos)) == 2

    sources = {dep.source for dep in foos}
    assert SourceCategory.PUBLIC_INDEX.value in sources
    assert SourceCategory.EDITABLE.value in sources

    public = next(dep for dep in foos if dep.source == SourceCategory.PUBLIC_INDEX.value)
    assert public.artifact_digest == "sha256:aaaa"
    assert "artifact-digest" not in public.unverified


def test_pip_invalid_version_and_unpinned_vcs_are_indeterminate(tmp_path):
    _dist_info(tmp_path, "broken", "1.0-ubuntu0.21.04.1")
    _dist_info(
        tmp_path,
        "vcsfoo",
        "1.0",
        direct_url={
            "url": "https://github.com/acme/vcsfoo",
            "vcs_info": {"vcs": "git", "requested_revision": "main"},
        },
    )

    deps = list(PipSource(paths=[tmp_path]).collect())
    broken = next(dep for dep in deps if dep.canonical_name == "broken")
    vcs = next(dep for dep in deps if dep.canonical_name == "vcsfoo")

    assert isinstance(broken, SkippedDependency)
    assert broken.raw_version == "1.0-ubuntu0.21.04.1"
    assert broken.location_kind == "install"
    assert "version" in broken.unverified

    assert isinstance(vcs, ResolvedDependency)
    assert vcs.source == SourceCategory.VCS.value
    assert vcs.vcs_commit is None
    assert "vcs-commit" in vcs.unverified

    service = RecordingService()
    outcomes = dict(Auditor(service).audit(PipSource(paths=[tmp_path])))
    broken_outcome = next(v for k, v in outcomes.items() if k.canonical_name == "broken")
    vcs_outcome = next(v for k, v in outcomes.items() if k.canonical_name == "vcsfoo")

    assert broken_outcome.status is QueryStatus.INDETERMINATE
    assert vcs_outcome.status is QueryStatus.INDETERMINATE
    # Neither an invalid version nor an unpinned VCS checkout is sent to the
    # public service as if it were a public release.
    assert service.calls == []


def _identity_dep(location: str, source: str, *, digest: str | None = None):
    return ResolvedDependency(
        name="shared",
        version=Version("2.0"),
        location=location,
        location_kind="install",
        source=source,
        artifact_digest=digest,
        unverified=frozenset() if digest else frozenset({"artifact-digest"}),
    )


def test_audit_keeps_same_name_instances_separate_and_marks_evidence():
    public = _identity_dep("/site/public/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:pub")
    private = _identity_dep(
        "/site/private/shared-2.0.dist-info",
        SourceCategory.DIRECTORY.value,
        digest="sha256:priv",
    )

    class ConflictService(VulnerabilityService):
        def query(self, spec):
            if spec.location == public.location:
                return spec, QueryResult(
                    [
                        VulnerabilityResult(
                            id="PUBLIC-1",
                            description="public advisory",
                            fix_versions=[Version("2.1")],
                            aliases=set(),
                        )
                    ],
                    status=QueryStatus.MATCHED,
                    service=self.name,
                )
            return spec, QueryResult([], status=QueryStatus.NO_MATCH, service=self.name)

    class Source:
        def collect(self):
            yield public
            yield private

    outcomes = list(Auditor(ConflictService()).audit(Source()))
    assert len(outcomes) == 2

    by_location = {dep.location: outcome for dep, outcome in outcomes}
    public_outcome = by_location[public.location]
    private_outcome = by_location[private.location]

    assert public_outcome.status is QueryStatus.MATCHED
    assert public_outcome[0].applicability == "name-version"
    assert public_outcome[0].identity_scope is not None
    assert any("name and version only" in note for note in public_outcome[0].evidence_limitations)

    # A public "no match" cannot be treated as proof that a directory
    # dependency with different provenance is safe.
    assert private_outcome.status is QueryStatus.INDETERMINATE
    assert any("not evidence of safety" in note for note in private_outcome.evidence)


def test_partial_service_failure_keeps_other_results():
    good = ResolvedDependency(
        name="good",
        version=Version("1.0"),
        location="/site/good-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
        artifact_digest="sha256:good",
    )
    bad = ResolvedDependency(
        name="timeout",
        version=Version("1.0"),
        location="/site/timeout-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
        artifact_digest="sha256:bad",
    )

    class Source:
        def collect(self):
            yield good
            yield bad

    outcomes = dict(Auditor(TimeoutService()).audit(Source()))
    assert outcomes[good].status is QueryStatus.MATCHED
    assert outcomes[bad].status is QueryStatus.QUERY_FAILED
    assert "simulated timeout" in (outcomes[bad].error or "")


def test_merge_query_results_uses_service_and_identity_scope():
    first = _identity_dep("/site/a/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:a")
    second = _identity_dep("/site/b/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:b")

    merged = merge_query_results(
        iter(
            [
                (first, QueryResult([], status=QueryStatus.NO_MATCH, service="pypi")),
                (second, QueryResult([], status=QueryStatus.NO_MATCH, service="pypi")),
                (first, QueryResult([], status=QueryStatus.NO_MATCH, service="osv")),
            ]
        )
    )

    assert len(merged) == 3
    assert ("pypi", first.identity.fingerprint()) in merged
    assert ("pypi", second.identity.fingerprint()) in merged
    assert ("osv", first.identity.fingerprint()) in merged


def test_cache_key_is_service_and_identity_scoped_and_stable():
    first = _identity_dep("/site/a/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:a")
    second = _identity_dep("/site/b/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:b")

    pypi_first = identity_cache_key("pypi", first)
    pypi_second = identity_cache_key("pypi", second)
    osv_first = identity_cache_key("osv", first)

    assert pypi_first == identity_cache_key("pypi", first)  # cold/warm stability
    assert pypi_first != pypi_second
    assert pypi_first != osv_first
    assert "pip_audit_identity=" in scoped_url("https://example.test/query", "pypi", first)


def test_result_cache_is_identity_scoped_and_makes_warm_runs_consistent(tmp_path):
    first = _identity_dep("/site/a/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:a")
    second = _identity_dep("/site/b/shared-2.0.dist-info", SourceCategory.PUBLIC_INDEX.value, digest="sha256:b")

    class CountingService(VulnerabilityService):
        def __init__(self):
            self.calls = []

        def query(self, spec):
            self.calls.append(spec.location)
            return spec, QueryResult(
                [
                    VulnerabilityResult(
                        id=f"VULN-{spec.location}",
                        description="cached",
                        fix_versions=[],
                        aliases=set(),
                    )
                ],
                status=QueryStatus.MATCHED,
                service=self.name,
            )

    class Source:
        def collect(self):
            yield first
            yield second

    service = CountingService()
    options = AuditOptions(cache_dir=tmp_path)
    cold = dict(Auditor(service, options).audit(Source()))
    warm = dict(Auditor(service, options).audit(Source()))

    # Two distinct identities require two cold queries; the warm run is fully
    # served from the service/identity-scoped cache.
    assert len(service.calls) == 2
    assert len(cold) == 2
    assert set(cold) == set(warm)
    assert {dep: list(outcome) for dep, outcome in cold.items()} == {
        dep: list(outcome) for dep, outcome in warm.items()
    }


def test_local_pylock_retains_duplicate_and_source_identity(tmp_path):
    lock = tmp_path / "pylock.toml"
    lock.write_text(
        """
lock-version = "1.0"
packages = [
  {name = "foo", version = "1.0", archive = {url = "https://files.pythonhosted.org/packages/foo.whl", hash = "sha256=aaa"}},
  {name = "foo", version = "1.0", archive = {url = "https://packages.internal.example/foo.whl", hash = "sha256=bbb"}},
  {name = "broken", version = "1.0-ubuntu0.21.04.1", archive = {url = "https://files.pythonhosted.org/packages/broken.whl", hash = "sha256=ccc"}},
  {name = "vcsfoo", version = "2.0", vcs = {type = "git", url = "https://github.com/acme/vcsfoo", requested_revision = "main"}},
  {name = "dirfoo", version = "3.0", directory = {path = ".", editable = true}},
]
""",
        encoding="utf-8",
    )

    deps = list(PyLockSource([lock]).collect())
    foos = [dep for dep in deps if dep.canonical_name == "foo"]
    broken = next(dep for dep in deps if dep.canonical_name == "broken")
    vcs = next(dep for dep in deps if dep.canonical_name == "vcsfoo")
    directory = next(dep for dep in deps if dep.canonical_name == "dirfoo")

    assert len(foos) == 2
    assert len(set(foos)) == 2
    assert len({dep.location for dep in foos}) == 2
    assert {dep.source for dep in foos} == {
        SourceCategory.PUBLIC_INDEX.value,
        SourceCategory.URL.value,
    }
    assert {dep.artifact_digest for dep in foos} == {"sha256:aaa", "sha256:bbb"}
    assert all(dep.location_kind == "lock" for dep in deps)

    assert isinstance(broken, SkippedDependency)
    assert broken.raw_version == "1.0-ubuntu0.21.04.1"

    assert isinstance(vcs, ResolvedDependency)
    assert vcs.source == SourceCategory.VCS.value
    assert vcs.vcs_commit is None
    assert "vcs-commit" in vcs.unverified

    assert isinstance(directory, ResolvedDependency)
    assert directory.source == SourceCategory.EDITABLE.value
    assert directory.editable
    assert {"version", "artifact-digest"} <= directory.unverified


def test_pylock_wheels_capture_public_artifact_identity(asset):
    deps = list(PyLockSource([asset("pylock.basic.toml")]).collect())
    attrs = next(dep for dep in deps if dep.canonical_name == "attrs")

    assert isinstance(attrs, ResolvedDependency)
    assert attrs.source == SourceCategory.PUBLIC_INDEX.value
    assert attrs.location_kind == "lock"
    assert attrs.artifact_digest == (
        "sha256:c75a69e28a550a7e93789579c22aa26b0f5b83b75dc4e08fe092980051e1090a"
    )


def _format_fixture():
    public = ResolvedDependency(
        name="shared",
        version=Version("2.0"),
        location="/site/public/shared-2.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
        artifact_digest="sha256:pub",
    )
    private = ResolvedDependency(
        name="shared",
        version=Version("2.0"),
        location="/site/private/shared-2.0.dist-info",
        location_kind="install",
        source=SourceCategory.DIRECTORY.value,
    )
    failed = ResolvedDependency(
        name="failed",
        version=Version("1.0"),
        location="/site/failed-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
    )

    result = {
        public: QueryResult(
            [
                VulnerabilityResult(
                    id="VULN-1",
                    description="matched advisory",
                    fix_versions=[Version("2.1")],
                    aliases={"CVE-1"},
                    applicability="name-version",
                    identity_scope="fake:PyPI:shared==2.0",
                    evidence_limitations=("public name/version only",),
                )
            ],
            status=QueryStatus.MATCHED,
            service="fake",
        ),
        private: QueryResult(
            [],
            status=QueryStatus.INDETERMINATE,
            service="fake",
            evidence=("provenance differs",),
        ),
        failed: QueryResult(
            [],
            status=QueryStatus.QUERY_FAILED,
            service="fake",
            error="simulated timeout",
        ),
    }
    return public, private, failed, result


def test_json_output_preserves_identity_and_statuses():
    public, private, failed, result = _format_fixture()

    output = JsonFormat(True, True).format(result, [])
    data = json.loads(output)
    deps = {dep["name"] + ":" + dep["identity"]["location"]: dep for dep in data["dependencies"]}

    assert len(data["dependencies"]) == 3
    pub = deps[f"shared:{public.location}"]
    priv = deps[f"shared:{private.location}"]
    bad = next(dep for dep in data["dependencies"] if dep["name"] == "failed")

    assert pub["status"] == "matched"
    assert priv["status"] == "indeterminate"
    assert bad["status"] == "query-failed"
    assert pub["identity"]["artifact_digest"] == "sha256:pub"
    assert priv["identity"]["source"] == "directory"
    assert pub["vulns"][0]["applicability"] == "name-version"
    assert pub["vulns"][0]["evidence_limitations"] == ["public name/version only"]


def test_text_and_cyclonedx_output_preserve_identity_and_statuses():
    public, private, failed, result = _format_fixture()

    columns = ColumnsFormat(False, True).format(result, [])
    assert public.location in columns
    assert private.location in columns
    assert "matched" in columns
    assert "indeterminate" in columns
    assert "query-failed" in columns

    cdx = json.loads(
        CycloneDxFormat(inner_format=CycloneDxFormat.InnerFormat.Json).format(result, [])
    )
    components = cdx["components"]
    assert len({component["bom-ref"] for component in components}) == 3
    assert len(components) == 3

    shared_components = [c for c in components if c["name"] == "shared"]
    assert len(shared_components) == 2
    assert {c["bom-ref"] for c in shared_components} == {
        component["bom-ref"] for component in shared_components
    }

    property_names = {
        prop["name"]
        for component in components
        for prop in component.get("properties", [])
    }
    assert "pip-audit:status" in property_names
    assert "pip-audit:source" in property_names
    assert "pip-audit:location" in property_names

    vuln = cdx["vulnerabilities"][0]
    vuln_props = {prop["name"]: prop.get("value") for prop in vuln.get("properties", [])}
    assert vuln_props["pip-audit:applicability"] == "name-version"
    assert vuln_props["pip-audit:evidence-limitations"] == "public name/version only"


def test_cli_partial_failure_exits_nonzero(monkeypatch, capsys):
    good = ResolvedDependency(
        name="good",
        version=Version("1.0"),
        location="/site/good-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
    )
    bad = ResolvedDependency(
        name="bad",
        version=Version("1.0"),
        location="/site/bad-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
    )

    results = [
        (
            good,
            QueryResult(
                [
                    VulnerabilityResult(
                        id="VULN-1",
                        description="one",
                        fix_versions=[],
                        aliases=set(),
                    )
                ],
                status=QueryStatus.MATCHED,
                service="fake",
            ),
        ),
        (
            bad,
            QueryResult(
                [],
                status=QueryStatus.QUERY_FAILED,
                service="fake",
                error="simulated timeout",
            ),
        ),
    ]

    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)
    monkeypatch.setattr(pip_audit._cli, "PyPIService", lambda *a, **kw: pretend.stub())
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        lambda *a, **kw: pretend.stub(audit=lambda source: results),
    )

    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(["--progress-spinner", "off"]),
    )

    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()

    assert exc.value.code == 1
    assert "could not be audited" in capsys.readouterr().err


def test_cli_query_failure_without_vulns_exits_nonzero(monkeypatch, capsys):
    bad = ResolvedDependency(
        name="bad",
        version=Version("1.0"),
        location="/site/bad-1.0.dist-info",
        location_kind="install",
        source=SourceCategory.PUBLIC_INDEX.value,
    )
    results = [
        (
            bad,
            QueryResult(
                [],
                status=QueryStatus.QUERY_FAILED,
                service="fake",
                error="simulated timeout",
            ),
        )
    ]

    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)
    monkeypatch.setattr(pip_audit._cli, "PyPIService", lambda *a, **kw: pretend.stub())
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        lambda *a, **kw: pretend.stub(audit=lambda source: results),
    )

    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(["--progress-spinner", "off"]),
    )

    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()

    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "No known vulnerabilities found" in captured.err
    assert "could not be audited" in captured.err
