"""Independent local metadata and fake-service identity checks."""
import json, pathlib, tempfile, unittest
from unittest.mock import patch
from packaging.version import Version
from pip_audit._dependency_source import PipSource
from pip_audit._audit import Auditor, AuditOptions
from pip_audit._service import VulnerabilityService, QueryResult, QueryStatus, VulnerabilityResult
from pip_audit._format import JsonFormat, ColumnsFormat, CycloneDxFormat

class LocalService(VulnerabilityService):
    def __init__(self, fail=False):self.calls=[];self.fail=fail
    def query(self,spec):
        self.calls.append(spec)
        if self.fail and spec.canonical_name=='broken-service':raise TimeoutError('synthetic timeout')
        return spec,QueryResult([VulnerabilityResult(id='DEMO-1',description='offline fixture',fix_versions=[],aliases=set())],status=QueryStatus.MATCHED,service=self.name)

class Checks(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)
    def dist(self,folder='one',name='shared',version='1.0',direct=None):
        d=self.root/(folder+'.dist-info');d.mkdir();(d/'METADATA').write_text('Metadata-Version: 2.1\n'+('Name: '+name+'\n' if name is not None else '')+'Version: '+version+'\n',encoding='utf8')
        if direct is not None:(d/'direct_url.json').write_text(json.dumps(direct),encoding='utf8')
        return d
    def source(self):return PipSource(paths=[self.root])
    def collect(self):
        with patch('pip_audit._dependency_source.pip.pip_api.installed_distributions',return_value={}):return list(self.source().collect())
    def audit(self,service,cache=None):
        with patch('pip_audit._dependency_source.pip.pip_api.installed_distributions',return_value={}):return dict(Auditor(service,AuditOptions(cache_dir=cache)).audit(self.source()))
    def test_two_installations_stay_separate_through_formats(self):
        self.dist('alpha');self.dist('beta');s=LocalService();result=self.audit(s)
        self.assertEqual(len(result),2);self.assertEqual(len(s.calls),2)
        doc=json.loads(JsonFormat(False,False).format(result,[]));self.assertEqual(len(doc['dependencies']),2)
        text=ColumnsFormat(False,False).format(result,[]);self.assertIn('alpha.dist-info',text);self.assertIn('beta.dist-info',text)
        bom=json.loads(CycloneDxFormat(CycloneDxFormat.InnerFormat.Json).format(result,[]));self.assertEqual(len(bom['components']),2)
        self.assertEqual(len({x['bom-ref'] for x in bom['components']}),2)
    def test_partial_service_failure_is_preserved(self):
        self.dist('alpha',name='healthy');self.dist('beta',name='broken-service');result=self.audit(LocalService(True))
        states={d.canonical_name:r.status for d,r in result.items()};self.assertEqual(states,{'healthy':QueryStatus.MATCHED,'broken-service':QueryStatus.QUERY_FAILED})
    def test_cold_warm_identity_results_match(self):
        self.dist('alpha');self.dist('beta');s=LocalService();cold=self.audit(s,self.root/'cache');calls=len(s.calls);warm=self.audit(s,self.root/'cache')
        self.assertEqual(cold,warm);self.assertEqual(len(s.calls),calls)
        self.assertEqual({d.location:r.status for d,r in cold.items()},{d.location:r.status for d,r in warm.items()})
    def test_private_pinned_fork_keeps_generic_risk(self):
        self.dist(direct={'url':'https://example.invalid/private/repo','vcs_info':{'vcs':'git','commit_id':'a'*40}})
        result=self.audit(LocalService());self.assertEqual(len(result),1)
        outcome=next(iter(result.values()));self.assertEqual(outcome.status,QueryStatus.MATCHED);self.assertTrue(outcome[0].evidence_limitations)
    def test_missing_name_is_marked_unverified(self):
        self.dist('fallback-1.0',name=None);dep=self.collect()[0];self.assertIn('name',dep.unverified)
    def test_malformed_direct_url_is_not_recorded_as_known_index(self):
        d=self.dist();(d/'direct_url.json').write_text('{broken',encoding='utf8');dep=self.collect()[0]
        self.assertIn('source',dep.unverified)
    def test_git_symbolic_revision_is_not_an_immutable_commit(self):
        self.dist(direct={'url':'https://example.invalid/private/repo','vcs_info':{'vcs':'git','commit_id':'main'}})
        s=LocalService();outcome=next(iter(self.audit(s).values()));self.assertEqual(outcome.status,QueryStatus.INDETERMINATE);self.assertEqual(len(s.calls),0)

if __name__=='__main__':unittest.main(verbosity=2)
