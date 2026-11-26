import unittest
from contract_checks_r2 import Checks

checks=[('test_two_installations_stay_separate_through_formats', 'Two copies stay separate in all reports'), ('test_partial_service_failure_is_preserved', 'Partial service failure stays visible'), ('test_cold_warm_identity_results_match', 'Cold and warm cache results agree'), ('test_private_pinned_fork_keeps_generic_risk', 'Private fork keeps the advisory warning'), ('test_malformed_direct_url_is_not_recorded_as_known_index', 'Broken source metadata stays unverified'), ('test_missing_name_is_marked_unverified', 'Missing package name stays unverified'), ('test_git_symbolic_revision_is_not_an_immutable_commit', 'A branch name is not a fixed commit')]
print("Local contract checks")
print("Synthetic inputs; no external service is contacted.")
print()
passed=0
for name,label in checks:
    result=unittest.TestResult()
    Checks(name).run(result)
    ok=result.wasSuccessful()
    passed+=int(ok)
    print(("PASS  " if ok else "FAIL  ")+label,flush=True)
print()
print("Passed:",passed,"  Failed:",len(checks)-passed)
print("Failures above are the observed program behavior.")
raise SystemExit(0 if passed==len(checks) else 1)
