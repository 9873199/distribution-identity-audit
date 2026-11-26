# Distribution identity: independent verification

Run against the exact frozen product parent recorded in evidence-map.json. Native session and first user request are unchanged. Only one original native JSONL will be uploaded separately. These reviewer scripts do not modify product code.

Use the Python version and packages recorded in regression-r1/actual-dependencies.txt. From the source checkout set PYTHONPATH to .; run the reviewer script from this verification directory with `python -B contract_checks_r2.py`. Route all temporary directories to a private work directory. No database, index or audit endpoint is contacted. The explicit mock service is offline.

Regressions: 140 passed, 11 skipped. Independent contract checks: 5 passed, 2 failed. Failures are preserved in stderr, not converted to success. Missing Name metadata is inferred from the directory without an unverified-name marker; a Git branch name supplied as commit_id is not rejected as mutable.
