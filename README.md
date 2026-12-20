# `storage-replica-verifier`

Read-only storage headroom guardrail checker and replica ledger auditor. Grid-governed (zero hardcoded numeric literals in runtime logic) and MIT-licensed.

```bash
pip install -e .
storage-replica-verifier --mounts / /tmp --ledger-json ledger.json
pytest -q
```
