# Threat Model

| Threat | Mitigation | Evidence |
|---|---|---|
| Downgrade: strip PQ signature | Require BOTH classical and PQ signatures | check_signing.py classical_only_downgrade, pq_only |
| Rollback: replay old signed release | Strictly monotonic version, tamper-evident stored state | rollback_equal_version, rollback_older |
| Tampered artifact | SHA-256 in signed manifest must match | tampered_artifact_hash |
| Key compromise | Offline SLH-DSA root, online ML-DSA keys, rotation epoch, revocation | REPORT.md design |
| Stateful hash misuse | SLH-DSA is stateless per FIPS 205; avoid XMSS/LMS state reuse | FIPS 205 citation in REPORT.md |
| Implementation flaws | Validated libraries, hedged signing, transparency log | REPORT.md limitations |
