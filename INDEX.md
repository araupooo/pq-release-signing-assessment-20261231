# Claim-to-Evidence Index

| Claim | Primary source | Script | Raw log |
|---|---|---|---|
| ML-DSA sizes | FIPS 204 https://csrc.nist.gov/pubs/fips/204/final | check_signing.py MLDSA | logs/run.log |
| SLH-DSA sizes | FIPS 205 https://csrc.nist.gov/pubs/fips/205/final | check_signing.py SLHDSA | logs/run.log |
| Hybrid requires both | REPORT.md | classical_only_downgrade/pq_only | logs/run.log |
| Rollback rejected | REPORT.md | rollback_* | logs/run.log |
| Tamper rejected | REPORT.md | tampered_artifact_hash | logs/run.log |

Files: README.md REPORT.md THREAT_MODEL.md INDEX.md check_signing.py logs/run.log
Reproduce: python3 check_signing.py
