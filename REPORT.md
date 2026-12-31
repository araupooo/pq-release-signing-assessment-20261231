# Post-Quantum Release Signing Assessment

## Primary sources
- NIST FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- RFC 8032 Ed25519: https://www.rfc-editor.org/rfc/rfc8032

## Comparison (checked in logs/run.log)
ML-DSA-44/65/87 signatures are 2420/3309/4627 bytes with public keys 1312/1952/2592 bytes (FIPS 204). SLH-DSA-SHA2 signatures range 7856 (128s) to 49856 (256f) bytes with tiny 32-64 byte public keys (FIPS 205); s variants sign slower/smaller, f variants faster/larger. ML-DSA is the practical default for frequent release signing; SLH-DSA is a conservative hash-based fallback for root/offline keys where signature size is tolerable and assumptions should differ from lattice schemes.

## Design
Hybrid manifest: canonical JSON {artifact, version (monotonic integer), sha256} signed by BOTH Ed25519 and ML-DSA-65; verifier requires both, artifact hash match, and version strictly greater than installed. Rollback/equal versions, classical-only downgrade, PQ-only, and tampered hash are rejected in check_signing.py cases. Key rotation via a signed key-list with its own monotonic epoch; root key offline, SLH-DSA for root, ML-DSA for online release keys; transparency log / countersigning recommended.

## Threat model
Downgrade (strip PQ sig) -> require both. Rollback (replay old signed release) -> monotonic version + epoch stored in tamper-evident state. Key compromise -> offline root, rotation, revocation epoch. Stateful hash misuse: SLH-DSA is stateless (unlike XMSS/LMS), avoiding state-reuse failure; still protect keys. Implementation side channels/RNG: use validated libraries, hedged signing where specified.

## Claim-to-evidence index
| Claim | Source | Script case | Log |
|---|---|---|---|
| ML-DSA sizes | FIPS 204 | MLDSA table | logs/run.log |
| SLH-DSA sizes | FIPS 205 | SLHDSA table | logs/run.log |
| Hybrid requires both signatures | Design above | classical_only_downgrade, pq_only | logs/run.log |
| Rollback rejected | Design above | rollback_equal_version, rollback_older | logs/run.log |
| Tampered artifact rejected | Design above | tampered_artifact_hash | logs/run.log |

## Limitations
Script models verification policy with boolean inputs/HMAC stand-in; it does not implement ML-DSA/SLH-DSA or verify production code. Reproduce: python3 check_signing.py
