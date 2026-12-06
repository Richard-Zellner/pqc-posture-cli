# NIST Post-Quantum Cryptography (PQC) Migration Checklist

Quick operational checklist aligned with NIST PQC standards and CNSA 2.0 / NIST IR 8547 transition windows.

## Standardized Algorithms

| Purpose | Standard | Algorithm | Replaces |
| --- | --- | --- | --- |
| Key Encapsulation (KEM) | **FIPS 203** | **ML-KEM** (Kyber) | RSA key transport, ECDH, DH |
| Digital Signatures (Lattice) | **FIPS 204** | **ML-DSA** (Dilithium) | RSA signatures, ECDSA, EdDSA |
| Digital Signatures (Stateless Hash) | **FIPS 205** | **SLH-DSA** (SPHINCS+) | Long-lived firmware / root signing |

## Phased Triage Order

1. **P0 — Classically Broken (Immediate):** Remove MD5, SHA-1 signatures, DES/3DES, RC4, and RSA `< 2048` bits.
2. **P1 — Harvest-Now, Decrypt-Later (HNDL) Confidentiality:** Enable hybrid key exchange (`X25519MLKEM768`) on TLS 1.3 ingress, VPNs, and long-lived encrypted archives.
3. **P2 — Authentication & Signing Staging:** Inventory code-signing, JWT/OAuth keys, SSH host/user keys, and WebPKI certificates; verify crypto-agility and key/signature size budgets (e.g., JWT header/cookie/MTU limits).
4. **Continuous CBOM & CI Enforcement:** Run `pqc-posture-cli --format sarif --fail-on p0` in CI to prevent regressions.
