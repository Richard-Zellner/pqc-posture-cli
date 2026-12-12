# Post-quantum migration checklist

We use this checklist to turn inventory findings into migration tests. A clean scan cannot establish protocol negotiation, implementation correctness, compliance or module validation.

## Identify the algorithm and its role

| Purpose | Final standard | Parameter sets | Earlier submission |
| --- | --- | --- | --- |
| Key establishment | [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) | 512, 768, 1024 | Kyber |
| Lattice signatures | [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) | 44, 65, 87 | Dilithium |
| Hash-based signatures | [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) | SHA2 or SHAKE with 128s, 128f, 192s, 192f, 256s or 256f | SPHINCS+ |

1. Record the owner, data lifetime, implementation, version, algorithm, parameter set, protocol and location. Check whether a dependency is used. Verify compatibility before migrating pre-standard keys, signatures or wire formats.
2. Match exact parameter sets against the [NIST object identifier register](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration). For example, SLH-DSA-SHA2-192s uses `2.16.840.1.101.3.4.3.22`. The suffix `.24` identifies SHA2-256s. A TLS group name can identify a KEM component. The KEM OID describes that component alone.
3. Track [HQC selection](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/selected-algorithms) separately. The CLI records a design target for explicit HQC variants and leaves their standardized category and OID unset.

## Check what static evidence leaves open

- **WireGuard** mixes an optional preshared key into its existing exchange. We retain the Curve25519 finding even when a file mentions Rosenpass. Confirm key distribution and rotation for each peer from non-sensitive operational records. Handshake times show activity only. Keep keys and peer identifiers out of logs and tickets. See the [WireGuard protocol](https://www.wireguard.com/protocol/).
- **Stateful signing** requires special controls. We flag LMS, HSS, XMSS and XMSSMT references for review under [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final). Confirm the exact profile and how the signer prevents one-time key reuse after failover or recovery.
- **Security categories** describe parameter sets. For ML-DSA-44, the nominal category of 2 drops to 1 when the approved random bit generator provides less than 192 bits of security. See [NIST IR 8547, table 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23).

## Plan the work

- **P0**. Investigate weak keys, deprecated digests and old TLS versions now. Verify the actual use before changing production.
- **P1**. Prioritize possible harvest-now, decrypt-later exposure for long-lived secrets. For TLS 1.3, test a supported hybrid group such as `X25519MLKEM768` from [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). Record the group negotiated with representative clients, including fallback and edge-to-origin hops. For [OpenSSH](https://www.openssh.org/pq.html), check the negotiated key exchange separately from host authentication. Review VPN protocols, key wrapping and stored data with their respective vendors.
- **P2**. Inventory signing and verification paths, including certificates, JWTs, firmware and software updates. Test signature sizes, verifier interoperability and trust-anchor rollover. A signing key alone does not expose previously recorded sessions.
- **Review**. Confirm the version, parameter set and use of each ambiguous reference or draft. A **P3** algorithm finding describes the primitive. A hybrid TLS observation applies to a single session. Neither indicates deployment-wide protection.
- **Recheck**. Record the before and after evidence, compatibility exceptions and rollback plan. Compare inventories in CI. Validate exports against the [CycloneDX 1.6 schema](https://cyclonedx.org/docs/1.6/json/). The built-in checks cover selected fields, catalog consistency and path hygiene.

## Choose a timeline

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) calls for deprecating vulnerable public-key algorithms after 2030 and disallowing them after 2035 under NIST guidance. Other rules can require earlier action. The default `--regime general` keeps deadlines separate from the data lifetime and migration duration you provide.

Use `--regime federal` to display the milestones for covered US federal high-value assets and high-impact systems outside national security systems. [Executive Order 14412, section 3](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks) sets the end of 2030 for key establishment and the end of 2031 for signatures. Check [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf) and contract terms for your scope.
