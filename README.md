# pqc-posture-cli

Zero-dependency Node.js CLI for **Post-Quantum Cryptography (PQC)** repository posture scanning, CycloneDX CBOM generation & validation, SARIF 2.1.0 CI reporting, Mosca/HNDL triage, and remediation snippets.

## Capabilities

- **Static Cryptographic Inventory (`--format summary`)**: Scans repositories for classical asymmetric primitives (RSA, ECDSA, ECDH, Ed25519, DH), broken hashes/ciphers (MD5, SHA-1, DES/3DES), and PQC/hybrid readiness (ML-KEM, ML-DSA, SLH-DSA).
- **CycloneDX CBOM (`--format cbom`)**: Emits and validates a CycloneDX Cryptographic Bill of Materials (`cbom-validator.js`) while refusing secret-shaped paths and host-path leakage.
- **Risk Triage & CI Gates (`--format triage`, `--fail-on p0|p1|p2|breakage`)**: Classifies findings into `P0` (classically broken), `P1` (Harvest-Now-Decrypt-Later / HNDL), and `P2` (WebPKI/signature staging) with protocol breakage warnings.
- **SARIF 2.1.0 (`--format sarif`)**: Ready for GitHub Code Scanning uploads.
- **Remediation Snippets (`--format snippets`)**: Outputs validated, copy-ready migration snippets for detected surfaces.

## Quick Start

```bash
node src/cli.js --dir . --format summary
node src/cli.js --dir . --format cbom
node src/cli.js --dir . --format triage
node src/cli.js --dir . --format sarif --out pqc-results.sarif
node src/cli.js --dir . --format snippets
```

## Use a report in CI

At [Quantum Investing](https://quantuminvesting.io/pqc/), we want a report
we can read when a check fails. To save the findings before failing a build,
run the CLI with a threshold and an output file.

```bash
node src/cli.js --dir . --format=sarif --out pqc-results.sarif --fail-on=p0
```

If a finding meets the threshold, the CLI writes the report and exits with
status 1. If an option is missing a value, misspelled or repeated, the CLI
stops before it scans or writes a report. A file left over from a previous
run can still exist. Use a fresh output path for each build.

Both `--fail-on p0` and `--fail-on=p0` work. Run `node src/cli.js --help`
to see the available options without starting a scan.

## NIST PQC Migration Reference & Browser Workbench

- Try the free, browser-local PQC Readiness & CycloneDX 1.6 CBOM Workbench (zero uploads, zero cookies) at [quantuminvesting.io/pqc/](https://quantuminvesting.io/pqc/).
- See [docs/nist-pqc-checklist.md](docs/nist-pqc-checklist.md) for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) migration milestones.

## Tests

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE).
