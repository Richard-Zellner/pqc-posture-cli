# pqc-posture-cli

We built this zero-dependency Node.js CLI to find cryptographic references in source, dependency manifests and infrastructure configuration. We use the results to prioritize post-quantum migration tests. A static scan cannot certify a deployment.

## What the reports show

- `--format summary` lists recognized algorithms and evidence. A dependency shows potential capability. `potential_hndl` counts possible harvest-now, decrypt-later risks. `hndl_exposed_now` is null because static files cannot show a live session.
- `--format cbom` writes a CycloneDX 1.6 cryptographic bill of materials. Local checks cover selected fields, path hygiene and algorithm metadata. Exact standardized PQC parameter sets receive identifiers. Generic names and draft submissions stay separate.
- `--format triage` separates weak primitives (P0), possible key establishment risk (P1), signing migration (P2), resilient primitives (P3) and uncertain findings (Review). The historical `stage_webpki_2031` field counts signing findings in either planning scope. Check each row’s deadline and the report’s `scope`.
- `--format sarif` emits SARIF 2.1.0. `--fail-on p0`, `p1` and `p2` include higher priorities. Review findings are warnings. `--fail-on breakage` checks interoperability risks.
- `--format snippets` provides illustrative configuration changes. Adapt them to supported versions and test in staging. Use only authorized hosts for connection checks.

## Quick Start

Run from the repository with Node.js 20 or later. Replace `.` or `./project` with a sanitized project directory. Keep reports outside the input tree and review relative paths before sharing. File filters cannot detect every sensitive value.

Remove private and preshared key lines before scanning. We skip files with recognized key assignments. Check `skipped_secret_paths` for paths skipped before reading and `skipped_sensitive_files` for files excluded after detecting sensitive content. Protected scan roots are refused. We write reports as owner-only files on Unix. Review an existing file before replacing it with `--out`.

### Check scan coverage

We scan up to 800 supported files per directory tree, with a 1 MiB limit per file and 10 MiB for selected lockfiles and dependency manifests. The default scope excludes symlinks, protected paths, tests and selected content directories. Review that scope before relying on a result.

If no eligible files were scanned, a limit prevented scanning or we skipped files with sensitive content, we flag the scan as incomplete. We still save the report. A requested `--fail-on` check then exits with an error even when the scanned files had no matching issues. Use smaller, sanitized inputs and rerun the check.

```bash
node src/cli.js --dir . --format summary
node src/cli.js --dir . --format cbom
node src/cli.js --dir . --format triage
node src/cli.js --dir ./project --format sarif --out pqc-results.sarif
node src/cli.js --dir . --format snippets
```

## Interpret TLS checks

Repository scans stay offline. An optional `--tls` check makes a connection to an authorized hostname on your `PQC_ALLOWED_TLS_HOSTS` list. The scanner verifies the certificate and hostname on the default connection. A failed trust check stops the scan. Some Node.js versions omit the key exchange group. In that case `hybrid_pqc_kex` is `null` and the finding needs review.

When a TLS 1.3 connection does not confirm a hybrid exchange, the scanner may also try one connection requiring `X25519MLKEM768`. The `x25519mlkem768_only` field records `negotiated` or `unconfirmed` for that trial. For example, a default X25519 connection stays P1 even if a separate hybrid trial succeeds. An inconclusive trial can reflect the client, the network or the server. See [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

The TLS examples in `--format snippets` are manual checks. Review each configuration in staging first. For the OpenSSL 3.5+ check, set `PQC_TLS_HOST` to a DNS name you control and `PQC_TLS_PORT` if the service uses a port other than 443. That check requires a trusted certificate for the hostname and forces one hybrid group. Check normal clients and each TLS hop separately.

## NIST PQC Migration Reference & Browser Workbench

- Try the free, browser-local PQC Readiness & CycloneDX 1.6 CBOM Workbench (zero uploads, zero cookies) at [quantuminvesting.io/pqc/](https://quantuminvesting.io/pqc/).
- See [docs/nist-pqc-checklist.md](docs/nist-pqc-checklist.md) for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) migration milestones.

## Tests

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE).
