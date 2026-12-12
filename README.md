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

## NIST PQC Migration Reference & Browser Workbench

- Try the free, browser-local PQC Readiness & CycloneDX 1.6 CBOM Workbench (zero uploads, zero cookies) at [quantuminvesting.io/pqc/](https://quantuminvesting.io/pqc/).
- See [docs/nist-pqc-checklist.md](docs/nist-pqc-checklist.md) for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) migration milestones.

## Tests

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE).
