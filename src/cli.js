#!/usr/bin/env node
"use strict";
const TOOL = require("./tool");
const fs = require("node:fs"), path = require("node:path");
const { probeLocalCrypto, probeTlsEndpoint, scanDirectory, toCycloneDxCbom, isSecretPath } = require("./index");
const { assertValidCbom } = require("./cbom-validator");
const { triageScan } = require("./triage");
const { matchRemediationSnippets, validateRemediationSnippet } = require("./remediation-snippets");

function writeOutput(out, serialized) {
  if (out) {
    const resolvedOut = path.resolve(out);
    if (isSecretPath(out) || isSecretPath(resolvedOut)) {
      throw new Error(`Refused secret-shaped --out path "${path.basename(out)}".`);
    }
    const parent = path.dirname(resolvedOut);
    let existing = parent;
    while (!fs.existsSync(existing) && path.dirname(existing) !== existing) existing = path.dirname(existing);
    if (isSecretPath(fs.realpathSync(existing))) throw new Error("Refused protected report directory.");
    const prior = fs.lstatSync(resolvedOut, { throwIfNoEntry: false });
    if (prior && !prior.isFile()) throw new Error("Refused non-regular report destination.");
    fs.mkdirSync(parent, { recursive: true });
    // Replace the report atomically with a private file, even on a repeat export.
    const temp = fs.mkdtempSync(path.join(parent, ".pqc-"));
    try {
      const report = path.join(temp, "report");
      fs.writeFileSync(report, serialized, { mode: 0o600, flag: "wx" });
      fs.renameSync(report, resolvedOut);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  } else {
    process.stdout.write(serialized);
  }
}

function toSarif(scan, triage) {
  const rules = [];
  const results = [];
  const seenRuleIds = new Set();

  for (const row of triage.matrix || []) {
    if (row.quantum_safe) continue;
    const ruleId = `pqc/${row.id}`;
    if (!seenRuleIds.has(ruleId)) {
      seenRuleIds.add(ruleId);
      rules.push({
        id: ruleId,
        name: row.name,
        shortDescription: { text: `${row.priority} ${row.name} (${row.standard})` },
        fullDescription: { text: `${row.rationale} ${row.remediation}`.trim() },
        defaultConfiguration: {
          level: row.priority === "P0" || row.priority === "P1" ? "error" : "warning",
        },
        properties: {
          priority: row.priority,
          evidence: row.evidence,
          bucket: row.bucket,
          deadline: row.deadline,
          ...(row.oid ? { oid: row.oid } : {}),
        },
      });
    }
    const occs = row.occurrences && row.occurrences.length ? row.occurrences : [{ file: scan.target || "repository", line: 1 }];
    for (const occ of occs) {
      results.push({
        ruleId,
        level: row.priority === "P0" || row.priority === "P1" ? "error" : "warning",
        message: { text: `[${row.priority} · ${row.deadline}] ${row.name}: ${row.remediation}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: occ.file },
            region: { startLine: Math.max(1, occ.line || 1) },
          },
        }],
      });
    }
  }

  for (const brk of triage.breakage_report || []) {
    const ruleId = `pqc-breakage/${brk.id}`;
    if (!seenRuleIds.has(ruleId)) {
      seenRuleIds.add(ruleId);
      rules.push({
        id: ruleId,
        name: brk.title,
        shortDescription: { text: brk.title },
        fullDescription: { text: `${brk.impact} ${brk.mitigation}` },
        defaultConfiguration: { level: brk.severity === "high" ? "warning" : "note" },
      });
    }
    const occs = brk.occurrences && brk.occurrences.length ? brk.occurrences : [{ file: scan.target || "repository", line: 1 }];
    for (const occ of occs) {
      results.push({
        ruleId,
        level: brk.severity === "high" ? "warning" : "note",
        message: { text: `${brk.title}: ${brk.impact} Mitigation: ${brk.mitigation}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: occ.file },
            region: { startLine: Math.max(1, occ.line || 1) },
          },
        }],
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          ...TOOL,
          informationUri: "https://github.com/Richard-Zellner/pqc-posture-cli",
          rules,
        },
      },
      results,
      properties: { scan_summary: scan.summary },
    }],
  };
}

function checkFailOnThreshold(failOn, triage) {
  if (!failOn) return;
  const norm = String(failOn).trim().toLowerCase();
  const counts = triage.counts || {};
  if (!["p0", "p1", "p2", "breakage"].includes(norm)) {
    throw new Error(`Unsupported --fail-on "${failOn}"; expected p0, p1, p2, or breakage`);
  }
  const p0 = counts.remediate_broken_now || 0;
  const p1 = counts.immediate_hndl_fix || 0;
  const p2 = counts.stage_webpki_2031 || 0;
  const brk = counts.breakage_flags || 0;
  if (norm === "p0" && p0 > 0) throw new Error(`CI gate failed (--fail-on p0): ${p0} classically broken primitive(s) detected`);
  if (norm === "p1" && (p0 > 0 || p1 > 0)) throw new Error(`CI gate failed (--fail-on p1): ${p0} P0 broken and ${p1} P1 HNDL surface(s) detected`);
  if (norm === "p2" && (p0 > 0 || p1 > 0 || p2 > 0)) throw new Error(`CI gate failed (--fail-on p2): ${p0 + p1 + p2} Shor-vulnerable/broken surface(s) detected`);
  if (norm === "breakage" && brk > 0) throw new Error(`CI gate failed (--fail-on breakage): ${brk} protocol/size breakage risk(s) detected`);
  if (triage.scan_summary?.incomplete) throw new Error(`CI gate failed (--fail-on ${norm}): incomplete scan`);
}

async function main(argv = process.argv.slice(2)) {
  const get = flag => argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : undefined;
  const out = get("--out");
  const dir = path.resolve(get("--dir") || process.cwd());
  const format = get("--format") || "summary";
  const tlsHost = get("--tls");
  const withRuntime = argv.includes("--runtime");
  const secretYears = get("--secret-years") ? Number(get("--secret-years")) : undefined;
  const migrationYears = get("--migration-years") ? Number(get("--migration-years")) : undefined;
  const regime = get("--regime") || undefined;
  const at = get("--at") || undefined;
  const failOn = get("--fail-on") || undefined;

  const scan = scanDirectory(dir, ...(at ? [{ at }] : []));
  if (scan.summary.root_refused) throw new Error("Refused protected scan directory. Choose a sanitized project folder.");
  if (scan.summary.incomplete) console.warn(scan.summary.coverage_warning);
  const runtime = withRuntime ? probeLocalCrypto() : null;
  const tlsChecks = tlsHost ? [await probeTlsEndpoint(tlsHost)] : [];
  const cbom = toCycloneDxCbom(scan, runtime, tlsChecks);
  assertValidCbom(cbom);
  const triage = (format === "triage" || format === "snippets" || format === "sarif" || failOn)
    ? triageScan(scan, { runtime, tlsChecks, secretYears, migrationYears, regime })
    : null;

  let serialized;
  if (format === "cbom") {
    serialized = JSON.stringify(cbom, null, 2) + "\n";
  } else if (format === "triage") {
    serialized = JSON.stringify(triage, null, 2) + "\n";
  } else if (format === "sarif") {
    serialized = JSON.stringify(toSarif(scan, triage), null, 2) + "\n";
  } else if (format === "snippets") {
    const snippets = matchRemediationSnippets(scan, triage);
    for (const s of snippets) {
      const check = validateRemediationSnippet(s);
      if (!check.valid) throw new Error(`Invalid remediation snippet "${s.id}": ${check.errors.join("; ")}`);
    }
    serialized = JSON.stringify({ schema: "pqc-posture.snippets.v1", target: scan.target, scan_summary: scan.summary, count: snippets.length, snippets }, null, 2) + "\n";
  } else if (format === "summary") {
    const payload = { scan, runtime, tls: tlsChecks, cbom_components: cbom.components.length };
    serialized = JSON.stringify(payload, null, 2) + "\n";
  } else {
    throw new Error(`Unsupported --format "${format}"; expected summary, cbom, triage, sarif, or snippets`);
  }

  writeOutput(out, serialized);
  if (failOn) checkFailOnThreshold(failOn, triage);
}

if (require.main === module) {
  main().catch(err => { console.error(err.message); process.exitCode = 1; });
}
module.exports = { main, toSarif, checkFailOnThreshold };
