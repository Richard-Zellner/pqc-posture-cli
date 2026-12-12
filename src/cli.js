#!/usr/bin/env node
"use strict";
const fs = require("node:fs"), path = require("node:path");
const { parseArgs } = require("node:util");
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
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, serialized, { mode: 0o644 });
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
          name: "pqc-posture-cli",
          version: "0.1.0",
          informationUri: "https://github.com/Richard-Zellner/pqc-posture-cli",
          rules,
        },
      },
      results,
    }],
  };
}

function normalizeThreshold(failOn) {
  const norm = String(failOn).trim().toLowerCase();
  if (!["p0", "p1", "p2", "breakage"].includes(norm)) {
    throw new Error(`Unsupported --fail-on "${failOn}"; expected p0, p1, p2, or breakage`);
  }
  return norm;
}

function checkFailOnThreshold(failOn, triage) {
  if (!failOn) return;
  const norm = normalizeThreshold(failOn);
  const counts = triage.counts || {};
  const p0 = counts.remediate_broken_now || 0;
  const p1 = counts.immediate_hndl_fix || 0;
  const p2 = counts.stage_webpki_2031 || 0;
  const brk = counts.breakage_flags || 0;
  if (norm === "p0" && p0 > 0) throw new Error(`CI gate failed (--fail-on p0): ${p0} classically broken primitive(s) detected`);
  if (norm === "p1" && (p0 > 0 || p1 > 0)) throw new Error(`CI gate failed (--fail-on p1): ${p0} P0 broken and ${p1} P1 HNDL surface(s) detected`);
  if (norm === "p2" && (p0 > 0 || p1 > 0 || p2 > 0)) throw new Error(`CI gate failed (--fail-on p2): ${p0 + p1 + p2} Shor-vulnerable/broken surface(s) detected`);
  if (norm === "breakage" && brk > 0) throw new Error(`CI gate failed (--fail-on breakage): ${brk} protocol/size breakage risk(s) detected`);
}

function parseOptions(args) {
  const string = { type: "string" };
  const { values, tokens } = parseArgs({
    args, tokens: true,
    options: {
      dir: string, out: string, format: string, tls: string, regime: string, at: string,
      "fail-on": string, "secret-years": string, "migration-years": string,
      runtime: { type: "boolean" }, help: { type: "boolean", short: "h" },
    },
  });
  const seen = new Set();
  for (const token of tokens) {
    if (token.kind !== "option") continue;
    if (seen.has(token.name)) throw new Error(`Repeated option --${token.name}`);
    if (token.value?.trim() === "") throw new Error(`Empty value for --${token.name}`);
    seen.add(token.name);
  }
  if (values["fail-on"]) normalizeThreshold(values["fail-on"]);
  for (const name of ["secret-years", "migration-years"]) {
    if (values[name] === undefined) continue;
    const years = Number(values[name]);
    if (!Number.isFinite(years) || years < 0) throw new Error(`--${name} requires a non-negative number`);
    values[name] = years;
  }
  return values;
}

async function main(argv = process.argv.slice(2)) {
  const options = parseOptions(argv);
  if (options.help) {
    process.stdout.write(`Usage: pqc-posture [--dir PATH] [--format summary|cbom|triage|sarif|snippets] [--out FILE]
  --fail-on p0|p1|p2|breakage   Exit with a failure after writing the report if the threshold is met
  --secret-years N             Confidentiality period in years
  --migration-years N          Migration duration in years
  --regime NAME                Label the triage report
  --at TIMESTAMP               Set the scan timestamp
  --runtime                    Include the local runtime
  --tls HOST                   Check an allowed host
`);
    return;
  }
  const { out, format = "summary", tls: tlsHost, runtime: withRuntime, regime, at,
    "secret-years": secretYears, "migration-years": migrationYears, "fail-on": failOn } = options;
  const dir = path.resolve(options.dir || process.cwd());

  const scan = scanDirectory(dir, ...(at ? [{ at }] : []));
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
    serialized = JSON.stringify({ schema: "pqc-posture.snippets.v1", target: scan.target, count: snippets.length, snippets }, null, 2) + "\n";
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
  main().catch(err => { console.error(err.message); process.exit(1); });
}
module.exports = { main, toSarif, checkFailOnThreshold };
