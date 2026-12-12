"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { scanDirectory, toCycloneDxCbom } = require("../src/index");
const { assertValidCbom } = require("../src/cbom-validator");
const { triageScan } = require("../src/triage");
const { matchRemediationSnippets, validateRemediationSnippet } = require("../src/remediation-snippets");
const { main, toSarif } = require("../src/cli");

function makeSampleFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pqc-posture-test-"));
  fs.writeFileSync(
    path.join(dir, "server.js"),
    [
      'const crypto = require("node:crypto");',
      'const hash = crypto.createHash("md5").update("demo").digest("hex");',
      'const kp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });',
      "module.exports = { hash, kp };",
      "",
    ].join("\n"),
    "utf8",
  );
  return dir;
}

test("scanDirectory + CBOM validation + triage + SARIF + snippets", () => {
  const fixture = makeSampleFixture();
  try {
    const scan = scanDirectory(fixture);
    assert.equal(scan.schema, "pqc-posture.scan.v1");
    assert.ok(scan.assets.length > 0, "expected cryptographic assets");

    const cbom = toCycloneDxCbom(scan, null, []);
    assertValidCbom(cbom);
    assert.equal(cbom.bomFormat, "CycloneDX");

    const triage = triageScan(scan, {});
    assert.equal(triage.schema, "pqc-posture.triage.v1");
    assert.ok(Array.isArray(triage.matrix) && triage.matrix.length > 0);

    const sarif = toSarif(scan, triage);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "pqc-posture-cli");
    assert.ok(sarif.runs[0].results.length > 0);

    const snippets = matchRemediationSnippets(scan, triage);
    for (const s of snippets) {
      const check = validateRemediationSnippet(s);
      assert.equal(check.valid, true, `snippet ${s.id} invalid: ${check.errors.join("; ")}`);
    }
  } finally {
    fs.rmSync(fixture, { recursive: true, force: true });
  }
});

test("CLI rejects ambiguous options before writing a report", async t => {
  const fixture = makeSampleFixture();
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const output = path.join(fixture, "report.json");
  for (const [options, reason] of [
    [["--fail-on"], /--fail-on/],
    [["--fail-on="], /--fail-on/],
    [["--fail-on", "p3"], /--fail-on/],
    [["--fail-on", "p0", "--fail-on", "p2"], /--fail-on/],
    [["--failon", "p0"], /--failon/],
    [["--format", "sarif", "--secret-years", "later"], /--secret-years/],
    [["--migration-years=-1"], /--migration-years/],
    [["--out"], /--out/],
  ]) {
    await assert.rejects(() => main(["--dir", fixture, "--out", output, ...options]), reason);
    assert.equal(fs.existsSync(output), false);
  }
});

test("CLI accepts equals syntax and preserves zero and fractional years", async t => {
  const fixture = makeSampleFixture();
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const output = path.join(fixture, "report.json");
  await main([`--dir=${fixture}`, "--out", output, "--format=triage", "--secret-years=0", "--migration-years", "1.5"]);
  const report = JSON.parse(fs.readFileSync(output, "utf8"));
  assert.equal(report.mosca.confidentiality_years, 0);
  assert.equal(report.mosca.migration_years, 1.5);
});

test("CLI writes SARIF output and enforces --fail-on p0", async () => {
  const fixture = makeSampleFixture();
  const outFile = path.join(fixture, "out.sarif");
  try {
    await main(["--dir", fixture, "--format", "sarif", "--out", outFile]);
    const sarif = JSON.parse(fs.readFileSync(outFile, "utf8"));
    assert.equal(sarif.version, "2.1.0");

    await assert.rejects(
      () => main(["--dir", fixture, "--format", "triage", "--out", path.join(fixture, "triage.json"), "--fail-on", "p0"]),
      /CI gate failed \(--fail-on p0\)/,
    );
    const report = JSON.parse(fs.readFileSync(path.join(fixture, "triage.json"), "utf8"));
    assert.ok(report.counts.remediate_broken_now > 0);
  } finally {
    fs.rmSync(fixture, { recursive: true, force: true });
  }
});
