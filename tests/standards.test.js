"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scanSnippet, toCycloneDxCbom } = require("../src/index");
const { triageScan } = require("../src/triage");
const { assertValidCbom } = require("../src/cbom-validator");

function inventory(text, name = "example.js") {
  const scan = scanSnippet(text, name);
  const bom = toCycloneDxCbom(scan);
  assertValidCbom(bom);
  return { scan, bom, rows: triageScan(scan, { regime: "general" }).matrix };
}

test("FIPS 203/204 and all twelve FIPS 205 sets have distinct CSOR identifiers", () => {
  const sets = [
    ["ML-KEM-512", "4.1", 1], ["ML-KEM-768", "4.2", 3], ["ML-KEM-1024", "4.3", 5],
    ["ML-DSA-44", "3.17", 2], ["ML-DSA-65", "3.18", 3], ["ML-DSA-87", "3.19", 5],
    ["SLH-DSA-SHA2-128s", "3.20", 1], ["SLH-DSA-SHA2-128f", "3.21", 1],
    ["SLH-DSA-SHA2-192s", "3.22", 3], ["SLH-DSA-SHA2-192f", "3.23", 3],
    ["SLH-DSA-SHA2-256s", "3.24", 5], ["SLH-DSA-SHA2-256f", "3.25", 5],
    ["SLH-DSA-SHAKE-128s", "3.26", 1], ["SLH-DSA-SHAKE-128f", "3.27", 1],
    ["SLH-DSA-SHAKE-192s", "3.28", 3], ["SLH-DSA-SHAKE-192f", "3.29", 3],
    ["SLH-DSA-SHAKE-256s", "3.30", 5], ["SLH-DSA-SHAKE-256f", "3.31", 5],
  ];
  const { bom } = inventory(sets.map(([name]) => name).join("\n"));
  assert.equal(bom.components.length, sets.length);
  for (const [name, suffix, category] of sets) {
    const c = bom.components.find(a => a.name === name);
    assert.equal(c?.cryptoProperties.oid, "2.16.840.1.101.3.4." + suffix, name);
    assert.equal(c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, category, name);
  }
});

test("drafts, unparameterized names and dependencies do not certify a deployment", () => {
  for (const [text, file] of [
    ["Kyber512 X25519Kyber768Draft00 Dilithium3 SPHINCS+"],
    ["ML-DSA SLH-DSA crypto/mlkem HQC"],
    ['{"dependencies":{"@noble/post-quantum":"1"}}', "package.json"],
    ["kyber-py==1.0\ndilithium-py==1.0", "requirements.txt"],
  ]) {
    const { bom, rows } = inventory(text, file);
    assert.ok(rows.length > 0);
    assert.ok(rows.every(r => r.priority === "Review"));
    assert.ok(bom.components.every(c => !c.cryptoProperties.oid && !("nistQuantumSecurityLevel" in c.cryptoProperties.algorithmProperties)));
    assert.doesNotMatch(JSON.stringify([bom, rows]), /compliant|"(?:protected|exposed-now)"/i);
    if (text.includes("Kyber")) assert.ok(rows.every(r => !/^NIST FIPS/.test(r.standard)));
  }
  const { rows } = inventory("HQC-128 HQC-192 HQC-256");
  assert.deepEqual(rows.map(r => r.target_category), [1, 3, 5]);
  assert.ok(rows.every(r => r.priority === "Review" && !r.oid && r.nist_level == null));
});

test("classify explicit signing separately from key transport, with scoped deadlines", () => {
  const { rows, scan } = inventory('const algorithm = "RS256"');
  assert.equal(rows[0].priority, "P2");
  assert.equal(rows[0].hndl_exposure, "not-applicable-signature");
  assert.doesNotMatch(rows[0].deadline, /2031/);
  assert.equal(triageScan(scan, { regime: "federal" }).matrix[0].deadline, "2031-12-31");
  assert.equal(inventory("RS256\nRSA-2048").rows.find(r => r.name === "RSA").priority, "P1");
  assert.equal(inventory("RSA-1024").rows[0].priority, "P0");
  assert.equal(inventory("ssl_ecdh_curve X25519;", "nginx.conf").rows[0].priority, "P1");
});

test("commented or excluded options and TLS version floors do not prove active settings", () => {
  for (const [text, file] of [
    ["# ssl_ecdh_curve X25519MLKEM768;", "nginx.conf"],
    ["KexAlgorithms -mlkem768x25519-sha256", "sshd_config"],
    ["[Interface]\n# TODO rosenpass\n[Peer]", "wg0.conf"],
    ['min_tls_version = "TLS_1_2"', "main.tf"],
  ]) {
    const { scan } = inventory(text, file);
    assert.ok(!scan.assets.some(a => ["ml-kem-768", "wireguard-pq-psk", "tls-12-classical"].includes(a.id)));
    assert.ok(!scan.infra_signals.some(s => ["hybrid-ssh-kex", "tls12-only"].includes(s.type)));
  }
});

test("an OID or security category for a different algorithm fails the local CBOM checks", () => {
  const { bom } = inventory("SLH-DSA-SHA2-192s SLH-DSA-SHA2-256s ML-KEM Kyber768");
  const [a, b] = ["192s", "256s"].map(suffix => bom.components.find(c => c.name.endsWith(suffix)).cryptoProperties);
  const original = a.oid;
  a.oid = b.oid;
  assert.throws(() => assertValidCbom(bom), /oid does not match/);
  a.oid = original;
  a.algorithmProperties.nistQuantumSecurityLevel = 5;
  assert.throws(() => assertValidCbom(bom), /nistQuantumSecurityLevel does not match/);
  a.algorithmProperties.nistQuantumSecurityLevel = 3;
  bom.components.find(c => c.name === "Kyber").cryptoProperties.oid = "2.16.840.1.101.3.4.4.2";
  assert.throws(() => assertValidCbom(bom), /oid does not match/);
});

test("only a recognized TLS 1.3 group earns session-specific hybrid evidence", () => {
  const { scan } = inventory("");
  for (const [protocol, group, priority, value] of [
    ["TLSv1.3", "X25519MLKEM768", "P3", "true"],
    ["TLSv1.3", "secp256r1mlkem768", "P3", "true"],
    ["TLSv1.3", "SecP384r1MLKEM1024", "P3", "true"],
    ["TLSv1.3", "X25519", "P1", "false"],
    ["TLSv1.2", "P-256", "P1", "false"],
    ["TLSv1.1", "X25519", "P0", "false"],
    ["TLSv1", "", "P0", "false"],
    ["TLSv1.3", null, "Review", "unverified"],
    ["TLSv1.3", "X25519Kyber768Draft00", "Review", "unverified"],
    ["TLSv1.2", "X25519MLKEM768", "Review", "unverified"],
  ]) {
    const tlsChecks = [{ hostname: "test.invalid", protocol, ephemeral_key_exchange: group, hybrid_pqc_kex: value !== "true" }];
    const [row] = triageScan(scan, { tlsChecks }).matrix;
    assert.equal(row.priority, priority, group);
    assert.equal(row.eo14412_status, "not-assessed");
    assert.equal(row.hndl_exposure === "protected-this-session", value === "true");
    const bom = toCycloneDxCbom(scan, null, tlsChecks);
    assertValidCbom(bom);
    assert.equal(bom.components[0].properties.find(p => p.name === "pqc:hybridPqcKex").value, value);
  }
});

test("size estimates distinguish signatures, JWTs and client shares", () => {
  const { matchRemediationSnippets } = require("../src/remediation-snippets");
  const plain = inventory("ML-DSA-65").scan;
  const t = triageScan(plain);
  assert.ok(!t.breakage_report.some(r => r.id.includes("cookie")));
  assert.ok(!matchRemediationSnippets(plain, t).some(r => r.id.includes("cookie")));
  const { scan } = inventory("RS256\nX25519MLKEM768");
  const flags = triageScan(scan).breakage_report;
  const cookie = flags.find(r => r.id.includes("cookie")).measured_bytes;
  assert.equal(cookie.ml_dsa_65_sig, 3309);
  assert.equal(cookie.ml_dsa_65_base64url_sig, 4412);
  const hello = flags.find(r => r.id.includes("quic")).measured_bytes;
  assert.equal(hello.hybrid_x25519mlkem768_keyshare, 1216);
  assert.equal(hello.replacement_delta, 1184);
  assert.equal(hello.estimated_hybrid_clienthello, 1504);
});

test("provider settings describe possibilities and require session evidence", () => {
  const { rows, scan } = inventory('min_tls_version = "TLS_1_2"\npost_quantum_key_exchange = "ENABLED"', "main.tf");
  assert.equal(rows[0].id, "ml-kem-768");
  assert.equal(rows[0].evidence, "configuration");
  assert.equal(rows[0].hndl_exposure, "unverified");
  assert.equal(scan.summary.hndl_exposed_now, null);
  assert.ok(!rows.some(r => r.id === "tls-12-classical"));
  const aws = inventory('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"', "main.tf");
  assert.equal(aws.rows[0].id, "ml-kem");
  assert.equal(aws.rows[0].priority, "Review");
  assert.ok(!aws.rows[0].oid);
});

test("verification examples omit key material and have consistent patch hunk lengths", () => {
  const { SNIPPET_CATALOG, validateRemediationSnippet } = require("../src/remediation-snippets");
  for (const item of SNIPPET_CATALOG) {
    const [,, hunk, ...lines] = item.diff.trimEnd().split("\n");
    const match = /^@@ -\d+,(\d+) \+\d+,(\d+) @@/.exec(hunk);
    assert.ok(match, item.id);
    assert.equal(lines.filter(l => !l.startsWith("+")).length, +match[1], item.id);
    assert.equal(lines.filter(l => !l.startsWith("-")).length, +match[2], item.id);
  }
  const wg = SNIPPET_CATALOG.find(item => item.id.startsWith("wireguard-"));
  assert.match(wg.verify_command, /latest-handshakes/);
  for (const option of ["show wg0 preshared-keys", "show wg0 private-key", "show wg0 dump", "showconf wg0"]) {
    const rejected = validateRemediationSnippet({ ...wg, verify_command: "wg " + option });
    assert.match(rejected.errors.join(" "), /must not request WireGuard key material/);
  }
});

test("ignore disabled suites and comments, flag enabled legacy ciphers and explicit weak RSA", () => {
  assert.equal(inventory("ssl_ciphers HIGH:!MD5:!RC4:!3DES;", "nginx.conf").rows.length, 0);
  assert.equal(inventory("ssl_ciphers HIGH:RC4-MD5;", "nginx.conf").rows[0].priority, "P0");
  assert.equal(inventory('crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });').rows[0].priority, "P0");
  assert.equal(inventory('crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });').rows[0].priority, "P1");
  const commented = inventory('const v = "ML-KEM-768"; // RS256');
  assert.equal(commented.rows.length, 1);
  assert.ok(!commented.scan.infra_signals.some(s => s.type === "jwt-auth-surface"));
  assert.equal(inventory("EdDSA").rows[0].oid, undefined);
  assert.equal(inventory("EdDSA").rows[0].priority, "P2");
  for (const [file, text] of [
    ["Caddyfile", "curves SecP384r1MLKEM1024"],
    ["nginx.conf", "ssl_ecdh_curve SecP384r1MLKEM1024;"],
    ["envoy.yaml", "ecdh_curves: [SecP384r1MLKEM1024]"],
    ["haproxy.cfg", "ssl-default-bind-curves SecP384r1MLKEM1024"],
  ]) {
    const { rows, scan } = inventory(text, file);
    assert.deepEqual(rows.map(r => r.id), ["ml-kem-1024"], file);
    assert.ok(scan.infra_signals.some(s => s.type === "hybrid-tls-listener"), file);
  }
});

test("Rosenpass references never hide WireGuard's underlying key exchange", () => {
  const text = "[Interface]\nPostUp = rosenpass helper\n[Peer]\nAllowedIPs = 192.0.2.0/24\n[Peer]\nAllowedIPs = 198.51.100.0/24";
  const { rows } = inventory(text, "wg0.conf");
  assert.equal(rows.find(r => r.id === "wireguard-pq-psk").priority, "Review");
  for (const id of ["wireguard-classical", "x25519"]) assert.equal(rows.find(r => r.id === id).priority, "P1");
  for (const field of ["PrivateKey", "presharedkey"]) {
    assert.throws(() => scanSnippet(text + "\n" + field + " = REMOVE_BEFORE_SCANNING # example", "wg0.conf"), /Refused/);
  }
});

test("stateful signatures need parameter and one-time key state verification", () => {
  const { rows, bom } = inventory("LMS_SHA256_M32_H10\nHSS/LMS\nXMSS-SHA2_10_256\nXMSSMT-SHA2_20/2_256");
  assert.deepEqual(rows.map(r => r.id).sort(), ["hss", "lms", "xmss", "xmssmt"]);
  assert.ok(rows.every(r => r.priority === "Review" && r.primitive === "signature" && /one-time/.test(r.remediation)));
  assert.ok(bom.components.every(c => !c.cryptoProperties.oid && c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == null));
  assert.equal(inventory("The LMS enables online courses").rows.length, 0);
  assert.deepEqual(inventory("XMSS^MT").rows.map(r => r.id), ["xmssmt"]);
});

test("protected roots, inline WireGuard keys and private file exports", async t => {
  const fs = require("node:fs"), path = require("node:path");
  const { scanDirectory } = require("../src/index");
  const { main } = require("../src/cli");
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "pqc-safety-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const nested = path.join(dir, "credentials", "nested");
  fs.mkdirSync(nested, { recursive: true });
  fs.writeFileSync(path.join(nested, "sample.js"), "X25519");
  assert.equal(scanDirectory(nested).summary.root_refused, true);
  await assert.rejects(main(["--dir", nested]), /Refused protected scan directory/);
  fs.writeFileSync(path.join(dir, "wg0.conf"), "[Interface]\nPrivateKey = REMOVE_BEFORE_SCANNING\n[Peer]\n");
  fs.writeFileSync(path.join(dir, "app.js"), "ML-KEM-768");
  const result = scanDirectory(dir);
  assert.equal(result.summary.scanned_files, 1);
  assert.equal(result.summary.skipped_sensitive_files, 1);
  assert.deepEqual(result.skipped_secret_paths, ["credentials"]);
  assert.doesNotMatch(JSON.stringify(result), /REMOVE_BEFORE_SCANNING/);
  const out = path.join(dir, "report.cdx");
  const run = target => main(["--dir", dir, "--format", "cbom", "--out", target]);
  fs.writeFileSync(out, "prior report");
  await run(out);
  const cbom = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.equal(cbom.components[0].name, "ML-KEM-768");
  const sarif = path.join(dir, "report.sarif");
  await main(["--dir", dir, "--format", "sarif", "--out", sarif]);
  const driver = JSON.parse(fs.readFileSync(sarif, "utf8")).runs[0].tool.driver;
  const { name, version } = require("../package.json");
  for (const tool of [cbom.metadata.tools.components[0], driver]) {
    assert.equal(tool.name, name);
    assert.equal(tool.version, version);
  }
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(out).mode & 0o077, 0);
    const alias = path.join(dir, "linked");
    fs.symlinkSync(nested, alias, "dir");
    assert.equal(scanDirectory(alias).summary.root_refused, true);
    await assert.rejects(run(path.join(alias, "new", "report.json")), /Refused protected/);
    assert.equal(fs.existsSync(path.join(nested, "new")), false);
    const link = path.join(dir, "linked.cdx");
    fs.symlinkSync(out, link);
    await assert.rejects(run(link), /Refused non-regular/);
  }
});

test("partial inventories flag their limits and cannot pass a requested CI threshold", async t => {
  const fs = require("node:fs"), path = require("node:path");
  const { scanDirectory } = require("../src/index");
  const { main } = require("../src/cli");
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "pqc-coverage-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const project = path.join(dir, "project");
  fs.mkdirSync(project);
  const scan = () => scanDirectory(project, { maxFiles: 1 });
  assert.equal(scan().summary.incomplete, true);
  fs.writeFileSync(path.join(project, "a.js"), "ML-KEM-768");
  fs.writeFileSync(path.join(project, "notes.txt"), "excluded by design");
  assert.equal(scan().summary.incomplete, false);
  const next = path.join(project, "z.js");
  fs.writeFileSync(next, "RSA-1024");
  const limited = scan();
  assert.equal(limited.summary.file_limit_reached, true);
  assert.match(limited.summary.coverage_warning, /file limit/i);
  assert.equal(triageScan(limited).scan_summary.incomplete, true);
  assert.equal(scanDirectory(project).summary.deprecated_broken, 1);
  fs.writeFileSync(next, "RSA-1024\n" + " ".repeat(1024 * 1024));
  const large = scanDirectory(project);
  assert.equal(large.summary.skipped_large_files, 1);
  const cbom = toCycloneDxCbom(large);
  assertValidCbom(cbom);
  assert.ok(cbom.metadata.properties.some(p => p.name === "pqc:coverage:warning" && /size/i.test(p.value)));
  const out = path.join(dir, "report.sarif");
  await assert.rejects(main(["--dir", project, "--format", "sarif", "--out", out, "--fail-on", "p0"]), /incomplete scan/i);
  assert.equal(JSON.parse(fs.readFileSync(out, "utf8")).runs[0].properties.scan_summary.incomplete, true);
  fs.writeFileSync(next, "PresharedKey = REMOVE_BEFORE_SCANNING");
  const sensitive = scanDirectory(project);
  assert.equal(sensitive.summary.incomplete, true);
  assert.doesNotMatch(JSON.stringify(sensitive), /REMOVE_BEFORE_SCANNING/);
  await main(["--dir", project, "--format", "cbom", "--out", out]);
  assert.match(JSON.parse(fs.readFileSync(out, "utf8")).metadata.properties[0].value, /sensitive/i);
});

test("a failing CI check flushes the report to a slow pipe before exiting", t => {
  const fs = require("node:fs"), path = require("node:path");
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "pqc-pipe-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const project = path.join(dir, "project");
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(project, "app.js"), "RSA-1024");
  // Hold output for one turn so the test does not depend on the OS pipe size.
  const delay = path.join(dir, "delay.cjs");
  fs.writeFileSync(delay, "process.stdout.cork(); setImmediate(() => process.stdout.uncork());");
  const result = spawnSync(process.execPath, [
    "--require", delay, require.resolve("../src/cli.js"), "--dir", project, "--format", "sarif", "--fail-on", "p0",
  ], { encoding: "utf8" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CI gate failed/);
  assert.match(JSON.parse(result.stdout).runs[0].results[0].message.text, /P0/);
});

test("TLS examples check an explicit DNS identity and preserve the OpenSSL exit status", () => {
  const { SNIPPET_CATALOG } = require("../src/remediation-snippets");
  const examples = SNIPPET_CATALOG.filter(s => s.category === "transport-tls");
  assert.equal(examples.length, 4);
  for (const { verify_command: command } of examples) {
    assert.match(command, /openssl s_client -tls1_3 -groups X25519MLKEM768\b/);
    assert.match(command, /-brief\b/);
    assert.match(command, /-connect "\$\{PQC_TLS_HOST:\?/);
    assert.match(command, /-servername "\$PQC_TLS_HOST"/);
    assert.match(command, /-verify_hostname "\$PQC_TLS_HOST"/);
    assert.match(command, /-verify_return_error\b/);
    assert.doesNotMatch(command, /\||2>|example\.com/);
  }
});

test("an optional hybrid trial never overrides the default TLS session or retries a failed trust check", async t => {
  const tls = require("node:tls");
  const { EventEmitter } = require("node:events");
  const { probeTlsEndpoint, ALLOWED_TLS_HOSTS } = require("../src/index");
  const host = "fixture.invalid";
  if (!ALLOWED_TLS_HOSTS.has(host)) {
    ALLOWED_TLS_HOSTS.add(host);
    t.after(() => ALLOWED_TLS_HOSTS.delete(host));
  }
  let ordinary = "X25519", failTrust = false, unsupported = false;
  const calls = [];
  t.mock.method(tls, "connect", (opts, ready) => {
    calls.push(opts);
    const socket = Object.assign(new EventEmitter(), {
      setTimeout() {}, end() {}, destroy() {},
      getProtocol: () => "TLSv1.3", getCipher: () => ({}), getPeerCertificate: () => ({}),
      // Some Node versions return no key details for a hybrid connection.
      getEphemeralKeyInfo: () => opts.ecdhCurve || !ordinary ? {} : { name: ordinary },
    });
    queueMicrotask(() => {
      if (failTrust) socket.emit("error", new Error("certificate invalid"));
      else if (unsupported && opts.ecdhCurve) socket.emit("error", new Error("no common group"));
      else ready();
    });
    return socket;
  });
  const observed = await probeTlsEndpoint(host);
  assert.deepEqual(calls.map(c => c.ecdhCurve), [undefined, "X25519MLKEM768"]);
  assert.ok(calls.every(c => c.servername === host && c.rejectUnauthorized === true));
  assert.equal(observed.ephemeral_key_exchange, "X25519");
  assert.equal(observed.hybrid_pqc_kex, false);
  assert.equal(observed.x25519mlkem768_only, "negotiated");
  const scan = scanSnippet("", "example.js");
  const report = triageScan(scan, { tlsChecks: [observed] }).matrix[0];
  assert.equal(report.priority, "P1");
  assert.match(report.rationale, /separate.*X25519MLKEM768/i);
  const bom = toCycloneDxCbom(scan, null, [observed]);
  assertValidCbom(bom);
  const props = Object.fromEntries(bom.components[0].properties.map(p => [p.name, p.value]));
  assert.equal(props["pqc:hybridPqcKex"], "false");
  assert.equal(props["pqc:x25519mlkem768Only"], "negotiated");
  ordinary = null;
  const unknown = await probeTlsEndpoint(host);
  assert.equal(unknown.hybrid_pqc_kex, null);
  assert.equal(triageScan(scan, { tlsChecks: [unknown] }).matrix[0].priority, "Review");
  ordinary = "X25519";
  unsupported = true;
  assert.equal((await probeTlsEndpoint(host)).x25519mlkem768_only, "unconfirmed");
  calls.length = 0;
  ordinary = "X25519MLKEM768";
  assert.equal((await probeTlsEndpoint(host)).hybrid_pqc_kex, true);
  assert.equal(calls.length, 1);
  calls.length = 0;
  failTrust = true;
  await assert.rejects(probeTlsEndpoint(host), /certificate invalid/);
  assert.equal(calls.length, 1);
});
