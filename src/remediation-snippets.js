"use strict";
// Deterministic, secret-blind, hybrid-first PQC config & code upgrade diff snippets.
// Zero external dependencies; every snippet uses verified hybrid PQC recommendations
// (X25519MLKEM768, mlkem768x25519-sha256, Rosenpass PQ-PSK, opaque session cookies)
// and contains zero secret material, zero local host paths, and zero commercial wording.

const { isSecretPath } = require("./index");
const { HOST_PATH_RX, SECRET_SUBSTRING_RX } = require("./cbom-validator");

const SNIPPET_SECRET_VALUE_RX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bsk-(?:live|test|proj)?[A-Za-z0-9_-]{20,}|\bghp_[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16}\b|^\s*[+-]?\s*(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/]{40,}={0,2}\s*$/m;
const HYBRID_COMPLIANT_RX = /\b(?:X25519MLKEM768|x25519mlkem768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|sntrup761x25519-sha512|ELBSecurityPolicy-TLS13-1-2-PQ|rosenpass|REDACTED_VIA_ROSENPASS)\b/i;
const PURE_PQ_ONLY_LINE_RX = /^\+(?!\+\+)\s*(?:ssl_ecdh_curve|curves|ecdh_curves|KexAlgorithms|ssl-default-(?:bind|server)-curves)\b.*(?:\bML-?KEM-?(?:512|768|1024)\b|\bmlkem(?:512|768|1024)\b)/i;
const COMMERCIAL_COPY_RX = /\$\s*\d+(?:,\d{3})*|\b(?:paid waitlist|blueprint sprint|checkout|billing|subscribe for \$|price target|stock pick)\b/i;

const VERIFY_HYBRID_TLS = 'openssl s_client -tls1_3 -groups X25519MLKEM768 -brief -verify_return_error'
  + ' -connect "${PQC_TLS_HOST:?Set PQC_TLS_HOST to an authorized DNS name}:${PQC_TLS_PORT:-443}"'
  + ' -servername "$PQC_TLS_HOST" -verify_hostname "$PQC_TLS_HOST" </dev/null';
const TLS_TEST_SCOPE = " Check client compatibility before removing TLS 1.2. Set PQC_TLS_HOST to an authorized DNS name. This OpenSSL 3.5+ command requires hybrid TLS. Test ordinary connections separately.";

const SNIPPET_CATALOG = [
  {
    id: "nginx-tls13-hybrid",
    technology: "Nginx + OpenSSL 3.5+ TLS 1.3",
    category: "transport-tls",
    phase: "30-day",
    target_surface: "nginx.conf",
    title: "Nginx + OpenSSL 3.5+ hybrid TLS 1.3 (X25519MLKEM768)",
    summary: "Upgrade Nginx listeners and upstream proxy_pass hops to TLS 1.3 with RFC 10024 hybrid X25519MLKEM768 while preserving classical X25519/P-256 interoperability.",
    hybrid_first: true,
    hybrid_algorithms: ["X25519MLKEM768", "X25519", "prime256v1"],
    standards: ["NIST FIPS 203", "RFC 10024"],
    diff: [
      "--- a/nginx.conf",
      "+++ b/nginx.conf",
      "@@ -1,3 +1,6 @@",
      "-ssl_protocols TLSv1.2 TLSv1.3;",
      "-ssl_ecdh_curve X25519:prime256v1;",
      "+ssl_protocols TLSv1.3;",
      "+ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
      " ssl_prefer_server_ciphers off;",
      "+# Upstream / origin TLS hop (verify the negotiated group independently)",
      "+proxy_ssl_protocols TLSv1.3;",
      "+proxy_ssl_conf_command Curves X25519MLKEM768:X25519;",
    ].join("\n"),
    verify_command: "nginx -t && " + VERIFY_HYBRID_TLS,
    notes: "Requires OpenSSL 3.5+ (or BoringSSL / AWS-LC). Stock Ubuntu 24.04 ships OpenSSL 3.0.13 without native ML-KEM; test multi-packet ClientHello in staging before cutover." + TLS_TEST_SCOPE,
  },
  {
    id: "openssh-hybrid-kex",
    technology: "OpenSSH (sshd_config)",
    category: "transport-ssh",
    phase: "30-day",
    target_surface: "sshd_config",
    title: "OpenSSH 9.9+ hybrid mlkem768x25519-sha256 + sntrup761 KexAlgorithms",
    summary: "Prefer hybrid mlkem768x25519-sha256 on OpenSSH 9.9+, retaining sntrup761x25519-sha512@openssh.com and classical curve25519-sha256 fallback.",
    hybrid_first: true,
    hybrid_algorithms: ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
    standards: ["NIST FIPS 203"],
    diff: [
      "--- a/sshd_config",
      "+++ b/sshd_config",
      "@@ -1,2 +1,3 @@",
      "-KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org",
      "+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
      " HostKeyAlgorithms ssh-ed25519",
      "+# On OpenSSH 9.0-9.8, keep sntrup761x25519-sha512@openssh.com,curve25519-sha256 until upgrading to 9.9+.",
    ].join("\n"),
    verify_command: "sshd -t && ssh -Q kex | grep -E 'mlkem768x25519-sha256|sntrup761x25519-sha512'",
    notes: "These checks show syntax and local client support only. Verify the selected exchange on a separate authorized session while retaining access.",
  },
  {
    id: "wireguard-rosenpass-pq-psk",
    technology: "WireGuard + Rosenpass PQ-PSK",
    category: "transport-vpn",
    phase: "90-day",
    target_surface: "wg0.conf",
    title: "WireGuard wg0.conf + out-of-band Rosenpass PQ-PSK sidecar",
    summary: "Evaluate out-of-band preshared-key rotation with your WireGuard peers. Confirm the key source and rotation policy separately.",
    hybrid_first: true,
    hybrid_algorithms: ["Rosenpass PQ-PSK", "WireGuard Curve25519"],
    standards: ["RFC 7748"],
    diff: [
      "--- a/wg0.conf",
      "+++ b/wg0.conf",
      "@@ -4,5 +4,8 @@",
      " MTU = 1420",
      " ",
      " [Peer]",
      " PublicKey = <REDACTED_PEER_PUBLIC_KEY>",
      "+# PQ-PSK rotated in memory every ~2 min by rosenpass sidecar (`wg set wg0 peer ... preshared-key <REDACTED_VIA_ROSENPASS>`):",
      "+# Never write static PresharedKey values into wg0.conf on disk.",
      " AllowedIPs = 198.51.100.2/32",
      "+PersistentKeepalive = 25",
    ].join("\n"),
    verify_command: "rosenpass --version && wg show wg0 latest-handshakes",
    notes: "Handshake timestamps show activity only. Confirm key rotation with non-sensitive status metrics for each peer. Never export peer keys.",
  },
  {
    id: "jwt-cookie-4kb-mitigation",
    technology: "JWT / Cookie 4 KB Breakage Mitigation (Node / Go / Rust / Python)",
    category: "auth-cookie-4kb",
    phase: "90-day",
    target_surface: "session-auth",
    title: "Opaque session cookie pattern (avoid 4,412 B ML-DSA-65 cookie overflow)",
    summary: "Replace browser-cookie asymmetric JWTs before FIPS 204 ML-DSA-65 signatures (3,309 B raw / 4,412 B base64url, ~4.7 KB JWT) exceed the 4,096 B cookie budget.",
    hybrid_first: true,
    hybrid_algorithms: ["Opaque 32-byte session reference / HMAC-SHA256 cookie", "ML-DSA-65 in Authorization header only"],
    standards: ["NIST FIPS 204", "NIST FIPS 198-1"],
    diff: [
      "--- a/session-cookie.diff",
      "+++ b/session-cookie.diff",
      "@@ -1,2 +1,8 @@",
      "-// BEFORE: Asymmetric JWT inside Set-Cookie overflows 4,096 B cookie budget under ML-DSA-65 (4,412 B b64url sig)",
      '-res.setHeader("Set-Cookie", "session=" + jwt.sign({ sub, role }, signingRef, { algorithm: "RS256" }) + "; HttpOnly; Secure; SameSite=Lax");',
      "+// AFTER (Node / Go / Rust / Python): 32-byte random opaque session ID (43 B base64url) in short-lived cookie",
      '+const sid = crypto.randomBytes(32).toString("base64url"); // Node: opaque session ID',
      "+// Go:     buf := make([]byte, 32); rand.Read(buf); sid := base64.RawURLEncoding.EncodeToString(buf)",
      "+// Rust:   let mut buf = [0u8; 32]; OsRng.fill_bytes(&mut buf); // encode base64url & store claims server-side",
      "+// Python: sid = os.urandom(32)  # base64.urlsafe_b64encode(sid).rstrip(b'=').decode() -> 43 B cookie value",
      "+await sessionStore.put(sid, { sub, role }, { ttlSeconds: 900 });",
      '+res.setHeader("Set-Cookie", ["sid=" + sid, "Max-Age=900", "Path=/", "HttpOnly", "Secure", "SameSite=Lax"].join("; "));',
      "+// Keep federated OIDC/ML-DSA-65 tokens in Authorization: Bearer <token> headers (verify >=8 KB proxy buffers).",
    ].join("\n"),
    verify_command: "curl -sI https://example.com/ | grep -i '^set-cookie:' | awk '{ print length, \"bytes (cookie budget: 4096)\" }'",
    notes: "The 32-byte opaque identifier encodes to 43 base64url characters. Include the cookie name and attributes in your size tests.",
  },
  {
    id: "caddy-tls13-hybrid",
    technology: "Caddy (Caddyfile)",
    category: "transport-tls",
    phase: "30-day",
    target_surface: "Caddyfile",
    title: "Caddy TLS 1.3 hybrid x25519mlkem768 + classical fallback",
    summary: "Remove TLS 1.2 ceilings in Caddyfile and prefer hybrid x25519mlkem768 alongside classical x25519 (Go 1.24+ / Caddy 2.10+), while auditing HTTPS reverse_proxy origin hops.",
    hybrid_first: true,
    hybrid_algorithms: ["X25519MLKEM768", "X25519"],
    standards: ["NIST FIPS 203", "RFC 10024"],
    diff: [
      "--- a/Caddyfile",
      "+++ b/Caddyfile",
      "@@ -1,7 +1,7 @@",
      " app.example.com {",
      "   tls {",
      "-    protocols tls1.2 tls1.2",
      "-    curves x25519",
      "+    protocols tls1.3",
      "+    curves x25519mlkem768 x25519",
      "   }",
      "   reverse_proxy https://origin.internal:8443",
      " }",
    ].join("\n"),
    verify_command: "caddy validate --config Caddyfile && " + VERIFY_HYBRID_TLS,
    notes: "Verify QUIC packet handling at the 1,200-byte UDP payload minimum and upgrade the reverse_proxy origin backend so internal hops also negotiate X25519MLKEM768." + TLS_TEST_SCOPE,
  },
  {
    id: "envoy-tls13-hybrid",
    technology: "Envoy (envoy.yaml)",
    category: "transport-tls",
    phase: "30-day",
    target_surface: "envoy.yaml",
    title: "Envoy Downstream & Upstream hybrid X25519MLKEM768 TLS 1.3",
    summary: "Configure TLS 1.3 and hybrid X25519MLKEM768:X25519 on both Envoy DownstreamTlsContext and UpstreamTlsContext (BoringSSL) to eliminate classical origin legs.",
    hybrid_first: true,
    hybrid_algorithms: ["X25519MLKEM768", "X25519", "P-256"],
    standards: ["NIST FIPS 203", "RFC 10024"],
    diff: [
      "--- a/envoy.yaml",
      "+++ b/envoy.yaml",
      "@@ -1,5 +1,6 @@",
      " common_tls_context:",
      "   tls_params:",
      "-    tls_minimum_protocol_version: TLSv1_2",
      "-    tls_maximum_protocol_version: TLSv1_2",
      "-    ecdh_curves: [X25519, P-256]",
      "+    tls_minimum_protocol_version: TLSv1_3",
      "+    tls_maximum_protocol_version: TLSv1_3",
      "+    ecdh_curves: [X25519MLKEM768, X25519, P-256]",
      "+# Apply identically to DownstreamTlsContext and UpstreamTlsContext",
    ].join("\n"),
    verify_command: "envoy --mode validate -c envoy.yaml && " + VERIFY_HYBRID_TLS,
    notes: "Envoy ships BoringSSL with native X25519MLKEM768; updating UpstreamTlsContext prevents an unmigrated cluster-to-origin classical TLS hop." + TLS_TEST_SCOPE,
  },
  {
    id: "haproxy-tls13-hybrid",
    technology: "HAProxy (haproxy.cfg)",
    category: "transport-tls",
    phase: "30-day",
    target_surface: "haproxy.cfg",
    title: "HAProxy + OpenSSL 3.5+ / AWS-LC hybrid TLS 1.3 bind & backend",
    summary: "Lift TLS 1.2 restrictions in HAProxy global defaults and enable hybrid X25519MLKEM768:X25519 across both frontend listeners and SSL backend servers.",
    hybrid_first: true,
    hybrid_algorithms: ["X25519MLKEM768", "X25519", "P-256"],
    standards: ["NIST FIPS 203", "RFC 10024"],
    diff: [
      "--- a/haproxy.cfg",
      "+++ b/haproxy.cfg",
      "@@ -1,3 +1,5 @@",
      " global",
      "-  ssl-default-bind-options no-tlsv13 force-tlsv12",
      "-  ssl-default-server-options force-tlsv12",
      "+  ssl-default-bind-options ssl-min-ver TLSv1.3",
      "+  ssl-default-bind-curves X25519MLKEM768:X25519:P-256",
      "+  ssl-default-server-options ssl-min-ver TLSv1.3",
      "+  ssl-default-server-curves X25519MLKEM768:X25519:P-256",
    ].join("\n"),
    verify_command: "haproxy -c -f haproxy.cfg && " + VERIFY_HYBRID_TLS,
    notes: "Requires HAProxy built against OpenSSL 3.5+ or AWS-LC; verify the negotiated group on every backend hop." + TLS_TEST_SCOPE,
  },
  {
    id: "terraform-cloud-tls13-hybrid",
    technology: "Terraform (AWS ALB / CloudFront & GCP SSL Policy)",
    category: "cloud-tls-policy",
    phase: "30-day",
    target_surface: "main.tf",
    title: "Terraform AWS PQ TLS 1.3 ALB & GCP TLS 1.3 SSL policy",
    summary: "Request hybrid key exchange for capable clients. Check provider support and the effect of raising the minimum version separately.",
    hybrid_first: true,
    hybrid_algorithms: ["X25519MLKEM768", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "X25519"],
    standards: ["NIST FIPS 203", "RFC 10024"],
    diff: [
      "--- a/main.tf",
      "+++ b/main.tf",
      "@@ -1,8 +1,9 @@",
      ' resource "aws_lb_listener" "https" {',
      '-  ssl_policy = "ELBSecurityPolicy-2016-08"',
      '+  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"',
      " }",
      " ",
      ' resource "google_compute_ssl_policy" "edge" {',
      '-  profile         = "MODERN"',
      '-  min_tls_version = "TLS_1_2"',
      '+  profile         = "RESTRICTED"',
      '+  min_tls_version = "TLS_1_3"',
      '+  post_quantum_key_exchange = "ENABLED"',
      " }",
    ].join("\n"),
    verify_command: "terraform validate",
    notes: "The ALB policy permits classical clients. Google Cloud sets post-quantum key exchange independently of the TLS minimum. Confirm the negotiated group on both legs.",
  },
];

const SNIPPET_BY_ID = new Map(SNIPPET_CATALOG.map(s => [s.id, s]));

function uniqueSorted(list) {
  return [...new Set(list.filter(Boolean))].sort();
}

function validateRemediationSnippet(snippet) {
  const errors = [];
  if (!snippet || typeof snippet !== "object") {
    return { valid: false, errors: ["snippet must be an object"] };
  }
  for (const field of ["id", "technology", "category", "phase", "title", "summary", "diff", "verify_command"]) {
    if (typeof snippet[field] !== "string" || !snippet[field].trim()) {
      errors.push(`missing required string field "${field}"`);
    }
  }
  if (snippet.hybrid_first !== true) {
    errors.push(`snippet "${snippet.id || "unknown"}" must set hybrid_first: true`);
  }
  if (!Array.isArray(snippet.hybrid_algorithms) || snippet.hybrid_algorithms.length === 0) {
    errors.push(`snippet "${snippet.id || "unknown"}" must declare non-empty hybrid_algorithms[]`);
  }

  if (/\bwg\s+(?:showconf\b|show\b[^|&;\n]*\b(?:dump|preshared-keys|private-key)\b)/i.test(snippet.verify_command)) {
    errors.push("Verification commands must not request WireGuard key material");
  }
  const diff = String(snippet.diff || "");
  const diffLines = diff.split(/\r?\n/);
  const hasFromHeader = diffLines.some(l => l.startsWith("--- "));
  const hasToHeader = diffLines.some(l => l.startsWith("+++ "));
  const hasHunk = diffLines.some(l => /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/.test(l));
  const hasAddedLine = diffLines.some(l => l.startsWith("+") && !l.startsWith("+++ "));
  if (!hasFromHeader || !hasToHeader || !hasHunk || !hasAddedLine) {
    errors.push(`snippet "${snippet.id || "unknown"}" diff must be valid unified diff format (---/+++/@@/+ lines)`);
  }

  // Hybrid-first guardrail: reject raw non-hybrid PQ-only directives and require hybrid guidance
  for (const line of diffLines) {
    if (PURE_PQ_ONLY_LINE_RX.test(line) && !HYBRID_COMPLIANT_RX.test(line)) {
      errors.push(`snippet "${snippet.id || "unknown"}" recommends non-hybrid pure PQ directive: ${line.trim()}`);
    }
  }
  if (snippet.category !== "auth-cookie-4kb") {
    const hybridSurface = [diff, ...(snippet.hybrid_algorithms || [])].join("\n");
    if (!HYBRID_COMPLIANT_RX.test(hybridSurface)) {
      errors.push(`snippet "${snippet.id || "unknown"}" must recommend a hybrid PQC baseline (X25519MLKEM768 / mlkem768x25519-sha256 / Rosenpass / AWS PQ)`);
    }
  } else if (!/ML-DSA-65|4,096|4096|4,412/i.test(diff + " " + String(snippet.summary || ""))) {
    errors.push(`auth-cookie-4kb snippet "${snippet.id || "unknown"}" must address ML-DSA-65 4 KB cookie overflow`);
  }

  const serialized = JSON.stringify(snippet);
  if (SECRET_SUBSTRING_RX.test(serialized) || SNIPPET_SECRET_VALUE_RX.test(diff) || SNIPPET_SECRET_VALUE_RX.test(String(snippet.verify_command || ""))) {
    errors.push(`snippet "${snippet.id || "unknown"}" contains forbidden secret pattern or private-key material`);
  }
  if (HOST_PATH_RX.test(serialized)) {
    errors.push(`snippet "${snippet.id || "unknown"}" contains local host path`);
  }
  if (COMMERCIAL_COPY_RX.test(serialized)) {
    errors.push(`snippet "${snippet.id || "unknown"}" contains forbidden commercial/pricing copy`);
  }

  return { valid: errors.length === 0, errors };
}

function matchRemediationSnippets(scanResult, triage = null) {
  const assets = scanResult?.assets || [];
  const signals = scanResult?.infra_signals || [];
  const breakage = triage?.breakage_report || [];
  const matrix = triage?.matrix || [];
  const byId = new Map(assets.map(a => [a.id, a]));
  const breakageById = new Map(breakage.map(b => [b.id, b]));

  const occRecords = [];
  for (const asset of assets) {
    for (const occ of asset.occurrences || []) {
      if (!occ || !occ.file || isSecretPath(occ.file)) continue;
      occRecords.push({
        assetId: asset.id,
        file: occ.file,
        directive: String(occ.directive || ""),
        pkg: String(occ.package || ""),
      });
    }
  }
  const safeSignals = signals.filter(s => s && (!s.file || !isSecretPath(s.file)));

  const matched = [];
  const addMatch = (id, files, assetIds, breakageIds = []) => {
    const tpl = SNIPPET_BY_ID.get(id);
    if (!tpl) return;
    const validFiles = uniqueSorted(files.filter(f => f && !isSecretPath(f)));
    const validAssets = uniqueSorted(assetIds.filter(a => byId.has(a)));
    const validBreakage = uniqueSorted(breakageIds.filter(b => breakageById.has(b)));
    matched.push({
      id: tpl.id,
      technology: tpl.technology,
      category: tpl.category,
      phase: tpl.phase,
      target_surface: tpl.target_surface,
      title: tpl.title,
      summary: tpl.summary,
      hybrid_first: tpl.hybrid_first,
      hybrid_algorithms: [...tpl.hybrid_algorithms],
      standards: [...tpl.standards],
      diff: tpl.diff,
      verify_command: tpl.verify_command,
      notes: tpl.notes,
      evidence: {
        files: validFiles,
        asset_ids: validAssets,
        breakage_ids: validBreakage,
      },
    });
  };

  // Specific proxy / cloud / SSH / VPN / auth matchers
  const nginxOccs = occRecords.filter(r => /(?:^|\/)[^/]*nginx[^/]*\.conf$/i.test(r.file) || /^ssl_|^nginx/i.test(r.directive));
  const nginxSigs = safeSignals.filter(s => /(?:^|\/)[^/]*nginx[^/]*\.conf$/i.test(s.file || ""));

  const caddyOccs = occRecords.filter(r => /(?:^|\/)Caddyfile$/i.test(r.file) || /^caddy-/i.test(r.directive) || r.pkg === "github.com/caddyserver/caddy");
  const caddySigs = safeSignals.filter(s => /(?:^|\/)Caddyfile$/i.test(s.file || ""));

  const envoyOccs = occRecords.filter(r => /(?:^|\/)[^/]*envoy[^/]*\.ya?ml$/i.test(r.file) || /^envoy-/i.test(r.directive));
  const envoySigs = safeSignals.filter(s => /(?:^|\/)[^/]*envoy[^/]*\.ya?ml$/i.test(s.file || ""));

  const haproxyOccs = occRecords.filter(r => /(?:^|\/)[^/]*haproxy[^/]*\.cfg$/i.test(r.file) || /^haproxy-/i.test(r.directive));
  const haproxySigs = safeSignals.filter(s => /(?:^|\/)[^/]*haproxy[^/]*\.cfg$/i.test(s.file || ""));

  const tfOccs = occRecords.filter(r => /\.(?:tf|hcl)$/i.test(r.file) || /^terraform:/i.test(r.directive));
  const tfSigs = safeSignals.filter(s => /\.(?:tf|hcl)$/i.test(s.file || ""));

  const sshOccs = occRecords.filter(r =>
    /(?:^|\/)ssh(?:d)?_config$/i.test(r.file)
    || r.assetId === "sntrup761-hybrid"
    || /^(?:ssh2|paramiko)$/i.test(r.pkg)
  );
  const sshSigs = safeSignals.filter(s => s.type === "hybrid-ssh-kex" || /(?:^|\/)ssh(?:d)?_config$/i.test(s.file || ""));

  const wgOccs = occRecords.filter(r =>
    /(?:^|\/)wg\d*\.conf$/i.test(r.file)
    || r.assetId === "wireguard-classical"
    || r.assetId === "wireguard-pq-psk"
    || /^wireguard-/i.test(r.directive)
    || r.pkg === "golang.zx2c4.com/wireguard"
  );
  const wgSigs = safeSignals.filter(s => s.type === "udp-wireguard" || /(?:^|\/)wg\d*\.conf$/i.test(s.file || ""));

  const jwtBreakage = breakageById.get("jwt-cookie-4kb-ceiling");
  const jwtSigs = safeSignals.filter(s => s.type === "jwt-auth-surface");
  const pqSigAssets = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"].filter(id => byId.has(id));

  const hasSpecificProxyOrCloud = Boolean(
    nginxOccs.length || nginxSigs.length
    || caddyOccs.length || caddySigs.length
    || envoyOccs.length || envoySigs.length
    || haproxyOccs.length || haproxySigs.length
    || tfOccs.length || tfSigs.length
  );
  const hasClassicalTlsEndpoint = matrix.some(r => r.surface_type === "tls-endpoint" && r.quantum_safe === false);
  const genericTlsAssets = ["tls-12-classical", "legacy-tls", "x25519", "ecdh-nist"].filter(id => byId.has(id));

  // 1. Nginx TLS 1.3 hybrid (explicit nginx config OR generic TLS fallback when no other proxy/cloud matched)
  if (nginxOccs.length || nginxSigs.length) {
    addMatch(
      "nginx-tls13-hybrid",
      [...nginxOccs.map(r => r.file), ...nginxSigs.map(s => s.file)],
      nginxOccs.map(r => r.assetId),
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop", "pure-pq-without-hybrid", "udp-quic-mtu-fragmentation"]
    );
  } else if (!hasSpecificProxyOrCloud && (byId.has("tls-12-classical") || byId.has("legacy-tls") || breakageById.has("cdn-origin-classical-tls-hop") || hasClassicalTlsEndpoint)) {
    const tlsFiles = occRecords.filter(r => genericTlsAssets.includes(r.assetId)).map(r => r.file);
    addMatch(
      "nginx-tls13-hybrid",
      tlsFiles,
      genericTlsAssets,
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop", "pure-pq-without-hybrid"]
    );
  }

  // 2. OpenSSH hybrid KEX
  if (sshOccs.length || sshSigs.length) {
    addMatch(
      "openssh-hybrid-kex",
      [...sshOccs.map(r => r.file), ...sshSigs.map(s => s.file)],
      sshOccs.map(r => r.assetId),
      []
    );
  }

  // 3. WireGuard + Rosenpass PQ-PSK
  if (wgOccs.length || wgSigs.length) {
    addMatch(
      "wireguard-rosenpass-pq-psk",
      [...wgOccs.map(r => r.file), ...wgSigs.map(s => s.file)],
      wgOccs.map(r => r.assetId),
      ["udp-quic-mtu-fragmentation"]
    );
  }

  // 4. JWT / Cookie 4 KB Breakage Mitigation
  if (jwtBreakage || jwtSigs.length) {
    const jwtFiles = [
      ...(jwtBreakage?.occurrences || []).map(o => o.file),
      ...jwtSigs.map(s => s.file),
      ...occRecords.filter(r => pqSigAssets.includes(r.assetId)).map(r => r.file),
    ];
    const jwtAssetIds = [
      ...(jwtBreakage?.trigger_assets || []),
      ...pqSigAssets,
    ];
    addMatch(
      "jwt-cookie-4kb-mitigation",
      jwtFiles,
      jwtAssetIds,
      ["jwt-cookie-4kb-ceiling"]
    );
  }

  // 5. Caddy TLS 1.3 hybrid
  if (caddyOccs.length || caddySigs.length) {
    addMatch(
      "caddy-tls13-hybrid",
      [...caddyOccs.map(r => r.file), ...caddySigs.map(s => s.file)],
      caddyOccs.map(r => r.assetId),
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop", "udp-quic-mtu-fragmentation"]
    );
  }

  // 6. Envoy TLS 1.3 hybrid
  if (envoyOccs.length || envoySigs.length) {
    addMatch(
      "envoy-tls13-hybrid",
      [...envoyOccs.map(r => r.file), ...envoySigs.map(s => s.file)],
      envoyOccs.map(r => r.assetId),
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop", "udp-quic-mtu-fragmentation"]
    );
  }

  // 7. HAProxy TLS 1.3 hybrid
  if (haproxyOccs.length || haproxySigs.length) {
    addMatch(
      "haproxy-tls13-hybrid",
      [...haproxyOccs.map(r => r.file), ...haproxySigs.map(s => s.file)],
      haproxyOccs.map(r => r.assetId),
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop"]
    );
  }

  // 8. Terraform AWS / GCP TLS 1.3 policy
  if (tfOccs.length || tfSigs.length) {
    addMatch(
      "terraform-cloud-tls13-hybrid",
      [...tfOccs.map(r => r.file), ...tfSigs.map(s => s.file)],
      tfOccs.map(r => r.assetId),
      ["tls12-no-hybrid-mlkem", "cdn-origin-classical-tls-hop"]
    );
  }

  return matched;
}

module.exports = {
  COMMERCIAL_COPY_RX,
  HYBRID_COMPLIANT_RX,
  PURE_PQ_ONLY_LINE_RX,
  SNIPPET_BY_ID,
  SNIPPET_CATALOG,
  SNIPPET_SECRET_VALUE_RX,
  matchRemediationSnippets,
  validateRemediationSnippet,
};
