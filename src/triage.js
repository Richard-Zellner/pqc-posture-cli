"use strict";
// Deterministic HNDL Triage Matrix and Signature/Cookie/MTU/Origin-Hop Breakage Analyzer.
// Zero third-party dependencies.

const { tlsEvidence } = require("./index");

const BUCKETS = {
  NEEDS_VERIFICATION: "needs_verification",
  REMEDIATE_BROKEN_NOW: "remediate_broken_now",
  IMMEDIATE_HNDL: "immediate_hndl_fix",
  STAGE_WEBPKI_2031: "stage_webpki_2031",
  QUANTUM_RESILIENT: "quantum_resilient",
};

const PQ_SIZES = {
  "ml-kem-512": { publicKeyBytes: 800, ciphertextBytes: 768, nistLevel: 1 },
  "ml-kem-768": { publicKeyBytes: 1184, ciphertextBytes: 1088, nistLevel: 3 },
  "ml-kem-1024": { publicKeyBytes: 1568, ciphertextBytes: 1568, nistLevel: 5 },
  "ml-dsa-44": { publicKeyBytes: 1312, signatureBytes: 2420, nistLevel: 2 },
  "ml-dsa-65": { publicKeyBytes: 1952, signatureBytes: 3309, nistLevel: 3 },
  "ml-dsa-87": { publicKeyBytes: 2592, signatureBytes: 4627, nistLevel: 5 },
  "slh-dsa": { minPublicKeyBytes: 32, maxPublicKeyBytes: 64, minSignatureBytes: 7856, maxSignatureBytes: 49856 },
  ed25519: { publicKeyBytes: 32, signatureBytes: 64, nistLevel: 0 },
  "ecdsa-p256": { publicKeyBytes: 64, signatureBytes: 64, nistLevel: 0 },
  "rsa-2048": { publicKeyBytes: 256, signatureBytes: 256, nistLevel: 0 },
  HTTP_COOKIE_LIMIT_BYTES: 4096,
  UDP_IPV4_MTU_BYTES: 1500,
  UDP_IPV6_MIN_MTU_BYTES: 1280,
  QUIC_INITIAL_MIN_BYTES: 1200,
  WIREGUARD_DEFAULT_MTU_BYTES: 1420,
  HYBRID_X25519MLKEM768_SHARE_BYTES: 1216,
  TYPICAL_CLASSICAL_CLIENTHELLO_BYTES: 320,
};

function base64urlLen(bytes) {
  return Math.ceil((bytes * 4) / 3);
}

function computeMoscaWindow({ secretYears = 10, migrationYears = 3, baseYear = new Date().getUTCFullYear(), regime = "general" } = {}) {
  const x = Number.isFinite(Number(secretYears)) ? Math.max(0, Number(secretYears)) : 10;
  const y = Number.isFinite(Number(migrationYears)) ? Math.max(0, Number(migrationYears)) : 3;
  const sum = x + y;
  return {
    confidentiality_years: x,
    migration_years: y,
    mosca_horizon_years: sum,
    migration_completion_year: baseYear + y,
    confidentiality_until_year: baseYear + sum,
    ...(regime === "federal" ? { eo14412_kem_deadline: "2030-12-31", eo14412_sig_deadline: "2031-12-31" } : {}),
  };
}

function scopeNote(regime) {
  return regime === "federal"
    ? "EO 14412 covers federal high-value assets and high-impact systems outside national security systems. Key establishment by 2030-12-31 and signatures by 2031-12-31. Confirm contractual scope."
    : "NIST IR 8547 deprecates quantum-vulnerable public-key schemes after 2030 and disallows them after 2035 under NIST guidance. Check your own requirements.";
}

function classifyAsset(asset, regime = "general") {
  const federal = regime === "federal";
  if (asset.hndl === "broken-classically") {
    return { bucket: BUCKETS.REMEDIATE_BROKEN_NOW, priority: "P0", deadline: "Immediate",
      rationale: "Classically weak or deprecated. Verify and remediate the affected use." };
  }
  if (asset.quantumSafe == null) {
    return { bucket: BUCKETS.NEEDS_VERIFICATION, priority: "Review", deadline: "Verify use",
      rationale: "Confirm the implementation, parameter set and deployment before crediting protection." };
  }
  if (asset.quantumSafe) {
    return { bucket: BUCKETS.QUANTUM_RESILIENT, priority: "P3", deadline: "Verify use",
      rationale: "Algorithm-level assessment only. Verify deployment, protocol negotiation and fallback separately." };
  }
  if (asset.primitive === "signature") {
    return { bucket: BUCKETS.STAGE_WEBPKI_2031, priority: "P2", deadline: federal ? "2031-12-31" : "Plan migration",
      rationale: "Migrate authentication and signing. A signature alone does not expose recorded sessions." };
  }
  return { bucket: BUCKETS.IMMEDIATE_HNDL, priority: "P1", deadline: federal ? "2030-12-31" : "Prioritize by data lifetime",
    rationale: "Potential harvest-now-decrypt-later exposure. Confirm key establishment on each hop, including fallback." };
}

function analyzeBreakage(scanResult, options = {}) {
  const assets = scanResult.assets || [];
  const signals = scanResult.infra_signals || [];
  const tlsChecks = options.tlsChecks || [];
  const byId = new Map(assets.map(a => [a.id, a]));
  const risks = [];

  const collectOccs = ids => {
    const out = [];
    const seen = new Set();
    for (const id of ids) {
      const a = byId.get(id);
      if (!a) continue;
      for (const o of a.occurrences || []) {
        const key = `${o.file}:${o.line || 0}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ file: o.file, ...(o.line ? { line: o.line } : {}) });
      }
    }
    return out.slice(0, 15);
  };

  // 1. 4 KB HTTP Cookie / JWT Signature Bloat
  const jwtSignals = signals.filter(s => s.type === "jwt-auth-surface");
  const pqSigIds = [...byId.keys()].filter(id => /^(?:ml|slh)-dsa/.test(id));
  const asymJwtAssetIds = ["rsa-2048", "ecdsa-p256", "ed25519"].filter(id => {
    const a = byId.get(id);
    if (!a) return false;
    return (a.occurrences || []).some(o => o.package && /^(?:jsonwebtoken|jose|jwks-rsa|openid-client|pyjwt|python-jose|authlib|github\.com\/golang-jwt\/jwt|github\.com\/go-jose\/go-jose)$/i.test(o.package));
  });
  if (jwtSignals.length || asymJwtAssetIds.length) {
    const mldsa65SigBytes = PQ_SIZES["ml-dsa-65"].signatureBytes;
    const mldsa65B64Chars = base64urlLen(mldsa65SigBytes);
    const estJwtBytes = mldsa65B64Chars + 300; // typical header + claims + dots
    const triggers = [...new Set([...asymJwtAssetIds, ...pqSigIds])];
    const occs = [...collectOccs(triggers)];
    for (const s of jwtSignals) {
      if (!occs.some(o => o.file === s.file && o.line === s.line)) occs.push({ file: s.file, line: s.line });
    }
    risks.push({
      id: "jwt-cookie-4kb-ceiling",
      category: "signature-cookie-bloat",
      severity: estJwtBytes > PQ_SIZES.HTTP_COOKIE_LIMIT_BYTES ? "high" : "medium",
      title: "Test the 4 KB cookie budget before using ML-DSA-65 in a JWT",
      trigger_assets: triggers,
      occurrences: occs.slice(0, 15),
      measured_bytes: {
        classical_es256_ed25519_sig: PQ_SIZES.ed25519.signatureBytes,
        ml_dsa_44_sig: PQ_SIZES["ml-dsa-44"].signatureBytes,
        ml_dsa_65_sig: mldsa65SigBytes,
        ml_dsa_65_base64url_sig: mldsa65B64Chars,
        estimated_ml_dsa_65_jwt_bytes: estJwtBytes,
        ml_dsa_87_sig: PQ_SIZES["ml-dsa-87"].signatureBytes,
      },
      limit_bytes: PQ_SIZES.HTTP_COOKIE_LIMIT_BYTES,
      impact: `An ML-DSA-65 (FIPS 204) signature is ${mldsa65SigBytes} bytes (${mldsa65B64Chars} base64url chars, ~${estJwtBytes} B total JWT), exceeding a 4,096-byte cookie budget (RFC 6265 minimum recommended capacity) and inflating every request header.`,
      mitigation: "Prefer opaque server-side session IDs or HMAC-SHA256 (32 B MAC, quantum-resilient) for first-party cookies; keep federated ML-DSA tokens in Authorization headers and verify >=8 KB proxy header buffers.",
    });
  }

  // 2. UDP / QUIC / WireGuard MTU Fragmentation
  const udpSignals = signals.filter(s => s.type === "udp-wireguard" || s.type === "quic-http3");
  const kemOrTransportIds = ["ml-kem-512", "ml-kem-768", "ml-kem-1024", "wireguard-classical", "wireguard-pq-psk", "x25519", "ecdh-nist"].filter(id => byId.has(id));
  const hasTransportConfig = (assets || []).some(a =>
    (a.occurrences || []).some(o => /(?:nginx\.conf|Caddyfile|envoy\.ya?ml|haproxy\.cfg|wg\d*\.conf)$/i.test(o.file || ""))
  );
  if (udpSignals.length || hasTransportConfig || ["ml-kem-768", "ml-kem-1024", "wireguard-classical", "wireguard-pq-psk"].some(id => byId.has(id))) {
    const estClientHello = PQ_SIZES.TYPICAL_CLASSICAL_CLIENTHELLO_BYTES + PQ_SIZES.HYBRID_X25519MLKEM768_SHARE_BYTES - 32;
    const occs = [...collectOccs(kemOrTransportIds)];
    for (const s of udpSignals) {
      if (!occs.some(o => o.file === s.file && o.line === s.line)) occs.push({ file: s.file, line: s.line });
    }
    risks.push({
      id: "udp-quic-mtu-fragmentation",
      category: "mtu-fragmentation",
      severity: udpSignals.length ? "high" : "medium",
      title: "UDP / QUIC / WireGuard MTU fragmentation and multi-packet TLS ClientHello",
      trigger_assets: kemOrTransportIds,
      occurrences: occs.slice(0, 15),
      measured_bytes: {
        hybrid_x25519mlkem768_keyshare: PQ_SIZES.HYBRID_X25519MLKEM768_SHARE_BYTES,
        replacement_delta: PQ_SIZES.HYBRID_X25519MLKEM768_SHARE_BYTES - 32,
        estimated_hybrid_clienthello: estClientHello,
        ipv6_min_mtu: PQ_SIZES.UDP_IPV6_MIN_MTU_BYTES,
        wireguard_default_mtu: PQ_SIZES.WIREGUARD_DEFAULT_MTU_BYTES,
        ethernet_mtu: PQ_SIZES.UDP_IPV4_MTU_BYTES,
      },
      limit_bytes: PQ_SIZES.UDP_IPV6_MIN_MTU_BYTES,
      impact: "Replacing a 32-byte X25519 share with a 1,216-byte X25519MLKEM768 share adds 1,184 bytes (RFC 10024). Example ClientHello: " + estClientHello + " bytes. QUIC can split the message across packets. Measure actual paths.",
      mitigation: "Test middleboxes, firewalls, and QUIC/HTTP3 listeners against multi-packet X25519MLKEM768 ClientHello in staging; keep WireGuard PQ upgrades out-of-band via Rosenpass preshared-key rotation.",
    });
  }

  // 3. Unmigrated CDN / Edge-to-Origin Classical TLS Hop
  const originSignals = signals.filter(s => s.type === "origin-tls-hop");
  const hybridEdgeWithClassicalOrigin = Boolean(
    options.cdnEdgeHybrid
    || (signals.some(s => s.type === "hybrid-tls-listener") && (originSignals.length > 0 || byId.has("tls-12-classical")))
    || (tlsChecks.some(t => tlsEvidence(t).hybrid) && (byId.has("x25519") || byId.has("ecdh-nist") || byId.has("tls-12-classical")))
  );
  if (originSignals.length || hybridEdgeWithClassicalOrigin) {
    const triggers = ["x25519", "ecdh-nist", "tls-12-classical", "ml-kem-768"].filter(id => byId.has(id));
    const occs = originSignals.map(s => ({ file: s.file, line: s.line }));
    risks.push({
      id: "cdn-origin-classical-tls-hop",
      category: "edge-to-origin-gap",
      severity: "high",
      title: "Verify the edge-to-origin TLS hop separately",
      trigger_assets: triggers,
      occurrences: occs.slice(0, 15),
      measured_bytes: null,
      limit_bytes: null,
      impact: "Browser-to-edge protection does not establish the negotiated group on upstream or origin connections.",
      mitigation: "Upgrade origin TLS termination to OpenSSL 3.5+ / BoringSSL / AWS-LC / Go 1.24+ with X25519MLKEM768:X25519, or terminate origin traffic over a PQ-protected tunnel.",
    });
  }

  // 4. TLS 1.2 Lock-In (No Hybrid ML-KEM Available)
  const minimums = signals.filter(s => s.type === "tls12-minimum");
  if (minimums.length) {
    risks.push({
      id: "tls12-minimum", category: "protocol-floor", severity: "medium",
      title: "Check TLS fallback", trigger_assets: [],
      occurrences: minimums.map(({ file, line }) => ({ file, line })), measured_bytes: null, limit_bytes: null,
      impact: "A TLS 1.2 minimum permits older connections and does not specify the maximum version.",
      mitigation: "Check supported versions and measure key exchange for each class of client.",
    });
  }
  const tls12Signals = signals.filter(s => s.type === "tls12-only");
  if (byId.has("tls-12-classical") || byId.has("legacy-tls") || tls12Signals.length) {
    const triggers = ["tls-12-classical", "legacy-tls"].filter(id => byId.has(id));
    const occs = [...collectOccs(triggers)];
    for (const s of tls12Signals) {
      if (!occs.some(o => o.file === s.file && o.line === s.line)) occs.push({ file: s.file, line: s.line });
    }
    risks.push({
      id: "tls12-no-hybrid-mlkem",
      category: "protocol-ceiling",
      severity: "high",
      title: "TLS 1.2 or older cannot negotiate RFC 10024 hybrid groups",
      trigger_assets: triggers,
      occurrences: occs.slice(0, 15),
      measured_bytes: null,
      limit_bytes: null,
      impact: "X25519MLKEM768 requires TLS 1.3. Verify both protocol support and key exchange on each connection.",
      mitigation: "Enable TLS 1.3 with hybrid group preference X25519MLKEM768:X25519 and retire TLS 1.0/1.1 immediately.",
    });
  }

  // 5. Pure-PQ Without Hybrid Guard
  const purePqSignals = signals.filter(s => s.type === "pure-pq-kex");
  if (purePqSignals.length) {
    risks.push({
      id: "pure-pq-without-hybrid",
      category: "hybrid-first-violation",
      severity: "medium",
      title: "Check standalone ML-KEM configuration against the intended hybrid profile",
      trigger_assets: ["ml-kem-512", "ml-kem-768", "ml-kem-1024"].filter(id => byId.has(id)),
      occurrences: purePqSignals.map(s => ({ file: s.file, line: s.line })),
      measured_bytes: null,
      limit_bytes: null,
      impact: "Deploying raw ML-KEM without classical X25519/P-256 pairing risks interoperability failures and drops classical fallback protection.",
      mitigation: "Configure hybrid X25519MLKEM768:X25519 (TLS 1.3) or mlkem768x25519-sha256 (OpenSSH 9.9+) and check fallback behavior independently.",
    });
  }

  return risks;
}

function triageScan(scanResult, options = {}) {
  const assets = scanResult.assets || [];
  const tlsChecks = options.tlsChecks || [];
  const regime = options.regime || "general";
  const mosca = computeMoscaWindow({
    regime,
    secretYears: options.secretYears,
    migrationYears: options.migrationYears,
    baseYear: options.baseYear ?? (scanResult.scanned_at ? new Date(scanResult.scanned_at).getUTCFullYear() : undefined),
  });

  const matrix = [];
  const buckets = {
    [BUCKETS.NEEDS_VERIFICATION]: [],
    [BUCKETS.REMEDIATE_BROKEN_NOW]: [],
    [BUCKETS.IMMEDIATE_HNDL]: [],
    [BUCKETS.STAGE_WEBPKI_2031]: [],
    [BUCKETS.QUANTUM_RESILIENT]: [],
  };

  for (const asset of assets) {
    const cls = classifyAsset(asset, regime);
    const row = {
      surface_type: "algorithm",
      id: asset.id,
      name: asset.name,
      ...(asset.oid ? { oid: asset.oid } : {}),
      primitive: asset.primitive,
      nist_level: asset.nistLevel,
      ...(asset.targetLevel ? { target_category: asset.targetLevel } : {}),
      quantum_safe: asset.quantumSafe,
      evidence: asset.evidence || "reference",
      standard: asset.standard,
      hndl_exposure: asset.hndl,
      eo14412_status: asset.eo14412,
      bucket: cls.bucket,
      priority: cls.priority,
      deadline: cls.deadline,
      rationale: cls.rationale,
      remediation: asset.remediation,
      occurrence_count: (asset.occurrences || []).length,
      occurrences: (asset.occurrences || []).map(o => ({ file: o.file, ...(o.line ? { line: o.line } : {}), ...(o.package ? { package: o.package } : {}) })),
    };
    matrix.push(row);
    buckets[cls.bucket].push(row);
  }

  for (const ep of tlsChecks) {
    const { hybrid, legacy, known, trial } = tlsEvidence(ep);
    const bucket = legacy ? BUCKETS.REMEDIATE_BROKEN_NOW : hybrid ? BUCKETS.QUANTUM_RESILIENT
      : known ? BUCKETS.IMMEDIATE_HNDL : BUCKETS.NEEDS_VERIFICATION;
    const row = {
      surface_type: "tls-endpoint",
      id: "tls:" + ep.hostname,
      name: ep.hostname + " (" + (ep.protocol || "TLS") + ")",
      primitive: "protocol",
      evidence: "negotiated-session",
      quantum_safe: known ? hybrid : null,
      standard: hybrid ? "RFC 10024 hybrid key agreement" : (ep.protocol || "TLS"),
      hndl_exposure: hybrid ? "protected-this-session" : known ? "exposed-this-session" : "unverified",
      eo14412_status: "not-assessed",
      bucket,
      priority: legacy ? "P0" : hybrid ? "P3" : known ? "P1" : "Review",
      deadline: legacy ? "Immediate" : hybrid || !known ? "Verify coverage" : regime === "federal" ? "2030-12-31" : "Prioritize by data lifetime",
      rationale: (ep.probe_mode === "default" ? "The default client" : "One handshake") + " reported "
        + (ep.ephemeral_key_exchange || "an unknown key exchange") + "." + (trial ? " " + trial : "")
        + " Other paths and authentication require separate evidence.",
      remediation: hybrid ? "Check fallback behavior and remaining transport hops." : "Verify the negotiated group with a hybrid-capable client and server.",
      occurrence_count: 1,
      occurrences: [],
    };
    matrix.push(row);
    buckets[bucket].push(row);
  }

  const breakage_report = analyzeBreakage(scanResult, options);

  return {
    schema: "pqc-posture.triage.v1",
    target: scanResult.target,
    generated_at: scanResult.scanned_at || new Date().toISOString(),
    regime,
    scope: scopeNote(regime),
    scan_summary: { ...scanResult.summary },
    mosca,
    counts: {
      total_surfaces: matrix.length,
      needs_verification: buckets[BUCKETS.NEEDS_VERIFICATION].length,
      remediate_broken_now: buckets[BUCKETS.REMEDIATE_BROKEN_NOW].length,
      immediate_hndl_fix: buckets[BUCKETS.IMMEDIATE_HNDL].length,
      stage_webpki_2031: buckets[BUCKETS.STAGE_WEBPKI_2031].length,
      quantum_resilient: buckets[BUCKETS.QUANTUM_RESILIENT].length,
      breakage_flags: breakage_report.length,
    },
    buckets,
    matrix,
    breakage_report,
  };
}

module.exports = {
  BUCKETS,
  PQ_SIZES,
  analyzeBreakage,
  classifyAsset,
  computeMoscaWindow,
  triageScan,
};
