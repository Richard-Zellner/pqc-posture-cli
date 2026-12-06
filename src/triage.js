"use strict";
// Deterministic HNDL Triage Matrix and Signature/Cookie/MTU/Origin-Hop Breakage Analyzer.
// Zero third-party dependencies.

const BUCKETS = {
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
  "slh-dsa": { publicKeyBytes: 32, signatureBytes: 7856, maxSignatureBytes: 49856, nistLevel: 3 },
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

function computeMoscaWindow({ secretYears = 10, migrationYears = 3, baseYear = 2026 } = {}) {
  const x = Number.isFinite(Number(secretYears)) ? Math.max(0, Number(secretYears)) : 10;
  const y = Number.isFinite(Number(migrationYears)) ? Math.max(0, Number(migrationYears)) : 3;
  const sum = x + y;
  return {
    confidentiality_years: x,
    migration_years: y,
    mosca_horizon_years: sum,
    migration_completion_year: baseYear + y,
    confidentiality_until_year: baseYear + sum,
    eo14412_kem_deadline: "2030-12-31",
    eo14412_sig_deadline: "2031-12-31",
  };
}

function isSigningOnlyRsa(asset) {
  const occs = asset.occurrences || [];
  if (!occs.length) return false;
  return occs.every(o =>
    (o.package && /^(?:jsonwebtoken|jose|jwks-rsa|openid-client|pyjwt|python-jose|authlib|github\.com\/golang-jwt\/jwt|github\.com\/go-jose\/go-jose)$/i.test(o.package))
    || (o.directive && /key_type/i.test(o.directive))
  );
}

function classifyAsset(asset) {
  if (asset.hndl === "broken-classically" || asset.eo14412 === "disallow-now") {
    return {
      bucket: BUCKETS.REMEDIATE_BROKEN_NOW,
      priority: "P0",
      deadline: "Immediate",
      rationale: "Classically weak or deprecated primitive/protocol; remediate immediately regardless of quantum timeline.",
    };
  }
  if (asset.quantumSafe) {
    return {
      bucket: BUCKETS.QUANTUM_RESILIENT,
      priority: "P3",
      deadline: asset.eo14412 === "transition-to-mlkem768-by-2030" ? "2030-12-31"
        : asset.eo14412 === "backup-kem-draft-2027" ? "Track 2027" : "Compliant",
      rationale: asset.id === "sntrup761-hybrid"
        ? "HNDL-protected today via hybrid NTRU Prime + X25519; add NIST FIPS 203 mlkem768x25519-sha256 on OpenSSH 9.9+ before 2030."
        : asset.id === "hqc"
          ? "NIST 2025 code-based backup KEM (draft expected 2027); retain alongside FIPS 203 hybrid X25519MLKEM768."
          : "Quantum-resilient primitive; maintain hybrid pairing and monitor interoperability.",
    };
  }
  if (asset.id === "rsa-2048" && isSigningOnlyRsa(asset)) {
    return {
      bucket: BUCKETS.STAGE_WEBPKI_2031,
      priority: "P2",
      deadline: "2031-12-31",
      rationale: "Asymmetric RSA signing/JWT surface (not passive HNDL key transport); stage behind crypto-agile signing and verify 4 KB cookie/header limits before 2031.",
    };
  }
  if (asset.hndl === "exposed-now" || asset.hndl === "exposed-if-key-transport" || asset.primitive === "key-agreement") {
    return {
      bucket: BUCKETS.IMMEDIATE_HNDL,
      priority: "P1",
      deadline: "2030-12-31",
      rationale: "Shor-vulnerable key establishment exposed to harvest-now-decrypt-later today; upgrade to hybrid NIST FIPS 203 (X25519MLKEM768 / mlkem768x25519-sha256 / Rosenpass PQ-PSK).",
    };
  }
  return {
    bucket: BUCKETS.STAGE_WEBPKI_2031,
    priority: "P2",
    deadline: "2031-12-31",
    rationale: "Shor-vulnerable signature primitive (authentic today, not passively decryptable); stage behind WebPKI/vendor ML-DSA rollout ahead of end-2031 deadline.",
  };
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
  const pqSigIds = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa"].filter(id => byId.has(id));
  const asymJwtAssetIds = ["rsa-2048", "ecdsa-p256", "ed25519"].filter(id => {
    const a = byId.get(id);
    if (!a) return false;
    return (a.occurrences || []).some(o => o.package && /^(?:jsonwebtoken|jose|jwks-rsa|openid-client|pyjwt|python-jose|authlib|github\.com\/golang-jwt\/jwt|github\.com\/go-jose\/go-jose)$/i.test(o.package));
  });
  if (jwtSignals.length || pqSigIds.length || asymJwtAssetIds.length) {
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
      title: "4 KB HTTP cookie / JWT header ceiling exceeded by ML-DSA-65 signatures",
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
      impact: `An ML-DSA-65 (FIPS 204) signature is ${mldsa65SigBytes} bytes (${mldsa65B64Chars} base64url chars, ~${estJwtBytes} B total JWT), exceeding the 4,096-byte RFC 6265 HTTP cookie limit and inflating every request header.`,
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
    const estClientHello = PQ_SIZES.TYPICAL_CLASSICAL_CLIENTHELLO_BYTES + PQ_SIZES.HYBRID_X25519MLKEM768_SHARE_BYTES;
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
        estimated_hybrid_clienthello: estClientHello,
        ipv6_min_mtu: PQ_SIZES.UDP_IPV6_MIN_MTU_BYTES,
        wireguard_default_mtu: PQ_SIZES.WIREGUARD_DEFAULT_MTU_BYTES,
        ethernet_mtu: PQ_SIZES.UDP_IPV4_MTU_BYTES,
      },
      limit_bytes: PQ_SIZES.UDP_IPV6_MIN_MTU_BYTES,
      impact: `Hybrid X25519MLKEM768 adds ${PQ_SIZES.HYBRID_X25519MLKEM768_SHARE_BYTES} bytes to TLS 1.3 ClientHello (~${estClientHello} B total), exceeding 1,280 B IPv6/QUIC minimum MTU and 1,500 B Ethernet MTU and breaking middleboxes that assume single-packet handshakes. WireGuard (1,420 B MTU) cannot carry large in-band PQ handshakes without fragmentation.`,
      mitigation: "Test middleboxes, firewalls, and QUIC/HTTP3 listeners against multi-packet X25519MLKEM768 ClientHello in staging; keep WireGuard PQ upgrades out-of-band via Rosenpass preshared-key rotation.",
    });
  }

  // 3. Unmigrated CDN / Edge-to-Origin Classical TLS Hop
  const originSignals = signals.filter(s => s.type === "origin-tls-hop");
  const hybridEdgeWithClassicalOrigin = Boolean(
    options.cdnEdgeHybrid
    || (signals.some(s => s.type === "hybrid-tls-listener") && (originSignals.length > 0 || byId.has("tls-12-classical")))
    || (tlsChecks.some(t => t.hybrid_pqc_kex) && (byId.has("x25519") || byId.has("ecdh-nist") || byId.has("tls-12-classical")))
  );
  if (originSignals.length || hybridEdgeWithClassicalOrigin) {
    const triggers = ["x25519", "ecdh-nist", "tls-12-classical", "ml-kem-768"].filter(id => byId.has(id));
    const occs = originSignals.map(s => ({ file: s.file, line: s.line }));
    risks.push({
      id: "cdn-origin-classical-tls-hop",
      category: "edge-to-origin-gap",
      severity: "high",
      title: "Classical CDN/edge-to-origin TLS hop remains HNDL-exposed",
      trigger_assets: triggers,
      occurrences: occs.slice(0, 15),
      measured_bytes: null,
      limit_bytes: null,
      impact: "Enabling hybrid X25519MLKEM768 on the public edge protects only the browser-to-edge leg; reverse-proxy, Envoy upstream, or CloudFront-to-origin hops without hybrid ML-KEM remain exposed to passive traffic recording.",
      mitigation: "Upgrade origin TLS termination to OpenSSL 3.5+ / BoringSSL / AWS-LC / Go 1.24+ with X25519MLKEM768:X25519, or terminate origin traffic over a PQ-protected tunnel.",
    });
  }

  // 4. TLS 1.2 Lock-In (No Hybrid ML-KEM Available)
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
      title: "TLS 1.2 or older cannot negotiate NIST FIPS 203 hybrid X25519MLKEM768",
      trigger_assets: triggers,
      occurrences: occs.slice(0, 15),
      measured_bytes: null,
      limit_bytes: null,
      impact: "Hybrid ML-KEM key exchange (X25519MLKEM768) requires TLS 1.3; listeners pinned to TLS 1.2 or cloud policies without TLS 1.3 PQ suites stay permanently classical.",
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
      title: "Non-hybrid ML-KEM configured without classical X25519 pairing",
      trigger_assets: ["ml-kem-512", "ml-kem-768", "ml-kem-1024"].filter(id => byId.has(id)),
      occurrences: purePqSignals.map(s => ({ file: s.file, line: s.line })),
      measured_bytes: null,
      limit_bytes: null,
      impact: "Deploying raw ML-KEM without classical X25519/P-256 pairing risks interoperability failures and drops classical fallback protection.",
      mitigation: "Configure hybrid X25519MLKEM768:X25519 (TLS 1.3) or mlkem768x25519-sha256 (OpenSSH 9.9+) so security never regresses below classical ECDH.",
    });
  }

  return risks;
}

function triageScan(scanResult, options = {}) {
  const assets = scanResult.assets || [];
  const tlsChecks = options.tlsChecks || [];
  const mosca = computeMoscaWindow({
    secretYears: options.secretYears,
    migrationYears: options.migrationYears,
    baseYear: options.baseYear,
  });

  const matrix = [];
  const buckets = {
    [BUCKETS.REMEDIATE_BROKEN_NOW]: [],
    [BUCKETS.IMMEDIATE_HNDL]: [],
    [BUCKETS.STAGE_WEBPKI_2031]: [],
    [BUCKETS.QUANTUM_RESILIENT]: [],
  };

  for (const asset of assets) {
    const cls = classifyAsset(asset);
    const row = {
      surface_type: "algorithm",
      id: asset.id,
      name: asset.name,
      ...(asset.oid ? { oid: asset.oid } : {}),
      primitive: asset.primitive,
      nist_level: asset.nistLevel,
      quantum_safe: Boolean(asset.quantumSafe),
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
    const broken = ep.protocol && !/^TLSv1\.3$/i.test(ep.protocol);
    const bucket = ep.hybrid_pqc_kex ? BUCKETS.QUANTUM_RESILIENT
      : broken && /^TLSv1\.[01]|SSL/i.test(ep.protocol) ? BUCKETS.REMEDIATE_BROKEN_NOW
        : BUCKETS.IMMEDIATE_HNDL;
    const row = {
      surface_type: "tls-endpoint",
      id: `tls:${ep.hostname}`,
      name: `${ep.hostname} (${ep.protocol || "TLS"})`,
      primitive: "protocol",
      nist_level: ep.hybrid_pqc_kex ? 3 : 0,
      quantum_safe: Boolean(ep.hybrid_pqc_kex),
      standard: ep.hybrid_pqc_kex ? "NIST FIPS 203 Hybrid TLS 1.3" : `${ep.protocol || "TLS"} Classical Key Exchange`,
      hndl_exposure: ep.hybrid_pqc_kex ? "protected" : "exposed-now",
      eo14412_status: ep.hybrid_pqc_kex ? "compliant-2030" : "migrate-by-2030-12-31",
      bucket,
      priority: bucket === BUCKETS.REMEDIATE_BROKEN_NOW ? "P0" : bucket === BUCKETS.IMMEDIATE_HNDL ? "P1" : "P3",
      deadline: bucket === BUCKETS.QUANTUM_RESILIENT ? "Compliant" : bucket === BUCKETS.REMEDIATE_BROKEN_NOW ? "Immediate" : "2030-12-31",
      rationale: ep.hybrid_pqc_kex
        ? `Negotiates hybrid PQC key exchange (${ep.ephemeral_key_exchange}).`
        : `Negotiates classical ${ep.ephemeral_key_exchange || "ECDH"} without hybrid ML-KEM.`,
      remediation: ep.hybrid_pqc_kex
        ? "Maintain hybrid X25519MLKEM768 preference and monitor certificate validity."
        : "Upgrade TLS listener to OpenSSL 3.5+ / BoringSSL / AWS-LC / Go 1.24+ with X25519MLKEM768:X25519.",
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
    regime: options.regime || "federal",
    mosca,
    counts: {
      total_surfaces: matrix.length,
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
