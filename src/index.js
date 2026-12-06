"use strict";
// Deterministic, secret-blind Post-Quantum Cryptography (PQC) Readiness & CycloneDX 1.6 CBOM scanner.
// Zero third-party dependencies, zero network calls during repository scans, and strict refusal of secret-bearing files.
const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto"), tls = require("node:tls");
const { spawnSync } = require("node:child_process");

const SECRET_DIR_RX = /^(?:\.git|\.ssh|\.gnupg|node_modules|\.terraform|secrets?|credentials?|\.aws|\.config|private[-_]?keys?)$/i;
const SECRET_FILE_RX = /(?:^|\/)(?:\.env.*|\.envrc|terraform\.tfstate.*|.*\.tfvars(?:\.json)?|auth\.json|rclone\.conf|hosts\.yml|authorized_keys.*|id_(?:rsa|ecdsa|ed25519|dsa).*|.*\.(?:pem|key|skey|p12|pfx|kdbx|age|jks|keystore|p8|pkcs8)|.*(?:secret|credential|token|password|mnemonic|wallet|private[-_]?key).*)$/i;
const TEXT_EXT_RX = /\.(?:c?js|mjs|ts|tsx|py|go|rs|sh|conf|cfg|yaml|yml|toml|json|tf|hcl)$/i;
const SPECIAL_NAMES = new Set([
  "Caddyfile", "Dockerfile", "sshd_config", "ssh_config", "nginx.conf",
  "haproxy.cfg", "envoy.yaml", "envoy.yml", "wg0.conf",
  "package.json", "package-lock.json", "pnpm-lock.yaml",
  "Cargo.toml", "Cargo.lock", "go.mod", "requirements.txt", "pyproject.toml",
]);
const LOCKFILE_NAMES = new Set(["package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "Cargo.toml", "go.mod", "requirements.txt", "pyproject.toml"]);
const ALLOWED_TLS_HOSTS = new Set((process.env.PQC_ALLOWED_TLS_HOSTS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean));

const CDX_PRIMITIVE_MAP = {
  "key-agreement": "key-agree",
  "public-key": "pke",
};

const CATALOG = [
  {
    id: "ml-kem-512",
    name: "ML-KEM-512",
    oid: "2.16.840.1.101.3.4.4.1",
    primitive: "kem",
    nistLevel: 1,
    quantumSafe: true,
    standard: "NIST FIPS 203",
    hndl: "protected",
    eo14412: "compliant-2030",
    rx: /\b(?:ML-KEM-512|MLKEM512|X25519MLKEM512|SecP256r1MLKEM512|Kyber512)\b/i,
    remediation: "NIST Level 1 FIPS 203 KEM; pair in hybrid mode and consider ML-KEM-768 (X25519MLKEM768) where NIST Level 3 / CNSA alignment is required.",
  },
  {
    id: "ml-kem-768",
    name: "ML-KEM-768",
    oid: "2.16.840.1.101.3.4.4.2",
    primitive: "kem",
    nistLevel: 3,
    quantumSafe: true,
    standard: "NIST FIPS 203",
    hndl: "protected",
    eo14412: "compliant-2030",
    rx: /\b(?:ML-KEM-768|MLKEM768|X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519-sha256|crypto\/mlkem|Kyber768|X25519Kyber768Draft00)\b/i,
    remediation: "Maintain hybrid key establishment (X25519MLKEM768 / mlkem768x25519-sha256) and monitor interoperability.",
  },
  {
    id: "ml-kem-1024",
    name: "ML-KEM-1024",
    oid: "2.16.840.1.101.3.4.4.3",
    primitive: "kem",
    nistLevel: 5,
    quantumSafe: true,
    standard: "NIST FIPS 203",
    hndl: "protected",
    eo14412: "compliant-2030",
    rx: /\b(?:ML-KEM-1024|MLKEM1024|SecP384r1MLKEM1024|X25519MLKEM1024|Kyber1024)\b/i,
    remediation: "NIST Level 5 FIPS 203 KEM (CNSA 2.0 strength); keep hybrid pairing (SecP384r1MLKEM1024 = 1,665 B key share, 1,568 B ML-KEM-1024 pk) and verify MTU budgets.",
  },
  {
    id: "sntrup761-hybrid",
    name: "sntrup761x25519-sha512",
    primitive: "kem",
    nistLevel: 3,
    quantumSafe: true,
    standard: "OpenSSH Hybrid NTRU Prime + X25519",
    hndl: "protected",
    eo14412: "transition-to-mlkem768-by-2030",
    rx: /\bsntrup761x25519-sha512(?:@openssh\.com)?\b/i,
    remediation: "Protects SSH sessions against harvest-now-decrypt-later today; add mlkem768x25519-sha256 (OpenSSH 9.9+) for NIST FIPS 203 alignment.",
  },
  {
    id: "hqc",
    name: "HQC (Code-Based Backup KEM)",
    primitive: "kem",
    nistLevel: 3,
    quantumSafe: true,
    standard: "NIST HQC (2025 Code-Based Backup KEM)",
    hndl: "protected",
    eo14412: "backup-kem-draft-2027",
    rx: /\b(?:HQC(?:-(?:128|192|256))?|pqcrypto-hqc)\b/i,
    remediation: "Code-based backup KEM selected by NIST in March 2025 (final standard expected 2027); use FIPS 203 hybrid X25519MLKEM768 for production transport today and retain HQC for algorithm diversity.",
  },
  {
    id: "wireguard-pq-psk",
    name: "WireGuard + PQ-PSK (Rosenpass)",
    primitive: "kem",
    nistLevel: 3,
    quantumSafe: true,
    standard: "WireGuard Noise_IKpsk2 + Post-Quantum PSK",
    hndl: "protected",
    eo14412: "compliant-2030",
    rx: /\b(?:rosenpass|wireguard[-_]?pq[-_]?psk)\b/i,
    remediation: "Post-quantum preshared-key rotation protects WireGuard tunnels against HNDL without inflating in-band UDP handshake packets.",
  },
  {
    id: "ml-dsa-44",
    name: "ML-DSA-44",
    oid: "2.16.840.1.101.3.4.3.17",
    primitive: "signature",
    nistLevel: 2,
    quantumSafe: true,
    standard: "NIST FIPS 204",
    hndl: "not-applicable-signature",
    eo14412: "compliant-2031",
    rx: /\b(?:ML-DSA-44|MLDSA44|Dilithium2)\b/i,
    remediation: "Verify 2,420 B signature and 1,312 B public-key sizes against HTTP header, 4 KB cookie/JWT, and UDP MTU budgets.",
  },
  {
    id: "ml-dsa-65",
    name: "ML-DSA-65",
    oid: "2.16.840.1.101.3.4.3.18",
    primitive: "signature",
    nistLevel: 3,
    quantumSafe: true,
    standard: "NIST FIPS 204",
    hndl: "not-applicable-signature",
    eo14412: "compliant-2031",
    rx: /\b(?:ML-DSA-65|MLDSA65|Dilithium3|ML-DSA(?![-_]?(?:44|87)))\b/i,
    remediation: "Verify 3,309 B signature and 1,952 B public-key sizes against HTTP header, 4 KB JWT cookie, and UDP MTU limits.",
  },
  {
    id: "ml-dsa-87",
    name: "ML-DSA-87",
    oid: "2.16.840.1.101.3.4.3.19",
    primitive: "signature",
    nistLevel: 5,
    quantumSafe: true,
    standard: "NIST FIPS 204",
    hndl: "not-applicable-signature",
    eo14412: "compliant-2031",
    rx: /\b(?:ML-DSA-87|MLDSA87|Dilithium5)\b/i,
    remediation: "NIST Level 5 signature (4,627 B sig + 2,592 B pk); keep out of HTTP cookies and verify proxy header and certificate-chain budgets.",
  },
  {
    id: "slh-dsa",
    name: "SLH-DSA",
    oid: "2.16.840.1.101.3.4.3.24",
    primitive: "signature",
    nistLevel: 3,
    quantumSafe: true,
    standard: "NIST FIPS 205",
    hndl: "not-applicable-signature",
    eo14412: "compliant-2031",
    rx: /\b(?:SLH-DSA(?:-(?:SHA2|SHAKE)-(?:128|192|256)[sf])?|SPHINCS\+?)\b/i,
    remediation: "Stateless hash-based backup signature (OIDs .20-.31 across NIST Levels 1/3/5; .24 SHA2-192s Level 3) suited to firmware and root CA signing where 7.8-49.9 KB signatures fit.",
  },
  {
    id: "ecdh-nist",
    name: "ECDHE (NIST P-256 / P-384)",
    oid: "1.2.840.10045.3.1.7",
    primitive: "key-agreement",
    nistLevel: 0,
    quantumSafe: false,
    standard: "NIST SP 800-56A / RFC 8446 (Shor-vulnerable)",
    hndl: "exposed-now",
    eo14412: "migrate-by-2030-12-31",
    rx: /\b(?:prime256v1|secp256r1|secp384r1|secp521r1|ecdh-sha2-nistp(?:256|384|521)|ECDHE-(?:RSA|ECDSA))\b/i,
    remediation: "Shor-vulnerable elliptic-curve Diffie-Hellman key exchange exposed to harvest-now-decrypt-later today; upgrade transport to hybrid X25519MLKEM768 or SecP256r1MLKEM768 before end-2030.",
  },
  {
    id: "x25519",
    name: "X25519",
    oid: "1.3.101.110",
    primitive: "key-agreement",
    nistLevel: 0,
    quantumSafe: false,
    standard: "RFC 7748 (Shor-vulnerable)",
    hndl: "exposed-now",
    eo14412: "migrate-by-2030-12-31",
    rx: /\b(?:X25519|curve25519-sha256)\b/i,
    remediation: "Upgrade transport key exchange to hybrid X25519MLKEM768 (OpenSSL 3.5+ / BoringSSL / AWS-LC / Go 1.24+) or mlkem768x25519-sha256 (OpenSSH 9.9+).",
  },
  {
    id: "wireguard-classical",
    name: "WireGuard Curve25519 (No PQ-PSK)",
    primitive: "key-agreement",
    nistLevel: 0,
    quantumSafe: false,
    standard: "WireGuard Noise_IKpsk2 / RFC 7748 (Shor-vulnerable)",
    hndl: "exposed-now",
    eo14412: "migrate-by-2030-12-31",
    rx: /^$/i, // Emitted via deterministic WireGuard config parser
    remediation: "Augment WireGuard peers with out-of-band post-quantum preshared keys (e.g., Rosenpass) to close HNDL exposure while preserving 1,420 B UDP MTU framing.",
  },
  {
    id: "tls-12-classical",
    name: "TLS 1.2 Classical Key Exchange",
    primitive: "key-agreement",
    nistLevel: 0,
    quantumSafe: false,
    standard: "RFC 5246 TLS 1.2 (No Hybrid ML-KEM)",
    hndl: "exposed-now",
    eo14412: "migrate-by-2030-12-31",
    rx: /(?:ssl_protocols\s+TLSv1\.2\s*;|tls_maximum_protocol_version\s*:\s*["']?TLSv1_2["']?|protocols\s+tls1\.2\s+tls1\.2\b|ssl-max-ver\s+TLSv1\.2|force-tlsv12|no-tlsv13|ELBSecurityPolicy-(?:2016-08|TLS-1-2|FS-1-2)[A-Za-z0-9-]*|security_policy\s*=\s*["']TLS_1_2["']|minimum_protocol_version\s*=\s*["']TLSv1\.2_\d+["']|min_tls_version\s*=\s*["']TLS_1_2["'])/i,
    remediation: "Upgrade listeners and cloud TLS policies from TLS 1.2-only to TLS 1.3 with hybrid X25519MLKEM768:X25519 key establishment.",
  },
  {
    id: "ecdsa-p256",
    name: "ECDSA-P256",
    oid: "1.2.840.10045.4.3.2",
    primitive: "signature",
    nistLevel: 0,
    quantumSafe: false,
    standard: "FIPS 186-5 (Shor-vulnerable)",
    hndl: "low-until-crqc",
    eo14412: "migrate-by-2031-12-31",
    rx: /\b(?:ECDSA|ecdsa-sha2-nistp(?:256|384|521)|ES256|ES384|ES512|ECC_NIST_P256|EC_SIGN_P256)\b/i,
    remediation: "Keep classical ECDSA while CAs/browsers stage ML-DSA; inventory HSM/KMS signing keys and test certificate-chain size tolerances before 2031.",
  },
  {
    id: "ed25519",
    name: "Ed25519",
    oid: "1.3.101.112",
    primitive: "signature",
    nistLevel: 0,
    quantumSafe: false,
    standard: "RFC 8032 (Shor-vulnerable)",
    hndl: "low-until-crqc",
    eo14412: "migrate-by-2031-12-31",
    rx: /\b(?:Ed25519|ssh-ed25519|ed25519-dalek|@noble\/ed25519|EdDSA)\b/i,
    remediation: "Safe against passive harvest-now-decrypt-later today; abstract signing behind crypto-agile interfaces ahead of 2031 signature migration.",
  },
  {
    id: "secp256k1",
    name: "ECDSA-secp256k1",
    oid: "1.3.132.0.10",
    primitive: "signature",
    nistLevel: 0,
    quantumSafe: false,
    standard: "SEC 2 secp256k1 (Shor-vulnerable)",
    hndl: "public-key-reuse-exposed",
    eo14412: "migrate-by-2031-12-31",
    rx: /\bsecp256k1\b/i,
    remediation: "Avoid public-key reuse on-chain; track protocol-level post-quantum signature proposals (e.g., BIP-360).",
  },
  {
    id: "rsa-2048",
    name: "RSA",
    oid: "1.2.840.113549.1.1.1",
    primitive: "public-key",
    nistLevel: 0,
    quantumSafe: false,
    standard: "PKCS#1 / FIPS 186-5 (Shor-vulnerable)",
    hndl: "exposed-if-key-transport",
    eo14412: "migrate-by-2030-2031",
    rx: /\b(?:RSA-2048|RSA-3072|RSA-4096|RSA_2048|RSA_3072|RSA_4096|RSA_SIGN_[A-Z0-9_]+|RS256|RS384|RS512|ssh-rsa|rsa-sha2-256|rsa-sha2-512|generateKeyPairSync\(\s*["']rsa["'])\b/i,
    remediation: "Eliminate static RSA key transport immediately; inventory RSA JWT/code-signing surfaces for ML-DSA transition before end-2031.",
  },
  {
    id: "aes-128-gcm",
    name: "AES-128-GCM",
    oid: "2.16.840.1.101.3.4.1.6",
    primitive: "ae",
    nistLevel: 1,
    quantumSafe: true,
    standard: "NIST FIPS 197 / SP 800-38D",
    hndl: "protected-if-pq-kex",
    eo14412: "compliant",
    rx: /\b(?:AES-128-GCM|TLS_AES_128_GCM_SHA256|ECDHE-(?:RSA|ECDSA)-AES128-GCM-SHA256|aes-128-gcm|AES128)\b/i,
    remediation: "128-bit symmetric AEAD meets NIST Level 1 under Grover's bound; prefer AES-256-GCM where CNSA 2.0 / NIST Level 5 symmetric margin is required.",
  },
  {
    id: "aes-256-gcm",
    name: "AES-256-GCM",
    oid: "2.16.840.1.101.3.4.1.46",
    primitive: "ae",
    nistLevel: 5,
    quantumSafe: true,
    standard: "NIST FIPS 197 / SP 800-38D",
    hndl: "protected-if-pq-kex",
    eo14412: "compliant",
    rx: /\b(?:AES-256-GCM|TLS_AES_256_GCM_SHA384|ECDHE-(?:RSA|ECDSA)-AES256-GCM-SHA384|aes-256-gcm|AES256)\b/i,
    remediation: "256-bit symmetric encryption remains quantum-resilient against Grover's algorithm when paired with post-quantum or hybrid key establishment.",
  },
  {
    id: "chacha20-poly1305",
    name: "ChaCha20-Poly1305",
    primitive: "ae",
    nistLevel: 5,
    quantumSafe: true,
    standard: "RFC 8439",
    hndl: "protected-if-pq-kex",
    eo14412: "compliant",
    rx: /\b(?:ChaCha20-Poly1305|TLS_CHACHA20_POLY1305_SHA256|chacha20-poly1305)\b/i,
    remediation: "256-bit stream cipher AEAD remains quantum-resilient when session keys are established via hybrid PQC.",
  },
  {
    id: "hmac-sha256",
    name: "HMAC-SHA256",
    oid: "1.2.840.113549.2.9",
    primitive: "mac",
    nistLevel: 3,
    quantumSafe: true,
    standard: "NIST FIPS 198-1",
    hndl: "protected",
    eo14412: "compliant",
    rx: /\b(?:createHmac\(\s*["']sha256["']|HMAC-SHA256|HS256)\b/i,
    remediation: "256-bit HMAC tokens and webhook signatures do not rely on factoring or discrete logarithms and remain quantum-resilient with >=256-bit random keys.",
  },
  {
    id: "sha-256",
    name: "SHA-256",
    oid: "2.16.840.1.101.3.4.2.1",
    primitive: "hash",
    nistLevel: 2,
    quantumSafe: true,
    standard: "NIST FIPS 180-4",
    hndl: "protected",
    eo14412: "compliant",
    rx: /\b(?:createHash\(\s*["']sha256["']|SHA-256|SHA256)\b/i,
    remediation: "SHA-256 collision/preimage margins (NIST Level 2) remain strong against quantum search overheads; use SHA-384/512 for CNSA 2.0 Level 5 suites.",
  },
  {
    id: "sha-384-512",
    name: "SHA-384 / SHA-512",
    oid: "2.16.840.1.101.3.4.2.2",
    primitive: "hash",
    nistLevel: 4,
    quantumSafe: true,
    standard: "NIST FIPS 180-4",
    hndl: "protected",
    eo14412: "compliant",
    rx: /\b(?:createHash\(\s*["']sha(?:384|512)["']|SHA-384|SHA384|SHA-512|SHA512)\b/i,
    remediation: "SHA-384/512 satisfy NIST Level 4/5 and CNSA 2.0 digest requirements.",
  },
  {
    id: "legacy-tls",
    name: "Deprecated Protocol (SSLv3 / TLS 1.0 / TLS 1.1)",
    primitive: "other",
    nistLevel: 0,
    quantumSafe: false,
    standard: "Deprecated RFC 8996",
    hndl: "broken-classically",
    eo14412: "disallow-now",
    rx: /(?:ssl_protocols\s+[^;\n]*\b(?:SSLv[23]|TLSv1(?:\.[01])?(?!\.\d))|protocols\s+[^#\n]*\btls1\.[01](?!\d)|tls_(?:minimum|maximum)_protocol_version\s*:\s*["']?(?:TLSv1_[01]|SSLv3)["']?|min_tls_version\s*=\s*["']TLS_1_[01]["']|minimum_protocol_version\s*=\s*["'](?:TLSv1(?:\.1)?_2016|SSLv3)["']|ssl-min-ver\s+(?:SSLv3|TLSv1\.[01](?!\d)))/i,
    remediation: "Disable SSLv3, TLS 1.0, and TLS 1.1 immediately and require TLS 1.3 with hybrid X25519MLKEM768 key establishment.",
  },
  {
    id: "legacy-hash",
    name: "Deprecated Hash (SHA-1 / MD5)",
    primitive: "hash",
    nistLevel: 0,
    quantumSafe: false,
    standard: "Deprecated (NIST SP 800-131A)",
    hndl: "broken-classically",
    eo14412: "disallow-now",
    rx: /(?:createHash\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\b|\b(?:ssh-dss|rsa-sha1)\b|ssl_ciphers\s+[^;\n]*(?:MD5|RC4|3DES))/,
    remediation: "Replace SHA-1, MD5, RC4, or 3DES immediately in any security, integrity, or signing path with SHA-256/SHA-3 and TLS 1.3 AEAD.",
  },
];

const CATALOG_BY_ID = new Map(CATALOG.map(rule => [rule.id, rule]));

const PACKAGE_MAP = {
  // JavaScript / TypeScript (npm / pnpm)
  jsonwebtoken: ["rsa-2048", "ecdsa-p256", "hmac-sha256"],
  jose: ["rsa-2048", "ecdsa-p256", "ed25519"],
  "jwks-rsa": ["rsa-2048"],
  "openid-client": ["rsa-2048", "ecdsa-p256"],
  "@noble/ed25519": ["ed25519"],
  "@noble/secp256k1": ["secp256k1"],
  "@noble/curves": ["ecdh-nist", "ecdsa-p256", "ed25519", "secp256k1", "x25519"],
  "@noble/hashes": ["sha-256", "hmac-sha256"],
  "@noble/ciphers": ["aes-256-gcm", "chacha20-poly1305"],
  "@noble/post-quantum": ["ml-kem-768", "ml-dsa-65", "slh-dsa"],
  tweetnacl: ["x25519", "ed25519"],
  "libsodium-wrappers": ["x25519", "ed25519", "chacha20-poly1305"],
  elliptic: ["ecdh-nist", "ecdsa-p256", "secp256k1"],
  "node-forge": ["rsa-2048", "aes-256-gcm", "sha-256"],
  ssh2: ["x25519", "ecdh-nist", "ecdsa-p256", "ed25519", "rsa-2048"],
  mlkem: ["ml-kem-768"],
  // Rust (Cargo.lock / Cargo.toml)
  ring: ["ecdh-nist", "ecdsa-p256", "ed25519", "x25519", "rsa-2048", "aes-256-gcm", "chacha20-poly1305", "hmac-sha256", "sha-256"],
  rustls: ["x25519", "ecdh-nist", "ecdsa-p256", "aes-256-gcm", "chacha20-poly1305"],
  "aws-lc-rs": ["ml-kem-768", "x25519", "ecdh-nist", "ecdsa-p256", "ed25519", "aes-256-gcm", "sha-256"],
  "aws-lc-sys": ["ml-kem-768", "x25519", "ecdh-nist", "ecdsa-p256", "aes-256-gcm"],
  "ed25519-dalek": ["ed25519"],
  "x25519-dalek": ["x25519"],
  p256: ["ecdh-nist", "ecdsa-p256"],
  k256: ["secp256k1"],
  rsa: ["rsa-2048"],
  openssl: ["rsa-2048", "ecdh-nist", "ecdsa-p256", "x25519", "aes-256-gcm"],
  pqcrypto: ["ml-kem-768", "ml-dsa-65"],
  "pqcrypto-kyber": ["ml-kem-768"],
  "pqcrypto-mlkem": ["ml-kem-768"],
  "pqcrypto-dilithium": ["ml-dsa-65"],
  "pqcrypto-mldsa": ["ml-dsa-65"],
  "pqcrypto-sphincsplus": ["slh-dsa"],
  "pqcrypto-hqc": ["hqc"],
  "ml-kem": ["ml-kem-768"],
  "ml-dsa": ["ml-dsa-65"],
  "slh-dsa": ["slh-dsa"],
  fips203: ["ml-kem-768"],
  fips204: ["ml-dsa-65"],
  fips205: ["slh-dsa"],
  rosenpass: ["ml-kem-768", "wireguard-pq-psk"],
  // Go (go.mod)
  "golang.org/x/crypto": ["x25519", "ed25519", "chacha20-poly1305", "sha-256"],
  "github.com/cloudflare/circl": ["ml-kem-768", "ml-dsa-65", "slh-dsa", "x25519", "ed25519"],
  "github.com/golang-jwt/jwt": ["rsa-2048", "ecdsa-p256", "ed25519", "hmac-sha256"],
  "github.com/go-jose/go-jose": ["rsa-2048", "ecdsa-p256", "ed25519"],
  "filippo.io/mlkem768": ["ml-kem-768"],
  "github.com/caddyserver/caddy": ["x25519", "ecdsa-p256", "aes-256-gcm"],
  "golang.zx2c4.com/wireguard": ["wireguard-classical", "x25519", "chacha20-poly1305"],
  // Python (requirements.txt / pyproject.toml)
  cryptography: ["rsa-2048", "ecdh-nist", "ecdsa-p256", "ed25519", "x25519", "aes-256-gcm"],
  pynacl: ["x25519", "ed25519", "chacha20-poly1305"],
  pyjwt: ["rsa-2048", "ecdsa-p256", "hmac-sha256"],
  "python-jose": ["rsa-2048", "ecdsa-p256", "hmac-sha256"],
  authlib: ["rsa-2048", "ecdsa-p256", "ed25519"],
  pycryptodome: ["rsa-2048", "ecdsa-p256", "aes-256-gcm", "sha-256"],
  pycryptodomex: ["rsa-2048", "ecdsa-p256", "aes-256-gcm", "sha-256"],
  paramiko: ["x25519", "ecdh-nist", "ecdsa-p256", "ed25519", "rsa-2048"],
  ecdsa: ["ecdsa-p256", "secp256k1"],
  "liboqs-python": ["ml-kem-768", "ml-dsa-65", "slh-dsa", "hqc"],
  "kyber-py": ["ml-kem-768"],
  "dilithium-py": ["ml-dsa-65"],
};

const JWT_PACKAGES = new Set([
  "jsonwebtoken", "jose", "jwks-rsa", "openid-client",
  "github.com/golang-jwt/jwt", "github.com/go-jose/go-jose",
  "pyjwt", "python-jose", "authlib",
]);

function isSecretPath(relPath) {
  if (typeof relPath !== "string" || !relPath.trim()) return true;
  const norm = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const parts = norm.split("/").filter(Boolean);
  if (parts.some(part => part === ".." || SECRET_DIR_RX.test(part))) return true;
  return SECRET_FILE_RX.test(norm);
}

function sanitizeLocation(loc) {
  if (typeof loc !== "string" || !loc.trim()) return "snippet";
  let norm = loc.replace(/\\/g, "/").trim();
  // Strip any accidental leading absolute host prefix like /home/user/... or C:/...
  norm = norm.replace(/^[A-Za-z]:\//, "").replace(/^\/+/, "");
  const parts = norm.split("/").filter(p => p && p !== "." && p !== "..");
  const clean = parts.join("/") || "snippet";
  if (isSecretPath(clean)) return null;
  return clean;
}

function lookupPackageRules(rawName) {
  if (!rawName || typeof rawName !== "string") return null;
  const trimmed = rawName.trim();
  if (PACKAGE_MAP[trimmed]) return { key: trimmed, rules: PACKAGE_MAP[trimmed] };
  const lower = trimmed.toLowerCase();
  if (PACKAGE_MAP[lower]) return { key: lower, rules: PACKAGE_MAP[lower] };
  // PEP 503 normalization for Python names (e.g. PyNaCl -> pynacl, python_jose -> python-jose)
  const pep503 = lower.replace(/[-_.]+/g, "-");
  if (PACKAGE_MAP[pep503]) return { key: pep503, rules: PACKAGE_MAP[pep503] };
  const collapsed = lower.replace(/[-_.]+/g, "");
  if (PACKAGE_MAP[collapsed]) return { key: collapsed, rules: PACKAGE_MAP[collapsed] };
  // Go module version suffix or subpath (e.g., github.com/golang-jwt/jwt/v5, github.com/cloudflare/circl/kem)
  const noGoMajor = trimmed.replace(/\/v\d+$/, "");
  if (PACKAGE_MAP[noGoMajor]) return { key: noGoMajor, rules: PACKAGE_MAP[noGoMajor] };
  for (const modKey of Object.keys(PACKAGE_MAP)) {
    if (modKey.includes("/") && !modKey.startsWith("@") && (trimmed === modKey || trimmed.startsWith(modKey + "/"))) {
      return { key: modKey, rules: PACKAGE_MAP[modKey] };
    }
  }
  return null;
}

function emitPackageHit(pkgName, line, relPath, mergeHit, addSignal, ecosystem) {
  const match = lookupPackageRules(pkgName);
  if (!match) return;
  for (const ruleId of match.rules) {
    const rule = CATALOG_BY_ID.get(ruleId);
    if (rule) mergeHit(rule, { file: relPath, line, package: pkgName, ...(ecosystem ? { ecosystem } : {}) });
  }
  if (addSignal && JWT_PACKAGES.has(match.key)) {
    addSignal({ type: "jwt-auth-surface", file: relPath, line, detail: `asymmetric JWT/OIDC package ${pkgName}` });
  }
}

function findKeyLines(content) {
  const lines = String(content || "").split(/\r?\n/);
  const map = new Map();
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*"([^"]+)"\s*:/);
    if (m && !map.has(m[1])) map.set(m[1], i + 1);
  }
  return map;
}

function parsePackageJson(content, relPath, mergeHit, addSignal) {
  let pkg;
  try { pkg = JSON.parse(content); } catch { return; }
  const keyLines = findKeyLines(content);
  const deps = {
    ...(pkg.dependencies || {}),
    ...(pkg.devDependencies || {}),
    ...(pkg.optionalDependencies || {}),
    ...(pkg.peerDependencies || {}),
  };
  for (const dep of Object.keys(deps).sort()) {
    emitPackageHit(dep, keyLines.get(dep) || 1, relPath, mergeHit, addSignal, "npm");
  }
}

function extractNpmPkgFromNodeModulesKey(pkgPath) {
  if (!pkgPath || pkgPath === "") return null;
  const idx = pkgPath.lastIndexOf("node_modules/");
  const sub = idx >= 0 ? pkgPath.slice(idx + "node_modules/".length) : pkgPath;
  if (!sub) return null;
  const parts = sub.split("/");
  if (parts[0].startsWith("@") && parts.length >= 2) return `${parts[0]}/${parts[1]}`;
  return parts[0];
}

function parsePackageLockJson(content, relPath, mergeHit, addSignal) {
  let lock;
  try { lock = JSON.parse(content); } catch { return; }
  const keyLines = findKeyLines(content);
  const seen = new Set();

  if (lock.packages && typeof lock.packages === "object") {
    for (const pkgPath of Object.keys(lock.packages).sort()) {
      const name = extractNpmPkgFromNodeModulesKey(pkgPath);
      if (!name || seen.has(name)) continue;
      seen.add(name);
      const line = keyLines.get(pkgPath) || keyLines.get(name) || 1;
      emitPackageHit(name, line, relPath, mergeHit, addSignal, "npm-lock");
    }
  }
  const walkDeps = deps => {
    if (!deps || typeof deps !== "object") return;
    for (const dep of Object.keys(deps).sort()) {
      if (!seen.has(dep)) {
        seen.add(dep);
        emitPackageHit(dep, keyLines.get(dep) || 1, relPath, mergeHit, addSignal, "npm-lock");
      }
      if (deps[dep] && deps[dep].dependencies) walkDeps(deps[dep].dependencies);
    }
  };
  if (lock.dependencies) walkDeps(lock.dependencies);
}

function parsePnpmLockYaml(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  let section = "";
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const topMatch = raw.match(/^([A-Za-z0-9_-]+)\s*:/);
    if (topMatch) {
      section = topMatch[1];
      continue;
    }
    let pkgName = null;
    if (section === "packages" || section === "snapshots") {
      // Matches: "  'jose@5.9.6':", "  /@noble/curves@1.6.0(peer):", "  /jose/5.9.6:", "  @noble/post-quantum@0.2.1:"
      const m = raw.match(/^\s{2,4}['"]?\/?((?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+)(?:@|\/[0-9])/i);
      if (m) pkgName = m[1];
    } else if (section === "importers" || section === "dependencies" || section === "devDependencies" || section === "optionalDependencies") {
      const m = raw.match(/^\s{2,8}['"]?((?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+)['"]?\s*:/i);
      if (m && !/^(?:specifier|version|dependencies|devDependencies|optionalDependencies|peerDependencies|resolution|integrity|engines|os|cpu|dev|optional|hasBin)$/i.test(m[1])) {
        pkgName = m[1];
      }
    }
    if (!pkgName || seen.has(pkgName)) continue;
    if (lookupPackageRules(pkgName)) {
      seen.add(pkgName);
      emitPackageHit(pkgName, i + 1, relPath, mergeHit, addSignal, "pnpm-lock");
    }
  }
}

function parseCargoLock(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  let inPackage = false;
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === "[[package]]") {
      inPackage = true;
      continue;
    }
    if (line.startsWith("[") && line !== "[[package]]") {
      inPackage = false;
      continue;
    }
    if (!inPackage) continue;
    const m = line.match(/^name\s*=\s*"([^"]+)"/);
    if (!m) continue;
    const crate = m[1].trim();
    if (seen.has(crate)) continue;
    seen.add(crate);
    emitPackageHit(crate, i + 1, relPath, mergeHit, addSignal, "cargo-lock");
  }
}

function parseCargoToml(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  let inDeps = false;
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].replace(/#.*$/, "").trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("[")) {
      inDeps = /^\[(?:(?:dev|build|workspace)\.)?dependencies(?:\.[^\]]+)?\]$/i.test(trimmed);
      const sub = trimmed.match(/^\[(?:(?:dev|build|workspace)\.)?dependencies\.([^\]]+)\]$/i);
      if (sub && !seen.has(sub[1])) {
        seen.add(sub[1]);
        emitPackageHit(sub[1], i + 1, relPath, mergeHit, addSignal, "cargo");
      }
      continue;
    }
    if (!inDeps) continue;
    const m = trimmed.match(/^([A-Za-z0-9_-]+)\s*=/);
    if (!m) continue;
    const crate = m[1];
    if (seen.has(crate)) continue;
    seen.add(crate);
    emitPackageHit(crate, i + 1, relPath, mergeHit, addSignal, "cargo");
  }
}

function parseGoMod(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  let inRequire = false;
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const cleaned = lines[i].replace(/\/\/.*$/, "").trim();
    if (!cleaned) continue;
    if (/^require\s*\($/.test(cleaned)) { inRequire = true; continue; }
    if (inRequire && cleaned === ")") { inRequire = false; continue; }
    let modPath = null;
    if (inRequire) {
      const m = cleaned.match(/^([^\s]+)\s+v[^\s]+/);
      if (m) modPath = m[1];
    } else {
      const m = cleaned.match(/^require\s+([^\s]+)\s+v[^\s]+/);
      if (m) modPath = m[1];
      const rep = cleaned.match(/^replace\s+[^\s]+(?:\s+v[^\s]+)?\s*=>\s*([^\s]+)\s+v[^\s]+/);
      if (rep) modPath = rep[1];
    }
    if (!modPath || seen.has(modPath)) continue;
    seen.add(modPath);
    emitPackageHit(modPath, i + 1, relPath, mergeHit, addSignal, "go-mod");
  }
}

function parseRequirementsTxt(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const cleaned = lines[i].replace(/#.*$/, "").trim();
    if (!cleaned || cleaned.startsWith("-") || cleaned.startsWith("--")) continue;
    const m = cleaned.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)/);
    if (!m) continue;
    const pkg = m[1];
    const norm = pkg.toLowerCase().replace(/[-_.]+/g, "-");
    if (seen.has(norm)) continue;
    seen.add(norm);
    emitPackageHit(pkg, i + 1, relPath, mergeHit, addSignal, "pip");
  }
}

function parsePyprojectToml(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  let section = "";
  let inDepsArray = false;
  const seen = new Set();
  const addPkg = (rawPkg, lineNo) => {
    const m = String(rawPkg || "").trim().match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)/);
    if (!m) return;
    const norm = m[1].toLowerCase().replace(/[-_.]+/g, "-");
    if (seen.has(norm)) return;
    seen.add(norm);
    emitPackageHit(m[1], lineNo, relPath, mergeHit, addSignal, "pyproject");
  };
  for (let i = 0; i < lines.length; i++) {
    const cleaned = lines[i].replace(/#.*$/, "").trim();
    if (!cleaned) continue;
    if (cleaned.startsWith("[") && !inDepsArray) {
      section = cleaned.slice(1, cleaned.indexOf("]")).trim();
      continue;
    }
    if (inDepsArray) {
      for (const strMatch of cleaned.matchAll(/["']([^"']+)["']/g)) addPkg(strMatch[1], i + 1);
      if (cleaned.includes("]")) inDepsArray = false;
      continue;
    }
    if (section === "project" || section.startsWith("project.optional-dependencies")) {
      const arrStart = cleaned.match(/^[A-Za-z0-9_-]+\s*=\s*\[(.*)$/);
      if (arrStart) {
        for (const strMatch of arrStart[1].matchAll(/["']([^"']+)["']/g)) addPkg(strMatch[1], i + 1);
        if (!arrStart[1].includes("]")) inDepsArray = true;
      }
    } else if (/^tool\.poetry(?:\.group\.[^.]+\.dependencies|\.dependencies|\.dev-dependencies)$/.test(section)) {
      const kv = cleaned.match(/^([A-Za-z0-9_.-]+)\s*=/);
      if (kv && kv[1].toLowerCase() !== "python") addPkg(kv[1], i + 1);
    }
  }
}

function parseLockfile(content, relPath, mergeHit, addSignal) {
  const base = path.posix.basename(relPath.replace(/\\/g, "/"));
  if (base === "package.json") { parsePackageJson(content, relPath, mergeHit, addSignal); return true; }
  if (base === "package-lock.json") { parsePackageLockJson(content, relPath, mergeHit, addSignal); return true; }
  if (base === "pnpm-lock.yaml") { parsePnpmLockYaml(content, relPath, mergeHit, addSignal); return true; }
  if (base === "Cargo.lock") { parseCargoLock(content, relPath, mergeHit, addSignal); return true; }
  if (base === "Cargo.toml") { parseCargoToml(content, relPath, mergeHit, addSignal); return true; }
  if (base === "go.mod") { parseGoMod(content, relPath, mergeHit, addSignal); return true; }
  if (base === "requirements.txt") { parseRequirementsTxt(content, relPath, mergeHit, addSignal); return true; }
  if (base === "pyproject.toml") { parsePyprojectToml(content, relPath, mergeHit, addSignal); return true; }
  return false;
}

function parseInfraConfig(content, relPath, mergeHit, addSignal) {
  const lines = String(content || "").split(/\r?\n/);
  const base = path.posix.basename(relPath.replace(/\\/g, "/"));
  const ext = path.posix.extname(base).toLowerCase();
  const text = String(content || "");

  const emit = (ruleId, line, directive) => {
    const rule = CATALOG_BY_ID.get(ruleId);
    if (rule) mergeHit(rule, { file: relPath, line, ...(directive ? { directive } : {}) });
  };

  // 1. WireGuard (wg0.conf / wg*.conf / [Interface]+[Peer] INI)
  const isWg = /^wg\d*\.conf$/i.test(base) || (/\[\s*Interface\s*\]/.test(text) && /\[\s*Peer\s*\]/.test(text) && /\b(?:AllowedIPs|ListenPort|Endpoint|PublicKey)\s*=/i.test(text));
  if (isWg) {
    let ifaceLine = 1;
    let hasPqPsk = false;
    let pqLine = 1;
    let mtuLine = null;
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      if (/^\s*\[Interface\]/i.test(raw)) ifaceLine = i + 1;
      if (/\b(?:rosenpass|pq[-_]?psk|post[-_]?quantum)\b/i.test(raw)) { hasPqPsk = true; pqLine = i + 1; }
      if (/^\s*MTU\s*=/i.test(raw)) mtuLine = i + 1;
    }
    if (hasPqPsk) {
      emit("wireguard-pq-psk", pqLine, "wireguard-pq-psk");
    } else {
      emit("wireguard-classical", ifaceLine, "wireguard-interface");
      emit("x25519", ifaceLine, "wireguard-noise-ikpsk2");
    }
    emit("chacha20-poly1305", ifaceLine, "wireguard-aead");
    if (addSignal) {
      addSignal({
        type: "udp-wireguard",
        file: relPath,
        line: mtuLine || ifaceLine,
        detail: hasPqPsk ? "WireGuard UDP tunnel with out-of-band PQ-PSK (verify 1420B MTU)" : "WireGuard UDP tunnel on classical Curve25519 without PQ-PSK",
      });
    }
    return true; // Do not run raw scanText over WireGuard files (prevents reading/echoing key lines)
  }

  // 2. Nginx configs
  if (base === "nginx.conf" || (ext === ".conf" && /\b(?:ssl_protocols|ssl_ecdh_curve|ssl_ciphers|proxy_pass)\b/.test(text))) {
    const hasProxyHybrid = /proxy_ssl_conf_command\s+Curves\s+[^;\n]*MLKEM/i.test(text);
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/#.*$/, "");
      if (!raw.trim()) continue;
      if (/^\s*ssl_protocols\b/i.test(raw)) {
        if (/\bTLSv1\.2\b/i.test(raw) && !/\bTLSv1\.3\b/i.test(raw)) {
          emit("tls-12-classical", i + 1, "ssl_protocols");
          if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: "nginx ssl_protocols omits TLSv1.3" });
        }
      }
      if (/^\s*ssl_ecdh_curve\b/i.test(raw)) {
        const hasHybrid = /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/i.test(raw);
        const hasPurePq = /\bML-?KEM-?(?:512|768|1024)\b/i.test(raw) && !hasHybrid;
        if (hasPurePq && addSignal) {
          addSignal({ type: "pure-pq-kex", file: relPath, line: i + 1, detail: "nginx ssl_ecdh_curve uses non-hybrid ML-KEM" });
        }
        if (hasHybrid && addSignal) {
          addSignal({ type: "hybrid-tls-listener", file: relPath, line: i + 1, detail: "nginx hybrid X25519MLKEM768 enabled" });
        }
      }
      if (/^\s*proxy_pass\s+https:\/\//i.test(raw) && !hasProxyHybrid && addSignal) {
        addSignal({ type: "origin-tls-hop", file: relPath, line: i + 1, detail: "nginx HTTPS upstream proxy_pass without hybrid proxy_ssl_conf_command Curves" });
      }
      if (/listen\s+[^;\n]*\b(?:quic|http3)\b/i.test(raw) && addSignal) {
        addSignal({ type: "quic-http3", file: relPath, line: i + 1, detail: "nginx QUIC/HTTP3 listener (verify UDP MTU / ClientHello sizing)" });
      }
    }
  }

  // 3. Caddyfile
  if (base === "Caddyfile" || /\bCaddyfile\b/i.test(base)) {
    let sawHybrid = false;
    let sawCurveLine = null;
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/#.*$/, "");
      if (!raw.trim()) continue;
      if (/^\s*protocols\s+/i.test(raw)) {
        if (/\btls1\.[01]\b/i.test(raw)) emit("legacy-tls", i + 1, "caddy-protocols");
        if (/\btls1\.2\b/i.test(raw) && !/\btls1\.3\b/i.test(raw)) {
          emit("tls-12-classical", i + 1, "caddy-protocols");
          if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: "Caddyfile protocols caps TLS at 1.2" });
        }
      }
      if (/^\s*curves\s+/i.test(raw)) {
        sawCurveLine = i + 1;
        if (/\b(?:x25519mlkem768|secp256r1mlkem768)\b/i.test(raw)) {
          sawHybrid = true;
          emit("ml-kem-768", i + 1, "caddy-curves");
          if (addSignal) addSignal({ type: "hybrid-tls-listener", file: relPath, line: i + 1, detail: "Caddyfile hybrid X25519MLKEM768 enabled" });
        } else {
          if (/\bx25519\b/i.test(raw)) emit("x25519", i + 1, "caddy-curves");
          if (/\b(?:secp256r1|p256|secp384r1|p384)\b/i.test(raw)) emit("ecdh-nist", i + 1, "caddy-curves");
        }
      }
      if (/^\s*key_type\s+/i.test(raw)) {
        if (/\brsa(?:2048|4096)?\b/i.test(raw)) emit("rsa-2048", i + 1, "caddy-key_type");
        if (/\b(?:p256|p384)\b/i.test(raw)) emit("ecdsa-p256", i + 1, "caddy-key_type");
        if (/\bed25519\b/i.test(raw)) emit("ed25519", i + 1, "caddy-key_type");
      }
      if (/^\s*reverse_proxy\s+https:\/\//i.test(raw) && addSignal) {
        addSignal({ type: "origin-tls-hop", file: relPath, line: i + 1, detail: "Caddyfile HTTPS reverse_proxy origin hop (verify upstream hybrid ML-KEM)" });
      }
    }
    if (!sawHybrid && !sawCurveLine && /\btls\b/.test(text)) {
      const tlsLine = lines.findIndex(l => /^\s*tls\b/.test(l)) + 1 || 1;
      emit("x25519", tlsLine, "caddy-tls-default");
    }
    if (addSignal) {
      addSignal({ type: "quic-http3", file: relPath, line: sawCurveLine || 1, detail: "Caddy enables HTTP/3 QUIC by default (verify UDP 1280B MTU with ML-KEM ClientHello)" });
    }
  }

  // 4. Envoy / HAProxy configs
  const isEnvoy = /^envoy\.ya?ml$/i.test(base) || ((ext === ".yaml" || ext === ".yml") && /\b(?:common_tls_context|DownstreamTlsContext|UpstreamTlsContext|tls_params|ecdh_curves)\b/.test(text));
  if (isEnvoy) {
    let inUpstream = false;
    let upstreamLine = 1;
    let upstreamHasHybrid = false;
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/#.*$/, "");
      if (!raw.trim()) continue;
      if (/UpstreamTlsContext/.test(raw)) { inUpstream = true; upstreamLine = i + 1; upstreamHasHybrid = false; }
      if (/DownstreamTlsContext/.test(raw)) { inUpstream = false; }
      if (/ecdh_curves\s*:/i.test(raw) || /^\s*-\s*["']?(?:X25519MLKEM768|X25519|P-256|P-384)["']?\s*$/i.test(raw)) {
        if (/X25519MLKEM768|SecP256r1MLKEM768/i.test(raw)) {
          emit("ml-kem-768", i + 1, "envoy-ecdh_curves");
          if (inUpstream) upstreamHasHybrid = true;
          else if (addSignal) addSignal({ type: "hybrid-tls-listener", file: relPath, line: i + 1, detail: "Envoy downstream hybrid X25519MLKEM768 enabled" });
        } else if (/\bX25519\b/i.test(raw)) {
          emit("x25519", i + 1, "envoy-ecdh_curves");
        } else if (/\bP-(?:256|384)\b/i.test(raw)) {
          emit("ecdh-nist", i + 1, "envoy-ecdh_curves");
        }
      }
      if (/tls_maximum_protocol_version\s*:\s*["']?TLSv1_2["']?/i.test(raw)) {
        emit("tls-12-classical", i + 1, "envoy-tls_params");
        if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: "Envoy tls_maximum_protocol_version caps TLS at 1.2" });
      }
      if (/tls_(?:minimum|maximum)_protocol_version\s*:\s*["']?TLSv1_[01]["']?/i.test(raw)) {
        emit("legacy-tls", i + 1, "envoy-tls_params");
      }
      if (/quic_protocol_options|QuicDownstreamTransport/i.test(raw) && addSignal) {
        addSignal({ type: "quic-http3", file: relPath, line: i + 1, detail: "Envoy QUIC transport (verify UDP MTU / amplification with PQ handshake)" });
      }
    }
    if (inUpstream && !upstreamHasHybrid && addSignal) {
      addSignal({ type: "origin-tls-hop", file: relPath, line: upstreamLine, detail: "Envoy UpstreamTlsContext lacks hybrid X25519MLKEM768 on origin leg" });
    }
  }

  const isHaProxy = base === "haproxy.cfg" || (ext === ".cfg" && /\b(?:ssl-default-bind|ssl-default-server)\b/.test(text));
  if (isHaProxy) {
    const hasGlobalServerHybrid = /ssl-default-server-curves\s+[^\r\n#]*\b(?:X25519MLKEM768|SecP256r1MLKEM768)\b/i.test(text);
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/#.*$/, "");
      if (!raw.trim()) continue;
      if (/^\s*ssl-default-bind-curves\b/i.test(raw)) {
        if (/\b(?:X25519MLKEM768|SecP256r1MLKEM768)\b/i.test(raw)) {
          emit("ml-kem-768", i + 1, "haproxy-bind-curves");
          if (addSignal) addSignal({ type: "hybrid-tls-listener", file: relPath, line: i + 1, detail: "HAProxy hybrid X25519MLKEM768 bind curves enabled" });
        } else if (/\bX25519\b/i.test(raw)) {
          emit("x25519", i + 1, "haproxy-bind-curves");
        }
      }
      if (/^\s*server\s+.*\bssl\b/i.test(raw) && !/X25519MLKEM768/i.test(raw) && !hasGlobalServerHybrid && addSignal) {
        addSignal({ type: "origin-tls-hop", file: relPath, line: i + 1, detail: "HAProxy TLS backend server hop without hybrid X25519MLKEM768" });
      }
      if (/\b(?:force-tlsv12|no-tlsv13|ssl-max-ver\s+TLSv1\.2)\b/i.test(raw)) {
        emit("tls-12-classical", i + 1, "haproxy-tls");
        if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: "HAProxy restricts listener to TLS 1.2" });
      }
    }
  }

  // 5. Terraform AWS / GCP TLS policies (*.tf / *.hcl)
  const isTerraform = ext === ".tf" || ext === ".hcl" || /\bresource\s+"(?:aws_|google_)/.test(text);
  if (isTerraform) {
    let inCloudfront = false;
    let cfOriginLine = null;
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/(?:#|\/\/).*$/, "");
      if (!raw.trim()) continue;
      if (/resource\s+"aws_cloudfront_distribution"/.test(raw)) inCloudfront = true;
      if (inCloudfront && /origin_ssl_protocols/.test(raw)) cfOriginLine = i + 1;

      // AWS ALB / ELB SSL policies
      const albMatch = raw.match(/ssl_policy\s*=\s*"([^"]+)"/);
      if (albMatch) {
        const policy = albMatch[1];
        if (/-PQ-|MLKEM/i.test(policy)) {
          emit("ml-kem-768", i + 1, `terraform:${policy}`);
          if (addSignal) addSignal({ type: "hybrid-tls-listener", file: relPath, line: i + 1, detail: `Terraform AWS ALB hybrid PQ policy ${policy}` });
        } else if (/TLS13/i.test(policy)) {
          emit("x25519", i + 1, `terraform:${policy}`);
        } else {
          emit("tls-12-classical", i + 1, `terraform:${policy}`);
          if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: `Terraform AWS ALB classical TLS 1.2 policy ${policy}` });
        }
      }

      // AWS CloudFront / API Gateway TLS policy
      const cfMin = raw.match(/minimum_protocol_version\s*=\s*"([^"]+)"/);
      if (cfMin) {
        const ver = cfMin[1];
        if (/^(?:SSLv3|TLSv1(?:\.1)?_)/i.test(ver)) emit("legacy-tls", i + 1, `terraform:${ver}`);
        else if (/TLSv1\.2/i.test(ver)) {
          emit("tls-12-classical", i + 1, `terraform:${ver}`);
          if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: `Terraform CloudFront minimum_protocol_version ${ver}` });
        }
      }
      const apiSec = raw.match(/security_policy\s*=\s*"(TLS_1_[012])"/);
      if (apiSec) {
        if (apiSec[1] === "TLS_1_2") emit("tls-12-classical", i + 1, `terraform:${apiSec[1]}`);
        else emit("legacy-tls", i + 1, `terraform:${apiSec[1]}`);
      }

      // GCP SSL policy (google_compute_ssl_policy)
      const gcpMin = raw.match(/min_tls_version\s*=\s*"([^"]+)"/);
      if (gcpMin) {
        const ver = gcpMin[1];
        if (/^TLS_1_[01]$/.test(ver)) emit("legacy-tls", i + 1, `terraform:gcp:${ver}`);
        else if (ver === "TLS_1_2") {
          emit("tls-12-classical", i + 1, `terraform:gcp:${ver}`);
          if (addSignal) addSignal({ type: "tls12-only", file: relPath, line: i + 1, detail: "Terraform GCP SSL policy min_tls_version TLS_1_2" });
        }
      }
      const gcpProf = raw.match(/profile\s*=\s*"(COMPATIBLE|MODERN|RESTRICTED)"/);
      if (gcpProf && /\bgoogle_compute_ssl_policy\b/.test(text)) {
        emit("x25519", i + 1, `terraform:gcp-profile:${gcpProf[1]}`);
      }
    }
    if (cfOriginLine && addSignal) {
      addSignal({ type: "origin-tls-hop", file: relPath, line: cfOriginLine, detail: "Terraform CloudFront origin_ssl_protocols uses classical TLS hop to origin" });
    }
  }

  // 6. OpenSSH sshd_config / ssh_config
  if (base === "sshd_config" || base === "ssh_config") {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].replace(/#.*$/, "");
      if (!raw.trim()) continue;
      if (/^\s*KexAlgorithms\b/i.test(raw)) {
        if (/mlkem768x25519-sha256/i.test(raw) && addSignal) {
          addSignal({ type: "hybrid-ssh-kex", file: relPath, line: i + 1, detail: "OpenSSH FIPS 203 hybrid mlkem768x25519-sha256 configured" });
        } else if (/sntrup761x25519-sha512/i.test(raw) && addSignal) {
          addSignal({ type: "hybrid-ssh-kex", file: relPath, line: i + 1, detail: "OpenSSH sntrup761x25519-sha512 hybrid kex configured (add mlkem768x25519-sha256 on 9.9+)" });
        }
      }
    }
  }

  return false;
}

function scanText(content, sourceLabel = "snippet") {
  const safeLabel = sanitizeLocation(sourceLabel) || "snippet";
  const hits = new Map();
  const lines = String(content || "").split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    for (const rule of CATALOG) {
      if (rule.rx.source === "^$") continue;
      if (!rule.rx.test(line)) continue;
      if (!hits.has(rule.id)) hits.set(rule.id, { ...rule, occurrences: [] });
      const rec = hits.get(rule.id);
      if (rec.occurrences.length < 12) rec.occurrences.push({ file: safeLabel, line: idx + 1 });
    }
  }
  return [...hits.values()];
}

const INLINE_SECRET_RX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bsk-(?:live|test|proj)?[A-Za-z0-9_-]{20,}|\bghp_[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16}\b/;

function scanSnippet(content, sourceLabel = "snippet", options = {}) {
  const text = String(content || "");
  if (options.refusePrivateKeyMaterial !== false && INLINE_SECRET_RX.test(text)) {
    throw new Error("Refused: private-key or secret token material detected in snippet; supply public configuration directives only.");
  }
  const safeLabel = sanitizeLocation(sourceLabel);
  if (!safeLabel) {
    throw new Error(`Refused: secret-shaped source label "${sourceLabel}"`);
  }
  const findings = new Map();
  const infraSignals = [];
  const mergeHit = (rule, loc) => {
    if (!findings.has(rule.id)) {
      const { rx, ...clean } = rule;
      findings.set(rule.id, { ...clean, occurrences: [] });
    }
    const rec = findings.get(rule.id);
    const existing = rec.occurrences.find(o => o.file === loc.file && o.line === loc.line && (o.package || "") === (loc.package || ""));
    if (existing) {
      if (loc.directive && !existing.directive) existing.directive = loc.directive;
      if (loc.ecosystem && !existing.ecosystem) existing.ecosystem = loc.ecosystem;
      return;
    }
    if (rec.occurrences.length < 25) rec.occurrences.push(loc);
  };
  const addSignal = sig => {
    if (infraSignals.length < 50) infraSignals.push(sig);
  };

  const isLockfile = parseLockfile(text, safeLabel, mergeHit, addSignal);
  const skipRaw = isLockfile || parseInfraConfig(text, safeLabel, mergeHit, addSignal);
  if (!skipRaw) {
    for (const hit of scanText(text, safeLabel)) {
      const rule = CATALOG_BY_ID.get(hit.id);
      for (const occ of hit.occurrences) mergeHit(rule, occ);
    }
  }
  if (!isLockfile && /\b(?:RS256|RS384|RS512|ES256|ES384|EdDSA|jwt\.sign|SignJWT|Set-Cookie.*jwt|cookie.*jwt)\b/i.test(text)) {
    const lines = text.split(/\r?\n/);
    const idx = lines.findIndex(l => /\b(?:RS256|RS384|RS512|ES256|ES384|EdDSA|jwt\.sign|SignJWT)\b/i.test(l));
    addSignal({ type: "jwt-auth-surface", file: safeLabel, line: idx >= 0 ? idx + 1 : 1, detail: "asymmetric JWT signing algorithm referenced" });
  }

  const assets = [...findings.values()].sort((a, b) => Number(a.quantumSafe) - Number(b.quantumSafe) || a.id.localeCompare(b.id));
  return {
    schema: "pqc-posture.scan.v1",
    scanned_at: options.at || new Date().toISOString(),
    target: safeLabel,
    summary: buildSummary(1, 0, assets),
    skipped_secret_paths: [],
    infra_signals: infraSignals,
    assets,
  };
}

function buildSummary(scannedFiles, skippedCount, assets) {
  return {
    scanned_files: scannedFiles,
    skipped_secret_paths: skippedCount,
    total_algorithms: assets.length,
    quantum_vulnerable: assets.filter(a => !a.quantumSafe).length,
    quantum_safe: assets.filter(a => a.quantumSafe).length,
    hndl_exposed_now: assets.filter(a => a.hndl === "exposed-now" || a.hndl === "exposed-if-key-transport").length,
    deprecated_broken: assets.filter(a => a.hndl === "broken-classically").length,
  };
}

function scanDirectory(rootDir, options = {}) {
  const root = path.resolve(rootDir);
  const maxFiles = options.maxFiles || 800;
  const skippedSecrets = [];
  const infraSignals = [];
  let scannedFiles = 0;
  const findings = new Map();
  const mergeHit = (rule, loc) => {
    if (!findings.has(rule.id)) {
      const { rx, ...clean } = rule;
      findings.set(rule.id, { ...clean, occurrences: [] });
    }
    const rec = findings.get(rule.id);
    const existing = rec.occurrences.find(o => o.file === loc.file && o.line === loc.line && (o.package || "") === (loc.package || ""));
    if (existing) {
      if (loc.directive && !existing.directive) existing.directive = loc.directive;
      if (loc.ecosystem && !existing.ecosystem) existing.ecosystem = loc.ecosystem;
      return;
    }
    if (rec.occurrences.length < 25) rec.occurrences.push(loc);
  };
  const addSignal = sig => {
    if (infraSignals.length < 100) infraSignals.push(sig);
  };

  if (SECRET_DIR_RX.test(path.basename(root))) {
    skippedSecrets.push(path.basename(root));
    return {
      schema: "pqc-posture.scan.v1",
      scanned_at: options.at || new Date().toISOString(),
      target: path.basename(root),
      summary: buildSummary(0, skippedSecrets.length, []),
      skipped_secret_paths: skippedSecrets,
      infra_signals: infraSignals,
      assets: [],
    };
  }

  function walk(dir) {
    if (scannedFiles >= maxFiles) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (scannedFiles >= maxFiles) break;
      const full = path.join(dir, ent.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (ent.isSymbolicLink()) continue;
      if (options.excludeSelf !== false && (rel === "services/pqc-audit" || rel === "pqc-client.js" || rel === "lib/pqc-readiness.js")) continue;
      if (options.includeContentDirs !== true && (rel === "lib/learning-library.js" || rel === "lib/figures.js" || rel === "lib/research-desk-data.js")) continue;
      // Strict secret-path refusal BEFORE any statSync or readFileSync
      if (isSecretPath(rel)) { skippedSecrets.push(rel); continue; }
      if (ent.isDirectory()) {
        if (rel === "examples" || rel === "research" || rel === "docs" || rel === "tests" || rel === "public" || rel === "social" || rel === "data") {
          if (options.includeContentDirs !== true && (rel === "examples" || rel === "research" || rel === "docs" || rel === "public" || rel === "social" || rel === "data")) continue;
          if (options.includeTests !== true && rel === "tests") continue;
        }
        walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      if (!TEXT_EXT_RX.test(ent.name) && !SPECIAL_NAMES.has(ent.name)) continue;
      const stat = fs.statSync(full);
      const sizeCap = LOCKFILE_NAMES.has(ent.name) ? 10 * 1024 * 1024 : 1024 * 1024;
      if (stat.size > sizeCap) continue;
      scannedFiles++;
      const text = fs.readFileSync(full, "utf8");
      const isLockfile = LOCKFILE_NAMES.has(ent.name);
      parseLockfile(text, rel, mergeHit, addSignal);
      const skipRaw = isLockfile || parseInfraConfig(text, rel, mergeHit, addSignal);
      if (!skipRaw) {
        for (const hit of scanText(text, rel)) {
          const rule = CATALOG_BY_ID.get(hit.id);
          for (const occ of hit.occurrences) mergeHit(rule, occ);
        }
        if (/\b(?:RS256|RS384|RS512|ES256|ES384|EdDSA|jwt\.sign|SignJWT)\b/.test(text)) {
          const lines = text.split(/\r?\n/);
          const idx = lines.findIndex(l => /\b(?:RS256|RS384|RS512|ES256|ES384|EdDSA|jwt\.sign|SignJWT)\b/.test(l));
          addSignal({ type: "jwt-auth-surface", file: rel, line: idx >= 0 ? idx + 1 : 1, detail: "asymmetric JWT signing algorithm referenced" });
        }
      }
    }
  }
  walk(root);

  const assets = [...findings.values()].sort((a, b) => Number(a.quantumSafe) - Number(b.quantumSafe) || a.id.localeCompare(b.id));
  const summary = buildSummary(scannedFiles, skippedSecrets.length, assets);
  return {
    schema: "pqc-posture.scan.v1",
    scanned_at: options.at || new Date().toISOString(),
    target: path.basename(root),
    summary,
    skipped_secret_paths: skippedSecrets,
    infra_signals: infraSignals,
    assets,
  };
}

function probeLocalCrypto() {
  const opensslVer = spawnSync("openssl", ["version"], { encoding: "utf8", timeout: 5000 });
  const kemList = spawnSync("openssl", ["list", "-kem-algorithms"], { encoding: "utf8", timeout: 5000 });
  const sshVer = spawnSync("ssh", ["-V"], { encoding: "utf8", timeout: 5000 });
  const sshKex = spawnSync("ssh", ["-Q", "kex"], { encoding: "utf8", timeout: 5000 });
  const kexLines = (sshKex.stdout || "").split(/\r?\n/).filter(Boolean);
  const kemOut = kemList.stdout || "";
  return {
    openssl_version: (opensslVer.stdout || "").trim() || null,
    openssl_mlkem_native: /\bML-KEM-768\b|\bX25519MLKEM768\b/i.test(kemOut),
    openssh_version: ((sshVer.stderr || sshVer.stdout || "").trim().split("\n")[0]) || null,
    openssh_mlkem768_hybrid: kexLines.includes("mlkem768x25519-sha256"),
    openssh_sntrup761_hybrid: kexLines.includes("sntrup761x25519-sha512@openssh.com") || kexLines.includes("sntrup761x25519-sha512"),
  };
}

function probeTlsWithOptions(hostname, port, timeoutMs, extraOpts = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(val);
    };
    let sock;
    try {
      sock = tls.connect({ host: hostname, port, servername: hostname, rejectUnauthorized: true, ...extraOpts }, () => {
        try {
          const protocol = sock.getProtocol();
          const cipher = sock.getCipher();
          const ephemeral = typeof sock.getEphemeralKeyInfo === "function" ? sock.getEphemeralKeyInfo() : null;
          const cert = sock.getPeerCertificate();
          const validTo = cert?.valid_to ? Date.parse(cert.valid_to) : NaN;
          const daysRemaining = Number.isFinite(validTo) ? Math.floor((validTo - Date.now()) / 86400000) : null;
          sock.end();
          const kexName = extraOpts.pinnedGroupName || ephemeral?.name || ephemeral?.type || "TLS1.3-ephemeral";
          done(null, {
            hostname,
            protocol,
            cipher: cipher?.standardName || cipher?.name || null,
            ephemeral_key_exchange: kexName,
            hybrid_pqc_kex: /MLKEM|Kyber/i.test(String(kexName)),
            cert_issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
            cert_valid_to: cert?.valid_to ? new Date(validTo).toISOString() : null,
            cert_days_remaining: daysRemaining,
          });
        } catch (e) { sock.destroy(); done(e); }
      });
    } catch (syncErr) {
      done(syncErr);
      return;
    }
    sock.setTimeout(timeoutMs, () => { sock.destroy(); done(new Error(`TLS probe timeout for ${hostname}`)); });
    sock.on("error", err => done(err));
  });
}

async function probeTlsEndpoint(hostname, port = 443, timeoutMs = 8000) {
  if (!ALLOWED_TLS_HOSTS.has(hostname)) {
    throw new Error(`unauthorized TLS probe target "${hostname}"; only owned allowlisted domains are permitted`);
  }
  // Node 22 + OpenSSL 3.5+ returns {} from getEphemeralKeyInfo() on X25519MLKEM768 handshakes.
  // Probe group-pinned TLS 1.3 X25519MLKEM768 first; if unsupported locally or by peer, fall back cleanly.
  try {
    return await probeTlsWithOptions(hostname, port, Math.min(timeoutMs, 4000), {
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ecdhCurve: "X25519MLKEM768",
      pinnedGroupName: "X25519MLKEM768",
    });
  } catch {
    return probeTlsWithOptions(hostname, port, timeoutMs);
  }
}

function toCycloneDxCbom(scanResult, runtime = null, tlsChecks = []) {
  const timestamp = scanResult.scanned_at || new Date().toISOString();
  const safeTarget = sanitizeLocation(String(scanResult.target || "target")) || "target";
  const components = scanResult.assets.map(asset => {
    const cdxPrimitive = CDX_PRIMITIVE_MAP[asset.primitive] || asset.primitive || "other";
    const occurrences = [];
    for (const occ of asset.occurrences || []) {
      const location = sanitizeLocation(occ.file);
      if (!location) continue;
      const entry = { location };
      if (Number.isInteger(occ.line) && occ.line >= 1) entry.line = occ.line;
      const ctxParts = [];
      if (occ.package) ctxParts.push(`package=${occ.package}`);
      if (occ.ecosystem) ctxParts.push(`ecosystem=${occ.ecosystem}`);
      if (occ.directive) ctxParts.push(`directive=${occ.directive}`);
      if (ctxParts.length) entry.additionalContext = ctxParts.join(";");
      occurrences.push(entry);
    }
    return {
      type: "cryptographic-asset",
      "bom-ref": `crypto:algorithm:${asset.id}`,
      name: asset.name,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: cdxPrimitive,
          nistQuantumSecurityLevel: asset.nistLevel,
        },
        ...(asset.oid ? { oid: asset.oid } : {}),
      },
      ...(occurrences.length ? { evidence: { occurrences } } : {}),
      properties: [
        { name: "pqc:quantumSafe", value: String(asset.quantumSafe) },
        { name: "pqc:standard", value: asset.standard },
        { name: "pqc:hndlExposure", value: asset.hndl },
        { name: "pqc:eo14412Status", value: asset.eo14412 },
        { name: "pqc:remediation", value: asset.remediation },
        { name: "pqc:occurrenceCount", value: String(occurrences.length) },
      ],
    };
  });
  for (const ep of tlsChecks) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": `crypto:protocol:tls:${ep.hostname}`,
      name: `${ep.hostname} (${ep.protocol || "TLS"})`,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls", version: String(ep.protocol || "").replace(/^TLSv/i, "") || "1.3" },
      },
      properties: [
        { name: "pqc:cipher", value: String(ep.cipher || "unknown") },
        { name: "pqc:keyExchange", value: String(ep.ephemeral_key_exchange || "unknown") },
        { name: "pqc:hybridPqcKex", value: String(Boolean(ep.hybrid_pqc_kex)) },
        { name: "pqc:certDaysRemaining", value: String(ep.cert_days_remaining ?? "unknown") },
      ],
    });
  }
  const serialSeed = crypto.createHash("sha256").update(JSON.stringify({ target: safeTarget, timestamp, components: components.length })).digest("hex");
  const uuid = `${serialSeed.slice(0, 8)}-${serialSeed.slice(8, 12)}-4${serialSeed.slice(13, 16)}-a${serialSeed.slice(17, 20)}-${serialSeed.slice(20, 32)}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: { components: [{ type: "application", name: "pqc-posture-cli", version: "1.1.0" }] },
      component: { type: "application", name: safeTarget },
      ...(runtime ? { properties: Object.entries(runtime).filter(([, v]) => v !== null).map(([k, v]) => ({ name: `host:${k}`, value: String(v) })) } : {}),
    },
    components,
  };
}

module.exports = {
  ALLOWED_TLS_HOSTS,
  CATALOG,
  PACKAGE_MAP,
  SPECIAL_NAMES,
  isSecretPath,
  sanitizeLocation,
  parseLockfile,
  parseInfraConfig,
  probeLocalCrypto,
  probeTlsEndpoint,
  scanDirectory,
  scanSnippet,
  scanText,
  toCycloneDxCbom,
};
