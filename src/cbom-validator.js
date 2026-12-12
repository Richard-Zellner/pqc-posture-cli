"use strict";
// Local checks for the scanner’s CycloneDX 1.6 profile and secret hygiene.
// Zero third-party dependencies.
const { CATALOG, isSecretPath } = require("./index");
const byRef = new Map(CATALOG.map(rule => [`crypto:algorithm:${rule.id}`, rule]));

const CDX_ASSET_TYPES = new Set(["algorithm", "certificate", "protocol", "related-crypto-material"]);
const CDX_PRIMITIVES = new Set([
  "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
  "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
]);
const UUID_URN_RX = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const OID_RX = /^(?:0|1|2)\.\d+(?:\.\d+)*$/;
const SECRET_SUBSTRING_RX = /(?:(?:^|[\s"'/`])(?:\.env[^\s"'/`]*|\.envrc|terraform\.tfstate[^\s"'/`]*|[A-Za-z0-9_.-]+\.tfvars(?:\.json)?|auth\.json|rclone\.conf|hosts\.yml|authorized_keys|id_(?:rsa|ecdsa|ed25519|dsa)|\.ssh\/|\.gnupg\/|credentials\/|secrets\/)|[A-Za-z0-9_.-]+\.(?:pem|key|skey|p12|pfx|kdbx|age|jks|keystore|p8|pkcs8)\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)/i;
const HOST_PATH_RX = /(?:\/home\/[A-Za-z0-9_.-]+\/|\/Users\/[A-Za-z0-9_.-]+\/|\/root\/|\/srv\/[A-Za-z0-9_.-]+\/|\/var\/lib\/[A-Za-z0-9_.-]+\/|\/private\/var\/|\/etc\/[A-Za-z0-9_.-]+\/credentials|[A-Za-z]:\\+Users\\+)/;

function validateCbom(cbom) {
  const errors = [];
  const stats = { componentCount: 0, algorithmCount: 0, protocolCount: 0, occurrenceCount: 0 };

  if (!cbom || typeof cbom !== "object" || Array.isArray(cbom)) {
    return { valid: false, errors: ["CBOM must be a JSON object"], stats };
  }
  if (cbom.bomFormat !== "CycloneDX") errors.push(`bomFormat must be "CycloneDX", got ${JSON.stringify(cbom.bomFormat)}`);
  if (cbom.specVersion !== "1.6") errors.push(`specVersion must be "1.6", got ${JSON.stringify(cbom.specVersion)}`);
  if (!Number.isInteger(cbom.version) || cbom.version < 1) errors.push("version must be a positive integer");
  if (typeof cbom.serialNumber !== "string" || !UUID_URN_RX.test(cbom.serialNumber)) {
    errors.push(`serialNumber must match urn:uuid:<uuid>, got ${JSON.stringify(cbom.serialNumber)}`);
  }

  if (!cbom.metadata || typeof cbom.metadata !== "object") {
    errors.push("metadata object is required");
  } else {
    if (typeof cbom.metadata.timestamp !== "string" || Number.isNaN(Date.parse(cbom.metadata.timestamp))) {
      errors.push("metadata.timestamp must be a valid ISO-8601 timestamp");
    }
    const tools = cbom.metadata.tools?.components;
    if (!Array.isArray(tools) || tools.length === 0) {
      errors.push("metadata.tools.components must be a non-empty array");
    }
    const compName = cbom.metadata.component?.name;
    if (typeof compName !== "string" || !compName.trim()) {
      errors.push("metadata.component.name must be a non-empty string");
    } else if (compName.startsWith("/") || HOST_PATH_RX.test(compName)) {
      errors.push(`metadata.component.name must not contain an absolute host path: ${compName}`);
    }
  }

  if (!Array.isArray(cbom.components)) {
    errors.push("components must be an array");
    return { valid: false, errors, stats };
  }

  const seenRefs = new Set();
  for (let i = 0; i < cbom.components.length; i++) {
    const c = cbom.components[i];
    const prefix = `components[${i}]`;
    if (!c || typeof c !== "object") { errors.push(`${prefix} must be an object`); continue; }
    stats.componentCount++;

    if (c.type !== "cryptographic-asset") {
      errors.push(`${prefix}.type must be "cryptographic-asset", got ${JSON.stringify(c.type)}`);
    }
    const ref = c["bom-ref"];
    if (typeof ref !== "string" || !ref.trim()) {
      errors.push(`${prefix}["bom-ref"] must be a non-empty string`);
    } else if (seenRefs.has(ref)) {
      errors.push(`duplicate bom-ref "${ref}"`);
    } else {
      seenRefs.add(ref);
    }
    if (typeof c.name !== "string" || !c.name.trim()) {
      errors.push(`${prefix}.name must be a non-empty string`);
    }

    const cp = c.cryptoProperties;
    if (!cp || typeof cp !== "object") {
      errors.push(`${prefix}.cryptoProperties is required`);
    } else {
      if (!CDX_ASSET_TYPES.has(cp.assetType)) {
        errors.push(`${prefix}.cryptoProperties.assetType "${cp.assetType}" is not a valid CycloneDX 1.6 assetType`);
      }
      if (cp.assetType === "algorithm") {
        stats.algorithmCount++;
        const ap = cp.algorithmProperties;
        if (!ap || typeof ap !== "object") {
          errors.push(`${prefix}.cryptoProperties.algorithmProperties is required for algorithm assets`);
        } else {
          if (!CDX_PRIMITIVES.has(ap.primitive)) {
            errors.push(`${prefix}.algorithmProperties.primitive "${ap.primitive}" is not a valid CycloneDX 1.6 primitive`);
          }
          if (ap.nistQuantumSecurityLevel !== undefined && (!Number.isInteger(ap.nistQuantumSecurityLevel) || ap.nistQuantumSecurityLevel < 0 || ap.nistQuantumSecurityLevel > 6)) {
            errors.push(`${prefix}.algorithmProperties.nistQuantumSecurityLevel must be an integer 0..6`);
          }
        }
        // Schema checks alone cannot catch a valid OID attached to the wrong algorithm.
        const rule = byRef.get(ref);
        if (rule) {
          if (c.name !== rule.name) errors.push(`${prefix}.name does not match ${ref}`);
          if (cp.oid !== rule.oid) errors.push(`${prefix}.cryptoProperties.oid does not match ${ref}`);
          if (ap?.nistQuantumSecurityLevel !== rule.nistLevel) {
            errors.push(`${prefix}.nistQuantumSecurityLevel does not match ${ref}`);
          }
        }
        const topOid = c.oid;
        const cpOid = cp.oid;
        if (topOid !== undefined) {
          errors.push(`${prefix}.oid is not permitted at component root in CycloneDX 1.6; place oid inside cryptoProperties.oid`);
        }
        if (cpOid !== undefined && (typeof cpOid !== "string" || !OID_RX.test(cpOid))) {
          errors.push(`${prefix}.cryptoProperties.oid "${cpOid}" is not a valid dotted-decimal OID`);
        }
      } else if (cp.assetType === "protocol") {
        stats.protocolCount++;
        const pp = cp.protocolProperties;
        if (!pp || typeof pp !== "object" || typeof pp.type !== "string" || !pp.type.trim()) {
          errors.push(`${prefix}.cryptoProperties.protocolProperties.type is required for protocol assets`);
        }
      }
    }

    const occProp = Array.isArray(c.properties) ? c.properties.find(p => p && p.name === "pqc:occurrenceCount") : null;
    const expectedOccCount = occProp ? Number(occProp.value) : 0;
    if (c.evidence !== undefined) {
      if (!c.evidence || typeof c.evidence !== "object" || !Array.isArray(c.evidence.occurrences)) {
        errors.push(`${prefix}.evidence.occurrences must be an array`);
      } else {
        for (let j = 0; j < c.evidence.occurrences.length; j++) {
          const occ = c.evidence.occurrences[j];
          stats.occurrenceCount++;
          if (!occ || typeof occ.location !== "string" || !occ.location.trim()) {
            errors.push(`${prefix}.evidence.occurrences[${j}].location must be a non-empty string`);
            continue;
          }
          if (occ.location.startsWith("/") || occ.location.includes("\\") || occ.location.split("/").includes("..") || HOST_PATH_RX.test(occ.location)) {
            errors.push(`${prefix}.evidence.occurrences[${j}].location must be a sanitized relative POSIX path: ${occ.location}`);
          }
          if (isSecretPath(occ.location)) {
            errors.push(`${prefix}.evidence.occurrences[${j}].location contains a forbidden secret path: ${occ.location}`);
          }
          if (occ.line !== undefined && (!Number.isInteger(occ.line) || occ.line < 1)) {
            errors.push(`${prefix}.evidence.occurrences[${j}].line must be a positive integer`);
          }
        }
        if (occProp && c.evidence.occurrences.length !== expectedOccCount) {
          errors.push(`${prefix}.evidence.occurrences length (${c.evidence.occurrences.length}) disagrees with pqc:occurrenceCount (${expectedOccCount})`);
        }
      }
    } else if (expectedOccCount > 0) {
      errors.push(`${prefix} declares pqc:occurrenceCount=${expectedOccCount} but omits evidence.occurrences`);
    }
  }

  const serialized = JSON.stringify(cbom);
  if (SECRET_SUBSTRING_RX.test(serialized)) {
    errors.push("serialized CBOM contains forbidden secret-path or private-key substring");
  }
  if (HOST_PATH_RX.test(serialized)) {
    errors.push("serialized CBOM contains absolute local host path");
  }

  return { valid: errors.length === 0, errors, stats };
}

function assertValidCbom(cbom) {
  const result = validateCbom(cbom);
  if (!result.valid) {
    throw new Error(`Invalid CycloneDX 1.6 CBOM: ${result.errors.join("; ")}`);
  }
  return result;
}

module.exports = {
  CDX_ASSET_TYPES,
  CDX_PRIMITIVES,
  HOST_PATH_RX,
  SECRET_SUBSTRING_RX,
  assertValidCbom,
  validateCbom,
};
