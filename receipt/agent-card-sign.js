'use strict';
/**
 * A2A v1.0 Agent Card JWS signing and verification using RFC 8785 (JCS) and Ed25519 (EdDSA).
 * Matches A2A AgentCardSignature detached-signatures array format verified via published JWKS.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_KEY_PATH = process.env.AGENT_CARD_KEY_PATH || require('path').join(process.cwd(), 'agent-card-ed25519.pem');
const DEFAULT_KID = 'apex-flux-ed25519-1';
const DEFAULT_JKU = 'https://apexfaucet.xyz/.well-known/jwks.json';

/**
 * Serialize a JSON value according to RFC 8785 JSON Canonicalization Scheme (JCS).
 * @param {*} value
 * @returns {string}
 */
function rfc8785Stringify(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new Error('RFC 8785 forbids non-finite numbers');
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => rfc8785Stringify(item === undefined ? null : item)).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + rfc8785Stringify(value[k])).join(',') + '}';
  }
  throw new Error('RFC 8785 unsupported type: ' + t);
}

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64urlDecode(str) {
  const s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(s + '='.repeat((4 - (s.length % 4)) % 4), 'base64');
}

/**
 * Load an existing Ed25519 private key PEM or create one at 0600, returning key objects and public-only JWK.
 * @param {{ keyPath?: string, kid?: string, createIfMissing?: boolean }} [opts]
 */
function ensureKeyAndJwks(opts) {
  const o = opts || {};
  const keyPath = o.keyPath || process.env.AGENT_CARD_KEY_PATH || DEFAULT_KEY_PATH;   // read at call time so a test can point it elsewhere
  const kid = o.kid || DEFAULT_KID;
  let pem;
  if (fs.existsSync(keyPath)) {
    pem = fs.readFileSync(keyPath, 'utf8');
  } else {
    if (o.createIfMissing === false) throw new Error('Signing key missing: ' + keyPath);
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
    fs.mkdirSync(path.dirname(keyPath), { recursive: true });
    fs.writeFileSync(keyPath, pem, { mode: 0o600 });
    fs.chmodSync(keyPath, 0o600);
  }
  const privateKey = crypto.createPrivateKey(pem);
  const pubRaw = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
  const jwk = { kty: pubRaw.kty, crv: pubRaw.crv, alg: 'EdDSA', use: 'sig', kid, x: pubRaw.x };
  if ('d' in jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.x) {
    throw new Error('Refused invalid or private public JWK export');
  }
  return { privateKey, publicJwk: jwk, jwks: { keys: [jwk] } };
}

/**
 * Attach accurate A2A v1.0 securitySchemes and securityRequirements without mutating caller input.
 * @param {object} card
 */
function withSecurityMetadata(card) {
  const out = Object.assign({}, card);
  if (!out.securitySchemes || !Object.keys(out.securitySchemes).length) {
    out.securitySchemes = {
      apexPass: {
        apiKeySecurityScheme: {
          description: 'Prepaid APEX data pass key supplied in the X-APEX-Pass header for paid x402 REST routes.',
          name: 'X-APEX-Pass',
          location: 'header',
        },
      },
      x402Payment: {
        apiKeySecurityScheme: {
          description: 'Per-call x402 payment header (PAYMENT-SIGNATURE for EIP-3009 USDC on Base or Solana, or chain replay headers X-PAYMENT / X-PAYMENT-ARC / X-PAYMENT-BASE / X-PAYMENT-SOL) for paid REST routes.',
          name: 'PAYMENT-SIGNATURE',
          location: 'header',
        },
      },
    };
  }
  if (!Array.isArray(out.securityRequirements)) {
    out.securityRequirements = [];
  }
  return out;
}

/**
 * Sign an A2A AgentCard with an EdDSA detached-card JWS signature over its RFC 8785 canonical JSON.
 * @param {object} rawCard
 * @param {{ privateKey?: crypto.KeyObject, keyPath?: string, kid?: string, jku?: string, withSecurity?: boolean }} [opts]
 */
function signAgentCard(rawCard, opts) {
  const o = opts || {};
  const kid = o.kid || DEFAULT_KID;
  const jku = o.jku || DEFAULT_JKU;
  const privateKey = o.privateKey || ensureKeyAndJwks({ keyPath: o.keyPath, kid, createIfMissing: false }).privateKey;
  const base = o.withSecurity === false ? Object.assign({}, rawCard) : withSecurityMetadata(rawCard);
  delete base.signatures;
  const payloadBytes = Buffer.from(rfc8785Stringify(base), 'utf8');
  const protectedB64 = b64urlEncode(JSON.stringify({ alg: 'EdDSA', typ: 'JOSE', kid, jku }));
  const signingInput = Buffer.from(protectedB64 + '.' + b64urlEncode(payloadBytes), 'utf8');
  const sigB64 = b64urlEncode(crypto.sign(null, signingInput, privateKey));
  return Object.assign({}, base, { signatures: [{ protected: protectedB64, signature: sigB64 }] });
}

/**
 * Verify an A2A AgentCard JWS signature against a JWKS document. Returns { ok, kid, reason }.
 * @param {object} card
 * @param {object} jwks
 * @param {{ expectedJku?: string, expectedAlg?: string }} [opts]
 */
function verifyAgentCard(card, jwks, opts) {
  const o = opts || {};
  if (!card || !Array.isArray(card.signatures) || !card.signatures.length) {
    return { ok: false, reason: 'missing signatures array' };
  }
  const unsigned = Object.assign({}, card);
  delete unsigned.signatures;
  const payloadB64 = b64urlEncode(Buffer.from(rfc8785Stringify(unsigned), 'utf8'));
  const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
  let lastReason = 'no valid signature';
  for (const entry of card.signatures) {
    if (!entry || !entry.protected || !entry.signature) {
      lastReason = 'malformed signature entry';
      continue;
    }
    let hdr;
    try { hdr = JSON.parse(b64urlDecode(entry.protected).toString('utf8')); }
    catch (_) { lastReason = 'invalid protected header json'; continue; }
    if (hdr.jwk) { lastReason = 'inline jwk forbidden (require jku)'; continue; }
    if (!hdr.jku || !/^https:\/\//.test(String(hdr.jku))) { lastReason = 'missing https jku'; continue; }
    if (o.expectedJku && hdr.jku !== o.expectedJku) { lastReason = 'unexpected jku: ' + hdr.jku; continue; }
    if (hdr.alg !== (o.expectedAlg || 'EdDSA')) { lastReason = 'unsupported alg: ' + hdr.alg; continue; }
    if (!hdr.kid) { lastReason = 'missing kid'; continue; }
    const jwk = keys.find((k) => k && k.kid === hdr.kid && k.kty === 'OKP' && k.crv === 'Ed25519' && k.x);
    if (!jwk) { lastReason = 'unknown kid in jwks: ' + hdr.kid; continue; }
    try {
      const pubKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      const signingInput = Buffer.from(entry.protected + '.' + payloadB64, 'utf8');
      const sigOk = crypto.verify(null, signingInput, pubKey, b64urlDecode(entry.signature));
      if (sigOk) return { ok: true, kid: hdr.kid, jku: hdr.jku };
      lastReason = 'signature mismatch';
    } catch (e) {
      lastReason = 'verify error: ' + e.message;
    }
  }
  return { ok: false, reason: lastReason };
}

const _cache = new Map();

/**
 * Read, augment, and sign an agent-card.json file, caching on file mtime/size for zero-overhead serving.
 * @param {string} cardPath
 * @param {{ keyPath?: string, kid?: string, jku?: string }} [opts]
 * @returns {string} Pretty JSON representation ready to send over HTTP
 */
function serveSignedCard(cardPath, opts) {
  const o = opts || {};
  const keyPath = o.keyPath || DEFAULT_KEY_PATH;
  const st = fs.statSync(cardPath);
  const kSt = fs.statSync(keyPath);
  let liveTools = null;
  if (/public[\\/]\.well-known[\\/]agent-card\.json$/.test(cardPath)) {
    try { liveTools = require('../mcp-routes.js').listedToolCount(); } catch (_) {}
  }
  const stamp = `${st.mtimeMs}:${st.size}:${kSt.mtimeMs}:${o.kid || DEFAULT_KID}:${o.jku || DEFAULT_JKU}:${liveTools || ''}`;
  const hit = _cache.get(cardPath);
  if (hit && hit.stamp === stamp) return hit.json;
  let txt = fs.readFileSync(cardPath, 'utf8');
  if (liveTools >= 100 && liveTools < 1000) {
    txt = txt
      .replace(/\b([12]\d\d)( (?:MCP |agent )?tools)\b/g, (_, __, rest) => liveTools + rest)
      .replace(/("tools":\s*)([12]\d\d)\b/g, (_, k) => k + liveTools);
  }
  const raw = JSON.parse(txt);
  const signed = signAgentCard(raw, o);
  const json = JSON.stringify(signed, null, 1) + '\n';
  _cache.set(cardPath, { stamp, json });
  return json;
}

module.exports = {
  DEFAULT_KEY_PATH,
  DEFAULT_KID,
  DEFAULT_JKU,
  rfc8785Stringify,
  ensureKeyAndJwks,
  withSecurityMetadata,
  signAgentCard,
  verifyAgentCard,
  serveSignedCard,
};
