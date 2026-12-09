'use strict';
// APEX RECEIPT VERIFIER (2026-12-07). The neutral check of an x402 receipt: does the signature hold,
// did the payment really happen on chain, was a refund made, and what is only attested?
//
// Evidence model - never overclaim:
//   signature  cryptographic, against the issuer's published JWKS (pinned on first sight)
//   payment    the chain: the named tx succeeded and moved the stated amount to the stated payTo
//   refund     the chain: the named refund tx moved the stated amount back to the payer
//   delivery   ONLY the seller can attest it (signed delivery block) or the buyer can claim not to have
//              got it (signed claim). This library never says "delivered".
// No single "ok": every claim carries its own verdict. Amounts are integer base-unit strings.
//
// The JWKS fetch is treated as hostile: https, port 443, no redirects, a size cap, a timeout, and only
// public addresses (private, loopback, link-local and metadata ranges refused after DNS resolution).
const crypto = require('crypto');
const fs = require('fs');
const dns = require('dns').promises;
const { rfc8785Stringify } = require('./agent-card-sign.js');

const MAX_TOKEN = 16384;
const MAX_JWKS = 65536;
const JWKS_TTL_MS = 10 * 60e3;
const JWKS_FAIL_MS = 60e3;
const PINS_PATH = process.env.RECEIPT_PINS_PATH || require('path').join(process.cwd(), 'receipt-key-pins.json');
const USDC = { 'eip155:8453': '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', 'eip155:5042': '0x3600000000000000000000000000000000000000' };
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

const b64uDecode = (s) => Buffer.from(String(s), 'base64url');
const b64uEncode = (b) => Buffer.from(b).toString('base64url');

function isPrivateIp(ip) {
  const s = String(ip || '').trim().toLowerCase();
  if (!s) return true;
  if (s.includes(':')) {   // IPv6
    if (s === '::' || s === '::1') return true;
    if (/^f[cd]/.test(s) || /^fe[89ab]/.test(s) || /^ff/.test(s)) return true;   // unique local, link local, multicast
    // every form that embeds an IPv4 address is refused outright (mapped, NAT64, 6to4, Teredo), dotted or hex
    if (s.includes('.') || /^::ffff:/.test(s) || /^64:ff9b:/.test(s) || /^2002:/.test(s) || /^2001:0?::/.test(s)) return true;
    return false;
  }
  const p = s.split('.').map(Number);
  if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return true;
  const [a, b] = p;
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0)
    || (a === 198 && (b === 18 || b === 19)) || a >= 224;
}

// Resolve a host and refuse anything that is not a public address. Returns the first public IP.
async function publicAddress(host) {
  const list = await dns.lookup(host, { all: true });
  const ips = (list || []).map((x) => x.address);
  if (!ips.length) throw new Error('host does not resolve');
  for (const ip of ips) if (isPrivateIp(ip)) throw new Error('host resolves to a non-public address');
  return ips[0];
}

const https = require('https');
// Fetch a URL from ONE pinned, already-checked IP: the address cannot change between the check and the
// connection (no DNS rebinding), redirects are refused, and the body is capped.
function httpsGetPinned(u, ip, { timeoutMs = 2000, maxBytes = MAX_JWKS } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: u.hostname, port: 443, path: u.pathname + u.search, method: 'GET', servername: u.hostname, agent: false,
      headers: { accept: 'application/json', 'user-agent': 'apex-receipt-verifier/1' },
      lookup: (hostname, opts2, cb) => { const fam = ip.includes(':') ? 6 : 4; return opts2 && opts2.all ? cb(null, [{ address: ip, family: fam }]) : cb(null, ip, fam); },
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400) { res.resume(); return reject(new Error('jku must not redirect')); }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('jku answered ' + res.statusCode)); }
      let n = 0; const chunks = [];
      res.on('data', (d) => { n += d.length; if (n > maxBytes) { req.destroy(); return reject(new Error('jku too large')); } chunks.push(d); });
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      res.on('error', reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('jku timeout')));
    req.on('error', reject);
    req.end();
  });
}
const _cache = new Map();   // host -> { at, jwks } | { at, err }
async function fetchJwks(jku, opts = {}) {
  const u = new URL(String(jku));
  if (u.protocol !== 'https:') throw new Error('jku must be https');
  if (u.port && u.port !== '443') throw new Error('jku port must be 443');
  if (u.username || u.password) throw new Error('jku must not carry userinfo');
  const fetchImpl = opts.fetch || fetch;
  const hit = _cache.get(u.host);
  if (hit && Date.now() - hit.at < (hit.err ? JWKS_FAIL_MS : JWKS_TTL_MS)) {
    if (hit.err) throw new Error(hit.err);
    return hit.jwks;
  }
  try {
    const text = opts.fetch
      ? await (async () => { await publicAddress(u.hostname); const r = await opts.fetch(u.toString(), { redirect: 'manual', signal: AbortSignal.timeout(2000) }); if (r.status) throw new Error('jku answered ' + r.status); return (await r.text()).slice(0, MAX_JWKS); })()
      : await (async () => { const ip = await publicAddress(u.hostname); return httpsGetPinned(u, ip); })();
    const jwks = JSON.parse(text);
    if (!jwks || !Array.isArray(jwks.keys)) throw new Error('jku is not a JWKS');
    _cache.set(u.host, { at: Date.now(), jwks });
    return jwks;
  } catch (e) {
    _cache.set(u.host, { at: Date.now(), err: String(e.message).slice(0, 120) });
    throw e;
  }
}

function loadPins() { try { const j = JSON.parse(fs.readFileSync(PINS_PATH, 'utf8')); return j && typeof j === 'object' ? j : {}; } catch (_) { return {}; } }
function savePin(id, x) {
  try {
    const p = loadPins(); p[id] = { x, firstSeen: p[id] ? p[id].firstSeen : new Date().toISOString() };
    const dir = require('path').dirname(PINS_PATH); fs.mkdirSync(dir, { recursive: true });
    const tmp = PINS_PATH + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(p, null, 1) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, PINS_PATH);   // atomic: a concurrent verify can never read or leave half a file
  } catch (e) { console.error('receipt pin not saved: ' + String(e.message).slice(0, 100)); }
}

function parseJws(token) {
  const t = String(token || '');
  if (t.length > MAX_TOKEN) throw new Error('receipt too large');
  const parts = t.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new Error('not a compact JWS');
  let header, payload;
  try { header = JSON.parse(b64uDecode(parts[0]).toString('utf8')); } catch (_) { throw new Error('header is not JSON'); }
  try { payload = JSON.parse(b64uDecode(parts[1]).toString('utf8')); } catch (_) { throw new Error('payload is not JSON'); }
  return { header, payload, signingInput: Buffer.from(parts[0] + '.' + parts[1], 'utf8'), signature: b64uDecode(parts[2]) };
}

function checkHeader(h) {
  if (!h || typeof h !== 'object') return 'no header';
  if (h.alg !== 'EdDSA') return 'alg must be EdDSA (got ' + h.alg + ')';
  if (h.jwk || h.x5u || h.x5c) return 'inline keys (jwk/x5u/x5c) are refused';
  if (typeof h.kid !== 'string' || !h.kid || h.kid.length > 128) return 'kid missing';
  if (typeof h.jku !== 'string') return 'jku missing';
  return null;
}

async function verifySignature(jws, opts) {
  const bad = checkHeader(jws.header);
  if (bad) return { verdict: 'invalid', reason: bad, kid: jws.header && jws.header.kid, jku: jws.header && jws.header.jku };
  const { kid, jku } = jws.header;
  let jwks;
  try { jwks = await (opts.fetchJwks || fetchJwks)(jku, opts); } catch (e) { return { verdict: 'key-unreadable', reason: String(e.message).slice(0, 120), kid, jku }; }
  const key = (jwks.keys || []).find((k) => k && k.kid === kid);
  if (!key) return { verdict: 'key-withdrawn', reason: 'the issuer does not publish this kid now', kid, jku };
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || !key.x) return { verdict: 'invalid', reason: 'key is not Ed25519 OKP', kid, jku };
  const pins = opts.pins || loadPins();
  const pinId = jku + '|' + kid;
  const pinned = pins[pinId];
  if (pinned && pinned.x !== key.x) return { verdict: 'key-changed', reason: 'the key for this kid changed since first sight', kid, jku };
  if (!pinned && !opts.noPin) savePin(pinId, key.x);
  const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' });
  let good = false;
  try { good = crypto.verify(null, jws.signingInput, pub, jws.signature); } catch (_) { good = false; }
  return { verdict: good ? 'valid' : 'invalid', reason: good ? null : 'the signature does not verify', kid, jku };
}

// Default chain reader: EVM chains we can read with viem. Anything else is honestly unchecked.
async function readTransfer(network, txHash, { from, to, asset, amount }) {
  if (!USDC[network]) return { checked: false, reason: 'chain read not supported for ' + network + ' yet' };
  const v = require('viem');
  const chain = network === 'eip155:8453' ? require('viem/chains').base
    : v.defineChain({ id: 5042, name: 'Arc', nativeCurrency: { name: 'USDC', symbol: 'USDC', decimals: 18 }, rpcUrls: { default: { http: ['https://rpc.mainnet.arc.io'] } } });
  const rpc = network === 'eip155:8453' ? 'https://mainnet.base.org' : 'https://rpc.mainnet.arc.io';
  try {
    const pub = v.createPublicClient({ chain, transport: v.http(rpc, { timeout: 12000 }) });
    const rc = await pub.getTransactionReceipt({ hash: txHash });
    if (!rc) return { checked: true, found: false, reason: 'no such transaction' };
    if (rc.status !== 'success') return { checked: true, found: true, ok: false, reason: 'the transaction failed' };
    const want = BigInt(amount);
    const hit = (rc.logs || []).find((l) => l.address.toLowerCase() === String(asset || USDC[network]).toLowerCase() && l.topics[0] === TRANSFER
      && ('0x' + l.topics[1].slice(26)).toLowerCase() === String(from || '').toLowerCase()
      && ('0x' + l.topics[2].slice(26)).toLowerCase() === String(to || '').toLowerCase()
      && BigInt(l.data) >= want);
    if (!hit) return { checked: true, found: true, ok: false, reason: 'no transfer of the stated amount from payer to payTo in that tx' };
    return { checked: true, found: true, ok: true, amount: BigInt(hit.data).toString() };
  } catch (e) {
    if (e && (e.name === 'TransactionReceiptNotFoundError' || /could not be found/i.test(String(e.message)))) return { checked: true, found: false, reason: 'no such transaction' };
    return { checked: false, reason: 'could not read the chain: ' + String(e.shortMessage || e.message).slice(0, 100) };
  }
}

// An UNSIGNED receipt, the shape real sellers emit today (Otto AI: {txHash, network, endpoint, timestamp}).
// The payment can be confirmed from the chain; the attribution to the seller cannot, and we say so.
async function listUsdcTransfers(network, txHash) {
  if (!USDC[network]) return { checked: false, reason: 'chain read not supported for ' + network + ' yet' };
  const v = require('viem');
  const chain = network === 'eip155:8453' ? require('viem/chains').base
    : v.defineChain({ id: 5042, name: 'Arc', nativeCurrency: { name: 'USDC', symbol: 'USDC', decimals: 18 }, rpcUrls: { default: { http: ['https://rpc.mainnet.arc.io'] } } });
  const rpc = network === 'eip155:8453' ? 'https://mainnet.base.org' : 'https://rpc.mainnet.arc.io';
  try {
    const pub = v.createPublicClient({ chain, transport: v.http(rpc, { timeout: 12000 }) });
    const rc = await pub.getTransactionReceipt({ hash: txHash });
    if (!rc) return { checked: true, found: false, reason: 'no such transaction' };
    if (rc.status !== 'success') return { checked: true, found: true, ok: false, reason: 'the transaction failed' };
    const transfers = (rc.logs || []).filter((l) => l.address.toLowerCase() === USDC[network] && l.topics[0] === TRANSFER)
      .map((l) => ({ from: '0x' + l.topics[1].slice(26), to: '0x' + l.topics[2].slice(26), amount: BigInt(l.data).toString() }));
    return { checked: true, found: true, transfers };
  } catch (e) {
    if (e && (e.name === 'TransactionReceiptNotFoundError' || /could not be found/i.test(String(e.message)))) return { checked: true, found: false, reason: 'no such transaction' };
    return { checked: false, reason: 'could not read the chain: ' + String(e.shortMessage || e.message).slice(0, 100) };
  }
}

async function verifyUnsigned(input = {}, opts = {}) {
  const out = { verifier: 'apex-receipt-verifier/1', at: new Date().toISOString(), receipt: { format: 'unsigned' }, signature: { verdict: 'absent', why: 'an unsigned receipt carries no seller key' },
    payment: null, attribution: { verdict: 'not-proven', why: 'anyone can claim any transaction; nothing binds this receipt to the seller' }, delivery: { verdict: 'unknown', why: 'an unsigned receipt says nothing about delivery' }, unverifiable: [] };
  const network = String(input.network || input.chain || '');
  const tx = String(input.tx || input.txHash || '');
  if (!/^0x[0-9a-fA-F]{64}$/.test(tx)) throw new Error('an unsigned receipt needs a txHash (0x + 64 hex)');
  if (input.endpoint) out.receipt.endpoint = String(input.endpoint).slice(0, 200);
  if (input.timestamp) out.receipt.timestamp = input.timestamp;
  const r = await (opts.listTransfers || listUsdcTransfers)(network, tx);
  const wantTo = input.payTo ? String(input.payTo).toLowerCase() : null;
  const wantAmt = input.amount ? BigInt(String(input.amount)) : null;
  if (r.checked === false) { out.payment = { verdict: 'unchecked', network, tx, reason: r.reason }; out.unverifiable.push('payment: ' + r.reason); }
  else if (r.found === false) out.payment = { verdict: 'not-found', network, tx, reason: r.reason };
  else {
    const all = r.transfers || [];
    const hit = all.filter((t) => (!wantTo || t.to.toLowerCase() === wantTo) && (!wantAmt || BigInt(t.amount) >= wantAmt));
    out.payment = { verdict: hit.length ? 'confirmed' : 'mismatch', network, tx, transfers: all.slice(0, 10), matched: hit.length, reason: hit.length ? null : 'no USDC transfer in that tx matches the stated payTo/amount' };
  }
  return out;
}

async function verify({ receipt, claim } = {}, opts = {}) {
  const out = { verifier: 'apex-receipt-verifier/1', at: new Date().toISOString(), receipt: null, signature: null, payment: null, refund: null, delivery: null, claim: null, unverifiable: [] };
  if (!receipt) throw new Error('pass a receipt (compact JWS)');
  const jws = parseJws(receipt);
  out.signature = await verifySignature(jws, opts);
  const p = jws.payload;
  out.receipt = { format: p.v || null, issuer: p.issuer || null, issuedAt: p.issuedAt || null, seller: p.seller || null, call: p.call || null };
  if (p.v !== 'apex-receipt/1') out.receipt.formatError = 'unknown receipt format ' + (p.v || '(missing)');
  // The issuer field is not evidence by itself: say whether its host matches the key's host.
  try {
    const ih = new URL(String(p.issuer)).host, kh = new URL(String(jws.header.jku)).host;
    out.receipt.issuerBinding = ih === kh ? 'match' : 'mismatch (issuer ' + ih + ', key ' + kh + ')';
  } catch (_) { out.receipt.issuerBinding = 'unchecked'; }
  const pay = p.payment || {};
  const amtOk = typeof pay.amount === 'string' && /^[0-9]{1,30}$/.test(pay.amount);
  if (!pay.tx || !pay.network || !pay.payTo || !pay.payer) out.payment = { verdict: 'malformed', reason: 'payment needs network, tx, payer, payTo, amount' };
  else if (!amtOk) out.payment = { verdict: 'malformed', reason: 'amount must be an integer base-unit string' };
  else {
    const r = await (opts.readTransfer || readTransfer)(pay.network, pay.tx, { from: pay.payer, to: pay.payTo, asset: pay.asset, amount: pay.amount });
    const verdict = r.checked === false ? 'unchecked' : r.found === false ? 'not-found' : r.ok ? 'confirmed' : 'mismatch';
    out.payment = { verdict, network: pay.network, tx: pay.tx, reason: r.reason || null };
    if (verdict === 'unchecked') out.unverifiable.push('payment: ' + r.reason);
  }
  if (p.refund && p.refund.tx) {
    const r = await (opts.readTransfer || readTransfer)(pay.network, p.refund.tx, { from: pay.payTo, to: pay.payer, asset: pay.asset, amount: String(p.refund.amount || pay.amount) });
    const verdict = r.checked === false ? 'unchecked' : r.found === false ? 'not-found' : r.ok ? 'on-chain' : 'mismatch';
    out.refund = { verdict, tx: p.refund.tx, reason: r.reason || null };
    if (verdict === 'unchecked') out.unverifiable.push('refund: ' + r.reason);
  } else out.refund = { verdict: 'none', reason: 'the receipt states no refund' };
  out.delivery = p.delivery
    ? { verdict: 'seller-attested', status: p.delivery.status == null ? null : p.delivery.status, bodySha256: p.delivery.bodySha256 || null, at: p.delivery.at || null, note: 'attested by the seller; the verifier cannot prove the body was useful or the attestation honest' }
    : { verdict: 'not-attested', note: 'no delivery block: nothing here says the call was delivered' };
  if (claim) {
    try {
      const c = parseJws(claim);
      const cs = await verifySignature(c, opts);
      out.claim = { signature: cs.verdict, statement: c.payload && c.payload.statement || null, about: c.payload && c.payload.about || null, at: c.payload && c.payload.at || null, note: 'a claim is the buyer\'s statement, not a fact' };
      if (cs.verdict === 'valid') out.delivery = Object.assign({}, out.delivery, { verdict: 'buyer-claims-non-delivery', claim: c.payload && c.payload.statement || null });
    } catch (e) { out.claim = { signature: 'invalid', reason: String(e.message).slice(0, 120) }; }
  }
  out.unverifiable.push('delivery: only the seller can attest it, only the buyer can dispute it; usefulness and honesty are not verifiable here');
  return out;
}

// Issue a receipt with our persistent Ed25519 key (the same key as our agent card / JWKS).
async function issueReceipt(payload, opts = {}) {
  const S = require('./agent-card-sign.js');
  const { privateKey, publicJwk } = S.ensureKeyAndJwks({ createIfMissing: false });
  const body = Object.assign({ v: 'apex-receipt/1', issuer: 'https://apexfaucet.xyz', issuedAt: new Date().toISOString() }, payload);
  const protectedHeader = b64uEncode(JSON.stringify({ alg: 'EdDSA', typ: 'JOSE', kid: S.DEFAULT_KID, jku: 'https://apexfaucet.xyz/.well-known/jwks.json' }));
  const payloadB64 = b64uEncode(Buffer.from(rfc8785Stringify(body), 'utf8'));
  const signingInput = Buffer.from(protectedHeader + '.' + payloadB64, 'utf8');
  const sig = crypto.sign(null, signingInput, privateKey);
  return { token: protectedHeader + '.' + payloadB64 + '.' + b64uEncode(sig), body, kid: publicJwk.kid };
}

module.exports = { verify, verifyUnsigned, issueReceipt, parseJws, checkHeader, fetchJwks, isPrivateIp, USDC, MAX_TOKEN };
