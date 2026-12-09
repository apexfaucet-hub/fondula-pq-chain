'use strict';
// Tests for lib/receipt-verifier.js. Run: node tests/receipt-verifier.test.js
// Every rule has a planted fault: a tampered payload, a wrong alg, a non-https jku, a private address,
// a withdrawn key, a changed key, a payment that is not on chain, a payment to the wrong wallet, an
// unreadable chain that must NOT read as confirmed, and a receipt with no delivery block.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const crypto = require('crypto');
const R = require('./receipt-verifier.js');
const S = require('./agent-card-sign.js');

// The public copy makes its own throwaway key: the production signing key never leaves the operator host.
const _crypto = require('crypto'), _os = require('os'), _path = require('path');
const _tmpKey = _path.join(_os.tmpdir(), 'receipt-test-' + process.pid + '.pem');
if (!fs.existsSync(_tmpKey)) {
  const { privateKey } = _crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(_tmpKey, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
}
process.env.AGENT_CARD_KEY_PATH = _tmpKey;
const _pub = _crypto.createPublicKey(_crypto.createPrivateKey(fs.readFileSync(_tmpKey))).export({ format: 'jwk' });
const jwks = { keys: [{ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: 'apex-flux-ed25519-1', x: _pub.x }] };
const fetchJwks = async () => jwks;
const noPin = { noPin: true, pins: {} };
const payOk = async () => ({ checked: true, found: true, ok: true });
const base = {
  seller: { name: 'APEX', payTo: '0xd334AB5151C624cAdA654854E2879903Dc4217eD' },
  call: { resource: 'https://apexfaucet.xyz/api/x402/crypto-price', method: 'GET' },
  payment: { network: 'eip155:8453', asset: R.USDC['eip155:8453'], tx: '0x' + 'ab'.repeat(32), payer: '0x' + '11'.repeat(20), payTo: '0xd334AB5151C624cAdA654854E2879903Dc4217eD', amount: '1000' },
  delivery: { status: 200, bodySha256: 'f'.repeat(64), at: new Date().toISOString() },
};

test('a signed receipt verifies and its payment is read', async () => {
  const { token } = await R.issueReceipt(base);
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: payOk, ...noPin });
  assert.equal(out.signature.verdict, 'valid');
  assert.equal(out.payment.verdict, 'confirmed');
  assert.equal(out.delivery.verdict, 'seller-attested');
  assert.equal(out.refund.verdict, 'none');
});

test('a tampered payload fails the signature (planted fault)', async () => {
  const { token } = await R.issueReceipt(base);
  const [h, , s] = token.split('.');
  const evil = Buffer.from(JSON.stringify(Object.assign({}, base, { v: 'apex-receipt/1', seller: { name: 'X', payTo: '0x' + '22'.repeat(20) } }))).toString('base64url');
  const out = await R.verify({ receipt: h + '.' + evil + '.' + s }, { fetchJwks, readTransfer: payOk, ...noPin });
  assert.equal(out.signature.verdict, 'invalid');
});

test('alg none is refused', () => {
  const h = Buffer.from(JSON.stringify({ alg: 'none', kid: 'k', jku: 'https://x.example/.well-known/jwks.json' })).toString('base64url');
  const p = Buffer.from('{}').toString('base64url');
  const jws = R.parseJws(h + '.' + p + '.AA');
  assert.match(R.checkHeader(jws.header), /EdDSA/);
});

test('an http jku is refused before any fetch', async () => {
  await assert.rejects(R.fetchJwks('http://example.com/.well-known/jwks.json'), /https/);
});

test('a jku on a private address is refused (planted fault)', async () => {
  await assert.rejects(R.fetchJwks('https://127.0.0.1/.well-known/jwks.json'), /non-public|resolve/);
  assert.equal(R.isPrivateIp('10.0.0.1'), true);
  assert.equal(R.isPrivateIp('169.254.169.254'), true);
  assert.equal(R.isPrivateIp('8.8.8.8'), false);
});

test('a withdrawn kid is reported, never silently trusted', async () => {
  const { token } = await R.issueReceipt(base);
  const out = await R.verify({ receipt: token }, { fetchJwks: async () => ({ keys: [] }), readTransfer: payOk, ...noPin });
  assert.equal(out.signature.verdict, 'key-withdrawn');
});

test('a changed key for a pinned kid is reported', async () => {
  const { token } = await R.issueReceipt(base);
  const pins = {}; pins[jwks.keys[0] && 'https://apexfaucet.xyz/.well-known/jwks.json|' + S.DEFAULT_KID] = { x: 'AAAA', firstSeen: 'x' };
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: payOk, pins });
  assert.equal(out.signature.verdict, 'key-changed');
});

test('a payment that is not on chain is not-found', async () => {
  const { token } = await R.issueReceipt(base);
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: async () => ({ checked: true, found: false, reason: 'no such transaction' }), ...noPin });
  assert.equal(out.payment.verdict, 'not-found');
});

test('a payment to the wrong wallet is a mismatch', async () => {
  const { token } = await R.issueReceipt(base);
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: async () => ({ checked: true, found: true, ok: false, reason: 'no transfer' }), ...noPin });
  assert.equal(out.payment.verdict, 'mismatch');
});

test('an unreadable chain is unchecked, never confirmed (planted fault)', async () => {
  const { token } = await R.issueReceipt(base);
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: async () => ({ checked: false, reason: 'rpc down' }), ...noPin });
  assert.equal(out.payment.verdict, 'unchecked');
  assert.ok(out.unverifiable.some((u) => /payment/.test(u)));
});

test('no delivery block means not-attested, never delivered', async () => {
  const { token } = await R.issueReceipt(Object.assign({}, base, { delivery: null }));
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: payOk, ...noPin });
  assert.equal(out.delivery.verdict, 'not-attested');
});

test('a malformed amount is refused', async () => {
  const { token } = await R.issueReceipt(Object.assign({}, base, { payment: Object.assign({}, base.payment, { amount: '1.5' }) }));
  const out = await R.verify({ receipt: token }, { fetchJwks, readTransfer: payOk, ...noPin });
  assert.equal(out.payment.verdict, 'malformed');
});

test('an oversized token is refused', async () => {
  await assert.rejects(R.verify({ receipt: 'a'.repeat(R.MAX_TOKEN + 10) + '..' }, {}), /too large/);
});

test('IPv4-embedded IPv6 forms are refused (planted SSRF faults)', () => {
  for (const ip of ['::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '2002:7f00:1::', '::1', 'fe80::1', 'fc00::1', 'ff02::1']) assert.equal(R.isPrivateIp(ip), true, ip);
  assert.equal(R.isPrivateIp('2606:4700::1'), false);
});

async function foreignReceipt({ issuer, kid = 'other-1', jku = 'https://other.example/.well-known/jwks.json' }) {
  const crypto = require('crypto');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid, x: jwk.x }] };
  const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JOSE', kid, jku })).toString('base64url');
  const p = Buffer.from(S.rfc8785Stringify(Object.assign({ v: 'apex-receipt/1', issuedAt: new Date().toISOString(), issuer }, base))).toString('base64url');
  const sig = crypto.sign(null, Buffer.from(h + '.' + p), privateKey).toString('base64url');
  return { token: h + '.' + p + '.' + sig, jwks };
}

test('an unrelated seller key hosted elsewhere verifies (no APEX identity needed)', async () => {
  const { token, jwks: sellerJwks } = await foreignReceipt({ issuer: 'https://other.example' });
  const out = await R.verify({ receipt: token }, { fetchJwks: async () => sellerJwks, readTransfer: payOk, ...noPin });
  assert.equal(out.signature.verdict, 'valid');
  assert.equal(out.signature.kid, 'other-1');
  assert.match(String(out.receipt.issuerBinding), /match/);
});

test('an issuer whose host is not the key host is reported as a mismatch', async () => {
  const { token, jwks: sellerJwks } = await foreignReceipt({ issuer: 'https://apexfaucet.xyz' });
  const out = await R.verify({ receipt: token }, { fetchJwks: async () => sellerJwks, readTransfer: payOk, ...noPin });
  assert.match(String(out.receipt.issuerBinding), /mismatch/);
});
