// Fondula v2 JS SDK (first cut, 9 Dec 2026): the exact wire codec from v2/src/tx.rs + codec.rs.
// Signed bytes: "FNDTX2" | u8 chainIdLen + chainId | u8 kind | from:32 | u64 nonce | u64 expiry |
//               u32 payloadLen + payload | u8 feeAsset | u64 feeAmount      (all integers LE)
// Envelope:     "FNDSTX2" | u32 len + tx | u32 len + publicKey | u32 len + signature
// The address is sha256("fondula-mldsa-account-v1" || 65 || pk), shown as fnd1 + hex.
const crypto = require('crypto');

const TX_TAG = Buffer.from('FNDTX2');
const ENV_TAG = Buffer.from('FNDSTX2');
const KIND = { transfer: 1, register: 2, orderPlace: 3, orderCancel: 4, claim: 5 };
const ASSET = { apex: 1, usdc: 2, fee: 3 };
const SIDE = { buy: 1, sell: 2 };

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };

function addressOf(pk) {
  const h = crypto.createHash('sha256').update(Buffer.concat([Buffer.from('fondula-mldsa-account-v1'), Buffer.from([65]), pk])).digest();
  return { hex: h.toString('hex'), text: 'fnd1' + h.toString('hex') };
}

function encodeTx({ chainId, kind, from, nonce, expiry, payload, feeAsset = ASSET.fee, feeAmount = 0 }) {
  const cid = Buffer.from(chainId, 'utf8');
  return Buffer.concat([TX_TAG, Buffer.from([cid.length]), cid, Buffer.from([kind]), from, u64(nonce), u64(expiry), u32(payload.length), payload, Buffer.from([feeAsset]), u64(feeAmount)]);
}

function orderPlacePayload({ side, price, qty, expiry }) {
  return Buffer.concat([Buffer.from([SIDE[side]]), u64(price), u64(qty), u64(expiry)]);
}

function orderCancelPayload(orderIdHex) {
  const b = Buffer.from(String(orderIdHex).replace(/^0x/, ''), 'hex');
  if (b.length !== 32) throw new Error('order id must be 32 bytes');
  return b;
}

// The fee is inside the signed bytes, so it is solved by iteration: fee = base + perByte * envelopeLen.
function solveFee({ baseFee = 1, perByte = 1, build }) {
  let fee = 0;
  for (let i = 0; i < 6; i++) {
    const env = build(fee);
    const need = BigInt(baseFee) + BigInt(perByte) * BigInt(env.length);
    if (BigInt(fee) === need) return { fee: Number(need), envelope: env };
    fee = Number(need);
  }
  throw new Error('fee did not converge');
}

function signTx({ tx, key, chainId }) {
  const bytes = encodeTx(Object.assign({}, tx, { chainId }));
  const sig = key.sign(bytes);
  return Buffer.concat([ENV_TAG, u32(bytes.length), bytes, u32(key.pk.length), key.pk, u32(sig.length), sig]);
}

async function mldsa65() {
  const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');
  return ml_dsa65;
}

async function newKey() {
  const dsa = await mldsa65();
  const kp = dsa.keygen();
  const pk = Buffer.from(kp.publicKey);
  // noble takes the message first, then the secret key
  return { pk, sk: kp.secretKey, addr: addressOf(pk), sign: (m) => Buffer.from(dsa.sign(m, kp.secretKey)) };
}

module.exports = { addressOf, encodeTx, orderPlacePayload, orderCancelPayload, signTx, solveFee, newKey, KIND, ASSET, SIDE };

// ── light client: verify an account proof against the root the node reported ──
// Mirrors v2/src/merkle.rs: leaf = sha256(0x01 || address || accountHash); node = sha256(0x02 || left || right);
// an empty leaf at depth 256 is sha256("fondula-smt-default-v1") folded upward with the same node rule.
function sha256(b) { return crypto.createHash('sha256').update(b).digest(); }
function verifyAccountProof({ addressHex, accountHashHex, siblingsHex, rootHex, bitOrder = 'msb-first' }) {
  const key = Buffer.from(addressHex, 'hex');
  let h = sha256(Buffer.concat([Buffer.from([1]), key, Buffer.from(accountHashHex, 'hex')]));
  const sibs = siblingsHex.map((x) => Buffer.from(x, 'hex'));
  for (let d = 255; d >= 0; d--) {
    const sib = sibs[255 - d];
    if (!sib) return false;
    const byte = key[Math.floor(d / 8)];
    const bit = bitOrder === 'lsb-first' ? (byte >> (d % 8)) & 1 : (byte >> (7 - (d % 8))) & 1;
    h = bit ? sha256(Buffer.concat([Buffer.from([2]), sib, h])) : sha256(Buffer.concat([Buffer.from([2]), h, sib]));
  }
  return h.toString('hex') === String(rootHex).toLowerCase();
}
module.exports.verifyAccountProof = verifyAccountProof;
