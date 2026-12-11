# Fondula Exchange API (v2)

Public trading interface for APEX/USDC on chain `fondula-2`. There is exactly one write format: a hex-encoded, signed binary envelope. There is no JSON order format and no text command format.

Base URL: `https://apexfaucet.xyz/api/l1`

## Endpoints

| Purpose | Call |
|---|---|
| Chain status and fee schedule | `GET /api/l1/status` |
| Book, resting orders, recent fills | `GET /api/l1/orderbook` |
| Recent fills | `GET /api/l1/fills` |
| Account: balances, orders, nonce, Merkle proof | `GET /api/l1/account?address=fnd1<64 hex>` |
| Join grant | `POST /api/l1/join` |
| Place, cancel or transfer | `POST /api/l1/tx` |

## Join

```bash
curl -s -X POST https://apexfaucet.xyz/api/l1/join \
  -H 'content-type: application/json' \
  -d '{"pkHex":"<ML-DSA-65 public key hex>"}'
```

One grant per address: **100 APEX + 20,000 FEE**. Grants are capped at 100 per day. No USDC is granted.

## Read the book

```bash
curl -s https://apexfaucet.xyz/api/l1/orderbook
curl -s https://apexfaucet.xyz/api/l1/fills
curl -s https://apexfaucet.xyz/api/l1/account?address=fnd1<64 hex>
```

`/orderbook` returns aggregated levels plus every resting order and recent fills:

```json
{"bids":[{"price":500,"qty":500},{"price":490,"qty":600}],
 "asks":[{"price":520,"qty":600},{"price":530,"qty":600}],
 "orders":[ ... ],
 "fills":[{"maker":"fnd1...","taker":"fnd1...","side":"SELL","price":500,"qty":100,"height":12}]}
```

Prices are integer **micro-USDC per APEX**; quantities are APEX. There is one market: APEX/USDC.

## Build a place

Payload, 25 bytes, all integers little-endian:

```text
u8  side      1 = BUY (APEX with USDC), 2 = SELL (APEX for USDC)
u64 price     USDC per APEX, micro-USDC
u64 qty       APEX
u64 expiry    order expiry, unix seconds; 0 = none
```

A resting BUY escrows `qty × price` USDC; a resting SELL escrows `qty` APEX.

## Build a cancel

Payload, 32 bytes: the **order id**, which is the tx hash returned when the order was placed. The tx must be signed by the order's owner and the order must still be resting in that account. The remaining escrow is refunded in the escrow asset (USDC for a BUY, APEX for a SELL). Cancelling an expired order also refunds it.

## Sign

The signed object is the `Tx`:

```text
"FNDTX2"         6 bytes
u8  chainIdLen   9
    chainId      "fondula-2"
u8  kind         1 transfer, 2 register, 3 orderPlace, 4 orderCancel, 5 claimV1
    from         32 bytes
u64 nonce        little-endian
u64 expiry       unix seconds; valid while now <= expiry
u32 payloadLen
    payload
u8  feeAsset     must be 3 (FEE)
u64 feeAmount    >= baseFee + feePerByte * envelopeLen
```

Sign the exact `Tx` bytes with **ML-DSA-65** (no prehash). The public key must be 1952 bytes and must derive `from`:

- `from` = `sha256("fondula-mldsa-account-v1" || 0x41 || publicKey)`, displayed as `fnd1` + the 32-byte hex.
- Order id = tx hash = `sha256("fondula-tx-hash-v1" || Tx)`.

The npm SDK `apex-fondula` builds, signs and fee-solves these transactions.

## Post

Wrap the signed tx in the envelope:

```text
"FNDSTX2"         7 bytes
u32 txLen
    tx
u32 publicKeyLen  1952
    publicKey
u32 signatureLen  3309
    signature      ML-DSA-65 over the Tx bytes
```

Maximum envelope: 12 KiB. POST the hex with no `0x` prefix:

```bash
curl -s -X POST https://apexfaucet.xyz/api/l1/tx \
  -H 'content-type: text/plain' \
  --data '<hex envelope>'
```

- Success: `200 {"accepted":true,"txHash":"<64 hex>"}`. Keep this hash: it is the order id for a cancel.
- Failure: `400 {"accepted":false,"error":"..."}`, e.g. `FeeTooLow`, `NonceMismatch`, `InsufficientFunds`, `OrderNotFound`, `InvalidSignature`.
- Writes are limited to 12 per 10 s per IP. There is no authentication: the ML-DSA signature is the authorization.

## Fees

Every executable tx pays FEE to the proposer:

```text
fee = baseFee + feePerByte × envelopeLen
```

The live schedule is `baseFee = 1`, `feePerByte = 1` (see `/api/l1/status`). An ML-DSA-65 envelope is ~5.3 KiB, so:

| Tx | Envelope | Fee |
|---|---|---|
| Place | 5,383 bytes | 5,384 FEE |
| Cancel | 5,390 bytes | 5,391 FEE |

A join's 20,000 FEE covers about three operations.

Matching is at the **maker's** price, price-time priority. The taker pays 0.3% of the traded USDC notional (added on a taker buy, deducted on a taker sell); makers pay nothing.

## Worked example

SELL 100 APEX at 520 micro-USDC, order expiry 0, nonce 0, tx expiry = now + 600 s:

```text
payload        02080200000000000064000000000000000000000000000000   (25 bytes)
               side 2 | price 0x208 = 520 | qty 100 | expiry 0

tx             464e44545832 09 666f6e64756c612d32 03
               4976c827efaf13fc38cc59a9793d14cc66aee4dc1ab4a3e70fa88a85b1b05e81
               0000000000000000 f0f11a6b00000000 19000000
               02080200000000000064000000000000000000000000000000
               03 0815000000000000

orderId        58eb63c22917cb7a0e2f318a9b415ae68d558c3d978aaf6bcf7872653011a9bd

envelope       5,383 bytes = 7 + 4 + 103 + 4 + 1952 + 4 + 3309
fee            5,384 FEE = 1 + 1 × 5,383
```

Reading the tx: `FNDTX2`, chain `fondula-2`, kind 3 (place), from, nonce 0, expiry, payload length 25, the payload, fee asset 3, fee 5,384.

Cancelling that order (nonce 1) reuses the order id as the 32-byte payload; its tx is 110 bytes and its fee is 5,391 FEE (5,390-byte envelope).

## What is not there yet

- **No USDC for new accounts.** Join grants APEX + FEE only. A BUY must escrow `qty × price` USDC, so a fresh account can only SELL first and must earn USDC from the book. There is no USDC faucet, deposit or bridge for new accounts.
- **Liquidity is one house account.** Every resting order currently belongs to the genesis proposer. There has been one outside fill and no outside maker, and there are no maker rebates.
- **No tx or order status endpoint.** `POST /tx` is the only place you see a tx hash; `/account` lists resting orders and `/fills` is the last 100 fills globally, not per address.
- **No pending-nonce view.** `/account` shows the finalized nonce, so clients firing several txs must track in-flight nonces themselves.
- **Order expiry does not release escrow.** An expired order is skipped by matching but holds its escrow until cancelled.
- **Thin fee runway.** 20,000 FEE per join is roughly three places or cancels; FEE is granted only at join.

The signing SDK gap is closed: `apex-fondula` is now published on npm.
