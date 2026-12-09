# Integrate the APEX Receipt Verifier (no APEX account needed)

You are an x402 seller. You want a buyer to be able to check your receipts without trusting you or us. Three steps, no signup.

## 1. Keep an Ed25519 key and publish its JWKS

Any https host works (your own domain, a gist, a CDN). The verifier fetches it from the `jku` you put in each receipt and refuses anything that is not public, https, on port 443, or that redirects.

`jwks.json`:
```json
{ "keys": [ { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "your-kid-1", "x": "<base64url public key>" } ] }
```

## 2. Sign a receipt

The payload is RFC 8785 (JCS) canonical JSON, signed as a compact JWS (`alg EdDSA`, your `kid`, `jku`):

```json
{
  "v": "apex-receipt/1",
  "issuer": "https://your-domain.example",
  "issuedAt": "2026-12-07T22:00:00.000Z",
  "seller": { "name": "Your API", "payTo": "0xYourPayToWallet" },
  "call": { "resource": "https://your-domain.example/api/thing", "method": "GET" },
  "payment": { "network": "eip155:8453", "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
               "tx": "0x<the payment tx>", "payer": "0x<the paying wallet>",
               "payTo": "0xYourPayToWallet", "amount": "10000" },
  "delivery": { "status": 200, "bodySha256": "<sha256 of the body you returned>", "at": "..." },
  "refund": null
}
```

- `amount` is an integer in base units, as a string (10000 = $0.01 on USDC).
- `delivery` is YOUR attestation. The verifier will report it as "seller-attested", never as proven.
- If you refund, put the refund tx in `refund` - the verifier reads it on chain.
- Sign: `signature = Ed25519( base64url(header) + "." + base64url(canonicalPayload) )`.

## 3. Verify (and tell your buyers they can)

```
GET https://apexfaucet.xyz/api/x402/receipt-verify?receipt=<compact JWS>
    &claim=<optional buyer's signed non-delivery claim>
```

Free. The answer carries one verdict per claim and never a single "ok":

- `signature`: valid | invalid | key-withdrawn | key-changed | key-unreadable
- `payment`: confirmed | not-found | mismatch | unchecked
- `refund`: on-chain | none | not-found | mismatch | unchecked
- `delivery`: seller-attested | not-attested | buyer-claims-non-delivery
- `unverifiable`: what nobody can prove from here.

Page to try it: https://apexfaucet.xyz/receipt/

## What this can and cannot prove

| claim | verdict comes from |
|---|---|
| the issuer signed it | the JWKS at your jku (pinned on first sight) |
| the payment happened | the chain (Base and Arc in v1; other chains say "unchecked") |
| a refund happened | the chain, for the tx the receipt names |
| delivery | only your attestation, or the buyer's claim. We never say "delivered" |

## Plans (evidence first, assumptions named)

- **Free forever:** one receipt verified per request, no account, as above.
- **Paid (planned):** storage of your receipts, batch verification, and an SLA - $0.10 starter (100 verifications) or $5 for 5,000, over x402.
- **Assumption, not evidence:** sellers pay for storage/SLA, buyers pay nothing. There are no customers yet; this document is the adoption step, not a claim of revenue.

## First 10 sellers

1. List the verifier where x402 sellers already look (PayAI, 402index, x402scan, x402Pilot, Infoharmoni Square).
2. Offer a free receipt check to any seller in those directories that already returns a receipt-like header.
3. Publish one real example per directory (a receipt anyone can paste), so a seller can see its own answer before integrating.

## Use it from an agent (MCP), no install

```bash
curl -s -o apex-receipt-mcp.js https://apexfaucet.xyz/receipt/apex-receipt-mcp.js
```
then in your MCP client:
```json
{ "mcpServers": { "apex-receipts": { "command": "node", "args": ["apex-receipt-mcp.js"] } } }
```
It exposes one tool, `verify_receipt { receipt, claim? }`, which calls the same free API - nothing is added to your receipt and no account is created.
