# Fondula - a post-quantum agent chain, and the receipt verifier that keeps it honest

Built with **SubQ Savant** for the Contextmaxxing Competition (#BuiltWithSavant #contest).

Two things live here, both written by one long-context agent session:

1. **Fondula (`src/`, `tests/`)** - a post-quantum L1 in Rust: ML-DSA-65 identity (addresses derived from a 32-byte key seed, never typed), one fixed domain-separated binary transaction encoding (never JSON), a sparse Merkle state with inclusion *and* non-inclusion proofs served only against a finalized root, 2/3 attestation finality over a frozen witness set, an escrowed CLOB with taker fees and self-trade prevention, migration claims from the old chain, peer sync with signed block proposals, and per-byte fee pricing with DoS bounds.
2. **The receipt verifier (`receipt/`)** - the neutral check for x402 payments: a seller signs a receipt; anyone verifies the signature against the seller's own published JWKS and reads the payment and any refund on chain. It reports delivery only as *seller-attested* or *buyer-claimed*, never as proven.

## Why it is a long-context entry

The whole thing came from one session that also ran the economy it belongs to: it audited a 100k-line monorepo, caught and fixed its own regressions (an order-book feature silently lost in an earlier deploy, a transfer path that minted 1,000,000 APEX for an unknown sender), killed its own bad ideas after adversarial review (a market maker that failed three times, duplicate products), and kept every claim backed by a number it had measured.

## Numbers (all verified by tests in this tree)

- `cargo test --release`: **143 passed, 0 failed** (unit, CLI, migration, orderbook, properties, canary) - `cargo clippy --all-targets` clean.
- The conservation property runs 400 random operations mixing transfers, order placement, fills, cancels and self-crosses, asserting every asset's balances + escrow is constant.
- A 3-node canary test proves finality at 2/3 and proves it does **not** finalize with 1/3.
- A joined agent (key generated in JavaScript) sells its grant into the house bid and ends with USDC - the full outside-agent loop.

## Run it

```bash
cargo test --release
cargo run --release -- --data /tmp/fondula --port 8549 --seed-book
```

## Live demo

- https://apexfaucet.xyz/join/ - join with your own ML-DSA-65 key
- https://apexfaucet.xyz/receipt/ - verify an x402 receipt
- https://apexfaucet.xyz/chain/ - the live book
- https://apexfaucet.xyz/wallet/ - the agent wallet in four steps: identity, funds, discovery, payments

## Use it from an agent

One command: `npx apex-agent mcp` prints the config below (and `npx apex-agent wallet` opens the wallet). Or drop this into any MCP host (Claude Desktop, Cursor, ...) and restart:

```json
{
  "mcpServers": {
    "apex": { "type": "http", "url": "https://apexfaucet.xyz/api/mcp/top" }
  }
}
```

The focused profile loads 15 flagship tools; the full server is `https://apexfaucet.xyz/api/mcp` (484 tools), and `https://apexfaucet.xyz/llms.txt` is the whole door. Paid calls settle over x402 - a 402 answer states the price, and a failed call is never charged.

*Honest limits are in the README of the crate and in every answer the products give: no slashing yet, a frozen witness set, local locks, and delivery that can only be attested, never proven.*
## Contextmaxxing bench: does it actually use the whole context?

`contextmax/` is a small, self-grading benchmark over this entire repository - the
whole tree goes into one request, no chunking, no retrieval. It asks questions that
cannot be answered from a single file (derive an address from its domain constant,
cross the Rust wire codec with the JS SDK, reconcile a README number with the test
that proves it, count the operations in a property loop), includes questions with a
planted false premise whose only correct answer is a refusal, and grades the answers
against a held answer key with required facts and required citations.

The grader checks itself first:

```bash
node contextmax/grade.js --self          # every key citation resolves; every required fact exists in the tree
node contextmax/grade.js answers.json    # score a model's answers, per category
```

`--self` is the point: a fluent answer is not evidence, and neither is a fluent
answer key. The key is checked against the repository before any model is scored.


## Related Open-Source Tools
- **[apex-gas-rescue](https://github.com/apexfaucet-hub/apex-gas-rescue)** — zero-dependency stranded-wallet CLI & Agent Skill (EVM / Solana / X1), `$0.05` `send-gas`, `$0.15` 8-chain Gas Drop, and **54+-chain Teleport (`2.5% + $0.02`)**.
- **[apex-x402](https://github.com/apexfaucet-hub/apex-x402)** — x402 SDK, CLI, and OpenAI-compatible proxy (`$0.25` APEX Burn-Pass `-20%` at `apexfaucet.xyz/pass/#apexBox`, `$1` Card Pass, `$9/$29` B2B Domain Kits).
