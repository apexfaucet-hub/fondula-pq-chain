//! Transactions: one canonical, domain-separated, length-prefixed binary
//! encoding, integers only. Nothing here is ever signed as JSON.
//!
//! Signed bytes (`Tx::encode`):
//!
//! ```text
//! "FNDTX2" | chain_id:len8+bytes | kind:u8 | from:32 | nonce:u64 |
//! expiry:u64 | payload:len32+bytes | fee_asset:u8 | fee_amount:u64
//! ```
//!
//! The chain id is a genesis parameter and sits inside the signed bytes, so a
//! transaction for one chain cannot be replayed on another. It is validated
//! (never truncated) before use.
//!
//! The envelope (`SignedTx`) adds the ML-DSA-65 public key and signature.
//! It is the public key that binds the signature to the `from` address:
//! `from` must equal `sha256(domain || 65 || public_key)`.

use crate::asset::Asset;
use crate::codec::{Decoder, Encoder};
use crate::identity::{self, Address, Identity};
use crate::order::{OrderId, Side};
use crate::{sha256, Error, Hash, Result};

/// Transaction encoding tag (version 2).
pub const TX_TAG: &[u8] = b"FNDTX2";
/// Signed-envelope encoding tag.
pub const ENVELOPE_TAG: &[u8] = b"FNDSTX2";
/// Domain for the transaction hash.
pub const TX_HASH_DOMAIN: &[u8] = b"fondula-tx-hash-v1";

/// Upper bound on a chain id, in bytes. The tx encoding stores it in a u8.
pub const MAX_CHAIN_ID_LEN: usize = 64;
/// Upper bound on a payload.
pub const MAX_PAYLOAD: usize = 1024;
/// Upper bound on an encoded envelope. A real ML-DSA-65 envelope (1,952-byte
/// key, 3,309-byte signature) with a maximum payload and chain id is about
/// 10.4 KiB, so 12 KiB leaves room without letting a peer send megabytes.
pub const MAX_ENVELOPE: usize = 12 * 1024;

/// What a transaction must pay: a flat base fee plus a price per byte of the
/// encoded envelope. Both are genesis parameters, so the genesis hash commits
/// to them. Pricing the envelope (not just the payload) is what makes an
/// ML-DSA signature's kilobytes cost something.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeSchedule {
    pub base: u64,
    pub per_byte: u64,
}

impl FeeSchedule {
    pub const fn new(base: u64, per_byte: u64) -> FeeSchedule {
        FeeSchedule { base, per_byte }
    }

    /// The minimum fee for an envelope of `encoded_len` bytes. Saturating:
    /// an absurd genesis schedule refuses everything rather than wrapping.
    pub fn minimum_for_len(&self, encoded_len: usize) -> u64 {
        self.base
            .saturating_add(self.per_byte.saturating_mul(encoded_len as u64))
    }

    /// The minimum fee for a signed transaction on `chain_id`. The envelope is
    /// what a block stores and a peer receives, so that is what is priced.
    ///
    /// Panics on a payload over [`MAX_PAYLOAD`] (a construction bug);
    /// [`SignedTx::verify_signature`] refuses those before execution.
    pub fn minimum(&self, signed: &SignedTx, chain_id: &str) -> u64 {
        self.minimum_for_len(signed.encode(chain_id).len())
    }
}

/// A chain id is a genesis field, so it is validated at every boundary.
/// Allowed: 1..=64 bytes of ASCII alphanumerics, `-`, `_`, `.`.
pub fn validate_chain_id(chain_id: &str) -> Result<()> {
    if chain_id.is_empty() {
        return Err(Error::BadChainId("chain id must not be empty"));
    }
    if chain_id.len() > MAX_CHAIN_ID_LEN {
        return Err(Error::BadChainId("chain id is longer than 64 bytes"));
    }
    if !chain_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::BadChainId(
            "chain id allows only alphanumerics, '-', '_' and '.'",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    /// Move an asset from `from` to the payload's recipient.
    Transfer,
    /// No-op registration (M1); reserves the kind for the agent registry.
    Register,
    /// Place a CLOB order: match what crosses, escrow and rest the remainder.
    OrderPlace,
    /// Cancel one of the sender's resting orders, refunding its escrow.
    OrderCancel,
    /// Claim a v1 (Fondula L1) account into the sender's v2 account: one
    /// legacy Ed25519 signature, checked against the genesis snapshot.
    ClaimV1,
}

impl TxKind {
    pub fn code(self) -> u8 {
        match self {
            TxKind::Transfer => 1,
            TxKind::Register => 2,
            TxKind::OrderPlace => 3,
            TxKind::OrderCancel => 4,
            TxKind::ClaimV1 => 5,
        }
    }

    pub fn from_code(code: u8) -> Result<TxKind> {
        match code {
            1 => Ok(TxKind::Transfer),
            2 => Ok(TxKind::Register),
            3 => Ok(TxKind::OrderPlace),
            4 => Ok(TxKind::OrderCancel),
            5 => Ok(TxKind::ClaimV1),
            other => Err(Error::UnknownKind(other)),
        }
    }
}

/// Transfer payload: recipient, asset, amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub to: Address,
    pub asset: Asset,
    pub amount: u64,
}

impl Transfer {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"");
        e.fixed(&self.to);
        e.u8(self.asset.code());
        e.u64(self.amount);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Transfer> {
        let mut d = Decoder::new(bytes, b"")?;
        let to = d.array32()?;
        let asset = Asset::from_code(d.u8()?)?;
        let amount = d.u64()?;
        d.finish()?;
        Ok(Transfer { to, asset, amount })
    }
}

/// Order placement payload: side, limit price (USDC per APEX), quantity
/// (APEX) and the resting order's expiry (0 = none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderPlace {
    pub side: Side,
    pub price: u64,
    pub qty: u64,
    pub expiry: u64,
}

impl OrderPlace {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"");
        e.u8(self.side.code());
        e.u64(self.price);
        e.u64(self.qty);
        e.u64(self.expiry);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<OrderPlace> {
        let mut d = Decoder::new(bytes, b"")?;
        let side = Side::from_code(d.u8()?)?;
        let price = d.u64()?;
        let qty = d.u64()?;
        let expiry = d.u64()?;
        d.finish()?;
        Ok(OrderPlace {
            side,
            price,
            qty,
            expiry,
        })
    }
}

/// Order cancellation payload: the id of the resting order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderCancel {
    pub order_id: OrderId,
}

impl OrderCancel {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"");
        e.fixed(&self.order_id);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<OrderCancel> {
        let mut d = Decoder::new(bytes, b"")?;
        let order_id = d.array32()?;
        d.finish()?;
        Ok(OrderCancel { order_id })
    }
}

/// Migration claim payload: a v1 account, its Ed25519 proof and the amounts
/// to move into the sender's v2 account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimV1 {
    /// v1 address, `auhi1` + 36 lowercase hex.
    pub v1_address: String,
    /// The v1 Ed25519 public key (32 bytes).
    pub v1_pubkey: [u8; 32],
    /// Ed25519 over the domain-separated claim message (64 bytes).
    pub v1_signature: [u8; 64],
    pub amount_apex: u64,
    pub amount_usdc: u64,
    /// The genesis snapshot root this claim is for.
    pub snapshot_root: Hash,
}

impl ClaimV1 {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"");
        e.bytes(self.v1_address.as_bytes());
        e.fixed(&self.v1_pubkey);
        e.fixed(&self.v1_signature);
        e.u64(self.amount_apex);
        e.u64(self.amount_usdc);
        e.fixed(&self.snapshot_root);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<ClaimV1> {
        let mut d = Decoder::new(bytes, b"")?;
        let address = d.bytes(crate::migration::MAX_V1_ADDRESS_LEN)?;
        let v1_address = String::from_utf8(address.to_vec())
            .map_err(|_| Error::Decode("v1 address is not utf-8"))?;
        let v1_pubkey = d.array32()?;
        let v1_signature: [u8; 64] = d
            .fixed(64)?
            .try_into()
            .map_err(|_| Error::Decode("v1 signature must be 64 bytes"))?;
        let amount_apex = d.u64()?;
        let amount_usdc = d.u64()?;
        let snapshot_root = d.array32()?;
        d.finish()?;
        Ok(ClaimV1 {
            v1_address,
            v1_pubkey,
            v1_signature,
            amount_apex,
            amount_usdc,
            snapshot_root,
        })
    }
}

/// An unsigned transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub kind: TxKind,
    pub from: Address,
    pub nonce: u64,
    pub expiry: u64,
    pub payload: Vec<u8>,
    pub fee_asset: Asset,
    pub fee_amount: u64,
}

impl Tx {
    pub fn transfer(
        from: Address,
        to: Address,
        asset: Asset,
        amount: u64,
        nonce: u64,
        expiry: u64,
        fee_amount: u64,
    ) -> Tx {
        Tx {
            kind: TxKind::Transfer,
            from,
            nonce,
            expiry,
            payload: Transfer { to, asset, amount }.encode(),
            fee_asset: Asset::Fee,
            fee_amount,
        }
    }

    pub fn register(from: Address, nonce: u64, expiry: u64, fee_amount: u64) -> Tx {
        Tx {
            kind: TxKind::Register,
            from,
            nonce,
            expiry,
            payload: Vec::new(),
            fee_asset: Asset::Fee,
            fee_amount,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn order_place(
        from: Address,
        side: Side,
        price: u64,
        qty: u64,
        order_expiry: u64,
        nonce: u64,
        expiry: u64,
        fee_amount: u64,
    ) -> Tx {
        Tx {
            kind: TxKind::OrderPlace,
            from,
            nonce,
            expiry,
            payload: OrderPlace {
                side,
                price,
                qty,
                expiry: order_expiry,
            }
            .encode(),
            fee_asset: Asset::Fee,
            fee_amount,
        }
    }

    pub fn order_cancel(
        from: Address,
        order_id: OrderId,
        nonce: u64,
        expiry: u64,
        fee_amount: u64,
    ) -> Tx {
        Tx {
            kind: TxKind::OrderCancel,
            from,
            nonce,
            expiry,
            payload: OrderCancel { order_id }.encode(),
            fee_asset: Asset::Fee,
            fee_amount,
        }
    }

    pub fn claim_v1(from: Address, claim: ClaimV1, nonce: u64, expiry: u64, fee_amount: u64) -> Tx {
        Tx {
            kind: TxKind::ClaimV1,
            from,
            nonce,
            expiry,
            payload: claim.encode(),
            fee_asset: Asset::Fee,
            fee_amount,
        }
    }

    /// The canonical signed bytes. This is the only thing that is ever signed.
    ///
    /// Panics on a payload over [`MAX_PAYLOAD`]: that is a construction bug,
    /// and `SignedTx::verify_signature` refuses such transactions anyway.
    pub fn encode(&self, chain_id: &str) -> Vec<u8> {
        assert!(
            self.payload.len() <= MAX_PAYLOAD,
            "payload exceeds MAX_PAYLOAD; refuse it before encoding"
        );
        let chain_len = u8::try_from(chain_id.len())
            .expect("chain id length is validated at genesis (max 64, fits in a u8)");
        let mut e = Encoder::new(TX_TAG);
        e.u8(chain_len);
        e.fixed(chain_id.as_bytes());
        e.u8(self.kind.code());
        e.fixed(&self.from);
        e.u64(self.nonce);
        e.u64(self.expiry);
        e.bytes(&self.payload);
        e.u8(self.fee_asset.code());
        e.u64(self.fee_amount);
        e.finish()
    }

    pub fn decode(bytes: &[u8], chain_id: &str) -> Result<Tx> {
        let mut d = Decoder::new(bytes, TX_TAG)?;
        let chain_len = d.u8()? as usize;
        let encoded_chain = d.fixed(chain_len)?;
        if encoded_chain != chain_id.as_bytes() {
            return Err(Error::WrongChainId {
                expected: chain_id.to_string(),
                got: String::from_utf8_lossy(encoded_chain).into_owned(),
            });
        }
        let kind = TxKind::from_code(d.u8()?)?;
        let from = d.array32()?;
        let nonce = d.u64()?;
        let expiry = d.u64()?;
        let payload = d.bytes(MAX_PAYLOAD)?.to_vec();
        let fee_asset = Asset::from_code(d.u8()?)?;
        let fee_amount = d.u64()?;
        d.finish()?;
        Ok(Tx {
            kind,
            from,
            nonce,
            expiry,
            payload,
            fee_asset,
            fee_amount,
        })
    }

    /// Domain-separated hash of the canonical bytes.
    pub fn hash(&self, chain_id: &str) -> Hash {
        let mut buf = TX_HASH_DOMAIN.to_vec();
        buf.extend_from_slice(&self.encode(chain_id));
        sha256(&buf)
    }
}

/// A transaction with its public key and ML-DSA-65 signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    pub tx: Tx,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedTx {
    /// Sign `tx` for a chain. The caller is responsible for `tx.from` being
    /// the key's address; execution checks it and refuses otherwise.
    pub fn sign(tx: Tx, key: &Identity, chain_id: &str) -> SignedTx {
        let signature = key.sign(&tx.encode(chain_id));
        SignedTx {
            tx,
            public_key: key.public_key(),
            signature,
        }
    }

    pub fn hash(&self, chain_id: &str) -> Hash {
        self.tx.hash(chain_id)
    }

    /// Check the envelope: bounded payload, the key must derive `from`, and
    /// the signature must verify over the canonical bytes of this chain.
    pub fn verify_signature(&self, chain_id: &str) -> Result<()> {
        if self.tx.payload.len() > MAX_PAYLOAD {
            return Err(Error::BadPayload("payload exceeds MAX_PAYLOAD"));
        }
        if identity::address_from_public_key(&self.public_key) != self.tx.from {
            return Err(Error::AddressKeyMismatch);
        }
        if !identity::verify(&self.public_key, &self.tx.encode(chain_id), &self.signature) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    pub fn encode(&self, chain_id: &str) -> Vec<u8> {
        let mut e = Encoder::new(ENVELOPE_TAG);
        e.bytes(&self.tx.encode(chain_id));
        e.bytes(&self.public_key);
        e.bytes(&self.signature);
        e.finish()
    }

    pub fn decode(bytes: &[u8], chain_id: &str) -> Result<SignedTx> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Decode("envelope too large"));
        }
        let mut d = Decoder::new(bytes, ENVELOPE_TAG)?;
        let tx_bytes = d.bytes(MAX_ENVELOPE)?;
        let tx = Tx::decode(tx_bytes, chain_id)?;
        let public_key = d.bytes(4096)?.to_vec();
        let signature = d.bytes(8192)?.to_vec();
        d.finish()?;
        Ok(SignedTx {
            tx,
            public_key,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CID: &str = "fondula-2";

    fn key() -> Identity {
        Identity::from_seed(&[3u8; 32])
    }

    #[test]
    fn order_payloads_roundtrip() {
        let k = key();
        let place = Tx::order_place(
            k.address(),
            Side::Sell,
            608,
            1_000,
            99,
            0,
            1_000,
            1,
        );
        assert_eq!(place.kind, TxKind::OrderPlace);
        let bytes = place.encode(CID);
        assert_eq!(Tx::decode(&bytes, CID).unwrap(), place);
        assert_eq!(
            OrderPlace::decode(&place.payload).unwrap(),
            OrderPlace {
                side: Side::Sell,
                price: 608,
                qty: 1_000,
                expiry: 99
            }
        );

        let cancel = Tx::order_cancel(k.address(), [7u8; 32], 1, 1_000, 1);
        assert_eq!(cancel.kind, TxKind::OrderCancel);
        let bytes = cancel.encode(CID);
        assert_eq!(Tx::decode(&bytes, CID).unwrap(), cancel);
        assert_eq!(
            OrderCancel::decode(&cancel.payload).unwrap(),
            OrderCancel { order_id: [7u8; 32] }
        );

        // Trailing bytes in a payload are refused.
        let mut longer = place.payload.clone();
        longer.push(0);
        assert!(OrderPlace::decode(&longer).is_err());
        // And a truncated cancel is refused.
        assert!(OrderCancel::decode(&cancel.payload[..31]).is_err());
    }

    #[test]
    fn kind_codes_are_stable() {
        for kind in [
            TxKind::Transfer,
            TxKind::Register,
            TxKind::OrderPlace,
            TxKind::OrderCancel,
            TxKind::ClaimV1,
        ] {
            assert_eq!(TxKind::from_code(kind.code()).unwrap(), kind);
        }
        assert_eq!(TxKind::OrderPlace.code(), 3);
        assert_eq!(TxKind::OrderCancel.code(), 4);
        assert_eq!(TxKind::ClaimV1.code(), 5);
        assert_eq!(TxKind::from_code(0).unwrap_err(), Error::UnknownKind(0));
    }

    #[test]
    fn claim_v1_payload_roundtrips() {
        let k = key();
        let claim = ClaimV1 {
            v1_address: "auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            v1_pubkey: [7u8; 32],
            v1_signature: [8u8; 64],
            amount_apex: 10,
            amount_usdc: 20,
            snapshot_root: [9u8; 32],
        };
        let tx = Tx::claim_v1(k.address(), claim.clone(), 0, 1_000, 1);
        assert_eq!(tx.kind, TxKind::ClaimV1);
        let bytes = tx.encode(CID);
        assert_eq!(Tx::decode(&bytes, CID).unwrap(), tx);
        assert_eq!(ClaimV1::decode(&tx.payload).unwrap(), claim);

        // Trailing bytes and truncation are refused.
        let mut longer = tx.payload.clone();
        longer.push(0);
        assert!(ClaimV1::decode(&longer).is_err());
        assert!(ClaimV1::decode(&tx.payload[..tx.payload.len() - 1]).is_err());
    }

    #[test]
    fn tx_roundtrip() {
        let k = key();
        let tx = Tx::transfer(k.address(), [9u8; 32], Asset::Usdc, 42, 0, 1_000, 1);
        let bytes = tx.encode(CID);
        assert_eq!(Tx::decode(&bytes, CID).unwrap(), tx);
        // Trailing byte is refused.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Tx::decode(&longer, CID).is_err());
        // Truncation is refused.
        assert!(Tx::decode(&bytes[..bytes.len() - 1], CID).is_err());
    }

    #[test]
    fn chain_id_is_in_the_signed_bytes() {
        let k = key();
        let tx = Tx::transfer(k.address(), [9u8; 32], Asset::Apex, 1, 0, 1_000, 1);
        let bytes = tx.encode(CID);
        // Decoding for another chain is refused, not silently accepted.
        assert_eq!(
            Tx::decode(&bytes, "fondula-3").unwrap_err(),
            Error::WrongChainId {
                expected: "fondula-3".to_string(),
                got: CID.to_string()
            }
        );
        // A different chain id produces different signed bytes.
        assert_ne!(bytes, tx.encode("fondula-3"));
    }

    #[test]
    fn chain_id_is_validated_not_truncated() {
        assert!(validate_chain_id(CID).is_ok());
        assert!(validate_chain_id("").is_err());
        assert!(validate_chain_id(&"a".repeat(MAX_CHAIN_ID_LEN)).is_ok());
        assert_eq!(
            validate_chain_id(&"a".repeat(MAX_CHAIN_ID_LEN + 1)).unwrap_err(),
            Error::BadChainId("chain id is longer than 64 bytes")
        );
        assert!(validate_chain_id("has space").is_err());
        assert!(validate_chain_id("has|pipe").is_err());
    }

    #[test]
    fn envelope_roundtrip_and_signature() {
        let k = key();
        let tx = Tx::transfer(k.address(), [9u8; 32], Asset::Apex, 5, 0, 1_000, 1);
        let stx = SignedTx::sign(tx, &k, CID);
        stx.verify_signature(CID).unwrap();
        // The same signature does not verify for another chain.
        assert_eq!(
            stx.verify_signature("fondula-3").unwrap_err(),
            Error::InvalidSignature
        );
        let bytes = stx.encode(CID);
        let decoded = SignedTx::decode(&bytes, CID).unwrap();
        assert_eq!(decoded, stx);
        decoded.verify_signature(CID).unwrap();
    }

    #[test]
    fn tampered_tx_fails_signature() {
        let k = key();
        let tx = Tx::transfer(k.address(), [9u8; 32], Asset::Apex, 5, 0, 1_000, 1);
        let mut stx = SignedTx::sign(tx, &k, CID);
        stx.tx.payload[40] ^= 1; // amount byte
        assert_eq!(
            stx.verify_signature(CID).unwrap_err(),
            Error::InvalidSignature
        );
    }

    #[test]
    fn key_must_derive_from() {
        let a = key();
        let b = Identity::from_seed(&[4u8; 32]);
        let tx = Tx::transfer(a.address(), [9u8; 32], Asset::Apex, 5, 0, 1_000, 1);
        let stx = SignedTx::sign(tx, &b, CID);
        assert_eq!(
            stx.verify_signature(CID).unwrap_err(),
            Error::AddressKeyMismatch
        );
    }

    #[test]
    #[should_panic(expected = "MAX_PAYLOAD")]
    fn encode_refuses_oversized_payload() {
        let k = key();
        let mut tx = Tx::register(k.address(), 0, 1_000, 1);
        tx.payload = vec![0u8; MAX_PAYLOAD + 1];
        let _ = tx.encode(CID);
    }

    #[test]
    fn verify_refuses_oversized_payload() {
        let k = key();
        let tx = Tx::register(k.address(), 0, 1_000, 1);
        let mut stx = SignedTx::sign(tx, &k, CID);
        stx.tx.payload = vec![0u8; MAX_PAYLOAD + 1];
        assert_eq!(
            stx.verify_signature(CID).unwrap_err(),
            Error::BadPayload("payload exceeds MAX_PAYLOAD")
        );
    }

    #[test]
    fn bigger_tx_pays_more() {
        let k = key();
        let small = SignedTx::sign(Tx::register(k.address(), 0, u64::MAX, 0), &k, CID);
        let claim = ClaimV1 {
            v1_address: "auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            v1_pubkey: [7u8; 32],
            v1_signature: [8u8; 64],
            amount_apex: 10,
            amount_usdc: 20,
            snapshot_root: [9u8; 32],
        };
        let big = SignedTx::sign(Tx::claim_v1(k.address(), claim, 0, u64::MAX, 0), &k, CID);
        assert!(big.encode(CID).len() > small.encode(CID).len());

        let schedule = FeeSchedule::new(10, 3);
        let small_fee = schedule.minimum(&small, CID);
        let big_fee = schedule.minimum(&big, CID);
        assert_eq!(
            small_fee,
            10 + 3 * small.encode(CID).len() as u64,
            "base plus per byte"
        );
        assert!(
            big_fee > small_fee,
            "a bigger transaction pays more: {big_fee} vs {small_fee}"
        );
        // The difference is exactly the size difference times the per-byte price.
        assert_eq!(
            big_fee - small_fee,
            3 * (big.encode(CID).len() - small.encode(CID).len()) as u64
        );
        // With a zero per-byte price the fee is flat.
        assert_eq!(FeeSchedule::new(10, 0).minimum(&big, CID), 10);
    }

    #[test]
    fn payload_cap_is_enforced_at_the_boundary() {
        let k = key();
        let mut tx = Tx::register(k.address(), 0, u64::MAX, 0);
        tx.payload = vec![0u8; MAX_PAYLOAD];
        let signed = SignedTx::sign(tx, &k, CID);
        // Exactly at the cap: accepted by verification and by the decoder.
        signed.verify_signature(CID).unwrap();
        let bytes = signed.tx.encode(CID);
        assert_eq!(Tx::decode(&bytes, CID).unwrap().payload.len(), MAX_PAYLOAD);

        // One byte over: refused by verification and by the decoder.
        let mut over = signed.clone();
        over.tx.payload.push(0);
        assert_eq!(
            over.verify_signature(CID).unwrap_err(),
            Error::BadPayload("payload exceeds MAX_PAYLOAD")
        );
        let mut e = Encoder::new(TX_TAG);
        e.u8(CID.len() as u8);
        e.fixed(CID.as_bytes());
        e.u8(TxKind::Register.code());
        e.fixed(&k.address());
        e.u64(0);
        e.u64(u64::MAX);
        e.bytes(&vec![0u8; MAX_PAYLOAD + 1]);
        e.u8(Asset::Fee.code());
        e.u64(0);
        assert!(Tx::decode(&e.finish(), CID).is_err());
    }

    #[test]
    fn envelope_cap_is_enforced_at_the_boundary() {
        let k = key();
        // The longest legal chain id and payload, a maximum-length key field
        // and a signature padded so the envelope is exactly MAX_ENVELOPE.
        let chain = "a".repeat(MAX_CHAIN_ID_LEN);
        let tx = Tx {
            kind: TxKind::Register,
            from: k.address(),
            nonce: 0,
            expiry: u64::MAX,
            payload: vec![0u8; MAX_PAYLOAD],
            fee_asset: Asset::Fee,
            fee_amount: 0,
        };
        let mut prefix = Encoder::new(ENVELOPE_TAG);
        prefix.bytes(&tx.encode(&chain));
        prefix.bytes(&vec![0u8; 4096]);
        let prefix = prefix.finish();
        let signature_len = MAX_ENVELOPE - prefix.len() - 4;
        assert!(signature_len <= 8192);
        let mut e = Encoder::new(b"");
        e.fixed(&prefix);
        e.bytes(&vec![0u8; signature_len]);
        let bytes = e.finish();
        assert_eq!(bytes.len(), MAX_ENVELOPE);

        // At the cap the envelope decodes...
        let decoded = SignedTx::decode(&bytes, &chain).unwrap();
        assert_eq!(decoded.tx.payload.len(), MAX_PAYLOAD);
        // ...one byte over it is refused by the size check.
        let mut over = bytes;
        over.push(0);
        assert_eq!(
            SignedTx::decode(&over, &chain).unwrap_err(),
            Error::Decode("envelope too large")
        );
    }
}
