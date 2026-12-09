//! Blocks and attestations.
//!
//! A block header is `{ chain_id, height, prev, ts, txRoot, stateRoot,
//! proposer, baseFee, feePerByte, witnessRoot }` and its hash covers exactly
//! those fields. The proposer signs that header hash with its ML-DSA-65 key, so
//! a peer cannot fabricate a chain while merely claiming the authorised
//! proposer address: [`Chain::apply_block`](crate::Chain::apply_block) checks
//! the signature against the proposer's key in the frozen witness set.
//! Attestations also sign the hash, so they cannot be part of it. The
//! transaction list is the body, committed to by `txRoot`. The chain id, fee
//! schedule and witness root being in every header means the genesis hash
//! commits to all of them.
//!
//! Attestations are ML-DSA-65 signatures over
//! `ATTEST|fondula|<chain id>|<height>|<block hash hex>`; the proposer's
//! signature is over `PROPOSE|fondula|<chain id>|<block hash hex>`.
//!
//! The witness set is **frozen at genesis** in v2.0: there is deliberately no
//! method that changes it. Rotation is deferred (with slashing) to a later
//! version, and without slashing a rotating set could be captured forever.

use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::identity::{self, Address};
use crate::tx::{validate_chain_id, SignedTx, MAX_CHAIN_ID_LEN};
use crate::{sha256, Error, Hash, Result};
use std::collections::BTreeMap;

pub const BLOCK_TAG: &[u8] = b"FNDBLK2";

/// Domain of an attestation signature, before chain id, height and hash.
pub const ATTEST_DOMAIN: &[u8] = b"ATTEST|fondula|";

/// Domain of the proposer's block signature, before chain id and hash.
pub const PROPOSE_DOMAIN: &[u8] = b"PROPOSE|fondula|";

/// Domain of the witness-set commitment.
pub const WITNESS_ROOT_DOMAIN: &[u8] = b"fondula-witness-root-v1";

/// Wire cap on attestations carried by one block. A block is additionally
/// refused if it carries more attestations than the witness set has members
/// (see [`Block::check_limits`]): one witness counts once.
pub const MAX_ATTESTATIONS: u32 = 1024;

/// Cap on transactions carried by one block.
pub const MAX_TXS_PER_BLOCK: u32 = 1024;

/// One witness signature over a block hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    /// Address of the witness (derived from its public key).
    pub witness: Address,
    /// Encoded ML-DSA-65 signature.
    pub signature: Vec<u8>,
}

/// The bytes a witness signs. The chain id is inside: an attestation for one
/// chain is meaningless on another.
pub fn attest_message(chain_id: &str, height: u64, block_hash: &Hash) -> Vec<u8> {
    let mut msg = ATTEST_DOMAIN.to_vec();
    msg.extend_from_slice(chain_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(height.to_string().as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(hex::encode(block_hash).as_bytes());
    msg
}

/// The bytes the proposer signs: a domain, the chain id and the header hash.
pub fn propose_message(chain_id: &str, block_hash: &Hash) -> Vec<u8> {
    let mut msg = PROPOSE_DOMAIN.to_vec();
    msg.extend_from_slice(chain_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(hex::encode(block_hash).as_bytes());
    msg
}

/// A block: header, proposer signature, attestations and transaction body.
#[derive(Clone, Debug)]
pub struct Block {
    pub chain_id: String,
    pub height: u64,
    pub prev: Hash,
    pub ts: u64,
    pub tx_root: Hash,
    pub state_root: Hash,
    pub proposer: Address,
    pub base_fee: u64,
    /// Price per byte of the encoded transaction envelope. Genesis-fixed and
    /// committed into every header (hence the genesis hash).
    pub fee_per_byte: u64,
    pub witness_root: Hash,
    /// ML-DSA-65 signature by `proposer` over [`propose_message`] of the
    /// header hash. Empty only for the genesis block, which is the trust
    /// anchor and is never applied through `apply_block`.
    pub proposer_signature: Vec<u8>,
    pub attestations: Vec<Attestation>,
    pub txs: Vec<SignedTx>,
}

impl Block {
    /// The exact bytes covered by the block hash.
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new(BLOCK_TAG);
        e.u8(u8::try_from(self.chain_id.len()).expect("chain id is validated"));
        e.fixed(self.chain_id.as_bytes());
        e.u64(self.height);
        e.fixed(&self.prev);
        e.u64(self.ts);
        e.fixed(&self.tx_root);
        e.fixed(&self.state_root);
        e.fixed(&self.proposer);
        e.u64(self.base_fee);
        e.u64(self.fee_per_byte);
        e.fixed(&self.witness_root);
        e.finish()
    }

    /// Hash of the header. Attestations sign this value.
    pub fn hash(&self) -> Hash {
        sha256(&self.header_bytes())
    }

    /// Structural DoS limits, checked before anything expensive (signature
    /// verification, execution). `witness_count` is the size of the frozen
    /// witness set: a block can never need more attestations than members.
    pub fn check_limits(&self, witness_count: usize) -> Result<()> {
        if self.txs.len() > MAX_TXS_PER_BLOCK as usize {
            return Err(Error::BadBlock("too many transactions"));
        }
        if self.attestations.len() > witness_count {
            return Err(Error::BadBlock("more attestations than witnesses"));
        }
        Ok(())
    }

    /// Sign this block as `proposer`: sets `proposer` to the key's address and
    /// fills `proposer_signature` over the header hash.
    pub fn sign_proposer(&mut self, proposer: &crate::identity::Identity) {
        self.proposer = proposer.address();
        self.proposer_signature = proposer.sign(&propose_message(&self.chain_id, &self.hash()));
    }

    pub fn tx_hashes(&self) -> Vec<Hash> {
        self.txs.iter().map(|t| t.hash(&self.chain_id)).collect()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header_bytes();
        let mut e = Encoder::new(b"");
        e.bytes(&self.proposer_signature);
        e.u32(self.attestations.len() as u32);
        for attestation in &self.attestations {
            e.fixed(&attestation.witness);
            e.bytes(&attestation.signature);
        }
        e.u32(self.txs.len() as u32);
        for tx in &self.txs {
            e.bytes(&tx.encode(&self.chain_id));
        }
        out.extend_from_slice(&e.finish());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Block> {
        let mut d = Decoder::new(bytes, BLOCK_TAG)?;
        let chain_len = d.u8()? as usize;
        if chain_len > MAX_CHAIN_ID_LEN {
            return Err(Error::Decode("chain id too long"));
        }
        let chain_id = String::from_utf8(d.fixed(chain_len)?.to_vec())
            .map_err(|_| Error::Decode("chain id is not utf-8"))?;
        validate_chain_id(&chain_id)?;
        let height = d.u64()?;
        let prev = d.array32()?;
        let ts = d.u64()?;
        let tx_root = d.array32()?;
        let state_root = d.array32()?;
        let proposer = d.array32()?;
        let base_fee = d.u64()?;
        let fee_per_byte = d.u64()?;
        let witness_root = d.array32()?;
        let proposer_signature = d.bytes(8192)?.to_vec();
        let attestation_count = d.u32()?;
        if attestation_count > MAX_ATTESTATIONS {
            return Err(Error::Decode("too many attestations"));
        }
        let mut attestations = Vec::with_capacity(attestation_count as usize);
        for _ in 0..attestation_count {
            let witness = d.array32()?;
            let signature = d.bytes(8192)?.to_vec();
            attestations.push(Attestation { witness, signature });
        }
        let tx_count = d.u32()?;
        if tx_count > MAX_TXS_PER_BLOCK {
            return Err(Error::Decode("too many transactions"));
        }
        let mut txs = Vec::with_capacity(tx_count as usize);
        for _ in 0..tx_count {
            let tx_bytes = d.bytes(crate::tx::MAX_ENVELOPE)?;
            txs.push(SignedTx::decode(tx_bytes, &chain_id)?);
        }
        d.finish()?;
        Ok(Block {
            chain_id,
            height,
            prev,
            ts,
            tx_root,
            state_root,
            proposer,
            base_fee,
            fee_per_byte,
            witness_root,
            proposer_signature,
            attestations,
            txs,
        })
    }
}

/// The witness set, fixed at genesis: address -> ML-DSA-65 public key.
///
/// Deliberately immutable: v2.0 has no rotation.
#[derive(Clone, Debug)]
pub struct WitnessSet {
    witnesses: BTreeMap<Address, Vec<u8>>,
}

impl WitnessSet {
    /// Build from genesis public keys. Keys are validated, duplicates are
    /// refused, and an empty set is refused (2/3 of nothing is nothing).
    pub fn new(public_keys: Vec<Vec<u8>>) -> Result<WitnessSet> {
        if public_keys.is_empty() {
            return Err(Error::EmptyWitnessSet);
        }
        let mut witnesses = BTreeMap::new();
        for pk in public_keys {
            if !identity::public_key_is_valid(&pk) {
                return Err(Error::Decode("invalid ML-DSA-65 public key"));
            }
            let address = identity::address_from_public_key(&pk);
            if witnesses.insert(address, pk).is_some() {
                return Err(Error::DuplicateWitness);
            }
        }
        Ok(WitnessSet { witnesses })
    }

    pub fn len(&self) -> usize {
        self.witnesses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.witnesses.is_empty()
    }

    /// Attestations needed for finality: ceil(2n/3). For n=3 that is 2.
    pub fn threshold(&self) -> usize {
        (2 * self.len()).div_ceil(3)
    }

    pub fn contains(&self, address: &Address) -> bool {
        self.witnesses.contains_key(address)
    }

    pub fn public_key(&self, address: &Address) -> Option<&[u8]> {
        self.witnesses.get(address).map(|v| v.as_slice())
    }

    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.witnesses.keys()
    }

    /// Commitment to the whole set, committed into every block header (and
    /// therefore into the genesis hash).
    pub fn root(&self) -> Hash {
        let mut e = Encoder::new(WITNESS_ROOT_DOMAIN);
        e.u32(self.witnesses.len() as u32);
        for (address, key) in &self.witnesses {
            e.fixed(address);
            e.bytes(key);
        }
        sha256(&e.finish())
    }

    /// Is this attestation a valid signature by a member over this block of
    /// this chain?
    pub fn attestation_valid(
        &self,
        chain_id: &str,
        attestation: &Attestation,
        height: u64,
        block_hash: &Hash,
    ) -> bool {
        let Some(pk) = self.witnesses.get(&attestation.witness) else {
            return false;
        };
        identity::verify(
            pk,
            &attest_message(chain_id, height, block_hash),
            &attestation.signature,
        )
    }

    /// Count distinct witnesses with a valid attestation.
    ///
    /// A witness is only marked as seen *after* its signature validates, so a
    /// forged attestation cannot suppress a later valid one for the same
    /// witness.
    pub fn valid_attestation_count(
        &self,
        chain_id: &str,
        height: u64,
        block_hash: &Hash,
        attestations: &[Attestation],
    ) -> usize {
        let mut seen = std::collections::BTreeSet::new();
        let mut count = 0;
        for attestation in attestations {
            if seen.contains(&attestation.witness) {
                continue;
            }
            if self.attestation_valid(chain_id, attestation, height, block_hash) {
                seen.insert(attestation.witness);
                count += 1;
            }
        }
        count
    }

    /// Finality: at least 2/3 of the frozen set attested this block.
    pub fn is_final(
        &self,
        chain_id: &str,
        height: u64,
        block_hash: &Hash,
        attestations: &[Attestation],
    ) -> bool {
        self.valid_attestation_count(chain_id, height, block_hash, attestations) >= self.threshold()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    const CID: &str = "fondula-2";

    fn witnesses(n: usize) -> (Vec<Identity>, WitnessSet) {
        let ids: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
        let set = WitnessSet::new(ids.iter().map(|i| i.public_key()).collect()).unwrap();
        (ids, set)
    }

    fn attestation(witness: &Identity, height: u64, hash: &Hash) -> Attestation {
        Attestation {
            witness: witness.address(),
            signature: witness.sign(&attest_message(CID, height, hash)),
        }
    }

    #[test]
    fn threshold_is_two_thirds() {
        for n in 1..=9usize {
            let (_, set) = witnesses(n);
            let t = set.threshold();
            assert!(3 * t >= 2 * n, "n={n} threshold={t}");
            assert!(
                3 * (t - 1) < 2 * n || t == 1,
                "n={n} threshold={t} is minimal"
            );
        }
        assert_eq!(witnesses(3).1.threshold(), 2);
        assert_eq!(witnesses(4).1.threshold(), 3);
        assert_eq!(witnesses(1).1.threshold(), 1);
    }

    #[test]
    fn final_only_at_threshold() {
        let (ids, set) = witnesses(3);
        let hash = [7u8; 32];
        let height = 5;
        let a0 = attestation(&ids[0], height, &hash);
        assert!(!set.is_final(CID, height, &hash, std::slice::from_ref(&a0)));
        let a1 = attestation(&ids[1], height, &hash);
        assert!(set.is_final(CID, height, &hash, &[a0.clone(), a1.clone()]));
        // A duplicate witness does not count twice.
        assert!(!set.is_final(CID, height, &hash, &[a0.clone(), a0.clone()]));
        // A bad signature does not count.
        let mut bad = a1.clone();
        bad.signature[0] ^= 1;
        assert!(!set.is_final(CID, height, &hash, &[a0, bad]));
        // A different block hash does not count.
        let other = [8u8; 32];
        let a2 = attestation(&ids[2], height, &other);
        assert!(!set.is_final(CID, height, &hash, &[a2]));
    }

    #[test]
    fn invalid_attestation_does_not_suppress_a_valid_one() {
        let (ids, set) = witnesses(3);
        let hash = [7u8; 32];
        let height = 5;

        let good0 = attestation(&ids[0], height, &hash);
        let mut bad0 = good0.clone();
        bad0.signature[0] ^= 1;
        let good1 = attestation(&ids[1], height, &hash);

        // The forged attestation comes first, the valid one for the same
        // witness later: counting after validation yields 2, not 1.
        let attestations = vec![bad0, good0, good1];
        assert_eq!(
            set.valid_attestation_count(CID, height, &hash, &attestations),
            2
        );
        assert!(set.is_final(CID, height, &hash, &attestations));
    }

    #[test]
    fn attestation_is_bound_to_the_chain_id() {
        let (ids, set) = witnesses(3);
        let hash = [7u8; 32];
        let height = 5;
        let a0 = attestation(&ids[0], height, &hash);
        let a1 = attestation(&ids[1], height, &hash);
        assert!(set.is_final(CID, height, &hash, &[a0.clone(), a1.clone()]));
        // The same signatures are worthless under another chain id.
        assert_eq!(
            set.valid_attestation_count("fondula-3", height, &hash, &[a0, a1]),
            0
        );
    }

    #[test]
    fn witness_set_rejects_bad_genesis() {
        assert_eq!(WitnessSet::new(vec![]).unwrap_err(), Error::EmptyWitnessSet);
        let id = Identity::generate();
        assert_eq!(
            WitnessSet::new(vec![id.public_key(), id.public_key()]).unwrap_err(),
            Error::DuplicateWitness
        );
        assert!(WitnessSet::new(vec![vec![1, 2, 3]]).is_err());
    }

    #[test]
    fn witness_root_commits_to_the_set() {
        let (ids, set) = witnesses(3);
        assert_eq!(
            set.root(),
            WitnessSet::new(ids.iter().map(|i| i.public_key()).collect())
                .unwrap()
                .root()
        );
        // Order-independent, but a different set has a different root.
        let mut reversed: Vec<_> = ids.iter().map(|i| i.public_key()).collect();
        reversed.reverse();
        assert_eq!(set.root(), WitnessSet::new(reversed).unwrap().root());
        let (other_ids, other) = witnesses(3);
        assert_ne!(set.root(), other.root());
        assert_ne!(other_ids[0].address(), ids[0].address());
    }

    #[test]
    fn block_encoding_roundtrip() {
        let id = Identity::generate();
        let block = Block {
            chain_id: CID.to_string(),
            height: 3,
            prev: [1u8; 32],
            ts: 99,
            tx_root: crate::merkle::ordered_root(&[]),
            state_root: crate::merkle::empty_root(),
            proposer: id.address(),
            base_fee: 7,
            fee_per_byte: 2,
            witness_root: [2u8; 32],
            proposer_signature: Vec::new(),
            attestations: vec![],
            txs: vec![],
        };
        let decoded = Block::decode(&block.encode()).unwrap();
        assert_eq!(decoded.hash(), block.hash());
        assert_eq!(decoded.encode(), block.encode());
        // Header hash covers the chain id, fee schedule and witness root: any
        // change to them changes the hash.
        let mut changed = block.clone();
        changed.chain_id = "fondula-3".to_string();
        assert_ne!(changed.hash(), block.hash());
        let mut changed = block.clone();
        changed.base_fee += 1;
        assert_ne!(changed.hash(), block.hash());
        let mut changed = block.clone();
        changed.fee_per_byte += 1;
        assert_ne!(changed.hash(), block.hash());
        let mut changed = block.clone();
        changed.witness_root[0] ^= 1;
        assert_ne!(changed.hash(), block.hash());
        // The body is not in the header hash.
        let header_hash = block.hash();
        let mut changed = block;
        changed.attestations = vec![Attestation {
            witness: id.address(),
            signature: vec![1, 2, 3],
        }];
        assert_eq!(changed.hash(), header_hash);
    }

    #[test]
    fn block_caps_are_enforced_at_the_boundary() {
        use crate::tx::Tx;

        let id = Identity::generate();
        let signed = SignedTx::sign(Tx::register(id.address(), 0, u64::MAX, 0), &id, CID);
        let attestation = Attestation {
            witness: id.address(),
            signature: Vec::new(),
        };
        let empty_block = || Block {
            chain_id: CID.to_string(),
            height: 1,
            prev: [0u8; 32],
            ts: 100,
            tx_root: crate::merkle::ordered_root(&[]),
            state_root: crate::merkle::empty_root(),
            proposer: id.address(),
            base_fee: 1,
            fee_per_byte: 1,
            witness_root: [0u8; 32],
            proposer_signature: Vec::new(),
            attestations: Vec::new(),
            txs: Vec::new(),
        };

        // Transactions per block: the cap decodes, one over is refused.
        let mut block = empty_block();
        block.txs = vec![signed.clone(); MAX_TXS_PER_BLOCK as usize];
        assert_eq!(
            Block::decode(&block.encode()).unwrap().txs.len(),
            MAX_TXS_PER_BLOCK as usize
        );
        block.check_limits(1).unwrap();
        block.txs.push(signed.clone());
        assert_eq!(
            Block::decode(&block.encode()).unwrap_err(),
            Error::Decode("too many transactions")
        );
        assert_eq!(
            block.check_limits(1).unwrap_err(),
            Error::BadBlock("too many transactions")
        );

        // Attestations on the wire: the global cap decodes, one over is refused.
        let mut block = empty_block();
        block.attestations = vec![attestation.clone(); MAX_ATTESTATIONS as usize];
        assert_eq!(
            Block::decode(&block.encode()).unwrap().attestations.len(),
            MAX_ATTESTATIONS as usize
        );
        block.attestations.push(attestation.clone());
        assert_eq!(
            Block::decode(&block.encode()).unwrap_err(),
            Error::Decode("too many attestations")
        );

        // Attestations per block are also bounded by the witness set.
        let mut block = empty_block();
        block.attestations = vec![attestation.clone(); 3];
        block.check_limits(3).unwrap();
        block.attestations.push(attestation);
        assert_eq!(
            block.check_limits(3).unwrap_err(),
            Error::BadBlock("more attestations than witnesses")
        );
    }
}
