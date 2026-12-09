//! State commitment: a sorted sparse Merkle tree (SMT) over
//! `address -> hash(account)`, with inclusion *and* non-inclusion proofs.
//!
//! The tree is a full binary tree of depth 256 keyed by the address bits
//! (most significant bit first). An empty subtree at depth `d` has a named
//! default hash, never zero:
//!
//! - empty leaf (depth 256): `sha256("fondula-smt-default-v1")`
//! - empty internal node: `sha256(0x02 || left || right)`, folded upward
//!
//! so the root of an empty tree is a fixed, named value.
//!
//! - leaf:   `sha256(0x01 || address || account_hash)`
//! - node:   `sha256(0x02 || left || right)`
//!
//! A proof is the list of 256 sibling hashes from the leaf upward. For an
//! inclusion proof the verifier starts from the leaf hash; for a
//! non-inclusion proof it starts from the empty-leaf default. Either way it
//! folds up the address path and must land exactly on the trusted root.

use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::{sha256, Address, Error, Hash, Result};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Depth of the address tree: 32 bytes.
pub const TREE_DEPTH: usize = 256;

/// Name of the default (empty) hash. Part of the consensus encoding.
pub const DEFAULT_HASH_NAME: &str = "fondula-smt-default-v1";

/// Name of the default hash of the ordered transaction tree.
pub const TX_TREE_DEFAULT_NAME: &str = "fondula-tx-tree-default-v1";

pub const LEAF_PREFIX: u8 = 0x01;
pub const NODE_PREFIX: u8 = 0x02;
pub const TX_NODE_PREFIX: u8 = 0x03;

fn prefixed(prefix: u8, parts: &[&[u8]]) -> Hash {
    let mut buf = Vec::with_capacity(1 + parts.iter().map(|p| p.len()).sum::<usize>());
    buf.push(prefix);
    for part in parts {
        buf.extend_from_slice(part);
    }
    sha256(&buf)
}

fn node(left: &Hash, right: &Hash) -> Hash {
    prefixed(NODE_PREFIX, &[left, right])
}

fn leaf(address: &Address, value: &Hash) -> Hash {
    prefixed(LEAF_PREFIX, &[address, value])
}

fn tx_node(left: &Hash, right: &Hash) -> Hash {
    prefixed(TX_NODE_PREFIX, &[left, right])
}

/// Bit `depth` of the address, most significant bit first.
fn bit(address: &Address, depth: usize) -> bool {
    (address[depth / 8] >> (7 - (depth % 8))) & 1 == 1
}

/// Default hashes, indexed by depth (0 = root of an empty tree,
/// 256 = empty leaf).
fn defaults() -> &'static [Hash; TREE_DEPTH + 1] {
    static DEFAULTS: OnceLock<[Hash; TREE_DEPTH + 1]> = OnceLock::new();
    DEFAULTS.get_or_init(|| {
        let mut table = [[0u8; 32]; TREE_DEPTH + 1];
        table[TREE_DEPTH] = sha256(DEFAULT_HASH_NAME.as_bytes());
        for depth in (0..TREE_DEPTH).rev() {
            table[depth] = node(&table[depth + 1], &table[depth + 1]);
        }
        table
    })
}

/// The named default hash at a given depth.
pub fn default_hash(depth: usize) -> Hash {
    defaults()[depth]
}

/// Root of the empty state tree.
pub fn empty_root() -> Hash {
    default_hash(0)
}

type Entry<'a> = (&'a Address, &'a Hash);

fn build(entries: &[Entry<'_>], depth: usize) -> Hash {
    if entries.is_empty() {
        return default_hash(depth);
    }
    if depth == TREE_DEPTH {
        return leaf(entries[0].0, entries[0].1);
    }
    let split = entries.partition_point(|(k, _)| !bit(k, depth));
    let left = build(&entries[..split], depth + 1);
    let right = build(&entries[split..], depth + 1);
    node(&left, &right)
}

fn prove_at(
    entries: &[Entry<'_>],
    depth: usize,
    key: &Address,
    siblings: &mut Vec<Hash>,
) -> Option<Hash> {
    if depth == TREE_DEPTH {
        return entries.iter().find(|(k, _)| *k == key).map(|(_, v)| **v);
    }
    let split = entries.partition_point(|(k, _)| !bit(k, depth));
    let goes_left = !bit(key, depth);
    let (mine, other) = if goes_left {
        (&entries[..split], &entries[split..])
    } else {
        (&entries[split..], &entries[..split])
    };
    let found = prove_at(mine, depth + 1, key, siblings);
    siblings.push(build(other, depth + 1));
    found
}

/// A sorted sparse Merkle tree over a set of address -> value leaves.
#[derive(Clone, Debug)]
pub struct SparseTree {
    leaves: BTreeMap<Address, Hash>,
    root: Hash,
}

impl SparseTree {
    pub fn new(leaves: BTreeMap<Address, Hash>) -> Self {
        let entries: Vec<Entry<'_>> = leaves.iter().collect();
        let root = build(&entries, 0);
        Self { leaves, root }
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn get(&self, key: &Address) -> Option<Hash> {
        self.leaves.get(key).copied()
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Inclusion proof if the key is present, non-inclusion proof if not.
    pub fn prove(&self, key: &Address) -> MerkleProof {
        let entries: Vec<Entry<'_>> = self.leaves.iter().collect();
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        let value = prove_at(&entries, 0, key, &mut siblings);
        debug_assert_eq!(siblings.len(), TREE_DEPTH);
        MerkleProof {
            key: *key,
            value,
            siblings,
            root: self.root,
        }
    }
}

/// A Merkle proof: inclusion when `value` is `Some`, non-inclusion when it
/// is `None`. Verified against a *trusted* root, never against its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub key: Address,
    pub value: Option<Hash>,
    /// 256 siblings, leaf level first.
    pub siblings: Vec<Hash>,
    /// The root this proof was generated against (informational; `verify`
    /// takes the trusted root as an argument).
    pub root: Hash,
}

impl MerkleProof {
    pub fn is_inclusion(&self) -> bool {
        self.value.is_some()
    }

    pub fn verify(&self, trusted_root: &Hash) -> bool {
        if self.siblings.len() != TREE_DEPTH {
            return false;
        }
        let mut h = match self.value {
            Some(value) => leaf(&self.key, &value),
            None => default_hash(TREE_DEPTH),
        };
        for (i, sibling) in self.siblings.iter().enumerate() {
            let depth = TREE_DEPTH - 1 - i;
            h = if bit(&self.key, depth) {
                node(sibling, &h)
            } else {
                node(&h, sibling)
            };
        }
        h == *trusted_root
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"FNDPRF1");
        e.fixed(&self.key);
        match &self.value {
            Some(v) => {
                e.u8(1);
                e.fixed(v);
            }
            None => e.u8(0),
        }
        e.u32(self.siblings.len() as u32);
        for s in &self.siblings {
            e.fixed(s);
        }
        e.fixed(&self.root);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<MerkleProof> {
        let mut d = Decoder::new(bytes, b"FNDPRF1")?;
        let key = d.array32()?;
        let value = match d.u8()? {
            0 => None,
            1 => Some(d.array32()?),
            _ => return Err(Error::Decode("bad proof value flag")),
        };
        let count = d.u32()? as usize;
        if count > TREE_DEPTH {
            return Err(Error::Decode("too many proof siblings"));
        }
        let mut siblings = Vec::with_capacity(count);
        for _ in 0..count {
            siblings.push(d.array32()?);
        }
        let root = d.array32()?;
        d.finish()?;
        Ok(MerkleProof {
            key,
            value,
            siblings,
            root,
        })
    }

    /// Human-readable rendering used by the CLI.
    pub fn to_json(&self) -> String {
        let siblings: Vec<String> = self
            .siblings
            .iter()
            .map(|s| format!("\"{}\"", hex::encode(s)))
            .collect();
        format!(
            "{{\"key\":\"{}\",\"value\":{},\"siblings\":[{}],\"root\":\"{}\"}}",
            hex::encode(&self.key),
            match &self.value {
                Some(v) => format!("\"{}\"", hex::encode(v)),
                None => "null".to_string(),
            },
            siblings.join(","),
            hex::encode(&self.root)
        )
    }
}

/// Ordered Merkle root for a block's transaction list (a separate domain
/// from the state tree). An odd node is promoted unchanged.
pub fn ordered_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return sha256(TX_TREE_DEFAULT_NAME.as_bytes());
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [a, b] => next.push(tx_node(a, b)),
                [a] => next.push(*a),
                _ => unreachable!(),
            }
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(entries: &[(Address, Hash)]) -> SparseTree {
        SparseTree::new(entries.iter().copied().collect())
    }

    #[test]
    fn empty_tree_has_the_named_default_root() {
        let empty = SparseTree::new(BTreeMap::new());
        assert_eq!(empty.root(), empty_root());
        assert_eq!(empty.root(), default_hash(0));
        // And it is not a zero hash.
        assert_ne!(empty.root(), [0u8; 32]);
        // A non-inclusion proof in the empty tree verifies.
        let p = empty.prove(&[1u8; 32]);
        assert!(!p.is_inclusion());
        assert!(p.verify(&empty.root()));
    }

    #[test]
    fn inclusion_and_non_inclusion() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let st = tree(&[(k1, [10u8; 32]), (k2, [20u8; 32])]);

        let p = st.prove(&k1);
        assert!(p.is_inclusion());
        assert_eq!(p.value, Some([10u8; 32]));
        assert!(p.verify(&st.root()));

        let missing = [3u8; 32];
        let np = st.prove(&missing);
        assert!(!np.is_inclusion());
        assert!(np.verify(&st.root()));

        // A proof for another root does not verify.
        let other = tree(&[(k1, [11u8; 32]), (k2, [20u8; 32])]);
        assert!(!p.verify(&other.root()));
        assert!(!np.verify(&other.root()));
    }

    #[test]
    fn adversarial_keys_exercise_deep_paths() {
        // Keys that differ only in the last bit force real siblings at depth 255.
        let k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k2[31] = 1;
        let tree = tree(&[(k1, [1u8; 32]), (k2, [2u8; 32])]);
        let p = tree.prove(&k1);
        assert!(p.verify(&tree.root()));
        let mut missing = [0u8; 32];
        missing[31] = 2;
        let np = tree.prove(&missing);
        assert!(!np.is_inclusion());
        assert!(np.verify(&tree.root()));
    }

    #[test]
    fn root_is_independent_of_insertion_order() {
        let entries = [
            ([5u8; 32], [50u8; 32]),
            ([1u8; 32], [10u8; 32]),
            ([9u8; 32], [90u8; 32]),
        ];
        let forward = tree(&entries);
        let mut reversed_entries = entries;
        reversed_entries.reverse();
        let reversed = tree(&reversed_entries);
        assert_eq!(forward.root(), reversed.root());
    }

    #[test]
    fn tampered_proof_fails() {
        let tree = tree(&[([1u8; 32], [10u8; 32])]);
        let mut p = tree.prove(&[1u8; 32]);
        p.value = Some([11u8; 32]);
        assert!(!p.verify(&tree.root()));
        let mut p2 = tree.prove(&[1u8; 32]);
        p2.siblings[0][0] ^= 1;
        assert!(!p2.verify(&tree.root()));
        let mut p3 = tree.prove(&[1u8; 32]);
        p3.siblings.pop();
        assert!(!p3.verify(&tree.root()));
    }

    #[test]
    fn proof_roundtrip_encoding() {
        let tree = tree(&[([1u8; 32], [10u8; 32])]);
        let p = tree.prove(&[1u8; 32]);
        let decoded = MerkleProof::decode(&p.encode()).unwrap();
        assert_eq!(decoded, p);
        assert!(decoded.verify(&tree.root()));
    }

    #[test]
    fn ordered_root_commits_to_order_and_emptiness() {
        assert_eq!(ordered_root(&[]), sha256(TX_TREE_DEFAULT_NAME.as_bytes()));
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(ordered_root(&[a, b]), ordered_root(&[b, a]));
        assert_ne!(ordered_root(&[a]), ordered_root(&[]));
        // Odd promotion is deterministic.
        assert_eq!(ordered_root(&[a]), a);
        assert_eq!(
            ordered_root(&[a, b, [3u8; 32]]),
            ordered_root(&[a, b, [3u8; 32]])
        );
    }
}
