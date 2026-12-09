//! Fondula v2 - a post-quantum chain core.
//!
//! M1 implements the core everything else is built on: accounts, ML-DSA-65
//! identities, a fixed binary transaction encoding, a sparse Merkle state
//! tree with inclusion and non-inclusion proofs, blocks, and 2/3 finality
//! over a witness set frozen at genesis.
//!
//! M2 ports the exchange: `order_place` / `order_cancel` transactions, an
//! APEX/USDC CLOB with escrow, settlement at the maker's price, a 0.3% taker
//! fee to the proposer, self-trade prevention and attributed fills. Resting
//! orders live inside accounts, so the state root commits to them.
//!
//! M3 adds a minimal multi-node layer (`net`): nodes pull blocks from the
//! peers listed on the command line over HTTP, re-validate them through the
//! ordinary block validation, gossip attestations over the existing ATTEST
//! domain, and apply fork choice (higher finalized height, then longer
//! chain). It is a canary, not a gossip network: there is no transaction
//! gossip, no slashing, and the witness set stays frozen.
//!
//! M4 adds the v1 migration: genesis may carry a frozen v1 snapshot, and a
//! `claim_v1` transaction moves one v1 account - proven once by its old
//! Ed25519 key - into the claimant's v2 account, exactly once.
//!
//! The chain id (`fondula-2`) is inside every transaction's signing domain,
//! so a transaction signed for one chain can never be replayed on another.
//!
//! Design invariants:
//! - No JSON is ever signed. Transactions have one canonical binary encoding.
//! - An address is a hash of a public key, never the key itself. The first
//!   spend publishes the key; that is documented, not hidden.
//! - A block is final only with attestations from at least 2/3 of the frozen
//!   witness set.
//! - The only classical signature check in v2 is a v1 claim's Ed25519 proof
//!   (`migration`): v1 keys are classical, and the funds move to a
//!   post-quantum account in the same transaction.

pub mod account;
pub mod asset;
pub mod block;
pub mod chain;
pub mod codec;
pub mod hex;
pub mod identity;
pub mod join;
pub mod merkle;
pub mod migration;
pub mod net;
pub mod order;
pub mod state;
pub mod tx;

mod error;

pub use account::Account;
pub use asset::Asset;
pub use block::{Attestation, Block, WitnessSet};
pub use chain::{Chain, GenesisConfig, Status};
pub use error::Error;
pub use identity::{Address, Identity};
pub use join::JoinLedger;
pub use migration::{MigrationSnapshot, MigrationState};
pub use order::{Fill, Order, OrderId, Side};
pub use state::State;
pub use tx::{SignedTx, Tx, TxKind};

use sha2::{Digest, Sha256};

/// A 32-byte hash (SHA-256) or a 32-byte account address.
pub type Hash = [u8; 32];

/// Result type used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// SHA-256 of a byte string.
pub(crate) fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Wall-clock time in unix seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
