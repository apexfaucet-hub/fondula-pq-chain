//! The one error type shared by the crate.

use crate::asset::Asset;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed or non-canonical bytes.
    Decode(&'static str),
    /// The ML-DSA signature does not verify over the canonical tx bytes.
    InvalidSignature,
    /// The public key in the envelope does not hash to the `from` address.
    AddressKeyMismatch,
    /// Unknown transaction kind byte.
    UnknownKind(u8),
    /// Unknown asset byte.
    UnknownAsset(u8),
    /// Unknown order side byte.
    UnknownSide(u8),
    /// A payload is malformed for its kind.
    BadPayload(&'static str),
    /// The transaction expired: `now > expiry`.
    Expired { expiry: u64, now: u64 },
    /// The account nonce is not the next expected nonce.
    NonceMismatch { expected: u64, got: u64 },
    /// The nonce cannot be incremented without wrapping.
    NonceOverflow,
    /// A chain id is malformed.
    BadChainId(&'static str),
    /// Bytes signed for one chain were presented to another.
    WrongChainId { expected: String, got: String },
    /// Fees must be paid in FEE.
    FeeAsset,
    /// The declared fee is below the chain base fee.
    FeeTooLow { required: u64, got: u64 },
    /// The sender cannot pay the fee; the tx is refused before execution.
    CannotPayFee { have: u64, need: u64 },
    /// The sender cannot cover the transfer amount.
    InsufficientFunds { asset: Asset, have: u64, need: u64 },
    /// A u64 balance would overflow.
    BalanceOverflow,
    /// An order notional (qty * price) does not fit in a u64.
    OrderOverflow,
    /// No such resting order, or it is not the sender's.
    OrderNotFound,
    /// An account already holds the maximum number of resting orders.
    TooManyOrders,
    /// A maker quote's escrow does not back its remaining quantity.
    EscrowMismatch,
    /// The taker side of a match cannot settle (would underflow or
    /// overflow); the whole transaction is aborted so an innocent maker's
    /// order is never removed for it.
    TakerCannotSettle,
    /// The taker could only have crossed its own orders; nothing rested.
    SelfCross,
    /// The genesis witness set must not be empty.
    EmptyWitnessSet,
    /// The same witness public key appears twice.
    DuplicateWitness,
    /// An attestation names a witness outside the frozen set.
    UnknownWitness,
    /// This witness already attested this exact block.
    AlreadyAttested,
    /// A witness may not go back to an earlier height (locking rule).
    WitnessLocked,
    /// No such block on the canonical chain.
    UnknownBlock,
    /// The block is already final.
    BlockAlreadyFinal,
    /// A block violates a structural rule; the message says which.
    BadBlock(&'static str),
    /// The block's tx root does not commit to its transactions.
    TxRootMismatch,
    /// The block's state root does not commit to the post-state.
    StateRootMismatch,
    /// A v1 migration claim was submitted to a chain with no snapshot.
    MigrationNotConfigured,
    /// The claim names a different snapshot root than genesis.
    MigrationRootMismatch,
    /// The v1 address is not in the migration snapshot.
    UnknownMigrationAccount,
    /// Everything in the v1 account has already been claimed.
    MigrationExhausted,
    /// The claim asks for more than remains unclaimed.
    MigrationOverClaim {
        apex_remaining: u64,
        usdc_remaining: u64,
    },
    /// The v1 Ed25519 signature does not verify over the claim message.
    InvalidV1Signature,
    /// The v1 public key does not derive the claimed v1 address.
    V1AddressMismatch,
    /// File or OS error, with context.
    Io(String),
    /// A key file is not 0600 (or stricter).
    KeyPermissions(String),
    /// A key or snapshot file is not owned by the user the node runs as.
    KeyOwnership(String),
    /// This address already received its one join grant.
    JoinAlreadyGranted,
    /// The daily join grant cap is reached.
    JoinDailyCap(u32),
    /// This node cannot grant: its key is not the genesis proposer's.
    JoinNotProposer,
    /// `--seed-book` cannot run: this node's key is not the genesis proposer's.
    SeedNotProposer,
    /// `--seed-book` cannot run: the proposer cannot fund the house quotes.
    SeedInsufficientFunds { asset: Asset, have: u64, need: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decode(m) => write!(f, "decode error: {m}"),
            Error::InvalidSignature => write!(f, "invalid ML-DSA signature"),
            Error::AddressKeyMismatch => {
                write!(
                    f,
                    "public key does not derive the transaction's from address"
                )
            }
            Error::UnknownKind(k) => write!(f, "unknown transaction kind {k}"),
            Error::UnknownAsset(a) => write!(f, "unknown asset code {a}"),
            Error::UnknownSide(s) => write!(f, "unknown order side {s}"),
            Error::BadPayload(m) => write!(f, "bad payload: {m}"),
            Error::Expired { expiry, now } => {
                write!(f, "transaction expired (expiry {expiry}, now {now})")
            }
            Error::NonceMismatch { expected, got } => {
                write!(f, "nonce mismatch: expected {expected}, got {got}")
            }
            Error::NonceOverflow => write!(f, "nonce would overflow u64"),
            Error::BadChainId(m) => write!(f, "bad chain id: {m}"),
            Error::WrongChainId { expected, got } => {
                write!(f, "wrong chain id: expected {expected}, got {got}")
            }
            Error::FeeAsset => write!(f, "fees must be paid in FEE"),
            Error::FeeTooLow { required, got } => {
                write!(f, "fee {got} is below the base fee {required}")
            }
            Error::CannotPayFee { have, need } => {
                write!(f, "cannot pay fee: have {have}, need {need}")
            }
            Error::InsufficientFunds { asset, have, need } => {
                write!(
                    f,
                    "insufficient {}: have {have}, need {need}",
                    asset.symbol()
                )
            }
            Error::BalanceOverflow => write!(f, "balance overflow"),
            Error::OrderOverflow => write!(f, "order notional overflows u64"),
            Error::OrderNotFound => write!(f, "no such resting order, or it is not yours"),
            Error::TooManyOrders => write!(f, "too many resting orders on one account"),
            Error::EscrowMismatch => write!(f, "order escrow does not back its quantity"),
            Error::TakerCannotSettle => write!(
                f,
                "the taker side of a match cannot settle; the transaction is aborted"
            ),
            Error::SelfCross => write!(f, "the taker could only have crossed its own orders"),
            Error::EmptyWitnessSet => write!(f, "the witness set must not be empty"),
            Error::DuplicateWitness => write!(f, "duplicate witness public key"),
            Error::UnknownWitness => write!(f, "attestation from a witness outside the frozen set"),
            Error::AlreadyAttested => write!(f, "witness already attested this block"),
            Error::WitnessLocked => {
                write!(f, "witness is locked on an earlier or conflicting block")
            }
            Error::UnknownBlock => write!(f, "unknown block"),
            Error::BlockAlreadyFinal => write!(f, "block is already final"),
            Error::BadBlock(m) => write!(f, "bad block: {m}"),
            Error::TxRootMismatch => write!(f, "tx root does not match the transactions"),
            Error::StateRootMismatch => write!(f, "state root does not match execution"),
            Error::MigrationNotConfigured => {
                write!(f, "this chain has no v1 migration snapshot")
            }
            Error::MigrationRootMismatch => {
                write!(f, "snapshot root does not match genesis")
            }
            Error::UnknownMigrationAccount => {
                write!(f, "v1 address is not in the migration snapshot")
            }
            Error::MigrationExhausted => write!(f, "the v1 account has nothing left to claim"),
            Error::MigrationOverClaim {
                apex_remaining,
                usdc_remaining,
            } => write!(
                f,
                "claim exceeds what remains (APEX {apex_remaining}, USDC {usdc_remaining})"
            ),
            Error::InvalidV1Signature => write!(f, "invalid v1 Ed25519 claim signature"),
            Error::V1AddressMismatch => {
                write!(f, "v1 public key does not derive the claimed v1 address")
            }
            Error::Io(m) => write!(f, "io error: {m}"),
            Error::KeyPermissions(m) => write!(f, "key permissions: {m}"),
            Error::KeyOwnership(m) => write!(f, "key ownership: {m}"),
            Error::JoinAlreadyGranted => {
                write!(f, "join: this address already received its grant")
            }
            Error::JoinDailyCap(cap) => write!(f, "join: daily grant cap reached ({cap})"),
            Error::JoinNotProposer => {
                write!(f, "join: this node's key is not the genesis proposer")
            }
            Error::SeedNotProposer => {
                write!(f, "seed book: this node's key is not the genesis proposer")
            }
            Error::SeedInsufficientFunds { asset, have, need } => write!(
                f,
                "seed book: proposer lacks {}: have {have}, need {need}",
                asset.symbol()
            ),
        }
    }
}

impl std::error::Error for Error {}
