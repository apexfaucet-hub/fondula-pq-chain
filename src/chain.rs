//! The chain: genesis, the canonical block sequence, finality, and account
//! proofs against the finalized root.
//!
//! The chain id, base fee and witness set are genesis parameters and are
//! committed into every block header (hence into the genesis hash). The chain
//! id is also inside the transaction and attestation signing domains.
//!
//! M1 runs one canonical chain per node: a block must extend the tip. Fork
//! choice lives above this type - a node replays the winning peer chain from
//! genesis and replaces its chain (see `net.rs` and `main.rs`) - and finality
//! is 2/3 of the witness set frozen at genesis. A witness is locked to the
//! highest block it attested: it can only attest strictly higher heights
//! afterwards.
//!
//! What this does not claim:
//! - **Expiry uses the block's timestamp, not a trusted clock.** The
//!   proposer declares `block.ts`, but a block is refused unless
//!   `prev.ts <= block.ts <= now + MAX_BLOCK_TS_DRIFT` against this node's
//!   own clock ([`MAX_BLOCK_TS_DRIFT`]). Within that window the proposer
//!   still chooses the exact second, so expiry granularity is a proposer
//!   choice; it cannot be moved hours into the future to execute expired
//!   transactions. Wall-clock policy for submission stays with the client.
//! - **Locks are local.** The per-witness lock lives in this process's
//!   memory, is not persisted and not shared: two nodes can see different
//!   attestations. They are carried across a reorg in one process but lost on
//!   restart.
//! - **Slashing is deferred.** The witness set is frozen in v2.0; there is no
//!   punishment for equivocation, which is exactly why the set cannot rotate.
//!
//! The proposer is authorised: a block must be proposed by the genesis
//! proposer, who must be a member of the witness set, so fees cannot be
//! redirected to an arbitrary account.

use crate::account::Account;
use crate::block::{Attestation, Block, WitnessSet};
use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::identity::{Address, Identity};
use crate::merkle::{self, MerkleProof, SparseTree};
use crate::migration::MigrationSnapshot;
use crate::order::Fill;
use crate::state::State;
use crate::tx::{validate_chain_id, FeeSchedule, SignedTx};
use crate::{unix_now, Error, Hash, Result};
use std::collections::BTreeMap;

/// Maximum distance a block's self-declared timestamp may be ahead of this
/// node's clock. Expiry is checked against the block timestamp, so without
/// this bound a proposer could declare a far-future time and execute
/// transactions long after they expired.
pub const MAX_BLOCK_TS_DRIFT: u64 = 120;

/// Everything a chain needs to start. Fixed at genesis; the witness set it
/// carries is frozen for the life of the chain.
#[derive(Clone, Debug)]
pub struct GenesisConfig {
    /// Chain id: inside tx, attestation and block hash domains.
    pub chain_id: String,
    pub timestamp: u64,
    pub base_fee: u64,
    /// Price per byte of the encoded tx envelope; part of the genesis hash.
    pub fee_per_byte: u64,
    /// The only authorised block proposer; must be a witness.
    pub proposer: Address,
    pub witness_public_keys: Vec<Vec<u8>>,
    pub accounts: BTreeMap<Address, Account>,
    /// The frozen v1 snapshot this chain migrates, if any. Its root is what a
    /// `claim_v1` transaction must name; the accounts seed the migration
    /// ledger in genesis state.
    pub migration: Option<MigrationSnapshot>,
}

impl GenesisConfig {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"FNDGEN2");
        e.bytes(self.chain_id.as_bytes());
        e.u64(self.timestamp);
        e.u64(self.base_fee);
        e.u64(self.fee_per_byte);
        e.fixed(&self.proposer);
        e.u32(self.witness_public_keys.len() as u32);
        for key in &self.witness_public_keys {
            e.bytes(key);
        }
        match &self.migration {
            Some(snapshot) => {
                e.u8(1);
                snapshot.encode(&mut e);
            }
            None => e.u8(0),
        }
        e.bytes(&State::from_accounts(self.accounts.clone()).encode());
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<GenesisConfig> {
        let mut d = Decoder::new(bytes, b"FNDGEN2")?;
        let chain_id = String::from_utf8(d.bytes(64)?.to_vec())
            .map_err(|_| Error::Decode("chain id is not utf-8"))?;
        validate_chain_id(&chain_id)?;
        let timestamp = d.u64()?;
        let base_fee = d.u64()?;
        let fee_per_byte = d.u64()?;
        let proposer = d.array32()?;
        let witness_count = d.u32()?;
        if witness_count > 4096 {
            return Err(Error::Decode("too many witnesses"));
        }
        let mut witness_public_keys = Vec::with_capacity(witness_count as usize);
        for _ in 0..witness_count {
            witness_public_keys.push(d.bytes(4096)?.to_vec());
        }
        let migration = match d.u8()? {
            0 => None,
            1 => Some(MigrationSnapshot::decode(&mut d)?),
            _ => return Err(Error::Decode("bad migration flag")),
        };
        let state_bytes = d.bytes(64 * 1024 * 1024)?;
        let accounts = State::decode(state_bytes)?.accounts;
        d.finish()?;
        Ok(GenesisConfig {
            chain_id,
            timestamp,
            base_fee,
            fee_per_byte,
            proposer,
            witness_public_keys,
            accounts,
            migration,
        })
    }
}

/// Point-in-time view of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub chain_id: String,
    pub height: u64,
    pub finalized_height: u64,
    pub tip_hash: Hash,
    pub state_root: Hash,
    pub finalized_state_root: Hash,
    pub base_fee: u64,
    pub fee_per_byte: u64,
}

impl Status {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"chainId\":\"{}\",\"height\":{},\"finalizedHeight\":{},\"tipHash\":\"{}\",\"stateRoot\":\"{}\",\"finalizedStateRoot\":\"{}\",\"baseFee\":{},\"feePerByte\":{}}}",
            self.chain_id,
            self.height,
            self.finalized_height,
            hex::encode(&self.tip_hash),
            hex::encode(&self.state_root),
            hex::encode(&self.finalized_state_root),
            self.base_fee,
            self.fee_per_byte
        )
    }
}

/// One canonical chain held by a node.
pub struct Chain {
    chain_id: String,
    witness_set: WitnessSet,
    base_fee: u64,
    fee_per_byte: u64,
    proposer: Address,
    /// Contiguous from height 0: `blocks[h].height == h`.
    blocks: Vec<Block>,
    /// `states[h]` is the state after block `h`.
    states: Vec<State>,
    finalized_height: u64,
    /// Per-witness lock: highest (height, block hash) attested.
    locks: BTreeMap<Address, (u64, Hash)>,
    /// Accepted but not yet included transactions.
    pending: Vec<SignedTx>,
    /// Every settled fill on this canonical chain, in block order. Rebuilt
    /// by replay, never trusted from disk.
    fills: Vec<Fill>,
}

impl std::fmt::Debug for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain")
            .field("chain_id", &self.chain_id)
            .field("height", &self.height())
            .field("finalized_height", &self.finalized_height)
            .finish_non_exhaustive()
    }
}

impl Chain {
    /// Start a chain from its genesis configuration. The chain id is
    /// validated and the proposer must be a witness.
    pub fn genesis(config: GenesisConfig) -> Result<Chain> {
        validate_chain_id(&config.chain_id)?;
        let witness_set = WitnessSet::new(config.witness_public_keys)?;
        if !witness_set.contains(&config.proposer) {
            return Err(Error::BadBlock("genesis proposer must be a witness"));
        }
        let state = State::from_genesis(config.accounts, config.migration.as_ref());
        let genesis = Block {
            chain_id: config.chain_id.clone(),
            height: 0,
            prev: [0u8; 32],
            ts: config.timestamp,
            tx_root: merkle::ordered_root(&[]),
            state_root: state.state_root(),
            proposer: config.proposer,
            base_fee: config.base_fee,
            fee_per_byte: config.fee_per_byte,
            witness_root: witness_set.root(),
            proposer_signature: Vec::new(),
            attestations: Vec::new(),
            txs: Vec::new(),
        };
        Ok(Chain {
            chain_id: config.chain_id,
            witness_set,
            base_fee: config.base_fee,
            fee_per_byte: config.fee_per_byte,
            proposer: config.proposer,
            blocks: vec![genesis],
            states: vec![state],
            finalized_height: 0,
            locks: BTreeMap::new(),
            pending: Vec::new(),
            fills: Vec::new(),
        })
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn witness_set(&self) -> &WitnessSet {
        &self.witness_set
    }

    pub fn base_fee(&self) -> u64 {
        self.base_fee
    }

    pub fn fee_per_byte(&self) -> u64 {
        self.fee_per_byte
    }

    /// The genesis fee schedule: base plus per byte of the encoded envelope.
    pub fn fee_schedule(&self) -> FeeSchedule {
        FeeSchedule::new(self.base_fee, self.fee_per_byte)
    }

    /// Root of the v1 migration snapshot, when this chain migrates v1.
    pub fn migration_root(&self) -> Option<Hash> {
        self.state()
            .migration
            .as_ref()
            .map(|migration| migration.snapshot_root)
    }

    /// The only authorised proposer.
    pub fn proposer(&self) -> Address {
        self.proposer
    }

    pub fn height(&self) -> u64 {
        self.tip().height
    }

    pub fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("genesis is always present")
    }

    pub fn state(&self) -> &State {
        self.states.last().expect("genesis is always present")
    }

    /// State as of the last finalized block. Proofs handed out to clients are
    /// always generated against this, never against the un-finalized tip.
    pub fn finalized_state(&self) -> &State {
        &self.states[self.finalized_height as usize]
    }

    pub fn block(&self, height: u64) -> Option<&Block> {
        self.blocks.get(height as usize)
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn finalized_hash(&self) -> Hash {
        self.blocks[self.finalized_height as usize].hash()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Settled fills on the canonical chain, oldest first.
    pub fn fills(&self) -> &[Fill] {
        &self.fills
    }

    pub fn status(&self) -> Status {
        Status {
            chain_id: self.chain_id.clone(),
            height: self.height(),
            finalized_height: self.finalized_height,
            tip_hash: self.tip().hash(),
            state_root: self.state().state_root(),
            finalized_state_root: self.finalized_state().state_root(),
            base_fee: self.base_fee,
            fee_per_byte: self.fee_per_byte,
        }
    }

    /// Accept a transaction into the mempool after full validation against
    /// the state with the current pending txs applied. Returns its hash.
    pub fn submit(&mut self, signed: SignedTx) -> Result<Hash> {
        if self
            .pending
            .iter()
            .any(|t| t.hash(&self.chain_id) == signed.hash(&self.chain_id))
        {
            return Err(Error::BadPayload("duplicate pending transaction"));
        }
        let now = unix_now();
        self.refresh_pending(now);
        let proposer = self.proposer;
        let chain_id = self.chain_id.clone();
        let mut scratch = self.state().clone();
        for pending in &self.pending {
            scratch.execute(pending, now, self.fee_schedule(), &proposer, &chain_id)?;
        }
        scratch.execute(&signed, now, self.fee_schedule(), &proposer, &chain_id)?;
        let hash = signed.hash(&chain_id);
        self.pending.push(signed);
        Ok(hash)
    }

    /// Drop pending txs that are no longer valid (expired, nonce taken, ...).
    fn refresh_pending(&mut self, now: u64) {
        let proposer = self.proposer;
        let chain_id = self.chain_id.clone();
        let mut scratch = self.state().clone();
        let mut kept = Vec::new();
        for signed in std::mem::take(&mut self.pending) {
            if scratch
                .execute(&signed, now, self.fee_schedule(), &proposer, &chain_id)
                .is_ok()
            {
                kept.push(signed);
            }
        }
        self.pending = kept;
    }

    /// Build a block from the mempool without appending it, signed by the
    /// proposer key. Txs that no longer execute are dropped, not included.
    pub fn build_block(&mut self, proposer: &Identity, ts: u64) -> Result<Block> {
        // The timestamp must not go backwards, and must stay within the
        // drift window every node enforces on apply.
        let max_ts = unix_now()
            .saturating_add(MAX_BLOCK_TS_DRIFT)
            .max(self.tip().ts);
        let ts = ts.clamp(self.tip().ts, max_ts);
        let mut scratch = self.state().clone();
        let mut included = Vec::new();
        let mut deferred = Vec::new();
        for signed in std::mem::take(&mut self.pending) {
            if scratch
                .execute(
                    &signed,
                    ts,
                    self.fee_schedule(),
                    &proposer.address(),
                    &self.chain_id,
                )
                .is_ok()
            {
                if included.len() < crate::block::MAX_TXS_PER_BLOCK as usize {
                    included.push(signed);
                } else {
                    // Valid, but this block is full: keep it for the next one.
                    deferred.push(signed);
                }
            }
        }
        self.pending = deferred;
        let tx_root = merkle::ordered_root(
            &included
                .iter()
                .map(|t| t.hash(&self.chain_id))
                .collect::<Vec<_>>(),
        );
        let state_root = scratch.state_root();
        let mut block = Block {
            chain_id: self.chain_id.clone(),
            height: self.tip().height + 1,
            prev: self.tip().hash(),
            ts,
            tx_root,
            state_root,
            proposer: proposer.address(),
            base_fee: self.base_fee,
            fee_per_byte: self.fee_per_byte,
            witness_root: self.witness_set.root(),
            proposer_signature: Vec::new(),
            attestations: Vec::new(),
            txs: included,
        };
        block.sign_proposer(proposer);
        Ok(block)
    }

    /// Build, validate and append a block from the mempool. The block is not
    /// final until witnesses attest it.
    pub fn produce_block(&mut self, proposer: &Identity, ts: u64) -> Result<Block> {
        let block = self.build_block(proposer, ts)?;
        self.apply_block(block.clone())?;
        Ok(block)
    }

    /// Validate and append a block that extends the tip. Checks the chain id,
    /// the authorised proposer, the genesis parameters, both committed roots,
    /// and re-executes every transaction.
    pub fn apply_block(&mut self, block: Block) -> Result<()> {
        if block.chain_id != self.chain_id {
            return Err(Error::WrongChainId {
                expected: self.chain_id.clone(),
                got: block.chain_id,
            });
        }
        let tip = self.blocks.last().expect("genesis is always present");
        if block.height != tip.height + 1 {
            return Err(Error::BadBlock("height must be tip + 1"));
        }
        if block.prev != tip.hash() {
            return Err(Error::BadBlock("prev hash mismatch"));
        }
        if block.ts < tip.ts {
            return Err(Error::BadBlock("timestamp went backwards"));
        }
        // Expiry is checked against the block timestamp, so the timestamp
        // itself is bounded by this node's clock: a proposer cannot declare a
        // far-future time and execute expired transactions.
        if block.ts > unix_now().saturating_add(MAX_BLOCK_TS_DRIFT) {
            return Err(Error::BadBlock("timestamp is too far in the future"));
        }
        // Cheap structural DoS limits before any signature or execution.
        block.check_limits(self.witness_set.len())?;
        // Authorise the proposer before executing anything: fees are paid to
        // this address, so an arbitrary proposer would redirect them.
        if block.proposer != self.proposer {
            return Err(Error::BadBlock("unexpected proposer"));
        }
        if !self.witness_set.contains(&block.proposer) {
            return Err(Error::BadBlock("proposer is not a witness"));
        }
        // The proposer must actually hold its key: an address alone is not
        // authorisation to build a chain.
        let proposer_key = self
            .witness_set
            .public_key(&block.proposer)
            .expect("checked above");
        if !crate::identity::verify(
            proposer_key,
            &crate::block::propose_message(&self.chain_id, &block.hash()),
            &block.proposer_signature,
        ) {
            return Err(Error::BadBlock("proposer signature does not verify"));
        }
        if block.base_fee != self.base_fee {
            return Err(Error::BadBlock("base fee does not match genesis"));
        }
        if block.fee_per_byte != self.fee_per_byte {
            return Err(Error::BadBlock("fee per byte does not match genesis"));
        }
        if block.witness_root != self.witness_set.root() {
            return Err(Error::BadBlock("witness root does not match genesis"));
        }
        if block.tx_root != merkle::ordered_root(&block.tx_hashes()) {
            return Err(Error::TxRootMismatch);
        }

        let mut state = tip_state(&self.states);
        let mut block_fills = Vec::new();
        for signed in &block.txs {
            let executed = state.execute(
                signed,
                block.ts,
                self.fee_schedule(),
                &block.proposer,
                &self.chain_id,
            )?;
            for mut fill in executed.fills {
                fill.height = block.height;
                block_fills.push(fill);
            }
        }
        if state.state_root() != block.state_root {
            return Err(Error::StateRootMismatch);
        }

        let included = block.tx_hashes();
        self.pending
            .retain(|t| !included.contains(&t.hash(&self.chain_id)));
        self.blocks.push(block);
        self.states.push(state);
        self.fills.extend(block_fills);
        if !self.pending.is_empty() {
            self.refresh_pending(unix_now());
        }
        self.try_finalize();
        Ok(())
    }

    /// A witness signs the block at `height`. Returns true if this attestation
    /// pushed the block over the 2/3 threshold.
    pub fn attest(&mut self, witness: &Identity, height: u64) -> Result<bool> {
        let address = witness.address();
        if !self.witness_set.contains(&address) {
            return Err(Error::UnknownWitness);
        }
        if height <= self.finalized_height {
            return Err(Error::BlockAlreadyFinal);
        }
        let hash = self
            .blocks
            .get(height as usize)
            .ok_or(Error::UnknownBlock)?
            .hash();
        if let Some((locked_height, locked_hash)) = self.locks.get(&address).copied() {
            if locked_height == height && locked_hash == hash {
                return Err(Error::AlreadyAttested);
            }
            if locked_height >= height {
                return Err(Error::WitnessLocked);
            }
        }
        let attestation = Attestation {
            witness: address,
            signature: witness.sign(&crate::block::attest_message(&self.chain_id, height, &hash)),
        };
        self.add_attestation(height, attestation)
    }

    /// Accept an attestation signed elsewhere (for example received from a
    /// peer). The signature is checked against the frozen witness set and the
    /// local lock rule before it is stored. Returns true if it pushed the block
    /// over the 2/3 threshold.
    pub fn add_attestation(&mut self, height: u64, attestation: Attestation) -> Result<bool> {
        let address = attestation.witness;
        if !self.witness_set.contains(&address) {
            return Err(Error::UnknownWitness);
        }
        if height <= self.finalized_height {
            return Err(Error::BlockAlreadyFinal);
        }
        let hash = self
            .blocks
            .get(height as usize)
            .ok_or(Error::UnknownBlock)?
            .hash();
        if let Some((locked_height, locked_hash)) = self.locks.get(&address).copied() {
            if locked_height == height && locked_hash == hash {
                return Err(Error::AlreadyAttested);
            }
            if locked_height >= height {
                return Err(Error::WitnessLocked);
            }
        }
        if !self
            .witness_set
            .attestation_valid(&self.chain_id, &attestation, height, &hash)
        {
            return Err(Error::InvalidSignature);
        }
        // A witness counts once even if the local lock map was lost
        // (restart). Only a *valid* existing attestation is a duplicate: a
        // forged one must not suppress this valid one.
        let block = self
            .blocks
            .get(height as usize)
            .ok_or(Error::UnknownBlock)?;
        if block.attestations.iter().any(|a| {
            a.witness == address
                && self
                    .witness_set
                    .attestation_valid(&self.chain_id, a, height, &hash)
        }) {
            return Err(Error::AlreadyAttested);
        }
        let block = self
            .blocks
            .get_mut(height as usize)
            .ok_or(Error::UnknownBlock)?;
        block.attestations.push(attestation);
        self.locks.insert(address, (height, hash));
        let before = self.finalized_height;
        self.try_finalize();
        Ok(self.finalized_height > before)
    }

    /// Fork choice between two validated chains: the higher finalized height
    /// wins; on a tie the longer chain wins. Ties keep the current chain.
    ///
    /// A candidate is refused if it conflicts with the other chain's
    /// finalized prefix (at that height it must contain the same block): a
    /// node never reorgs away from a block it has finalized.
    pub fn wins_fork_choice_over(&self, other: &Chain) -> bool {
        let shared = other.finalized_height as usize;
        if let Some(block) = self.blocks.get(shared) {
            if block.hash() != other.finalized_hash() {
                return false;
            }
        }
        (self.finalized_height, self.height()) > (other.finalized_height, other.height())
    }

    /// Accepted but not yet included transactions.
    pub fn pending(&self) -> &[SignedTx] {
        &self.pending
    }

    /// Carry this node's witness locks into a chain that replaced the current
    /// one through fork choice. Locks are local and never shared, but keeping
    /// the highest one avoids signing a conflicting block at an attested
    /// height.
    pub fn inherit_locks_from(&mut self, other: &Chain) {
        for (address, lock) in &other.locks {
            self.locks
                .entry(*address)
                .and_modify(|mine| {
                    if lock.0 > mine.0 {
                        *mine = *lock;
                    }
                })
                .or_insert(*lock);
        }
    }

    /// Finalize every consecutive block that has reached 2/3 attestations.
    pub fn try_finalize(&mut self) -> u64 {
        loop {
            let next = (self.finalized_height + 1) as usize;
            let Some(block) = self.blocks.get(next) else {
                break;
            };
            let hash = block.hash();
            let height = block.height;
            if self
                .witness_set
                .is_final(&self.chain_id, height, &hash, &block.attestations)
            {
                self.finalized_height = height;
            } else {
                break;
            }
        }
        self.finalized_height
    }

    /// Inclusion or non-inclusion proof of an account against the finalized
    /// root: (finalized height, root, proof).
    pub fn finalized_account_proof(&self, address: &Address) -> (u64, Hash, MerkleProof) {
        let state = self.finalized_state();
        let tree = SparseTree::new(state.leaves());
        let proof = tree.prove(address);
        (self.finalized_height, tree.root(), proof)
    }

    /// Account as of the finalized state.
    pub fn finalized_account(&self, address: &Address) -> Option<&Account> {
        self.finalized_state().account(address)
    }
}

fn tip_state(states: &[State]) -> State {
    states.last().expect("genesis is always present").clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::Asset;
    use crate::tx::Tx;

    fn identity(seed: u8) -> Identity {
        Identity::from_seed(&[seed; 32])
    }

    fn funded(identity: &Identity, apex: u64, fee: u64) -> (Address, Account) {
        let mut account = Account::new(0);
        account.credit(Asset::Apex, apex).unwrap();
        account.credit(Asset::Fee, fee).unwrap();
        (identity.address(), account)
    }

    fn config(
        chain_id: &str,
        base_fee: u64,
        witnesses: &[Identity],
        sender: &Identity,
    ) -> GenesisConfig {
        let mut accounts = BTreeMap::new();
        let (address, account) = funded(sender, 1_000, 100);
        accounts.insert(address, account);
        GenesisConfig {
            chain_id: chain_id.to_string(),
            timestamp: 100,
            base_fee,
            fee_per_byte: 0,
            proposer: witnesses[0].address(),
            witness_public_keys: witnesses.iter().map(|w| w.public_key()).collect(),
            accounts,
            migration: None,
        }
    }

    fn witnesses() -> Vec<Identity> {
        (0..3).map(|i| identity(20 + i)).collect()
    }

    fn test_chain() -> (Chain, Vec<Identity>) {
        let witnesses = witnesses();
        let sender = identity(1);
        (
            Chain::genesis(config("fondula-2", 1, &witnesses, &sender)).unwrap(),
            witnesses,
        )
    }

    #[test]
    fn block_finalizes_only_at_two_thirds() {
        let (mut chain, witnesses) = test_chain();
        let block = chain.produce_block(&witnesses[0], 101).unwrap();
        let height = block.height;
        assert_eq!(chain.finalized_height(), 0);

        // 1 of 3: not final.
        assert!(!chain.attest(&witnesses[0], height).unwrap());
        assert_eq!(chain.finalized_height(), 0);

        // A duplicate attestation is refused and does not count twice.
        assert_eq!(
            chain.attest(&witnesses[0], height).unwrap_err(),
            Error::AlreadyAttested
        );

        // 2 of 3: final.
        assert!(chain.attest(&witnesses[1], height).unwrap());
        assert_eq!(chain.finalized_height(), height);

        // A non-witness cannot attest.
        let outsider = identity(99);
        assert_eq!(
            chain.attest(&outsider, height).unwrap_err(),
            Error::UnknownWitness
        );
    }

    #[test]
    fn chain_id_separates_chains() {
        let witnesses = witnesses();
        let sender = identity(1);
        let mut a = Chain::genesis(config("fondula-2", 1, &witnesses, &sender)).unwrap();
        let mut b = Chain::genesis(config("fondula-3", 1, &witnesses, &sender)).unwrap();
        assert_ne!(
            a.tip().hash(),
            b.tip().hash(),
            "genesis differs by chain id"
        );
        assert_eq!(a.status().chain_id, "fondula-2");
        assert_eq!(b.status().chain_id, "fondula-3");

        // A transaction signed for A is refused by B...
        let tx = Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 5, 0, u64::MAX, 1);
        let signed_a = SignedTx::sign(tx.clone(), &sender, a.chain_id());
        // ...at the wire boundary (decode) and at execution (signature domain).
        let wire_a = signed_a.encode(a.chain_id());
        assert_eq!(
            SignedTx::decode(&wire_a, b.chain_id()).unwrap_err(),
            Error::WrongChainId {
                expected: "fondula-3".to_string(),
                got: "fondula-2".to_string()
            }
        );
        a.submit(signed_a.clone()).unwrap();
        assert_eq!(b.submit(signed_a).unwrap_err(), Error::InvalidSignature);
        // B accepts the same intent signed for B.
        let signed_b = SignedTx::sign(tx, &sender, b.chain_id());
        b.submit(signed_b).unwrap();

        // Attestations do not cross chains either.
        let block_a = a.produce_block(&witnesses[0], 200).unwrap();
        let mut block_b = b.build_block(&witnesses[0], 200).unwrap();
        assert_ne!(block_a.hash(), block_b.hash());
        a.attest(&witnesses[0], 1).unwrap();
        a.attest(&witnesses[1], 1).unwrap();
        assert_eq!(a.finalized_height(), 1);
        // Graft A's (valid for A) attestations onto B's block: they must not count.
        block_b.attestations = a.block(1).unwrap().attestations.clone();
        b.apply_block(block_b).unwrap();
        assert_eq!(
            b.finalized_height(),
            0,
            "foreign attestations must not count"
        );
        // B finalizes with its own witnesses.
        b.attest(&witnesses[0], 1).unwrap();
        assert!(b.attest(&witnesses[1], 1).unwrap());
        assert_eq!(b.finalized_height(), 1);
    }

    #[test]
    fn genesis_hash_commits_to_witness_set_and_base_fee() {
        let witnesses = witnesses();
        let sender = identity(1);
        let h = |cfg: GenesisConfig| Chain::genesis(cfg).unwrap().blocks()[0].hash();

        let base = h(config("fondula-2", 1, &witnesses, &sender));
        assert_ne!(
            base,
            h(config("fondula-2", 2, &witnesses, &sender)),
            "base fee"
        );
        assert_ne!(
            base,
            h(config("fondula-2", 1, &witnesses[..2], &sender)),
            "witness set"
        );
        assert_ne!(
            base,
            h(config("fondula-3", 1, &witnesses, &sender)),
            "chain id"
        );
        let mut per_byte = config("fondula-2", 1, &witnesses, &sender);
        per_byte.fee_per_byte = 3;
        assert_ne!(base, h(per_byte), "fee per byte");

        // The genesis block carries them explicitly too.
        let chain = Chain::genesis(config("fondula-2", 7, &witnesses, &sender)).unwrap();
        assert_eq!(chain.tip().base_fee, 7);
        assert_eq!(chain.tip().fee_per_byte, 0);
        assert_eq!(chain.tip().witness_root, chain.witness_set().root());
    }

    #[test]
    fn proposer_is_authorised_and_fees_cannot_be_redirected() {
        let (mut chain, witnesses) = test_chain();
        let stranger = identity(42);

        // A stranger proposes: refused before execution.
        let block = chain.build_block(&stranger, 101).unwrap();
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("unexpected proposer")
        );

        // Another witness is still not the authorised proposer.
        let block = chain.build_block(&witnesses[1], 101).unwrap();
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("unexpected proposer")
        );

        // The authorised proposer works.
        chain.produce_block(&witnesses[0], 101).unwrap();

        // Genesis refuses a proposer outside the witness set.
        let mut cfg = config("fondula-2", 1, &witnesses, &identity(1));
        cfg.proposer = stranger.address();
        assert_eq!(
            Chain::genesis(cfg).unwrap_err(),
            Error::BadBlock("genesis proposer must be a witness")
        );
    }

    #[test]
    fn per_byte_fee_is_enforced_by_the_chain() {
        let witnesses = witnesses();
        let sender = identity(1);
        let mut accounts = BTreeMap::new();
        let (address, account) = funded(&sender, 1_000, 1_000_000);
        accounts.insert(address, account);
        let config = GenesisConfig {
            chain_id: "fondula-2".to_string(),
            timestamp: 100,
            base_fee: 1,
            fee_per_byte: 2,
            proposer: witnesses[0].address(),
            witness_public_keys: witnesses.iter().map(|w| w.public_key()).collect(),
            accounts,
            migration: None,
        };
        let mut chain = Chain::genesis(config).unwrap();
        let fees = chain.fee_schedule();
        assert_eq!((fees.base, fees.per_byte), (1, 2));

        let tx = Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 5, 0, u64::MAX, 0);
        let mut signed = SignedTx::sign(tx, &sender, chain.chain_id());
        let required = fees.minimum(&signed, chain.chain_id());
        assert!(required > fees.base, "the envelope's bytes are priced");
        assert_eq!(
            chain.submit(signed.clone()).unwrap_err(),
            Error::FeeTooLow { required, got: 0 }
        );

        signed.tx.fee_amount = required;
        let signed = SignedTx::sign(signed.tx, &sender, chain.chain_id());
        chain.submit(signed).unwrap();
        chain.produce_block(&witnesses[0], 101).unwrap();
        assert_eq!(
            chain.state().balance(&witnesses[0].address(), Asset::Fee),
            required
        );
    }

    #[test]
    fn block_timestamp_is_bounded_by_the_node_clock() {
        let (mut chain, witnesses) = test_chain();

        // A far-future request is clamped into the drift window on build...
        let block = chain
            .build_block(&witnesses[0], unix_now() + MAX_BLOCK_TS_DRIFT + 1_000)
            .unwrap();
        assert!(block.ts <= unix_now() + MAX_BLOCK_TS_DRIFT);
        // ...and at the boundary the block is accepted.
        chain.apply_block(block.clone()).unwrap();

        // A block stamped far in the future is refused, even if re-signed.
        let mut block = chain.build_block(&witnesses[0], 0).unwrap();
        block.ts = unix_now() + MAX_BLOCK_TS_DRIFT + 600;
        block.sign_proposer(&witnesses[0]);
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("timestamp is too far in the future")
        );
    }

    #[test]
    fn block_caps_are_enforced_on_apply() {
        let (mut chain, witnesses) = test_chain();
        let dummy = |w: &Identity| Attestation {
            witness: w.address(),
            signature: Vec::new(),
        };

        // Exactly one attestation per witness is structurally fine...
        let mut block = chain.build_block(&witnesses[0], 101).unwrap();
        block.attestations = witnesses.iter().map(dummy).collect();
        chain.apply_block(block).unwrap();

        // ...one more is refused before anything runs.
        let mut block = chain.build_block(&witnesses[0], 102).unwrap();
        block.attestations = witnesses.iter().map(dummy).collect();
        block.attestations.push(dummy(&witnesses[0]));
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("more attestations than witnesses")
        );

        // The tx cap is checked before execution: an over-full block is
        // refused even though none of its txs would execute.
        let sender = identity(1);
        let signed = SignedTx::sign(
            Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 1, 0, u64::MAX, 1),
            &sender,
            chain.chain_id(),
        );
        let mut block = chain.build_block(&witnesses[0], 103).unwrap();
        block.txs = vec![signed; crate::block::MAX_TXS_PER_BLOCK as usize + 1];
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("too many transactions")
        );
    }

    #[test]
    fn proofs_follow_finality_not_the_tip() {
        let (mut chain, witnesses) = test_chain();
        let sender = identity(1);
        let recipient = identity(2);
        let tx = Tx::transfer(
            sender.address(),
            recipient.address(),
            Asset::Apex,
            10,
            0,
            u64::MAX,
            1,
        );
        chain
            .submit(SignedTx::sign(tx, &sender, chain.chain_id()))
            .unwrap();
        let block = chain.produce_block(&witnesses[0], 102).unwrap();
        assert_eq!(block.txs.len(), 1);

        // The tip has the transfer, but it is not final: the finalized view
        // must still prove non-inclusion of the recipient.
        let (height, root, proof) = chain.finalized_account_proof(&recipient.address());
        assert_eq!(height, 0);
        assert!(!proof.is_inclusion());
        assert!(proof.verify(&root));
        assert_eq!(root, chain.blocks()[0].state_root);

        // After 2/3 attestations the same query proves inclusion.
        chain.attest(&witnesses[0], block.height).unwrap();
        chain.attest(&witnesses[1], block.height).unwrap();
        let (height, root, proof) = chain.finalized_account_proof(&recipient.address());
        assert_eq!(height, block.height);
        assert!(proof.is_inclusion());
        assert!(proof.verify(&root));
        assert_eq!(root, block.state_root);
        assert_eq!(
            chain.finalized_account(&recipient.address()).unwrap().nonce,
            0
        );
        assert_eq!(
            chain
                .finalized_account(&recipient.address())
                .unwrap()
                .balance(Asset::Apex),
            10
        );
    }

    #[test]
    fn fills_are_recorded_with_their_block_height() {
        use crate::order::Side;

        let witnesses = witnesses();
        let maker = identity(30);
        let taker = identity(31);
        let mut accounts = BTreeMap::new();
        let mut maker_account = Account::new(0);
        maker_account.credit(Asset::Apex, 1_000).unwrap();
        maker_account.credit(Asset::Fee, 100).unwrap();
        let mut taker_account = Account::new(0);
        taker_account.credit(Asset::Usdc, 1_000_000).unwrap();
        taker_account.credit(Asset::Fee, 100).unwrap();
        accounts.insert(maker.address(), maker_account);
        accounts.insert(taker.address(), taker_account);
        let config = GenesisConfig {
            chain_id: "fondula-2".to_string(),
            timestamp: 100,
            base_fee: 1,
            fee_per_byte: 0,
            proposer: witnesses[0].address(),
            witness_public_keys: witnesses.iter().map(|w| w.public_key()).collect(),
            accounts,
            migration: None,
        };
        let mut chain = Chain::genesis(config).unwrap();

        let ask = SignedTx::sign(
            Tx::order_place(maker.address(), Side::Sell, 500, 100, 0, 0, u64::MAX, 1),
            &maker,
            chain.chain_id(),
        );
        let bid = SignedTx::sign(
            Tx::order_place(taker.address(), Side::Buy, 500, 100, 0, 0, u64::MAX, 1),
            &taker,
            chain.chain_id(),
        );
        chain.submit(ask).unwrap();
        chain.submit(bid).unwrap();

        // Building does not record fills; only applying a block does.
        let block = chain.build_block(&witnesses[0], 101).unwrap();
        assert_eq!(chain.fills().len(), 0);
        chain.apply_block(block.clone()).unwrap();
        assert_eq!(chain.fills().len(), 1);
        let fill = &chain.fills()[0];
        assert_eq!(fill.height, block.height);
        assert_eq!(fill.maker, maker.address());
        assert_eq!(fill.taker, taker.address());
        assert_eq!(fill.side, Side::Buy);
        assert_eq!((fill.price, fill.qty), (500, 100));

        // A proof against the finalized root commits the resting side too:
        // the taker now has a nonce and an APEX balance from the fill.
        chain.attest(&witnesses[0], block.height).unwrap();
        chain.attest(&witnesses[1], block.height).unwrap();
        let (_, root, proof) = chain.finalized_account_proof(&taker.address());
        assert!(proof.is_inclusion());
        assert!(proof.verify(&root));
    }

    #[test]
    fn tampered_block_is_refused() {
        let (mut chain, witnesses) = test_chain();

        let mut block = chain.build_block(&witnesses[0], 103).unwrap();
        block.state_root[0] ^= 1;
        // Re-sign so the block is otherwise well formed: the state root check
        // itself must catch this, not the proposer signature.
        block.sign_proposer(&witnesses[0]);
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::StateRootMismatch
        );

        let mut block = chain.build_block(&witnesses[0], 104).unwrap();
        block.tx_root[0] ^= 1;
        block.sign_proposer(&witnesses[0]);
        assert_eq!(chain.apply_block(block).unwrap_err(), Error::TxRootMismatch);

        // A block from another chain is refused even if structurally valid.
        let mut block = chain.build_block(&witnesses[0], 105).unwrap();
        block.chain_id = "fondula-3".to_string();
        block.sign_proposer(&witnesses[0]);
        assert!(matches!(
            chain.apply_block(block).unwrap_err(),
            Error::WrongChainId { .. }
        ));

        // Genesis parameters cannot be swapped per block.
        let mut block = chain.build_block(&witnesses[0], 106).unwrap();
        block.base_fee += 1;
        block.sign_proposer(&witnesses[0]);
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("base fee does not match genesis")
        );
        let mut block = chain.build_block(&witnesses[0], 106).unwrap();
        block.fee_per_byte += 1;
        block.sign_proposer(&witnesses[0]);
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("fee per byte does not match genesis")
        );
        let mut block = chain.build_block(&witnesses[0], 107).unwrap();
        block.witness_root[0] ^= 1;
        block.sign_proposer(&witnesses[0]);
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("witness root does not match genesis")
        );

        // Wrong prev hash / height.
        let mut block = chain.build_block(&witnesses[0], 108).unwrap();
        block.prev = [9u8; 32];
        block.sign_proposer(&witnesses[0]);
        assert!(matches!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock(_)
        ));
        let mut block = chain.build_block(&witnesses[0], 109).unwrap();
        block.height += 1;
        block.sign_proposer(&witnesses[0]);
        assert!(matches!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock(_)
        ));
    }

    #[test]
    fn submit_refuses_bad_txs_and_mempool_stays_valid() {
        let (mut chain, _) = test_chain();
        let sender = identity(1);
        let chain_id = chain.chain_id().to_string();
        let mut bad = SignedTx::sign(
            Tx::transfer(sender.address(), [2u8; 32], Asset::Apex, 1, 0, u64::MAX, 1),
            &sender,
            &chain_id,
        );
        bad.signature[0] ^= 1;
        assert_eq!(chain.submit(bad).unwrap_err(), Error::InvalidSignature);

        let good = SignedTx::sign(
            Tx::transfer(sender.address(), [2u8; 32], Asset::Apex, 1, 0, u64::MAX, 1),
            &sender,
            &chain_id,
        );
        let hash = chain.submit(good.clone()).unwrap();
        assert_eq!(hash, good.hash(&chain_id));
        // Duplicate pending tx refused.
        assert!(chain.submit(good).is_err());
        assert_eq!(chain.pending_len(), 1);
    }

    #[test]
    fn genesis_config_roundtrip() {
        let (chain, _witnesses) = test_chain();
        let config = GenesisConfig {
            chain_id: chain.chain_id().to_string(),
            timestamp: chain.blocks()[0].ts,
            base_fee: chain.base_fee(),
            fee_per_byte: chain.fee_per_byte(),
            proposer: chain.blocks()[0].proposer,
            witness_public_keys: chain
                .witness_set()
                .addresses()
                .map(|a| chain.witness_set().public_key(a).unwrap().to_vec())
                .collect(),
            accounts: chain.states[0].accounts.clone(),
            migration: None,
        };
        let decoded = GenesisConfig::decode(&config.encode()).unwrap();
        assert_eq!(decoded.chain_id, config.chain_id);
        assert_eq!(decoded.encode(), config.encode());
        // A chain rebuilt from the decoded config has the same genesis hash.
        let rebuilt = Chain::genesis(decoded).unwrap();
        assert_eq!(rebuilt.blocks()[0].hash(), chain.blocks()[0].hash());
    }

    #[test]
    fn genesis_refuses_a_bad_chain_id() {
        let witnesses = witnesses();
        let sender = identity(1);
        let long = "a".repeat(65);
        let cfg = config(&long, 1, &witnesses, &sender);
        assert_eq!(
            Chain::genesis(cfg).unwrap_err(),
            Error::BadChainId("chain id is longer than 64 bytes")
        );
        let cfg = config("bad chain id", 1, &witnesses, &sender);
        assert!(matches!(
            Chain::genesis(cfg).unwrap_err(),
            Error::BadChainId(_)
        ));
    }

    #[test]
    fn external_attestations_are_validated_and_count() {
        let (mut chain, witnesses) = test_chain();
        let block = chain.produce_block(&witnesses[0], 101).unwrap();
        let hash = block.hash();
        let message = crate::block::attest_message(chain.chain_id(), block.height, &hash);
        let signed = |w: &Identity| Attestation {
            witness: w.address(),
            signature: w.sign(&message),
        };

        // A forged signature is refused and does not count.
        let mut forged = signed(&witnesses[0]);
        forged.signature[0] ^= 1;
        assert_eq!(
            chain.add_attestation(block.height, forged).unwrap_err(),
            Error::InvalidSignature
        );
        // A non-witness is refused.
        let outsider = identity(99);
        assert_eq!(
            chain.add_attestation(block.height, signed(&outsider))
                .unwrap_err(),
            Error::UnknownWitness
        );
        // 1 of 3: accepted, not final. A duplicate is refused.
        assert!(!chain
            .add_attestation(block.height, signed(&witnesses[0]))
            .unwrap());
        assert_eq!(chain.finalized_height(), 0);
        assert_eq!(
            chain
                .add_attestation(block.height, signed(&witnesses[0]))
                .unwrap_err(),
            Error::AlreadyAttested
        );
        // 2 of 3: final.
        assert!(chain
            .add_attestation(block.height, signed(&witnesses[1]))
            .unwrap());
        assert_eq!(chain.finalized_height(), block.height);
        // A witness locked at a height may not go back.
        chain.produce_block(&witnesses[0], 102).unwrap();
        assert_eq!(
            chain
                .add_attestation(1, signed(&witnesses[2]))
                .unwrap_err(),
            Error::BlockAlreadyFinal
        );
    }

    #[test]
    fn fork_choice_prefers_finality_then_length() {
        let witnesses = witnesses();
        let sender = identity(1);
        let cfg = config("fondula-2", 1, &witnesses, &sender);

        let mut longer = Chain::genesis(cfg.clone()).unwrap();
        longer.produce_block(&witnesses[0], 101).unwrap();
        longer.produce_block(&witnesses[0], 102).unwrap();
        let mut finalized = Chain::genesis(cfg).unwrap();
        finalized.produce_block(&witnesses[0], 101).unwrap();

        // Neither is final: the longer chain wins.
        assert!(longer.wins_fork_choice_over(&finalized));
        assert!(!finalized.wins_fork_choice_over(&longer));
        // Finality beats length.
        finalized.attest(&witnesses[0], 1).unwrap();
        finalized.attest(&witnesses[1], 1).unwrap();
        assert_eq!(finalized.finalized_height(), 1);
        assert!(finalized.wins_fork_choice_over(&longer));
        assert!(!longer.wins_fork_choice_over(&finalized));
        // Equal chains: no winner, the current chain is kept.
        let same = Chain::genesis(config("fondula-2", 1, &witnesses, &identity(1))).unwrap();
        assert!(!same.wins_fork_choice_over(&same));
    }

    #[test]
    fn fabricated_proposer_signature_is_refused() {
        let witnesses = witnesses();
        let sender = identity(1);
        let genesis = config("fondula-2", 1, &witnesses, &sender);
        let mut chain = Chain::genesis(genesis.clone()).unwrap();
        let stranger = identity(42);

        // A block that claims the authorised proposer address but carries a
        // signature from another key is refused.
        let mut block = chain.build_block(&witnesses[0], 101).unwrap();
        block.proposer_signature = stranger.sign(&crate::block::propose_message(
            chain.chain_id(),
            &block.hash(),
        ));
        assert_eq!(
            chain.apply_block(block).unwrap_err(),
            Error::BadBlock("proposer signature does not verify")
        );

        // A whole fabricated chain (here: three blocks all signed by the
        // stranger) replays to nothing: the longest valid prefix is genesis.
        let forged: Vec<Block> = (101..=103)
            .map(|ts| {
                let mut block = chain.build_block(&witnesses[0], ts).unwrap();
                block.proposer_signature = stranger.sign(&crate::block::propose_message(
                    chain.chain_id(),
                    &block.hash(),
                ));
                block
            })
            .collect();
        assert_eq!(
            crate::net::replay_prefix(&genesis, &forged).unwrap().height(),
            0
        );
    }

    #[test]
    fn fork_choice_refuses_a_conflicting_finalized_prefix() {
        let witnesses = witnesses();
        let sender = identity(1);
        let genesis = config("fondula-2", 1, &witnesses, &sender);

        // Two chains finalize height 1 on DIFFERENT blocks (different ts).
        let mut ours = Chain::genesis(genesis.clone()).unwrap();
        ours.produce_block(&witnesses[0], 101).unwrap();
        ours.attest(&witnesses[0], 1).unwrap();
        ours.attest(&witnesses[1], 1).unwrap();
        let mut theirs = Chain::genesis(genesis).unwrap();
        theirs.produce_block(&witnesses[0], 102).unwrap();
        theirs.attest(&witnesses[0], 1).unwrap();
        theirs.attest(&witnesses[1], 1).unwrap();
        assert_ne!(ours.finalized_hash(), theirs.finalized_hash());

        // Even a longer chain with a higher finalized height on the
        // conflicting branch is refused: we never reorg away from our
        // finalized block.
        theirs.produce_block(&witnesses[0], 103).unwrap();
        theirs.attest(&witnesses[0], 2).unwrap();
        theirs.attest(&witnesses[1], 2).unwrap();
        assert_eq!(theirs.finalized_height(), 2);
        assert!(theirs.finalized_height() > ours.finalized_height());
        assert!(!theirs.wins_fork_choice_over(&ours));
        assert!(!ours.wins_fork_choice_over(&theirs));
    }
}
