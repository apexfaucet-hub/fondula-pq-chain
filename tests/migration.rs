//! The v1 -> v2 claim mechanics end to end: a v1 Ed25519 holder signs once,
//! a v2 ML-DSA claimant submits the tx, and exactly the snapshot amounts move.
//!
//! Every refusal test also asserts the state did not change: a claim is
//! atomic.

use ed25519_dalek::{Signer, SigningKey};
use fondula::account::Account;
use fondula::asset::Asset;
use fondula::chain::{Chain, GenesisConfig};
use fondula::identity::{address_to_string, Identity};
use fondula::migration::{self, MigrationSnapshot, V1Account};
use fondula::state::State;
use fondula::tx::{ClaimV1, FeeSchedule, SignedTx, Tx};
use fondula::Error;
use std::collections::BTreeMap;

const CID: &str = "fondula-2";

struct Fixture {
    claimant: Identity,
    proposer: Identity,
    v1_key: SigningKey,
    v1_address: String,
    snapshot: MigrationSnapshot,
    root: [u8; 32],
    state: State,
}

impl Fixture {
    fn new(v1_apex: u64, v1_usdc: u64) -> Fixture {
        let claimant = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[2u8; 32]);
        let v1_key = SigningKey::from_bytes(&[3u8; 32]);
        let v1_address = MigrationSnapshot::v1_address(&v1_key.verifying_key().to_bytes());

        let mut snapshot_accounts = BTreeMap::new();
        snapshot_accounts.insert(
            v1_address.clone(),
            V1Account {
                apex: v1_apex,
                usdc_micro: v1_usdc,
                nonce: 7,
            },
        );
        let snapshot = MigrationSnapshot {
            height: 100,
            accounts: snapshot_accounts,
        };
        let root = snapshot.state_root();

        let mut account = Account::new(0);
        account.credit(Asset::Fee, 1_000).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(claimant.address(), account);
        let state = State::from_genesis(accounts, Some(&snapshot));

        Fixture {
            claimant,
            proposer,
            v1_key,
            v1_address,
            snapshot,
            root,
            state,
        }
    }

    /// A fully valid claim, except for whatever the caller changes after.
    fn signed_claim(
        &self,
        amount_apex: u64,
        amount_usdc: u64,
        snapshot_root: [u8; 32],
        nonce: u64,
    ) -> SignedTx {
        let message = migration::claim_message(
            CID,
            &snapshot_root,
            &self.v1_address,
            &self.claimant.address(),
            amount_apex,
            amount_usdc,
        );
        let claim = ClaimV1 {
            v1_address: self.v1_address.clone(),
            v1_pubkey: self.v1_key.verifying_key().to_bytes(),
            v1_signature: self.v1_key.sign(&message).to_bytes(),
            amount_apex,
            amount_usdc,
            snapshot_root,
        };
        let tx = Tx::claim_v1(self.claimant.address(), claim, nonce, u64::MAX, 1);
        SignedTx::sign(tx, &self.claimant, CID)
    }

    fn execute(&mut self, signed: &SignedTx) -> Result<(), Error> {
        self.state
            .execute(signed, 100, FeeSchedule::new(1, 0), &self.proposer.address(), CID)
            .map(|_| ())
    }
}

#[test]
fn a_valid_claim_moves_exactly_the_amounts() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let signed = f.signed_claim(10, 5, f.root, 0);
    f.execute(&signed).unwrap();

    // The v2 claimant is credited exactly what the v1 account held.
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Apex), 10);
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Usdc), 5);
    // The fee is the claimant's, and reaches the proposer once.
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Fee), 999);
    assert_eq!(f.state.balance(&f.proposer.address(), Asset::Fee), 1);
    assert_eq!(f.state.nonce(&f.claimant.address()), 1);

    // The v1 side is debited: nothing remains, the claimed totals are exact.
    let ledger = f.state.migration.as_ref().unwrap();
    assert_eq!(ledger.remaining(&f.v1_address), Some((0, 0)));
    let v1 = ledger.accounts.get(&f.v1_address).unwrap();
    assert_eq!((v1.claimed_apex, v1.claimed_usdc), (10, 5));

    // Claims are committed by the state root, so this is a real transition.
    assert_ne!(f.state.state_root(), before.state_root());
}

#[test]
fn a_bad_ed25519_signature_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let mut signed = f.signed_claim(10, 5, f.root, 0);
    // Flip one byte of the v1 signature inside the payload, then re-sign the
    // envelope with the claimant's ML-DSA key so only the legacy check fails.
    let mut claim = ClaimV1::decode(&signed.tx.payload).unwrap();
    claim.v1_signature[0] ^= 1;
    signed.tx.payload = claim.encode();
    let signed = SignedTx::sign(signed.tx, &f.claimant, CID);

    assert_eq!(f.execute(&signed).unwrap_err(), Error::InvalidV1Signature);
    assert_eq!(f.state, before, "a refused claim changes nothing");
}

#[test]
fn a_pubkey_that_does_not_derive_the_v1_address_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let other_v1 = SigningKey::from_bytes(&[4u8; 32]);
    let message =
        migration::claim_message(CID, &f.root, &f.v1_address, &f.claimant.address(), 10, 5);
    let claim = ClaimV1 {
        v1_address: f.v1_address.clone(),
        v1_pubkey: other_v1.verifying_key().to_bytes(),
        v1_signature: other_v1.sign(&message).to_bytes(),
        amount_apex: 10,
        amount_usdc: 5,
        snapshot_root: f.root,
    };
    let signed = SignedTx::sign(
        Tx::claim_v1(f.claimant.address(), claim, 0, u64::MAX, 1),
        &f.claimant,
        CID,
    );

    assert_eq!(f.execute(&signed).unwrap_err(), Error::V1AddressMismatch);
    assert_eq!(f.state, before);
}

#[test]
fn a_wrong_snapshot_root_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let mut wrong_root = f.root;
    wrong_root[0] ^= 1;
    let signed = f.signed_claim(10, 5, wrong_root, 0);

    assert_eq!(
        f.execute(&signed).unwrap_err(),
        Error::MigrationRootMismatch
    );
    assert_eq!(f.state, before);
}

#[test]
fn a_double_claim_is_refused() {
    let mut f = Fixture::new(10, 5);
    f.execute(&f.signed_claim(10, 5, f.root, 0)).unwrap();
    let after_first = f.state.clone();

    // Same v1 funds again, from the same claimant with the next nonce.
    let second = f.signed_claim(10, 5, f.root, 1);
    assert_eq!(f.execute(&second).unwrap_err(), Error::MigrationExhausted);
    assert_eq!(f.state, after_first, "the second claim moved nothing");
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Apex), 10);
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Usdc), 5);
}

#[test]
fn a_claim_above_the_remaining_balance_is_refused() {
    let mut f = Fixture::new(10, 5);
    f.execute(&f.signed_claim(6, 5, f.root, 0)).unwrap();

    // 4 APEX and 0 USDC remain.
    let over = f.signed_claim(5, 0, f.root, 1);
    assert_eq!(
        f.execute(&over).unwrap_err(),
        Error::MigrationOverClaim {
            apex_remaining: 4,
            usdc_remaining: 0
        }
    );
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Apex), 6);
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Usdc), 5);

    // Exactly the remainder is accepted.
    f.execute(&f.signed_claim(4, 0, f.root, 1)).unwrap();
    assert_eq!(f.state.balance(&f.claimant.address(), Asset::Apex), 10);
}

#[test]
fn a_claim_signed_by_a_v2_key_that_is_not_the_claimant_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let valid = f.signed_claim(10, 5, f.root, 0);
    // The tx still says `from = claimant`, but another v2 key signed it.
    let stranger = Identity::from_seed(&[9u8; 32]);
    let signed = SignedTx::sign(valid.tx, &stranger, CID);

    assert_eq!(f.execute(&signed).unwrap_err(), Error::AddressKeyMismatch);
    assert_eq!(f.state, before);
}

#[test]
fn a_claim_for_another_v2_address_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    // The v1 key signs a message naming someone else as the recipient; the
    // claimant submits it unchanged.
    let other = Identity::from_seed(&[9u8; 32]);
    let message = migration::claim_message(CID, &f.root, &f.v1_address, &other.address(), 10, 5);
    let claim = ClaimV1 {
        v1_address: f.v1_address.clone(),
        v1_pubkey: f.v1_key.verifying_key().to_bytes(),
        v1_signature: f.v1_key.sign(&message).to_bytes(),
        amount_apex: 10,
        amount_usdc: 5,
        snapshot_root: f.root,
    };
    let signed = SignedTx::sign(
        Tx::claim_v1(f.claimant.address(), claim, 0, u64::MAX, 1),
        &f.claimant,
        CID,
    );

    assert_eq!(f.execute(&signed).unwrap_err(), Error::InvalidV1Signature);
    assert_eq!(f.state, before);
}

#[test]
fn an_unknown_v1_account_is_refused() {
    let mut f = Fixture::new(10, 5);
    let before = f.state.clone();
    let unknown = SigningKey::from_bytes(&[5u8; 32]);
    let unknown_address = MigrationSnapshot::v1_address(&unknown.verifying_key().to_bytes());
    let message =
        migration::claim_message(CID, &f.root, &unknown_address, &f.claimant.address(), 1, 0);
    let claim = ClaimV1 {
        v1_address: unknown_address,
        v1_pubkey: unknown.verifying_key().to_bytes(),
        v1_signature: unknown.sign(&message).to_bytes(),
        amount_apex: 1,
        amount_usdc: 0,
        snapshot_root: f.root,
    };
    let signed = SignedTx::sign(
        Tx::claim_v1(f.claimant.address(), claim, 0, u64::MAX, 1),
        &f.claimant,
        CID,
    );

    assert_eq!(
        f.execute(&signed).unwrap_err(),
        Error::UnknownMigrationAccount
    );
    assert_eq!(f.state, before);
}

#[test]
fn a_claim_on_a_chain_without_a_snapshot_is_refused() {
    let claimant = Identity::from_seed(&[1u8; 32]);
    let proposer = Identity::from_seed(&[2u8; 32]);
    let v1_key = SigningKey::from_bytes(&[3u8; 32]);
    let v1_address = MigrationSnapshot::v1_address(&v1_key.verifying_key().to_bytes());
    let root = [0u8; 32];
    let message = migration::claim_message(CID, &root, &v1_address, &claimant.address(), 1, 0);
    let claim = ClaimV1 {
        v1_address,
        v1_pubkey: v1_key.verifying_key().to_bytes(),
        v1_signature: v1_key.sign(&message).to_bytes(),
        amount_apex: 1,
        amount_usdc: 0,
        snapshot_root: root,
    };
    let mut account = Account::new(0);
    account.credit(Asset::Fee, 10).unwrap();
    let mut accounts = BTreeMap::new();
    accounts.insert(claimant.address(), account);
    let mut state = State::from_accounts(accounts);
    let signed = SignedTx::sign(
        Tx::claim_v1(claimant.address(), claim, 0, u64::MAX, 1),
        &claimant,
        CID,
    );

    assert_eq!(
        state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap_err(),
        Error::MigrationNotConfigured
    );
}

#[test]
fn genesis_carries_the_snapshot_and_commits_its_root() {
    let f = Fixture::new(10, 5);
    let witness = Identity::from_seed(&[7u8; 32]);
    let mut accounts = BTreeMap::new();
    let mut account = Account::new(0);
    account.credit(Asset::Fee, 100).unwrap();
    accounts.insert(witness.address(), account);
    let config = GenesisConfig {
        chain_id: CID.to_string(),
        timestamp: 100,
        base_fee: 1,
        fee_per_byte: 0,
        proposer: witness.address(),
        witness_public_keys: vec![witness.public_key()],
        accounts: accounts.clone(),
        migration: Some(f.snapshot.clone()),
    };

    // The snapshot survives the genesis file encoding byte for byte.
    let decoded = GenesisConfig::decode(&config.encode()).unwrap();
    assert_eq!(decoded.migration, Some(f.snapshot.clone()));
    assert_eq!(decoded.encode(), config.encode());

    let chain = Chain::genesis(decoded).unwrap();
    assert_eq!(chain.migration_root(), Some(f.root));

    // Genesis without the snapshot has a different genesis block and no
    // migration ledger: the snapshot is really committed.
    let plain = Chain::genesis(GenesisConfig {
        migration: None,
        ..config
    })
    .unwrap();
    assert_eq!(plain.migration_root(), None);
    assert_ne!(chain.tip().hash(), plain.tip().hash());
    assert_ne!(chain.tip().state_root, plain.tip().state_root);
}

#[test]
fn a_claim_confirms_through_the_chain() {
    let f = Fixture::new(10, 5);
    let witness = Identity::from_seed(&[7u8; 32]);
    let mut accounts = BTreeMap::new();
    let mut account = Account::new(0);
    account.credit(Asset::Fee, 100).unwrap();
    accounts.insert(f.claimant.address(), account);
    let mut chain = Chain::genesis(GenesisConfig {
        chain_id: CID.to_string(),
        timestamp: 100,
        base_fee: 1,
        fee_per_byte: 0,
        proposer: witness.address(),
        witness_public_keys: vec![witness.public_key()],
        accounts,
        migration: Some(f.snapshot.clone()),
    })
    .unwrap();

    let signed = f.signed_claim(10, 5, f.root, 0);
    chain.submit(signed).unwrap();
    let block = chain.produce_block(&witness, 101).unwrap();
    assert_eq!(block.txs.len(), 1);
    assert_eq!(
        chain.state().balance(&f.claimant.address(), Asset::Apex),
        10
    );
    assert_eq!(chain.state().balance(&f.claimant.address(), Asset::Usdc), 5);

    chain.attest(&witness, block.height).unwrap();
    let (_, root, proof) = chain.finalized_account_proof(&f.claimant.address());
    assert!(proof.verify(&root));
    assert_eq!(
        chain
            .finalized_account(&f.claimant.address())
            .unwrap()
            .balance(Asset::Apex),
        10
    );
    // The canonical rendering of the claimant is what the v1 key signed.
    assert!(address_to_string(&f.claimant.address()).starts_with("fnd1"));
}
