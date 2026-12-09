//! M1 acceptance tests at the public API level.
//!
//! - the conservation property across random transfers, refusals, replays,
//!   bad signatures and expired transactions,
//! - nonce replay refused,
//! - tampered transaction refused,
//! - inclusion proof verifies, non-inclusion proof for a missing account
//!   verifies, both against the FINALIZED root,
//! - a block finalizes only at 2/3 attestations,
//! - a transaction whose key does not derive its address is refused.

use fondula::account::Account;
use fondula::asset::Asset;
use fondula::chain::{Chain, GenesisConfig};
use fondula::identity::Identity;
use fondula::order::Side;
use fondula::state::State;
use fondula::tx::{FeeSchedule, SignedTx, Tx};
use fondula::Error;
use std::collections::BTreeMap;

const CID: &str = "fondula-2";

// Deterministic xorshift64* so the property test is reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

fn funded(apex: u64, usdc: u64, fee: u64) -> Account {
    let mut account = Account::new(0);
    account.credit(Asset::Apex, apex).unwrap();
    account.credit(Asset::Usdc, usdc).unwrap();
    account.credit(Asset::Fee, fee).unwrap();
    account
}

#[test]
fn conservation_property_across_random_operations() {
    let mut rng = Rng::new(0xF0D0_2A2A_0000_0001);
    let users: Vec<Identity> = (0..4).map(|i| Identity::from_seed(&[i + 1; 32])).collect();
    let proposer = Identity::from_seed(&[50u8; 32]);
    let base_fee = 2;

    let mut accounts = BTreeMap::new();
    for user in &users {
        accounts.insert(user.address(), funded(10_000, 5_000, 500));
    }
    accounts.insert(proposer.address(), Account::new(0));
    let mut state = State::from_accounts(accounts);

    // The invariant: for every asset, spendable balances plus order escrow
    // across all accounts is constant. Trades move value between the two,
    // they never create or destroy either.
    let genesis_totals: Vec<u128> = Asset::ALL.iter().map(|a| state.total_held(*a)).collect();
    let mut now = 1_000_000u64;
    let mut last_good: Option<SignedTx> = None;
    let mut accepted = 0usize;
    let mut refused = 0usize;
    let mut fills = 0usize;

    for step in 0..400 {
        now += 1;

        // Pick an operation and the identity that signs it.
        enum Choice {
            Transfer,
            Place,
            Cancel,
        }
        let mut choice = match rng.below(10) {
            0..=4 => Choice::Transfer,
            5..=7 => Choice::Place,
            _ => Choice::Cancel,
        };
        if matches!(choice, Choice::Cancel) && state.resting_orders().next().is_none() {
            choice = Choice::Place;
        }

        let (tx, signer): (Tx, &Identity) = match choice {
            Choice::Transfer => {
                let sender = &users[rng.below(users.len() as u64) as usize];
                let recipient = &users[rng.below(users.len() as u64) as usize];
                let asset = Asset::ALL[rng.below(3) as usize];
                let amount = rng.below(3_000);
                let nonce = state.nonce(&sender.address());
                let expiry = if rng.below(8) == 0 { now - 1 } else { now + 600 };
                let fee_amount = if rng.below(16) == 0 { base_fee - 1 } else { base_fee + rng.below(3) };
                (
                    Tx::transfer(
                        sender.address(),
                        recipient.address(),
                        asset,
                        amount,
                        if rng.below(12) == 0 { nonce + 5 } else { nonce },
                        expiry,
                        fee_amount,
                    ),
                    sender,
                )
            }
            Choice::Place => {
                let sender = &users[rng.below(users.len() as u64) as usize];
                let side = if rng.below(2) == 0 { Side::Buy } else { Side::Sell };
                // Small prices and sizes so orders cross, fill and rest.
                let price = 1 + rng.below(50);
                let qty = rng.below(400); // 0 is refused
                let order_expiry = if rng.below(10) == 0 { now - 1 } else { 0 };
                let nonce = state.nonce(&sender.address());
                let expiry = if rng.below(8) == 0 { now - 1 } else { now + 600 };
                let fee_amount = if rng.below(16) == 0 { base_fee - 1 } else { base_fee + rng.below(3) };
                (
                    Tx::order_place(
                        sender.address(),
                        side,
                        price,
                        qty,
                        order_expiry,
                        nonce,
                        expiry,
                        fee_amount,
                    ),
                    sender,
                )
            }
            Choice::Cancel => {
                let resting: Vec<([u8; 32], [u8; 32])> = state
                    .resting_orders()
                    .map(|(address, id, _)| (*address, *id))
                    .collect();
                let (owner, order_id) = resting[rng.below(resting.len() as u64) as usize];
                let signer = users.iter().find(|u| u.address() == owner).expect("a user owns it");
                let nonce = state.nonce(&signer.address());
                (
                    Tx::order_cancel(signer.address(), order_id, nonce, now + 600, base_fee),
                    signer,
                )
            }
        };
        let mut signed = SignedTx::sign(tx, signer, CID);

        match rng.below(8) {
            // Bad signature: corrupt the signature after signing.
            0 => {
                if let Some(byte) = signed.signature.last_mut() {
                    *byte ^= 0x80;
                }
            }
            // Replay: resubmit the last accepted transaction.
            1 => {
                if let Some(previous) = &last_good {
                    signed = previous.clone();
                }
            }
            // Key does not derive the `from` address.
            2 => {
                signed.public_key = users[rng.below(users.len() as u64) as usize].public_key();
            }
            // Tampered: change the payload after signing.
            3 => {
                if let Some(byte) = signed.tx.payload.last_mut() {
                    *byte ^= 1;
                }
            }
            _ => {}
        }

        let before = state.clone();
        match state.execute(&signed, now, FeeSchedule::new(base_fee, 0), &proposer.address(), CID) {
            Ok(executed) => {
                accepted += 1;
                fills += executed.fills.len();
                last_good = Some(signed);
            }
            Err(_) => {
                refused += 1;
                // A refused transaction is atomic: nothing changed.
                assert_eq!(state, before, "step {step}: a refused tx mutated state");
            }
        }

        // Conservation holds after every step, accepted or refused, across
        // all three assets and both balances and escrow.
        for (asset, expected) in Asset::ALL.iter().zip(genesis_totals.iter()) {
            assert_eq!(
                state.total_held(*asset),
                *expected,
                "step {step}: {} is not conserved (balances + escrow)",
                asset.symbol()
            );
        }
        // Every resting order is backed exactly by its escrow.
        for (_, _, order) in state.resting_orders() {
            assert!(order.qty > 0 && order.price > 0);
            assert_eq!(
                order.reserved,
                order.need().unwrap(),
                "step {step}: order escrow does not back its quantity"
            );
        }
    }

    assert!(accepted > 50, "too few accepted txs: {accepted}");
    assert!(refused > 10, "too few refused txs: {refused}");
    assert!(fills > 0, "the random run must actually match orders");
    // Fees were collected by the proposer, not burned.
    assert!(state.balance(&proposer.address(), Asset::Fee) > 0);
}

#[test]
fn nonce_replay_refused() {
    let sender = Identity::from_seed(&[1u8; 32]);
    let proposer = Identity::from_seed(&[2u8; 32]);
    let mut accounts = BTreeMap::new();
    accounts.insert(sender.address(), funded(100, 0, 10));
    let mut state = State::from_accounts(accounts);

    let signed = SignedTx::sign(
        Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 1, 0, 1_000, 1),
        &sender,
        CID,
    );
    state
        .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
        .unwrap();
    let after_first = state.clone();

    let replay = state.execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID);
    assert_eq!(
        replay.unwrap_err(),
        Error::NonceMismatch {
            expected: 1,
            got: 0
        }
    );
    assert_eq!(state, after_first, "replay changed nothing");
}

#[test]
fn tampered_tx_refused() {
    let sender = Identity::from_seed(&[1u8; 32]);
    let proposer = Identity::from_seed(&[2u8; 32]);
    let mut accounts = BTreeMap::new();
    accounts.insert(sender.address(), funded(100, 0, 10));
    let mut state = State::from_accounts(accounts);

    let mut signed = SignedTx::sign(
        Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 1, 0, 1_000, 1),
        &sender,
        CID,
    );
    signed.tx.payload[40] ^= 1; // after signing
    assert_eq!(
        state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap_err(),
        Error::InvalidSignature
    );
}

#[test]
fn key_must_derive_address() {
    let claimed = Identity::from_seed(&[1u8; 32]);
    let actual_signer = Identity::from_seed(&[2u8; 32]);
    let proposer = Identity::from_seed(&[3u8; 32]);
    let mut accounts = BTreeMap::new();
    accounts.insert(claimed.address(), funded(100, 0, 10));
    let mut state = State::from_accounts(accounts);

    // The transaction says `from = claimed` but carries the other key.
    let tx = Tx::transfer(claimed.address(), [9u8; 32], Asset::Apex, 1, 0, 1_000, 1);
    let signed = SignedTx::sign(tx, &actual_signer, CID);
    assert_eq!(
        state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap_err(),
        Error::AddressKeyMismatch
    );
}

fn demo_chain(witnesses: &[Identity]) -> Chain {
    let sender = Identity::from_seed(&[1u8; 32]);
    let mut accounts = BTreeMap::new();
    accounts.insert(sender.address(), funded(1_000, 0, 100));
    let config = GenesisConfig {
        chain_id: CID.to_string(),
        timestamp: 100,
        base_fee: 1,
        fee_per_byte: 0,
        proposer: witnesses[0].address(),
        witness_public_keys: witnesses.iter().map(|w| w.public_key()).collect(),
        accounts,
        migration: None,
    };
    Chain::genesis(config).unwrap()
}

#[test]
fn block_finalizes_only_at_two_thirds() {
    let witnesses: Vec<Identity> = (0..3).map(|i| Identity::from_seed(&[10 + i; 32])).collect();
    let mut chain = demo_chain(&witnesses);

    let block = chain.produce_block(&witnesses[0], 101).unwrap();
    assert_eq!(chain.finalized_height(), 0);

    // 1 of 3 = 1/3: not final.
    assert!(!chain.attest(&witnesses[0], block.height).unwrap());
    assert_eq!(chain.finalized_height(), 0);

    // 2 of 3 = 2/3: final.
    assert!(chain.attest(&witnesses[1], block.height).unwrap());
    assert_eq!(chain.finalized_height(), block.height);
    assert_eq!(chain.status().finalized_height, block.height);
}

#[test]
fn finalized_proofs_are_inclusion_and_non_inclusion() {
    let witnesses: Vec<Identity> = (0..3).map(|i| Identity::from_seed(&[10 + i; 32])).collect();
    let mut chain = demo_chain(&witnesses);
    let sender = Identity::from_seed(&[1u8; 32]);
    let recipient = Identity::from_seed(&[2u8; 32]);

    let tx = Tx::transfer(
        sender.address(),
        recipient.address(),
        Asset::Apex,
        77,
        0,
        u64::MAX,
        1,
    );
    chain.submit(SignedTx::sign(tx, &sender, CID)).unwrap();
    let block = chain.produce_block(&witnesses[0], 102).unwrap();

    // Before finality: the recipient is not in the finalized view.
    let (height, root, proof) = chain.finalized_account_proof(&recipient.address());
    assert_eq!(height, 0);
    assert!(!proof.is_inclusion());
    assert!(proof.verify(&root));

    // Finalize with 2/3.
    chain.attest(&witnesses[0], block.height).unwrap();
    chain.attest(&witnesses[1], block.height).unwrap();

    // Inclusion for the recipient.
    let (height, root, proof) = chain.finalized_account_proof(&recipient.address());
    assert_eq!(height, block.height);
    assert!(proof.is_inclusion());
    assert!(proof.verify(&root));

    // Non-inclusion for an account that was never created.
    let missing = Identity::from_seed(&[99u8; 32]);
    let (_, root2, proof2) = chain.finalized_account_proof(&missing.address());
    assert!(!proof2.is_inclusion());
    assert!(proof2.verify(&root2));

    // And a proof does not verify against a different root.
    let wrong_root = [0u8; 32];
    assert!(!proof.verify(&wrong_root));
}

#[test]
fn finalized_proof_commits_a_resting_order() {
    let witnesses: Vec<Identity> = (0..3).map(|i| Identity::from_seed(&[10 + i; 32])).collect();
    let mut chain = demo_chain(&witnesses);
    let sender = Identity::from_seed(&[1u8; 32]);

    let tx = Tx::order_place(sender.address(), Side::Sell, 10, 100, 0, 0, u64::MAX, 1);
    chain.submit(SignedTx::sign(tx, &sender, CID)).unwrap();
    let block = chain.produce_block(&witnesses[0], 102).unwrap();
    chain.attest(&witnesses[0], block.height).unwrap();
    chain.attest(&witnesses[1], block.height).unwrap();

    let (height, root, proof) = chain.finalized_account_proof(&sender.address());
    assert_eq!(height, block.height);
    assert!(proof.is_inclusion());
    assert!(proof.verify(&root));
    let account = chain.finalized_account(&sender.address()).unwrap();
    // The proof commits the whole account, resting order included.
    assert_eq!(proof.value, Some(account.hash()));
    assert_eq!(account.orders.len(), 1);
    let (id, order) = account.orders.iter().next().unwrap();
    assert_eq!(order.side, Side::Sell);
    assert_eq!((order.qty, order.reserved), (100, 100));
    // The order id is the placing transaction's hash.
    assert_eq!(*id, chain.block(block.height).unwrap().txs[0].hash(CID));

    // Changing the order changes the leaf: it is really committed.
    let mut changed = account.clone();
    changed.orders.get_mut(id).unwrap().qty = 99;
    changed.orders.get_mut(id).unwrap().reserved = 99;
    assert_ne!(changed.hash(), proof.value.unwrap());
}
