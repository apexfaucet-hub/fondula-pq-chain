//! Migration of the v1 (Fondula L1) accounts into v2: the CLAIM mechanics.
//!
//! v1 accounts are `auhi1` addresses derived from Ed25519 keys; v2 accounts
//! are `fnd1` addresses derived from ML-DSA-65 keys. Neither can be derived
//! from the other, so a v1 holder *claims*: they sign once with the old
//! Ed25519 key, naming the v2 address that receives, and a `claim_v1`
//! transaction - itself signed by that v2 ML-DSA key - pays the claim out of
//! the frozen migration snapshot carried by genesis.
//!
//! The snapshot root is **exactly** the canonicalisation of
//! `tools/v2-migration-snapshot.js stateRoot` in the v1 repository (reused,
//! not reinvented): SHA-256 over the `\n`-joined lines
//!
//! ```text
//! fondula-migration-v1
//! height=<h>
//! accounts=<n>
//! <address>:<apex>:<usdcMicro>:<nonce>     (one line per account, sorted by address)
//! ```
//!
//! This module contains the **single classical verification in v2**: an
//! Ed25519 check of a migrated account's one legacy signature. It exists
//! because the v1 keys are classical - there is no other way to prove that a
//! claimant owns a v1 account - and it is confined to this one check. The
//! funds move to a post-quantum v2 account in the same transaction, and the
//! v1 side is debited as claimed, so the classical path can never be used
//! twice for the same funds.
//!
//! The v1 address scheme is the v1 one, unchanged:
//! `auhi1 + lowercase_hex(sha256(ed25519_pubkey))[..36]`.

use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::identity::{self, Address};
use crate::{sha256, Error, Hash, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Prefix of a v1 (Fondula L1) account address.
pub const V1_ADDRESS_PREFIX: &str = "auhi1";

/// First line of the snapshot root preimage. Fixed forever.
pub const SNAPSHOT_DOMAIN: &str = "fondula-migration-v1";

/// Domain prefix of the message a v1 key signs to claim.
pub const CLAIM_DOMAIN: &str = "CLAIM|fondula";

/// Upper bound on a v1 address in bytes (`auhi1` + 36 hex = 41).
pub const MAX_V1_ADDRESS_LEN: usize = 64;

/// Upper bound on the accounts of a migration snapshot.
pub const MAX_MIGRATION_ACCOUNTS: u32 = 1_000_000;

/// One v1 account as frozen in the migration snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V1Account {
    pub apex: u64,
    pub usdc_micro: u64,
    pub nonce: u64,
}

/// The frozen v1 state a v2 chain migrates: a height and the accounts.
///
/// Only the account fields the v1 snapshot root commits to are carried here
/// (address, APEX, USDC micro, nonce). Orders are out of scope for the claim:
/// the design's snapshot note says they must be exported before a real
/// migration, and this type refuses to pretend otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationSnapshot {
    pub height: u64,
    pub accounts: BTreeMap<String, V1Account>,
}

impl MigrationSnapshot {
    /// The canonical root, byte-for-byte the result of the v1 tool's
    /// `stateRoot(snap)`: SHA-256 over the domain, the height, the account
    /// count and the address-sorted account lines, joined with `\n`.
    pub fn state_root(&self) -> Hash {
        sha256(self.canonical_preimage().as_bytes())
    }

    /// The exact string that is hashed. Exposed so an independent verifier
    /// can reproduce the root by hand (or with the v1 JavaScript function).
    pub fn canonical_preimage(&self) -> String {
        let mut lines = vec![
            SNAPSHOT_DOMAIN.to_string(),
            format!("height={}", self.height),
            format!("accounts={}", self.accounts.len()),
        ];
        // BTreeMap iterates in address order; the JS sorts the same way.
        for (address, account) in &self.accounts {
            lines.push(format!(
                "{address}:{}:{}:{}",
                account.apex, account.usdc_micro, account.nonce
            ));
        }
        lines.join("\n")
    }

    /// The v1 address of an Ed25519 public key, exactly as v1 derives it.
    pub fn v1_address(public_key: &[u8; 32]) -> String {
        let digest = sha256(public_key);
        format!("{V1_ADDRESS_PREFIX}{}", &hex::encode(&digest)[..36])
    }

    /// Encode for genesis persistence.
    pub fn encode(&self, e: &mut Encoder) {
        e.u64(self.height);
        e.u32(self.accounts.len() as u32);
        for (address, account) in &self.accounts {
            e.bytes(address.as_bytes());
            e.u64(account.apex);
            e.u64(account.usdc_micro);
            e.u64(account.nonce);
        }
    }

    /// Decode from genesis persistence. Addresses are validated and
    /// duplicates refused, so the decoded map is canonical.
    pub fn decode(d: &mut Decoder<'_>) -> Result<MigrationSnapshot> {
        let height = d.u64()?;
        let count = d.u32()?;
        if count > MAX_MIGRATION_ACCOUNTS {
            return Err(Error::Decode("too many migration accounts"));
        }
        let mut accounts = BTreeMap::new();
        for _ in 0..count {
            let raw = d.bytes(MAX_V1_ADDRESS_LEN)?;
            let address = String::from_utf8(raw.to_vec())
                .map_err(|_| Error::Decode("v1 address is not utf-8"))?;
            if !is_v1_address(&address) {
                return Err(Error::Decode("bad v1 address in migration snapshot"));
            }
            let account = V1Account {
                apex: d.u64()?,
                usdc_micro: d.u64()?,
                nonce: d.u64()?,
            };
            if accounts.insert(address, account).is_some() {
                return Err(Error::Decode("duplicate v1 address in migration snapshot"));
            }
        }
        Ok(MigrationSnapshot { height, accounts })
    }

    /// Parse the canonical text form (the root preimage, one line per field):
    ///
    /// ```text
    /// fondula-migration-v1
    /// height=<h>
    /// accounts=<n>
    /// <address>:<apex>:<usdcMicro>:<nonce>
    /// ...
    /// ```
    ///
    /// Account lines may come in any order (the root sorts them, like the v1
    /// tool). Numbers must be canonical decimal (`0`, never `007`) so the
    /// file text is the exact preimage once sorted. Duplicates are refused.
    pub fn parse(text: &str) -> Result<MigrationSnapshot> {
        let mut lines = text.lines();
        let domain = lines
            .next()
            .ok_or(Error::Decode("migration snapshot is empty"))?;
        if domain != SNAPSHOT_DOMAIN {
            return Err(Error::Decode(
                "migration snapshot must start with fondula-migration-v1",
            ));
        }
        let height = parse_prefixed(lines.next(), "height=")?;
        let count = parse_prefixed(lines.next(), "accounts=")?;
        let mut accounts = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split(':');
            let address = fields
                .next()
                .ok_or(Error::Decode("migration account line is empty"))?;
            if !is_v1_address(address) {
                return Err(Error::Decode("bad v1 address in migration snapshot"));
            }
            let apex = parse_u64(fields.next())?;
            let usdc_micro = parse_u64(fields.next())?;
            let nonce = parse_u64(fields.next())?;
            if fields.next().is_some() {
                return Err(Error::Decode("migration account line has too many fields"));
            }
            let account = V1Account {
                apex,
                usdc_micro,
                nonce,
            };
            if accounts.insert(address.to_string(), account).is_some() {
                return Err(Error::Decode("duplicate v1 address in migration snapshot"));
            }
        }
        if accounts.len() as u64 != count {
            return Err(Error::Decode(
                "migration snapshot account count does not match its lines",
            ));
        }
        Ok(MigrationSnapshot { height, accounts })
    }

    /// Render the canonical text form (sorted, exactly the root preimage).
    pub fn to_canonical_text(&self) -> String {
        format!("{}\n", self.canonical_preimage())
    }

    /// Read a snapshot file for genesis, after refusing anything that is not
    /// private to the running user: the snapshot decides who can claim v1
    /// funds, so it is key material. Mode must be 0600 (or stricter) and the
    /// owner must be this process's user.
    pub fn load(path: &Path) -> Result<MigrationSnapshot> {
        let meta = fs::metadata(path)
            .map_err(|e| Error::Io(format!("stat {}: {e}", path.display())))?;
        identity::check_private_file(path, &meta)?;
        let text = fs::read_to_string(path)
            .map_err(|e| Error::Io(format!("read {}: {e}", path.display())))?;
        Self::parse(&text)
    }
}

/// Is this exactly a v1 `auhi1` address (prefix + 36 lowercase hex)?
pub fn is_v1_address(address: &str) -> bool {
    match address.strip_prefix(V1_ADDRESS_PREFIX) {
        Some(rest) => {
            rest.len() == 36 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        None => false,
    }
}

fn parse_prefixed(line: Option<&str>, prefix: &'static str) -> Result<u64> {
    let line = line.ok_or(Error::Decode("migration snapshot is truncated"))?;
    let value = line.strip_prefix(prefix).ok_or(Error::Decode(
        "migration snapshot has a malformed header line",
    ))?;
    parse_u64(Some(value))
}

fn parse_u64(field: Option<&str>) -> Result<u64> {
    let field = field.ok_or(Error::Decode("migration snapshot is truncated"))?;
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Decode("migration number is not decimal"));
    }
    let value: u64 = field
        .parse()
        .map_err(|_| Error::Decode("migration number does not fit in u64"))?;
    if value.to_string() != field {
        return Err(Error::Decode("migration number is not canonical decimal"));
    }
    Ok(value)
}

/// One snapshot account's ledger as v2 tracks it: the frozen amount and how
/// much has been claimed so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationAccount {
    pub apex: u64,
    pub usdc_micro: u64,
    pub claimed_apex: u64,
    pub claimed_usdc: u64,
}

impl MigrationAccount {
    pub fn remaining_apex(&self) -> u64 {
        self.apex - self.claimed_apex
    }

    pub fn remaining_usdc(&self) -> u64 {
        self.usdc_micro - self.claimed_usdc
    }
}

/// The migration ledger that lives in the v2 state: the snapshot root and,
/// per v1 address, the frozen amounts plus what has been claimed.
///
/// It is committed by the state root (see [`MigrationState::leaves`]), so a
/// node cannot accept a claim, forget it, and still agree on the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationState {
    pub snapshot_root: Hash,
    pub accounts: BTreeMap<String, MigrationAccount>,
}

impl MigrationState {
    /// Seed the ledger from genesis's snapshot: nothing claimed yet.
    pub fn from_snapshot(snapshot: &MigrationSnapshot) -> MigrationState {
        MigrationState {
            snapshot_root: snapshot.state_root(),
            accounts: snapshot
                .accounts
                .iter()
                .map(|(address, account)| {
                    (
                        address.clone(),
                        MigrationAccount {
                            apex: account.apex,
                            usdc_micro: account.usdc_micro,
                            claimed_apex: 0,
                            claimed_usdc: 0,
                        },
                    )
                })
                .collect(),
        }
    }

    /// What is left unclaimed for a v1 address, or `None` if the address is
    /// not in the snapshot.
    pub fn remaining(&self, address: &str) -> Option<(u64, u64)> {
        self.accounts
            .get(address)
            .map(|a| (a.remaining_apex(), a.remaining_usdc()))
    }

    /// Read-only check of a claim: the account must exist in the snapshot,
    /// something must remain, and the requested amounts must fit in it.
    /// Returns the claimed totals after this claim, so the caller can commit
    /// them without a second, fallible step.
    pub fn check_claim(&self, address: &str, apex: u64, usdc: u64) -> Result<(u64, u64)> {
        let account = self
            .accounts
            .get(address)
            .ok_or(Error::UnknownMigrationAccount)?;
        let (left_apex, left_usdc) = (account.remaining_apex(), account.remaining_usdc());
        if left_apex == 0 && left_usdc == 0 {
            return Err(Error::MigrationExhausted);
        }
        if apex > left_apex || usdc > left_usdc {
            return Err(Error::MigrationOverClaim {
                apex_remaining: left_apex,
                usdc_remaining: left_usdc,
            });
        }
        // Both sums are bounded by the snapshot amounts, so they cannot wrap.
        Ok((account.claimed_apex + apex, account.claimed_usdc + usdc))
    }

    /// Debit the v1 account: record the claimed amounts. Only call after
    /// [`MigrationState::check_claim`] passed and the v2 credit is assured.
    pub fn record_claim(&mut self, address: &str, apex: u64, usdc: u64) -> Result<()> {
        let (claimed_apex, claimed_usdc) = self.check_claim(address, apex, usdc)?;
        let account = self.accounts.get_mut(address).expect("checked");
        account.claimed_apex = claimed_apex;
        account.claimed_usdc = claimed_usdc;
        Ok(())
    }

    /// Commitments of this ledger for the state tree: the snapshot root and,
    /// per v1 address that has been claimed from, the claimed amounts.
    pub fn leaves(&self, leaves: &mut BTreeMap<Address, Hash>) {
        leaves.insert(migration_root_leaf(), self.snapshot_root);
        for (address, account) in &self.accounts {
            if account.claimed_apex == 0 && account.claimed_usdc == 0 {
                continue;
            }
            let mut e = Encoder::new(b"FNDMIG1");
            e.u64(account.claimed_apex);
            e.u64(account.claimed_usdc);
            leaves.insert(migration_claim_leaf(address), sha256(&e.finish()));
        }
    }

    pub fn encode(&self, e: &mut Encoder) {
        e.u32(self.accounts.len() as u32);
        e.fixed(&self.snapshot_root);
        for (address, account) in &self.accounts {
            e.bytes(address.as_bytes());
            e.u64(account.apex);
            e.u64(account.usdc_micro);
            e.u64(account.claimed_apex);
            e.u64(account.claimed_usdc);
        }
    }

    pub fn decode(d: &mut Decoder<'_>) -> Result<MigrationState> {
        let count = d.u32()?;
        if count > MAX_MIGRATION_ACCOUNTS {
            return Err(Error::Decode("too many migration accounts"));
        }
        let snapshot_root = d.array32()?;
        let mut accounts = BTreeMap::new();
        for _ in 0..count {
            let raw = d.bytes(MAX_V1_ADDRESS_LEN)?;
            let address = String::from_utf8(raw.to_vec())
                .map_err(|_| Error::Decode("v1 address is not utf-8"))?;
            if !is_v1_address(&address) {
                return Err(Error::Decode("bad v1 address in migration state"));
            }
            let account = MigrationAccount {
                apex: d.u64()?,
                usdc_micro: d.u64()?,
                claimed_apex: d.u64()?,
                claimed_usdc: d.u64()?,
            };
            if account.claimed_apex > account.apex || account.claimed_usdc > account.usdc_micro {
                return Err(Error::Decode("migration claim exceeds the snapshot amount"));
            }
            if accounts.insert(address, account).is_some() {
                return Err(Error::Decode("duplicate v1 address in migration state"));
            }
        }
        Ok(MigrationState {
            snapshot_root,
            accounts,
        })
    }
}

/// Tree key of the snapshot-root commitment.
pub fn migration_root_leaf() -> Address {
    sha256(b"fondula-migration-root-v1")
}

/// Tree key of a v1 account's claimed-amount commitment.
pub fn migration_claim_leaf(v1_address: &str) -> Address {
    sha256(format!("fondula-migration-claim-v1|{v1_address}").as_bytes())
}

/// The exact message a v1 key signs to claim:
///
/// ```text
/// CLAIM|fondula|<chain id>|<snapshotRoot>|<v1Address>|<v2Address>|<amountApex>|<amountUsdc>
/// ```
///
/// `<snapshotRoot>` is lowercase hex, `<v2Address>` the canonical `fnd1...`
/// rendering, and the amounts are decimal. The chain id binds the claim to
/// one chain, the snapshot root to one frozen v1 state, and the v2 address to
/// the account that receives - so a v1 signature cannot be replayed on
/// another chain, another snapshot, or another recipient.
pub fn claim_message(
    chain_id: &str,
    snapshot_root: &Hash,
    v1_address: &str,
    v2_address: &Address,
    amount_apex: u64,
    amount_usdc: u64,
) -> Vec<u8> {
    format!(
        "{CLAIM_DOMAIN}|{chain_id}|{}|{v1_address}|{}|{amount_apex}|{amount_usdc}",
        hex::encode(snapshot_root),
        identity::address_to_string(v2_address)
    )
    .into_bytes()
}

/// The one classical verification in v2: check the v1 Ed25519 signature.
///
/// `verify_strict` refuses malleable signatures and weak keys. Any malformed
/// input (not a curve point, wrong length) is simply `false`.
pub fn verify_v1_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    key.verify_strict(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> MigrationSnapshot {
        let mut accounts = BTreeMap::new();
        accounts.insert(
            "auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            V1Account {
                apex: 10,
                usdc_micro: 5,
                nonce: 1,
            },
        );
        accounts.insert(
            "auhi1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            V1Account {
                apex: 20,
                usdc_micro: 0,
                nonce: 2,
            },
        );
        MigrationSnapshot {
            height: 42,
            accounts,
        }
    }

    #[test]
    fn root_matches_the_v1_javascript_state_root() {
        // Computed with tools/v2-migration-snapshot.js stateRoot (v1 repo) on
        // the same snapshot: the canonicalisation is reused exactly.
        let expected = "c18e90f10b8dcb69de00bd6a9396de3587bdec734bbe635f96d57960b9fdb43e";
        assert_eq!(hex::encode(&snapshot().state_root()), expected);
        // Order in the map does not matter; the lines are sorted.
        let mut reversed = snapshot();
        reversed.accounts = reversed.accounts.into_iter().rev().collect();
        assert_eq!(reversed.state_root(), snapshot().state_root());
    }

    #[test]
    fn canonical_text_roundtrips_and_is_the_preimage() {
        let original = snapshot();
        let text = original.to_canonical_text();
        let parsed = MigrationSnapshot::parse(&text).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(parsed.state_root(), original.state_root());
        // The text is exactly the preimage.
        assert_eq!(text.trim_end_matches('\n'), original.canonical_preimage());
        // Order is normalised on parsing, not required in the file.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(3, 4);
        let shuffled = lines.join("\n");
        assert_eq!(
            MigrationSnapshot::parse(&shuffled).unwrap().state_root(),
            original.state_root()
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_a_loose_or_foreign_owned_snapshot() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let path = std::env::temp_dir().join(format!(
            "fondula-snapshot-test-{}-{:?}.txt",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::write(&path, snapshot().to_canonical_text()).unwrap();

        // 0600, owned by us: loads and parses.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(MigrationSnapshot::load(&path).unwrap(), snapshot());

        // Group/other readable: refused, not fixed.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            MigrationSnapshot::load(&path).unwrap_err(),
            Error::KeyPermissions(_)
        ));

        // Foreign owner: refused. chown needs privileges; unprivileged, the
        // same branch is checked directly with a foreign uid.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let owner = fs::metadata(&path).unwrap().uid();
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&path, Some(owner + 1), Some(owner + 1)).unwrap();
            assert!(matches!(
                MigrationSnapshot::load(&path).unwrap_err(),
                Error::KeyOwnership(_)
            ));
        } else {
            assert!(matches!(
                identity::check_private_metadata(&path, 0o600, owner + 1, owner),
                Err(Error::KeyOwnership(_))
            ));
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn parse_rejects_malformed_snapshots() {
        assert!(MigrationSnapshot::parse("").is_err());
        assert!(MigrationSnapshot::parse("not-the-domain\nheight=1\naccounts=0\n").is_err());
        assert!(MigrationSnapshot::parse("fondula-migration-v1\nheight=x\naccounts=0\n").is_err());
        // Count mismatch.
        assert!(MigrationSnapshot::parse(
            "fondula-migration-v1\nheight=1\naccounts=2\nauhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1:2:3\n"
        )
        .is_err());
        // Duplicate address.
        assert!(MigrationSnapshot::parse(
            "fondula-migration-v1\nheight=1\naccounts=2\nauhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1:2:3\nauhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1:2:3\n"
        )
        .is_err());
        // Non-canonical number.
        assert!(MigrationSnapshot::parse(
            "fondula-migration-v1\nheight=1\naccounts=1\nauhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:007:2:3\n"
        )
        .is_err());
        // Not a v1 address.
        assert!(MigrationSnapshot::parse(
            "fondula-migration-v1\nheight=1\naccounts=1\nauhi1ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:1:2:3\n"
        )
        .is_err());
    }

    #[test]
    fn v1_address_is_the_v1_scheme() {
        // v1: 'auhi1' + sha256(pubkey).hex[..36]
        let pubkey = [7u8; 32];
        let digest = sha256(&pubkey);
        assert_eq!(
            MigrationSnapshot::v1_address(&pubkey),
            format!("auhi1{}", &hex::encode(&digest)[..36])
        );
        assert!(is_v1_address(&MigrationSnapshot::v1_address(&pubkey)));
        assert!(!is_v1_address("auhi1"));
        assert!(!is_v1_address("fnd1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(!is_v1_address("auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn claims_are_bounded_and_tracked() {
        let mut state = MigrationState::from_snapshot(&snapshot());
        let address = "auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(state.remaining(address), Some((10, 5)));
        state.check_claim(address, 10, 5).unwrap();
        state.record_claim(address, 6, 5).unwrap();
        assert_eq!(state.remaining(address), Some((4, 0)));
        assert_eq!(
            state.check_claim(address, 5, 0).unwrap_err(),
            Error::MigrationOverClaim {
                apex_remaining: 4,
                usdc_remaining: 0
            }
        );
        state.record_claim(address, 4, 0).unwrap();
        assert_eq!(
            state.check_claim(address, 0, 0).unwrap_err(),
            Error::MigrationExhausted
        );
        assert_eq!(
            state
                .check_claim("auhi1cccccccccccccccccccccccccccccccccccc", 1, 0)
                .unwrap_err(),
            Error::UnknownMigrationAccount
        );
    }

    #[test]
    fn migration_state_encoding_roundtrips_and_commits() {
        let mut state = MigrationState::from_snapshot(&snapshot());
        state
            .record_claim("auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1, 2)
            .unwrap();
        let mut e = Encoder::new(b"");
        state.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        let decoded = MigrationState::decode(&mut d).unwrap();
        d.finish().unwrap();
        assert_eq!(decoded, state);

        let mut before = BTreeMap::new();
        state.leaves(&mut before);
        let mut claimed_more = state.clone();
        claimed_more
            .record_claim("auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1, 0)
            .unwrap();
        let mut after = BTreeMap::new();
        claimed_more.leaves(&mut after);
        assert_ne!(before, after, "claimed amounts are committed");

        // Corrupt claimed > frozen is refused by the decoder.
        let mut bad = state.clone();
        bad.accounts
            .get_mut("auhi1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap()
            .claimed_apex = 11;
        let mut e = Encoder::new(b"");
        bad.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        assert!(MigrationState::decode(&mut d).is_err());
    }

    #[test]
    fn ed25519_check_accepts_only_the_right_signature() {
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[9u8; 32]);
        let public = key.verifying_key().to_bytes();
        let message = b"CLAIM|fondula|fondula-2|...";
        let signature = key.sign(message).to_bytes();
        assert!(verify_v1_signature(&public, message, &signature));
        assert!(!verify_v1_signature(&public, b"other", &signature));
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(!verify_v1_signature(&public, message, &tampered));
        // A different key does not verify.
        let other = SigningKey::from_bytes(&[10u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_v1_signature(&other, message, &signature));
    }
}
