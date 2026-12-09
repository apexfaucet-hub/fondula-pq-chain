//! The join grant: onboarding a new ML-DSA-65 key with a fixed APEX gift and
//! the FEE that lets it trade.
//!
//! A caller posts only its public key; the node derives the `fnd1` address
//! itself (never accepting a typed address the caller may not own), then pays
//! [`GRANT_APEX`] and [`GRANT_FEE`] from the genesis proposer account as two
//! ordinary signed transfers in one block - real transactions in the chain's
//! history, not balance edits. FEE is the fee asset: without it a joined key
//! could hold APEX but never place an order.
//!
//! Limits live in a small ledger persisted in the data directory:
//! - one grant per address, ever;
//! - at most [`DAILY_GRANT_CAP`] grants per UTC day.
//!
//! The ledger counts grants, not transfers: paying two assets is still one
//! grant. The ledger file holds no secrets, but it decides who gets money, so
//! it is held to the same rule as the key file: 0600 and owned by the running
//! user, refused (never fixed) otherwise.

use crate::codec::{Decoder, Encoder};
use crate::identity::{self, Address};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

/// APEX granted once per address.
pub const GRANT_APEX: u64 = 100;

/// FEE granted once per address, alongside the APEX: enough for a few
/// orders (an order envelope is ~3.8 KB, so one fee is ~3.9k).
pub const GRANT_FEE: u64 = 20_000;

/// Grants allowed per UTC day.
pub const DAILY_GRANT_CAP: u32 = 100;

/// Name of the ledger file inside the data directory.
pub const LEDGER_FILE_NAME: &str = "join-ledger.bin";

const LEDGER_TAG: &[u8] = b"FNDJOIN1";
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// The UTC day of a unix timestamp. One day is one cap window.
pub fn day_of(now: u64) -> u64 {
    now / SECONDS_PER_DAY
}

/// Every join grant ever made: address -> the day it was granted.
///
/// A `BTreeMap` keeps the encoding deterministic. Entries are never removed
/// by normal operation: "one grant per address ever" is the point.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinLedger {
    grants: BTreeMap<Address, u64>,
}

impl JoinLedger {
    /// Load `<dir>/join-ledger.bin`, or an empty ledger when it does not
    /// exist yet. An existing file that is loose or foreign-owned is refused.
    pub fn load(dir: &Path) -> Result<JoinLedger> {
        let path = dir.join(LEDGER_FILE_NAME);
        if !path.exists() {
            return Ok(JoinLedger::default());
        }
        let meta =
            fs::metadata(&path).map_err(|e| Error::Io(format!("stat {}: {e}", path.display())))?;
        identity::check_private_file(&path, &meta)?;
        let bytes =
            fs::read(&path).map_err(|e| Error::Io(format!("read {}: {e}", path.display())))?;
        Self::decode(&bytes)
    }

    /// Persist atomically (write a 0600 temp file, fsync, rename).
    pub fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(LEDGER_FILE_NAME);
        let tmp = dir.join(format!("{LEDGER_FILE_NAME}.tmp"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| Error::Io(format!("create {}: {e}", tmp.display())))?;
        #[cfg(unix)]
        {
            // The mode above only applies on creation: a stale temp file must
            // not keep looser permissions.
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::Io(format!("chmod {}: {e}", tmp.display())))?;
        }
        file.write_all(&self.encode())
            .map_err(|e| Error::Io(format!("write {}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| Error::Io(format!("sync {}: {e}", tmp.display())))?;
        fs::rename(&tmp, &path)
            .map_err(|e| Error::Io(format!("rename {}: {e}", path.display())))?;
        Ok(())
    }

    pub fn total(&self) -> u32 {
        self.grants.len() as u32
    }

    /// Grants already made on the day of `now`.
    pub fn grants_today(&self, now: u64) -> u32 {
        let day = day_of(now);
        self.grants.values().filter(|d| **d == day).count() as u32
    }

    pub fn has_granted(&self, address: &Address) -> bool {
        self.grants.contains_key(address)
    }

    /// Reserve one grant for `address`: refuses a repeat and a full day.
    /// The caller persists the ledger and only then pays.
    pub fn record(&mut self, address: Address, now: u64) -> Result<()> {
        if self.grants.contains_key(&address) {
            return Err(Error::JoinAlreadyGranted);
        }
        if self.grants_today(now) >= DAILY_GRANT_CAP {
            return Err(Error::JoinDailyCap(DAILY_GRANT_CAP));
        }
        self.grants.insert(address, day_of(now));
        Ok(())
    }

    /// Drop a reservation whose payout failed (nothing was paid).
    pub fn undo(&mut self, address: &Address) {
        self.grants.remove(address);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(LEDGER_TAG);
        e.u32(self.grants.len() as u32);
        for (address, day) in &self.grants {
            e.fixed(address);
            e.u64(*day);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<JoinLedger> {
        let mut d = Decoder::new(bytes, LEDGER_TAG)?;
        let count = d.u32()?;
        // 40 bytes per entry: refuse a count the input cannot hold before
        // reserving anything.
        if count as u64 * 40 > bytes.len() as u64 {
            return Err(Error::Decode("join ledger count exceeds its bytes"));
        }
        let mut grants = BTreeMap::new();
        for _ in 0..count {
            let address = d.array32()?;
            let day = d.u64()?;
            if grants.insert(address, day).is_some() {
                return Err(Error::Decode("duplicate address in join ledger"));
            }
        }
        d.finish()?;
        Ok(JoinLedger { grants })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(n: u64) -> Address {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&n.to_le_bytes());
        a
    }

    #[test]
    fn one_grant_per_address_and_a_daily_cap() {
        let mut ledger = JoinLedger::default();
        let day1 = 10 * SECONDS_PER_DAY + 5;
        for i in 0..DAILY_GRANT_CAP as u64 {
            ledger.record(address(i), day1).unwrap();
        }
        assert_eq!(ledger.total(), DAILY_GRANT_CAP);
        assert_eq!(ledger.grants_today(day1), DAILY_GRANT_CAP);

        // The 101st of the day is refused...
        assert_eq!(
            ledger.record(address(1_000), day1).unwrap_err(),
            Error::JoinDailyCap(DAILY_GRANT_CAP)
        );
        // ...and so is a repeat, even on a fresh day.
        assert_eq!(
            ledger
                .record(address(0), day1 + SECONDS_PER_DAY)
                .unwrap_err(),
            Error::JoinAlreadyGranted
        );
        // A new day opens a new window for a new address.
        ledger
            .record(address(1_000), day1 + SECONDS_PER_DAY)
            .unwrap();
        assert_eq!(ledger.grants_today(day1), DAILY_GRANT_CAP);
        assert_eq!(ledger.grants_today(day1 + SECONDS_PER_DAY), 1);
        assert_eq!(ledger.total(), DAILY_GRANT_CAP + 1);

        // A failed payout releases the reservation.
        ledger.undo(&address(1_000));
        assert!(!ledger.has_granted(&address(1_000)));
        assert_eq!(ledger.total(), DAILY_GRANT_CAP);
    }

    #[test]
    fn encoding_roundtrips_and_refuses_duplicates() {
        let mut ledger = JoinLedger::default();
        ledger.record(address(1), 7).unwrap();
        ledger.record(address(2), 7).unwrap();
        let decoded = JoinLedger::decode(&ledger.encode()).unwrap();
        assert_eq!(decoded, ledger);
        assert_eq!(decoded.grants_today(7), 2);
        assert_eq!(decoded.grants_today(SECONDS_PER_DAY), 0);

        // Trailing bytes are refused.
        let mut longer = ledger.encode();
        longer.push(0);
        assert!(JoinLedger::decode(&longer).is_err());

        // A hand-built ledger with the same address twice is refused.
        let mut e = Encoder::new(LEDGER_TAG);
        e.u32(2);
        e.fixed(&address(1));
        e.u64(1);
        e.fixed(&address(1));
        e.u64(2);
        assert_eq!(
            JoinLedger::decode(&e.finish()).unwrap_err(),
            Error::Decode("duplicate address in join ledger")
        );

        // A count the bytes cannot hold is refused before allocating.
        let mut e = Encoder::new(LEDGER_TAG);
        e.u32(u32::MAX);
        assert!(JoinLedger::decode(&e.finish()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ledger_file_is_0600_and_enforced() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "fondula-join-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // No file yet: an empty ledger.
        let mut ledger = JoinLedger::load(&dir).unwrap();
        assert_eq!(ledger.total(), 0);

        ledger.record(address(1), 100).unwrap();
        ledger.save(&dir).unwrap();
        let path = dir.join(LEDGER_FILE_NAME);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(JoinLedger::load(&dir).unwrap(), ledger);

        // A loose ledger is refused, not fixed.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            JoinLedger::load(&dir).unwrap_err(),
            Error::KeyPermissions(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
