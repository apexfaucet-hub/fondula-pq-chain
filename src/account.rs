//! Accounts: a nonce, balances per asset, and resting CLOB orders.
//!
//! The account hash is what the state tree commits to per address, so it
//! covers the nonce, every balance *and* every resting order - a proof of an
//! account is a proof of all of it (the v2 review demanded order commitments).

use crate::asset::Asset;
use crate::codec::{Decoder, Encoder};
use crate::order::{Order, OrderId, MAX_ORDERS_PER_ACCOUNT};
use crate::{sha256, Error, Hash, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Next expected transaction nonce. Starts at 0.
    pub nonce: u64,
    /// Non-zero balances only; a zero balance is an absent entry so the
    /// hash has exactly one representation per account.
    pub balances: BTreeMap<Asset, u64>,
    /// Resting orders owned by this account, keyed by order id.
    pub orders: BTreeMap<OrderId, Order>,
}

impl Account {
    pub fn new(nonce: u64) -> Self {
        Self {
            nonce,
            balances: BTreeMap::new(),
            orders: BTreeMap::new(),
        }
    }

    pub fn balance(&self, asset: Asset) -> u64 {
        self.balances.get(&asset).copied().unwrap_or(0)
    }

    pub fn credit(&mut self, asset: Asset, amount: u64) -> Result<()> {
        if amount == 0 {
            return Ok(());
        }
        let next = self
            .balance(asset)
            .checked_add(amount)
            .ok_or(Error::BalanceOverflow)?;
        self.balances.insert(asset, next);
        Ok(())
    }

    pub fn debit(&mut self, asset: Asset, amount: u64) -> Result<()> {
        let have = self.balance(asset);
        if have < amount {
            return Err(Error::InsufficientFunds {
                asset,
                have,
                need: amount,
            });
        }
        let left = have - amount;
        if left == 0 {
            self.balances.remove(&asset);
        } else {
            self.balances.insert(asset, left);
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balances.is_empty() && self.orders.is_empty()
    }

    pub fn order(&self, id: &OrderId) -> Option<&Order> {
        self.orders.get(id)
    }

    /// Canonical hash of the account, committed to by the state tree. It
    /// covers the nonce, every balance and every resting order.
    pub fn hash(&self) -> Hash {
        let mut e = Encoder::new(b"FNDACC2");
        e.u64(self.nonce);
        let non_zero: Vec<(&Asset, &u64)> = self
            .balances
            .iter()
            .filter(|(_, amount)| **amount != 0)
            .collect();
        e.u32(non_zero.len() as u32);
        for (asset, amount) in non_zero {
            e.u8(asset.code());
            e.u64(*amount);
        }
        e.u32(self.orders.len() as u32);
        for (id, order) in &self.orders {
            e.fixed(id);
            order.encode(&mut e);
        }
        sha256(&e.finish())
    }

    pub fn encode(&self, e: &mut Encoder) {
        e.u64(self.nonce);
        e.u32(self.balances.len() as u32);
        for (asset, amount) in &self.balances {
            e.u8(asset.code());
            e.u64(*amount);
        }
        e.u32(self.orders.len() as u32);
        for (id, order) in &self.orders {
            e.fixed(id);
            order.encode(e);
        }
    }

    pub fn decode(d: &mut Decoder<'_>) -> Result<Account> {
        let nonce = d.u64()?;
        let count = d.u32()?;
        if count > 16 {
            return Err(Error::Decode("too many balance entries"));
        }
        let mut balances = BTreeMap::new();
        for _ in 0..count {
            let asset = Asset::from_code(d.u8()?)?;
            let amount = d.u64()?;
            if amount == 0 {
                return Err(Error::Decode("zero balance entry"));
            }
            if balances.insert(asset, amount).is_some() {
                return Err(Error::Decode("duplicate balance entry"));
            }
        }
        let order_count = d.u32()? as usize;
        if order_count > MAX_ORDERS_PER_ACCOUNT {
            return Err(Error::Decode("too many order entries"));
        }
        let mut orders = BTreeMap::new();
        for _ in 0..order_count {
            let id = d.array32()?;
            let order = Order::decode(d)?;
            if orders.insert(id, order).is_some() {
                return Err(Error::Decode("duplicate order entry"));
            }
        }
        Ok(Account {
            nonce,
            balances,
            orders,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debit_credit_and_hash() {
        let mut a = Account::new(0);
        a.credit(Asset::Apex, 10).unwrap();
        a.credit(Asset::Fee, 3).unwrap();
        assert_eq!(a.balance(Asset::Apex), 10);
        a.debit(Asset::Apex, 4).unwrap();
        assert_eq!(a.balance(Asset::Apex), 6);
        a.debit(Asset::Apex, 6).unwrap();
        assert_eq!(a.balance(Asset::Apex), 0);
        // Zero balance is an absent entry, not a stored zero.
        assert!(!a.balances.contains_key(&Asset::Apex));

        let h = a.hash();
        let mut b = a.clone();
        assert_eq!(b.hash(), h);
        b.nonce = 1;
        assert_ne!(b.hash(), h, "nonce is committed");
        b.nonce = 0;
        b.credit(Asset::Usdc, 1).unwrap();
        assert_ne!(b.hash(), h, "balances are committed");
    }

    #[test]
    fn overdraft_refused() {
        let mut a = Account::new(0);
        a.credit(Asset::Usdc, 5).unwrap();
        assert_eq!(
            a.debit(Asset::Usdc, 6).unwrap_err(),
            Error::InsufficientFunds {
                asset: Asset::Usdc,
                have: 5,
                need: 6
            }
        );
        assert_eq!(a.balance(Asset::Usdc), 5);
    }

    #[test]
    fn overflow_refused() {
        let mut a = Account::new(0);
        a.credit(Asset::Apex, u64::MAX).unwrap();
        assert_eq!(
            a.credit(Asset::Apex, 1).unwrap_err(),
            Error::BalanceOverflow
        );
    }

    #[test]
    fn encoding_roundtrip() {
        let mut a = Account::new(7);
        a.credit(Asset::Apex, 1).unwrap();
        a.credit(Asset::Fee, 2).unwrap();
        let mut e = Encoder::new(b"");
        a.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        assert_eq!(Account::decode(&mut d).unwrap(), a);
    }

    #[test]
    fn resting_orders_are_committed_and_roundtrip() {
        use crate::order::{Order, Side};

        let mut a = Account::new(0);
        a.credit(Asset::Usdc, 10_000).unwrap();
        let without_orders = a.hash();
        a.orders.insert(
            [1u8; 32],
            Order {
                side: Side::Buy,
                price: 500,
                qty: 20,
                reserved: 10_000,
                expiry: 0,
                placed_at: 3,
            },
        );
        assert_ne!(a.hash(), without_orders, "orders are part of the leaf");
        assert!(!a.is_empty());

        // The full account, orders included, survives the state encoding.
        let mut e = Encoder::new(b"");
        a.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        let decoded = Account::decode(&mut d).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(decoded.hash(), a.hash());

        // A partial fill changes the committed order.
        let before = a.hash();
        let order = a.orders.get_mut(&[1u8; 32]).unwrap();
        order.qty = 10;
        order.reserved = 5_000;
        assert_ne!(a.hash(), before);
    }
}
