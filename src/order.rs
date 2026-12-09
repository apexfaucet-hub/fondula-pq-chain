//! Orders, sides and fills for the APEX/USDC CLOB.
//!
//! Escrow rules (ported from the v1 exchange):
//!
//! - a resting BUY holds `qty * price` USDC,
//! - a resting SELL holds `qty` APEX,
//! - `reserved` is always exactly what the *remaining* quantity needs, so a
//!   partial fill reduces escrow by exactly the matched notional and a cancel
//!   refunds exactly the remainder.
//!
//! An order lives inside its owner's [`crate::account::Account`], which is why
//! the account hash commits to resting orders: an account proof proves them.
//! An order id is the hash of the transaction that placed it, so it needs no
//! hidden counter and is unique per chain (nonces prevent a replay).

use crate::asset::Asset;
use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::identity::{self, Address};
use crate::{Error, Hash, Result};

/// An order id: the hash of the placing transaction.
pub type OrderId = Hash;

/// Maximum number of resting orders one account may hold.
pub const MAX_ORDERS_PER_ACCOUNT: usize = 1024;

/// The taker fee on the APEX/USDC market: 3 per mille (0.3%) of the traded
/// notional, in USDC, paid by the taker to the block proposer.
pub const TAKER_FEE_PER_MILLE: u128 = 3;

/// Which way an order trades.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    /// Buy APEX with USDC.
    Buy,
    /// Sell APEX for USDC.
    Sell,
}

impl Side {
    /// Stable wire code. Never renumber.
    pub fn code(self) -> u8 {
        match self {
            Side::Buy => 1,
            Side::Sell => 2,
        }
    }

    pub fn from_code(code: u8) -> Result<Side> {
        match code {
            1 => Ok(Side::Buy),
            2 => Ok(Side::Sell),
            other => Err(Error::UnknownSide(other)),
        }
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Side::Buy => "BUY",
            Side::Sell => "SELL",
        }
    }

    /// The asset an order of this side holds in escrow.
    pub fn escrow_asset(self) -> Asset {
        match self {
            Side::Buy => Asset::Usdc,
            Side::Sell => Asset::Apex,
        }
    }

    /// The opposite side.
    pub fn opposite(self) -> Side {
        match self {
            Side::Buy => Side::Sell,
            Side::Sell => Side::Buy,
        }
    }
}

/// What an order of this side/price/qty must hold in escrow.
///
/// `None` means the notional does not fit in a `u64`: refusing is the only
/// safe answer, because a wrapped product would under-reserve and mint.
pub fn escrow_need(side: Side, price: u64, qty: u64) -> Option<u64> {
    match side {
        Side::Buy => {
            let need = (qty as u128) * (price as u128);
            if need > u64::MAX as u128 {
                None
            } else {
                Some(need as u64)
            }
        }
        Side::Sell => Some(qty),
    }
}

/// The taker fee for a traded notional: floor(usd * 3 / 1000).
///
/// The fee is the **taker's**, never the maker's: on a taker buy it is added
/// to what the taker pays, on a taker sell it is taken from what the taker
/// receives. The maker nets exactly `price * qty` on its side.
pub fn taker_fee(usd: u64) -> u64 {
    ((usd as u128) * TAKER_FEE_PER_MILLE / 1000) as u64
}

/// A resting order. The owner is the account that holds it and the id is the
/// map key, so neither is duplicated here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub side: Side,
    /// USDC per APEX.
    pub price: u64,
    /// Remaining APEX quantity.
    pub qty: u64,
    /// Escrowed funds backing `qty`: USDC for a BUY, APEX for a SELL.
    pub reserved: u64,
    /// Unix seconds after which the order is inert; 0 = no expiry.
    pub expiry: u64,
    /// Block timestamp at placement: price-time priority, tie-broken by id.
    pub placed_at: u64,
}

impl Order {
    /// Escrow this order's remaining quantity needs.
    pub fn need(&self) -> Option<u64> {
        escrow_need(self.side, self.price, self.qty)
    }

    /// Inert once `now > expiry`, the same rule as a transaction's expiry:
    /// an order is still live at `now == expiry`.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expiry != 0 && now > self.expiry
    }

    pub fn encode(&self, e: &mut Encoder) {
        e.u8(self.side.code());
        e.u64(self.price);
        e.u64(self.qty);
        e.u64(self.reserved);
        e.u64(self.expiry);
        e.u64(self.placed_at);
    }

    pub fn decode(d: &mut Decoder<'_>) -> Result<Order> {
        let side = Side::from_code(d.u8()?)?;
        let price = d.u64()?;
        let qty = d.u64()?;
        let reserved = d.u64()?;
        let expiry = d.u64()?;
        let placed_at = d.u64()?;
        if qty == 0 {
            return Err(Error::Decode("order quantity is zero"));
        }
        if price == 0 {
            return Err(Error::Decode("order price is zero"));
        }
        let need = escrow_need(side, price, qty).ok_or(Error::Decode("order escrow overflows"))?;
        if reserved != need {
            return Err(Error::Decode("order escrow does not match its quantity"));
        }
        Ok(Order {
            side,
            price,
            qty,
            reserved,
            expiry,
            placed_at,
        })
    }
}

/// One settled match, attributed to both orders and both accounts.
///
/// `height` is stamped by the chain when the block that produced the fill is
/// applied; a fill produced by a bare [`crate::State::execute`] carries 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {
    pub maker_order: OrderId,
    pub taker_order: OrderId,
    pub maker: Address,
    pub taker: Address,
    /// The taker's side.
    pub side: Side,
    pub price: u64,
    pub qty: u64,
    pub height: u64,
}

impl Fill {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"maker\":\"{}\",\"taker\":\"{}\",\"side\":\"{}\",\"price\":{},\"qty\":{},\"height\":{},\"makerOrder\":\"{}\",\"takerOrder\":\"{}\"}}",
            identity::address_to_string(&self.maker),
            identity::address_to_string(&self.taker),
            self.side.symbol(),
            self.price,
            self.qty,
            self.height,
            hex::encode(&self.maker_order),
            hex::encode(&self.taker_order),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escrow_need_is_checked_u128_math() {
        assert_eq!(escrow_need(Side::Buy, 600, 1000), Some(600_000));
        assert_eq!(escrow_need(Side::Sell, 123, 456), Some(456));
        // The product overflows u64: refused, never wrapped.
        assert_eq!(escrow_need(Side::Buy, u64::MAX / 2 + 1, 3), None);
        assert_eq!(escrow_need(Side::Buy, u64::MAX, 2), None);
        // The exact boundary is accepted.
        assert_eq!(escrow_need(Side::Buy, 1, u64::MAX), Some(u64::MAX));
        assert_eq!(escrow_need(Side::Buy, u64::MAX, 1), Some(u64::MAX));
    }

    #[test]
    fn fee_is_three_per_mille_floored() {
        assert_eq!(taker_fee(1_000_000), 3_000);
        assert_eq!(taker_fee(500_000), 1_500);
        assert_eq!(taker_fee(333), 0); // floor
        assert_eq!(taker_fee(u64::MAX), (u64::MAX as u128 * 3 / 1000) as u64);
    }

    #[test]
    fn order_roundtrip_and_invariants() {
        let order = Order {
            side: Side::Buy,
            price: 500,
            qty: 100,
            reserved: 50_000,
            expiry: 0,
            placed_at: 7,
        };
        let mut e = Encoder::new(b"");
        order.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        assert_eq!(Order::decode(&mut d).unwrap(), order);

        // Escrow that does not match the quantity is refused, not trusted.
        let mut bad = order.clone();
        bad.reserved -= 1;
        let mut e = Encoder::new(b"");
        bad.encode(&mut e);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes, b"").unwrap();
        assert!(Order::decode(&mut d).is_err());
    }

    #[test]
    fn expiry_matches_the_transaction_rule() {
        let mut order = Order {
            side: Side::Sell,
            price: 1,
            qty: 1,
            reserved: 1,
            expiry: 100,
            placed_at: 0,
        };
        assert!(!order.is_expired(100), "live at now == expiry, like a tx");
        assert!(order.is_expired(101), "inert after expiry");
        order.expiry = 0;
        assert!(!order.is_expired(u64::MAX), "0 means no expiry");
    }

    #[test]
    fn side_codes_are_stable() {
        for side in [Side::Buy, Side::Sell] {
            assert_eq!(Side::from_code(side.code()).unwrap(), side);
        }
        assert_eq!(Side::Buy.code(), 1);
        assert_eq!(Side::Sell.code(), 2);
        assert_eq!(Side::from_code(0).unwrap_err(), Error::UnknownSide(0));
        assert_eq!(Side::Buy.escrow_asset(), Asset::Usdc);
        assert_eq!(Side::Sell.escrow_asset(), Asset::Apex);
        assert_eq!(Side::Buy.opposite(), Side::Sell);
    }
}
