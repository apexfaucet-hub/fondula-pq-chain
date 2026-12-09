//! World state: accounts, resting orders and the state root.
//!
//! Execution is atomic: every check runs before any mutation, and mutations
//! are staged in a scratch map that is only committed on success. A refused
//! transaction changes nothing - no partial transfer, no nonce bump, no fee.
//!
//! The CLOB is a price-time priority book derived from the orders held inside
//! accounts (so the state root commits to it). Rules ported from the v1
//! exchange:
//!
//! - a resting BUY escrows `qty * price` USDC, a resting SELL escrows `qty`
//!   APEX, and `reserved` always equals what the remaining quantity needs;
//! - a fill settles the maker's leg *from escrow* and the taker's leg from its
//!   balance; the 0.3% fee is the taker's (added to a buy's cost, deducted
//!   from a sell's proceeds) and reaches the proposer exactly once;
//! - a quote that cannot settle is refunded and dropped, never silently lost,
//!   but a taker-side failure aborts the transaction instead of deleting an
//!   innocent maker's order;
//! - the taker's own maker orders are skipped, never deleted, and a taker that
//!   could only cross itself is refused rather than rested into its own book.

use crate::account::Account;
use crate::asset::Asset;
use crate::codec::{Decoder, Encoder};
use crate::identity::Address;
use crate::merkle::{self, SparseTree};
use crate::migration::{self, MigrationSnapshot, MigrationState};
use crate::order::{
    escrow_need, taker_fee, Fill, Order, OrderId, Side, MAX_ORDERS_PER_ACCOUNT,
};
use crate::tx::{ClaimV1, FeeSchedule, OrderCancel, OrderPlace, SignedTx, Transfer, TxKind};
use crate::{Error, Hash, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Stable reason reported when a remainder is not rested to avoid a
/// self-cross: `Executed::rest_refused` carries exactly this string.
pub const SELF_CROSS_REASON: &str =
    "self-cross: remainder not rested into the taker's own order";

/// What a successful execution produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Executed {
    pub tx_hash: Hash,
    pub kind: TxKind,
    pub fee_paid: u64,
    /// The order that rested, if any.
    pub order_id: Option<OrderId>,
    /// Escrow refunded by a cancel.
    pub refunded: u64,
    /// Settled matches, in execution order.
    pub fills: Vec<Fill>,
    /// Remainder that could not rest because it would have crossed the
    /// taker's own orders. Zero when everything filled or rested.
    pub unfilled: u64,
    /// A clear reason for [`Executed::unfilled`], stable for clients.
    pub rest_refused: Option<&'static str>,
}

/// Private outcome of matching one order placement.
struct MatchResult {
    fills: Vec<Fill>,
    rested: Option<OrderId>,
    unfilled: u64,
    rest_refused: Option<&'static str>,
}

/// All accounts. Deterministic: a `BTreeMap`, no iteration-order surprises.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub accounts: BTreeMap<Address, Account>,
    /// The v1 migration ledger, when this chain carries a snapshot. Part of
    /// the state (and of the state root), so a claim cannot be forgotten.
    pub migration: Option<MigrationState>,
}

impl State {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_accounts(accounts: BTreeMap<Address, Account>) -> Self {
        Self {
            accounts,
            migration: None,
        }
    }

    /// Genesis state: accounts plus, if the chain migrates v1, the frozen
    /// snapshot seeded into the migration ledger.
    pub fn from_genesis(
        accounts: BTreeMap<Address, Account>,
        snapshot: Option<&MigrationSnapshot>,
    ) -> Self {
        State {
            accounts,
            migration: snapshot.map(MigrationState::from_snapshot),
        }
    }

    pub fn account(&self, address: &Address) -> Option<&Account> {
        self.accounts.get(address)
    }

    pub fn balance(&self, address: &Address, asset: Asset) -> u64 {
        self.accounts
            .get(address)
            .map(|a| a.balance(asset))
            .unwrap_or(0)
    }

    pub fn nonce(&self, address: &Address) -> u64 {
        self.accounts.get(address).map(|a| a.nonce).unwrap_or(0)
    }

    /// Total of one asset across all spendable account balances. u128 so a sum
    /// of u64s cannot overflow. Escrowed funds are counted by
    /// [`State::total_escrowed`], not here.
    pub fn total(&self, asset: Asset) -> u128 {
        self.accounts
            .values()
            .map(|a| a.balance(asset) as u128)
            .sum()
    }

    /// Total of one asset held in order escrow: USDC behind resting BUYs,
    /// APEX behind resting SELLs.
    pub fn total_escrowed(&self, asset: Asset) -> u128 {
        self.accounts
            .values()
            .flat_map(|a| a.orders.values())
            .map(|order| {
                if order.side.escrow_asset() == asset {
                    order.reserved as u128
                } else {
                    0
                }
            })
            .sum()
    }

    /// Spendable balances plus escrow: the conservation quantity. A trade
    /// moves value between the two, it never creates or destroys either.
    pub fn total_held(&self, asset: Asset) -> u128 {
        self.total(asset) + self.total_escrowed(asset)
    }

    /// Every resting order with its owner and id, in deterministic order.
    pub fn resting_orders(&self) -> impl Iterator<Item = (&Address, &OrderId, &Order)> {
        self.accounts
            .iter()
            .flat_map(|(address, account)| {
                account
                    .orders
                    .iter()
                    .map(move |(id, order)| (address, id, order))
            })
    }

    /// Address -> hash(account) leaves for the state tree, plus the migration
    /// commitments (snapshot root and claimed amounts) when configured.
    pub fn leaves(&self) -> BTreeMap<Address, Hash> {
        let mut leaves: BTreeMap<Address, Hash> = self
            .accounts
            .iter()
            .filter(|(_, account)| !account.is_empty())
            .map(|(address, account)| (*address, account.hash()))
            .collect();
        if let Some(migration) = &self.migration {
            migration.leaves(&mut leaves);
        }
        leaves
    }

    pub fn state_root(&self) -> Hash {
        SparseTree::new(self.leaves()).root()
    }

    /// Sparse-tree proof (inclusion or non-inclusion) of an account.
    pub fn prove_account(&self, address: &Address) -> merkle::MerkleProof {
        SparseTree::new(self.leaves()).prove(address)
    }

    /// Execute one signed transaction.
    ///
    /// `now` is the executing block's timestamp (see the module docs of
    /// [`crate::chain`] for what that does and does not guarantee).
    ///
    /// Order of refusal:
    /// 1. envelope signature and key/address binding,
    /// 2. expiry,
    /// 3. fee asset and minimum fee (base + per byte of the envelope),
    /// 4. nonce,
    /// 5. ability to pay the fee (before any execution),
    /// 6. payload validity and funds,
    /// 7. balance and nonce overflow.
    pub fn execute(
        &mut self,
        signed: &SignedTx,
        now: u64,
        fees: FeeSchedule,
        proposer: &Address,
        chain_id: &str,
    ) -> Result<Executed> {
        signed.verify_signature(chain_id)?;
        let tx = &signed.tx;

        if now > tx.expiry {
            return Err(Error::Expired {
                expiry: tx.expiry,
                now,
            });
        }
        if tx.fee_asset != Asset::Fee {
            return Err(Error::FeeAsset);
        }
        let required_fee = fees.minimum(signed, chain_id);
        if tx.fee_amount < required_fee {
            return Err(Error::FeeTooLow {
                required: required_fee,
                got: tx.fee_amount,
            });
        }

        // Stage every account this transaction can touch; the live state is
        // untouched until the very end.
        let mut staged: BTreeMap<Address, Account> = BTreeMap::new();
        self.stage(&mut staged, proposer);
        self.stage(&mut staged, &tx.from);

        let sender = staged.get(&tx.from).expect("staged");
        if sender.nonce != tx.nonce {
            return Err(Error::NonceMismatch {
                expected: sender.nonce,
                got: tx.nonce,
            });
        }
        let fee_balance = sender.balance(Asset::Fee);
        if fee_balance < tx.fee_amount {
            return Err(Error::CannotPayFee {
                have: fee_balance,
                need: tx.fee_amount,
            });
        }

        // Decode and check the payload before touching anything.
        enum Action {
            Transfer(Transfer),
            Register,
            Place(OrderPlace),
            Cancel(OrderCancel),
            Claim {
                claim: ClaimV1,
                claimed_apex: u64,
                claimed_usdc: u64,
            },
        }
        let action = match tx.kind {
            TxKind::Transfer => {
                let transfer = Transfer::decode(&tx.payload)?;
                if transfer.amount == 0 {
                    return Err(Error::BadPayload("transfer amount must be non-zero"));
                }
                Action::Transfer(transfer)
            }
            TxKind::Register => {
                if !tx.payload.is_empty() {
                    return Err(Error::BadPayload("register payload must be empty"));
                }
                Action::Register
            }
            TxKind::OrderPlace => Action::Place(OrderPlace::decode(&tx.payload)?),
            TxKind::OrderCancel => Action::Cancel(OrderCancel::decode(&tx.payload)?),
            TxKind::ClaimV1 => {
                let claim = ClaimV1::decode(&tx.payload)?;
                let (claimed_apex, claimed_usdc) =
                    self.validate_claim(&claim, &tx.from, chain_id)?;
                Action::Claim {
                    claim,
                    claimed_apex,
                    claimed_usdc,
                }
            }
        };

        // --- mutations (all fallible operations still checked) ---
        {
            let sender = staged.get_mut(&tx.from).expect("staged");
            sender.debit(Asset::Fee, tx.fee_amount)?;
            sender.nonce = sender.nonce.checked_add(1).ok_or(Error::NonceOverflow)?;
        }
        {
            let proposer_account = staged.get_mut(proposer).expect("staged");
            proposer_account.credit(Asset::Fee, tx.fee_amount)?;
        }

        let tx_hash = signed.hash(chain_id);
        let mut order_id = None;
        let mut refunded = 0;
        let mut fills = Vec::new();
        let mut unfilled = 0;
        let mut rest_refused = None;
        match action {
            Action::Transfer(transfer) => {
                {
                    let sender = staged.get_mut(&tx.from).expect("staged");
                    sender.debit(transfer.asset, transfer.amount)?;
                }
                {
                    let recipient = staged
                        .entry(transfer.to)
                        .or_insert_with(|| self.account(&transfer.to).cloned().unwrap_or_default());
                    recipient.credit(transfer.asset, transfer.amount)?;
                }
            }
            Action::Register => {}
            Action::Place(place) => {
                let placed =
                    self.place_order(&mut staged, &tx.from, proposer, tx_hash, &place, now)?;
                fills = placed.fills;
                order_id = placed.rested;
                unfilled = placed.unfilled;
                rest_refused = placed.rest_refused;
            }
            Action::Cancel(cancel) => {
                refunded = self.refund_order(&mut staged, &tx.from, &cancel.order_id)?;
            }
            Action::Claim {
                claim,
                claimed_apex,
                claimed_usdc,
            } => {
                // The v2 credit is checked first; the v1 ledger is only
                // written once it succeeded, so a failed claim changes nothing.
                let claimant = staged.get_mut(&tx.from).expect("staged");
                claimant.credit(Asset::Apex, claim.amount_apex)?;
                claimant.credit(Asset::Usdc, claim.amount_usdc)?;
                let account = self
                    .migration
                    .as_mut()
                    .expect("validated")
                    .accounts
                    .get_mut(&claim.v1_address)
                    .expect("validated");
                account.claimed_apex = claimed_apex;
                account.claimed_usdc = claimed_usdc;
            }
        }

        // --- commit ---
        for (address, account) in staged {
            if account.is_empty() {
                self.accounts.remove(&address);
            } else {
                self.accounts.insert(address, account);
            }
        }

        Ok(Executed {
            tx_hash,
            kind: tx.kind,
            fee_paid: tx.fee_amount,
            order_id,
            refunded,
            fills,
            unfilled,
            rest_refused,
        })
    }

    /// Validate a v1 claim completely, before anything is credited:
    /// the snapshot root, the v1 account and its remaining amounts, the
    /// v1 address/key binding and the one legacy Ed25519 signature.
    /// Returns the claimed totals after this claim.
    fn validate_claim(
        &self,
        claim: &ClaimV1,
        claimant: &Address,
        chain_id: &str,
    ) -> Result<(u64, u64)> {
        if !migration::is_v1_address(&claim.v1_address) {
            return Err(Error::BadPayload(
                "v1 address must be auhi1 + 36 lowercase hex",
            ));
        }
        let ledger = self
            .migration
            .as_ref()
            .ok_or(Error::MigrationNotConfigured)?;
        if claim.snapshot_root != ledger.snapshot_root {
            return Err(Error::MigrationRootMismatch);
        }
        if claim.amount_apex == 0 && claim.amount_usdc == 0 {
            return Err(Error::BadPayload("claim amounts must not both be zero"));
        }
        if MigrationSnapshot::v1_address(&claim.v1_pubkey) != claim.v1_address {
            return Err(Error::V1AddressMismatch);
        }
        let message = migration::claim_message(
            chain_id,
            &claim.snapshot_root,
            &claim.v1_address,
            claimant,
            claim.amount_apex,
            claim.amount_usdc,
        );
        if !migration::verify_v1_signature(&claim.v1_pubkey, &message, &claim.v1_signature) {
            return Err(Error::InvalidV1Signature);
        }
        ledger.check_claim(&claim.v1_address, claim.amount_apex, claim.amount_usdc)
    }

    /// Make sure `address` is staged (cloned from the live state once).
    fn stage(&self, staged: &mut BTreeMap<Address, Account>, address: &Address) {
        if !staged.contains_key(address) {
            let account = self.accounts.get(address).cloned().unwrap_or_default();
            staged.insert(*address, account);
        }
    }

    /// Snapshot of every order in the world as it stands inside this
    /// execution: staged accounts override the live ones.
    fn all_orders(&self, staged: &BTreeMap<Address, Account>) -> Vec<(Address, OrderId, Order)> {
        let addresses: BTreeSet<Address> = self
            .accounts
            .keys()
            .chain(staged.keys())
            .copied()
            .collect();
        let mut orders = Vec::new();
        for address in addresses {
            let account = staged
                .get(&address)
                .or_else(|| self.accounts.get(&address));
            if let Some(account) = account {
                for (id, order) in &account.orders {
                    orders.push((address, *id, order.clone()));
                }
            }
        }
        orders
    }

    /// Price-time priority key: better price first, then older placement,
    /// then order id (deterministic inside one block).
    fn priority(side: Side, order: &Order, id: &OrderId) -> (u64, u64, OrderId) {
        match side {
            Side::Sell => (order.price, order.placed_at, *id),
            Side::Buy => (u64::MAX - order.price, order.placed_at, *id),
        }
    }

    /// The best maker order the taker may match: crossing, not the taker's
    /// own, not expired.
    fn best_maker(
        &self,
        staged: &BTreeMap<Address, Account>,
        maker_side: Side,
        limit: u64,
        taker: &Address,
        now: u64,
    ) -> Option<(Address, OrderId, Order)> {
        let mut best: Option<(Address, OrderId, Order)> = None;
        for (owner, id, order) in self.all_orders(staged) {
            if order.side != maker_side || owner == *taker || order.is_expired(now) {
                continue;
            }
            let crosses = match maker_side {
                Side::Sell => order.price <= limit,
                Side::Buy => order.price >= limit,
            };
            if !crosses {
                continue;
            }
            let better = match &best {
                None => true,
                Some((_, best_id, best_order)) => {
                    Self::priority(maker_side, &order, &id)
                        < Self::priority(maker_side, best_order, best_id)
                }
            };
            if better {
                best = Some((owner, id, order));
            }
        }
        best
    }

    /// Is there any non-expired crossing order at all? After matching has
    /// found no matchable maker, a `true` here means the only crossing
    /// liquidity is the taker's own.
    fn has_crossing_order(
        &self,
        staged: &BTreeMap<Address, Account>,
        maker_side: Side,
        limit: u64,
        now: u64,
    ) -> bool {
        self.all_orders(staged).into_iter().any(|(_, _, order)| {
            order.side == maker_side
                && !order.is_expired(now)
                && match maker_side {
                    Side::Sell => order.price <= limit,
                    Side::Buy => order.price >= limit,
                }
        })
    }

    /// Move the money for one match. The maker's leg comes from its escrow
    /// (the caller reduces `reserved`), so only the taker's leg touches a
    /// balance here. Deltas are netted per account, so a proposer that is
    /// also the maker or the taker is credited exactly once.
    ///
    /// Fee incidence: the 0.3% is the **taker's**. A taker buy pays the
    /// notional plus the fee; a taker sell receives the notional minus the
    /// fee. The maker always nets exactly `price * qty` on its side.
    ///
    /// Atomic: every resulting balance is checked before any is written.
    /// Failures on the taker's side are reported as
    /// [`Error::TakerCannotSettle`] so the caller aborts instead of
    /// punishing the maker.
    #[allow(clippy::too_many_arguments)]
    fn settle_fill(
        &self,
        staged: &mut BTreeMap<Address, Account>,
        maker: &Address,
        taker: &Address,
        proposer: &Address,
        maker_side: Side,
        price: u64,
        qty: u64,
    ) -> Result<()> {
        let usd128 = (qty as u128) * (price as u128);
        if usd128 > u64::MAX as u128 {
            return Err(Error::OrderOverflow);
        }
        let usd = usd128 as u64;
        let fee = taker_fee(usd);

        // Signed deltas: (account, asset, delta). Positive = credit.
        let mut deltas: Vec<(Address, Asset, i128)> = Vec::new();
        match maker_side {
            // The maker sells APEX. The taker buys: it pays the notional
            // plus the taker fee, and the maker receives the full notional.
            Side::Sell => {
                deltas.push((*taker, Asset::Usdc, -((usd as i128) + (fee as i128))));
                deltas.push((*maker, Asset::Usdc, usd as i128));
                deltas.push((*proposer, Asset::Usdc, fee as i128));
                deltas.push((*taker, Asset::Apex, qty as i128));
            }
            // The maker buys APEX. The taker sells: it receives the notional
            // minus the taker fee, and the maker pays the full notional from
            // escrow.
            Side::Buy => {
                deltas.push((*taker, Asset::Usdc, (usd - fee) as i128));
                deltas.push((*proposer, Asset::Usdc, fee as i128));
                deltas.push((*taker, Asset::Apex, -(qty as i128)));
                deltas.push((*maker, Asset::Apex, qty as i128));
            }
        }

        for (address, _, _) in &deltas {
            self.stage(staged, address);
        }
        let mut net: BTreeMap<(Address, Asset), i128> = BTreeMap::new();
        for (address, asset, delta) in &deltas {
            *net.entry((*address, *asset)).or_default() += *delta;
        }
        for ((address, asset), delta) in &net {
            let have = staged.get(address).expect("staged").balance(*asset) as i128;
            let next = have + *delta;
            if next < 0 {
                if address == taker {
                    return Err(Error::TakerCannotSettle);
                }
                return Err(Error::InsufficientFunds {
                    asset: *asset,
                    have: have as u64,
                    need: (-*delta) as u64,
                });
            }
            if next > u64::MAX as i128 {
                if address == taker {
                    return Err(Error::TakerCannotSettle);
                }
                return Err(Error::BalanceOverflow);
            }
        }
        for ((address, asset), delta) in net {
            let account = staged.get_mut(&address).expect("staged");
            if delta >= 0 {
                account.credit(asset, delta as u64).expect("checked");
            } else {
                account.debit(asset, (-delta) as u64).expect("checked");
            }
        }
        Ok(())
    }

    /// Settle one match against a maker order and shrink its escrow by
    /// exactly the matched notional. A maker whose escrow does not back its
    /// quantity is refused (the caller refunds it, never fills it).
    #[allow(clippy::too_many_arguments)]
    fn apply_fill(
        &self,
        staged: &mut BTreeMap<Address, Account>,
        maker: &Address,
        maker_id: &OrderId,
        taker: &Address,
        taker_order: &OrderId,
        proposer: &Address,
        matched: u64,
    ) -> Result<Fill> {
        self.stage(staged, maker);
        let maker_order = staged
            .get(maker)
            .and_then(|account| account.orders.get(maker_id))
            .cloned()
            .ok_or(Error::OrderNotFound)?;
        let full_need = maker_order.need().ok_or(Error::OrderOverflow)?;
        if maker_order.reserved != full_need {
            return Err(Error::EscrowMismatch);
        }
        let matched_need =
            escrow_need(maker_order.side, maker_order.price, matched).expect("below full need");
        self.settle_fill(
            staged,
            maker,
            taker,
            proposer,
            maker_order.side,
            maker_order.price,
            matched,
        )?;
        let account = staged.get_mut(maker).expect("settlement staged the maker");
        let order = account.orders.get_mut(maker_id).expect("checked above");
        order.qty -= matched;
        order.reserved -= matched_need;
        if order.qty == 0 {
            account.orders.remove(maker_id);
        }
        Ok(Fill {
            maker_order: *maker_id,
            taker_order: *taker_order,
            maker: *maker,
            taker: *taker,
            side: maker_order.side.opposite(),
            price: maker_order.price,
            qty: matched,
            height: 0,
        })
    }

    /// Remove an order and return exactly its remaining escrow to its owner.
    fn refund_order(
        &self,
        staged: &mut BTreeMap<Address, Account>,
        owner: &Address,
        id: &OrderId,
    ) -> Result<u64> {
        self.stage(staged, owner);
        let account = staged.get_mut(owner).expect("staged");
        let order = account.orders.remove(id).ok_or(Error::OrderNotFound)?;
        account.credit(order.side.escrow_asset(), order.reserved)?;
        Ok(order.reserved)
    }

    /// Match a new order against the book, escrow and rest the remainder.
    ///
    /// The taker must be able to fund the whole order at its limit price
    /// (plus the fee it could owe) before anything is matched, so no fill can
    /// ever leave a taker short. Returns the settled fills, the rested order
    /// (if any) and, when a remainder was deliberately not rested, why.
    fn place_order(
        &self,
        staged: &mut BTreeMap<Address, Account>,
        taker: &Address,
        proposer: &Address,
        taker_order: OrderId,
        place: &OrderPlace,
        now: u64,
    ) -> Result<MatchResult> {
        if place.qty == 0 {
            return Err(Error::BadPayload("order quantity must be non-zero"));
        }
        if place.price == 0 {
            return Err(Error::BadPayload("order price must be non-zero"));
        }
        // Same expiry rule as a transaction: live at now == expiry.
        if place.expiry != 0 && now > place.expiry {
            return Err(Error::BadPayload("order expiry has passed"));
        }
        let need = escrow_need(place.side, place.price, place.qty).ok_or(Error::OrderOverflow)?;
        match place.side {
            Side::Buy => {
                // A buy taker pays the notional *and* the taker fee, unless it
                // is the proposer and the fee comes back to it.
                let fee_margin = if proposer == taker {
                    0
                } else {
                    taker_fee(need) as u128
                };
                let required = need as u128 + fee_margin;
                if required > u64::MAX as u128 {
                    return Err(Error::OrderOverflow);
                }
                let have = staged.get(taker).expect("staged").balance(Asset::Usdc);
                if (have as u128) < required {
                    return Err(Error::InsufficientFunds {
                        asset: Asset::Usdc,
                        have,
                        need: required as u64,
                    });
                }
            }
            Side::Sell => {
                let have = staged.get(taker).expect("staged").balance(Asset::Apex);
                if have < place.qty {
                    return Err(Error::InsufficientFunds {
                        asset: Asset::Apex,
                        have,
                        need: place.qty,
                    });
                }
            }
        }

        let maker_side = place.side.opposite();
        let mut remaining = place.qty;
        let mut fills = Vec::new();
        let mut blocked = false;
        loop {
            if remaining == 0 {
                break;
            }
            match self.best_maker(staged, maker_side, place.price, taker, now) {
                Some((maker, maker_id, maker_order)) => {
                    let matched = remaining.min(maker_order.qty);
                    // A zero-quantity quote can only come from corruption:
                    // refund it, never settle a zero fill.
                    if matched == 0 {
                        self.refund_order(staged, &maker, &maker_id)?;
                        continue;
                    }
                    match self.apply_fill(
                        staged,
                        &maker,
                        &maker_id,
                        taker,
                        &taker_order,
                        proposer,
                        matched,
                    ) {
                        Ok(fill) => {
                            remaining -= matched;
                            fills.push(fill);
                        }
                        // The taker side could not settle: abort the whole
                        // transaction. The innocent maker keeps resting and
                        // the staged changes are dropped.
                        Err(Error::TakerCannotSettle) => {
                            return Err(Error::TakerCannotSettle);
                        }
                        // A maker quote that cannot settle is refunded and
                        // dropped; its escrow is never lost.
                        Err(_) => {
                            self.refund_order(staged, &maker, &maker_id)?;
                        }
                    }
                }
                None => {
                    blocked = self.has_crossing_order(staged, maker_side, place.price, now);
                    break;
                }
            }
        }

        let mut rested = None;
        if remaining > 0 && !blocked {
            let rest_need = escrow_need(place.side, place.price, remaining)
                .expect("a remainder of a valid order cannot overflow");
            let account = staged.get_mut(taker).expect("staged");
            if account.orders.len() >= MAX_ORDERS_PER_ACCOUNT {
                return Err(Error::TooManyOrders);
            }
            if account.orders.contains_key(&taker_order) {
                // Cannot happen honestly (nonces make tx hashes unique); a
                // duplicate id must never overwrite another order's escrow.
                return Err(Error::BadPayload("order id already resting"));
            }
            account.debit(place.side.escrow_asset(), rest_need)?;
            account.orders.insert(
                taker_order,
                Order {
                    side: place.side,
                    price: place.price,
                    qty: remaining,
                    reserved: rest_need,
                    expiry: place.expiry,
                    placed_at: now,
                },
            );
            rested = Some(taker_order);
        }
        // Only the taker's own liquidity was crossing: refuse to rest into
        // it. With fills already settled the remainder is not rested and the
        // caller is told why; with nothing settled the whole transaction is
        // refused atomically.
        if remaining > 0 && blocked {
            if fills.is_empty() {
                return Err(Error::SelfCross);
            }
            return Ok(MatchResult {
                fills,
                rested: None,
                unfilled: remaining,
                rest_refused: Some(SELF_CROSS_REASON),
            });
        }
        Ok(MatchResult {
            fills,
            rested,
            unfilled: 0,
            rest_refused: None,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"FNDSTA2");
        e.u32(self.accounts.len() as u32);
        for (address, account) in &self.accounts {
            e.fixed(address);
            account.encode(&mut e);
        }
        match &self.migration {
            Some(migration) => {
                e.u8(1);
                migration.encode(&mut e);
            }
            None => e.u8(0),
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<State> {
        let mut d = Decoder::new(bytes, b"FNDSTA2")?;
        let count = d.u32()?;
        if count > 1_000_000 {
            return Err(Error::Decode("too many accounts"));
        }
        let mut accounts = BTreeMap::new();
        for _ in 0..count {
            let address = d.array32()?;
            let account = Account::decode(&mut d)?;
            if accounts.insert(address, account).is_some() {
                return Err(Error::Decode("duplicate account"));
            }
        }
        let migration = match d.u8()? {
            0 => None,
            1 => Some(MigrationState::decode(&mut d)?),
            _ => return Err(Error::Decode("bad migration flag")),
        };
        d.finish()?;
        Ok(State {
            accounts,
            migration,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::tx::Tx;

    const CID: &str = "fondula-2";

    fn funded_identity(apex: u64, fee: u64) -> (Identity, State) {
        let id = Identity::from_seed(&[9u8; 32]);
        let mut account = Account::new(0);
        account.credit(Asset::Apex, apex).unwrap();
        account.credit(Asset::Fee, fee).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(id.address(), account);
        (id, State::from_accounts(accounts))
    }

    fn funded(apex: u64, usdc: u64, fee: u64) -> Account {
        let mut account = Account::new(0);
        account.credit(Asset::Apex, apex).unwrap();
        account.credit(Asset::Usdc, usdc).unwrap();
        account.credit(Asset::Fee, fee).unwrap();
        account
    }

    fn state_with(entries: &[(&Identity, Account)]) -> State {
        let mut accounts = BTreeMap::new();
        for (id, account) in entries {
            accounts.insert(id.address(), account.clone());
        }
        State::from_accounts(accounts)
    }

    #[allow(clippy::too_many_arguments)]
    fn place(
        state: &mut State,
        who: &Identity,
        side: Side,
        price: u64,
        qty: u64,
        order_expiry: u64,
        now: u64,
        proposer: &Identity,
    ) -> Result<Executed> {
        let nonce = state.nonce(&who.address());
        let tx = Tx::order_place(
            who.address(),
            side,
            price,
            qty,
            order_expiry,
            nonce,
            u64::MAX,
            1,
        );
        let signed = SignedTx::sign(tx, who, CID);
        state.execute(&signed, now, FeeSchedule::new(1, 0), &proposer.address(), CID)
    }

    fn cancel(
        state: &mut State,
        who: &Identity,
        order_id: OrderId,
        now: u64,
        proposer: &Identity,
    ) -> Result<Executed> {
        let nonce = state.nonce(&who.address());
        let tx = Tx::order_cancel(who.address(), order_id, nonce, u64::MAX, 1);
        let signed = SignedTx::sign(tx, who, CID);
        state.execute(&signed, now, FeeSchedule::new(1, 0), &proposer.address(), CID)
    }

    fn order_of(state: &State, who: &Identity, id: &OrderId) -> Option<Order> {
        state.account(&who.address()).and_then(|a| a.order(id)).cloned()
    }

    #[test]
    fn transfer_moves_funds_and_charges_fee() {
        let (sender, mut state) = funded_identity(100, 10);
        let recipient = Identity::from_seed(&[10u8; 32]);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::transfer(
            sender.address(),
            recipient.address(),
            Asset::Apex,
            30,
            0,
            1000,
            4,
        );
        let signed = SignedTx::sign(tx, &sender, CID);

        let executed = state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap();
        assert_eq!(executed.fee_paid, 4);
        assert_eq!(state.balance(&sender.address(), Asset::Apex), 70);
        assert_eq!(state.balance(&recipient.address(), Asset::Apex), 30);
        assert_eq!(state.balance(&sender.address(), Asset::Fee), 6);
        assert_eq!(state.balance(&proposer.address(), Asset::Fee), 4);
        assert_eq!(state.nonce(&sender.address()), 1);
    }

    #[test]
    fn cannot_pay_fee_is_refused_before_execution() {
        let (sender, mut state) = funded_identity(100, 0);
        let recipient = Identity::from_seed(&[10u8; 32]);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let before = state.clone();
        let tx = Tx::transfer(
            sender.address(),
            recipient.address(),
            Asset::Apex,
            30,
            0,
            1000,
            4,
        );
        let signed = SignedTx::sign(tx, &sender, CID);
        assert_eq!(
            state
                .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::CannotPayFee { have: 0, need: 4 }
        );
        assert_eq!(state, before, "refused tx must not mutate state");
        assert_eq!(state.nonce(&sender.address()), 0);
        assert_eq!(state.balance(&proposer.address(), Asset::Fee), 0);
    }

    #[test]
    fn fee_below_base_is_refused() {
        let (sender, mut state) = funded_identity(100, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::transfer(sender.address(), [1u8; 32], Asset::Apex, 1, 0, 1000, 0);
        let signed = SignedTx::sign(tx, &sender, CID);
        assert_eq!(
            state
                .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::FeeTooLow {
                required: 1,
                got: 0
            }
        );
    }

    #[test]
    fn per_byte_fee_is_required_before_execution() {
        let (sender, mut state) = funded_identity(100, 100_000);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let fees = FeeSchedule::new(1, 2);

        let tx = Tx::transfer(sender.address(), [1u8; 32], Asset::Apex, 10, 0, 1000, 0);
        let mut signed = SignedTx::sign(tx, &sender, CID);
        let required = fees.minimum(&signed, CID);
        assert!(required > fees.base, "bytes are really priced");

        // Paying the flat base only is not enough, and the refusal happens
        // before execution: nothing is charged, no nonce moves.
        let before = state.clone();
        assert_eq!(
            state
                .execute(&signed, 100, fees, &proposer.address(), CID)
                .unwrap_err(),
            Error::FeeTooLow {
                required,
                got: 0
            }
        );
        assert_eq!(state, before);
        assert_eq!(state.nonce(&sender.address()), 0);
        assert_eq!(state.balance(&proposer.address(), Asset::Fee), 0);

        // Paying the minimum executes.
        signed.tx.fee_amount = required;
        let signed = SignedTx::sign(signed.tx, &sender, CID);
        state
            .execute(&signed, 100, fees, &proposer.address(), CID)
            .unwrap();
        assert_eq!(state.nonce(&sender.address()), 1);
        assert_eq!(state.balance(&proposer.address(), Asset::Fee), required);
    }

    #[test]
    fn nonce_replay_is_refused() {
        let (sender, mut state) = funded_identity(100, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::transfer(sender.address(), [1u8; 32], Asset::Apex, 5, 0, 1000, 1);
        let signed = SignedTx::sign(tx, &sender, CID);
        state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap();
        let after_first = state.clone();
        assert_eq!(
            state
                .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::NonceMismatch {
                expected: 1,
                got: 0
            }
        );
        assert_eq!(state, after_first);
    }

    #[test]
    fn expiry_boundary() {
        let (sender, mut state) = funded_identity(100, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::transfer(sender.address(), [1u8; 32], Asset::Apex, 5, 0, 1000, 1);
        let signed = SignedTx::sign(tx, &sender, CID);
        assert_eq!(
            state
                .execute(&signed, 1001, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::Expired {
                expiry: 1000,
                now: 1001
            }
        );
        // now == expiry is still valid.
        state
            .execute(&signed, 1000, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap();
    }

    #[test]
    fn insufficient_funds_refused_atomically() {
        let (sender, mut state) = funded_identity(10, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let before = state.clone();
        let tx = Tx::transfer(sender.address(), [1u8; 32], Asset::Apex, 11, 0, 1000, 1);
        let signed = SignedTx::sign(tx, &sender, CID);
        assert_eq!(
            state
                .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::InsufficientFunds {
                asset: Asset::Apex,
                have: 10,
                need: 11
            }
        );
        assert_eq!(state, before);
    }

    #[test]
    fn self_transfer_is_a_noop_transfer_but_pays_fee() {
        let (sender, mut state) = funded_identity(100, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::transfer(
            sender.address(),
            sender.address(),
            Asset::Apex,
            30,
            0,
            1000,
            2,
        );
        let signed = SignedTx::sign(tx, &sender, CID);
        state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap();
        assert_eq!(state.balance(&sender.address(), Asset::Apex), 100);
        assert_eq!(state.balance(&sender.address(), Asset::Fee), 8);
        assert_eq!(state.nonce(&sender.address()), 1);
    }

    #[test]
    fn register_is_a_noop_that_pays_a_fee() {
        let (sender, mut state) = funded_identity(100, 10);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let tx = Tx::register(sender.address(), 0, 1000, 3);
        let signed = SignedTx::sign(tx, &sender, CID);
        let executed = state
            .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
            .unwrap();
        assert_eq!(executed.kind, TxKind::Register);
        assert_eq!(state.balance(&sender.address(), Asset::Fee), 7);
        assert_eq!(state.nonce(&sender.address()), 1);
    }

    #[test]
    fn state_encoding_roundtrip() {
        let (_, state) = funded_identity(100, 10);
        let decoded = State::decode(&state.encode()).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(decoded.state_root(), state.state_root());
    }

    #[test]
    fn nonce_overflow_is_refused_not_wrapped() {
        let sender = Identity::from_seed(&[9u8; 32]);
        let proposer = Identity::from_seed(&[11u8; 32]);
        let mut account = Account::new(u64::MAX);
        account.credit(Asset::Fee, 10).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(sender.address(), account);
        let mut state = State::from_accounts(accounts);
        let before = state.clone();

        let tx = Tx::transfer(
            sender.address(),
            [1u8; 32],
            Asset::Apex,
            1,
            u64::MAX,
            1000,
            1,
        );
        let signed = SignedTx::sign(tx, &sender, CID);
        assert_eq!(
            state
                .execute(&signed, 100, FeeSchedule::new(1, 0), &proposer.address(), CID)
                .unwrap_err(),
            Error::NonceOverflow
        );
        assert_eq!(state, before, "overflowing nonce must not wrap or mutate");
    }

    // ---- CLOB ----

    #[test]
    fn buy_rests_reserving_usdc_and_cancel_refunds() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(0, 10_000, 10))]);

        let executed = place(&mut state, &alice, Side::Buy, 500, 10, 0, 100, &proposer).unwrap();
        let id = executed.order_id.expect("the bid rested");
        assert_eq!(state.balance(&alice.address(), Asset::Usdc), 5_000);
        assert_eq!(
            order_of(&state, &alice, &id),
            Some(Order {
                side: Side::Buy,
                price: 500,
                qty: 10,
                reserved: 5_000,
                expiry: 0,
                placed_at: 100,
            })
        );
        assert_eq!(state.total_escrowed(Asset::Usdc), 5_000);
        assert_eq!(state.total_held(Asset::Usdc), 10_000);

        let executed = cancel(&mut state, &alice, id, 101, &proposer).unwrap();
        assert_eq!(executed.refunded, 5_000);
        assert_eq!(state.balance(&alice.address(), Asset::Usdc), 10_000);
        assert!(state.account(&alice.address()).unwrap().orders.is_empty());
        assert_eq!(state.total_escrowed(Asset::Usdc), 0);
    }

    #[test]
    fn sell_rests_reserving_apex_and_cancel_refunds() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(1_000, 0, 10))]);

        let executed = place(&mut state, &alice, Side::Sell, 500, 100, 0, 100, &proposer).unwrap();
        let id = executed.order_id.expect("the ask rested");
        assert_eq!(state.balance(&alice.address(), Asset::Apex), 900);
        assert_eq!(state.total_escrowed(Asset::Apex), 100);

        cancel(&mut state, &alice, id, 101, &proposer).unwrap();
        assert_eq!(state.balance(&alice.address(), Asset::Apex), 1_000);
        assert_eq!(state.total_escrowed(Asset::Apex), 0);
    }

    #[test]
    fn partial_fill_then_cancel_refunds_the_rest() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(0, 1_000_000, 10)),
            (&taker, funded(1_000, 0, 10)),
        ]);

        let executed = place(&mut state, &maker, Side::Buy, 600, 1_000, 0, 100, &proposer).unwrap();
        let maker_order = executed.order_id.unwrap();
        assert_eq!(state.balance(&maker.address(), Asset::Usdc), 400_000);

        // The taker sells 400 into the bid: the maker's escrow pays.
        let executed = place(&mut state, &taker, Side::Sell, 600, 400, 0, 101, &proposer).unwrap();
        assert_eq!(executed.fills.len(), 1);
        assert_eq!(executed.fills[0].qty, 400);
        assert_eq!(executed.fills[0].maker, maker.address());
        assert_eq!(executed.fills[0].taker, taker.address());
        assert_eq!(executed.fills[0].side, Side::Sell);
        assert_eq!(executed.fills[0].price, 600);

        let order = order_of(&state, &maker, &maker_order).expect("maker order still resting");
        assert_eq!((order.qty, order.reserved), (600, 360_000));

        // Cancel refunds exactly the remainder.
        let executed = cancel(&mut state, &maker, maker_order, 102, &proposer).unwrap();
        assert_eq!(executed.refunded, 360_000);
        assert_eq!(state.balance(&maker.address(), Asset::Usdc), 760_000);
        assert!(order_of(&state, &maker, &maker_order).is_none());

        // The taker sold 400 APEX (600 left) and the fee was taken once:
        // 400 * 600 = 240_000 notional, 0.3% = 720. The maker received the APEX.
        assert_eq!(state.balance(&taker.address(), Asset::Apex), 600);
        assert_eq!(state.balance(&maker.address(), Asset::Apex), 400);
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), 240_000 - 720);
        assert_eq!(state.balance(&proposer.address(), Asset::Usdc), 720);
        assert_eq!(state.total_held(Asset::Usdc), 1_000_000);
        assert_eq!(state.total_held(Asset::Apex), 1_000);
    }

    #[test]
    fn double_cancel_refunds_once() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(0, 1_000_000, 10))]);
        let executed = place(&mut state, &alice, Side::Buy, 500, 200, 0, 100, &proposer).unwrap();
        let id = executed.order_id.unwrap();
        assert_eq!(state.balance(&alice.address(), Asset::Usdc), 900_000);

        assert_eq!(cancel(&mut state, &alice, id, 101, &proposer).unwrap().refunded, 100_000);
        assert_eq!(state.balance(&alice.address(), Asset::Usdc), 1_000_000);

        let before = state.clone();
        assert_eq!(
            cancel(&mut state, &alice, id, 102, &proposer).unwrap_err(),
            Error::OrderNotFound
        );
        assert_eq!(state, before, "a second cancel changes nothing");
        assert_eq!(state.balance(&alice.address(), Asset::Usdc), 1_000_000);
    }

    #[test]
    fn cancel_of_someone_elses_order_is_refused() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let mallory = Identity::from_seed(&[3u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&alice, funded(0, 10_000, 10)),
            (&mallory, funded(0, 10_000, 10)),
        ]);
        let id = place(&mut state, &alice, Side::Buy, 500, 10, 0, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();
        let before = state.clone();
        assert_eq!(
            cancel(&mut state, &mallory, id, 101, &proposer).unwrap_err(),
            Error::OrderNotFound
        );
        assert_eq!(state, before, "not yours: no refund, no removal");
    }

    #[test]
    fn overflow_order_is_refused_atomically() {
        let whale = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&whale, funded(0, u64::MAX, 10))]);
        let before = state.clone();
        assert_eq!(
            place(
                &mut state,
                &whale,
                Side::Buy,
                u64::MAX / 2 + 1,
                3,
                0,
                100,
                &proposer
            )
            .unwrap_err(),
            Error::OrderOverflow
        );
        assert_eq!(state, before, "refused order must not reserve or mutate");
        assert_eq!(state.total_escrowed(Asset::Usdc), 0);

        // The exact boundary is accepted when the taker is the proposer (so
        // the fee margin returns to it) and cancels back exactly.
        let executed = place(&mut state, &whale, Side::Buy, 1, u64::MAX, 0, 100, &whale).unwrap();
        let id = executed.order_id.unwrap();
        assert_eq!(state.balance(&whale.address(), Asset::Usdc), 0);
        assert_eq!(state.total_escrowed(Asset::Usdc), u64::MAX as u128);
        assert_eq!(cancel(&mut state, &whale, id, 101, &proposer).unwrap().refunded, u64::MAX);
        assert_eq!(state.balance(&whale.address(), Asset::Usdc), u64::MAX);
    }

    #[test]
    fn taker_buy_pays_the_fee_maker_seller_gets_full_price() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(10_000, 0, 10)),
            (&taker, funded(0, 10_000_000, 10)),
        ]);
        place(&mut state, &maker, Side::Sell, 500, 1_000, 0, 100, &proposer).unwrap();
        let executed = place(&mut state, &taker, Side::Buy, 500, 1_000, 0, 101, &proposer).unwrap();
        assert_eq!(executed.fills.len(), 1);

        let usd = 500_000u64;
        let fee = usd * 3 / 1000; // 1_500
        // The maker's net is exactly price * qty: the maker pays no fee.
        assert_eq!(state.balance(&maker.address(), Asset::Usdc), usd);
        assert_eq!(state.balance(&maker.address(), Asset::Apex), 9_000);
        // The buying taker pays the notional plus the fee.
        assert_eq!(
            state.balance(&taker.address(), Asset::Usdc),
            10_000_000 - usd - fee
        );
        assert_eq!(state.balance(&taker.address(), Asset::Apex), 1_000);
        // The fee reaches the proposer exactly once.
        assert_eq!(state.balance(&proposer.address(), Asset::Usdc), fee);
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);
        assert_eq!(state.total_held(Asset::Apex), 10_000);
    }

    #[test]
    fn taker_sell_pays_the_fee_maker_buyer_pays_full_price() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(0, 10_000_000, 10)),
            (&taker, funded(10_000, 0, 10)),
        ]);
        place(&mut state, &maker, Side::Buy, 500, 1_000, 0, 100, &proposer).unwrap();
        let executed = place(&mut state, &taker, Side::Sell, 500, 1_000, 0, 101, &proposer).unwrap();
        assert_eq!(executed.fills.len(), 1);

        let usd = 500_000u64;
        let fee = usd * 3 / 1000;
        // The maker's net is exactly price * qty: the maker pays no fee.
        assert_eq!(
            state.balance(&maker.address(), Asset::Usdc),
            10_000_000 - usd
        );
        assert_eq!(state.balance(&maker.address(), Asset::Apex), 1_000);
        // The selling taker receives the notional minus the fee.
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), usd - fee);
        assert_eq!(state.balance(&taker.address(), Asset::Apex), 9_000);
        assert_eq!(state.balance(&proposer.address(), Asset::Usdc), fee);
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);
        assert_eq!(state.total_held(Asset::Apex), 10_000);
    }

    #[test]
    fn fee_reaches_proposer_once_when_proposer_is_taker() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let usd = 500_000u64;

        // Taker buy: it pays usd + fee and receives the fee back (net -usd).
        let mut state = state_with(&[
            (&maker, funded(10_000, 0, 10)),
            (&taker, funded(0, 10_000_000, 10)),
        ]);
        place(&mut state, &maker, Side::Sell, 500, 1_000, 0, 100, &taker).unwrap();
        place(&mut state, &taker, Side::Buy, 500, 1_000, 0, 101, &taker).unwrap();
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), 10_000_000 - usd);
        assert_eq!(state.balance(&maker.address(), Asset::Usdc), usd);
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);

        // Taker sell: it receives usd - fee and the fee back: exactly usd.
        let mut state = state_with(&[
            (&maker, funded(0, 10_000_000, 10)),
            (&taker, funded(10_000, 0, 10)),
        ]);
        place(&mut state, &maker, Side::Buy, 500, 1_000, 0, 100, &taker).unwrap();
        place(&mut state, &taker, Side::Sell, 500, 1_000, 0, 101, &taker).unwrap();
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), usd);
        assert_eq!(
            state.balance(&maker.address(), Asset::Usdc),
            10_000_000 - usd
        );
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);
    }

    #[test]
    fn fee_reaches_proposer_once_when_proposer_is_maker() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let usd = 500_000u64;
        let fee = usd * 3 / 1000;

        // Maker sells and is the proposer: full price plus one fee.
        let mut state = state_with(&[
            (&maker, funded(10_000, 0, 10)),
            (&taker, funded(0, 10_000_000, 10)),
        ]);
        place(&mut state, &maker, Side::Sell, 500, 1_000, 0, 100, &maker).unwrap();
        place(&mut state, &taker, Side::Buy, 500, 1_000, 0, 101, &maker).unwrap();
        assert_eq!(state.balance(&maker.address(), Asset::Usdc), usd + fee);
        assert_eq!(
            state.balance(&taker.address(), Asset::Usdc),
            10_000_000 - usd - fee
        );
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);

        // Maker buys and is the proposer: pays the notional from escrow and
        // gets the fee back (net -usd + fee).
        let mut state = state_with(&[
            (&maker, funded(0, 10_000_000, 10)),
            (&taker, funded(10_000, 0, 10)),
        ]);
        place(&mut state, &maker, Side::Buy, 500, 1_000, 0, 100, &maker).unwrap();
        place(&mut state, &taker, Side::Sell, 500, 1_000, 0, 101, &maker).unwrap();
        assert_eq!(
            state.balance(&maker.address(), Asset::Usdc),
            10_000_000 - usd + fee
        );
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), usd - fee);
        assert_eq!(state.total_held(Asset::Usdc), 10_000_000);
    }

    #[test]
    fn taker_credit_overflow_aborts_and_keeps_the_maker_resting() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(0, 1_000_000, 10)),
            (&taker, funded(100, u64::MAX, 10)),
        ]);
        let maker_id = place(&mut state, &maker, Side::Buy, 500, 100, 0, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();
        let before = state.clone();

        // The taker sells into the bid, but its USDC credit would overflow.
        assert_eq!(
            place(&mut state, &taker, Side::Sell, 500, 100, 0, 101, &proposer).unwrap_err(),
            Error::TakerCannotSettle
        );
        // Aborted: the innocent maker keeps its order and escrow; no nonce,
        // no fee, no fill moved.
        assert_eq!(state, before);
        assert_eq!(order_of(&state, &maker, &maker_id).unwrap().reserved, 50_000);
        assert_eq!(state.balance(&taker.address(), Asset::Usdc), u64::MAX);
        assert_eq!(state.nonce(&taker.address()), 0);
    }

    #[test]
    fn fills_are_attributed_and_escrow_is_exactly_consumed() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(0, 1_000_000, 10)),
            (&taker, funded(1_000, 0, 10)),
        ]);
        let maker_id = place(&mut state, &maker, Side::Buy, 500, 100, 0, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();
        let taker_tx_hash = {
            let tx = Tx::order_place(
                taker.address(),
                Side::Sell,
                400,
                60,
                0,
                0,
                u64::MAX,
                1,
            );
            tx.hash(CID)
        };
        let executed = place(&mut state, &taker, Side::Sell, 400, 60, 0, 101, &proposer).unwrap();
        assert_eq!(executed.fills.len(), 1);
        let fill = &executed.fills[0];
        assert_eq!(fill.maker, maker.address());
        assert_eq!(fill.taker, taker.address());
        assert_eq!(fill.maker_order, maker_id);
        assert_eq!(fill.taker_order, taker_tx_hash);
        assert_eq!(fill.side, Side::Sell);
        assert_eq!(fill.price, 500); // maker's price, not the taker's limit
        assert_eq!(fill.qty, 60);
        // The maker's escrow is exactly what is left for 40 APEX.
        let order = order_of(&state, &maker, &maker_id).unwrap();
        assert_eq!((order.qty, order.reserved), (40, 20_000));
        for (_, _, order) in state.resting_orders() {
            assert_eq!(order.reserved, order.need().unwrap());
        }
    }

    #[test]
    fn self_cross_skips_own_maker_and_keeps_its_escrow() {
        let a = Identity::from_seed(&[1u8; 32]);
        let b = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&a, funded(10_000, 10_000_000, 100)),
            (&b, funded(10_000, 10_000_000, 100)),
        ]);
        // B's ask rests first, then A's ask behind it at the same price.
        place(&mut state, &b, Side::Sell, 500, 1_000, 0, 100, &proposer).unwrap();
        let a_ask = place(&mut state, &a, Side::Sell, 500, 1_000, 0, 101, &proposer)
            .unwrap()
            .order_id
            .unwrap();
        let a_apex_before = state.balance(&a.address(), Asset::Apex);

        // A buys 1500: it fills B's 1000, then reaches its own ask, which must
        // be skipped (not popped, not refunded).
        let executed = place(&mut state, &a, Side::Buy, 500, 1_500, 0, 102, &proposer).unwrap();
        assert_eq!(executed.fills.len(), 1);
        assert_eq!(executed.fills[0].qty, 1_000);
        assert_eq!(executed.fills[0].maker, b.address());
        assert_eq!(executed.order_id, None, "the remainder cannot rest into its own ask");
        assert_eq!(executed.unfilled, 500);
        assert_eq!(executed.rest_refused, Some(SELF_CROSS_REASON));
        let own = order_of(&state, &a, &a_ask).expect("self maker still resting");
        assert_eq!((own.qty, own.reserved), (1_000, 1_000));
        // Only the B fill moved A's APEX; the own order's escrow was untouched.
        assert_eq!(state.balance(&a.address(), Asset::Apex), a_apex_before + 1_000);
    }

    #[test]
    fn pure_self_cross_is_refused_atomically() {
        let a = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&a, funded(10_000, 10_000_000, 100))]);
        let a_ask = place(&mut state, &a, Side::Sell, 500, 1_000, 0, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();
        let before = state.clone();
        assert_eq!(
            place(&mut state, &a, Side::Buy, 500, 500, 0, 101, &proposer).unwrap_err(),
            Error::SelfCross
        );
        assert_eq!(state, before, "refused self-cross changes nothing");
        assert_eq!(order_of(&state, &a, &a_ask).unwrap().reserved, 1_000);
    }

    #[test]
    fn failed_match_refunds_instead_of_dropping() {
        let a = Identity::from_seed(&[1u8; 32]);
        let b = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&a, funded(990, 0, 10)),
            (&b, funded(0, 10_000_000, 10)),
        ]);
        // Planted corruption: an ask claiming 100 APEX but escrowing only 10.
        let bad_id = [9u8; 32];
        state.accounts.get_mut(&a.address()).unwrap().orders.insert(
            bad_id,
            Order {
                side: Side::Sell,
                price: 500,
                qty: 100,
                reserved: 10,
                expiry: 0,
                placed_at: 1,
            },
        );

        let executed = place(&mut state, &b, Side::Buy, 500, 100, 0, 100, &proposer).unwrap();
        assert!(executed.fills.is_empty(), "an under-escrowed quote never fills");
        // Its 10 APEX came back, not vanished.
        assert_eq!(state.balance(&a.address(), Asset::Apex), 1_000);
        assert!(order_of(&state, &a, &bad_id).is_none());
        // B's order rested fully escrowed instead.
        let b_order = executed.order_id.expect("bid rested");
        assert_eq!(order_of(&state, &b, &b_order).unwrap().reserved, 50_000);
        for (_, _, order) in state.resting_orders() {
            assert_eq!(order.reserved, order.need().unwrap());
        }
    }

    #[test]
    fn expired_maker_is_skipped_and_still_cancellable() {
        let maker = Identity::from_seed(&[1u8; 32]);
        let taker = Identity::from_seed(&[2u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[
            (&maker, funded(1_000, 0, 10)),
            (&taker, funded(0, 1_000_000, 10)),
        ]);
        let maker_id = place(&mut state, &maker, Side::Sell, 500, 100, 200, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();

        // At now 250 the ask is inert: the bid rests instead of filling it.
        let executed = place(&mut state, &taker, Side::Buy, 500, 100, 0, 250, &proposer).unwrap();
        assert!(executed.fills.is_empty());
        assert!(executed.order_id.is_some());
        assert_eq!(order_of(&state, &maker, &maker_id).unwrap().qty, 100);

        // The owner can still cancel an expired order and get the escrow back.
        assert_eq!(cancel(&mut state, &maker, maker_id, 251, &proposer).unwrap().refunded, 100);
        assert_eq!(state.balance(&maker.address(), Asset::Apex), 1_000);
    }

    #[test]
    fn order_expiry_matches_the_transaction_rule() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(0, 10_000, 10))]);
        let before = state.clone();
        // now > expiry: refused, like a tx.
        assert_eq!(
            place(&mut state, &alice, Side::Buy, 500, 10, 99, 100, &proposer).unwrap_err(),
            Error::BadPayload("order expiry has passed")
        );
        assert_eq!(state, before);

        // now == expiry: still live, exactly like a tx. It rests.
        let executed = place(&mut state, &alice, Side::Buy, 500, 4, 100, 100, &proposer).unwrap();
        let id = executed.order_id.expect("rested at the boundary");
        assert!(!order_of(&state, &alice, &id).unwrap().is_expired(100));
        // One second later it is inert for matching, but still cancellable.
        assert!(order_of(&state, &alice, &id).unwrap().is_expired(101));
    }

    #[test]
    fn zero_quantity_or_price_is_refused() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(1_000, 10_000, 10))]);
        for (price, qty) in [(500, 0), (0, 10)] {
            let before = state.clone();
            assert!(matches!(
                place(&mut state, &alice, Side::Buy, price, qty, 0, 100, &proposer),
                Err(Error::BadPayload(_))
            ));
            assert_eq!(state, before);
        }
    }

    #[test]
    fn proof_of_an_account_with_a_resting_order_commits_it() {
        let alice = Identity::from_seed(&[1u8; 32]);
        let proposer = Identity::from_seed(&[50u8; 32]);
        let mut state = state_with(&[(&alice, funded(0, 10_000, 10))]);
        let id = place(&mut state, &alice, Side::Buy, 500, 10, 0, 100, &proposer)
            .unwrap()
            .order_id
            .unwrap();

        let root = state.state_root();
        let proof = state.prove_account(&alice.address());
        assert!(proof.is_inclusion());
        assert!(proof.verify(&root));
        let account = state.account(&alice.address()).unwrap();
        assert_eq!(proof.value, Some(account.hash()));
        assert!(account.order(&id).is_some());

        // Changing the order changes the leaf: the order is really committed.
        let mut changed = account.clone();
        changed.orders.get_mut(&id).unwrap().qty -= 1;
        changed.orders.get_mut(&id).unwrap().reserved -= 500;
        assert_ne!(changed.hash(), account.hash());
        assert_ne!(changed.hash(), proof.value.unwrap());
    }
}
