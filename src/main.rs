//! Tiny multi-node canary: `cargo run -- --data <dir> --port <p> [--peers a,b]`.
//!
//! On first start it creates a 0600 node key, a genesis config (chain id,
//! base fee, witness set, initial accounts) and a block log in `<dir>`, then
//! serves:
//!
//! - `GET  /status`           chain height, finalized height, roots
//! - `GET  /blocks?from=<h>`   hex-encoded blocks from height `h` upwards
//! - `POST /attest`           hex-encoded gossiped attestation
//! - `POST /tx`               hex-encoded signed transaction envelope
//! - `GET  /account/<fnd1..>` account + Merkle proof against the FINALIZED root
//! - `GET  /fills`            recent attributed fills
//! - `POST /join`            {"pkHex":"<ML-DSA-65 public key hex>"}: 100 APEX once
//! - `GET  /join/status`      grants today, cap, grant size, total grants
//!
//! With `--peers` the node pulls blocks from those peers over HTTP, replays
//! them through the ordinary block validation, applies the fork-choice rule
//! (higher finalized height, then longer chain), and - when it is a witness -
//! posts its attestations back to every peer. Without peers it is the
//! original single-node demo: every accepted transaction is immediately put
//! in a block and attested by this node's key.
//!
//! The witness set is frozen at genesis; there is no slashing, no peer
//! discovery and no transaction gossip.

use fondula::account::Account;
use fondula::asset::Asset;
use fondula::block::Block;
use fondula::chain::{Chain, GenesisConfig};
use fondula::hex;
use fondula::identity::{self, Identity};
use fondula::join::{self, JoinLedger};
use fondula::migration::MigrationSnapshot;
use fondula::net::{self, GossipAttestation};
use fondula::order::Side;
use fondula::tx::{SignedTx, Tx};
use fondula::{unix_now, Error, Hash, Result};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GENESIS_FILE: &str = "genesis.bin";
const BLOCKS_FILE: &str = "blocks.log";
/// Marker written once the house book has been seeded into this data
/// directory, so a restart never stacks a second ladder (or refuses to start
/// just because earlier quotes were filled).
const BOOK_SEEDED_FILE: &str = "book-seeded";
const SYNC_INTERVAL: Duration = Duration::from_millis(100);
const MAX_BLOCKS_PER_RESPONSE: usize = 1024;
/// Cap on an HTTP request body. A hex-encoded tx envelope is at most ~24 KiB;
/// 1 MiB leaves ample room without letting a peer allocate unbounded memory.
const MAX_HTTP_BODY: usize = 1024 * 1024;

struct Args {
    data: PathBuf,
    port: u16,
    chain_id: String,
    peers: Vec<String>,
    /// Canonical v1 migration snapshot to put into a freshly created genesis.
    migration_snapshot: Option<PathBuf>,
    /// Place house quotes on both sides of the book at startup.
    seed_book: bool,
}

fn parse_args() -> std::result::Result<Args, String> {
    let mut data = PathBuf::from("fondula-data");
    let mut port: u16 = 8787;
    let mut chain_id = "fondula-2".to_string();
    let mut peers = Vec::new();
    let mut migration_snapshot = None;
    let mut seed_book = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data" => {
                data = PathBuf::from(args.next().ok_or("--data needs a directory")?);
            }
            "--port" => {
                port = args
                    .next()
                    .ok_or("--port needs a number")?
                    .parse()
                    .map_err(|_| "invalid port".to_string())?;
            }
            "--chain-id" => {
                chain_id = args.next().ok_or("--chain-id needs a value")?;
                fondula::tx::validate_chain_id(&chain_id).map_err(|e| e.to_string())?;
            }
            "--peers" => {
                let list = args.next().ok_or("--peers needs a list")?;
                peers.extend(
                    list.split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_string),
                );
            }
            "--migration-snapshot" => {
                migration_snapshot = Some(PathBuf::from(
                    args.next().ok_or("--migration-snapshot needs a file")?,
                ));
            }
            "--seed-book" => seed_book = true,
            "-h" | "--help" => {
                println!(
                    "usage: fondula --data <dir> --port <port> [--chain-id <id>] [--peers host:port,...] [--migration-snapshot <file>] [--seed-book]"
                );
                println!(
                    "  --migration-snapshot: canonical v1 snapshot text put into a NEW genesis (see src/migration.rs)"
                );
                println!(
                    "  --seed-book: place house quotes on both sides of the APEX/USDC book at startup"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Args {
        data,
        port,
        chain_id,
        peers,
        migration_snapshot,
        seed_book,
    })
}

fn main() {
    if let Err(error) = run() {
        eprintln!("fondula: {error}");
        std::process::exit(1);
    }
}

/// Everything one node owns, shared by the HTTP server and the sync thread.
struct Node {
    chain: Chain,
    identity: Identity,
    genesis: GenesisConfig,
    peers: Vec<String>,
    log: BlockLog,
    /// Join grants ever made; persisted at `data/join-ledger.bin`.
    join: JoinLedger,
    data: PathBuf,
}

type Shared = Arc<Mutex<Node>>;

fn run() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;

    // The node key: created 0600 on first run, never printed.
    let node = identity::load_or_create_identity(&args.data)?;

    // The join ledger is loaded now so a loose or foreign-owned file refuses
    // startup instead of failing at the first grant.
    let join = JoinLedger::load(&args.data)?;

    // Genesis is written once and is the chain's trust anchor afterwards.
    let genesis_path = args.data.join(GENESIS_FILE);
    let config = if genesis_path.exists() {
        if args.migration_snapshot.is_some() {
            return Err("--migration-snapshot only applies when genesis is created; this data directory already has one".into());
        }
        // The genesis file is the trust anchor: its chain id wins over the flag.
        GenesisConfig::decode(&std::fs::read(&genesis_path)?)?
    } else {
        let migration = match &args.migration_snapshot {
            Some(path) => Some(MigrationSnapshot::load(path)?),
            None => None,
        };
        let config = new_genesis(&node, &args.chain_id, migration);
        std::fs::write(&genesis_path, config.encode())?;
        config
    };

    let mut chain = Chain::genesis(config.clone())?;

    // Replay the block log: every stored block is re-validated, not trusted.
    // The log carries the genesis block too (it is the whole chain); a fresh
    // chain already has it, so replay starts at height 1.
    let log = BlockLog::open(&args.data.join(BLOCKS_FILE));
    for block in log.read_all()? {
        if block.height == 0 {
            continue;
        }
        chain.apply_block(block)?;
    }

    let mut node = Node {
        chain,
        identity: node,
        genesis: config,
        peers: args.peers,
        log,
        join,
        data: args.data,
    };

    // House liquidity before serving: the market a joined agent can trade in.
    // A refusal here stops the node with the reason, before it binds a port.
    if args.seed_book {
        seed_book(&mut node)?;
    }

    let listener = TcpListener::bind(("127.0.0.1", args.port))?;
    println!(
        "fondula node listening on 127.0.0.1:{} (height {}, finalized {}, peers {})",
        listener.local_addr()?.port(),
        node.chain.height(),
        node.chain.finalized_height(),
        node.peers.len()
    );

    let shared: Shared = Arc::new(Mutex::new(node));

    // Outbound sync lives on its own thread so a slow peer can never wedge
    // the HTTP server (and two nodes syncing each other cannot deadlock).
    {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || sync_loop(shared));
    }

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                if let Err(error) = handle(&mut stream, &shared) {
                    eprintln!("request: {error}");
                }
            }
            Err(error) => eprintln!("accept: {error}"),
        }
    }
    Ok(())
}

/// Demo genesis: the node key is funded and is the only witness.
fn new_genesis(
    node: &Identity,
    chain_id: &str,
    migration: Option<MigrationSnapshot>,
) -> GenesisConfig {
    let mut account = Account::new(0);
    account.credit(Asset::Apex, 1_000_000).expect("fits");
    account.credit(Asset::Usdc, 1_000_000).expect("fits");
    // Enough FEE for a full day of grants (100 x 20,000) plus order fees.
    account.credit(Asset::Fee, 10_000_000).expect("fits");
    let mut accounts = BTreeMap::new();
    accounts.insert(node.address(), account);
    GenesisConfig {
        chain_id: chain_id.to_string(),
        timestamp: unix_now(),
        base_fee: 1,
        // The demo node pays real per-byte prices; it funds itself enough.
        fee_per_byte: 1,
        proposer: node.address(),
        witness_public_keys: vec![node.public_key()],
        accounts,
        migration,
    }
}

/// House quotes placed by `--seed-book`: three levels per side, each level
/// [`SEED_QTY_PER_LEVEL`] APEX, walking out from the best quote by
/// [`SEED_LEVEL_STEP`] micro-USDC. The best bid/ask fix the spread; the size
/// is chosen so the demo genesis can fund the whole ladder.
const SEED_LEVELS: u64 = 3;
const SEED_QTY_PER_LEVEL: u64 = 600;
const SEED_BEST_BID: u64 = 500;
const SEED_BEST_ASK: u64 = 520;
const SEED_LEVEL_STEP: u64 = 10;

/// Place the house quotes through the ordinary order path: real
/// `order_place` transactions signed by the genesis proposer, escrowed and
/// rested by `State::execute` - never a balance edit.
///
/// It seeds a data directory once (a `book-seeded` marker), so a restart
/// never stacks a second set of quotes on the first. If the proposer cannot
/// fund every level the node refuses to seed, naming the asset and the
/// shortfall.
fn seed_book(node: &mut Node) -> Result<()> {
    let proposer = node.chain.proposer();
    if node.identity.address() != proposer {
        return Err(Error::SeedNotProposer);
    }
    if node.data.join(BOOK_SEEDED_FILE).exists() {
        eprintln!("--seed-book: this data directory was already seeded; not seeding again");
        return Ok(());
    }
    if node.chain.state().resting_orders().next().is_some() {
        eprintln!("--seed-book: the book already has resting orders; not seeding again");
        return Ok(());
    }

    let mut levels = Vec::new();
    for level in 0..SEED_LEVELS {
        let offset = level * SEED_LEVEL_STEP;
        levels.push((Side::Buy, SEED_BEST_BID - offset));
        levels.push((Side::Sell, SEED_BEST_ASK + offset));
    }

    // Refuse before placing anything if the proposer cannot fund the whole
    // ladder: a half-seeded book would be worse than none.
    let mut usdc_need: u128 = 0;
    let mut apex_need: u128 = 0;
    for (side, price) in &levels {
        match side {
            Side::Buy => usdc_need += (*price as u128) * (SEED_QTY_PER_LEVEL as u128),
            Side::Sell => apex_need += SEED_QTY_PER_LEVEL as u128,
        }
    }
    let usdc_have = node.chain.state().balance(&proposer, Asset::Usdc);
    if (usdc_have as u128) < usdc_need {
        return Err(Error::SeedInsufficientFunds {
            asset: Asset::Usdc,
            have: usdc_have,
            need: u64::try_from(usdc_need).unwrap_or(u64::MAX),
        });
    }
    let apex_have = node.chain.state().balance(&proposer, Asset::Apex);
    if (apex_have as u128) < apex_need {
        return Err(Error::SeedInsufficientFunds {
            asset: Asset::Apex,
            have: apex_have,
            need: u64::try_from(apex_need).unwrap_or(u64::MAX),
        });
    }

    for (side, price) in levels {
        let chain_id = node.chain.chain_id().to_string();
        let nonce = node.chain.state().nonce(&proposer)
            + node
                .chain
                .pending()
                .iter()
                .filter(|t| t.tx.from == proposer)
                .count() as u64;
        let tx = Tx::order_place(
            proposer,
            side,
            price,
            SEED_QTY_PER_LEVEL,
            0,
            nonce,
            u64::MAX,
            0,
        );
        // The fee value has a fixed width, so the probe's size is the size of
        // the final tx: the second signing pays exactly the minimum.
        let probe = SignedTx::sign(tx, &node.identity, &chain_id);
        let fee = node.chain.fee_schedule().minimum(&probe, &chain_id);
        let tx = Tx::order_place(
            proposer,
            side,
            price,
            SEED_QTY_PER_LEVEL,
            0,
            nonce,
            u64::MAX,
            fee,
        );
        let signed = SignedTx::sign(tx, &node.identity, &chain_id);
        node.chain.submit(signed)?;
        let block = node.chain.produce_block(&node.identity, unix_now())?;
        if node.peers.is_empty() {
            // Single-node demo: this key is the whole witness set.
            let _ = node.chain.attest(&node.identity, block.height);
        }
    }
    persist(node)?;
    std::fs::write(node.data.join(BOOK_SEEDED_FILE), b"1\n")
        .map_err(|e| Error::Io(format!("write {BOOK_SEEDED_FILE}: {e}")))?;
    println!(
        "--seed-book: placed {SEED_LEVELS} bid levels {}-{} and {SEED_LEVELS} ask levels {}-{} of {SEED_QTY_PER_LEVEL} APEX each",
        SEED_BEST_BID - (SEED_LEVELS - 1) * SEED_LEVEL_STEP,
        SEED_BEST_BID,
        SEED_BEST_ASK,
        SEED_BEST_ASK + (SEED_LEVELS - 1) * SEED_LEVEL_STEP,
    );
    Ok(())
}

/// Canonical block log: `[u32 little-endian length][encoded block]...`.
/// Rewritten atomically whenever the canonical chain (or its attestations)
/// changes, so a restart replays exactly the chain that was served.
struct BlockLog {
    path: PathBuf,
}

impl BlockLog {
    fn open(path: &Path) -> BlockLog {
        BlockLog {
            path: path.to_path_buf(),
        }
    }

    fn read_all(&self) -> std::result::Result<Vec<Block>, Box<dyn std::error::Error>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("read {}: {e}", self.path.display()).into()),
        };
        let mut blocks = Vec::new();
        let mut pos = 0;
        while pos < bytes.len() {
            if bytes.len() - pos < 4 {
                return Err("truncated block log (length prefix)".into());
            }
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if bytes.len() - pos < len {
                return Err("truncated block log (block body)".into());
            }
            blocks.push(Block::decode(&bytes[pos..pos + len])?);
            pos += len;
        }
        Ok(blocks)
    }

    fn rewrite(&mut self, blocks: &[Block]) -> io::Result<()> {
        let mut bytes = Vec::new();
        for block in blocks {
            let encoded = block.encode();
            bytes.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&encoded);
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)
    }
}

fn persist(node: &mut Node) -> Result<()> {
    node.log
        .rewrite(node.chain.blocks())
        .map_err(|e| Error::Io(format!("block log: {e}")))
}

/// Pull blocks from every peer and adopt a chain if it wins fork choice.
fn sync_loop(shared: Shared) {
    loop {
        std::thread::sleep(SYNC_INTERVAL);
        let (peers, genesis, snapshot) = {
            let node = shared.lock().unwrap();
            (
                node.peers.clone(),
                node.genesis.clone(),
                (
                    node.chain.finalized_height(),
                    node.chain.height(),
                    node.chain.tip().hash(),
                ),
            )
        };
        for peer in &peers {
            let Some(status) = net::peer_status(peer) else {
                continue;
            };
            if (status.finalized_height, status.height) <= (snapshot.0, snapshot.1) {
                continue;
            }

            // Fast path: if the peer's next block builds on our tip this is a
            // plain extension, so apply the page directly instead of replaying
            // the whole chain from genesis.
            if snapshot.1 < status.height {
                if let Ok(page) = net::fetch_blocks(peer, snapshot.1 + 1) {
                    if page.first().map(|b| b.prev) == Some(snapshot.2) {
                        let gossip = extend_tip(&shared, &page, snapshot);
                        gossip_to_peers(&peers, gossip);
                        continue;
                    }
                }
            }

            let Ok(blocks) = net::fetch_chain(peer, status.height) else {
                continue;
            };
            let Ok(candidate) = net::replay_prefix(&genesis, &blocks) else {
                continue;
            };
            let gossip;
            {
                let mut node = shared.lock().unwrap();
                if !candidate.wins_fork_choice_over(&node.chain) {
                    continue;
                }
                let finalized_before = node.chain.finalized_height();
                let pending: Vec<SignedTx> = node.chain.pending().to_vec();
                let mut candidate = candidate;
                candidate.inherit_locks_from(&node.chain);
                // Transactions from the branch we are leaving go back to the
                // mempool, together with what was already waiting there.
                let reorged = reorged_txs(&node.chain, &candidate);
                node.chain = candidate;
                for tx in pending.into_iter().chain(reorged) {
                    // Best effort: a tx that no longer executes is dropped.
                    let _ = node.chain.submit(tx);
                }
                if let Err(error) = persist(&mut node) {
                    eprintln!("sync: {error}");
                }
                gossip = attest_foreign_blocks(&mut node, finalized_before + 1);
            }
            gossip_to_peers(&peers, gossip);
        }
    }
}

/// Apply a page of blocks that extends the snapshot tip, if the tip has not
/// moved meanwhile. Returns the attestations to gossip.
fn extend_tip(
    shared: &Shared,
    page: &[Block],
    snapshot: (u64, u64, fondula::Hash),
) -> Vec<GossipAttestation> {
    let mut node = shared.lock().unwrap();
    if node.chain.height() != snapshot.1 || node.chain.tip().hash() != snapshot.2 {
        return Vec::new();
    }
    let finalized_before = node.chain.finalized_height();
    let mut applied = false;
    for block in page {
        if node.chain.apply_block(block.clone()).is_err() {
            break;
        }
        applied = true;
    }
    if !applied {
        return Vec::new();
    }
    if let Err(error) = persist(&mut node) {
        eprintln!("sync: {error}");
    }
    attest_foreign_blocks(&mut node, finalized_before + 1)
}

fn gossip_to_peers(peers: &[String], messages: Vec<GossipAttestation>) {
    for message in messages {
        for peer in peers {
            let _ = net::post_attestation(peer, &message);
        }
    }
}

/// Transactions in the blocks of `old` above the fork point it shares with
/// `new`: they were executed on the abandoned branch and go back to the
/// mempool after a reorg.
fn reorged_txs(old: &Chain, new: &Chain) -> Vec<SignedTx> {
    let max = old.height().min(new.height());
    let common = (0..=max)
        .rev()
        .find(|h| old.block(*h).map(Block::hash) == new.block(*h).map(Block::hash))
        .unwrap_or(0);
    old.blocks()[(common + 1) as usize..]
        .iter()
        .flat_map(|block| block.txs.iter().cloned())
        .collect()
}

/// Attest every not-yet-final block from `from` upwards that this node did
/// not propose, returning the attestations to gossip. A proposer does not
/// attest its own block in multi-node mode; its peers do. Without peers the
/// single-node demo keeps its self-attestation.
fn attest_foreign_blocks(node: &mut Node, from: u64) -> Vec<GossipAttestation> {
    let mut out = Vec::new();
    let address = node.identity.address();
    if !node.chain.witness_set().contains(&address) {
        return out;
    }
    for height in from..=node.chain.height() {
        if node.chain.block(height).map(|b| b.proposer) == Some(address) {
            continue;
        }
        if node.chain.attest(&node.identity, height).is_err() {
            continue;
        }
        if let Some(attestation) = node
            .chain
            .block(height)
            .and_then(|b| b.attestations.iter().rev().find(|a| a.witness == address))
            .cloned()
        {
            out.push(GossipAttestation {
                height,
                attestation,
            });
        }
    }
    out
}

fn handle(stream: &mut TcpStream, shared: &Shared) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let (method, path, body) = match read_request(stream) {
        Ok(request) => request,
        Err(_) => return respond(stream, 400, "{\"error\":\"malformed request\"}"),
    };

    let (status, text) = {
        let mut node = shared.lock().unwrap();
        route(&method, &path, &body, &mut node)
    };
    respond(stream, status, &text)
}

fn route(method: &str, path: &str, body: &[u8], node: &mut Node) -> (u16, String) {
    match (method, path) {
        ("GET", "/status") => (200, node.chain.status().to_json()),
        ("GET", "/fills") => {
            let fills: Vec<String> = node
                .chain
                .fills()
                .iter()
                .rev()
                .take(100)
                .map(|fill| fill.to_json())
                .collect();
            (200, format!("{{\"fills\":[{}]}}", fills.join(",")))
        }
        ("GET", "/orderbook") => (200, orderbook_json(&node.chain)),
        ("GET", "/join/status") => {
            let now = unix_now();
            (
                200,
                format!(
                    "{{\"grantsToday\":{},\"cap\":{},\"grantApex\":{},\"grantFee\":{},\"totalGrants\":{}}}",
                    node.join.grants_today(now),
                    join::DAILY_GRANT_CAP,
                    join::GRANT_APEX,
                    join::GRANT_FEE,
                    node.join.total()
                ),
            )
        }
        ("POST", "/join") => join_grant(node, body),
        ("GET", path) if path == "/blocks" || path.starts_with("/blocks?") => {
            let from = path
                .split_once("?from=")
                .and_then(|(_, value)| value.split('&').next())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let blocks: Vec<String> = node
                .chain
                .blocks()
                .iter()
                .skip(usize::try_from(from).unwrap_or(usize::MAX))
                .take(MAX_BLOCKS_PER_RESPONSE)
                .map(|block| format!("\"{}\"", hex::encode(&block.encode())))
                .collect();
            (200, format!("{{\"blocks\":[{}]}}", blocks.join(",")))
        }
        ("POST", "/attest") => {
            let text = String::from_utf8_lossy(body);
            let outcome = hex::decode(text.trim())
                .and_then(|bytes| GossipAttestation::decode(&bytes))
                .and_then(|message| {
                    let GossipAttestation {
                        height,
                        attestation,
                    } = message;
                    let finalized = node.chain.add_attestation(height, attestation)?;
                    persist(node)?;
                    Ok((height, finalized))
                });
            match outcome {
                Ok((height, finalized)) => (
                    200,
                    format!(
                        "{{\"accepted\":true,\"height\":{height},\"finalized\":{finalized}}}"
                    ),
                ),
                Err(error) => (
                    400,
                    format!(
                        "{{\"accepted\":false,\"error\":\"{}\"}}",
                        json_escape(&error.to_string())
                    ),
                ),
            }
        }
        ("POST", "/tx") => {
            let text = String::from_utf8_lossy(body);
            let outcome = hex::decode(text.trim())
                .and_then(|bytes| SignedTx::decode(&bytes, node.chain.chain_id()))
                .and_then(|signed| {
                    let hash = node.chain.submit(signed)?;
                    let block = node.chain.produce_block(&node.identity, unix_now())?;
                    if node.peers.is_empty() {
                        // Single-node demo: this key is the whole witness set.
                        let _ = node.chain.attest(&node.identity, block.height);
                    }
                    persist(node)?;
                    Ok(hash)
                });
            match outcome {
                Ok(hash) => (
                    200,
                    format!(
                        "{{\"accepted\":true,\"txHash\":\"{}\"}}",
                        hex::encode(&hash)
                    ),
                ),
                Err(error) => (
                    400,
                    format!(
                        "{{\"accepted\":false,\"error\":\"{}\"}}",
                        json_escape(&error.to_string())
                    ),
                ),
            }
        }
        ("GET", path) if path.starts_with("/account/") => {
            let text = &path["/account/".len()..];
            match identity::address_from_string(text) {
                Ok(address) => {
                    let (height, root, proof) = node.chain.finalized_account_proof(&address);
                    let account = node.chain.finalized_account(&address);
                    let account_json = match account {
                        Some(account) => {
                            let orders: Vec<String> = account
                                .orders
                                .iter()
                                .map(|(id, order)| {
                                    format!(
                                        "{{\"id\":\"{}\",\"side\":\"{}\",\"price\":{},\"qty\":{},\"reserved\":{},\"expiry\":{},\"placedAt\":{}}}",
                                        hex::encode(id),
                                        order.side.symbol(),
                                        order.price,
                                        order.qty,
                                        order.reserved,
                                        order.expiry,
                                        order.placed_at
                                    )
                                })
                                .collect();
                            format!(
                                "{{\"nonce\":{},\"balances\":{{\"APEX\":{},\"USDC\":{},\"FEE\":{}}},\"orders\":[{}],\"hash\":\"{}\"}}",
                                account.nonce,
                                account.balance(Asset::Apex),
                                account.balance(Asset::Usdc),
                                account.balance(Asset::Fee),
                                orders.join(","),
                                hex::encode(&account.hash())
                            )
                        }
                        None => "null".to_string(),
                    };
                    (
                        200,
                        format!(
                            "{{\"address\":\"{}\",\"height\":{},\"root\":\"{}\",\"account\":{},\"proof\":{}}}",
                            text,
                            height,
                            hex::encode(&root),
                            account_json,
                            proof.to_json()
                        ),
                    )
                }
                Err(_) => (400, "{\"error\":\"bad address\"}".to_string()),
            }
        }
        _ => (404, "{\"error\":\"not found\"}".to_string()),
    }
}

/// GET /orderbook: the whole book as it stands in canonical state.
///
/// Bids are aggregated by price and served best-first (descending), asks
/// ascending; every resting order is listed with its owner, side, price,
/// remaining quantity and the escrow that backs it; the most recent
/// attributed fills come last.
fn orderbook_json(chain: &Chain) -> String {
    let mut bids: BTreeMap<u64, u128> = BTreeMap::new();
    let mut asks: BTreeMap<u64, u128> = BTreeMap::new();
    let mut orders = Vec::new();
    for (owner, id, order) in chain.state().resting_orders() {
        let levels = match order.side {
            Side::Buy => &mut bids,
            Side::Sell => &mut asks,
        };
        *levels.entry(order.price).or_insert(0) += order.qty as u128;
        orders.push(format!(
            "{{\"id\":\"{}\",\"owner\":\"{}\",\"side\":\"{}\",\"price\":{},\"qty\":{},\"reserved\":{},\"expiry\":{},\"placedAt\":{}}}",
            hex::encode(id),
            identity::address_to_string(owner),
            order.side.symbol(),
            order.price,
            order.qty,
            order.reserved,
            order.expiry,
            order.placed_at
        ));
    }
    let fills: Vec<String> = chain
        .fills()
        .iter()
        .rev()
        .take(100)
        .map(|fill| fill.to_json())
        .collect();
    format!(
        "{{\"bids\":{},\"asks\":{},\"orders\":[{}],\"fills\":[{}]}}",
        levels_json(&bids, true),
        levels_json(&asks, false),
        orders.join(","),
        fills.join(",")
    )
}

/// `[{"price":p,"qty":q},...]` from a price -> total quantity map, best first.
fn levels_json(levels: &BTreeMap<u64, u128>, descending: bool) -> String {
    let entries: Vec<(&u64, &u128)> = if descending {
        levels.iter().rev().collect()
    } else {
        levels.iter().collect()
    };
    let items: Vec<String> = entries
        .iter()
        .map(|(price, qty)| format!("{{\"price\":{price},\"qty\":{qty}}}"))
        .collect();
    format!("[{}]", items.join(","))
}

/// POST /join: derive the address from the posted key and pay it the one
/// grant - 100 APEX and 20,000 FEE - once, as two real transfers signed by
/// the node key in one block.
///
/// The address is always derived here, never taken from the request: a caller
/// cannot name an address it does not hold the key for.
fn join_grant(node: &mut Node, body: &[u8]) -> (u16, String) {
    let refusal = |error: &str| {
        (
            400,
            format!("{{\"granted\":false,\"error\":\"{}\"}}", json_escape(error)),
        )
    };

    let text = String::from_utf8_lossy(body);
    let Some(pk_hex) = json_string(&text, "pkHex") else {
        return refusal("body must be {\"pkHex\":\"<ML-DSA-65 public key hex>\"}");
    };
    let Ok(public_key) = hex::decode(&pk_hex) else {
        return refusal("pkHex is not hex");
    };
    if !identity::public_key_is_valid(&public_key) {
        return refusal("pkHex is not an ML-DSA-65 public key");
    }
    let address = identity::address_from_public_key(&public_key);

    // Reserve first: a crash between the ledger write and the payout can
    // lose a grant, but can never pay the same address twice.
    let now = unix_now();
    if let Err(error) = node.join.record(address, now) {
        return refusal(&error.to_string());
    }
    if let Err(error) = node.join.save(&node.data) {
        node.join.undo(&address);
        return refusal(&error.to_string());
    }

    match grant_transfers(node, address) {
        Ok((height, apex_hash, fee_hash)) => (
            200,
            format!(
                "{{\"granted\":true,\"address\":\"{}\",\"amount\":{},\"feeAmount\":{},\"height\":{height},\"txHash\":\"{}\",\"feeTxHash\":\"{}\"}}",
                identity::address_to_string(&address),
                join::GRANT_APEX,
                join::GRANT_FEE,
                hex::encode(&apex_hash),
                hex::encode(&fee_hash)
            ),
        ),
        Err(error) => {
            // Nothing was paid (or the block was not applied): release it.
            node.join.undo(&address);
            let _ = node.join.save(&node.data);
            refusal(&error.to_string())
        }
    }
}

/// The actual payout: two ordinary `transfer` txs from the genesis proposer
/// account - the APEX grant and the FEE grant that pays for the new key's
/// first orders - signed by this node's key and put in one real block.
fn grant_transfers(node: &mut Node, to: fondula::Address) -> Result<(u64, Hash, Hash)> {
    let from = node.identity.address();
    if from != node.chain.proposer() {
        return Err(Error::JoinNotProposer);
    }
    let chain_id = node.chain.chain_id().to_string();
    // The nonces must account for txs already waiting in the mempool.
    let nonce = node.chain.state().nonce(&from)
        + node
            .chain
            .pending()
            .iter()
            .filter(|t| t.tx.from == from)
            .count() as u64;

    let apex = sign_transfer(node, to, Asset::Apex, join::GRANT_APEX, nonce, &chain_id);
    let fee = sign_transfer(node, to, Asset::Fee, join::GRANT_FEE, nonce + 1, &chain_id);

    // Both transfers must execute against the state with the mempool applied
    // before either enters it: a grant is never half-paid.
    {
        let now = unix_now();
        let proposer = node.chain.proposer();
        let fees = node.chain.fee_schedule();
        let mut scratch = node.chain.state().clone();
        for pending in node.chain.pending() {
            scratch.execute(pending, now, fees, &proposer, &chain_id)?;
        }
        scratch.execute(&apex, now, fees, &proposer, &chain_id)?;
        scratch.execute(&fee, now, fees, &proposer, &chain_id)?;
    }

    let apex_hash = node.chain.submit(apex)?;
    let fee_hash = node.chain.submit(fee)?;
    let block = node.chain.produce_block(&node.identity, unix_now())?;
    debug_assert_eq!(block.txs.len(), 2, "the grant block holds both transfers");
    if node.peers.is_empty() {
        // Single-node demo: this key is the whole witness set.
        let _ = node.chain.attest(&node.identity, block.height);
    }
    persist(node)?;
    Ok((block.height, apex_hash, fee_hash))
}

/// Sign one transfer paying exactly the minimum fee. The fee value has a
/// fixed width, so the probe's size is the size of the final tx.
fn sign_transfer(
    node: &Node,
    to: fondula::Address,
    asset: Asset,
    amount: u64,
    nonce: u64,
    chain_id: &str,
) -> SignedTx {
    let from = node.identity.address();
    let tx = Tx::transfer(from, to, asset, amount, nonce, u64::MAX, 0);
    let probe = SignedTx::sign(tx, &node.identity, chain_id);
    let fee = node.chain.fee_schedule().minimum(&probe, chain_id);
    let tx = Tx::transfer(from, to, asset, amount, nonce, u64::MAX, fee);
    SignedTx::sign(tx, &node.identity, chain_id)
}

/// First string value of a `"field":"..."` member in flat JSON.
fn json_string(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let start = text.find(&needle)? + needle.len();
    let rest = text[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn read_request<R: Read>(stream: &mut R) -> io::Result<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split_whitespace();
    let method = request_line.next().unwrap_or("").to_string();
    let path = request_line.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad content-length")
                })?;
            }
        }
    }
    if content_length > MAX_HTTP_BODY {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed mid-body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, body))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn respond(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn request_with_body(body_len: usize) -> Vec<u8> {
        let mut bytes =
            format!("POST /tx HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body_len}\r\n\r\n")
                .into_bytes();
        bytes.extend(std::iter::repeat_n(0u8, body_len));
        bytes
    }

    #[test]
    fn http_body_cap_is_enforced_at_the_boundary() {
        // Exactly at the cap: read whole.
        let (method, path, body) =
            read_request(&mut Cursor::new(request_with_body(MAX_HTTP_BODY))).unwrap();
        assert_eq!((method.as_str(), path.as_str()), ("POST", "/tx"));
        assert_eq!(body.len(), MAX_HTTP_BODY);

        // One byte over: refused before reading the body.
        assert!(read_request(&mut Cursor::new(request_with_body(MAX_HTTP_BODY + 1))).is_err());
    }
}
