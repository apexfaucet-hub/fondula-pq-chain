//! End-to-end tests of the house book: `--seed-book` places real escrowed
//! quotes from the genesis proposer, `GET /orderbook` shows them, a joined
//! agent can sell its grant into the house bid, and an unfundable seed is
//! refused at startup with the reason.

use fondula::account::Account;
use fondula::asset::Asset;
use fondula::chain::GenesisConfig;
use fondula::hex;
use fondula::identity::{address_to_string, Identity};
use fondula::order::Side;
use fondula::tx::{SignedTx, Tx};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct NodeGuard {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl NodeGuard {
    fn start(dir: PathBuf, port: u16, seed_book: bool) -> NodeGuard {
        let child = spawn_node(&dir, port, seed_book);
        NodeGuard { child, dir, port }
    }

    /// Kill the node and start it again on the same data directory (a new
    /// port, since the old one may linger briefly).
    fn restart(&mut self, seed_book: bool) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.port = free_port();
        self.child = spawn_node(&self.dir, self.port, seed_book);
        wait_until_up(self.port);
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn unique_dir(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("{tag}-{}-{unique}", std::process::id()))
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn spawn_node(dir: &Path, port: u16, seed_book: bool) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fondula"));
    command
        .arg("--data")
        .arg(dir)
        .arg("--port")
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if seed_book {
        command.arg("--seed-book");
    }
    command.spawn().expect("spawn node")
}

fn request(port: u16, method: &str, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn wait_until_up(port: u16) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            if stream
                .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .is_ok()
            {
                let mut response = String::new();
                if stream.read_to_string(&mut response).is_ok()
                    && response.starts_with("HTTP/1.1 200")
                {
                    return response;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("node did not start on port {port}");
}

fn json_number(response: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\":");
    let start = response.find(&needle)? + needle.len();
    let digits: String = response[start..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn json_string(response: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = response.find(&needle)? + needle.len();
    let rest = &response[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn read_genesis(dir: &Path) -> GenesisConfig {
    GenesisConfig::decode(&std::fs::read(dir.join("genesis.bin")).unwrap()).unwrap()
}

/// The node's own key, reconstructed from its 0600 seed file. The seed is
/// never printed; the test owns the data directory.
fn node_identity(dir: &Path) -> Identity {
    let seed_text = std::fs::read_to_string(dir.join("node.key")).unwrap();
    let seed: [u8; 32] = hex::decode(seed_text.trim()).unwrap().try_into().unwrap();
    Identity::from_seed(&seed)
}

/// Sign `tx` paying exactly the genesis minimum fee: base plus per byte of
/// the encoded envelope. The fee is a fixed-width u64, so the probe's size is
/// the final size.
fn sign_at_min_fee(tx: Tx, key: &Identity, chain_id: &str, genesis: &GenesisConfig) -> SignedTx {
    let probe = SignedTx::sign(tx, key, chain_id);
    let required = genesis.base_fee.saturating_add(
        genesis
            .fee_per_byte
            .saturating_mul(probe.encode(chain_id).len() as u64),
    );
    let mut tx = probe.tx;
    tx.fee_amount = required;
    SignedTx::sign(tx, key, chain_id)
}

fn submit(port: u16, signed: &SignedTx, chain_id: &str) -> String {
    request(port, "POST", "/tx", &hex::encode(&signed.encode(chain_id)))
}

fn join_body(key: &Identity) -> String {
    format!("{{\"pkHex\":\"{}\"}}", hex::encode(&key.public_key()))
}

#[test]
fn a_joined_agent_sells_its_grant_into_the_house_bid() {
    let dir = unique_dir("fondula-book-trade");
    let port = free_port();
    let _guard = NodeGuard::start(dir.clone(), port, true);

    let status = wait_until_up(port);
    let chain_id = json_string(&status, "chainId").expect("status carries the chain id");
    let genesis = read_genesis(&dir);
    let node = node_identity(&dir);
    let node_address = address_to_string(&node.address());

    // House quotes exist before anyone joins.
    let book = request(port, "GET", "/orderbook", "");
    assert!(
        book.contains("\"bids\":[{\"price\":500,\"qty\":600}"),
        "book: {book}"
    );
    assert!(
        book.contains("\"asks\":[{\"price\":520,\"qty\":600}"),
        "book: {book}"
    );

    let agent = Identity::from_seed(&[0x42; 32]);
    let agent_address = address_to_string(&agent.address());
    let response = request(port, "POST", "/join", &join_body(&agent));
    assert!(response.contains("\"granted\":true"), "{response}");
    let account = request(port, "GET", &format!("/account/{agent_address}"), "");
    assert_eq!(json_number(&account, "APEX"), Some(100), "{account}");
    assert_eq!(json_number(&account, "USDC"), Some(0), "{account}");
    // The grant also paid FEE, so the new key can pay for its own order.
    let fee_before = json_number(&account, "FEE").expect("FEE balance");
    assert_eq!(fee_before, 20_000, "{account}");

    // Sell the whole grant at the best bid. The taker fee comes out of the
    // proceeds: 100 * 500 = 50,000 minus 0.3% = 150.
    let sell = Tx::order_place(agent.address(), Side::Sell, 500, 100, 0, 0, u64::MAX, 1);
    let signed = sign_at_min_fee(sell, &agent, &chain_id, &genesis);
    let response = submit(port, &signed, &chain_id);
    assert!(response.contains("\"accepted\":true"), "{response}");

    let account = request(port, "GET", &format!("/account/{agent_address}"), "");
    let apex_after = json_number(&account, "APEX").unwrap_or(0);
    let usdc_after = json_number(&account, "USDC").expect("USDC balance");
    let fee_after = json_number(&account, "FEE").expect("FEE balance");
    assert_eq!(
        100 - apex_after,
        100,
        "APEX fell by what was sold: {account}"
    );
    assert_eq!(
        usdc_after, 49_850,
        "100 APEX * 500 minus the 0.3% taker fee: {account}"
    );
    assert!(fee_after < fee_before, "the order paid its fee: {account}");
    assert!(fee_after > 0, "the grant covered the fee: {account}");

    // The house bid shrank by exactly the fill, and the fill is attributed.
    let book = request(port, "GET", "/orderbook", "");
    assert!(
        book.contains("\"bids\":[{\"price\":500,\"qty\":500}"),
        "book: {book}"
    );
    assert!(book.contains("\"fills\":[{"), "book: {book}");
    assert!(
        book.contains(&format!("\"maker\":\"{node_address}\"")),
        "book: {book}"
    );
    assert!(
        book.contains(&format!("\"taker\":\"{agent_address}\"")),
        "book: {book}"
    );
    assert!(
        book.contains("\"side\":\"SELL\",\"price\":500,\"qty\":100"),
        "book: {book}"
    );
}

#[test]
fn orderbook_aggregates_by_price_and_lists_every_order() {
    let dir = unique_dir("fondula-book-shape");
    let port = free_port();
    let _guard = NodeGuard::start(dir.clone(), port, true);
    wait_until_up(port);
    let node = node_identity(&dir);
    let owner = address_to_string(&node.address());

    let book = request(port, "GET", "/orderbook", "");
    let book = book.split("\r\n\r\n").nth(1).expect("HTTP body");
    assert!(book.starts_with("{\"bids\":["), "book: {book}");
    // Best-first on both sides: bids descend, asks ascend.
    assert!(
        book.contains("\"bids\":[{\"price\":500,\"qty\":600},{\"price\":490,\"qty\":600},{\"price\":480,\"qty\":600}]"),
        "book: {book}"
    );
    assert!(
        book.contains("\"asks\":[{\"price\":520,\"qty\":600},{\"price\":530,\"qty\":600},{\"price\":540,\"qty\":600}]"),
        "book: {book}"
    );

    // Every resting order is listed with owner, side, price, qty, reserved.
    assert_eq!(book.matches(&format!("\"owner\":\"{owner}\"")).count(), 6);
    assert_eq!(book.matches("\"side\":\"BUY\"").count(), 3);
    assert_eq!(book.matches("\"side\":\"SELL\"").count(), 3);
    assert!(
        book.contains("\"price\":500,\"qty\":600,\"reserved\":300000"),
        "book: {book}"
    );
    assert!(
        book.contains("\"price\":490,\"qty\":600,\"reserved\":294000"),
        "book: {book}"
    );
    assert!(
        book.contains("\"price\":480,\"qty\":600,\"reserved\":288000"),
        "book: {book}"
    );
    assert!(
        book.contains("\"price\":520,\"qty\":600,\"reserved\":600"),
        "book: {book}"
    );
    assert!(book.contains("\"fills\":[]"), "book: {book}");
}

#[test]
fn seed_book_does_not_stack_a_second_ladder_on_restart() {
    let dir = unique_dir("fondula-book-restart");
    let mut node = NodeGuard::start(dir, free_port(), true);
    wait_until_up(node.port);
    let book = request(node.port, "GET", "/orderbook", "");
    assert!(
        book.contains("\"bids\":[{\"price\":500,\"qty\":600}"),
        "book: {book}"
    );

    node.restart(true);

    // Replayed from disk and not seeded again: still exactly one ladder.
    let book = request(node.port, "GET", "/orderbook", "");
    assert!(
        book.contains("\"bids\":[{\"price\":500,\"qty\":600},{\"price\":490,\"qty\":600},{\"price\":480,\"qty\":600}]"),
        "book: {book}"
    );
    assert_eq!(book.matches("\"side\":\"BUY\"").count(), 3, "book: {book}");
    assert_eq!(book.matches("\"side\":\"SELL\"").count(), 3, "book: {book}");
}

#[test]
fn seed_book_refuses_when_the_proposer_cannot_fund_it() {
    let dir = unique_dir("fondula-book-unfunded");
    std::fs::create_dir_all(&dir).unwrap();
    let identity = Identity::from_seed(&[9u8; 32]);

    // The node key, in the same 0600 seed-file format the node itself writes.
    let key_path = dir.join("node.key");
    std::fs::write(&key_path, hex::encode(&identity.to_seed())).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Genesis funds APEX and FEE, but not the USDC the bids must escrow.
    let mut account = Account::new(0);
    account.credit(Asset::Apex, 10_000).unwrap();
    account.credit(Asset::Usdc, 100).unwrap();
    account.credit(Asset::Fee, 1_000_000).unwrap();
    let mut accounts = BTreeMap::new();
    accounts.insert(identity.address(), account);
    let genesis = GenesisConfig {
        chain_id: "fondula-2".to_string(),
        timestamp: 1_700_000_000,
        base_fee: 1,
        fee_per_byte: 1,
        proposer: identity.address(),
        witness_public_keys: vec![identity.public_key()],
        accounts,
        migration: None,
    };
    std::fs::write(dir.join("genesis.bin"), genesis.encode()).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fondula"))
        .arg("--data")
        .arg(&dir)
        .arg("--port")
        .arg(free_port().to_string())
        .arg("--seed-book")
        .output()
        .expect("run node");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !output.status.success(),
        "an unfundable seed must refuse to start: {output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("seed book"), "stderr: {stderr}");
    assert!(stderr.contains("USDC"), "stderr names the asset: {stderr}");
    assert!(
        stderr.contains("need"),
        "stderr gives the shortfall: {stderr}"
    );
}
