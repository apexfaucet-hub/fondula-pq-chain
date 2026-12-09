//! End-to-end tests of the join grant: POST /join pays 100 APEX and 20,000
//! FEE once per ML-DSA-65 key, bounded per day, with a ledger that survives a
//! restart.

use fondula::asset::Asset;
use fondula::block::Block;
use fondula::hex;
use fondula::identity::{address_to_string, Identity};
use fondula::tx::Transfer;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct NodeGuard {
    child: Option<Child>,
    dir: PathBuf,
    port: u16,
}

impl NodeGuard {
    fn start(dir: PathBuf, port: u16) -> NodeGuard {
        let child = spawn_node(&dir, port);
        NodeGuard {
            child: Some(child),
            dir,
            port,
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart(&mut self) {
        self.stop();
        self.port = free_port();
        self.child = Some(spawn_node(&self.dir, self.port));
        wait_until_up(self.port);
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn spawn_node(dir: &Path, port: u16) -> Child {
    Command::new(env!("CARGO_BIN_EXE_fondula"))
        .arg("--data")
        .arg(dir)
        .arg("--port")
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node")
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

fn wait_until_up(port: u16) {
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
                    return;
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

/// The first hex-encoded block of a `GET /blocks` response.
fn first_block_hex(response: &str) -> String {
    let start = response.find("\"blocks\":[\"").expect("blocks array") + "\"blocks\":[\"".len();
    let rest = &response[start..];
    let end = rest.find('"').expect("block string");
    rest[..end].to_string()
}

fn join_body(key: &Identity) -> String {
    format!("{{\"pkHex\":\"{}\"}}", hex::encode(&key.public_key()))
}

fn key(seed: u8) -> Identity {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[31] = seed.wrapping_mul(7).wrapping_add(3);
    Identity::from_seed(&bytes)
}

#[test]
fn join_grants_100_apex_once_and_refuses_bad_keys() {
    let dir = unique_dir("fondula-join-basic");
    let node = NodeGuard::start(dir, free_port());
    wait_until_up(node.port);

    let newcomer = key(41);
    let address = address_to_string(&newcomer.address());
    let response = request(node.port, "POST", "/join", &join_body(&newcomer));
    assert!(response.contains("\"granted\":true"), "{response}");
    assert!(response.contains(&address), "{response}");

    // The grant is real transfers: the finalized account holds exactly 100
    // APEX and the 20,000 FEE that lets it trade.
    let account = request(node.port, "GET", &format!("/account/{address}"), "");
    assert_eq!(json_number(&account, "APEX"), Some(100), "{account}");
    assert_eq!(json_number(&account, "FEE"), Some(20_000), "{account}");

    // A second grant for the same address is refused, and pays nothing.
    let response = request(node.port, "POST", "/join", &join_body(&newcomer));
    assert!(response.contains("\"granted\":false"), "{response}");
    assert!(response.contains("already"), "{response}");
    let account = request(node.port, "GET", &format!("/account/{address}"), "");
    assert_eq!(
        json_number(&account, "APEX"),
        Some(100),
        "not doubled: {account}"
    );
    assert_eq!(
        json_number(&account, "FEE"),
        Some(20_000),
        "not doubled: {account}"
    );

    // Keys that cannot derive an address are refused: not hex, not an
    // ML-DSA-65 key (wrong length), odd-length hex.
    for bad in ["zz", "00", "abc", &"11".repeat(1951)] {
        let response = request(
            node.port,
            "POST",
            "/join",
            &format!("{{\"pkHex\":\"{bad}\"}}"),
        );
        assert!(
            response.contains("\"granted\":false"),
            "bad key {bad}: {response}"
        );
    }
    // A body without the field is refused too.
    let response = request(node.port, "POST", "/join", "{}");
    assert!(response.contains("\"granted\":false"), "{response}");

    // Refusals never consumed a grant.
    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "totalGrants"), Some(1), "{status}");
    assert_eq!(json_number(&status, "grantsToday"), Some(1), "{status}");
    assert_eq!(json_number(&status, "cap"), Some(100), "{status}");
    assert_eq!(json_number(&status, "grantApex"), Some(100), "{status}");
    assert_eq!(json_number(&status, "grantFee"), Some(20_000), "{status}");
}

#[test]
fn join_daily_cap_refuses_the_101st() {
    let dir = unique_dir("fondula-join-cap");
    let node = NodeGuard::start(dir, free_port());
    wait_until_up(node.port);

    for i in 0..100u64 {
        let newcomer = Identity::from_seed(&{
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&i.to_le_bytes());
            seed[8] = 0x5a;
            seed
        });
        let response = request(node.port, "POST", "/join", &join_body(&newcomer));
        assert!(
            response.contains("\"granted\":true"),
            "grant {i}: {response}"
        );
    }

    // The 101st address of the day is refused by the cap, not by duplication.
    let extra = Identity::from_seed(&[0xee; 32]);
    let response = request(node.port, "POST", "/join", &join_body(&extra));
    assert!(response.contains("\"granted\":false"), "{response}");
    assert!(response.contains("daily grant cap"), "{response}");

    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "grantsToday"), Some(100), "{status}");
    assert_eq!(json_number(&status, "cap"), Some(100), "{status}");
    assert_eq!(json_number(&status, "grantApex"), Some(100), "{status}");
    assert_eq!(json_number(&status, "grantFee"), Some(20_000), "{status}");
    assert_eq!(json_number(&status, "totalGrants"), Some(100), "{status}");

    // Nothing was paid to the refused address.
    let account = request(
        node.port,
        "GET",
        &format!("/account/{}", address_to_string(&extra.address())),
        "",
    );
    assert!(account.contains("\"account\":null"), "{account}");
}

#[test]
fn join_ledger_survives_restart() {
    let dir = unique_dir("fondula-join-restart");
    let mut node = NodeGuard::start(dir, free_port());
    wait_until_up(node.port);

    let first = key(7);
    let first_address = address_to_string(&first.address());
    let response = request(node.port, "POST", "/join", &join_body(&first));
    assert!(response.contains("\"granted\":true"), "{response}");

    // Restart on the same data directory: the chain replays from disk and the
    // ledger is read back, so the grant is still there and still final.
    node.restart();

    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "totalGrants"), Some(1), "{status}");
    assert_eq!(json_number(&status, "grantsToday"), Some(1), "{status}");
    let account = request(node.port, "GET", &format!("/account/{first_address}"), "");
    assert_eq!(json_number(&account, "APEX"), Some(100), "{account}");
    assert_eq!(json_number(&account, "FEE"), Some(20_000), "{account}");

    // The same address cannot be granted again after the restart...
    let response = request(node.port, "POST", "/join", &join_body(&first));
    assert!(response.contains("\"granted\":false"), "{response}");
    assert!(response.contains("already"), "{response}");

    // ...while a fresh address still can.
    let second = key(8);
    let response = request(node.port, "POST", "/join", &join_body(&second));
    assert!(response.contains("\"granted\":true"), "{response}");
    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "totalGrants"), Some(2), "{status}");
}

#[test]
fn join_pays_apex_and_fee_in_one_block_and_counts_one_grant() {
    let dir = unique_dir("fondula-join-two-assets");
    let node = NodeGuard::start(dir, free_port());
    wait_until_up(node.port);

    let newcomer = key(55);
    let address = address_to_string(&newcomer.address());
    let response = request(node.port, "POST", "/join", &join_body(&newcomer));
    assert!(response.contains("\"granted\":true"), "{response}");
    assert!(response.contains("\"feeAmount\":20000"), "{response}");
    let height = json_number(&response, "height").expect("grant height");

    let account = request(node.port, "GET", &format!("/account/{address}"), "");
    assert_eq!(json_number(&account, "APEX"), Some(100), "{account}");
    assert_eq!(json_number(&account, "FEE"), Some(20_000), "{account}");

    // One grant, not two, even though the block pays two assets.
    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "grantsToday"), Some(1), "{status}");
    assert_eq!(json_number(&status, "totalGrants"), Some(1), "{status}");
    assert_eq!(json_number(&status, "grantApex"), Some(100), "{status}");
    assert_eq!(json_number(&status, "grantFee"), Some(20_000), "{status}");

    // The same address cannot be granted again; the counts stay at one.
    let response = request(node.port, "POST", "/join", &join_body(&newcomer));
    assert!(response.contains("\"granted\":false"), "{response}");
    let status = request(node.port, "GET", "/join/status", "");
    assert_eq!(json_number(&status, "grantsToday"), Some(1), "{status}");
    assert_eq!(json_number(&status, "totalGrants"), Some(1), "{status}");

    // The grant is normal chain history: two transfer txs in one block, one
    // APEX and one FEE, both from the block's proposer to the newcomer.
    let blocks = request(node.port, "GET", &format!("/blocks?from={height}"), "");
    let block = Block::decode(&hex::decode(&first_block_hex(&blocks)).unwrap()).unwrap();
    assert_eq!(block.height, height);
    assert_eq!(block.txs.len(), 2, "one block, two transfers");
    let mut paid = Vec::new();
    for signed in &block.txs {
        assert_eq!(signed.tx.from, block.proposer);
        let transfer = Transfer::decode(&signed.tx.payload).unwrap();
        assert_eq!(transfer.to, newcomer.address());
        paid.push((transfer.asset, transfer.amount));
    }
    assert!(paid.contains(&(Asset::Apex, 100)), "{paid:?}");
    assert!(paid.contains(&(Asset::Fee, 20_000)), "{paid:?}");
}
