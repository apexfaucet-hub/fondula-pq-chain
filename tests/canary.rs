//! Three-node canary over real HTTP.
//!
//! One genesis, three witness keys, three node processes on ephemeral ports.
//! A is the authorised proposer. A proposes block 1, B and C pull it, attest,
//! and gossip their attestations back: 2/3 finalizes it everywhere. Then C is
//! killed and A proposes block 2: only B can attest, which is 1/3, below the
//! threshold, so block 2 must stay unfinalized.

use fondula::account::Account;
use fondula::asset::Asset;
use fondula::block::Block;
use fondula::chain::GenesisConfig;
use fondula::hex;
use fondula::identity::Identity;
use fondula::tx::{SignedTx, Tx};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHAIN_ID: &str = "fondula-canary";

struct NodeGuard {
    child: Option<Child>,
    dir: PathBuf,
}

impl NodeGuard {
    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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
        .set_read_timeout(Some(Duration::from_secs(15)))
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
    let deadline = Instant::now() + Duration::from_secs(15);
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
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn height(port: u16) -> u64 {
    json_number(&request(port, "GET", "/status", ""), "height").unwrap_or(0)
}

fn finalized(port: u16) -> u64 {
    json_number(&request(port, "GET", "/status", ""), "finalizedHeight").unwrap_or(0)
}

fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if check() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

/// Blocks served by `/blocks?from=<from>` on a node, decoded.
fn blocks_from(port: u16, from: u64) -> Vec<Block> {
    let response = request(port, "GET", &format!("/blocks?from={from}"), "");
    let marker = "\"blocks\":[";
    let start = response.find(marker).expect("blocks field") + marker.len();
    let rest = &response[start..];
    let end = rest.find(']').expect("closed blocks array");
    rest[..end]
        .split(',')
        .filter(|item| !item.trim().is_empty())
        .map(|item| {
            let item = item.trim().trim_matches('"');
            Block::decode(&hex::decode(item).unwrap()).unwrap()
        })
        .collect()
}

fn write_node(dir: &Path, identity: &Identity, genesis: &GenesisConfig) {
    std::fs::create_dir_all(dir).unwrap();
    let key_path = dir.join("node.key");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut key = options.open(&key_path).unwrap();
    writeln!(key, "{}", hex::encode(&identity.to_seed())).unwrap();
    std::fs::write(dir.join("genesis.bin"), genesis.encode()).unwrap();
}

#[test]
fn three_node_canary_finality_needs_two_thirds() {
    let witnesses: Vec<Identity> = (0..3)
        .map(|i| Identity::from_seed(&[200 + i as u8; 32]))
        .collect();
    let sender = Identity::from_seed(&[77u8; 32]);

    let mut accounts = BTreeMap::new();
    let mut account = Account::new(0);
    account.credit(Asset::Apex, 1_000_000).unwrap();
    account.credit(Asset::Fee, 1_000_000).unwrap();
    accounts.insert(sender.address(), account);

    // One genesis for all three nodes: A proposes, all three are witnesses.
    let genesis = GenesisConfig {
        chain_id: CHAIN_ID.to_string(),
        timestamp: 100,
        base_fee: 1,
        fee_per_byte: 0,
        proposer: witnesses[0].address(),
        witness_public_keys: witnesses.iter().map(|w| w.public_key()).collect(),
        accounts,
        migration: None,
    };

    let ports: Vec<u16> = (0..3).map(|_| free_port()).collect();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "fondula-canary-{}-{unique}",
        std::process::id()
    ));

    let mut nodes = Vec::new();
    for i in 0..3 {
        let dir = base.join(format!("node-{i}"));
        write_node(&dir, &witnesses[i], &genesis);
        let peers: Vec<String> = (0..3)
            .filter(|j| *j != i)
            .map(|j| format!("127.0.0.1:{}", ports[j]))
            .collect();
        let child = Command::new(env!("CARGO_BIN_EXE_fondula"))
            .arg("--data")
            .arg(&dir)
            .arg("--port")
            .arg(ports[i].to_string())
            .arg("--peers")
            .arg(peers.join(","))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn node");
        nodes.push(NodeGuard {
            child: Some(child),
            dir,
        });
    }
    for port in &ports {
        wait_until_up(*port);
    }

    // Phase 1: A proposes one block; B and C attest; 2/3 finalizes everywhere.
    let tx = Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 10, 0, u64::MAX, 1);
    let signed = SignedTx::sign(tx, &sender, CHAIN_ID);
    let response = request(ports[0], "POST", "/tx", &hex::encode(&signed.encode(CHAIN_ID)));
    assert!(
        response.contains("\"accepted\":true"),
        "response: {response}"
    );
    for port in &ports {
        wait_until(&format!("node {port} to finalize block 1"), || {
            finalized(*port) >= 1
        });
    }

    // Phase 2: kill C. A proposes block 2; only B can attest (1 of 3).
    nodes[2].kill();
    let tx = Tx::transfer(sender.address(), [9u8; 32], Asset::Apex, 10, 1, u64::MAX, 1);
    let signed = SignedTx::sign(tx, &sender, CHAIN_ID);
    let response = request(ports[0], "POST", "/tx", &hex::encode(&signed.encode(CHAIN_ID)));
    assert!(
        response.contains("\"accepted\":true"),
        "response: {response}"
    );

    // B pulls block 2 and its attestation reaches A...
    wait_until("B to see block 2", || height(ports[1]) >= 2);
    wait_until("A to hold B's attestation for block 2", || {
        blocks_from(ports[0], 2)
            .first()
            .map(|block| block.attestations.len())
            .unwrap_or(0)
            >= 1
    });

    // ...but one attestation is below 2/3, so block 2 is not final.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(finalized(ports[0]), 1, "block 2 must not finalize with 1/3");
    assert_eq!(finalized(ports[1]), 1, "block 2 must not finalize with 1/3");
    assert_eq!(height(ports[0]), 2);
    assert_eq!(height(ports[1]), 2);
    let block = &blocks_from(ports[0], 2)[0];
    assert_eq!(block.height, 2);
    assert_eq!(block.attestations.len(), 1);
    assert_eq!(block.attestations[0].witness, witnesses[1].address());
}
