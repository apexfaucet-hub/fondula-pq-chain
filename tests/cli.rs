//! End-to-end test of the tiny node CLI: start it, submit a signed tx over
//! HTTP, wait for finality, read the account proof endpoint.

use ed25519_dalek::{Signer, SigningKey};
use fondula::asset::Asset;
use fondula::chain::GenesisConfig;
use fondula::hex;
use fondula::identity::{address_to_string, Identity};
use fondula::migration::{self, MigrationSnapshot, V1Account};
use fondula::order::Side;
use fondula::tx::{ClaimV1, SignedTx, Tx};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct NodeGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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

/// Wait for the node to answer /status, returning the first successful body.
fn wait_until_up(port: u16) -> String {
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

fn read_genesis(dir: &std::path::Path) -> GenesisConfig {
    GenesisConfig::decode(&std::fs::read(dir.join("genesis.bin")).unwrap()).unwrap()
}

/// Sign `tx` paying exactly the genesis minimum fee: base plus per byte of the
/// encoded envelope. The fee is a fixed-width u64, so the envelope size (and
/// therefore the required fee) does not depend on the fee value itself.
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

#[test]
fn cli_starts_accepts_a_tx_and_finalizes() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fondula-cli-{}-{unique}", std::process::id()));
    let port = free_port();

    let child = Command::new(env!("CARGO_BIN_EXE_fondula"))
        .arg("--data")
        .arg(&dir)
        .arg("--port")
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node");
    let _guard = NodeGuard {
        child,
        dir: dir.clone(),
    };

    let initial = wait_until_up(port);
    assert_eq!(json_number(&initial, "height"), Some(0));
    let chain_id = json_string(&initial, "chainId").expect("status carries the chain id");
    let genesis = read_genesis(&dir);

    // Reconstruct the node identity from its 0600 seed file. The seed is
    // never printed; the test owns the data directory.
    let seed_text = std::fs::read_to_string(dir.join("node.key")).unwrap();
    let seed: [u8; 32] = hex::decode(seed_text.trim()).unwrap().try_into().unwrap();
    let node = Identity::from_seed(&seed);

    let recipient = Identity::from_seed(&[77u8; 32]);
    let tx = Tx::transfer(
        node.address(),
        recipient.address(),
        Asset::Apex,
        1_000,
        0,
        u64::MAX,
        1,
    );
    let signed = sign_at_min_fee(tx, &node, &chain_id, &genesis);
    let response = request(port, "POST", "/tx", &hex::encode(&signed.encode(&chain_id)));
    assert!(
        response.contains("\"accepted\":true"),
        "response: {response}"
    );

    // Poll /status until the block is final (2/3 of a one-witness set).
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut status = String::new();
    while Instant::now() < deadline {
        status = request(port, "GET", "/status", "");
        if json_number(&status, "finalizedHeight").unwrap_or(0) >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        json_number(&status, "finalizedHeight"),
        Some(1),
        "status: {status}"
    );
    assert_eq!(json_number(&status, "height"), Some(1));

    // The account endpoint serves the recipient with a proof against the
    // finalized root.
    let path = format!("/account/{}", address_to_string(&recipient.address()));
    let account = request(port, "GET", &path, "");
    assert!(account.contains("\"APEX\":1000"), "account: {account}");
    assert!(account.contains("\"height\":1"), "account: {account}");
    assert!(
        account.contains("\"proof\":{\"key\":"),
        "account: {account}"
    );
    assert!(account.contains("\"siblings\":["), "account: {account}");

    // A resting order, then its cancel, through the same endpoints.
    let place = Tx::order_place(
        node.address(),
        Side::Buy,
        5,
        10,
        0,
        1,
        u64::MAX,
        1,
    );
    let signed = sign_at_min_fee(place, &node, &chain_id, &genesis);
    let response = request(port, "POST", "/tx", &hex::encode(&signed.encode(&chain_id)));
    assert!(response.contains("\"accepted\":true"), "response: {response}");
    let order_id_hex = json_string(&response, "txHash").expect("tx hash in response");
    let order_id: [u8; 32] = hex::decode(&order_id_hex).unwrap().try_into().unwrap();

    let path = format!("/account/{}", address_to_string(&node.address()));
    let account = request(port, "GET", &path, "");
    assert!(account.contains("\"side\":\"BUY\""), "account: {account}");
    assert!(account.contains("\"reserved\":50"), "account: {account}");

    // No fill happened: the book only rested.
    let fills = request(port, "GET", "/fills", "");
    assert!(fills.contains("\"fills\":[]"), "fills: {fills}");

    let cancel = Tx::order_cancel(node.address(), order_id, 2, u64::MAX, 1);
    let signed = sign_at_min_fee(cancel, &node, &chain_id, &genesis);
    let response = request(port, "POST", "/tx", &hex::encode(&signed.encode(&chain_id)));
    assert!(response.contains("\"accepted\":true"), "response: {response}");
    let account = request(port, "GET", &path, "");
    assert!(account.contains("\"orders\":[]"), "account: {account}");

    // Malformed input is refused, not fatal.
    let bad_tx = request(port, "POST", "/tx", "not hex");
    assert!(bad_tx.contains("\"accepted\":false"), "bad_tx: {bad_tx}");
    let bad_address = request(port, "GET", "/account/nope", "");
    assert!(
        bad_address.contains("400 Bad Request"),
        "bad_address: {bad_address}"
    );
    let not_found = request(port, "GET", "/nope", "");
    assert!(
        not_found.contains("404 Not Found"),
        "not_found: {not_found}"
    );
}

#[test]
fn cli_loads_a_migration_snapshot_and_accepts_a_claim() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fondula-mig-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();

    // A v1 snapshot with one Ed25519 account.
    let v1_key = SigningKey::from_bytes(&[5u8; 32]);
    let v1_address = MigrationSnapshot::v1_address(&v1_key.verifying_key().to_bytes());
    let mut accounts = BTreeMap::new();
    accounts.insert(
        v1_address.clone(),
        V1Account {
            apex: 10,
            usdc_micro: 5,
            nonce: 3,
        },
    );
    let snapshot = MigrationSnapshot { height: 100, accounts };
    let root = snapshot.state_root();
    let snapshot_path = dir.join("migration.txt");
    std::fs::write(&snapshot_path, snapshot.to_canonical_text()).unwrap();
    // The snapshot is key material: the node refuses anything but 0600.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snapshot_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let child = Command::new(env!("CARGO_BIN_EXE_fondula"))
        .arg("--data")
        .arg(&dir)
        .arg("--port")
        .arg(port.to_string())
        .arg("--migration-snapshot")
        .arg(&snapshot_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node");
    let _guard = NodeGuard {
        child,
        dir: dir.clone(),
    };

    let initial = wait_until_up(port);
    let chain_id = json_string(&initial, "chainId").expect("chain id");
    let genesis = read_genesis(&dir);
    let seed_text = std::fs::read_to_string(dir.join("node.key")).unwrap();
    let seed: [u8; 32] = hex::decode(seed_text.trim()).unwrap().try_into().unwrap();
    let node = Identity::from_seed(&seed);

    let message = migration::claim_message(&chain_id, &root, &v1_address, &node.address(), 10, 5);
    let claim = ClaimV1 {
        v1_address,
        v1_pubkey: v1_key.verifying_key().to_bytes(),
        v1_signature: v1_key.sign(&message).to_bytes(),
        amount_apex: 10,
        amount_usdc: 5,
        snapshot_root: root,
    };
    let tx = Tx::claim_v1(node.address(), claim, 0, u64::MAX, 1);
    let signed = sign_at_min_fee(tx, &node, &chain_id, &genesis);
    let response = request(port, "POST", "/tx", &hex::encode(&signed.encode(&chain_id)));
    assert!(
        response.contains("\"accepted\":true"),
        "response: {response}"
    );

    // The genesis-funded node account now also holds the migrated amounts.
    let path = format!("/account/{}", address_to_string(&node.address()));
    let account = request(port, "GET", &path, "");
    assert!(account.contains("\"APEX\":1000010"), "account: {account}");
    assert!(account.contains("\"USDC\":1000005"), "account: {account}");
}
