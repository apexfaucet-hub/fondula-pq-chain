//! Peer plumbing for the multi-node canary: a tiny HTTP client, block
//! fetching, attestation gossip envelopes, and fork-choice replay.
//!
//! This is deliberately small and is not a gossip network: there is no peer
//! discovery, no transaction gossip, no persistent connections, and a peer is
//! not trusted for anything it forwards. Blocks pulled from a peer are
//! re-validated with [`Chain::apply_block`](crate::Chain::apply_block), and
//! attestations are verified against the frozen witness set before they count.
//!
//! The wire formats are the existing binary ones, hex-encoded inside HTTP:
//! a block is `Block::encode`, an attestation message is
//! `[height][witness address][signature]` under the `FNDATT2` tag. The
//! signature itself covers `ATTEST|fondula|<chain id>|<height>|<block hash>`.

use crate::block::{Attestation, Block};
use crate::chain::{Chain, GenesisConfig};
use crate::codec::{Decoder, Encoder};
use crate::hex;
use crate::identity::Address;
use crate::{Error, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Encoding tag of a gossiped attestation.
pub const ATTESTATION_TAG: &[u8] = b"FNDATT2";

const MAX_SIGNATURE: usize = 8192;
const TIMEOUT: Duration = Duration::from_millis(500);
/// Upper bound on one HTTP response body. The node caps `/blocks` at 1024
/// blocks; even generous blocks stay well below this.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// Upper bound on a chain fetched page by page.
const MAX_CHAIN_BLOCKS: usize = 1_000_000;

/// An attestation plus the height it is for, as gossiped between nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipAttestation {
    pub height: u64,
    pub attestation: Attestation,
}

impl GossipAttestation {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(ATTESTATION_TAG);
        e.u64(self.height);
        e.fixed(&self.attestation.witness);
        e.bytes(&self.attestation.signature);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<GossipAttestation> {
        let mut d = Decoder::new(bytes, ATTESTATION_TAG)?;
        let height = d.u64()?;
        let witness: Address = d.array32()?;
        let signature = d.bytes(MAX_SIGNATURE)?.to_vec();
        d.finish()?;
        Ok(GossipAttestation {
            height,
            attestation: Attestation {
                witness,
                signature,
            },
        })
    }
}

/// What a peer says about its chain in `/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    pub height: u64,
    pub finalized_height: u64,
}

/// One HTTP/1.1 request to a peer, returning `(status code, body)`.
///
/// Connections are short-lived and bounded by a timeout: a peer that is busy
/// (or dead) must never wedge this node.
fn request(peer: &str, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
    let mut stream = connect(peer)?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| Error::Io(format!("timeout on {peer}: {e}")))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {peer}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .and_then(|_| stream.write_all(body))
    .map_err(|e| Error::Io(format!("send to {peer}: {e}")))?;

    // Bound the whole read (not just each read) and the total size: a peer
    // that drips bytes forever must not wedge or blow up this node.
    let deadline = Instant::now() + TIMEOUT;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Io(format!("read from {peer}: timed out")));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| Error::Io(format!("timeout on {peer}: {e}")))?;
        let n = stream
            .read(&mut chunk)
            .map_err(|e| Error::Io(format!("read from {peer}: {e}")))?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..n]);
        if response.len() > MAX_RESPONSE {
            return Err(Error::Decode("http response is too large"));
        }
    }

    let header_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::Decode("http response has no header end"))?;
    let head = String::from_utf8_lossy(&response[..header_end]);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or(Error::Decode("http response has no status code"))?;
    Ok((status, response[header_end + 4..].to_vec()))
}

/// Connect with a timeout, trying every resolved address.
fn connect(peer: &str) -> Result<TcpStream> {
    let addresses = peer
        .to_socket_addrs()
        .map_err(|e| Error::Io(format!("resolve {peer}: {e}")))?;
    let mut last: Option<std::io::Error> = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(Error::Io(format!(
        "connect {peer}: {}",
        last.map(|e| e.to_string()).unwrap_or_else(|| "no address".to_string())
    )))
}

/// First integer value of a `"field":<n>` member in flat JSON.
pub fn json_u64(text: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\":");
    let start = text.find(&needle)? + needle.len();
    let digits: String = text[start..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Ask a peer for its status; `None` when it is unreachable or malformed.
pub fn peer_status(peer: &str) -> Option<PeerStatus> {
    let (status, body) = request(peer, "GET", "/status", &[]).ok()?;
    if status != 200 {
        return None;
    }
    let text = String::from_utf8(body).ok()?;
    Some(PeerStatus {
        height: json_u64(&text, "height")?,
        finalized_height: json_u64(&text, "finalizedHeight")?,
    })
}

/// Fetch every block a peer has from `from` upwards.
pub fn fetch_blocks(peer: &str, from: u64) -> Result<Vec<Block>> {    let (status, body) = request(peer, "GET", &format!("/blocks?from={from}"), &[])?;
    if status != 200 {
        return Err(Error::Io(format!("peer {peer} answered {status} for /blocks")));
    }
    let text =
        String::from_utf8(body).map_err(|_| Error::Decode("blocks response is not utf-8"))?;
    let start = text
        .find("\"blocks\":[")
        .ok_or(Error::Decode("blocks response has no blocks field"))?
        + "\"blocks\":[".len();
    let rest = &text[start..];
    let end = rest
        .find(']')
        .ok_or(Error::Decode("blocks array is not closed"))?;
    let mut blocks = Vec::new();
    for item in rest[..end].split(',').filter(|s| !s.trim().is_empty()) {
        let item = item
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(Error::Decode("blocks entry is not a string"))?;
        blocks.push(Block::decode(&hex::decode(item)?)?);
    }
    Ok(blocks)
}

/// Fetch a peer's whole chain above genesis, one capped page at a time.
///
/// The node answers at most `MAX_BLOCKS_PER_RESPONSE` blocks per request, so a
/// single `fetch_blocks(peer, 1)` can never reach a chain taller than that;
/// this loops from the end of each page until `through` (the peer's advertised
/// height) is covered. Pages must be contiguous and start exactly where the
/// previous one ended.
pub fn fetch_chain(peer: &str, through: u64) -> Result<Vec<Block>> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut from = 1u64;
    while from <= through {
        let page = fetch_blocks(peer, from)?;
        if page.is_empty() {
            break;
        }
        if page[0].height != from {
            return Err(Error::Decode("peer returned a non-contiguous block page"));
        }
        let last = page.last().expect("page is not empty").height;
        if last < from {
            return Err(Error::Decode("peer returned a page that does not advance"));
        }
        blocks.extend(page);
        if blocks.len() > MAX_CHAIN_BLOCKS {
            return Err(Error::Decode("peer chain is longer than the limit"));
        }
        from = last
            .checked_add(1)
            .ok_or(Error::Decode("block height overflow"))?;
    }
    Ok(blocks)
}

/// Post one attestation to a peer. A refused or unreachable peer is not an
/// error: gossip is best effort and the witness retries on the next block.
pub fn post_attestation(peer: &str, message: &GossipAttestation) -> bool {
    let body = hex::encode(&message.encode());
    matches!(
        request(peer, "POST", "/attest", body.as_bytes()),
        Ok((200, _))
    )
}

/// Rebuild a chain from genesis over a peer's blocks, keeping the longest
/// prefix that applies cleanly. A block that fails validation is not skipped
/// (there is no skipping in a chain): it ends the prefix.
pub fn replay_prefix(genesis: &GenesisConfig, blocks: &[Block]) -> Result<Chain> {
    let mut chain = Chain::genesis(genesis.clone())?;
    for block in blocks {
        if block.height == 0 {
            continue;
        }
        if chain.apply_block(block.clone()).is_err() {
            break;
        }
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn attestation_envelope_roundtrip() {
        let witness = Identity::from_seed(&[5u8; 32]);
        let message = GossipAttestation {
            height: 42,
            attestation: Attestation {
                witness: witness.address(),
                signature: witness.sign(b"hello"),
            },
        };
        let decoded = GossipAttestation::decode(&message.encode()).unwrap();
        assert_eq!(decoded, message);
        // Trailing bytes are refused: one encoding only.
        let mut longer = message.encode();
        longer.push(0);
        assert!(GossipAttestation::decode(&longer).is_err());
        assert!(GossipAttestation::decode(b"not an envelope").is_err());
    }

    #[test]
    fn json_fields_do_not_shadow_each_other() {
        let text = "{\"chainId\":\"fondula-2\",\"height\":7,\"finalizedHeight\":3}";
        assert_eq!(json_u64(text, "height"), Some(7));
        assert_eq!(json_u64(text, "finalizedHeight"), Some(3));
        assert_eq!(json_u64(text, "missing"), None);
    }

    #[test]
    fn replay_keeps_only_the_longest_valid_prefix() {
        use crate::account::Account;
        use crate::asset::Asset;
        use std::collections::BTreeMap;

        let witness = Identity::from_seed(&[6u8; 32]);
        let sender = Identity::from_seed(&[7u8; 32]);
        let mut account = Account::new(0);
        account.credit(Asset::Apex, 1_000).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(sender.address(), account);
        let genesis = GenesisConfig {
            chain_id: "fondula-2".to_string(),
            timestamp: 100,
            base_fee: 1,
            fee_per_byte: 0,
            proposer: witness.address(),
            witness_public_keys: vec![witness.public_key()],
            accounts,
            migration: None,
        };
        let mut chain = Chain::genesis(genesis.clone()).unwrap();
        let b1 = chain.produce_block(&witness, 101).unwrap();
        let b2 = chain.produce_block(&witness, 102).unwrap();
        let b3 = chain.produce_block(&witness, 103).unwrap();
        assert_eq!(
            replay_prefix(&genesis, &[b1.clone(), b2.clone(), b3.clone()])
                .unwrap()
                .height(),
            3
        );
        // A block that fails validation ends the prefix; later blocks are
        // never applied on top of a broken chain.
        let mut tampered = b2;
        tampered.state_root[0] ^= 1;
        assert_eq!(replay_prefix(&genesis, &[b1, tampered, b3]).unwrap().height(), 1);
    }

    #[test]
    fn fetch_chain_pages_past_the_response_cap() {
        use crate::account::Account;
        use crate::asset::Asset;
        use std::collections::BTreeMap;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let witness = Identity::from_seed(&[8u8; 32]);
        let sender = Identity::from_seed(&[9u8; 32]);
        let mut account = Account::new(0);
        account.credit(Asset::Apex, 1_000).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(sender.address(), account);
        let genesis = GenesisConfig {
            chain_id: "fondula-2".to_string(),
            timestamp: 100,
            base_fee: 1,
            fee_per_byte: 0,
            proposer: witness.address(),
            witness_public_keys: vec![witness.public_key()],
            accounts,
            migration: None,
        };

        // A real chain taller than one response: 1025 blocks.
        let mut chain = Chain::genesis(genesis.clone()).unwrap();
        for i in 0..1025u64 {
            chain.produce_block(&witness, 101 + i).unwrap();
        }
        let served: Vec<Block> = chain.blocks()[1..].to_vec();
        assert_eq!(served.len(), 1025);

        // A peer that caps each /blocks response at 1024, exactly like the
        // node does.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !server_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = stream.read(&mut chunk).unwrap();
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let head = String::from_utf8_lossy(&buf);
                        let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                        let from: u64 = path
                            .split_once("?from=")
                            .and_then(|(_, value)| value.parse().ok())
                            .unwrap_or(0);
                        let page: Vec<String> = served
                            .iter()
                            .filter(|block| block.height >= from)
                            .take(1024)
                            .map(|block| format!("\"{}\"", hex::encode(&block.encode())))
                            .collect();
                        let body = format!("{{\"blocks\":[{}]}}", page.join(","));
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("fake peer accept: {e}"),
                }
            }
        });

        let peer = address.to_string();
        let fetched = fetch_chain(&peer, 1025).unwrap();
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();

        assert_eq!(fetched.len(), 1025, "every page is fetched");
        assert_eq!(fetched.last().unwrap().height, 1025);
        // The fetched chain replays to the peer's full height, not 1024.
        assert_eq!(replay_prefix(&genesis, &fetched).unwrap().height(), 1025);
    }
}
