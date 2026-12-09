//! Hex encoding, without a dependency.

use crate::{Error, Result};

/// Lowercase hex.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decode hex; odd length or a non-hex character is an error.
pub fn decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Decode("hex string has odd length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or(Error::Decode("invalid hex character"))?;
        let lo = nibble(pair[1]).ok_or(Error::Decode("invalid hex character"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = [0u8, 1, 15, 16, 127, 128, 255];
        assert_eq!(decode(&encode(&data)).unwrap(), data);
        assert_eq!(encode(&[0xde, 0xad]), "dead");
    }

    #[test]
    fn rejects_bad_hex() {
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
    }
}
