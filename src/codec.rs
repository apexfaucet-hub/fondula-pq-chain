//! Minimal explicit binary codec: length-prefixed fields, little-endian
//! integers, no ambiguity. Every structure in this crate encodes through it.

use crate::{Error, Result};

/// Builds a byte string: a domain tag followed by typed fields.
#[derive(Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new(tag: &[u8]) -> Self {
        Self { buf: tag.to_vec() }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Raw fixed-size field.
    pub fn fixed(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Length-prefixed (u32) byte string.
    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(u32::try_from(b.len()).expect("field length fits in u32"));
        self.fixed(b);
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads what an [`Encoder`] wrote. Every read is bounds-checked and the
/// caller must consume the whole input (`finish`), so trailing garbage is
/// rejected rather than ignored.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8], tag: &[u8]) -> Result<Self> {
        if !buf.starts_with(tag) {
            return Err(Error::Decode("wrong domain tag"));
        }
        Ok(Self {
            buf,
            pos: tag.len(),
        })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(Error::Decode("length overflow"))?;
        if end > self.buf.len() {
            return Err(Error::Decode("unexpected end of input"));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }

    pub fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    /// Length-prefixed bytes, refusing anything longer than `max`.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Decode("length exceeds maximum"));
        }
        self.take(n)
    }

    /// Reject trailing bytes.
    pub fn finish(self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::Decode("trailing bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_strictness() {
        let mut e = Encoder::new(b"T1");
        e.u8(7);
        e.u32(300);
        e.u64(u64::MAX);
        e.bytes(b"hello");
        let encoded = e.finish();

        let mut d = Decoder::new(&encoded, b"T1").unwrap();
        assert_eq!(d.u8().unwrap(), 7);
        assert_eq!(d.u32().unwrap(), 300);
        assert_eq!(d.u64().unwrap(), u64::MAX);
        assert_eq!(d.bytes(16).unwrap(), b"hello");
        d.finish().unwrap();

        // Trailing bytes are refused.
        let mut longer = encoded.clone();
        longer.push(0);
        let mut d = Decoder::new(&longer, b"T1").unwrap();
        d.u8().unwrap();
        d.u32().unwrap();
        d.u64().unwrap();
        d.bytes(16).unwrap();
        assert!(d.finish().is_err());

        // Truncation is refused.
        let mut d = Decoder::new(&encoded[..encoded.len() - 1], b"T1").unwrap();
        d.u8().unwrap();
        d.u32().unwrap();
        d.u64().unwrap();
        assert!(d.bytes(16).is_err());
    }

    #[test]
    fn wrong_tag_refused() {
        let encoded = Encoder::new(b"T1").finish();
        assert!(Decoder::new(&encoded, b"T2").is_err());
    }
}
