//! The three assets of M1: APEX, USDC and FEE (the fee unit).

use crate::Error;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Asset {
    Apex,
    Usdc,
    Fee,
}

impl Asset {
    pub const ALL: [Asset; 3] = [Asset::Apex, Asset::Usdc, Asset::Fee];

    /// Stable wire code. Never renumber.
    pub fn code(self) -> u8 {
        match self {
            Asset::Apex => 1,
            Asset::Usdc => 2,
            Asset::Fee => 3,
        }
    }

    pub fn from_code(code: u8) -> Result<Asset, Error> {
        match code {
            1 => Ok(Asset::Apex),
            2 => Ok(Asset::Usdc),
            3 => Ok(Asset::Fee),
            other => Err(Error::UnknownAsset(other)),
        }
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Asset::Apex => "APEX",
            Asset::Usdc => "USDC",
            Asset::Fee => "FEE",
        }
    }
}

impl fmt::Display for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.symbol())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_roundtrip() {
        for asset in Asset::ALL {
            assert_eq!(Asset::from_code(asset.code()).unwrap(), asset);
        }
        assert_eq!(Asset::Apex.code(), 1);
        assert_eq!(Asset::Usdc.code(), 2);
        assert_eq!(Asset::Fee.code(), 3);
        assert_eq!(Asset::from_code(0).unwrap_err(), Error::UnknownAsset(0));
    }
}
