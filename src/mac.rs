//! MAC address (EUI-48) parse/format.

use std::fmt;
use std::str::FromStr;

/// A 48-bit MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

/// Errors parsing a MAC address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MacError {
    /// Wrong number of octets or bad characters.
    #[error("invalid MAC address: {0}")]
    Invalid(String),
}

impl MacAddr {
    /// Broadcast address `ff:ff:ff:ff:ff:ff`.
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Construct from six octets.
    pub fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Whether this is the broadcast address.
    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }

    /// Whether the locally-administered bit is set.
    pub fn is_local(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// Whether the multicast bit is set.
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// Unicast, globally-administered check.
    pub fn is_unicast_global(&self) -> bool {
        !self.is_multicast() && !self.is_local() && !self.is_broadcast()
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = MacError;

    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, and
    /// Cisco `aabb.ccdd.eeff` notations.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || MacError::Invalid(s.to_string());
        let s = s.trim();
        if s.contains('.') {
            // Cisco: aabb.ccdd.eeff
            let parts: Vec<&str> = s.split('.').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.len() != 4) {
                return Err(bad());
            }
            let mut octets = [0u8; 6];
            for (i, p) in parts.iter().enumerate() {
                let v = u16::from_str_radix(p, 16).map_err(|_| bad())?;
                octets[i * 2] = (v >> 8) as u8;
                octets[i * 2 + 1] = v as u8;
            }
            return Ok(Self(octets));
        }
        let sep = if s.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 6 {
            return Err(bad());
        }
        let mut octets = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            if p.len() != 2 {
                return Err(bad());
            }
            octets[i] = u8::from_str_radix(p, 16).map_err(|_| bad())?;
        }
        Ok(Self(octets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_notations() {
        let a = "aa:bb:cc:dd:ee:ff".parse::<MacAddr>().unwrap();
        assert_eq!(a.to_string(), "aa:bb:cc:dd:ee:ff");
        assert_eq!("aa-bb-cc-dd-ee-ff".parse::<MacAddr>().unwrap(), a);
        assert_eq!("aabb.ccdd.eeff".parse::<MacAddr>().unwrap(), a);
        assert!("aa:bb".parse::<MacAddr>().is_err());
        assert!("aa:bb:cc:dd:ee:ff:00".parse::<MacAddr>().is_err());
        assert!("zz:bb:cc:dd:ee:ff".parse::<MacAddr>().is_err());
    }

    #[test]
    fn flags() {
        assert!(MacAddr::BROADCAST.is_broadcast());
        assert!(MacAddr::BROADCAST.is_multicast());
        assert!("02:00:00:00:00:01".parse::<MacAddr>().unwrap().is_local());
        assert!("01:00:5e:00:00:01"
            .parse::<MacAddr>()
            .unwrap()
            .is_multicast());
        assert!("08:00:27:12:34:56"
            .parse::<MacAddr>()
            .unwrap()
            .is_unicast_global());
    }
}
