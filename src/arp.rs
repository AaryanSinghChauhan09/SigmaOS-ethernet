//! ARP (RFC 826) packet codec for Ethernet/IPv4.

use crate::mac::MacAddr;
use std::net::Ipv4Addr;

/// ARP hardware types.
pub mod htype {
    /// Ethernet.
    pub const ETHERNET: u16 = 1;
}

/// ARP protocol types (ethertypes).
pub mod ptype {
    /// IPv4.
    pub const IPV4: u16 = 0x0800;
}

/// ARP operation codes.
pub mod oper {
    /// Who-has request.
    pub const REQUEST: u16 = 1;
    /// Is-at reply.
    pub const REPLY: u16 = 2;
    /// Reverse request (RARP).
    pub const RREQUEST: u16 = 3;
    /// Reverse reply (RARP).
    pub const RREPLY: u16 = 4;
}

/// Address sizes for Ethernet/IPv4 ARP.
pub const HLEN_ETH: u8 = 6;
/// Protocol address length for IPv4 (4).
pub const PLEN_IPV4: u8 = 4;
/// Wire size of an Ethernet/IPv4 ARP packet (28 bytes).
pub const PACKET_LEN: usize = 28;

/// Decode/encode errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArpError {
    /// Input shorter than 28 bytes.
    #[error("ARP packet too short: {0} bytes")]
    TooShort(usize),
    /// Unexpected hardware/protocol address lengths.
    #[error("unsupported ARP format: htype={htype} hlen={hlen} ptype=0x{ptype:04x} plen={plen}")]
    UnsupportedFormat {
        /// Hardware type.
        htype: u16,
        /// Hardware address length.
        hlen: u8,
        /// Protocol type.
        ptype: u16,
        /// Protocol address length.
        plen: u8,
    },
    /// Trailing bytes beyond the declared address sizes.
    #[error("trailing bytes after ARP addresses")]
    Trailing,
}

/// An ARP packet (Ethernet/IPv4 form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    /// Hardware type (1 = Ethernet).
    pub htype: u16,
    /// Protocol type (0x0800 = IPv4).
    pub ptype: u16,
    /// Hardware address length (6).
    pub hlen: u8,
    /// Protocol address length (4).
    pub plen: u8,
    /// Operation (1 = request, 2 = reply).
    pub oper: u16,
    /// Sender hardware address.
    pub sha: MacAddr,
    /// Sender protocol address.
    pub spa: Ipv4Addr,
    /// Target hardware address (zero in requests).
    pub tha: MacAddr,
    /// Target protocol address.
    pub tpa: Ipv4Addr,
}

impl ArpPacket {
    /// Create an ARP request: "who has `tpa`? tell `spa`/`sha`."
    pub fn request(sha: MacAddr, spa: Ipv4Addr, tpa: Ipv4Addr) -> Self {
        Self {
            htype: htype::ETHERNET,
            ptype: ptype::IPV4,
            hlen: HLEN_ETH,
            plen: PLEN_IPV4,
            oper: oper::REQUEST,
            sha,
            spa,
            tha: MacAddr([0; 6]),
            tpa,
        }
    }

    /// Create an ARP reply: "`spa`/`sha` is at `tpa`→`tha`."
    /// (`tpa` here is the requester's protocol address, `tha` theirs.)
    pub fn reply(sha: MacAddr, spa: Ipv4Addr, tha: MacAddr, tpa: Ipv4Addr) -> Self {
        Self {
            htype: htype::ETHERNET,
            ptype: ptype::IPV4,
            hlen: HLEN_ETH,
            plen: PLEN_IPV4,
            oper: oper::REPLY,
            sha,
            spa,
            tha,
            tpa,
        }
    }

    /// Whether this is a request.
    pub fn is_request(&self) -> bool {
        self.oper == oper::REQUEST
    }

    /// Whether this is a reply.
    pub fn is_reply(&self) -> bool {
        self.oper == oper::REPLY
    }

    /// Decode an ARP packet (Ethernet/IPv4 form only — other
    /// htype/ptype combinations are rejected honestly).
    pub fn decode(buf: &[u8]) -> Result<Self, ArpError> {
        if buf.len() < PACKET_LEN {
            return Err(ArpError::TooShort(buf.len()));
        }
        let htype = u16::from_be_bytes([buf[0], buf[1]]);
        let ptype = u16::from_be_bytes([buf[2], buf[3]]);
        let hlen = buf[4];
        let plen = buf[5];
        let oper = u16::from_be_bytes([buf[6], buf[7]]);
        if htype != htype::ETHERNET || ptype != ptype::IPV4 || hlen != HLEN_ETH || plen != PLEN_IPV4
        {
            return Err(ArpError::UnsupportedFormat {
                htype,
                hlen,
                ptype,
                plen,
            });
        }
        let mut sha = [0u8; 6];
        let mut tha = [0u8; 6];
        sha.copy_from_slice(&buf[8..14]);
        let spa = Ipv4Addr::new(buf[14], buf[15], buf[16], buf[17]);
        tha.copy_from_slice(&buf[18..24]);
        let tpa = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
        // Ethernet pads short payloads to the 60-byte minimum frame;
        // trailing zero bytes inside an ARP payload are padding and are
        // tolerated. Non-zero trailing bytes indicate a malformed packet.
        if buf[PACKET_LEN..].iter().any(|b| *b != 0) {
            return Err(ArpError::Trailing);
        }
        Ok(Self {
            htype,
            ptype,
            hlen,
            plen,
            oper,
            sha: MacAddr::new(sha),
            spa,
            tha: MacAddr::new(tha),
            tpa,
        })
    }

    /// Encode to the canonical 28-byte wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PACKET_LEN);
        out.extend_from_slice(&self.htype.to_be_bytes());
        out.extend_from_slice(&self.ptype.to_be_bytes());
        out.push(self.hlen);
        out.push(self.plen);
        out.extend_from_slice(&self.oper.to_be_bytes());
        out.extend_from_slice(&self.sha.0);
        out.extend_from_slice(&self.spa.octets());
        out.extend_from_slice(&self.tha.0);
        out.extend_from_slice(&self.tpa.octets());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn request_reply_roundtrip() {
        let req = ArpPacket::request(
            MacAddr::from_str("52:54:00:12:34:56").unwrap(),
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 1),
        );
        assert!(req.is_request());
        assert_eq!(req.encode().len(), 28);
        let d = ArpPacket::decode(&req.encode()).unwrap();
        assert_eq!(d, req);

        let rep = ArpPacket::reply(
            MacAddr::from_str("52:54:00:aa:bb:cc").unwrap(),
            Ipv4Addr::new(192, 168, 1, 1),
            MacAddr::from_str("52:54:00:12:34:56").unwrap(),
            Ipv4Addr::new(192, 168, 1, 10),
        );
        assert!(rep.is_reply());
        let d2 = ArpPacket::decode(&rep.encode()).unwrap();
        assert_eq!(d2, rep);
    }

    #[test]
    fn decode_rejects_bad_format() {
        let mut b = vec![0u8; 28];
        b[0] = 0;
        b[1] = 2; // htype=2 (not ethernet)
        assert!(matches!(
            ArpPacket::decode(&b),
            Err(ArpError::UnsupportedFormat { .. })
        ));
        assert!(matches!(
            ArpPacket::decode(&[0u8; 10]),
            Err(ArpError::TooShort(10))
        ));
        // trailing zero padding tolerated, non-zero rejected
        let mut ok =
            ArpPacket::request(MacAddr::BROADCAST, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
                .encode();
        ok.extend_from_slice(&[0, 0, 0]);
        assert!(ArpPacket::decode(&ok).is_ok());
        ok[28] = 1;
        assert!(matches!(ArpPacket::decode(&ok), Err(ArpError::Trailing)));
    }

    #[test]
    fn known_wire_bytes() {
        // RFC 826-style request: htype=1 ptype=0800 hlen=6 plen=4 op=1
        let req = ArpPacket::request(
            MacAddr::from_str("08:00:2b:01:02:03").unwrap(),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let b = req.encode();
        assert_eq!(&b[0..8], &[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        assert_eq!(&b[14..18], &[10, 0, 0, 1]);
        assert_eq!(&b[24..28], &[10, 0, 0, 2]);
    }
}
