//! Ethernet II frame codec (incl. single 802.1Q VLAN tag).

use crate::mac::MacAddr;

/// Well-known ethertypes.
pub mod etype {
    /// IPv4.
    pub const IPV4: u16 = 0x0800;
    /// ARP.
    pub const ARP: u16 = 0x0806;
    /// Reverse ARP.
    pub const RARP: u16 = 0x8035;
    /// 802.1Q VLAN-tagged frame.
    pub const VLAN: u16 = 0x8100;
    /// IPv6.
    pub const IPV6: u16 = 0x86DD;
    /// LLDP.
    pub const LLDP: u16 = 0x88CC;
}

/// Decode/encode errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Input shorter than the 14-byte header.
    #[error("frame too short: {0} bytes")]
    TooShort(usize),
    /// Trailing bytes inconsistent with declared length.
    #[error("payload length mismatch")]
    Length,
}

/// An Ethernet II frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    /// Destination MAC.
    pub dst: MacAddr,
    /// Source MAC.
    pub src: MacAddr,
    /// Optional 802.1Q VLAN tag (TPID 0x8100).
    pub vlan: Option<VlanTag>,
    /// Ethertype of the payload.
    pub ethertype: u16,
    /// Payload bytes (opaque — IPv4/ARP/IPv6/...).
    pub payload: Vec<u8>,
}

/// 802.1Q VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    /// Priority code point (0–7).
    pub pcp: u8,
    /// Drop-eligible indicator.
    pub dei: bool,
    /// VLAN identifier (0–4094).
    pub vid: u16,
}

impl VlanTag {
    /// Encode the 4-byte tag body (TCI + inner ethertype handled by frame).
    pub fn tci(&self) -> u16 {
        ((self.pcp as u16) << 13) | ((self.dei as u16) << 12) | (self.vid & 0x0fff)
    }

    /// Decode a TCI value.
    pub fn from_tci(tci: u16) -> Self {
        Self {
            pcp: ((tci >> 13) & 0x7) as u8,
            dei: tci & 0x1000 != 0,
            vid: tci & 0x0fff,
        }
    }
}

impl EthernetFrame {
    /// Minimum frame size on wire **excluding** the 4-byte FCS
    /// (IEEE 802.3 minimum is 64 octets including FCS → 60 without).
    pub const MIN_FRAME_NO_FCS: usize = 60;
    /// Header size without VLAN.
    pub const HEADER_LEN: usize = 14;
    /// Extra bytes a VLAN tag adds.
    pub const VLAN_LEN: usize = 4;

    /// Decode a frame from bytes (FCS, if present, must already be
    /// stripped by the caller).
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < Self::HEADER_LEN {
            return Err(FrameError::TooShort(buf.len()));
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&buf[0..6]);
        src.copy_from_slice(&buf[6..12]);
        let mut et = u16::from_be_bytes([buf[12], buf[13]]);
        let mut off = 14;
        let mut vlan = None;
        if et == etype::VLAN {
            if buf.len() < off + 4 {
                return Err(FrameError::TooShort(buf.len()));
            }
            let tci = u16::from_be_bytes([buf[off], buf[off + 1]]);
            et = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
            vlan = Some(VlanTag::from_tci(tci));
            off += 4;
        }
        Ok(Self {
            dst: MacAddr::new(dst),
            src: MacAddr::new(src),
            vlan,
            ethertype: et,
            payload: buf[off..].to_vec(),
        })
    }

    /// Encode the frame (unpadded).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len() + 4);
        out.extend_from_slice(&self.dst.0);
        out.extend_from_slice(&self.src.0);
        if let Some(v) = self.vlan {
            out.extend_from_slice(&etype::VLAN.to_be_bytes());
            out.extend_from_slice(&v.tci().to_be_bytes());
        }
        out.extend_from_slice(&self.ethertype.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Encode padded to the 60-byte minimum frame size excluding FCS
    /// (Ethernet requires padding short payloads; receivers strip it
    /// via the ethertype/length field semantics).
    pub fn encode_padded(&self) -> Vec<u8> {
        let mut out = self.encode();
        if out.len() < Self::MIN_FRAME_NO_FCS {
            out.resize(Self::MIN_FRAME_NO_FCS, 0);
        }
        out
    }

    /// Whether the payload is an ARP packet.
    pub fn is_arp(&self) -> bool {
        self.ethertype == etype::ARP
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddr {
        s.parse().unwrap()
    }

    #[test]
    fn roundtrip_plain() {
        let f = EthernetFrame {
            dst: mac("ff:ff:ff:ff:ff:ff"),
            src: mac("52:54:00:12:34:56"),
            vlan: None,
            ethertype: etype::ARP,
            payload: vec![0, 1, 2, 3],
        };
        let d = EthernetFrame::decode(&f.encode()).unwrap();
        assert_eq!(d, f);
    }

    #[test]
    fn roundtrip_vlan() {
        let f = EthernetFrame {
            dst: mac("01:00:5e:00:00:fb"),
            src: mac("52:54:00:aa:bb:cc"),
            vlan: Some(VlanTag {
                pcp: 5,
                dei: true,
                vid: 100,
            }),
            ethertype: etype::IPV4,
            payload: vec![0xde, 0xad],
        };
        let bytes = f.encode();
        // TPID 8100 at offset 12, TCI next, then real ethertype.
        assert_eq!(&bytes[12..14], &[0x81, 0x00]);
        let tci = u16::from_be_bytes([bytes[14], bytes[15]]);
        assert_eq!(VlanTag::from_tci(tci), f.vlan.unwrap());
        let d = EthernetFrame::decode(&bytes).unwrap();
        assert_eq!(d, f);
    }

    #[test]
    fn decode_too_short() {
        assert!(matches!(
            EthernetFrame::decode(&[0u8; 10]),
            Err(FrameError::TooShort(10))
        ));
        // VLAN TPID but truncated tag.
        let mut b = vec![0u8; 14];
        b[12] = 0x81;
        b[13] = 0x00;
        assert!(matches!(
            EthernetFrame::decode(&b),
            Err(FrameError::TooShort(_))
        ));
    }

    #[test]
    fn padded_to_64() {
        let f = EthernetFrame {
            dst: MacAddr::BROADCAST,
            src: mac("52:54:00:12:34:56"),
            vlan: None,
            ethertype: etype::ARP,
            payload: vec![1, 2, 3],
        };
        let p = f.encode_padded();
        assert_eq!(p.len(), 60);
        // VLAN adds 4 header bytes but padding target is unchanged.
        let mut f2 = f.clone();
        f2.vlan = Some(VlanTag {
            pcp: 0,
            dei: false,
            vid: 1,
        });
        assert_eq!(f2.encode_padded().len(), 60);
    }
}
