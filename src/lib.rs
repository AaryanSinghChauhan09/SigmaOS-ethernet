//! SigmaOS-ethernet — Ethernet II frame and ARP packet codecs.
//!
//! - [`mac`]: EUI-48 MAC addresses (`:`/`-`/Cisco `.` notations).
//! - [`eth`]: Ethernet II frames — dst/src MAC, optional 802.1Q VLAN
//!   tag, ethertype, opaque payload; padded encode to the 60-byte
//!   minimum (excluding FCS).
//! - [`arp`]: RFC 826 ARP packets (Ethernet/IPv4 form) — request/reply
//!   builders, wire encode/decode, zero-padding tolerance.
//!
//! Mechanism only: no sockets, no packet capture, no driver hooks.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arp;
pub mod eth;
pub mod mac;

pub use arp::{ArpError, ArpPacket};
pub use eth::{etype, EthernetFrame, FrameError, VlanTag};
pub use mac::{MacAddr, MacError};
