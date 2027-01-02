# SigmaOS-ethernet

Ethernet II frame codec and ARP packet encode/decode for SigmaOS

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sigmaos-ethernet`
- **Depends on:** none declared
- **Test evidence:** `9 tests green; CLI e2e verified (arp-request→encode-eth→decode round-trip)`
- **Next milestone:** IPv4/IPv6 header codecs, LLC/SNAP, pcap ingest backend

## Modules

- `arp`
- `eth`
- `mac`

## Overview

Ethernet II frame and ARP packet codecs for SigmaOS — byte-exact
encode/decode of the two most common L2 wire formats.

- **Category:** Network
- **Engine:** ethernet
- **Language:** Rust
- **License:** GPL-3.0-or-later
- **Provides:** `sigmaos-ethernet`

## Features

- `MacAddr` — EUI-48 parse/format (`aa:bb:…`, `aa-bb-…`, Cisco
  `aabb.ccdd.eeff`), broadcast/multicast/local flags
- `EthernetFrame` — dst/src MAC, ethertype, opaque payload, optional
  single 802.1Q VLAN tag (PCP/DEI/VID), `encode_padded()` to the
  60-byte minimum excluding FCS
- `ArpPacket` — RFC 826 Ethernet/IPv4 ARP: request/reply builders,
  28-byte canonical encode, decode with zero-padding tolerance
  (Ethernet min-frame padding) and strict format rejection
- CLI: `decode` (auto-detects ARP vs other ethertypes),
  `encode-eth`, `arp-request`, `arp-reply`, `--json` throughout

## Scope note

Mechanism only — no sockets, pcap, or driver hooks. Neighbor-table
inspection (`ip neigh`) lives in published `SigmaOS-arp`; this repo
owns the wire codecs.

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Usage

```sh
# Decode a captured frame (hex, whitespace ok)
sigmaos_ethernet decode ffffffffffff5254001234560806...

# Build an ARP request and wrap it in an Ethernet frame
ARP=$(sigmaos_ethernet arp-request --sha 52:54:00:12:34:56 \
    --spa 192.168.1.10 --tpa 192.168.1.1)
sigmaos_ethernet encode-eth --dst ff:ff:ff:ff:ff:ff \
    --src 52:54:00:12:34:56 --type arp --payload $ARP --pad
```

## License

GPL-3.0-or-later — see [LICENSE](../LICENSE).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-ethernet)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
