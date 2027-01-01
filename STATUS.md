# SigmaOS-ethernet — Status

> **Last Inspected:** 2026-12-25 | **Component ID:** `sigmaos-ethernet` | **License:** `GPL-3.0-or-later`

## 1. Current Working Status

- **Description:** Ethernet II frame codec and ARP packet encode/decode for SigmaOS
- **Working State**: Working — CLI verified end-to-end
- **Declared Maturity**: Beta
- **Test Evidence**: 9 tests green (MAC notations/flags, frame roundtrip plain+VLAN, truncation, 60-byte padding, ARP request/reply roundtrip, format rejection, RFC 826 wire-byte check, padding tolerance); e2e: `arp-request` → `encode-eth --pad` → `decode` round-trip produces textbook-correct wire bytes (`0800 0604 0001 …`)
- **Next Milestone**: IPv4/IPv6 header codecs, LLC/SNAP, jumbo-frame/GSO handling, pcap ingest backend
- **CI Workflows**: scaffold workflows present; candidate for `cargo test` matrix
- **Git State**: Local commit; GitHub repo creation pending (rate limit)

## 2. What's implemented

`mac` (EUI-48 parse `:`/`-`/Cisco `.`, flag bits) · `eth` (EthernetFrame decode/encode, 802.1Q VlanTag, ethertype constants, padded encode to 60B excl. FCS) · `arp` (RFC 826 ArpPacket, request/reply builders, canonical 28-byte encode, zero-pad-tolerant decode) · CLI `decode`/`encode-eth`/`arp-request`/`arp-reply` with `--json`.

## 3. Architecture

Three codec modules behind one lib; wire format is big-endian per spec; no unsafe, no I/O in the lib.

## 4. Honest limits & scope split

Codec only — no sockets/pcap/drivers. Single 802.1Q tag (no QinQ stack). ARP limited to Ethernet/IPv4 form; other htype/ptype combos are rejected with `UnsupportedFormat` rather than silently misdecoded. Neighbor-table inspection is `SigmaOS-arp` (published); this owns wire codecs.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** IPv4/IPv6 header codecs, LLC/SNAP, pcap ingest backend
- **Test evidence:** 9 tests green; CLI e2e verified (arp-request→encode-eth→decode round-trip)
- Declared next milestone: IPv4/IPv6 header codecs, LLC/SNAP, pcap ingest backend
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
