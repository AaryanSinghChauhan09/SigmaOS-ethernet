#![forbid(unsafe_code)]

//! sigmaos-ethernet — Ethernet II / ARP codec CLI.
//!
//!   decode HEX            decode an Ethernet frame (auto-detects ARP)
//!   encode-eth ARGS...    build an Ethernet frame, print hex
//!   arp-request ARGS...   build an ARP request
//!   arp-reply ARGS...     build an ARP reply
//!
//! HEX input/output is continuous hex (whitespace tolerated).
//! All subcommands accept --json.

use sigmaos_ethernet_lib::arp::ArpPacket;
use sigmaos_ethernet_lib::eth::{etype, EthernetFrame, VlanTag};
use sigmaos_ethernet_lib::mac::MacAddr;
use std::env;
use std::net::Ipv4Addr;
use std::process::ExitCode;

const USAGE: &str = "\
sigmaos-ethernet — Ethernet II / ARP codec

USAGE:
    sigmaos-ethernet decode HEX [--json]
    sigmaos-ethernet encode-eth --dst MAC --src MAC --type ETHERTYPE
        [--vlan-pcp N --vlan-dei 0|1 --vlan-vid N] [--payload HEX] [--pad] [--json]
    sigmaos-ethernet arp-request --sha MAC --spa IP --tpa IP [--json]
    sigmaos-ethernet arp-reply --sha MAC --spa IP --tha MAC --tpa IP [--json]

ETHERTYPE: ipv4|arp|ipv6|rarp|lldp|0xXXXX
Examples:
    sigmaos-ethernet decode 525400123456aabbccddeeff0806...
    sigmaos-ethernet arp-request --sha 52:54:00:12:34:56 \\
        --spa 192.168.1.10 --tpa 192.168.1.1";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("decode") => run_decode(&args[1..]),
        Some("encode-eth") => run_encode_eth(&args[1..]),
        Some("arp-request") => run_arp(&args[1..], true),
        Some("arp-reply") => run_arp(&args[1..], false),
        Some("-h") | Some("--help") | Some("help") | None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown subcommand: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn opt(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}
fn has(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}
fn json(args: &[String]) -> bool {
    has(args, "--json")
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("hex string has odd length".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn etype_of(s: &str) -> Result<u16, String> {
    match s.to_lowercase().as_str() {
        "ipv4" => Ok(etype::IPV4),
        "arp" => Ok(etype::ARP),
        "ipv6" => Ok(etype::IPV6),
        "rarp" => Ok(etype::RARP),
        "lldp" => Ok(etype::LLDP),
        other => u16::from_str_radix(other.trim_start_matches("0x"), 16)
            .map_err(|_| format!("unknown ethertype: {s}")),
    }
}

fn mac_of(args: &[String], key: &str) -> Result<MacAddr, String> {
    let v = opt(args, key).ok_or_else(|| format!("missing {key}"))?;
    v.parse().map_err(|e| format!("bad {key}: {e}"))
}

fn ip_of(args: &[String], key: &str) -> Result<Ipv4Addr, String> {
    let v = opt(args, key).ok_or_else(|| format!("missing {key}"))?;
    v.parse().map_err(|_| format!("bad {key}: {v}"))
}

fn run_decode(args: &[String]) -> ExitCode {
    let hex = match args.iter().find(|a| !a.starts_with("--")) {
        Some(h) => h.clone(),
        None => {
            eprintln!("error: missing HEX argument\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let bytes = match parse_hex(&hex) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let frame = match EthernetFrame::decode(&bytes) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let j = json(args);
    if frame.is_arp() {
        match ArpPacket::decode(&frame.payload) {
            Ok(a) => {
                if j {
                    println!(
                        "{{\"kind\":\"arp\",\"ethertype\":\"0x{:04x}\",\"dst\":\"{}\",\"src\":\"{}\",\"vlan\":{},\"oper\":\"{}\",\"sha\":\"{}\",\"spa\":\"{}\",\"tha\":\"{}\",\"tpa\":\"{}\"}}",
                        frame.ethertype, frame.dst, frame.src,
                        frame.vlan.map(|v| format!("{}", v.vid)).unwrap_or_else(|| "null".into()),
                        if a.is_request() { "request" } else if a.is_reply() { "reply" } else { "other" },
                        a.sha, a.spa, a.tha, a.tpa
                    );
                } else {
                    println!(
                        "Ethernet II frame → ARP {}",
                        if a.is_request() {
                            "request"
                        } else {
                            "reply/other"
                        }
                    );
                    println!(
                        "  dst={} src={} ethertype=0x{:04x}{}",
                        frame.dst,
                        frame.src,
                        frame.ethertype,
                        frame
                            .vlan
                            .map(|v| format!(" vlan={}", v.vid))
                            .unwrap_or_default()
                    );
                    println!(
                        "  oper={} sha={} spa={} tha={} tpa={}",
                        a.oper, a.sha, a.spa, a.tha, a.tpa
                    );
                }
            }
            Err(e) => {
                eprintln!("error: bad ARP payload: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        let name = match frame.ethertype {
            etype::IPV4 => "IPv4",
            etype::IPV6 => "IPv6",
            etype::RARP => "RARP",
            etype::LLDP => "LLDP",
            _ => "unknown",
        };
        if j {
            println!(
                "{{\"kind\":\"ethernet\",\"ethertype\":\"0x{:04x}\",\"name\":\"{}\",\"dst\":\"{}\",\"src\":\"{}\",\"vlan\":{},\"payload_len\":{}}}",
                frame.ethertype, name, frame.dst, frame.src,
                frame.vlan.map(|v| format!("{}", v.vid)).unwrap_or_else(|| "null".into()),
                frame.payload.len()
            );
        } else {
            println!("Ethernet II frame → {name} (0x{:04x})", frame.ethertype);
            println!(
                "  dst={} src={}{} payload={} bytes",
                frame.dst,
                frame.src,
                frame
                    .vlan
                    .map(|v| format!(" vlan={} pcp={} dei={}", v.vid, v.pcp, v.dei))
                    .unwrap_or_default(),
                frame.payload.len()
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_encode_eth(args: &[String]) -> ExitCode {
    let dst = match mac_of(args, "--dst") {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let src = match mac_of(args, "--src") {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let ty = match opt(args, "--type").ok_or_else(|| "missing --type".to_string()) {
        Ok(t) => match etype_of(&t) {
            Ok(v) => v,
            Err(e) => return fail(&e),
        },
        Err(e) => return fail(&e),
    };
    let payload = match opt(args, "--payload") {
        Some(h) => match parse_hex(&h) {
            Ok(b) => b,
            Err(e) => return fail(&e),
        },
        None => Vec::new(),
    };
    let vlan = if let (Some(pcp), Some(dei), Some(vid)) = (
        opt(args, "--vlan-pcp").and_then(|v| v.parse::<u8>().ok()),
        opt(args, "--vlan-dei").map(|v| v == "1" || v == "true"),
        opt(args, "--vlan-vid").and_then(|v| v.parse::<u16>().ok()),
    ) {
        Some(VlanTag { pcp, dei, vid })
    } else {
        None
    };
    let frame = EthernetFrame {
        dst,
        src,
        vlan,
        ethertype: ty,
        payload,
    };
    let bytes = if has(args, "--pad") {
        frame.encode_padded()
    } else {
        frame.encode()
    };
    if json(args) {
        println!("{{\"hex\":\"{}\",\"len\":{}}}", to_hex(&bytes), bytes.len());
    } else {
        println!("{}", to_hex(&bytes));
    }
    ExitCode::SUCCESS
}

fn run_arp(args: &[String], request: bool) -> ExitCode {
    let sha = match mac_of(args, "--sha") {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let spa = match ip_of(args, "--spa") {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let tpa = match ip_of(args, "--tpa") {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let pkt = if request {
        ArpPacket::request(sha, spa, tpa)
    } else {
        let tha = match mac_of(args, "--tha") {
            Ok(m) => m,
            Err(e) => return fail(&e),
        };
        ArpPacket::reply(sha, spa, tha, tpa)
    };
    let bytes = pkt.encode();
    if json(args) {
        println!(
            "{{\"hex\":\"{}\",\"oper\":\"{}\",\"sha\":\"{}\",\"spa\":\"{}\",\"tha\":\"{}\",\"tpa\":\"{}\"}}",
            to_hex(&bytes),
            if pkt.is_request() { "request" } else { "reply" },
            pkt.sha, pkt.spa, pkt.tha, pkt.tpa
        );
    } else {
        println!("{}", to_hex(&bytes));
    }
    ExitCode::SUCCESS
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(2)
}
