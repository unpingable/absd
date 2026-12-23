//! Build peer frames with native emitters for ordinary offline tests.
//! The differential suite substitutes independent emitters in support.rs.
pub use super::common::*;
use crate::wire::*;
use std::vec::Vec;

pub fn udp_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source: [u8; 4],
    destination: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = std::vec![0; 42 + payload.len()];
    write_ethernet(&mut frame, destination_mac, source_mac, ETHERTYPE_IPV4);
    write_ipv4(
        &mut frame[14..],
        8 + payload.len(),
        1,
        PROTOCOL_UDP,
        source,
        destination,
    );
    write_udp(&mut frame[34..], source, destination, sport, dport, payload);
    frame
}

pub fn from_peer(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_frame(OUR_MAC, PEER_MAC, PEER_IP, OUR_IP, sport, dport, payload)
}

pub fn arp_request(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    arp_frame(
        BROADCAST_MAC,
        &Arp {
            operation: ARP_REQUEST,
            sender_mac,
            sender_ip,
            target_mac: [0; 6],
            target_ip,
        },
    )
    .to_vec()
}

pub fn arp_reply(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Vec<u8> {
    arp_frame(
        OUR_MAC,
        &Arp {
            operation: ARP_REPLY,
            sender_mac,
            sender_ip,
            target_mac: OUR_MAC,
            target_ip: OUR_IP,
        },
    )
    .to_vec()
}

pub const S: u8 = TCP_SYN;
pub const A: u8 = TCP_ACK;

#[allow(clippy::too_many_arguments)]
pub fn tcp_frame_to(
    destination: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload: &[u8],
) -> Vec<u8> {
    let len = TCP_HEADER + mss.map_or(0, |_| TCP_MSS_OPTION) + payload.len();
    let mut frame = std::vec![0; 34 + len];
    write_ethernet(&mut frame, OUR_MAC, PEER_MAC, ETHERTYPE_IPV4);
    write_ipv4(&mut frame[14..], len, 1, PROTOCOL_TCP, PEER_IP, destination);
    write_tcp(
        &mut frame[34..],
        PEER_IP,
        destination,
        sport,
        dport,
        seq,
        ack,
        flags,
        window,
        mss,
        payload,
    );
    frame
}

pub struct Reply {
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub dport: u16,
    pub seq: u32,
    pub syn: bool,
}

pub fn read_tcp(frame: &[u8]) -> Option<Reply> {
    let ethernet = parse_ethernet(frame).ok()?;
    if ethernet.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = parse_ipv4(ethernet.payload).ok()?;
    if ip.protocol != PROTOCOL_TCP {
        return None;
    }
    let tcp = parse_tcp(&ip).ok()?;
    Some(Reply {
        source: ip.source,
        destination: ip.destination,
        dport: tcp.destination_port,
        seq: tcp.seq,
        syn: tcp.flags & TCP_SYN != 0,
    })
}
