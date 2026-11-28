use absd_fsd::{proto, Inbox, Taken};
mod common;

fn sim_enter() {}
fn sim_exit() {}

#[test]
fn maximum_frame_uses_ring_capacity_without_changing_bytes() {
    let payload: std::vec::Vec<u8> = (0..proto::MAX_IO)
        .map(|index| ((index * 37 + index / 251) % 256) as u8)
        .collect();
    let frame = proto::Frame::request(proto::op::WRITE_AT)
        .u64(7)
        .u64(4096)
        .bytes(&payload)
        .finish_seq(0x1_0000_0009);
    let chunks: std::vec::Vec<_> = frame.chunks(common::MAX_TRANSFER).collect();
    assert_eq!(chunks.len(), 65);
    assert!(chunks.iter().all(|chunk| chunk.len() <= 1_024));
    let mut inbox = Inbox::new();
    for chunk in chunks {
        inbox.push(chunk);
    }
    assert_eq!(
        inbox.take(),
        Taken::Frame {
            seq: 0x1_0000_0009,
            body: frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec(),
        }
    );
}

#[test]
fn old_256_byte_fragmentation_still_reconstructs_the_same_frame() {
    let payload: std::vec::Vec<u8> = (0..proto::MAX_IO)
        .map(|index| ((index * 37 + index / 251) % 256) as u8)
        .collect();
    let frame = proto::Frame::request(proto::op::WRITE_AT)
        .u64(7)
        .u64(4096)
        .bytes(&payload)
        .finish_seq(0x1_0000_000a);
    let chunks: std::vec::Vec<_> = frame.chunks(256).collect();
    assert_eq!(chunks.len(), 257);
    let mut inbox = Inbox::new();
    for chunk in chunks {
        inbox.push(chunk);
    }
    assert_eq!(
        inbox.take(),
        Taken::Frame {
            seq: 0x1_0000_000a,
            body: frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec(),
        }
    );
}

#[test]
fn mixed_old_and_new_fragment_sizes_reconstruct_the_same_frame() {
    let payload: std::vec::Vec<u8> = (0..4_096)
        .map(|index| ((index * 37 + index / 251) % 256) as u8)
        .collect();
    let frame = proto::Frame::request(proto::op::WRITE_AT)
        .u64(7)
        .u64(4096)
        .bytes(&payload)
        .finish_seq(0x1_0000_000b);
    let mut inbox = Inbox::new();
    inbox.push(&frame[..256]);
    for chunk in frame[256..].chunks(1_024) {
        inbox.push(chunk);
    }
    assert_eq!(
        inbox.take(),
        Taken::Frame {
            seq: 0x1_0000_000b,
            body: frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec(),
        }
    );
}
