//! Private memory-object experiment (feature `memory-object-experiment`,
//! kernel `docs/MEMORY-OBJECTS.md`). Not a supported ABI: the numbers are
//! private, `KERNEL_ABI` does not change, and every call answers
//! `ERROR_NOT_IMPLEMENTED` on a kernel built without the feature.
//!
//! A memory object is a fixed set of zero-filled 4 KiB frames charged to one
//! custodian and reached only through handles. A process maps part of one
//! with `mem_map`, which creates a mapping record of its own. Records are
//! little-endian 64-bit words.

/// `mem_create(pages, scope, 0)`: a new object; returns a handle with every
/// memory right.
pub const SYS_MEM_CREATE: u64 = 0x7f90;
/// `mem_map(handle, request, 0)`: `request` is a [`MapRequest`]; returns the
/// base address.
pub const SYS_MEM_MAP: u64 = 0x7f91;
/// `mem_unmap(address, pages, 0)`: exactly one whole mapping record.
pub const SYS_MEM_UNMAP: u64 = 0x7f92;
/// `mem_protect(address, pages, protection)`: one whole mapped record,
/// within its fixed maximum. Changes access only, never contents.
pub const SYS_MEM_PROTECT: u64 = 0x7f93;
/// `mem_info(handle, out, 0)`: an [`ObjectInfo`]; handle 0 gives the global
/// counts form.
pub const SYS_MEM_INFO: u64 = 0x7f94;
/// `mem_mappings(handle, index, out)`: one [`MappingInfo`]; manage right.
pub const SYS_MEM_MAPPINGS: u64 = 0x7f95;
/// `mem_revoke(handle, request, 0)`: `request` is a [`RevokeRequest`];
/// manage right. Ends future access through the named holder's mappings.
pub const SYS_MEM_REVOKE: u64 = 0x7f96;
/// Reserved for a later custody call. Always `ERROR_NOT_IMPLEMENTED`.
pub const SYS_MEM_TAKE_CUSTODY: u64 = 0x7f97;

/// Largest object, in pages (16 MiB).
pub const MEM_OBJECT_MAX_PAGES: u64 = 4096;
/// Object records in the system.
pub const MEM_OBJECTS: usize = 64;
/// Mapping records in the system.
pub const MEM_MAPPINGS: usize = 256;
/// Mapping records one process may hold.
pub const MEM_MAPPINGS_PER_PROCESS: usize = 32;

/// The object ends when the process that created it ends. A declared
/// attribute of one object, not the meaning of custody: the custodian is a
/// separate field. The only scope this stage admits.
pub const MEM_SCOPE_CREATOR: u64 = 1;

pub const MEM_PROT_READ: u64 = 1;
/// Requires [`MEM_PROT_READ`] as well.
pub const MEM_PROT_WRITE: u64 = 2;
/// Requires [`MEM_PROT_READ`] and the execute-memory process grant.
#[cfg(feature = "executable-memory-experiment")]
pub const MEM_PROT_EXEC: u64 = 4;
/// `ObjectInfo::scope` low byte holds the scope; this bit reports write seal.
#[cfg(feature = "executable-memory-experiment")]
pub const MEM_INFO_SEAL_WRITE: u64 = 1 << 8;
#[cfg(feature = "executable-memory-experiment")]
pub const MEM_SCOPE_MASK: u64 = 0xff;
/// `MapRequest::address` is the wanted base; every page there must be free.
pub const MEM_MAP_FIXED: u64 = 1;

/// End the named process's mappings of this object and its handles to it.
pub const MEM_REVOKE_HOLDER: u64 = 1;
/// The same for every process except the caller.
pub const MEM_REVOKE_ALL_OTHERS: u64 = 2;

/// A page the mapping would cover is already occupied.
pub const MEM_ERROR_OCCUPIED: i64 = -17;

/// May create a readable mapping.
pub const MEM_RIGHT_MAP_READ: u64 = crate::syscall::RIGHT_READ;
/// May create a writable mapping (with [`MEM_RIGHT_MAP_READ`]).
pub const MEM_RIGHT_MAP_WRITE: u64 = crate::syscall::RIGHT_WRITE;
/// May list mapping records and revoke.
pub const MEM_RIGHT_MANAGE: u64 = crate::syscall::RIGHT_KILL;
/// May be copied to a child at spawn. Valid on memory handles only.
pub const RIGHT_GRANT: u64 = crate::syscall::RIGHT_GRANT;
pub const MEM_RIGHTS_ALL: u64 =
    MEM_RIGHT_MAP_READ | MEM_RIGHT_MAP_WRITE | MEM_RIGHT_MANAGE | RIGHT_GRANT;

pub const MEM_STATE_LIVE: u64 = 1;
/// Ended: the frames are free and every handle is stale.
pub const MEM_STATE_DEAD: u64 = 2;

pub const MEM_MAPPING_MAPPED: u64 = 1;
/// Future access through this record has ended. Nothing is claimed about
/// data its mapper already read or wrote.
pub const MEM_MAPPING_REVOKED: u64 = 2;

pub const MAP_REQUEST_BYTES: usize = 40;
pub const OBJECT_INFO_BYTES: usize = 64;
pub const MAPPING_INFO_BYTES: usize = 56;
pub const REVOKE_REQUEST_BYTES: usize = 24;

fn put<const N: usize>(words: &[u64]) -> [u8; N] {
    let mut bytes = [0; N];
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

fn word(bytes: &[u8], index: usize) -> u64 {
    let mut raw = [0; 8];
    raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
    u64::from_le_bytes(raw)
}

/// What `mem_map` reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapRequest {
    /// First object page of the mapping.
    pub first_page: u64,
    pub pages: u64,
    /// Zero unless `flags` has [`MEM_MAP_FIXED`].
    pub address: u64,
    pub protection: u64,
    pub flags: u64,
}

impl MapRequest {
    pub fn to_bytes(self) -> [u8; MAP_REQUEST_BYTES] {
        put(&[
            self.first_page,
            self.pages,
            self.address,
            self.protection,
            self.flags,
        ])
    }
    pub fn from_bytes(bytes: [u8; MAP_REQUEST_BYTES]) -> Self {
        Self {
            first_page: word(&bytes, 0),
            pages: word(&bytes, 1),
            address: word(&bytes, 2),
            protection: word(&bytes, 3),
            flags: word(&bytes, 4),
        }
    }
}

/// What `mem_info` writes for a handle. With handle 0 the first three words
/// are the global counts (objects, mapping records, shared frames) and the
/// rest are zero: see [`ObjectInfo::global`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectInfo {
    pub id: u64,
    pub generation: u64,
    pub state: u64,
    pub pages: u64,
    pub scope: u64,
    /// The account charged for the frames now. Not necessarily the creator.
    pub custodian_pid: u64,
    pub custodian_incarnation: u64,
    pub handles: u32,
    pub mappings: u32,
}

impl ObjectInfo {
    pub fn to_bytes(self) -> [u8; OBJECT_INFO_BYTES] {
        put(&[
            self.id,
            self.generation,
            self.state,
            self.pages,
            self.scope,
            self.custodian_pid,
            self.custodian_incarnation,
            u64::from(self.handles) | u64::from(self.mappings) << 32,
        ])
    }
    pub fn from_bytes(bytes: [u8; OBJECT_INFO_BYTES]) -> Self {
        let counts = word(&bytes, 7);
        Self {
            id: word(&bytes, 0),
            generation: word(&bytes, 1),
            state: word(&bytes, 2),
            pages: word(&bytes, 3),
            scope: word(&bytes, 4),
            custodian_pid: word(&bytes, 5),
            custodian_incarnation: word(&bytes, 6),
            handles: counts as u32,
            mappings: (counts >> 32) as u32,
        }
    }
    /// The handle-0 form: live or dead object records, mapping records, and
    /// frames tagged as shared, in that order.
    pub fn global(objects: u64, mappings: u64, frames: u64) -> [u8; OBJECT_INFO_BYTES] {
        put(&[objects, mappings, frames])
    }
    /// Reads the handle-0 form back.
    pub fn global_counts(bytes: [u8; OBJECT_INFO_BYTES]) -> [u64; 3] {
        [word(&bytes, 0), word(&bytes, 1), word(&bytes, 2)]
    }
    #[cfg(feature = "executable-memory-experiment")]
    pub const fn write_sealed(self) -> bool {
        self.scope & MEM_INFO_SEAL_WRITE != 0
    }
    #[cfg(feature = "executable-memory-experiment")]
    pub const fn declared_scope(self) -> u64 {
        self.scope & MEM_SCOPE_MASK
    }
}

/// What `mem_mappings` writes: one mapping record of the object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingInfo {
    pub mapper_pid: u64,
    pub mapper_incarnation: u64,
    pub base: u64,
    pub first_page: u64,
    pub pages: u64,
    pub protection: u8,
    /// Fixed from the handle's rights when the mapping was made.
    pub max_protection: u8,
    pub state: u64,
}

impl MappingInfo {
    pub fn to_bytes(self) -> [u8; MAPPING_INFO_BYTES] {
        put(&[
            self.mapper_pid,
            self.mapper_incarnation,
            self.base,
            self.first_page,
            self.pages,
            u64::from(self.protection) | u64::from(self.max_protection) << 8,
            self.state,
        ])
    }
    pub fn from_bytes(bytes: [u8; MAPPING_INFO_BYTES]) -> Self {
        let protection = word(&bytes, 5);
        Self {
            mapper_pid: word(&bytes, 0),
            mapper_incarnation: word(&bytes, 1),
            base: word(&bytes, 2),
            first_page: word(&bytes, 3),
            pages: word(&bytes, 4),
            protection: protection as u8,
            max_protection: (protection >> 8) as u8,
            state: word(&bytes, 6),
        }
    }
}

/// What `mem_revoke` reads. `pid` and `incarnation` are zero for
/// [`MEM_REVOKE_ALL_OTHERS`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevokeRequest {
    pub scope: u64,
    pub pid: u64,
    pub incarnation: u64,
}

impl RevokeRequest {
    pub fn to_bytes(self) -> [u8; REVOKE_REQUEST_BYTES] {
        put(&[self.scope, self.pid, self.incarnation])
    }
    pub fn from_bytes(bytes: [u8; REVOKE_REQUEST_BYTES]) -> Self {
        Self {
            scope: word(&bytes, 0),
            pid: word(&bytes, 1),
            incarnation: word(&bytes, 2),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn constants_are_pinned() {
        assert_eq!(
            [
                SYS_MEM_CREATE,
                SYS_MEM_MAP,
                SYS_MEM_UNMAP,
                SYS_MEM_PROTECT,
                SYS_MEM_INFO,
                SYS_MEM_MAPPINGS,
                SYS_MEM_REVOKE,
                SYS_MEM_TAKE_CUSTODY,
            ],
            [
                0x7f90, 0x7f91, 0x7f92, 0x7f93, 0x7f94, 0x7f95, 0x7f96, 0x7f97
            ]
        );
        assert_eq!(MEM_OBJECT_MAX_PAGES, 4096);
        assert_eq!((MEM_OBJECTS, MEM_MAPPINGS), (64, 256));
        assert_eq!(MEM_MAPPINGS_PER_PROCESS, 32);
        assert_eq!(MEM_SCOPE_CREATOR, 1);
        assert_eq!((MEM_PROT_READ, MEM_PROT_WRITE, MEM_MAP_FIXED), (1, 2, 1));
        assert_eq!((MEM_REVOKE_HOLDER, MEM_REVOKE_ALL_OTHERS), (1, 2));
        assert_eq!(MEM_ERROR_OCCUPIED, -17);
        // Grant is a distinct right, never an alias for another kind's WAIT.
        assert_eq!(RIGHT_GRANT, 0x100);
        assert_eq!(
            RIGHT_GRANT & (MEM_RIGHT_MAP_READ | MEM_RIGHT_MAP_WRITE | MEM_RIGHT_MANAGE),
            0
        );
        assert_eq!(MEM_RIGHTS_ALL, 0x10d);
        assert_eq!((MEM_STATE_LIVE, MEM_STATE_DEAD), (1, 2));
        assert_eq!((MEM_MAPPING_MAPPED, MEM_MAPPING_REVOKED), (1, 2));
    }

    fn samples() -> (MapRequest, ObjectInfo, MappingInfo, RevokeRequest) {
        (
            MapRequest {
                first_page: 0x0102_0304_0506_0708,
                pages: 0x1112_1314_1516_1718,
                address: 0x2122_2324_2526_2728,
                protection: 0x3132_3334_3536_3738,
                flags: 0x4142_4344_4546_4748,
            },
            ObjectInfo {
                id: 0x5152_5354_5556_5758,
                generation: 0x6162_6364_6566_6768,
                state: MEM_STATE_LIVE,
                pages: 0x7172_7374_7576_7778,
                scope: MEM_SCOPE_CREATOR,
                custodian_pid: 0x8182_8384_8586_8788,
                custodian_incarnation: 0x9192_9394_9596_9798,
                handles: 0xa1a2_a3a4,
                mappings: 0xb1b2_b3b4,
            },
            MappingInfo {
                mapper_pid: 0xc1c2_c3c4_c5c6_c7c8,
                mapper_incarnation: 0xd1d2_d3d4_d5d6_d7d8,
                base: 0xe1e2_e3e4_e5e6_e7e8,
                first_page: 0xf1f2_f3f4_f5f6_f7f8,
                pages: 0x0a0b_0c0d_0e0f_1a1b,
                protection: 1,
                max_protection: 3,
                state: MEM_MAPPING_REVOKED,
            },
            RevokeRequest {
                scope: MEM_REVOKE_HOLDER,
                pid: 0x1c1d_1e1f_2a2b_2c2d,
                incarnation: 0x2e2f_3a3b_3c3d_3e3f,
            },
        )
    }

    #[test]
    fn records_round_trip() {
        let (map, info, mapping, revoke) = samples();
        assert_eq!(MapRequest::from_bytes(map.to_bytes()), map);
        assert_eq!(ObjectInfo::from_bytes(info.to_bytes()), info);
        assert_eq!(MappingInfo::from_bytes(mapping.to_bytes()), mapping);
        assert_eq!(RevokeRequest::from_bytes(revoke.to_bytes()), revoke);
        let global = ObjectInfo::global(3, 7, 4099);
        assert_eq!(ObjectInfo::global_counts(global), [3, 7, 4099]);
        assert!(global[24..].iter().all(|&byte| byte == 0));
    }

    /// The four records, concatenated in the order map request, object info,
    /// mapping info, revoke request. A platform copy of the decoder must
    /// match the same file byte for byte.
    #[test]
    fn records_match_the_frozen_vector() {
        let (map, info, mapping, revoke) = samples();
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&map.to_bytes());
        encoded.extend_from_slice(&info.to_bytes());
        encoded.extend_from_slice(&mapping.to_bytes());
        encoded.extend_from_slice(&revoke.to_bytes());
        let hex = include_str!("../memory-object-experiment.vector")
            .trim()
            .as_bytes();
        assert_eq!(hex.len(), encoded.len() * 2);
        for (index, byte) in encoded.iter().enumerate() {
            let pair = &hex[index * 2..index * 2 + 2];
            let expected = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
            assert_eq!(*byte, expected, "byte {index}");
        }
    }
}
