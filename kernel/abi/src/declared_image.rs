//! Versioned, fixed-width records for declared process-image construction.

pub const VERSION: u64 = 1;
/// BEGIN version 2: the same record, declaring a low-base image. Every
/// region lies in `[layout::LOW_REGION_MIN, layout::LOW_REGION_END)` and the
/// child gets a split root. Only a `low-region` kernel accepts it, and only
/// for a supervised declaration.
pub const VERSION_LOW_BASE: u64 = 2;
pub const MAX_REGIONS: usize = 16;
pub const BEGIN_BYTES: usize = 64;
pub const REGION_BYTES: usize = 64;
pub const LOAD_BYTES: usize = 32;
pub const MAX_LOAD_BYTES: u64 = 65536;
pub const REGION_MUTATION_VERSION: u64 = 1;
/// V2 is for a parked V3 child. BACK and RELEASE are bounded by the declared
/// region and the account. Protection spans may cross adjacent declarations.
pub const REGION_MUTATION_RANGE_VERSION: u64 = 2;
pub const REGION_MUTATION_BACK: u64 = 1;
pub const REGION_MUTATION_RELEASE: u64 = 2;
const REGION_MUTATION_PROTECT: u64 = 8;
pub const REGION_MUTATION_BYTES: usize = 64;
/// One mutation maps or unmaps at most one leaf table's worth of pages, so a
/// single call is bounded kernel work whatever the region's size. A larger
/// extent requires separate transactions: failure does not undo earlier
/// chunks, and RELEASE retains history rather than making them retryable.
/// This is a narrowing of private V1; its version and probe are unchanged.
pub const MAX_MUTATION_PAGES: u64 = 512;
pub const REGION_MUTATION_V1: i64 = 0x5245_4749_0001;

pub const SUPERVISION_CAPABILITY: u64 = 1;
pub const RIGHT_FOREIGN: u64 = 1 << 4;
pub const RIGHT_SUPERVISE_MEMORY: u64 = 1 << 5;
pub const RIGHT_SUPERVISE_REGIONS: u64 = 1 << 6;
pub const RIGHT_SUPERVISE_TP: u64 = 1 << 7;
pub const SUPERVISION_RIGHTS: u64 =
    RIGHT_FOREIGN | RIGHT_SUPERVISE_MEMORY | RIGHT_SUPERVISE_REGIONS | RIGHT_SUPERVISE_TP;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Begin {
    pub version: u64,
    pub region_count: u64,
    pub entry: u64,
    pub stack_pointer: u64,
    pub initial_thread_pointer: u64,
    pub frame_budget: u64,
    pub supervision: u64,
    pub foreign_wire_version: u64,
}

impl Begin {
    pub fn from_bytes(bytes: &[u8; BEGIN_BYTES]) -> Option<Self> {
        let version = word(bytes, 0);
        let region_count = word(bytes, 1);
        if !matches!(version, VERSION | VERSION_LOW_BASE)
            || !(1..=MAX_REGIONS as u64).contains(&region_count)
        {
            return None;
        }
        Some(Self {
            version,
            region_count,
            entry: word(bytes, 2),
            stack_pointer: word(bytes, 3),
            initial_thread_pointer: word(bytes, 4),
            frame_budget: word(bytes, 5),
            supervision: word(bytes, 6),
            foreign_wire_version: word(bytes, 7),
        })
    }

    pub fn to_bytes(self) -> [u8; BEGIN_BYTES] {
        let mut bytes = [0; BEGIN_BYTES];
        let words = [
            self.version,
            self.region_count,
            self.entry,
            self.stack_pointer,
            self.initial_thread_pointer,
            self.frame_budget,
            self.supervision,
            self.foreign_wire_version,
        ];
        for (index, word) in words.into_iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum Kind {
    Image = 0,
    Stack = 1,
    Heap = 2,
    Anonymous = 3,
    Guard = 4,
}

impl Kind {
    fn decode(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Image),
            1 => Some(Self::Stack),
            2 => Some(Self::Heap),
            3 => Some(Self::Anonymous),
            4 => Some(Self::Guard),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions(u8);

impl Permissions {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(4);
    pub const READ_WRITE: Self = Self(6);
    pub const READ_EXECUTE: Self = Self(5);

    fn decode(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::NONE),
            4 => Some(Self::READ),
            6 => Some(Self::READ_WRITE),
            5 => Some(Self::READ_EXECUTE),
            _ => None,
        }
    }

    pub const fn bits(self) -> u64 {
        self.0 as u64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub initial_start: u64,
    pub permissions: Permissions,
    pub kind: Kind,
    pub content_address: u64,
    pub content_bytes: u64,
}

impl Region {
    pub const EMPTY: Self = Self {
        start: 0,
        end: 0,
        initial_start: 0,
        permissions: Permissions::NONE,
        kind: Kind::Guard,
        content_address: 0,
        content_bytes: 0,
    };

    pub fn from_bytes(bytes: &[u8; REGION_BYTES]) -> Option<Self> {
        if word(bytes, 7) != 0 {
            return None;
        }
        Some(Self {
            start: word(bytes, 0),
            end: word(bytes, 1),
            initial_start: word(bytes, 2),
            permissions: Permissions::decode(word(bytes, 3))?,
            kind: Kind::decode(word(bytes, 4))?,
            content_address: word(bytes, 5),
            content_bytes: word(bytes, 6),
        })
    }

    pub fn to_bytes(self) -> [u8; REGION_BYTES] {
        let mut bytes = [0; REGION_BYTES];
        let words = [
            self.start,
            self.end,
            self.initial_start,
            self.permissions.bits(),
            self.kind as u64,
            self.content_address,
            self.content_bytes,
            0,
        ];
        for (index, word) in words.into_iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mutation {
    pub version: u64,
    pub operation: u64,
    pub region_index: u64,
    pub address: u64,
    pub pages: u64,
}

impl Mutation {
    pub fn protect(address: u64, pages: u64, permissions: Permissions) -> Self {
        Self {
            version: REGION_MUTATION_RANGE_VERSION,
            operation: REGION_MUTATION_PROTECT + permissions.bits(),
            region_index: 0,
            address,
            pages,
        }
    }

    pub fn protection(self) -> Option<Permissions> {
        if self.version != REGION_MUTATION_RANGE_VERSION || self.region_index != 0 {
            return None;
        }
        Permissions::decode(self.operation.checked_sub(REGION_MUTATION_PROTECT)?)
    }

    pub fn to_bytes(self) -> [u8; REGION_MUTATION_BYTES] {
        let mut raw = [0; REGION_MUTATION_BYTES];
        for (index, value) in [
            self.version,
            self.operation,
            self.region_index,
            self.address,
            self.pages,
            0,
            0,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            raw[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        raw
    }

    pub fn from_bytes(raw: &[u8; REGION_MUTATION_BYTES]) -> Option<Self> {
        let version = word(raw, 0);
        let request = Self {
            version,
            operation: word(raw, 1),
            region_index: word(raw, 2),
            address: word(raw, 3),
            pages: word(raw, 4),
        };
        if request.pages == 0
            || request.pages > u64::MAX / 4096
            || word(raw, 5) != 0
            || word(raw, 6) != 0
            || word(raw, 7) != 0
        {
            return None;
        }
        let backing = matches!(
            request.operation,
            REGION_MUTATION_BACK | REGION_MUTATION_RELEASE
        );
        match version {
            REGION_MUTATION_VERSION if backing && request.pages <= MAX_MUTATION_PAGES => {
                Some(request)
            }
            REGION_MUTATION_RANGE_VERSION if backing || request.protection().is_some() => {
                Some(request)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Load {
    pub region_index: u64,
    pub content_offset: u64,
    pub source_address: u64,
    pub bytes: u64,
}

impl Load {
    pub fn from_bytes(raw: &[u8; LOAD_BYTES]) -> Option<Self> {
        let bytes = word(raw, 3);
        if bytes == 0 || bytes > MAX_LOAD_BYTES {
            return None;
        }
        Some(Self {
            region_index: word(raw, 0),
            content_offset: word(raw, 1),
            source_address: word(raw, 2),
            bytes,
        })
    }

    pub fn to_bytes(self) -> [u8; LOAD_BYTES] {
        let mut raw = [0; LOAD_BYTES];
        for (index, value) in [
            self.region_index,
            self.content_offset,
            self.source_address,
            self.bytes,
        ]
        .into_iter()
        .enumerate()
        {
            raw[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        raw
    }
}

fn word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin() -> Begin {
        Begin {
            version: VERSION,
            region_count: 4,
            entry: 0x8000400000 + 0x1bc79,
            stack_pointer: 0x8008400000,
            initial_thread_pointer: 0,
            frame_budget: 323,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: 2,
        }
    }

    #[test]
    fn begin_round_trip_preserves_the_eight_word_contract() {
        assert_eq!(Begin::from_bytes(&begin().to_bytes()), Some(begin()));
        let mut low = begin().to_bytes();
        low[..8].copy_from_slice(&VERSION_LOW_BASE.to_le_bytes());
        assert_eq!(
            Begin::from_bytes(&low),
            Some(Begin {
                version: VERSION_LOW_BASE,
                ..begin()
            })
        );
        for version in [0, 3, u64::MAX] {
            let mut wrong_version = begin().to_bytes();
            wrong_version[..8].copy_from_slice(&version.to_le_bytes());
            assert_eq!(Begin::from_bytes(&wrong_version), None);
        }
        for count in [0, 17, u64::MAX] {
            let mut invalid = begin().to_bytes();
            invalid[8..16].copy_from_slice(&count.to_le_bytes());
            assert_eq!(Begin::from_bytes(&invalid), None);
        }
    }

    #[test]
    fn region_round_trip_accepts_every_declared_kind() {
        for kind in [
            Kind::Image,
            Kind::Stack,
            Kind::Heap,
            Kind::Anonymous,
            Kind::Guard,
        ] {
            let region = Region {
                start: 0x8000400000,
                end: 0x8000401000,
                initial_start: 0x8000400000,
                permissions: if kind == Kind::Guard {
                    Permissions::NONE
                } else {
                    Permissions::READ
                },
                kind,
                content_address: 0,
                content_bytes: 0,
            };
            assert_eq!(Region::from_bytes(&region.to_bytes()), Some(region));
        }
    }

    #[test]
    fn region_refuses_unknown_kind_permissions_and_reserved_bits() {
        let valid = Region {
            start: 4096,
            end: 8192,
            initial_start: 4096,
            permissions: Permissions::READ,
            kind: Kind::Image,
            content_address: 4096,
            content_bytes: 1,
        };
        for (offset, value) in [(24, 7u64), (32, 5), (56, 1)] {
            let mut bytes = valid.to_bytes();
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            assert_eq!(Region::from_bytes(&bytes), None);
        }
    }

    #[test]
    fn mutation_codec_is_versioned_bounded_and_reserved_zero() {
        for operation in [REGION_MUTATION_BACK, REGION_MUTATION_RELEASE] {
            let request = Mutation {
                version: 1,
                operation,
                region_index: 7,
                address: 0x8000600000,
                pages: 16,
            };
            assert_eq!(Mutation::from_bytes(&request.to_bytes()), Some(request));
        }
        let valid = Mutation {
            version: 1,
            operation: REGION_MUTATION_BACK,
            region_index: 7,
            address: 0x8000600000,
            pages: 16,
        };
        for (offset, value) in [
            (0, 3u64),
            (8, 3),
            (32, 0),
            (32, MAX_MUTATION_PAGES + 1),
            (32, u64::MAX),
            (40, 1),
            (48, 1),
            (56, 1),
        ] {
            let mut raw = valid.to_bytes();
            raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            assert_eq!(Mutation::from_bytes(&raw), None);
        }
        let largest = Mutation {
            pages: MAX_MUTATION_PAGES,
            ..valid
        };
        assert_eq!(Mutation::from_bytes(&largest.to_bytes()), Some(largest));
    }

    #[test]
    fn v2_mutation_accepts_large_ranges_and_preserves_v1() {
        let request = Mutation {
            version: 2,
            operation: REGION_MUTATION_BACK,
            region_index: 0,
            address: 0x600000,
            pages: 1537,
        };
        assert_eq!(Mutation::from_bytes(&request.to_bytes()), Some(request));
        let old = Mutation {
            version: 1,
            ..request
        };
        assert_eq!(Mutation::from_bytes(&old.to_bytes()), None);
        let bad = Mutation {
            operation: 255,
            ..request
        };
        assert_eq!(Mutation::from_bytes(&bad.to_bytes()), None);
        let wrapped = Mutation {
            pages: u64::MAX,
            ..request
        };
        assert_eq!(Mutation::from_bytes(&wrapped.to_bytes()), None);
        for permissions in [
            Permissions::NONE,
            Permissions::READ,
            Permissions::READ_WRITE,
            Permissions::READ_EXECUTE,
        ] {
            let protect = Mutation::protect(request.address, request.pages, permissions);
            assert_eq!(Mutation::from_bytes(&protect.to_bytes()), Some(protect));
            assert_eq!(protect.protection(), Some(permissions));
            assert_eq!(
                Mutation::from_bytes(
                    &Mutation {
                        version: 1,
                        ..protect
                    }
                    .to_bytes()
                ),
                None
            );
        }
        let wx = Mutation {
            operation: REGION_MUTATION_PROTECT + 7,
            ..request
        };
        assert_eq!(Mutation::from_bytes(&wx.to_bytes()), None);
    }

    #[test]
    fn load_refuses_empty_oversized_and_wrong_version_shaped_records() {
        let valid = [7u64, 4096, 0x8000500000, 65536];
        let mut bytes = [0; LOAD_BYTES];
        for (index, word) in valid.into_iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(
            Load::from_bytes(&bytes),
            Some(Load {
                region_index: 7,
                content_offset: 4096,
                source_address: 0x8000500000,
                bytes: 65536,
            })
        );
        assert_eq!(Load::from_bytes(&bytes).unwrap().to_bytes(), bytes);
        for value in [0, 65537, u64::MAX] {
            bytes[24..32].copy_from_slice(&value.to_le_bytes());
            assert_eq!(Load::from_bytes(&bytes), None);
        }
    }
}
