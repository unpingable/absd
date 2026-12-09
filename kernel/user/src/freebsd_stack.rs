//! The FreeBSD/amd64 process entry: the initial stack and the few
//! instructions that reach `_start` the way FreeBSD's kernel does. The ABSD
//! kernel knows neither.

use crate::freebsd_elf::Image;

pub const PAGE: usize = 4096;
pub const MAX_VECTOR_ITEMS: usize = 16;
pub const TRAMPOLINE_BYTES: usize = 30;
const AUX_PAIRS: usize = 22;
const MAX_WORDS: usize = 2 * MAX_VECTOR_ITEMS + 3 + 2 * AUX_PAIRS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    TooLarge,
}

struct Words {
    words: [u64; MAX_WORDS],
    count: usize,
}

impl Words {
    fn push(&mut self, word: u64) {
        self.words[self.count] = word;
        self.count += 1;
    }
}

/// FreeBSD enters `_start` with RDI pointing at argc and RSP as after a
/// call. A declared image starts with a stack pointer only, so the child
/// begins in these instructions, which the supervisor supplies as a page of
/// its own: set RDI, clear the cleanup pointer, align, jump to `entry`.
pub fn trampoline(entry: u64) -> [u8; TRAMPOLINE_BYTES] {
    let mut code = [
        0x48, 0x89, 0xe7, // mov %rsp, %rdi
        0x31, 0xf6, // xor %esi, %esi (no cleanup function)
        0x48, 0x8d, 0x64, 0x24, 0xf8, // lea -8(%rsp), %rsp
        0x48, 0x83, 0xe4, 0xf0, // and $-16, %rsp
        0x48, 0x83, 0xc4, 0x08, // add $8, %rsp
        0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // movabs $entry, %rax
        0xff, 0xe0, // jmp *%rax
    ];
    code[20..28].copy_from_slice(&entry.to_le_bytes());
    code
}

/// Where the stack is and how large the child is told it may grow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stack {
    pub top: u64,
    pub bytes: u64,
}

/// Fills the top page of the stack: argc, argv, envp and the auxiliary
/// vector, and above them the strings and records those point at. Returns
/// the initial stack pointer, which is 16-byte aligned.
pub fn encode(
    image: &Image,
    args: &[&[u8]],
    environment: &[&[u8]],
    canary: &[u8; 16],
    stack: Stack,
    page: &mut [u8; PAGE],
) -> Result<u64, Error> {
    if args.is_empty() || args.len() > MAX_VECTOR_ITEMS || environment.len() > MAX_VECTOR_ITEMS {
        return Err(Error::TooLarge);
    }
    if !stack.top.is_multiple_of(PAGE as u64) || stack.top < PAGE as u64 {
        return Err(Error::Invalid);
    }
    let base = stack.top - PAGE as u64;
    page.fill(0);
    let mut cursor = PAGE;
    let mut put = |bytes: &[u8], align: usize, page: &mut [u8; PAGE]| -> Result<u64, Error> {
        let start = cursor.checked_sub(bytes.len()).ok_or(Error::TooLarge)? & !(align - 1);
        page[start..start + bytes.len()].copy_from_slice(bytes);
        cursor = start;
        Ok(base + start as u64)
    };
    let mut words = Words {
        words: [0; MAX_WORDS],
        count: 0,
    };
    words.push(args.len() as u64);
    for string in args.iter().chain(environment.iter()) {
        if string.contains(&0) {
            return Err(Error::Invalid);
        }
    }
    for string in args {
        // The terminator is the zero already in the page.
        put(&[0], 1, page)?;
        words.push(put(string, 1, page)?);
    }
    words.push(0);
    for string in environment {
        put(&[0], 1, page)?;
        words.push(put(string, 1, page)?);
    }
    words.push(0);
    let canary = put(canary, 16, page)?;
    let pagesizes = put(&(PAGE as u64).to_le_bytes(), 8, page)?;
    // struct ps_strings { char **argv; u32 nargv; char **envp; u32 nenv; }
    let strings = put(&[0; 32], 16, page)?;
    let vector_words = words.count + 2 * AUX_PAIRS;
    let vector = (cursor
        .checked_sub(vector_words * 8)
        .ok_or(Error::TooLarge)?)
        & !15;
    let argv = base + vector as u64 + 8;
    let envp = argv + (args.len() as u64 + 1) * 8;
    let record = (strings - base) as usize;
    page[record..record + 8].copy_from_slice(&argv.to_le_bytes());
    page[record + 8..record + 12].copy_from_slice(&(args.len() as u32).to_le_bytes());
    page[record + 16..record + 24].copy_from_slice(&envp.to_le_bytes());
    page[record + 24..record + 28].copy_from_slice(&(environment.len() as u32).to_le_bytes());
    for (kind, value) in [
        // AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_BASE, AT_FLAGS, AT_ENTRY
        (3, image.program_header),
        (4, image.program_header_entry),
        (5, image.program_header_count),
        (6, PAGE as u64),
        (7, 0),
        (8, 0),
        (9, image.entry),
        // AT_CANARY, AT_CANARYLEN
        (16, canary),
        (17, 16),
        // AT_OSRELDATE: the version the executable itself was built for.
        (18, u64::from(image.abi_version)),
        // AT_NCPUS, AT_PAGESIZES, AT_PAGESIZESLEN, AT_STACKPROT (read, write)
        (19, 1),
        (20, pagesizes),
        (21, 8),
        (23, 3),
        // AT_ARGC, AT_ARGV, AT_ENVC, AT_ENVV, AT_PS_STRINGS
        (28, args.len() as u64),
        (29, argv),
        (30, environment.len() as u64),
        (31, envp),
        (32, strings),
        // AT_USRSTACKBASE, AT_USRSTACKLIM
        (35, stack.top),
        (36, stack.bytes),
        (0, 0),
    ] {
        words.push(kind);
        words.push(value);
    }
    for (index, word) in words.words[..words.count].iter().enumerate() {
        let at = vector + index * 8;
        page[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(base + vector as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_abi::declared_image::Region;
    use std::vec::Vec;

    const TOP: u64 = 0x3000_0000;

    fn image() -> Image {
        Image {
            entry: 0x22_d550,
            program_header: 0x20_0040,
            program_header_entry: 56,
            program_header_count: 10,
            abi_version: 1_501_000,
            image_end: 0x3d_d000,
            regions: [Region::EMPTY; 4],
            sources: [crate::elf_image::FileContent::EMPTY; 4],
            region_count: 0,
        }
    }

    fn word(page: &[u8; PAGE], address: u64) -> u64 {
        let at = (address - (TOP - PAGE as u64)) as usize;
        u64::from_le_bytes(page[at..at + 8].try_into().unwrap())
    }

    fn string(page: &[u8; PAGE], address: u64) -> Vec<u8> {
        let at = (address - (TOP - PAGE as u64)) as usize;
        page[at..]
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect()
    }

    #[test]
    fn the_trampoline_is_five_instructions_ending_at_the_entry() {
        let code = trampoline(0x1122_3344_5566_7788);
        assert_eq!(&code[..3], &[0x48, 0x89, 0xe7]);
        assert_eq!(&code[18..20], &[0x48, 0xb8]);
        assert_eq!(code[20..28], 0x1122_3344_5566_7788_u64.to_le_bytes());
        assert_eq!(&code[28..], &[0xff, 0xe0]);
    }

    #[test]
    fn the_stack_carries_arguments_environment_and_the_auxiliary_vector() {
        let mut page = [0xaa_u8; PAGE];
        let stack = Stack {
            top: TOP,
            bytes: 128 * 1024,
        };
        let pointer = encode(
            &image(),
            &[b"sha256", b"/input.bin"],
            &[b"LANG=C"],
            &[7; 16],
            stack,
            &mut page,
        )
        .unwrap();
        assert!(pointer.is_multiple_of(16));
        assert!((TOP - PAGE as u64..TOP).contains(&pointer));
        assert_eq!(word(&page, pointer), 2);
        assert_eq!(string(&page, word(&page, pointer + 8)), b"sha256");
        assert_eq!(string(&page, word(&page, pointer + 16)), b"/input.bin");
        assert_eq!(word(&page, pointer + 24), 0);
        assert_eq!(string(&page, word(&page, pointer + 32)), b"LANG=C");
        assert_eq!(word(&page, pointer + 40), 0);
        let mut aux = Vec::new();
        let mut at = pointer + 48;
        loop {
            let pair = (word(&page, at), word(&page, at + 8));
            if pair.0 == 0 {
                break;
            }
            aux.push(pair);
            at += 16;
        }
        let value = |kind: u64| aux.iter().find(|pair| pair.0 == kind).unwrap().1;
        assert_eq!(value(3), 0x20_0040);
        assert_eq!(value(5), 10);
        assert_eq!(value(9), 0x22_d550);
        assert_eq!(value(18), 1_501_000);
        assert_eq!(value(28), 2);
        assert_eq!(value(29), pointer + 8);
        assert_eq!(value(31), pointer + 32);
        assert_eq!(value(35), TOP);
        assert_eq!(value(36), 128 * 1024);
        let canary = (value(16) - (TOP - PAGE as u64)) as usize;
        assert_eq!(page[canary..canary + 16], [7; 16]);
        // ps_strings names the same vectors.
        let strings = value(32);
        assert_eq!(word(&page, strings), pointer + 8);
        assert_eq!(word(&page, strings + 8) as u32, 2);
        assert_eq!(word(&page, strings + 16), pointer + 32);
        assert_eq!(word(&page, strings + 24) as u32, 1);
        // Nothing of the caller's page survives below the vector.
        assert!(
            page[..(pointer - (TOP - PAGE as u64)) as usize]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn oversized_and_malformed_vectors_are_refused() {
        let mut page = [0_u8; PAGE];
        let stack = Stack {
            top: TOP,
            bytes: 128 * 1024,
        };
        let canary = [0; 16];
        assert_eq!(
            encode(&image(), &[], &[], &canary, stack, &mut page),
            Err(Error::TooLarge)
        );
        assert_eq!(
            encode(&image(), &[b"a\0b"], &[], &canary, stack, &mut page),
            Err(Error::Invalid)
        );
        let long = [b'x'; 4000];
        assert_eq!(
            encode(&image(), &[b"a", &long], &[], &canary, stack, &mut page),
            Err(Error::TooLarge)
        );
        let many = [b"a".as_slice(); MAX_VECTOR_ITEMS + 1];
        assert_eq!(
            encode(&image(), &many, &[], &canary, stack, &mut page),
            Err(Error::TooLarge)
        );
        let odd = Stack {
            top: TOP + 8,
            ..stack
        };
        assert_eq!(
            encode(&image(), &[b"a"], &[], &canary, odd, &mut page),
            Err(Error::Invalid)
        );
    }
}
