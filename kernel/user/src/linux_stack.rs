//! Linux System V initial-stack encoding without kernel ELF or auxv knowledge.

use crate::linux_elf::{Image, StaticExecImage};
use absd_abi::layout::{LOW_REGION_END, USER_STACK_TOP};

pub const FIXED_STACK_TOP: u64 = LOW_REGION_END;

pub const STACK_BYTES: usize = 128 * 1024;
pub const MAX_VECTOR_STRING: usize = 1024;
pub const MAX_VECTOR_ITEMS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialStack {
    pub stack_pointer: u64,
    pub content_offset: usize,
    pub content_bytes: usize,
}

pub fn encode_execfn(
    image: &Image,
    environment: &[&[u8]],
    execfn: &[u8],
    random: &[u8; 16],
    output: &mut [u8; STACK_BYTES],
) -> Result<InitialStack, Error> {
    encode(image, &[], environment, execfn, random, output)
}

pub fn encode(
    image: &Image,
    args: &[&[u8]],
    environment: &[&[u8]],
    execfn: &[u8],
    random: &[u8; 16],
    output: &mut [u8; STACK_BYTES],
) -> Result<InitialStack, Error> {
    encode_at(
        image,
        args,
        environment,
        execfn,
        random,
        output,
        USER_STACK_TOP,
    )
}

pub fn encode_static_exec(
    image: &StaticExecImage,
    args: &[&[u8]],
    environment: &[&[u8]],
    execfn: &[u8],
    random: &[u8; 16],
    output: &mut [u8; STACK_BYTES],
) -> Result<InitialStack, Error> {
    encode_at(
        image,
        args,
        environment,
        execfn,
        random,
        output,
        FIXED_STACK_TOP,
    )
}

fn encode_at<const LOADS: usize>(
    image: &Image<LOADS>,
    args: &[&[u8]],
    environment: &[&[u8]],
    execfn: &[u8],
    random: &[u8; 16],
    output: &mut [u8; STACK_BYTES],
    stack_top: u64,
) -> Result<InitialStack, Error> {
    if args.len() + 1 > MAX_VECTOR_ITEMS
        || environment.len() > MAX_VECTOR_ITEMS
        || execfn.len() > MAX_VECTOR_STRING
    {
        return Err(Error::TooLarge);
    }
    if execfn.is_empty() || execfn.contains(&0) {
        return Err(Error::Invalid);
    }
    for string in args.iter().chain(environment.iter()) {
        if string.len() > MAX_VECTOR_STRING {
            return Err(Error::TooLarge);
        }
        if string.is_empty() || string.contains(&0) {
            return Err(Error::Invalid);
        }
    }

    let argc = args.len() + 1;
    let aux_base = argc + environment.len() + 3;
    let vector_words = aux_base + 26;
    let vector_bytes = vector_words.checked_mul(8).ok_or(Error::TooLarge)?;
    let mut argv = [0u64; MAX_VECTOR_ITEMS];
    let mut envp = [0u64; MAX_VECTOR_ITEMS];
    let mut cursor = STACK_BYTES;

    fn push(
        output: &mut [u8; STACK_BYTES],
        cursor: &mut usize,
        bytes: &[u8],
        stack_base: u64,
    ) -> Result<u64, Error> {
        let size = bytes.len().checked_add(1).ok_or(Error::TooLarge)?;
        *cursor = cursor.checked_sub(size).ok_or(Error::TooLarge)?;
        output[*cursor..*cursor + bytes.len()].copy_from_slice(bytes);
        output[*cursor + bytes.len()] = 0;
        Ok(stack_base + *cursor as u64)
    }

    let stack_base = stack_top - STACK_BYTES as u64;
    output.fill(0);
    cursor = cursor.checked_sub(16).ok_or(Error::TooLarge)?;
    output[cursor..cursor + 16].copy_from_slice(random);
    let random_pointer = stack_top - 16;
    let execfn_pointer = push(output, &mut cursor, execfn, stack_base)?;
    argv[0] = execfn_pointer;
    for (index, argument) in args.iter().enumerate() {
        argv[index + 1] = push(output, &mut cursor, argument, stack_base)?;
    }
    for (index, variable) in environment.iter().enumerate() {
        envp[index] = push(output, &mut cursor, variable, stack_base)?;
    }
    let start = cursor.checked_sub(vector_bytes).ok_or(Error::TooLarge)? & !15;
    let mut index = 0usize;
    let mut put = |value: u64| {
        output[start + index * 8..start + index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        index += 1;
    };
    put(argc as u64);
    for pointer in argv[..argc].iter().copied() {
        put(pointer);
    }
    put(0);
    for pointer in envp[..environment.len()].iter().copied() {
        put(pointer);
    }
    put(0);
    let auxiliary = [
        (3, image.program_header),
        (4, image.program_header_entry),
        (5, image.program_header_count),
        (6, 4096),
        (9, image.entry),
        (11, 1000),
        (12, 1000),
        (13, 1000),
        (14, 1000),
        (23, 0),
        (25, random_pointer),
        (31, execfn_pointer),
        (0, 0),
    ];
    for (kind, value) in auxiliary {
        put(kind);
        put(value);
    }
    debug_assert_eq!(index, vector_words);
    Ok(InitialStack {
        stack_pointer: stack_base + start as u64,
        content_offset: start,
        content_bytes: STACK_BYTES - start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_elf::FileContent;
    use crate::linux_elf::{LOAD_BASE, MAX_LOADS};
    use absd_abi::declared_image::Region;
    use absd_abi::layout::USER_STACK_BASE;

    fn image() -> Image {
        Image {
            entry: LOAD_BASE + 0x1bc79,
            program_header: LOAD_BASE + 64,
            program_header_entry: 56,
            program_header_count: 10,
            image_end: LOAD_BASE + 0x103000,
            relr_address: 0x308,
            relr_bytes: 208,
            regions: [Region::EMPTY; MAX_LOADS],
            sources: [FileContent::EMPTY; MAX_LOADS],
            region_count: 0,
        }
    }

    fn word(output: &[u8; STACK_BYTES], offset: usize, index: usize) -> u64 {
        u64::from_le_bytes(
            output[offset + index * 8..offset + index * 8 + 8]
                .try_into()
                .unwrap(),
        )
    }

    fn cstring(output: &[u8; STACK_BYTES], address: u64) -> &[u8] {
        let offset = (address - (USER_STACK_TOP - STACK_BYTES as u64)) as usize;
        let end = output[offset..].iter().position(|byte| *byte == 0).unwrap() + offset;
        &output[offset..end]
    }

    #[test]
    fn busybox_echo_stack_has_exact_vectors_auxv_and_alignment() {
        let mut output = [0xcc; STACK_BYTES];
        let random = [0x5a; 16];
        let stack = encode(
            &image(),
            &[b"echo", b"LINUX", b"L2", b"OK"],
            &[b"PATH=/usr/bin:/bin"],
            b"./busybox.static",
            &random,
            &mut output,
        )
        .unwrap();
        assert_eq!(stack.stack_pointer % 16, 0);
        assert!(stack.stack_pointer >= USER_STACK_BASE);
        assert!(stack.stack_pointer < USER_STACK_TOP);
        let offset = stack.content_offset;
        assert_eq!(
            stack.stack_pointer,
            USER_STACK_TOP - STACK_BYTES as u64 + offset as u64
        );
        assert_eq!(stack.content_bytes, STACK_BYTES - offset);
        assert_eq!(word(&output, offset, 0), 5);
        let argv = [
            b"./busybox.static".as_slice(),
            b"echo",
            b"LINUX",
            b"L2",
            b"OK",
        ];
        for (index, expected) in argv.into_iter().enumerate() {
            assert_eq!(cstring(&output, word(&output, offset, 1 + index)), expected);
        }
        assert_eq!(word(&output, offset, 6), 0);
        assert_eq!(
            cstring(&output, word(&output, offset, 7)),
            b"PATH=/usr/bin:/bin"
        );
        assert_eq!(word(&output, offset, 8), 0);
        let expected = [
            (3, LOAD_BASE + 64),
            (4, 56),
            (5, 10),
            (6, 4096),
            (9, LOAD_BASE + 0x1bc79),
            (11, 1000),
            (12, 1000),
            (13, 1000),
            (14, 1000),
            (23, 0),
        ];
        for (index, (kind, value)) in expected.into_iter().enumerate() {
            assert_eq!(word(&output, offset, 9 + index * 2), kind);
            assert_eq!(word(&output, offset, 10 + index * 2), value);
        }
        let random_pointer = word(&output, offset, 10 + expected.len() * 2);
        assert_eq!(word(&output, offset, 9 + expected.len() * 2), 25);
        let random_offset = (random_pointer - (USER_STACK_TOP - STACK_BYTES as u64)) as usize;
        assert_eq!(&output[random_offset..random_offset + 16], &random);
        let execfn_index = 11 + expected.len() * 2;
        assert_eq!(word(&output, offset, execfn_index), 31);
        assert_eq!(
            cstring(&output, word(&output, offset, execfn_index + 1)),
            b"./busybox.static"
        );
        assert_eq!(word(&output, offset, execfn_index + 2), 0);
        assert_eq!(word(&output, offset, execfn_index + 3), 0);
    }

    #[test]
    fn execfn_only_stack_has_one_argument_and_auxv_at_word_five() {
        let mut output = [0; STACK_BYTES];
        let stack = encode_execfn(
            &image(),
            &[b"PATH=/usr/bin:/bin"],
            b"./linux_l2_bulk",
            &[7; 16],
            &mut output,
        )
        .unwrap();
        let offset = stack.content_offset;
        assert_eq!(word(&output, offset, 0), 1);
        assert_eq!(
            cstring(&output, word(&output, offset, 1)),
            b"./linux_l2_bulk"
        );
        assert_eq!(word(&output, offset, 2), 0);
        assert_eq!(
            cstring(&output, word(&output, offset, 3)),
            b"PATH=/usr/bin:/bin"
        );
        assert_eq!(word(&output, offset, 4), 0);
        assert_eq!(word(&output, offset, 5), 3);
    }

    #[test]
    fn true_has_only_argv_zero_and_one_environment_entry() {
        let mut output = [0; STACK_BYTES];
        let stack = encode(
            &image(),
            &[],
            &[],
            b"./busybox.static",
            &[7; 16],
            &mut output,
        )
        .unwrap();
        let offset = stack.content_offset;
        assert_eq!(word(&output, offset, 0), 1);
        assert_eq!(word(&output, offset, 2), 0);
        assert_eq!(word(&output, offset, 3), 0);
        assert_eq!(word(&output, offset, 4), 3);
    }

    #[test]
    fn malformed_or_oversized_vectors_do_not_write_a_partial_stack() {
        let mut output = [0xcc; STACK_BYTES];
        assert_eq!(
            encode(&image(), &[b"bad\0arg"], &[], b"x", &[0; 16], &mut output),
            Err(Error::Invalid)
        );
        assert!(output.iter().all(|byte| *byte == 0xcc));
        let long = [b'x'; MAX_VECTOR_STRING + 1];
        assert_eq!(
            encode(&image(), &[&long], &[], b"x", &[0; 16], &mut output),
            Err(Error::TooLarge)
        );
        assert!(output.iter().all(|byte| *byte == 0xcc));
        let args = [b"x".as_slice(); MAX_VECTOR_ITEMS + 1];
        assert_eq!(
            encode(&image(), &args, &[], b"x", &[0; 16], &mut output),
            Err(Error::TooLarge)
        );
    }
}
