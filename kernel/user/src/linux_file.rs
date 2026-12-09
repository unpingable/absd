pub const NAME: &[u8] = b"granted.txt";
pub const BYTES: &[u8] = include_bytes!("../../tests/fixtures/linux-l2/granted.txt");
pub const FD: i32 = 3;
pub const READONLY_LARGEFILE: u64 = 0x8000;
pub const WRITABLE_NAME: &[u8] = b"writable.txt";
pub const WRITABLE_FD: i32 = 4;
pub const WRITABLE_READWRITE_LARGEFILE: u64 = 0x8002;
pub const WRITABLE_CAPACITY: usize = 256;

pub fn open(name: &[u8], flags: u64) -> Result<i32, i64> {
    if flags != READONLY_LARGEFILE && flags != WRITABLE_READWRITE_LARGEFILE {
        return Err(-22);
    }
    if name == NAME {
        return if flags == READONLY_LARGEFILE {
            Ok(FD)
        } else {
            Err(-22)
        };
    }
    if name == WRITABLE_NAME {
        return if flags == WRITABLE_READWRITE_LARGEFILE {
            Ok(WRITABLE_FD)
        } else {
            Err(-22)
        };
    }
    Err(-2)
}

pub fn read(offset: usize, output: &mut [u8]) -> usize {
    let Some(remaining) = BYTES.get(offset..) else {
        return 0;
    };
    let count = remaining.len().min(output.len());
    output[..count].copy_from_slice(&remaining[..count]);
    count
}

pub fn sendfile(
    file_open: bool,
    file_fd: i32,
    offset: &mut usize,
    output: &mut [u8],
    write: impl FnOnce(&[u8]) -> Result<usize, i64>,
) -> Result<usize, i64> {
    if !file_open || file_fd != FD {
        return Err(-9);
    }
    let count = read(*offset, output);
    if count == 0 {
        return Ok(0);
    }
    let written = write(&output[..count])?;
    *offset += written;
    Ok(written)
}

pub struct WritableFile {
    bytes: [u8; WRITABLE_CAPACITY],
    len: usize,
}

impl Default for WritableFile {
    fn default() -> Self {
        Self::new()
    }
}

impl WritableFile {
    pub const fn new() -> Self {
        Self {
            bytes: [0; WRITABLE_CAPACITY],
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn read(&self, offset: usize, output: &mut [u8]) -> usize {
        let Some(remaining) = self.bytes().get(offset..) else {
            return 0;
        };
        let count = remaining.len().min(output.len());
        output[..count].copy_from_slice(&remaining[..count]);
        count
    }

    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if offset >= WRITABLE_CAPACITY {
            return Err(-28);
        }
        let count = bytes.len().min(WRITABLE_CAPACITY - offset);
        if offset > self.len {
            self.bytes[self.len..offset].fill(0);
        }
        self.bytes[offset..offset + count].copy_from_slice(&bytes[..count]);
        self.len = self.len.max(offset + count);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sendfile_rejects_writable_only_without_reading_or_advancing() {
        let mut output = [0xa5; 16];
        let mut offset = 7;
        let result = sendfile(true, WRITABLE_FD, &mut offset, &mut output, |_| {
            panic!("writable-only sendfile reached the console")
        });
        assert_eq!(result, Err(-9));
        assert_eq!(offset, 7);
        assert_eq!(output, [0xa5; 16]);
    }
}
