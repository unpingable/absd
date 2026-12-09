//! Optional retained-address acquisition over an exclusively owned FSD channel.
use absd_fsd::proto::{Frame, op};
use std::{io, path::Path};

pub trait Rpc {
    fn now(&self) -> u64;
    /// Checked VERSION admission; refusal must not grant filesystem access.
    fn admit(&mut self, ticks: u64) -> Result<(), String>;
    /// The existing sequenced runtime transport stamps and verifies framing.
    fn request(&mut self, frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64>;
}

struct Source<'a, R> {
    rpc: &'a mut R,
    deadline: u64,
    last: u64,
}
impl<R: Rpc> Source<'_, R> {
    fn remaining(&mut self) -> Result<u64, String> {
        let now = self.rpc.now();
        if now < self.last {
            return Err("address acquisition clock moved backwards".into());
        }
        self.last = now;
        if now >= self.deadline {
            return Err("address acquisition deadline expired".into());
        }
        Ok(self.deadline - now)
    }
    fn request(&mut self, frame: Vec<u8>) -> Result<(i64, Vec<u8>), String> {
        let left = self.remaining()?;
        let reply = self
            .rpc
            .request(frame, left)
            .map_err(|code| format!("address RPC unavailable code={code}"))?;
        // Returning a reply after the shared deadline cannot rejuvenate it.
        self.remaining()?;
        if reply.0 < 0 {
            return Err(format!("address RPC refused code={}", reply.0));
        }
        Ok(reply)
    }
    fn read_file(&mut self, path: &Path, limit: usize) -> Result<Vec<u8>, String> {
        let path = path.to_str().ok_or("invalid address sample path")?;
        let (handle, payload) = self.request(
            Frame::request(op::OPEN)
                .u32(1)
                .bytes(path.as_bytes())
                .finish(),
        )?;
        if !payload.is_empty() {
            return Err("malformed address OPEN reply".into());
        }
        let count = limit.checked_add(1).ok_or("invalid address byte limit")?;
        // Each fixed observation fits one READ_AT. Asking for one extra byte
        // distinguishes an exact-size file from a larger one.
        let (received, bytes) = self.request(
            Frame::request(op::READ_AT)
                .u64(handle as u64)
                .u64(0)
                .u32(count as u32)
                .finish(),
        )?;
        if received as u64 != bytes.len() as u64 || bytes.len() > count {
            return Err("malformed address READ reply".into());
        }
        if bytes.len() > limit {
            return Err("oversized address observation".into());
        }
        let (status, payload) =
            self.request(Frame::request(op::CLOSE).u64(handle as u64).finish())?;
        if status != 0 || !payload.is_empty() {
            return Err("malformed address CLOSE reply".into());
        }
        Ok(bytes)
    }
}
impl<R: Rpc> super::read::ByteSource for Source<'_, R> {
    fn read(&mut self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        self.read_file(path, limit).map_err(io::Error::other)
    }
    fn end(&mut self) -> u64 {
        self.last
    }
}

/// One absolute budget includes VERSION and the complete recovery/sample/
/// recovery sandwich. Any error ends acquisition; no fallback or unbounded
/// handle destructor issues a later request after an uncertain outcome.
pub fn acquire<R: Rpc>(
    rpc: &mut R,
    boot: &[u8; 32],
    budget: u64,
) -> Result<super::read::Retained, String> {
    let start = rpc.now();
    let deadline = start
        .checked_add(budget)
        .filter(|&end| end > start)
        .ok_or("invalid address acquisition budget")?;
    let mut source = Source {
        rpc,
        deadline,
        last: start,
    };
    source.rpc.admit(budget)?;
    source.remaining()?;
    super::read::acquire_from(&mut source, Path::new("/var/log"), boot, start)
        .map_err(str::to_owned)
}
