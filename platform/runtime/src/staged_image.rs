//! Bounded executable reader shared by every filesystem-backed spawn.
use alloc::vec::Vec;

pub(crate) const CHUNK_BYTES: usize = 64 << 10;
pub(crate) const MAX_IMAGE_BYTES: u64 = 60 << 20;

pub(crate) trait Reader {
    fn length(&self) -> u64;
    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<usize, i64>;
}

pub(crate) trait Staging {
    fn begin(&mut self, header: &[u8], length: u64) -> Result<u64, i64>;
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64>;
    fn commit(&mut self, token: u64) -> Result<u64, i64>;
    fn abort(&mut self, token: u64);
}

/// A failed load, read, or commit can never leave a kernel staging behind.
struct Pending<'a, S: Staging> {
    staging: &'a mut S,
    token: Option<u64>,
}

impl<S: Staging> Drop for Pending<'_, S> {
    fn drop(&mut self) {
        if let Some(token) = self.token {
            self.staging.abort(token);
        }
    }
}

fn read_exact(reader: &mut impl Reader, offset: u64, mut out: &mut [u8]) -> Result<(), i64> {
    let mut next = offset;
    while !out.is_empty() {
        let count = reader.read_at(next, out)?;
        if count == 0 || count > out.len() {
            return Err(-5);
        }
        next += count as u64;
        out = &mut out[count..];
    }
    Ok(())
}

/// Prefix retained across Created admission and ordinary construction. The
/// same one 64 KiB buffer supplies the first LOAD; no header reread or copy.
pub(crate) struct ImagePrefix { length:u64, buffer:Vec<u8> }
impl ImagePrefix {
    pub(crate) fn read(reader:&mut impl Reader)->Result<Self,i64> {
        let length=reader.length();
        if length==0{return Err(-8);}
        if length>MAX_IMAGE_BYTES{return Err(-27);}
        let mut buffer=Vec::new();let capacity=CHUNK_BYTES.min(length as usize);
        buffer.try_reserve_exact(capacity).map_err(|_|-12)?;
        buffer.resize(capacity,0);read_exact(reader,0,&mut buffer)?;
        Ok(Self{length,buffer})
    }
    pub(crate) fn header(&self)->&[u8]{&self.buffer}
    pub(crate) fn length(&self)->u64{self.length}
    pub(crate) fn spawn(self,reader:&mut impl Reader,staging:&mut impl Staging)->Result<u64,i64> {
        let Self{length,mut buffer}=self;
        let token=staging.begin(&buffer,length)?;
        let mut pending=Pending{staging,token:Some(token)};
        let mut offset=0;
        loop {
            pending.staging.load(token,offset,&buffer)?;
            offset+=buffer.len() as u64;
            if offset==length{break;}
            buffer.resize(CHUNK_BYTES.min((length-offset) as usize),0);
            read_exact(reader,offset,&mut buffer)?;
        }
        let child=pending.staging.commit(token)?;pending.token=None;Ok(child)
    }
}
/// Stream including padding with one 64 KiB allocation and accumulated short reads.
pub(crate) fn spawn(reader:&mut impl Reader,staging:&mut impl Staging)->Result<u64,i64> {
    ImagePrefix::read(reader)?.spawn(reader,staging)
}
