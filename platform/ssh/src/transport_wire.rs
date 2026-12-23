//! One outstanding turn on a private pair. Every turn and its answer
//! name the same non-reused request and connection. No native layout.
use absd_fsd::generation::{Generation, Request};
pub const HEADER: usize = 72;
pub const CHUNK: usize = 4096;
pub const LIMIT: usize = 32768;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    Init,
    New,
    Drop,
    Poll,
    Input,
    Output,
    ErrorOutput,
    Eof,
    Status,
    Close,
    Answer,
    Ready,
    Ok,
    Idle,
    Network,
    Data,
    End,
    Closed,
    Failed,
    Key,
    Authenticated,
    Open,
    Pty,
    Window,
    Subsystem,
    Shell,
    Exec,
    Password,
}
const OPS: &[Op] = {
    use Op::*;
    &[
        Init,
        New,
        Drop,
        Poll,
        Input,
        Output,
        ErrorOutput,
        Eof,
        Status,
        Close,
        Answer,
        Ready,
        Ok,
        Idle,
        Network,
        Data,
        End,
        Closed,
        Failed,
        Key,
        Authenticated,
        Open,
        Pty,
        Window,
        Subsystem,
        Shell,
        Exec,
        Password,
    ]
};
pub struct Packet {
    pub request: Request,
    pub slot: u64,
    pub op: Op,
    pub body: Vec<u8>,
}
impl Packet {
    pub fn new(request: Request, slot: u64, op: Op, body: &[u8]) -> Self {
        Self {
            request,
            slot,
            op,
            body: body.to_vec(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = b"STP\x01".to_vec();
        b.push(self.op as u8);
        b.push(0);
        b.extend_from_slice(&(self.body.len() as u16).to_le_bytes());
        b.extend_from_slice(&self.request.encode());
        b.extend_from_slice(&self.slot.to_le_bytes());
        b.extend_from_slice(&self.body);
        b
    }
    pub fn size(bytes: &[u8]) -> Option<usize> {
        if bytes.len() < HEADER || &bytes[..4] != b"STP\x01" || bytes[5] != 0 {
            return None;
        }
        let n = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        (n <= LIMIT).then_some(n + HEADER)
    }
    pub fn decode(bytes: &[u8], expected: Request, slot: u64) -> Option<Self> {
        if Self::size(bytes)? != bytes.len()
            || Request::decode(&bytes[8..64])? != expected
            || bytes[64..72] != slot.to_le_bytes()
        {
            return None;
        }
        let op = *OPS.get(bytes[4] as usize)?;
        let body = &bytes[HEADER..];
        use Op::*;
        let valid = match op {
            Init => slot == 0 && body.len() == 32,
            Ready => slot == 0 && body.is_empty(),
            _ if slot == 0 => false,
            Key => body.len() == 33 && body[0] <= 1,
            Answer => matches!(body, [0] | [1]),
            Poll => matches!(body, [0..=3]),
            Status => body.len() == 4,
            Ok => body.is_empty() || body.len() == 4,
            Input | Output | ErrorOutput | Data | Network => {
                !body.is_empty() && body.len() <= CHUNK
            }
            Window => body.len() == 8,
            Pty => body.len() >= 8 && std::str::from_utf8(&body[8..]).is_ok(),
            Exec | Subsystem => std::str::from_utf8(body).is_ok(),
            _ => body.is_empty(),
        };
        valid.then(|| Self::new(expected, slot, op, body))
    }
}
pub fn generation(boot: [u8; 32]) -> Generation {
    Generation {
        boot,
        service: 1,
        number: 1,
    }
}
