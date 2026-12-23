//! Bounded pathname completion messages on the private shell control channel.

pub const MAX_PREFIX: usize = 2048;
pub const MAX_ROWS: usize = 16;
const MAX_NAME: usize = 255;
pub const MAX_WORD: usize = 8192 - 11;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u64,
    pub prefix: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub id: u64,
    pub matches: Matches,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matches {
    None,
    Unique {
        start: u16,
        word: String,
    },
    Multiple {
        names: Vec<String>,
        more: bool,
        extension: Option<(u16, String)>,
    },
}

fn field(bytes: &[u8], max: usize) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    (text.len() <= max && !text.chars().any(char::is_control)).then_some(text)
}

impl Query {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.id.to_le_bytes().to_vec();
        bytes.extend_from_slice(self.prefix.as_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (id, prefix) = bytes.split_at_checked(8)?;
        Some(Self {
            id: u64::from_le_bytes(id.try_into().ok()?),
            prefix: field(prefix, MAX_PREFIX)?.into(),
        })
    }
}

impl Answer {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.id.to_le_bytes().to_vec();
        match &self.matches {
            Matches::None => bytes.push(0),
            Matches::Unique { start, word } => {
                bytes.push(1);
                bytes.extend_from_slice(&start.to_le_bytes());
                bytes.extend_from_slice(word.as_bytes());
            }
            Matches::Multiple {
                names,
                more,
                extension,
            } => {
                bytes.push(2 + u8::from(*more) + 2 * u8::from(extension.is_some()));
                if let Some((start, word)) = extension {
                    bytes.extend_from_slice(&start.to_le_bytes());
                    bytes.extend_from_slice(word.as_bytes());
                    bytes.push(b'\n');
                }
                bytes.extend_from_slice(names.join("\n").as_bytes());
            }
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (id, rest) = bytes.split_at_checked(8)?;
        let (&kind, rest) = rest.split_first()?;
        let matches = match kind {
            0 if rest.is_empty() => Matches::None,
            1 => {
                let (start, word) = rest.split_at_checked(2)?;
                let word = field(word, MAX_WORD)?;
                if word.is_empty() {
                    return None;
                }
                Matches::Unique {
                    start: u16::from_le_bytes(start.try_into().ok()?),
                    word: word.into(),
                }
            }
            2..=5 => {
                let (extension, rest) = if kind >= 4 {
                    let (start, rest) = rest.split_at_checked(2)?;
                    let newline = rest.iter().position(|&byte| byte == b'\n')?;
                    let (word, rest) = rest.split_at(newline);
                    let word = field(word, MAX_WORD)?;
                    if word.is_empty() {
                        return None;
                    }
                    (
                        Some((u16::from_le_bytes(start.try_into().ok()?), word.into())),
                        &rest[1..],
                    )
                } else {
                    (None, rest)
                };
                let mut names = Vec::new();
                for name in rest.split(|&byte| byte == b'\n') {
                    let name = field(name, MAX_NAME + 1)?;
                    if names.len() == MAX_ROWS || name.is_empty() {
                        return None;
                    }
                    names.push(name.into());
                }
                if names.len() < 2 {
                    return None;
                }
                Matches::Multiple {
                    names,
                    more: kind % 2 == 1,
                    extension,
                }
            }
            _ => return None,
        };
        Some(Self {
            id: u64::from_le_bytes(id.try_into().ok()?),
            matches,
        })
    }
}
