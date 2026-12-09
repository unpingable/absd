//! Shared bounded paging for native `more` and `man`.
use std::io::{self, Read, Write};

pub const WIDTH: usize = 80;
pub const UNKNOWN_LINES: usize = 20;
const TAB: usize = 8;

pub trait Keys {
    type Error;
    fn next_key(&mut self) -> Result<Option<&[u8]>, Self::Error>;
    fn release(&mut self) -> Result<(), Self::Error>;
}

#[derive(Debug)]
pub enum PagerError<E> {
    Input(io::Error),
    Output(io::Error),
    Keys(E),
}

impl<E: std::fmt::Debug> PagerError<E> {
    pub fn message(&self) -> String {
        match self {
            Self::Input(error) => format!("input: {error}"),
            Self::Output(error) => format!("output: {error}"),
            Self::Keys(error) => format!("keyboard: {error:?}"),
        }
    }
}

pub struct Pager<'a, K: Keys> {
    keys: &'a mut K,
    budget: usize,
    row: [u8; WIDTH],
    used: usize,
    rows: usize,
    stopped: bool,
    single: bool,
    known: bool,
    wrapped: bool,
}

enum Action {
    Page,
    Line,
    Quit,
}

impl<'a, K: Keys> Pager<'a, K> {
    /// Page with an explicit row budget, shown in the prompt.
    pub fn new(keys: &'a mut K, budget: usize) -> Self {
        Self {
            keys,
            budget,
            row: [0; WIDTH],
            used: 0,
            rows: 0,
            stopped: false,
            single: false,
            known: true,
            wrapped: false,
        }
    }

    /// Page with the default budget when the terminal size is unknown.
    pub fn unknown(keys: &'a mut K) -> Self {
        Self {
            known: false,
            ..Self::new(keys, UNKNOWN_LINES)
        }
    }

    pub fn stopped(&self) -> bool {
        self.stopped
    }

    pub fn page(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PagerError<K::Error>> {
        let result = self.page_inner(input, output);
        let released = self.keys.release().map_err(PagerError::Keys);
        match (result, released) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    fn page_inner(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PagerError<K::Error>> {
        let mut buffer = [0u8; 4096];
        while !self.stopped {
            let count = input.read(&mut buffer).map_err(PagerError::Input)?;
            if count == 0 {
                break;
            }
            for &byte in &buffer[..count] {
                if self.stopped {
                    // Quit: no further input is read or shown.
                    return output.flush().map_err(PagerError::Output);
                }
                let wrapped = std::mem::take(&mut self.wrapped);
                match byte {
                    // The row already ended at the right margin.
                    b'\n' if wrapped => {}
                    b'\n' => self.finish_row(output, true, true)?,
                    b'\t' => {
                        for _ in 0..TAB - self.used % TAB {
                            self.push(b' ', output)?;
                        }
                    }
                    32..=126 => self.push(byte, output)?,
                    _ => self.push(b'.', output)?,
                }
            }
        }
        if self.stopped {
            return output.flush().map_err(PagerError::Output);
        }
        if self.used != 0 {
            output
                .write_all(&self.row[..self.used])
                .map_err(PagerError::Output)?;
        }
        output.flush().map_err(PagerError::Output)
    }

    fn push(&mut self, byte: u8, output: &mut impl Write) -> Result<(), PagerError<K::Error>> {
        self.row[self.used] = byte;
        self.used += 1;
        if self.used == WIDTH {
            self.finish_row(output, true, true)?;
            self.wrapped = true;
        }
        Ok(())
    }

    fn finish_row(
        &mut self,
        output: &mut impl Write,
        newline: bool,
        prompt: bool,
    ) -> Result<(), PagerError<K::Error>> {
        output
            .write_all(&self.row[..self.used])
            .map_err(PagerError::Output)?;
        if newline {
            output.write_all(b"\n").map_err(PagerError::Output)?;
        }
        self.used = 0;
        self.rows += 1;
        if prompt && (self.rows == self.budget || self.single) {
            self.rows = 0;
            output.flush().map_err(PagerError::Output)?;
            if !self.known {
                output
                    .write_all(b"--More-- (unknown size; Space/Enter/q)\n")
                    .map_err(PagerError::Output)?;
            } else {
                output
                    .write_all(
                        format!("--More-- ({} lines; Space/Enter/q)\n", self.budget).as_bytes(),
                    )
                    .map_err(PagerError::Output)?;
            }
            output.flush().map_err(PagerError::Output)?;
            match self.next()? {
                Action::Page => self.single = false,
                Action::Line => self.single = true,
                Action::Quit => self.stopped = true,
            }
        }
        Ok(())
    }

    /// Waits for Space, Enter or q; any other key is ignored.
    fn next(&mut self) -> Result<Action, PagerError<K::Error>> {
        loop {
            let Some(bytes) = self.keys.next_key().map_err(PagerError::Keys)? else {
                return Ok(Action::Quit);
            };
            for &byte in bytes {
                match byte {
                    b' ' => return Ok(Action::Page),
                    b'\r' | b'\n' => return Ok(Action::Line),
                    b'q' => return Ok(Action::Quit),
                    _ => {}
                }
            }
        }
    }
}

pub fn stream(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
    }
    output.flush()
}
