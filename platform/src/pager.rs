//! Shared bounded paging for native `more` and `man`.
use std::collections::VecDeque;
use std::io::{self, Read, Write};

pub const WIDTH: usize = 80;
pub const UNKNOWN_LINES: usize = 20;
const HISTORY_PAGES: usize = 8;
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
    width: usize,
    row: [u8; 256],
    used: usize,
    rows: usize,
    stopped: bool,
    single: bool,
    known: bool,
    wrapped: bool,
    history: Option<History>,
}

enum Action {
    Page,
    Line,
    Quit,
    Back,
}

#[derive(Default)]
struct History {
    pages: VecDeque<Vec<u8>>,
    current: Vec<u8>,
}

impl History {
    fn save(&mut self) {
        if self.pages.len() == HISTORY_PAGES {
            self.pages.pop_front();
        }
        self.pages.push_back(std::mem::take(&mut self.current));
    }
}

impl<'a, K: Keys> Pager<'a, K> {
    /// Page with an explicit row budget, shown in the prompt.
    pub fn new(keys: &'a mut K, budget: usize) -> Self {
        Self {
            keys,
            budget,
            width: WIDTH,
            row: [0; 256],
            used: 0,
            rows: 0,
            stopped: false,
            single: false,
            known: true,
            wrapped: false,
            history: None,
        }
    }

    /// Page with the default budget when the terminal size is unknown.
    pub fn unknown(keys: &'a mut K) -> Self {
        Self {
            known: false,
            ..Self::new(keys, UNKNOWN_LINES)
        }
    }

    /// Snapshot geometry per operand. Reserve the question and the cursor
    /// row following its newline. Bound retained history even for remote sizes.
    pub fn sized(keys: &'a mut K, size: Option<(u32,u32)>, lines: Option<usize>) -> Self {
        let Some((columns, rows)) = size.filter(|&(x,y)| x > 0 && y > 0) else {
            return match lines {
                Some(n) => Self::new(keys, n),
                None => Self::unknown(keys),
            };
        };
        let width = (columns as usize).min(256);
        let reserved = 44usize.div_ceil(width) + 1;
        let automatic = (rows as usize).saturating_sub(reserved).clamp(1, 64);
        let mut pager = Self::new(keys, lines.unwrap_or(automatic));
        pager.width = width;
        pager
    }

    pub fn with_history(mut self) -> Self {
        self.history = Some(History::default());
        self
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
        let unterminated = self.used != 0;
        if unterminated {
            self.finish_row(output, false, false)?;
        }
        // A short final screen needs a navigation point when there is an
        // earlier screen to revisit. The default forward pager exits at EOF.
        if let Some(history) = &mut self.history
            && !history.pages.is_empty()
            && !history.current.is_empty()
        {
            if unterminated {
                output.write_all(b"\n").map_err(PagerError::Output)?;
                history.current.push(b'\n');
            }
            history.save();
            self.stopped = matches!(self.prompt(output)?, Action::Quit);
        }
        output.flush().map_err(PagerError::Output)
    }

    fn push(&mut self, byte: u8, output: &mut impl Write) -> Result<(), PagerError<K::Error>> {
        self.row[self.used] = byte;
        self.used += 1;
        if self.used == self.width {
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
        let bytes = &self.row[..self.used];
        output.write_all(bytes).map_err(PagerError::Output)?;
        if newline {
            output.write_all(b"\n").map_err(PagerError::Output)?;
        }
        if let Some(history) = &mut self.history {
            history.current.extend_from_slice(bytes);
            if newline {
                history.current.push(b'\n');
            }
        }
        self.used = 0;
        self.rows += 1;
        if prompt && (self.rows == self.budget || self.single) {
            self.rows = 0;
            if let Some(history) = &mut self.history {
                history.save();
            }
            match self.prompt(output)? {
                Action::Page => self.single = false,
                Action::Line => self.single = true,
                Action::Quit => self.stopped = true,
                Action::Back => unreachable!("handled by prompt"),
            }
        }
        Ok(())
    }

    fn prompt(&mut self, output: &mut impl Write) -> Result<Action, PagerError<K::Error>> {
        let keys = if self.history.is_some() {
            "Space/Enter/b/q"
        } else {
            "Space/Enter/q"
        };
        let label = if self.known {
            format!("{} lines", self.budget)
        } else {
            "unknown size".into()
        };
        let frontier = self
            .history
            .as_ref()
            .map_or(0, |history| history.pages.len() - 1);
        let mut shown = frontier;
        loop {
            writeln!(output, "--More-- ({label}; {keys})").map_err(PagerError::Output)?;
            output.flush().map_err(PagerError::Output)?;
            let action = self.next()?;
            let next = match action {
                Action::Back if shown > 0 => shown - 1,
                Action::Back => {
                    writeln!(output, "--Oldest retained page--").map_err(PagerError::Output)?;
                    continue;
                }
                Action::Page | Action::Line if shown < frontier => shown + 1,
                _ => return Ok(action),
            };
            let page = &self.history.as_ref().unwrap().pages[next];
            output.write_all(page).map_err(PagerError::Output)?;
            shown = next;
        }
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
                    b'b' if self.history.is_some() => return Ok(Action::Back),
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
