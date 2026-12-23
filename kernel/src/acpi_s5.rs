//! `\_S5` as found, still without an AML interpreter
//! (docs/x86-acpi-20261015/S5-AS-FOUND.md).
//!
//! The strict walk in `acpi::s5_sleep_types` stays the first answer: a DSDT
//! it accepts is accepted here with the same values. When it refuses, this
//! module walks the same root terms again but keeps going: a term it cannot
//! bound ends only the TermList it sits in, and every byte the walk does not
//! consume as a root term is searched for definition-shaped occurrences
//! (`NameOp [\ or ^...] _S5_ PackageOp`), each classified by where it lies.
//!
//! A definition is taken only from a root-scope Name term the walk reached
//! (#206 F05: a byte match alone does not establish AML object identity).
//! Every well-formed definition-shaped occurrence in every scanned table
//! must carry the same two values, or the search refuses. A shaped
//! occurrence whose position is not established (after a stop, inside a
//! conditional, a Method or a non-root scope) never supplies values; when
//! it is all there is, the refusal names why. Nothing is evaluated, each
//! table byte is visited a bounded number of times, and no read leaves the
//! slice the caller validated.

use crate::acpi::{self, HEADER_BYTES, S5Error};

/// The most root scopes that may nest; deeper input ends that TermList.
const MAX_DEPTH: usize = 64;
/// Shaped occurrences outside an established root term must be complete
/// packages of this many elements at most (ACPI 6.5 7.4.2: four).
const MAX_ELEMENTS: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    NotFound,
    /// Two well-formed definitions carry different values.
    Disagree,
    /// A root `_S5_` Name whose value is not a Package.
    NotNamePackage,
    PackageLength,
    Elements,
    ElementEncoding,
    Value,
    /// `Name (^_S5_, ...)`: the target scope is not resolved here.
    ParentPath,
    /// `\_S5` is declared as an Alias; the source is not followed.
    Alias,
    /// Only inside If, Else or While: it would need evaluation.
    Conditional,
    /// Only inside a Method body, or `\_S5` is itself a Method.
    Method,
    /// Only inside a non-root Scope, Device, Processor, PowerResource or
    /// ThermalZone: a different object, or a path this scan does not resolve.
    Nested,
    /// A well-formed definition-shaped occurrence at `at` lies after the
    /// walk stopped at `stop` on `opcode`, so nothing establishes that it
    /// is a root term. Offsets include the table header.
    Unestablished {
        opcode: u16,
        stop: usize,
        at: usize,
        types: (u8, u8),
    },
}

impl From<S5Error> for Refusal {
    fn from(error: S5Error) -> Self {
        match error {
            S5Error::NotFound => Self::NotFound,
            S5Error::Ambiguous => Self::Disagree,
            S5Error::NotNamePackage => Self::NotNamePackage,
            S5Error::PackageLength | S5Error::RootIdentity { .. } => Self::PackageLength,
            S5Error::Elements => Self::Elements,
            S5Error::ElementEncoding => Self::ElementEncoding,
            S5Error::Value => Self::Value,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Form {
    /// `acpi::s5_sleep_types` accepted the DSDT: the path taken before
    /// this module existed.
    Strict,
    /// A root-scope Name term reached by the tolerant walk.
    RootTerm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Found {
    pub types: (u8, u8),
    pub form: Form,
    /// 0 for the DSDT, else the 1-based position among the SSDTs searched.
    pub table: usize,
}

/// The served system owns orderly shutdown. Diagnostics and installer
/// verdicts retain their existing endings unless explicitly opted in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerPolicy {
    Halt,
    Strict,
    AllowTolerant,
}

impl PowerPolicy {
    pub fn for_boot(line: &[u8]) -> Self {
        use crate::boot_line::has_option;
        if has_option(line, b"no-poweroff") {
            Self::Halt
        } else if has_option(line, b"acpi-poweroff") {
            Self::AllowTolerant
        } else if has_option(line, b"served") {
            Self::Strict
        } else {
            Self::Halt
        }
    }

    /// Only after the checked FADT and PM1 I/O gates have passed.
    pub fn allows(self, form: Form) -> bool {
        match self {
            Self::Halt => false,
            Self::Strict => form == Form::Strict,
            Self::AllowTolerant => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Position {
    Unwalked,
    Conditional,
    Method,
    Nested,
    /// Buffer, Package, Field list or another Name's value: bytes only.
    Data,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Named {
    Other,
    /// `_S5_`, `\_S5_` or a one-segment multi-name of it, in a root scope.
    Root,
    Parent,
}

fn named(name: &[u8], root: bool) -> Named {
    if root {
        Named::Root
    } else if name.first() == Some(&0x5e) && name.ends_with(b"_S5_") {
        let rest = name.iter().skip_while(|&&b| b == 0x5e).count();
        if rest == 4 || (rest == 6 && name[name.len() - 6..name.len() - 4] == [0x2f, 1]) {
            Named::Parent
        } else {
            Named::Other
        }
    } else {
        Named::Other
    }
}

enum Step {
    Next(usize),
    Enter { terms: usize, end: usize },
}

/// The accumulated search over the DSDT and then the SSDTs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Search {
    table: usize,
    root: Option<((u8, u8), usize)>,
    /// Why the first shaped occurrence after a stop cannot be used.
    unwalked: Option<Refusal>,
    first: Option<(u8, u8)>,
    disagree: bool,
    refusal: Option<Refusal>,
    conditional: bool,
    method: bool,
    /// A Method named `_S5_` was seen anywhere in a scanned table: a walked
    /// root `Method (\_S5)`, or Method-shaped bytes outside data. With
    /// one, no Name can be shown to be the object `\_S5` resolves to.
    method_s5: bool,
    nested: bool,
    /// Where the walk of the current table first stopped.
    stop: Option<(u16, usize)>,
}

pub enum Dsdt {
    Found(Found),
    Refused(Refusal),
    /// Nothing in the DSDT; feed the SSDTs, then `finish`.
    Search(Search),
}

/// The DSDT decision. `Search` is returned only when the DSDT holds no
/// definition-shaped occurrence at all.
pub fn dsdt(table: &[u8]) -> Dsdt {
    if let Ok(types) = acpi::s5_sleep_types(table) {
        return Dsdt::Found(Found {
            types,
            form: Form::Strict,
            table: 0,
        });
    }
    let mut search = Search::new();
    search.scan(table);
    match search.finish() {
        Ok(found) => Dsdt::Found(found),
        Err(Refusal::NotFound) => Dsdt::Search(search),
        Err(refusal) => Dsdt::Refused(refusal),
    }
}

/// The whole decision over the DSDT and every SSDT the root lists. The
/// DSDT decides when it holds a definition (`dsdt`), but every SSDT is
/// still read for a Method named `_S5_`: one in any table refuses, whichever
/// table supplied the Name, since without loading the namespace nothing
/// shows which object `\_S5` names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    /// `Ok(found)` or `Err(refusal)` when the DSDT decided.
    dsdt: Option<Result<Found, Refusal>>,
    search: Search,
}

impl Decision {
    pub fn new(table: &[u8]) -> Self {
        match dsdt(table) {
            Dsdt::Found(found) => Self {
                dsdt: Some(Ok(found)),
                search: Search::new(),
            },
            Dsdt::Refused(refusal) => Self {
                dsdt: Some(Err(refusal)),
                search: Search::new(),
            },
            Dsdt::Search(search) => Self { dsdt: None, search },
        }
    }

    /// Whether the DSDT left the answer to the SSDTs.
    pub fn searching(&self) -> bool {
        self.dsdt.is_none()
    }

    /// Adds one validated SSDT. When the DSDT decided, it is scanned only
    /// for a Method named `_S5_`; its Names supply nothing.
    pub fn ssdt(&mut self, table: &[u8]) {
        match self.dsdt {
            None => self.search.ssdt(table),
            Some(_) => {
                let mut scan = Search::new();
                scan.scan(table);
                self.search.method_s5 |= scan.method_s5;
            }
        }
    }

    pub fn finish(&self) -> Result<Found, Refusal> {
        match self.dsdt {
            None => self.search.finish(),
            Some(Err(refusal)) => Err(refusal),
            Some(Ok(_))
                if self.search.method_s5 && !cfg!(absd_mutant_acpi_s5_ssdt_method_ignored) =>
            {
                Err(Refusal::Method)
            }
            Some(Ok(found)) => Ok(found),
        }
    }
}

impl Search {
    const fn new() -> Self {
        Self {
            table: 0,
            root: None,
            unwalked: None,
            first: None,
            disagree: false,
            refusal: None,
            conditional: false,
            method: false,
            method_s5: false,
            nested: false,
            stop: None,
        }
    }

    /// Adds one validated SSDT. Every SSDT is scanned, so that definitions
    /// in two of them must agree.
    pub fn ssdt(&mut self, table: &[u8]) {
        self.scan(table);
    }

    pub fn finish(&self) -> Result<Found, Refusal> {
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }
        if self.disagree {
            return Err(Refusal::Disagree);
        }
        // Checked before any Name is taken: `Method (\_S5)` next to
        // `Name (\_S5, Package)` is a namespace this search cannot resolve.
        if self.method_s5 && !cfg!(absd_mutant_acpi_s5_method_ignored) {
            return Err(Refusal::Method);
        }
        if let Some((types, table)) = self.root {
            return Ok(Found {
                types,
                form: Form::RootTerm,
                table,
            });
        }
        Err(if let Some(unestablished) = self.unwalked {
            unestablished
        } else if self.conditional {
            Refusal::Conditional
        } else if self.method {
            Refusal::Method
        } else if self.nested {
            Refusal::Nested
        } else {
            Refusal::NotFound
        })
    }

    fn scan(&mut self, table: &[u8]) {
        let index = self.table;
        self.table += 1;
        self.stop = None;
        let Some(body) = table.get(HEADER_BYTES..) else {
            return;
        };
        let mut ends = [0usize; MAX_DEPTH];
        let mut depth = 0;
        let mut end = body.len();
        let mut cursor = 0;
        while cursor < body.len() {
            if cursor == end {
                depth -= 1;
                end = ends[depth];
                continue;
            }
            // No operand may read past the TermList it belongs to.
            let list = &body[..end];
            match self.term(list, cursor, index) {
                Ok(Step::Next(next)) => cursor = next,
                Ok(Step::Enter { terms, end: inner }) if depth < MAX_DEPTH => {
                    ends[depth] = end;
                    depth += 1;
                    end = inner;
                    cursor = terms;
                }
                Ok(Step::Enter { .. }) => {
                    self.stopped(list, cursor, (0x10, HEADER_BYTES + cursor));
                    cursor = end;
                }
                Err(error) => {
                    let at = match error {
                        S5Error::RootIdentity { opcode, offset } => (opcode, offset),
                        _ => {
                            let first = u16::from(list[cursor]);
                            let opcode = match list.get(cursor + 1) {
                                Some(&second) if first == 0x5b => 0x5b00 | u16::from(second),
                                _ => first,
                            };
                            (opcode, HEADER_BYTES + cursor)
                        }
                    };
                    self.stopped(list, cursor, at);
                    cursor = end;
                }
            }
        }
    }

    /// The rest of this TermList is not walked; search it as unwalked.
    fn stopped(&mut self, list: &[u8], cursor: usize, at: (u16, usize)) {
        self.stop.get_or_insert(at);
        self.region(list, cursor, list.len(), Position::Unwalked);
    }

    /// One root-scope term at `at`, with the same encodings the strict walk
    /// knows. An error ends the TermList; it is never a refusal by itself.
    fn term(&mut self, list: &[u8], at: usize, index: usize) -> Result<Step, S5Error> {
        let (opcode, after) = acpi::aml_opcode(list, at)?;
        let next = match opcode {
            0x08 => {
                let (value, root) = acpi::aml_name(list, after)?;
                match named(&list[after..value], root) {
                    Named::Root => {
                        if list.get(value) != Some(&0x12) {
                            self.refuse(Refusal::NotNamePackage);
                        } else {
                            match acpi::s5_package(list, value + 1) {
                                Ok(types) => {
                                    self.agree(types);
                                    self.root.get_or_insert((types, index));
                                }
                                Err(error) => self.refuse(error.into()),
                            }
                        }
                        acpi::aml_data_end(list, value)?
                    }
                    Named::Parent => {
                        self.refuse(Refusal::ParentPath);
                        acpi::aml_data_end(list, value)?
                    }
                    Named::Other => {
                        let end = acpi::aml_data_end(list, value)?;
                        self.region(list, value, end, Position::Data);
                        end
                    }
                }
            }
            0x06 => {
                let (second, _) = acpi::aml_name(list, after)?;
                let (end, root) = acpi::aml_name(list, second)?;
                if named(&list[second..end], root) != Named::Other {
                    self.refuse(Refusal::Alias);
                }
                end
            }
            0x10 => {
                let (name, end) = acpi::aml_package(list, after)?;
                let (terms, _) = acpi::aml_name(&list[..end], name)?;
                if &list[name..terms] == b"\\\0" {
                    return Ok(Step::Enter { terms, end });
                }
                self.region(list, terms, end, Position::Nested);
                end
            }
            0x14 => {
                let (name, end) = acpi::aml_package(list, after)?;
                // The strict walk never reads a Method's name; a name this
                // reader cannot parse leaves the whole body opaque.
                let body = match acpi::aml_name(&list[..end], name) {
                    Ok((body, root)) => {
                        if named(&list[name..body], root) != Named::Other {
                            self.method = true;
                            self.method_s5 = true;
                        }
                        body
                    }
                    Err(_) => name,
                };
                self.region(list, body, end, Position::Method);
                end
            }
            0xa0..=0xa2 => {
                let (body, end) = acpi::aml_package(list, after)?;
                self.region(list, body, end, Position::Conditional);
                end
            }
            0x5b82..=0x5b85 => {
                let (body, end) = acpi::aml_package(list, after)?;
                self.region(list, body, end, Position::Nested);
                end
            }
            0x11..=0x13 | 0x5b81 | 0x5b86 | 0x5b87 => {
                let (body, end) = acpi::aml_package(list, after)?;
                self.region(list, body, end, Position::Data);
                end
            }
            0x5b80 => {
                let (space, _) = acpi::aml_name(list, after)?;
                let offset = acpi::aml_fixed_end(list, space, 1)?;
                let length = acpi::aml_integer_or_name_end(list, offset)?;
                acpi::aml_integer_or_name_end(list, length)?
            }
            0x15 | 0x5b01 | 0x5b02 => {
                let (end, _) = acpi::aml_name(list, after)?;
                let bytes = match opcode {
                    0x15 => 2,
                    0x5b01 => 1,
                    _ => 0,
                };
                acpi::aml_fixed_end(list, end, bytes)?
            }
            0xa3 => after,
            _ => return Err(acpi::aml_identity_error(list, at)),
        };
        Ok(Step::Next(next))
    }

    /// Searches `bytes[start..end]`, which the walk does not consume as
    /// root terms, for `NameOp [\ | ^...] _S5_ PackageOp`. The NameOp and
    /// the whole package must lie inside the region.
    fn region(&mut self, bytes: &[u8], start: usize, end: usize, position: Position) {
        let window = &bytes[..end];
        if !window[start..].windows(4).any(|w| w == b"_S5_") {
            return;
        }
        // Every MethodOp and NameOp byte is tried: each NameString form is
        // decoded (`name_path`), so no prefix encoding hides a `_S5_`.
        for op in start..end {
            let (method, name_at) = match window[op] {
                0x14 if position != Position::Data => match window.get(op + 1) {
                    Some(&lead) => (true, op + 2 + usize::from(lead >> 6)),
                    None => continue,
                },
                0x08 => (false, op + 1),
                _ => continue,
            };
            let Some(path) = name_path(window, name_at) else {
                continue;
            };
            if !path.single_s5 {
                continue;
            }
            if method {
                self.method_s5 = true;
                self.method = true;
                continue;
            }
            if window.get(path.end) != Some(&0x12) {
                continue;
            }
            let shaped = if path.parents > 0 {
                Err(Refusal::ParentPath)
            } else {
                complete_package(window, path.end + 1)
            };
            match (shaped, position) {
                (_, Position::Data) if shaped.is_err() => {}
                (Ok(types), _) => {
                    self.agree(types);
                    match position {
                        Position::Unwalked => {
                            let (opcode, stop) = self.stop.unwrap_or((0, 0));
                            self.unwalked.get_or_insert(Refusal::Unestablished {
                                opcode,
                                stop,
                                at: HEADER_BYTES + op,
                                types,
                            });
                        }
                        Position::Conditional => self.conditional = true,
                        Position::Method => self.method = true,
                        Position::Nested => self.nested = true,
                        Position::Data => {}
                    }
                }
                (Err(refusal), Position::Unwalked) => {
                    self.unwalked.get_or_insert(refusal);
                }
                (Err(_), Position::Conditional) => self.conditional = true,
                (Err(_), Position::Method) => self.method = true,
                (Err(_), _) => self.nested = true,
            }
        }
    }

    fn agree(&mut self, types: (u8, u8)) {
        if *self.first.get_or_insert(types) != types {
            self.disagree = true;
        }
    }

    fn refuse(&mut self, refusal: Refusal) {
        self.refusal.get_or_insert(refusal);
    }
}

/// A NameString decoded where the walk does not parse.
struct NamePath {
    end: usize,
    /// `^` prefixes; zero with the root prefix.
    parents: usize,
    /// Exactly one segment, `_S5_`.
    single_s5: bool,
}

/// Decodes the NameString at `at` in every form the grammar has: root
/// prefix `\` or parent prefixes `^...`, then a NameSeg, DualNamePrefix,
/// MultiNamePrefix with any segment count (1 included) or NullName. The
/// scope around unparsed bytes is not known, so a path is compared by its
/// segments: one segment `_S5_` may be `\_S5` (it is when rooted, and `^`
/// can climb to the root), any other count cannot be.
fn name_path(bytes: &[u8], start: usize) -> Option<NamePath> {
    let mut at = start;
    let mut parents = 0;
    if bytes.get(at) == Some(&0x5c) {
        at += 1;
    } else {
        while bytes.get(at) == Some(&0x5e) {
            parents += 1;
            at += 1;
        }
    }
    let prefixed = !cfg!(absd_mutant_acpi_s5_prefix_forms);
    let segments = match *bytes.get(at)? {
        0x00 => {
            return Some(NamePath {
                end: at + 1,
                parents,
                single_s5: false,
            });
        }
        0x2e if prefixed => {
            at += 1;
            2
        }
        0x2f if prefixed => {
            let count = usize::from(*bytes.get(at + 1)?);
            if count == 0 {
                return None;
            }
            at += 2;
            count
        }
        _ => 1,
    };
    let end = at.checked_add(segments * 4)?;
    let names = bytes.get(at..end)?;
    for (i, &byte) in names.iter().enumerate() {
        if !(byte == b'_' || byte.is_ascii_uppercase() || (i % 4 != 0 && byte.is_ascii_digit())) {
            return None;
        }
    }
    Some(NamePath {
        end,
        parents,
        single_s5: names == b"_S5_",
    })
}

/// A Package of two to four integer constants that fills its PkgLength
/// exactly, starting at the PkgLength byte; the first two are the result.
fn complete_package(bytes: &[u8], start: usize) -> Result<(u8, u8), Refusal> {
    let (payload, end) = acpi::aml_package(bytes, start)?;
    let package = &bytes[payload..end];
    let declared = *package.first().ok_or(Refusal::PackageLength)?;
    if !(2..=MAX_ELEMENTS).contains(&declared) {
        return Err(Refusal::Elements);
    }
    let mut values = [0u8; 2];
    let mut count = 0u8;
    let mut cursor = 1;
    while cursor < package.len() {
        let size = match package[cursor] {
            0x00 | 0x01 => 1,
            0x0a => 2,
            0x0b => 3,
            0x0c => 5,
            0x0e => 9,
            _ => return Err(Refusal::ElementEncoding),
        };
        let operand = package
            .get(cursor + 1..cursor + size)
            .ok_or(Refusal::PackageLength)?;
        let number = if size == 1 {
            u64::from(package[cursor])
        } else {
            operand
                .iter()
                .rev()
                .fold(0u64, |value, &byte| (value << 8) | u64::from(byte))
        };
        if let Some(slot) = values.get_mut(usize::from(count)) {
            *slot = u8::try_from(number)
                .ok()
                .filter(|&value| value <= 7)
                .ok_or(Refusal::Value)?;
        }
        count += 1;
        if count > declared {
            return Err(Refusal::Elements);
        }
        cursor += size;
    }
    if count < 2 {
        return Err(Refusal::Elements);
    }
    Ok((values[0], values[1]))
}

#[cfg(test)]
mod tests;
