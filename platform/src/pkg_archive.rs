use flate2::Crc;
use flate2::bufread::DeflateDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, Write};
use std::path::Path;

pub const MANIFEST: &str = "absd-package.toml";
const CHUNK: usize = 16 << 10;
const MAX_TAR_PADDING: usize = 20 * 512;
const MAX_GZIP_TEXT: usize = u16::MAX as usize;
pub const MAX_MANIFEST: usize = 32 << 10;
pub const MAX_ENTRIES: usize = 128;
const TAR_BLOCK: usize = 512;

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn hex_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn component(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

fn package_path(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("root")
        && (1..=5).contains(&parts.clone().count())
        && path.len() <= 200
        && parts.all(component)
}

pub fn bounded(input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("package input exceeds its size limit"));
    }
    Ok(bytes)
}

fn declared(text: &str) -> bool {
    !text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Authority {
    StdioOnly,
    ReplaceFile,
    Graphical,
    None,
}

impl Authority {
    pub fn binding(self) -> (&'static str, &'static str) {
        match self {
            Self::None => ("data", "none"),
            Self::Graphical => ("static-absd-foreground", "graphical"),
            Self::StdioOnly => ("static-absd-stdio", "stdio-only"),
            Self::ReplaceFile => ("static-absd-fsd", "replace-file"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[default]
    Program,
    Data,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataBinding {
    pub package: String,
    pub path: String,
    pub argument: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    format: u32,
    pub name: String,
    pub version: String,
    target: String,
    profile: String,
    #[serde(default)]
    pub kind: Kind,
    #[serde(default)]
    pub entrypoint: String,
    pub data: Option<DataBinding>,
    pub release: String,
    kernel_abi: u32,
    app_abi: u32,
    c_abi: u32,
    pub fsd_protocol: u32,
    pub fs_format: u32,
    provider: String,
    pub authority: Authority,
    publisher: String,
    pub source: String,
    receipt: String,
    pub receipt_sha256: String,
    pub toolchain: String,
    pub restricted_input: bool,
    pub files: BTreeMap<String, String>,
}

fn nesting_within(value: &toml::Value, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    match value {
        toml::Value::Table(table) => table.values().all(|value| nesting_within(value, depth + 1)),
        toml::Value::Array(array) => array.iter().all(|value| nesting_within(value, depth + 1)),
        _ => true,
    }
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_MANIFEST {
            return Err(invalid("manifest too large"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("manifest is not UTF-8"))?;
        let value: toml::Value =
            toml::from_str(text).map_err(|_| invalid("malformed or duplicate TOML"))?;
        if !nesting_within(&value, 0) {
            return Err(invalid("manifest nesting is too deep"));
        }
        let parsed: Self =
            toml::from_str(text).map_err(|_| invalid("malformed or unknown manifest fields"))?;
        if parsed.format != 1
            || !component(&parsed.name)
            || !component(&parsed.version)
            || !component(&parsed.release)
            || !declared(&parsed.source)
            || !declared(&parsed.toolchain)
            || parsed.files.len() >= MAX_ENTRIES
            || !parsed
                .files
                .iter()
                .all(|(path, id)| package_path(path) && hex_id(id))
            || !package_path(&parsed.receipt)
            || !parsed.files.contains_key(&parsed.receipt)
            || !hex_id(&parsed.receipt_sha256)
        {
            return Err(invalid("invalid package metadata or file list"));
        }
        let role_ok = match parsed.kind {
            Kind::Program => {
                parsed.entrypoint.starts_with("root/bin/")
                    && parsed.files.contains_key(&parsed.entrypoint)
                    && parsed.authority != Authority::None
                    && parsed.data.as_ref().is_none_or(|data| {
                        parsed.authority == Authority::Graphical
                            && component(&data.package)
                            && data.package != parsed.name
                            && data.path.starts_with("root/data/")
                            && package_path(&data.path)
                            && declared(&data.argument)
                            && data.argument.starts_with('-')
                            && hex_id(&data.sha256)
                    })
            }
            Kind::Data => {
                parsed.entrypoint.is_empty()
                    && parsed.authority == Authority::None
                    && parsed.data.is_none()
                    && parsed
                        .files
                        .keys()
                        .any(|name| name.starts_with("root/data/"))
                    && parsed.files.keys().all(|name| {
                        name == &parsed.receipt
                            || name.starts_with("root/data/")
                            || name.starts_with("root/licenses/")
                    })
            }
        };
        if !role_ok {
            return Err(invalid(
                "invalid package artifact kind, entry point or data binding",
            ));
        }
        if parsed.target != "x86_64-unknown-absd"
            || parsed.profile != "operator"
            || parsed.kernel_abi != absd_release::KERNEL_ABI
            || parsed.app_abi != absd_release::APP_ABI
            || parsed.c_abi != 2
            || parsed.provider != parsed.authority.binding().0
            || (matches!(
                parsed.authority,
                Authority::ReplaceFile | Authority::Graphical
            ) && parsed.fsd_protocol != absd_release::FSD_PROTOCOL)
            || parsed.publisher != "unauthenticated"
        {
            return Err(invalid(
                "package requires a different target, ABI, provider, or authority",
            ));
        }
        Ok(parsed)
    }

    pub fn read_metadata(directory: &Path, expected: &str) -> io::Result<Self> {
        let bytes = read_file(&directory.join(MANIFEST), MAX_MANIFEST)?;
        if digest(&bytes) != expected {
            return Err(invalid("stored package manifest identity changed"));
        }
        Self::parse(&bytes)
    }

    pub fn readback(directory: &Path, expected: &str) -> io::Result<Self> {
        let parsed = Self::read_metadata(directory, expected)?;
        let actual = inventory(directory)?;
        let mut expected_files = parsed.files.keys().cloned().collect::<BTreeSet<_>>();
        expected_files.insert(MANIFEST.to_owned());
        if actual != expected_files {
            return Err(invalid("stored package file set changed"));
        }
        for (name, id) in &parsed.files {
            let mut file = open_file(&directory.join(name))?;
            let length = file.metadata()?.len();
            let mode = parsed.mode(name);
            let summary = summarize(&mut file, length, mode, &mut io::sink())?;
            parsed.check_member(name, &summary, id)?;
        }
        Ok(parsed)
    }

    fn mode(&self, name: &str) -> usize {
        if name == self.entrypoint {
            0o755
        } else {
            0o644
        }
    }

    fn check_member(&self, name: &str, member: &Member, id: &str) -> io::Result<()> {
        if member.mode != self.mode(name) {
            return Err(invalid("unexpected payload file mode"));
        }
        if member.sha256 != id {
            return Err(invalid(format!("file digest mismatch: {name}")));
        }
        if name == self.receipt && member.sha256 != self.receipt_sha256 {
            return Err(invalid(
                "declared receipt identity differs from ARTIFACT.json",
            ));
        }
        if member.mode == 0o755 && !member.elf {
            return Err(invalid(
                "entry point is not a static ABSD x86-64 executable",
            ));
        }
        if self.kind == Kind::Data && member.elf_magic {
            return Err(invalid("data package contains an ELF object"));
        }
        Ok(())
    }
}

fn inventory(root: &Path) -> io::Result<BTreeSet<String>> {
    fn walk(
        root: &Path,
        current: &Path,
        depth: usize,
        files: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        if depth > 6 {
            return Err(invalid("stored package tree is too deep"));
        }
        for entry in std::fs::read_dir(current)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                walk(root, &path, depth + 1, files)?;
            } else if kind.is_file() {
                files.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            } else {
                return Err(invalid("stored package contains a non-regular object"));
            }
        }
        Ok(())
    }
    let mut files = BTreeSet::new();
    walk(root, root, 0, &mut files)?;
    Ok(files)
}

fn open_file(path: &Path) -> io::Result<File> {
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(invalid("expected a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular file"));
    }
    Ok(file)
}

pub fn read_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    bounded(open_file(path)?, limit)
}

pub fn digest_file(path: &Path) -> io::Result<String> {
    let mut file = open_file(path)?;
    let length = file.metadata()?.len();
    Ok(summarize(&mut file, length, 0o644, &mut io::sink())?.sha256)
}

fn number(bytes: &[u8], offset: usize, length: usize) -> u64 {
    let mut word = [0; 8];
    word[..length].copy_from_slice(&bytes[offset..offset + length]);
    u64::from_le_bytes(word)
}

fn elf_table(header: &[u8], length: u64) -> Option<(u64, usize)> {
    if header.len() != 64
        || !header.starts_with(b"\x7fELF\x02\x01\x01")
        || number(header, 16, 2) != 2
        || number(header, 18, 2) != 62
        || number(header, 20, 4) != 1
        || number(header, 52, 2) != 64
        || number(header, 54, 2) != 56
    {
        return None;
    }
    let offset = number(header, 32, 8);
    let count = number(header, 56, 2);
    if offset < 64 || !(1..=8).contains(&count) || offset.checked_add(56 * count)? > length {
        return None;
    }
    Some((offset, (56 * count) as usize))
}

fn elf_loads(header: &[u8], table: &[u8], length: u64) -> Option<bool> {
    let entry = number(header, 24, 8);
    let mut executable_entry = false;
    for load in table.chunks_exact(56) {
        let kind = number(load, 0, 4);
        if kind == 0 {
            continue;
        }
        let flags = number(load, 4, 4);
        let offset = number(load, 8, 8);
        let address = number(load, 16, 8);
        let file_size = number(load, 32, 8);
        let mem_size = number(load, 40, 8);
        if kind != 1
            || flags & !7 != 0
            || flags & 3 == 3
            || mem_size == 0
            || file_size > mem_size
            || offset.checked_add(file_size)? > length
            || !address.is_multiple_of(4096)
            || address < 0x80_0040_0000
            || address.checked_add(mem_size)? > 0x80_0400_0000
        {
            return None;
        }
        executable_entry |= flags & 1 != 0 && (address..address + file_size).contains(&entry);
    }
    Some(executable_entry)
}

#[derive(Debug, PartialEq, Eq)]
struct Member {
    length: u64,
    mode: usize,
    sha256: String,
    elf: bool,
    elf_magic: bool,
}

fn summarize(
    input: &mut impl Read,
    length: u64,
    mode: usize,
    output: &mut impl Write,
) -> io::Result<Member> {
    let mut hash = Sha256::new();
    let mut buffer = [0; CHUNK];
    let mut header = [0; 64];
    let header = &mut header[..length.min(64) as usize];
    input.read_exact(header)?;
    hash.update(&*header);
    output.write_all(header)?;
    let table = (mode == 0o755).then(|| elf_table(header, length)).flatten();
    let mut loads = [0; 56 * 8];
    let mut offset = header.len() as u64;
    while offset < length {
        let count = (length - offset).min(CHUNK as u64) as usize;
        let chunk = &mut buffer[..count];
        input.read_exact(chunk)?;
        hash.update(&*chunk);
        output.write_all(chunk)?;
        let end = offset + count as u64;
        if let Some((at, count)) = table {
            let start = at.max(offset);
            let stop = (at + count as u64).min(end);
            if start < stop {
                loads[(start - at) as usize..(stop - at) as usize]
                    .copy_from_slice(&chunk[(start - offset) as usize..(stop - offset) as usize]);
            }
        }
        offset = end;
    }
    Ok(Member {
        length,
        mode,
        sha256: format!("{:x}", hash.finalize()),
        elf: table
            .is_some_and(|(_, count)| elf_loads(header, &loads[..count], length) == Some(true)),
        elf_magic: header.starts_with(b"\x7fELF"),
    })
}

pub struct Archive {
    source: File,
    expected: String,
    pub manifest_bytes: Vec<u8>,
    members: BTreeMap<String, Member>,
}

impl Archive {
    pub fn open(path: &Path, expected: &str, limit: Option<u64>) -> io::Result<Self> {
        if !hex_id(expected) {
            return Err(invalid("package transfer SHA-256 mismatch"));
        }
        let mut source = open_file(path)?;
        let (manifest_bytes, members) = scan(&mut source, expected, limit, None)?;
        Ok(Self {
            source,
            expected: expected.to_owned(),
            manifest_bytes,
            members,
        })
    }

    pub fn files(&self) -> impl Iterator<Item = (&str, u64)> {
        self.members
            .iter()
            .map(|(path, member)| (path.as_str(), member.length))
    }

    pub fn extract(&mut self, stage: &Path) -> io::Result<()> {
        self.source.rewind()?;
        let (manifest, members) = scan(
            &mut self.source,
            &self.expected,
            None,
            Some((stage, &self.members)),
        )?;
        if manifest != self.manifest_bytes || members != self.members {
            return Err(invalid("package transfer changed after admission"));
        }
        Ok(())
    }
}

struct HashReader<'a> {
    file: &'a mut File,
    sum: Sha256,
}

impl Read for HashReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(buffer)?;
        self.sum.update(&buffer[..count]);
        Ok(count)
    }
}

struct CheckedInflate<R> {
    deflate: DeflateDecoder<R>,
    crc: Crc,
}

impl<R: io::BufRead> Read for CheckedInflate<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self
            .deflate
            .read(buffer)
            .map_err(|error| invalid(format!("invalid deflate stream: {error}")))?;
        self.crc.update(&buffer[..count]);
        Ok(count)
    }
}

fn scan(
    source: &mut File,
    expected: &str,
    limit: Option<u64>,
    stage: Option<(&Path, &BTreeMap<String, Member>)>,
) -> io::Result<(Vec<u8>, BTreeMap<String, Member>)> {
    use std::io::BufRead;
    let mut compressed = BufReader::new(HashReader {
        file: source,
        sum: Sha256::new(),
    });
    read_gzip_header(&mut compressed)?;
    let deflate = DeflateDecoder::new(compressed);
    let mut input = CheckedInflate {
        deflate,
        crc: Crc::new(),
    };
    let mut manifest_bytes = None;
    let mut members = BTreeMap::new();
    let mut header = [0; TAR_BLOCK];
    let mut bytes = 0u64;
    loop {
        input.read_exact(&mut header)?;
        if zero(&header) {
            break;
        }
        if members.len() + usize::from(manifest_bytes.is_some()) == MAX_ENTRIES {
            return Err(invalid("too many archive members"));
        }
        let (name, length, mode) = header_fields(&header)?;
        bytes = bytes
            .checked_add(length)
            .ok_or_else(|| invalid("package size overflow"))?;
        if limit.is_some_and(|limit| bytes > limit) {
            return Err(invalid(
                "package store quota or filesystem headroom exhausted",
            ));
        }
        if name == MANIFEST {
            if length > MAX_MANIFEST as u64 || mode != 0o644 || manifest_bytes.is_some() {
                return Err(invalid("invalid or duplicate package manifest"));
            }
            let mut metadata = vec![0; length as usize];
            input.read_exact(&mut metadata)?;
            manifest_bytes = Some(metadata);
        } else {
            if members.contains_key(&name) {
                return Err(invalid("duplicate archive member"));
            }
            let member = if let Some((directory, reserved)) = stage {
                if reserved
                    .get(&name)
                    .is_none_or(|m| m.length != length || m.mode != mode)
                {
                    return Err(invalid("package member changed after admission"));
                }
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(directory.join(&name))?;
                let member = summarize(&mut input, length, mode, &mut file)?;
                file.sync_all()?;
                member
            } else {
                summarize(&mut input, length, mode, &mut io::sink())?
            };
            members.insert(name, member);
        }
        let padding = (TAR_BLOCK - length as usize % TAR_BLOCK) % TAR_BLOCK;
        input.read_exact(&mut header[..padding])?;
        if !zero(&header[..padding]) {
            return Err(invalid("malformed member padding"));
        }
    }
    let mut padding = 0;
    loop {
        let count = input.read(&mut header)?;
        if count == 0 {
            break;
        }
        padding += count;
        if padding > MAX_TAR_PADDING || !zero(&header[..count]) {
            return Err(invalid("trailing package data or excessive tar padding"));
        }
    }
    if padding < TAR_BLOCK || !padding.is_multiple_of(TAR_BLOCK) {
        return Err(invalid("missing end-of-archive"));
    }
    let crc = input.crc.sum();
    let amount = input.crc.amount();
    let mut compressed = input.deflate.into_inner();
    let mut footer = [0; 8];
    compressed.read_exact(&mut footer)?;
    if number(&footer, 0, 4) != u64::from(crc) || number(&footer, 4, 4) != u64::from(amount) {
        return Err(invalid("gzip CRC32 or ISIZE mismatch"));
    }
    if !compressed.fill_buf()?.is_empty() {
        return Err(invalid("data follows the single gzip member"));
    }
    if format!("{:x}", compressed.into_inner().sum.finalize()) != expected {
        return Err(invalid("package transfer SHA-256 mismatch"));
    }
    let manifest_bytes = manifest_bytes.ok_or_else(|| invalid("missing package manifest"))?;
    let manifest = Manifest::parse(&manifest_bytes)?;
    if members.keys().ne(manifest.files.keys())
        || members
            .keys()
            .any(|file| members.keys().any(|other| below(other, file)))
    {
        return Err(invalid(
            "archive members differ from the declared file tree",
        ));
    }
    for (name, member) in &members {
        manifest.check_member(name, member, &manifest.files[name])?;
    }
    Ok((manifest_bytes, members))
}

fn gzip_header_bytes(input: &mut impl Read, crc: &mut Crc, bytes: &mut [u8]) -> io::Result<()> {
    input.read_exact(bytes)?;
    crc.update(bytes);
    Ok(())
}

fn read_gzip_header(input: &mut impl Read) -> io::Result<()> {
    let mut crc = Crc::new();
    let mut header = [0; 10];
    gzip_header_bytes(input, &mut crc, &mut header)?;
    if !header.starts_with(b"\x1f\x8b\x08") || header[3] & 0xe0 != 0 {
        return Err(invalid("invalid gzip header"));
    }
    let flags = header[3];
    if flags & 4 != 0 {
        let mut length = [0; 2];
        gzip_header_bytes(input, &mut crc, &mut length)?;
        let mut extra = vec![0; u16::from_le_bytes(length) as usize];
        gzip_header_bytes(input, &mut crc, &mut extra)?;
        let mut left = &extra[..];
        while !left.is_empty() {
            if left.len() < 4 {
                return Err(invalid("malformed gzip FEXTRA subfield"));
            }
            let size = u16::from_le_bytes([left[2], left[3]]) as usize;
            left = left
                .get(4 + size..)
                .ok_or_else(|| invalid("truncated gzip FEXTRA subfield"))?;
        }
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            let mut byte = [0; 1];
            for index in 0..=MAX_GZIP_TEXT {
                gzip_header_bytes(input, &mut crc, &mut byte)?;
                if byte == [0] {
                    break;
                }
                if index == MAX_GZIP_TEXT {
                    return Err(invalid("gzip text field too long"));
                }
            }
        }
    }
    if flags & 2 != 0 {
        let mut expected = [0; 2];
        input.read_exact(&mut expected)?;
        if crc.sum() as u16 != u16::from_le_bytes(expected) {
            return Err(invalid("gzip header CRC mismatch"));
        }
    }
    Ok(())
}

fn below(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

fn field(bytes: &[u8]) -> io::Result<&str> {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    if !zero(&bytes[end..]) {
        return Err(invalid("non-zero bytes after tar field terminator"));
    }
    std::str::from_utf8(&bytes[..end]).map_err(|_| invalid("non-UTF-8 tar field"))
}

fn octal(bytes: &[u8]) -> io::Result<usize> {
    let bytes = bytes.trim_ascii_start();
    let end = bytes
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(bytes.len());
    if end == 0 || !bytes[end..].iter().all(|&b| b == 0 || b == b' ') {
        return Err(invalid("invalid USTAR numeric field"));
    }
    let text =
        std::str::from_utf8(&bytes[..end]).map_err(|_| invalid("invalid USTAR numeric field"))?;
    if !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(invalid("non-octal USTAR numeric field"));
    }
    usize::from_str_radix(text, 8).map_err(|_| invalid("USTAR numeric field overflow"))
}

fn header_fields(header: &[u8]) -> io::Result<(String, u64, usize)> {
    let checksum = header[..148]
        .iter()
        .chain(&header[156..])
        .map(|&b| usize::from(b))
        .sum::<usize>()
        + 8 * 32;
    let mode = octal(&header[100..108])?;
    let length = octal(&header[124..136])?;
    if header[156] != b'0' && header[156] != 0 {
        return Err(invalid(
            "only regular USTAR files are supported; directories are implied",
        ));
    }
    if header[257..265] != *b"ustar\x0000"
        || octal(&header[148..156])? != checksum
        || octal(&header[108..116])? != 0
        || octal(&header[116..124])? != 0
        || !zero(&header[157..257])
        || !zero(&header[265..329])
        || !zero(&header[500..])
        || !matches!(mode, 0o644 | 0o755)
    {
        return Err(invalid("unsupported USTAR header, size or ownership"));
    }
    let leaf = field(&header[..100])?;
    let prefix = field(&header[345..500])?;
    let name = if prefix.is_empty() {
        leaf.to_owned()
    } else {
        format!("{prefix}/{leaf}")
    };
    if !(package_path(&name) || name == MANIFEST) {
        return Err(invalid("archive member outside the package layout"));
    }
    Ok((name, length as u64, mode))
}
