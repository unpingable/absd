//! The single-process Linux foreground profile. Foreign pointers are used
//! only through the current child's request-scoped copy and region APIs.
use crate::devices::{Console, EVENT_BYTES, Framebuffer, Mouse, key_bits, queue_read};
#[cfg(feature = "session-pcm")]
use crate::dsp::{Dsp, PERIOD_BYTES, playback_errno};
use absd_abi::{
    declared_image::{
        Kind, MAX_REGIONS, Mutation, Permissions, REGION_MUTATION_BACK,
        REGION_MUTATION_RANGE_VERSION, REGION_MUTATION_RELEASE, Region,
    },
    foreign::ForeignRequestV3,
};
#[cfg(feature = "session-pcm")]
use absd_runtime::audio::{MAX_BYTES as PCM_MAX_BYTES, Playback};
use absd_runtime::graphics::{Session, Stop};
use absd_user::{
    Child, declared,
    linux_launch::StaticExec,
    linux_syscalls::{
        COPY_PIECE, ChildMemory, Iovec, SupervisedMemory, decode_iovecs, protection_request,
        read_child, seek, write_child, writev,
    },
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

const PAGE: u64 = 4096;
const BAD_FD: i64 = -9;
const INVALID: i64 = -22;
const NO_MEMORY: i64 = -12;
const UNSUPPORTED: i64 = -38;
const FB_BYTES: usize = 640 * 400 * 4;
const FB_PAGES: usize = FB_BYTES.div_ceil(PAGE as usize);
#[cfg(feature = "session-pcm")]
const _: () = assert!(PERIOD_BYTES == PCM_MAX_BYTES);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Tty,
    Fb,
    Input,
    Keyboard,
    Mouse,
    Dsp,
    Granted,
}

struct Descriptor {
    node: Node,
    position: u64,
}

pub struct Granted {
    path: String,
    file: File,
    size: u64,
}

impl Granted {
    pub fn open(path: String) -> Result<Self, String> {
        if !path.starts_with('/')
            || path
                .split('/')
                .skip(1)
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err("read grant requires a normalized absolute file path".into());
        }
        let file = File::open(&path).map_err(|e| e.to_string())?;
        let attr = file.metadata().map_err(|e| e.to_string())?;
        if !attr.is_file() {
            return Err("read grant requires a regular file".into());
        }
        Ok(Self {
            path,
            file,
            size: attr.len(),
        })
    }
}

struct Window {
    index: u64,
    start: u64,
    end: u64,
    next: u64,
}

impl Window {
    fn find(regions: &[Region], kind: Kind) -> Option<Self> {
        let (index, region) = regions
            .iter()
            .enumerate()
            .find(|(_, region)| region.kind == kind)?;
        Some(Self {
            index: index as u64,
            start: region.start,
            end: region.end,
            next: region.start,
        })
    }

    fn change(
        &self,
        child: Child,
        request: &ForeignRequestV3,
        operation: u64,
        start: u64,
        end: u64,
    ) -> Result<(), i64> {
        declared::mutate(
            child,
            &Mutation {
                version: REGION_MUTATION_RANGE_VERSION,
                operation,
                region_index: self.index,
                address: start,
                pages: (end - start) / PAGE,
            },
            request.request_id,
        )
        .map_err(|error| error.code())
    }
}

pub struct Service {
    child: Child,
    executable: String,
    granted: Option<Granted>,
    fds: [Option<Descriptor>; 29],
    console: Console,
    mouse: Mouse,
    #[cfg(feature = "session-pcm")]
    audio: Option<(Dsp, Playback)>,
    frame: Framebuffer,
    frame_bytes: Vec<u8>,
    pixels: Vec<u32>,
    mapping: Option<u64>,
    fb_no_access: [bool; FB_PAGES],
    mappings: Vec<(u64, u64)>,
    release_pending: bool,
    retired: bool,
    next_frame: u64,
    heap: Window,
    program_break: u64,
    anonymous: Window,
    regions: [Region; MAX_REGIONS],
}

impl Service {
    pub fn new(
        child: Child,
        executable: &str,
        granted: Option<Granted>,
        image: &StaticExec<'_>,
        session: &Session,
    ) -> Result<Self, String> {
        let (width, height) = session.size();
        let frame =
            Framebuffer::new(width.min(640), height.min(400)).ok_or("invalid Session geometry")?;
        let heap = Window::find(image.regions(), Kind::Heap).ok_or("missing heap window")?;
        let anonymous =
            Window::find(image.regions(), Kind::Anonymous).ok_or("missing anonymous window")?;
        let mut regions = [Region::EMPTY; MAX_REGIONS];
        regions[..image.regions().len()].copy_from_slice(image.regions());
        Ok(Self {
            child,
            executable: executable.into(),
            granted,
            fds: std::array::from_fn(|_| None),
            console: Console::default(),
            mouse: Mouse::default(),
            #[cfg(feature = "session-pcm")]
            audio: None,
            frame,
            frame_bytes: vec![0; FB_BYTES],
            pixels: vec![0; FB_BYTES / 4],
            mapping: None,
            fb_no_access: [false; FB_PAGES],
            mappings: Vec::new(),
            release_pending: false,
            retired: false,
            next_frame: 0,
            program_break: heap.start,
            heap,
            anonymous,
            regions,
        })
    }

    pub fn input(&mut self, session: &mut Session) -> Result<(), Stop> {
        if self.retired {
            return Ok(());
        }
        for _ in 0..16 {
            let Some(key) = session.try_key()? else { break };
            if self.console.graphics() {
                self.console.key(key.usage, key.pressed, absd_user::time());
            }
        }
        #[cfg(feature = "session-pointer")]
        if self.fds.iter().flatten().any(|fd| fd.node == Node::Mouse)
            && self.mouse.ready_for_sample()
            && let Some(sample) = session.try_pointer()?
        {
            self.mouse.enqueue(sample.dx, sample.dy, sample.buttons);
        }
        Ok(())
    }

    fn present(
        &mut self,
        session: &mut Session,
        request: &ForeignRequestV3,
        memory: &mut impl ChildMemory,
    ) -> Result<(), String> {
        let now = absd_user::time();
        let Some(address) = self.mapping.filter(|_| {
            self.console.graphics() && now >= self.next_frame && !self.fb_no_access.contains(&true)
        }) else {
            return Ok(());
        };
        let count = self.frame.bytes();
        read_child(memory, address, &mut self.frame_bytes[..count])
            .map_err(|e| format!("read frame: {e}"))?;
        for (pixel, bytes) in self
            .pixels
            .iter_mut()
            .zip(self.frame_bytes[..count].chunks_exact(4))
        {
            *pixel = u32::from_le_bytes(bytes.try_into().unwrap()) & 0x00ff_ffff;
        }
        let (width, height) = (self.frame.width, self.frame.height);
        #[cfg(feature = "session-pointer")]
        session
            .present_frame(width, height, &self.pixels[..count / 4])
            .map_err(|stop| format!("present frame: {stop:?}"))?;
        #[cfg(not(feature = "session-pointer"))]
        {
            let (physical_width, physical_height) = session.size();
            let lines = 16_384 / width;
            for y in (0..height).step_by(lines as usize) {
                let h = (height - y).min(lines);
                session
                    .present(
                        (physical_width - width) / 2,
                        (physical_height - height) / 2 + y,
                        width,
                        h,
                        &self.pixels[(y * width) as usize..((y + h) * width) as usize],
                    )
                    .map_err(|stop| format!("present frame: {stop:?}"))?;
            }
        }
        if self.next_frame == 0 {
            eprintln!(
                "LINUX FBDEV PRESENTED pid={} incarnation={} width={width} height={height}",
                request.pid, request.incarnation
            );
        }
        self.next_frame = now.saturating_add(32);
        Ok(())
    }

    pub fn dispatch(
        &mut self,
        session: &mut Session,
        request: &ForeignRequestV3,
        deadline: u64,
    ) -> Result<u64, String> {
        let mut memory = SupervisedMemory::new(self.child.raw(), request.request_id, deadline);
        self.present(session, request, &mut memory)?;
        Ok(self
            .serve(request, &mut memory)
            .unwrap_or_else(|errno| errno as u64))
    }

    pub fn complete(&mut self, session: &mut Session) -> Result<(), Stop> {
        if self.release_pending {
            session.release()?;
            #[cfg(feature = "session-pcm")]
            {
                self.audio = None;
            }
            self.release_pending = false;
            self.retired = true;
        }
        Ok(())
    }

    fn serve(
        &mut self,
        request: &ForeignRequestV3,
        memory: &mut impl ChildMemory,
    ) -> Result<u64, i64> {
        let [a, b, c, d, _, _] = request.args;
        match request.number {
            0 => self.read(memory, a, b, c),
            1 if a == 1 || a == 2 => write_console(memory, a, b, c),
            #[cfg(feature = "session-pcm")]
            1 if self.fd(a)?.node == Node::Dsp => {
                let (dsp, playback) = self.audio.as_ref().ok_or(-19)?;
                dsp.write(memory, b, c, |period| playback.submit(period))
            }
            1 => Err(BAD_FD),
            2 => self.open(memory, a, b),
            3 => {
                let index = fd_index(a)?;
                let descriptor = self.fds[index].take().ok_or(BAD_FD)?;
                #[cfg(feature = "session-pcm")]
                if descriptor.node == Node::Dsp {
                    self.audio = None;
                }
                #[cfg(not(feature = "session-pcm"))]
                let _ = descriptor;
                Ok(0)
            }
            5 => self.stat(memory, a, b),
            7 => self.poll(memory, a, b),
            8 => {
                let size = self.granted.as_ref().map_or(0, |file| file.size);
                let fd = self.fd_mut(a)?;
                if fd.node != Node::Granted {
                    return Err(-29);
                }
                fd.position = seek(fd.position, b as i64, c, size)?;
                Ok(fd.position)
            }
            9 => self.mmap(request),
            10 => self.mprotect(request),
            11 => self.unmap(request, a, b),
            12 => self.brk(request, a),
            13 | 14 => Err(UNSUPPORTED),
            16 => self.ioctl(memory, a, b, c),
            20 if a == 1 || a == 2 => {
                let mut table = [0; 256];
                let mut segments = [Iovec::EMPTY; 16];
                let count = decode_iovecs(memory, b, c, &mut table, &mut segments)?;
                let mut scratch = Box::new([0; COPY_PIECE]);
                writev(memory, &segments[..count], &mut scratch, |data| {
                    console_write(a, data)
                })
            }
            20 => Err(BAD_FD),
            35 => nanosleep(memory, a, false, 0),
            39 | 186 | 218 => Ok(request.pid),
            83 => {
                let path = path_at(memory, a)?;
                if path == b"." || path == b"/" {
                    Err(-17)
                } else {
                    Err(-30)
                }
            }
            96 => clock(memory, a, true),
            102 | 104 | 107 | 108 => Ok(1000),
            158 if a == 0x1002 => {
                declared::set_supervised_thread_pointer(self.child, b, request.request_id)
                    .map(|()| 0)
                    .map_err(|error| error.code())
            }
            217 => {
                let fd = self.fd_mut(a)?;
                if fd.node != Node::Input {
                    return Err(-20);
                }
                if fd.position != 0 {
                    return Ok(0);
                }
                let mut record = [0; 32];
                record[..8].copy_from_slice(&2_u64.to_le_bytes());
                record[8..16].copy_from_slice(&1_u64.to_le_bytes());
                record[16..18].copy_from_slice(&32_u16.to_le_bytes());
                record[18] = 2; // DT_CHR
                record[19..25].copy_from_slice(b"event0");
                if c < record.len() as u64 {
                    return Err(INVALID);
                }
                write_child(memory, b, &record)?;
                fd.position = 1;
                Ok(record.len() as u64)
            }
            228 if a <= 1 => clock(memory, b, false),
            230 if a <= 1 => nanosleep(memory, c, b == 1, b),
            257 if a as i32 == -100 => self.open(memory, b, c),
            262 if d == 0x1000 && path_at(memory, b)?.is_empty() => self.stat(memory, a, c),
            262 => {
                let path = path_at(memory, b)?;
                let node = self.node(&path)?;
                self.stat_node(memory, Some(node), c)
            }
            267 if a as i32 == -100 && path_at(memory, b)? == b"/proc/self/exe" => {
                let bytes = self.executable.as_bytes();
                let len = bytes.len().min(d as usize);
                if len == 0 {
                    return Err(INVALID);
                }
                write_child(memory, c, &bytes[..len])?;
                Ok(len as u64)
            }
            273 if b == 24 => Ok(0), // Single thread, process-private futexes only.
            302 if a == 0 && b == 3 && c == 0 && d != 0 => {
                let mut record = [0xff; 16];
                record[..8]
                    .copy_from_slice(&(absd_user::linux_stack::STACK_BYTES as u64).to_le_bytes());
                write_child(memory, d, &record)?;
                Ok(0)
            }
            318 if c <= 1 => {
                let bytes = absd_user::random::ChildRandom::new()
                    .next_child()
                    .map_err(|_| -5)?;
                let length = b.min(bytes.len() as u64) as usize;
                write_child(memory, a, &bytes[..length])?;
                Ok(length as u64)
            }
            _ => Err(UNSUPPORTED),
        }
    }

    fn node(&self, path: &[u8]) -> Result<Node, i64> {
        match path {
            b"/dev/tty0" | b"/dev/tty" => Ok(Node::Tty),
            b"/dev/fb0" => Ok(Node::Fb),
            b"/dev/input" | b"/dev/input/" => Ok(Node::Input),
            b"/dev/input/event0" => Ok(Node::Keyboard),
            b"/dev/input/mice" if cfg!(feature = "session-pointer") => Ok(Node::Mouse),
            b"/dev/dsp" if cfg!(feature = "session-pcm") && !self.retired => Ok(Node::Dsp),
            b"/dev/input/mice" | b"/dev/dsp" => Err(-19),
            _ if self
                .granted
                .as_ref()
                .is_some_and(|grant| grant.path.as_bytes() == path) =>
            {
                Ok(Node::Granted)
            }
            _ => Err(-2),
        }
    }

    fn open(
        &mut self,
        memory: &mut impl ChildMemory,
        address: u64,
        flags: u64,
    ) -> Result<u64, i64> {
        let node = self.node(&path_at(memory, address)?)?;
        if flags & !(3 | 0x800 | 0x8000 | 0x10000 | 0x80000 | 0x100) != 0 || flags & 3 == 3 {
            return Err(INVALID);
        }
        if flags & 0x10000 != 0 && node != Node::Input {
            return Err(-20);
        }
        let access = flags & 3;
        if (node == Node::Dsp && access != 1)
            || (access != 0 && !matches!(node, Node::Tty | Node::Fb | Node::Dsp))
        {
            return Err(-13);
        }
        let index = self.fds.iter().position(Option::is_none).ok_or(-24)?;
        if node == Node::Dsp {
            #[cfg(feature = "session-pcm")]
            {
                if self.audio.is_some() {
                    return Err(-16);
                }
                let playback = Playback::current().map_err(playback_errno)?;
                self.audio = Some((Dsp::default(), playback));
            }
        }
        self.fds[index] = Some(Descriptor { node, position: 0 });
        Ok(index as u64 + 3)
    }

    fn fd_mut(&mut self, fd: u64) -> Result<&mut Descriptor, i64> {
        self.fds[fd_index(fd)?].as_mut().ok_or(BAD_FD)
    }

    fn fd(&self, fd: u64) -> Result<&Descriptor, i64> {
        self.fds[fd_index(fd)?].as_ref().ok_or(BAD_FD)
    }

    fn stat(&self, memory: &mut impl ChildMemory, fd: u64, address: u64) -> Result<u64, i64> {
        let node = if fd < 3 {
            None
        } else {
            Some(self.fd(fd)?.node)
        };
        self.stat_node(memory, node, address)
    }

    fn stat_node(
        &self,
        memory: &mut impl ChildMemory,
        node: Option<Node>,
        address: u64,
    ) -> Result<u64, i64> {
        let mut stat = [0_u8; 144];
        let (kind, size) = match node {
            Some(Node::Input) => (0o040555_u32, 0),
            Some(Node::Granted) => (0o100444, self.granted.as_ref().ok_or(BAD_FD)?.size),
            Some(Node::Dsp) => (0o020220, 0),
            None => (0o020666, 0),
            _ => (0o020660, 0),
        };
        stat[16..24].copy_from_slice(&1_u64.to_le_bytes());
        stat[24..28].copy_from_slice(&kind.to_le_bytes());
        stat[48..56].copy_from_slice(&size.to_le_bytes());
        stat[56..64].copy_from_slice(&PAGE.to_le_bytes());
        stat[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes());
        write_child(memory, address, &stat)?;
        Ok(0)
    }

    fn read(
        &mut self,
        memory: &mut impl ChildMemory,
        fd: u64,
        output: u64,
        size: u64,
    ) -> Result<u64, i64> {
        let node = self.fd(fd)?.node;
        if size == 0 && node != Node::Dsp {
            return Ok(0);
        }
        match node {
            Node::Keyboard => {
                if size < EVENT_BYTES as u64 {
                    return Err(INVALID);
                }
                queue_read(
                    self.console.events(),
                    size as usize / EVENT_BYTES,
                    |event| event,
                    |bytes| write_child(memory, output, bytes),
                )
            }
            Node::Tty => queue_read(
                self.console.tty(),
                size as usize,
                std::array::from_ref,
                |bytes| write_child(memory, output, bytes),
            ),
            Node::Mouse => queue_read(
                self.mouse.bytes(),
                size as usize,
                std::array::from_ref,
                |bytes| write_child(memory, output, bytes),
            ),
            Node::Input => Err(-21),
            Node::Fb => Err(INVALID),
            Node::Dsp => Err(BAD_FD),
            Node::Granted => {
                let position = self.fd(fd)?.position;
                let file = self.granted.as_mut().ok_or(BAD_FD)?;
                let count = size
                    .min(file.size.saturating_sub(position))
                    .min(COPY_PIECE as u64) as usize;
                if count == 0 {
                    return Ok(0);
                }
                let mut buffer = vec![0; count];
                file.file.seek(SeekFrom::Start(position)).map_err(|_| -5)?;
                let read = file.file.read(&mut buffer).map_err(|_| -5)?;
                write_child(memory, output, &buffer[..read])?;
                self.fd_mut(fd)?.position = position + read as u64;
                Ok(read as u64)
            }
        }
    }

    fn poll(
        &mut self,
        memory: &mut impl ChildMemory,
        address: u64,
        count: u64,
    ) -> Result<u64, i64> {
        if count > 32 {
            return Err(INVALID);
        }
        let mut data = [0; 256];
        let list = &mut data[..count as usize * 8];
        if list.is_empty() {
            return Ok(0);
        }
        read_child(memory, address, list)?;
        let mut ready = 0;
        for record in list.chunks_exact_mut(8) {
            let fd = i32::from_le_bytes(record[..4].try_into().unwrap());
            let requested = u16::from_le_bytes(record[4..6].try_into().unwrap());
            let events = if fd < 0 {
                0
            } else {
                match self.fd(fd as u64).map(|descriptor| descriptor.node) {
                    Ok(Node::Keyboard) if !self.console.events().is_empty() => requested & 1,
                    Ok(Node::Tty) if !self.console.tty().is_empty() => requested & 1,
                    Ok(Node::Mouse) if !self.mouse.bytes().is_empty() => requested & 1,
                    Ok(Node::Granted) => requested & 1,
                    Ok(_) => 0,
                    Err(_) => 0x20,
                }
            };
            record[6..].copy_from_slice(&events.to_le_bytes());
            ready += u64::from(events != 0);
        }
        write_child(memory, address, list)?;
        Ok(ready)
    }

    fn ioctl(
        &mut self,
        memory: &mut impl ChildMemory,
        fd: u64,
        command: u64,
        argument: u64,
    ) -> Result<u64, i64> {
        match (self.fd(fd)?.node, command) {
            #[cfg(feature = "session-pcm")]
            (Node::Dsp, _) => {
                return self
                    .audio
                    .as_mut()
                    .ok_or(-19)?
                    .0
                    .ioctl(memory, command, argument);
            }
            (Node::Fb, 0x4600) => write_child(memory, argument, &self.frame.variable_info())?,
            (Node::Fb, 0x4602) => write_child(memory, argument, &self.frame.fixed_info())?,
            (Node::Fb, 0x4611) if argument == 0 => {}
            (Node::Tty, 0x4b3b) => write_child(
                memory,
                argument,
                &u32::from(self.console.graphics()).to_le_bytes(),
            )?,
            (Node::Tty, 0x4b3a) => {
                if self.retired && argument == 1 {
                    return Err(-19);
                }
                let was_graphical = self.console.graphics();
                self.console.set_display_mode(argument)?;
                self.release_pending = was_graphical && !self.console.graphics();
            }
            (Node::Tty, 0x4b44) => {
                write_child(memory, argument, &self.console.keyboard_mode.to_le_bytes())?
            }
            (Node::Tty, 0x4b45) if argument <= 2 => {
                self.console.keyboard_mode = argument as u32;
                self.console.tty().clear();
            }
            (Node::Tty, 0x5600) => write_child(memory, argument, &1_u32.to_le_bytes())?,
            (Node::Tty, 0x5601) => write_child(memory, argument, &self.console.vt_mode)?,
            (Node::Tty, 0x5602) => {
                let mut mode = [0; 8];
                read_child(memory, argument, &mut mode)?;
                if mode[0] != 0 {
                    return Err(INVALID);
                } // VT_AUTO, no signal switching.
                self.console.vt_mode = mode;
            }
            (Node::Tty, 0x5603) => write_child(memory, argument, &[1, 0, 0, 0, 1, 0])?,
            (Node::Tty, 0x5606) => return Err(INVALID), // VT_ACTIVATE
            (Node::Tty, 0x5607) if argument == 1 => {}  // VT_WAITACTIVE
            (Node::Tty, 0x5401) => write_child(memory, argument, &self.console.terminal)?,
            (Node::Tty, 0x5402..=0x5404) => {
                let mut value = [0; 36];
                read_child(memory, argument, &mut value)?;
                self.console.terminal = value;
                if command == 0x5404 {
                    self.console.tty().clear();
                }
            }
            (Node::Keyboard, 0x4004_4590) if argument <= 1 => {}
            (Node::Keyboard, cmd) if cmd & 0xc000_ff00 == 0x8000_4500 => {
                let mut bits = [0; 128];
                let length = ((cmd >> 16 & 0x3fff) as usize).min(bits.len());
                let kind = cmd & 0xff;
                let returned = match kind {
                    0x06 => {
                        let name = b"ABSD Session keyboard\0";
                        let count = length.min(name.len());
                        bits[..count].copy_from_slice(&name[..count]);
                        count
                    }
                    0x20 if length > 0 => {
                        bits[0] = 3;
                        length
                    }
                    0x21 => {
                        key_bits(&mut bits[..length]);
                        length
                    }
                    _ => return Err(-25),
                };
                if returned != 0 {
                    write_child(memory, argument, &bits[..returned])?;
                }
                return Ok(returned as u64);
            }
            _ => return Err(-25),
        }
        Ok(0)
    }

    fn brk(&mut self, request: &ForeignRequestV3, value: u64) -> Result<u64, i64> {
        if value < self.heap.start || value > self.heap.end {
            return Ok(self.program_break);
        }
        let old = align(self.program_break)?;
        let new = align(value)?;
        let result = if new > old {
            self.heap
                .change(self.child, request, REGION_MUTATION_BACK, old, new)
        } else if new < old {
            self.heap
                .change(self.child, request, REGION_MUTATION_RELEASE, new, old)
        } else {
            Ok(())
        };
        if result.is_ok() {
            self.program_break = value;
        }
        Ok(self.program_break)
    }

    fn mmap(&mut self, request: &ForeignRequestV3) -> Result<u64, i64> {
        let [address, length, protection, flags, fd, offset] = request.args;
        let fb = flags == 1 && self.fd(fd).is_ok_and(|fd| fd.node == Node::Fb);
        let anonymous = flags == 0x22 && fd == u64::MAX;
        if address != 0 || length == 0 || protection != 3 || offset != 0 || (!anonymous && !fb) {
            return Err(INVALID);
        }
        if fb && (length != self.frame.bytes() as u64 || self.mapping.is_some()) {
            return Err(INVALID);
        }
        let start = self.anonymous.next;
        let end = start
            .checked_add(align(length)?)
            .filter(|end| *end <= self.anonymous.end)
            .ok_or(NO_MEMORY)?;
        self.mappings.try_reserve(1).map_err(|_| NO_MEMORY)?;
        self.anonymous
            .change(self.child, request, REGION_MUTATION_BACK, start, end)?;
        self.anonymous.next = end;
        self.mappings.push((start, end));
        if fb {
            self.mapping = Some(start);
            self.fb_no_access.fill(false);
        }
        Ok(start)
    }

    fn mprotect(&mut self, request: &ForeignRequestV3) -> Result<u64, i64> {
        let [address, length, protection, ..] = request.args;
        let Some(mutation) = protection_request(&self.regions, address, length, protection)? else {
            return Ok(0);
        };
        declared::mutate(self.child, &mutation, request.request_id)
            .map_err(|error| error.code())?;
        if let Some(fb_start) = self.mapping {
            let start = address.max(fb_start);
            let fb_pages = (self.frame.bytes() as u64).div_ceil(PAGE);
            let end = (address + mutation.pages * PAGE).min(fb_start + fb_pages * PAGE);
            if start < end {
                let first = ((start - fb_start) / PAGE) as usize;
                let last = ((end - fb_start) / PAGE) as usize;
                self.fb_no_access[first..last]
                    .fill(mutation.protection() == Some(Permissions::NONE));
            }
        }
        Ok(0)
    }

    fn unmap(&mut self, request: &ForeignRequestV3, start: u64, length: u64) -> Result<u64, i64> {
        let end = start.checked_add(align(length)?).ok_or(INVALID)?;
        let index = self
            .mappings
            .iter()
            .position(|pair| *pair == (start, end))
            .ok_or(INVALID)?;
        self.anonymous
            .change(self.child, request, REGION_MUTATION_RELEASE, start, end)?;
        self.mappings.swap_remove(index);
        if self.mapping == Some(start) {
            self.mapping = None;
        }
        // RELEASE preserves the kernel's backing history. Future mmap calls
        // must start at the next unused address even after releasing the tail.
        Ok(0)
    }
}

fn align(value: u64) -> Result<u64, i64> {
    value
        .checked_add(PAGE - 1)
        .map(|value| value & !(PAGE - 1))
        .ok_or(INVALID)
}

fn fd_index(fd: u64) -> Result<usize, i64> {
    if (3..32).contains(&fd) {
        Ok((fd - 3) as usize)
    } else {
        Err(BAD_FD)
    }
}

fn path_at(memory: &mut impl ChildMemory, address: u64) -> Result<Vec<u8>, i64> {
    let mut path = Vec::new();
    for index in 0..256 {
        let mut byte = [0];
        memory.read(address.checked_add(index).ok_or(-14)?, &mut byte)?;
        if byte[0] == 0 {
            return Ok(path);
        }
        path.push(byte[0]);
    }
    Err(-36)
}

fn write_console(
    memory: &mut impl ChildMemory,
    fd: u64,
    address: u64,
    count: u64,
) -> Result<u64, i64> {
    let mut data = vec![0; count.min(COPY_PIECE as u64) as usize];
    if data.is_empty() {
        return Ok(0);
    }
    read_child(memory, address, &mut data)?;
    console_write(fd, &data).map(|count| count as u64)
}

fn console_write(fd: u64, data: &[u8]) -> Result<usize, i64> {
    let result = if fd == 1 {
        let mut output = std::io::stdout().lock();
        let count = output.write(data).map_err(|_| -5)?;
        output.flush().map_err(|_| -5)?;
        Ok(count)
    } else {
        std::io::stderr().write(data)
    };
    result.map_err(|_| -5)
}

fn clock(memory: &mut impl ChildMemory, address: u64, micros: bool) -> Result<u64, i64> {
    let now = absd_user::time();
    let mut time = [0; 16];
    time[..8].copy_from_slice(&(now / 1000).to_le_bytes());
    let unit = if micros { 1000 } else { 1_000_000 };
    time[8..].copy_from_slice(&((now % 1000) * unit).to_le_bytes());
    write_child(memory, address, &time)?;
    Ok(0)
}

fn nanosleep(
    memory: &mut impl ChildMemory,
    address: u64,
    absolute: bool,
    flags: u64,
) -> Result<u64, i64> {
    if flags > 1 {
        return Err(INVALID);
    }
    let mut time = [0; 16];
    read_child(memory, address, &mut time)?;
    let seconds = i64::from_le_bytes(time[..8].try_into().unwrap());
    let nanos = i64::from_le_bytes(time[8..].try_into().unwrap());
    if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
        return Err(INVALID);
    }
    let time = (seconds as u64)
        .saturating_mul(1000)
        .saturating_add((nanos as u64).div_ceil(1_000_000));
    let delay = if absolute {
        time.saturating_sub(absd_user::time())
    } else {
        time
    };
    if delay > 20 {
        return Err(UNSUPPORTED);
    }
    absd_user::sleep(delay);
    Ok(0)
}
