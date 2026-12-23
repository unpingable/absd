//! Prepare a fixed-address Linux executable for accounted #255 construction.
use crate::{Child, Error, declared::AccountedImage, linux_elf, linux_stack};
use absd_abi::declared_image::{
    Begin, Kind, MAX_REGIONS, Permissions, Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
    VERSION_LOW_BASE,
};
use absd_abi::foreign::{CONVENTION_X64_SYSCALL_SYSV, ForeignSelector};
use absd_abi::layout::{KERNEL_STACK_PAGES, USER_DIRECTORIES, USER_LEAVES, USER_REGION_SIZE};
use absd_abi::syscall::PERSONALITY_LINUX;

const PAGE: u64 = 4096;

pub struct StaticExec<'a> {
    image: linux_elf::StaticExecImage,
    bytes: &'a [u8],
    stack: &'a [u8],
    record: Begin,
    regions: [Region; MAX_REGIONS],
}

impl<'a> StaticExec<'a> {
    pub fn prepare(
        bytes: &'a [u8],
        args: &[&[u8]],
        environment: &[&[u8]],
        execfn: &[u8],
        random: &[u8; 16],
        stack: &'a mut [u8; linux_stack::STACK_BYTES],
        runtime_pages: [u32; 2],
    ) -> Result<Self, Error> {
        let image = linux_elf::parse_static_exec(bytes).map_err(|_| Error::NotExecutable)?;
        let mut regions = [Region::EMPTY; MAX_REGIONS];
        let count = image.region_count;
        regions[..count].copy_from_slice(image.regions());
        let heap_start = image.image_end;
        let heap_end = heap_start + u64::from(runtime_pages[0]) * PAGE;
        let anonymous_start = heap_end + PAGE;
        let anonymous_end = anonymous_start + u64::from(runtime_pages[1]) * PAGE;
        let stack_top = linux_stack::FIXED_STACK_TOP;
        let stack_base = stack_top - linux_stack::STACK_BYTES as u64;
        if runtime_pages.contains(&0) || anonymous_end > stack_base - PAGE {
            return Err(Error::Invalid);
        }
        let layout =
            linux_stack::encode_static_exec(&image, args, environment, execfn, random, stack)
                .map_err(|_| Error::Invalid)?;
        // Empty growable windows. Only the initial stack and PT_LOAD spans
        // are mapped at CONSTRUCT; the stage then fills their live contents.
        regions[count..count + 5].copy_from_slice(&[
            window(heap_start, heap_end, Kind::Heap, Permissions::READ_WRITE),
            window(heap_end, anonymous_start, Kind::Guard, Permissions::NONE),
            window(
                anonymous_start,
                anonymous_end,
                Kind::Anonymous,
                Permissions::READ_WRITE,
            ),
            window(
                stack_base - PAGE,
                stack_base,
                Kind::Guard,
                Permissions::NONE,
            ),
            Region {
                initial_start: stack_base,
                content_address: stack_base + layout.content_offset as u64,
                content_bytes: layout.content_bytes as u64,
                ..window(stack_base, stack_top, Kind::Stack, Permissions::READ_WRITE)
            },
        ]);
        let record = Begin {
            version: VERSION_LOW_BASE,
            region_count: (count + 5) as u64,
            entry: image.entry,
            stack_pointer: layout.stack_pointer,
            initial_thread_pointer: 0,
            // Maximum representable charge for the envelope. The kernel
            // reserves the plan's own exact size, independent of this bound.
            frame_budget: USER_REGION_SIZE / PAGE
                + (USER_LEAVES + USER_DIRECTORIES + KERNEL_STACK_PAGES + 2) as u64,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: ForeignSelector::v3(
                CONVENTION_X64_SYSCALL_SYSV as u8,
                PERSONALITY_LINUX as u32,
            ),
        };
        Ok(Self {
            image,
            bytes,
            stack: &stack[layout.content_offset..],
            record,
            regions,
        })
    }

    pub fn begin(&self) -> Result<AccountedImage, Error> {
        AccountedImage::begin(&self.record, self.regions())
    }

    pub fn load(&self, stage: &mut AccountedImage) -> Result<(), Error> {
        for (index, source) in self.image.sources().iter().enumerate() {
            let content = crate::elf_image::slice(self.bytes, source.file_offset, source.bytes)
                .map_err(|_| Error::Invalid)?;
            crate::elf_image::load_bytes_with(index as u64, content, |request| {
                stage.load(request)
            })?;
        }
        crate::elf_image::load_bytes_with(
            self.image.region_count as u64 + 4,
            self.stack,
            |request| stage.load(request),
        )
    }

    pub fn spawn(&self) -> Result<Child, Error> {
        let mut stage = self.begin()?;
        self.load(&mut stage)?;
        stage.commit()
    }

    pub fn declaration(&self) -> &Begin {
        &self.record
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.record.region_count as usize]
    }
}

fn window(start: u64, end: u64, kind: Kind, permissions: Permissions) -> Region {
    Region {
        start,
        end,
        initial_start: end,
        kind,
        permissions,
        ..Region::EMPTY
    }
}
