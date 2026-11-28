#!/usr/bin/env python3
"""Canonical x86 boot ELF and full debug artifact from one linked kernel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

SCHEMA = 'absd-kernel-boot/1'
SEARCH = 32768


class Refused(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(args):
    result = subprocess.run(list(map(str, args)), capture_output=True,
                            env=dict(os.environ, LC_ALL='C'))
    need(result.returncode == 0, f'{args[0]} refused: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout


def multiboot(data, path):
    # GRUB owns format admission; this bounded scan identifies the exact header
    # admitted in its search window, including a header outside PT_LOAD.
    command(['grub-file', '--is-x86-multiboot2', path])
    found = []
    limit = min(SEARCH, len(data))
    for offset in range(0, max(0, limit - 15), 8):
        magic, architecture, length, checksum = struct.unpack_from('<IIII', data, offset)
        if magic != 0xe85250d6 or architecture != 0 or (magic + architecture + length + checksum) & 0xffffffff:
            continue
        need(length >= 24 and offset + length <= limit, 'invalid multiboot header extent')
        found.append(dict(offset=offset, bytes=length, sha256=sha(data[offset:offset+length])))
    need(len(found) == 1, 'missing or ambiguous multiboot header')
    return found[0]


def inspect(path):
    path = Path(path)
    data = path.read_bytes()
    try:
        files = json.loads(command(['llvm-readobj-18', '--elf-output-style=JSON',
                                   '--file-headers', '--program-headers', '--sections', str(path)]))
        need(len(files) == 1, 'expected one ELF')
        info = files[0];header = info['ElfHeader']
        need(info['FileSummary']['Format'] == 'elf64-x86-64', 'expected x86 ELF64')
        need(header['Ident']['Class']['Value'] == 2 and header['Ident']['DataEncoding']['Value'] == 1,
             'unsupported ELF class or byte order')
        programs = [x['ProgramHeader'] for x in info['ProgramHeaders']]
        sections = [x['Section'] for x in info['Sections']]
        phnum, shnum = int(header['ProgramHeaderCount']), int(header['SectionHeaderCount'])
        need(phnum == len(programs) and shnum == len(sections), 'inconsistent ELF table counts')
        need(header['ProgramHeaderEntrySize'] == 56 and header['SectionHeaderEntrySize'] == 64,
             'unsupported ELF table entry size')
        need(header['ProgramHeaderOffset'] + phnum * 56 <= min(SEARCH, len(data)),
             'program headers outside GRUB search window')
        need(0 < shnum and header['SectionHeaderOffset'] + shnum * 64 <= len(data),
             'section headers outside file')
        string_index = int(header['StringTableSectionIndex'])
        need(0 <= string_index < shnum and sections[string_index]['Type']['Value'] == 3,
             'invalid section-name table')
        loads, all_programs = [], []
        for segment in programs:
            start, count = segment['Offset'], segment['FileSize']
            need(start >= 0 and count >= 0 and start + count <= len(data), 'program extent outside file')
            record = dict(offset=start, virtual_address=segment['VirtualAddress'],
                physical_address=segment['PhysicalAddress'], file_bytes=count,
                memory_bytes=segment['MemSize'], flags=segment['Flags']['Value'],
                alignment=segment['Alignment'], sha256=sha(data[start:start+count]))
            kind = segment['Type']['Value']
            all_programs.append(dict(kind=kind, **record))
            if kind == 1:
                need(count <= segment['MemSize'], 'load file extent exceeds memory extent')
                loads.append(record)
        need(bool(loads), 'ELF has no PT_LOAD')
        inventory, notes = [], []
        for section in sections:
            kind, start, count = section['Type']['Value'], section['Offset'], section['Size']
            need(section['Index'] < shnum and 0 <= section['Link'] < shnum,
                 'invalid section index/link')
            need(kind not in (4, 9), 'multiboot2 does not support ELF relocation sections')
            # GRUB also reads address-zero sections, not just load segments.
            file_backed = kind not in (0, 8) or (section['Address'] == 0 and count != 0)
            if file_backed:
                need(start >= 0 and count >= 0 and start + count <= len(data), 'section extent outside file')
            record = dict(name=section['Name']['Name'], kind=kind,
                flags=section['Flags']['Value'], address=section['Address'], offset=start,
                bytes=count, alignment=section['AddressAlignment'], entry_bytes=section['EntrySize'],
                link=section['Link'], info=section['Info'],
                sha256=sha(data[start:start+count]) if file_backed else None)
            inventory.append(record)
            if kind == 7:
                notes.append({key: value for key, value in record.items() if key not in ('offset', 'link', 'info')})
            if kind == 2:
                need(section['EntrySize'] == 24 and count % 24 == 0
                     and sections[section['Link']]['Type']['Value'] == 3
                     and section['Info'] <= count // 24, 'invalid symbol-table metadata')
        # Only section-table relocation/count/name-index are expected to change.
        stable_header = {key: value for key, value in header.items()
                         if key not in ('SectionHeaderOffset', 'SectionHeaderCount', 'StringTableSectionIndex')}
        identity = dict(entry=header['Entry'], elf_header=stable_header, loads=loads,
                        program_headers=all_programs, notes=notes, multiboot2=multiboot(data, path))
        return dict(sha256=sha(data), bytes=len(data)), identity, inventory
    except (KeyError, TypeError, IndexError, json.JSONDecodeError) as error:
        raise Refused(f'invalid ELF inspection: {error}') from None


def correspondence(debug, boot):
    original, before, debug_sections = inspect(debug)
    names = {section['name'] for section in debug_sections}
    need('.debug_info' in names and '.symtab' in names, 'original lacks full DWARF/symbols')
    stripped, after, boot_sections = inspect(boot)
    need(before == after, 'boot ELF changed entry, loaded state or boot-critical metadata')
    # Section headers/symbol/string tables intentionally change when DWARF is
    # removed. Verify every resulting byte is exactly the allowed GNU operation;
    # do not mistake PT_LOAD equality for a proof about those other bytes.
    with tempfile.TemporaryDirectory(prefix='absd-boot-check-') as temp:
        expected = Path(temp) / 'boot.elf'
        command(['objcopy', '--strip-debug', debug, expected])
        need(expected.read_bytes() == Path(boot).read_bytes(), 'boot is not exact GNU --strip-debug output')
    return original, stripped, before, debug_sections, boot_sections


def verify(debug, boot, manifest):
    record = json.loads(Path(manifest).read_text())
    need(record.get('schema') == SCHEMA and record.get('transformation') == ['objcopy', '--strip-debug'],
         'unsupported boot-artifact record')
    original, stripped, identity, debug_sections, boot_sections = correspondence(debug, boot)
    for key, wanted in [('original', original), ('debug', original), ('boot', stripped),
                        ('identity', identity), ('debug_sections', debug_sections), ('boot_sections', boot_sections)]:
        need(record.get(key) == wanted, f'boot-artifact record mismatch: {key}')
    return record


def prepare(original, boot, debug, manifest):
    original, boot, debug, manifest = map(Path, (original, boot, debug, manifest))
    paths = [original, boot, debug, manifest]
    need(len({p.resolve() for p in paths}) == len(paths), 'artifact path aliases original or another output')
    for i, path in enumerate(paths):
        need(not path.is_symlink(), 'artifact symlink refused')
        for other in paths[:i]:
            need(not (path.exists() and other.exists() and os.path.samefile(path, other)), 'artifact inode aliases')
    before = sha(original.read_bytes())
    for target in (boot, debug, manifest): target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.absd-boot-', dir=boot.parent) as temp:
        temp = Path(temp);full = temp / 'kernel.full';out = temp / 'kernel.boot'
        shutil.copy2(original, full)
        command(['objcopy', '--strip-debug', full, out])
        complete, stripped, identity, debug_sections, boot_sections = correspondence(full, out)
        need(sha(original.read_bytes()) == before == complete['sha256'], 'original build changed while packaging')
        record = dict(schema=SCHEMA, transformation=['objcopy', '--strip-debug'],
            original=complete, debug=complete, boot=stripped, identity=identity,
            debug_sections=debug_sections, boot_sections=boot_sections,
            packager=dict(script_sha256=sha(Path(__file__).read_bytes()),
                          objcopy=command(['objcopy', '--version']).decode().splitlines()[0],
                          llvm=command(['llvm-readobj-18', '--version']).decode().splitlines()[0],
                          grub=command(['grub-mkrescue', '--version']).decode().splitlines()[0],
                          grub_file_sha256=sha(Path(shutil.which('grub-file')).read_bytes())))
        # Consumers validate the manifest last; failed packaging cannot publish a
        # new successful correspondence. Temporary copies never replace input.
        shutil.copy2(full, debug)
        shutil.copymode(full, out)
        os.replace(out, boot)
        manifest.write_text(json.dumps(record, sort_keys=True, indent=2) + '\n')
    return verify(debug, boot, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['create', 'verify'])
    parser.add_argument('--input', type=Path)
    for name in ['boot', 'debug', 'manifest']: parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'create':
        need(args.input is not None, 'create requires original input')
        record = prepare(args.input, args.boot, args.debug, args.manifest)
    else: record = verify(args.debug, args.boot, args.manifest)
    print(json.dumps(record, sort_keys=True))


if __name__ == '__main__':
    try: main()
    except (Refused, OSError, ValueError) as error:
        raise SystemExit('boot kernel refused: ' + str(error)) from None
