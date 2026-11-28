"""Assembly for a synthetic kernel catalog, shared by the init-profile tests.

A fixture kernel carries the full catalog table (one row per ABI name) the checker locates by name and
image pointers, so the suite-catalog rules are exercised on real linked ELFs.
Rows named in `reserved` are the production form (name "reserved", no image);
`bare` rows keep their name and an ELF image without the program's marker;
`short` rows declare a one-byte image.
"""


def production_asm(profile, **kwargs):
    """The ordinary production catalog: only the kept programs are available."""
    reserved = tuple(name for name in profile.abi_names() if name not in profile.PRODUCTION_CATALOG)
    return catalog_asm(profile, reserved=reserved, markers=False, **kwargs)


def catalog_asm(profile, reserved=(), bare=(), markers=True, short=()):
    names = profile.abi_names()
    lines = ['.section .rodata', '.balign 8', 'absd_catalog:']
    for index, name in enumerate(names):
        shown = 'reserved' if name in reserved else name
        image = '' if name in reserved else f'i{index}'
        lines.append(f' .quad n{index}, {len(shown)}, ' + (f'{image}, ' + ('1' if name in short else f'i{index}_end-i{index}') if image else '0x1, 0'))
    for index, name in enumerate(names):
        shown = 'reserved' if name in reserved else name
        lines.append(f'n{index}: .ascii "{shown}"')
        if name in reserved:
            continue
        marker = profile.SUITE_PROGRAM_MARKERS.get(name) if markers and name not in bare else None
        lines.append(f'i{index}: .ascii "\\177ELF\\002"')
        lines.append(f' .asciz "{name}"')
        if marker:
            lines.append(f' .asciz "{marker.decode()}"')
        lines.append(' .space 64')
        lines.append(f'i{index}_end:')
    return '\n'.join(lines) + '\n'
