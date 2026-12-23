#!/usr/bin/env python3
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
missing = [name for name in ("ABSD_DOSBOX_SOURCE_ARCHIVE", "ABSD_SDL_SOURCE_ARCHIVE",
                            "ABSD_FDOS_SOURCE_ARCHIVE") if not os.environ.get(name)]
if missing:
    inputs = ",".join(missing)
    if os.environ.get("ABSD_PROFILE") == "full":
        raise SystemExit(f"ABSD DOS1 MEMORY FAIL: missing required inputs: {inputs}")
    print(f"ABSD DOS1 MEMORY SKIPPED reason=missing-input inputs={inputs} outcome=NOT_RUN")
    raise SystemExit(0)

env = dict(os.environ, ABSD_DOSBOX_PROFILE="dos1")
with tempfile.TemporaryDirectory(prefix="dos1-memory-test-") as temporary:
    base = Path(temporary)
    stage = base / "source"
    subprocess.run([str(root / "compat/dosbox/stage-dosbox.sh"), str(stage)], env=env, check=True)
    media = base / "media"
    subprocess.run(["python3", "-I", str(root / "compat/dosbox/fixtures/make_fdos_live.py"), str(media)], env=env, check=True)
    common = [
        "g++", "-std=gnu++17", "-O1", "-ffunction-sections", "-fdata-sections",
        "-DHAVE_CONFIG_H", "-DABSD_DOS1_FIXTURE", f"-I{stage}", f"-I{stage / 'include'}",
        f"-I{stage / 'src/dos'}", f"-I{stage / 'sdl-include'}", f"-I{root / 'c/include'}",
        f"-I{root / 'compat/dosbox/host'}", f"-I{media}", "-Wl,--gc-sections",
    ]
    dosbox_source = (stage / "src/dosbox.cpp").read_text()
    memory_start = dosbox_source.rfind("#if", 0, dosbox_source.index('Add_int("memsize"'))
    memory_end = dosbox_source.index("#endif", memory_start) + len("#endif")
    memory_snippet = dosbox_source[memory_start:memory_end]
    for macro, expected in [("ABSD_DOS0_FIXTURE", 1), ("ABSD_DOS1_FIXTURE", 4)]:
        effective = subprocess.check_output(
            ["g++", "-E", "-P", "-x", "c++", f"-D{macro}", "-"],
            input=memory_snippet, text=True,
        )
        assert f'Add_int("memsize", Property::Changeable::WhenIdle,{expected})' in effective, effective
    for macro in ["ABSD_DOS0_FIXTURE", "ABSD_DOS1_FIXTURE"]:
        subprocess.run([
            f"-D{macro}" if argument == "-DABSD_DOS1_FIXTURE" else argument for argument in common
        ] + ["-fsyntax-only", str(stage / "src/dos/dos_programs.cpp")], check=True)
    subprocess.run(common + [
        str(root / "compat/dosbox/host/test_dos1_config.cpp"),
        str(root / "compat/dosbox/host/config_file_absd.cpp"),
        "-o", str(base / "test_dos1_config"),
    ], check=True)
    subprocess.run([str(base / "test_dos1_config")], check=True)
    subprocess.run(common + [
        str(root / "compat/dosbox/host/test_image_memory.cpp"),
        str(stage / "src/ints/bios_disk.cpp"), str(root / "compat/dosbox/host/fdos_image_api.cpp"),
        "-o", str(base / "test_image_memory"),
    ], check=True)
    subprocess.run([str(base / "test_image_memory")], check=True)
    for case in ["good", "wrong", "write-error", "late-kernel"]:
        binary = base / f"test_dos1_observe_{case}"
        subprocess.run(common + [
            str(root / "compat/dosbox/host/test_dos1_observe.cpp"),
            str(root / "compat/dosbox/host/dos1_observe.cpp"),
            str(root / "compat/dosbox/host/sdl_absd.cpp"),
            str(root / "compat/dosbox/host/dos0_observe.cpp"),
            "-o", str(binary),
        ], check=True)
        subprocess.run([str(binary), case], check=True)
print("DOS1 MEMORY OK sectors=2880 read-only=ok observation=bounded")
