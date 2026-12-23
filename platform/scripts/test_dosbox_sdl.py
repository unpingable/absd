#!/usr/bin/env python3
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
missing = [name for name in ("ABSD_DOSBOX_SOURCE_ARCHIVE", "ABSD_SDL_SOURCE_ARCHIVE")
           if not os.environ.get(name)]
if missing:
    inputs = ",".join(missing)
    if os.environ.get("ABSD_PROFILE") == "full":
        raise SystemExit(f"ABSD DOSBOX SDL FAIL: missing required inputs: {inputs}")
    print(f"ABSD DOSBOX SDL SKIPPED reason=missing-input inputs={inputs} outcome=NOT_RUN")
    raise SystemExit(0)

archive = Path(os.environ["ABSD_DOSBOX_SOURCE_ARCHIVE"])
fields = (root / "compat/dosbox/PIN").read_text().splitlines()[1].split()
assert fields[1] == "0.74-3"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == fields[3], "ABSD_DOSBOX_SOURCE_ARCHIVE hash mismatch"
sdl_archive = Path(os.environ["ABSD_SDL_SOURCE_ARCHIVE"])
sdl_fields = (root / "compat/dosbox/SDL-PIN").read_text().splitlines()[1].split()
assert sdl_fields[1] == "1.2.15"
assert hashlib.sha256(sdl_archive.read_bytes()).hexdigest() == sdl_fields[3], "ABSD_SDL_SOURCE_ARCHIVE hash mismatch"

config = (root / "compat/dosbox/host/config.h").read_text()
for name in ["C_DIRECTSERIAL", "C_SSHOT", "HAVE_PWD_H", "HAVE_SYS_SOCKET_H", "HAVE_NETINET_IN_H"]:
    assert f"#define {name} 0" in config, f"{name} is not disabled"
for name in ["C_X11_XKB", "LINUX"]:
    assert f"#define {name} " not in config, f"{name} is defined even though it is tested with #ifdef"
for name in ["C_DYNAMIC_X86", "C_DYNREC", "C_FPU_X86", "C_OPENGL", "C_IPX", "C_MODEM", "C_SDL_SOUND"]:
    assert f"#define {name} " not in config or f"#define {name} 0" in config, f"{name} is enabled"
for name, size in [("SIZEOF_UNSIGNED_CHAR", 1), ("SIZEOF_UNSIGNED_SHORT", 2), ("SIZEOF_UNSIGNED_INT", 4), ("SIZEOF_UNSIGNED_LONG", 8), ("SIZEOF_UNSIGNED_LONG_LONG", 8), ("SIZEOF_INT_P", 8)]:
    assert f"#define {name} {size}" in config, f"{name} has the wrong ABI size"

with tempfile.TemporaryDirectory(prefix="dosbox-stage-test-") as temporary:
    lane = Path(os.environ.get("DOSBOX_TEST_OUT") or str(Path(temporary) / "out"))
    lane.mkdir(parents=True, exist_ok=True)
    stage = Path(temporary) / "source"
    env = dict(os.environ, ABSD_DOSBOX_PROFILE="dos0")
    subprocess.run([str(root / "compat/dosbox/stage-dosbox.sh"), str(stage)], env=env, check=True)
    assert (stage / "COPYING").read_bytes() == (root / "compat/dosbox/COPYING").read_bytes()
    assert (stage / "SDL-COPYING").read_bytes() == (root / "compat/dosbox/SDL-COPYING").read_bytes()
    assert "ABSD_DOS0_Write(dos.psp(),data,*size)" in (stage / "src/dos/dev_con.h").read_text()
    assert 'VFILE_Register("DOS0.COM"' in (stage / "src/shell/shell.cpp").read_text()
    assert 'Add_int("memsize", Property::Changeable::WhenIdle,1)' in (stage / "src/dosbox.cpp").read_text()
    assert "ABSD_SDL_InputReady" in (stage / "src/gui/sdlmain.cpp").read_text()
    execute_text = (stage / "src/dos/dos_execute.cpp").read_text()
    sdlmain_text = (stage / "src/gui/sdlmain.cpp").read_text()
    assert "ABSD_DOS0_Execute" not in execute_text
    assert "ABSD_DOS0_Started(pspseg);" in execute_text
    assert "ABSD_DOS0_End(pspseg,exitcode,tsr);" in execute_text
    assert "ABSD_DOS0_InstallFailureHooks();" in sdlmain_text
    assert "ABSD_DOS0_Fail();" in sdlmain_text

    binary = lane / "test_sdl_absd"
    subprocess.run([
        "g++", "-std=gnu++17", "-O2", "-DHAVE_CONFIG_H", "-DABSD_DOS0_FIXTURE",
        f"-I{stage}", f"-I{stage / 'include'}", f"-I{stage / 'src/dos'}", f"-I{stage / 'sdl-include'}",
        f"-I{root / 'c/include'}", f"-I{root / 'compat/dosbox/host'}",
        str(root / "compat/dosbox/host/test_sdl_absd.cpp"), str(root / "compat/dosbox/host/dos0_observe.cpp"),
        "-o", str(binary),
    ], check=True)
    for case in ["input", "surfaces", "observation", "load-failure", "partial-write", "short-write",
                 "guest-exit", "guest-tsr", "wrong-name", "interrupted", "unmatched-termination", "repeat-fixture"]:
        subprocess.run([str(binary), case], check=True)

    game_test = lane / "test_sdl_graphics"
    subprocess.run([
        "g++", "-std=gnu++17", "-O2", "-DHAVE_CONFIG_H", "-DABSD_DOSBOX_GAME",
        f"-I{stage}", f"-I{stage / 'include'}", f"-I{stage / 'src/dos'}", f"-I{stage / 'sdl-include'}",
        f"-I{root / 'c/include'}",
        *(str(root / "compat/dosbox/host" / source) for source in
          ("test_sdl_graphics.cpp", "sdl_absd.cpp", "dos0_observe.cpp")),
        "-o", str(game_test),
    ], check=True)
    for case, status in [("play", 0), ("revoke-present", 130), ("revoke-input", 130), ("input-failure", 2)]:
        result = subprocess.run([str(game_test), case])
        assert result.returncode == status, (case, result.returncode)

    sources = subprocess.run([
        "make", "-s", "-f", str(root / "compat/dosbox/sources.mk"), "print-sources",
        f"DOSBOX_SOURCE={stage}", f"DOSBOX_OUT={temporary}", f"DOSBOX_HOST={root / 'compat/dosbox/host'}",
    ], check=True, capture_output=True, text=True).stdout.splitlines()
    for excluded in ["cdrom_ioctl_linux.cpp", "cdrom_image.cpp", "libserial.cpp"]:
        assert not any(source.endswith("/" + excluded) for source in sources), excluded
    config_test = lane / "test_config_absd"
    subprocess.run([
        "g++", "-std=gnu++17", "-O2", f"-I{root / 'compat/dosbox/host'}",
        str(root / "compat/dosbox/host/test_config_absd.cpp"),
        str(root / "compat/dosbox/host/config_file_absd.cpp"), "-o", str(config_test),
    ], check=True)
    subprocess.run([str(config_test), temporary], check=True)
    cdrom_test = lane / "test_cdrom_absd"
    subprocess.run([
        "g++", "-std=gnu++17", "-O2", f"-I{stage}", f"-I{stage / 'include'}",
        f"-I{stage / 'src'}", f"-I{stage / 'src/dos'}", f"-I{stage / 'sdl-include'}", f"-I{root / 'compat/dosbox/host'}",
        str(root / "compat/dosbox/host/test_cdrom_absd.cpp"), "-o", str(cdrom_test),
    ], check=True)
    subprocess.run([str(cdrom_test)], check=True)
    fake_cxx = Path(temporary) / "fake-cxx"
    fake_driver = fake_cxx / "bin/absd-c++"
    fake_driver.parent.mkdir(parents=True)
    fake_driver.write_text("#!/bin/sh\nexit 0\n")
    fake_driver.chmod(0o755)
    occupied = Path(temporary) / "occupied-out"
    occupied.mkdir()
    refusal = subprocess.run([
        str(root / "compat/dosbox/build-dosbox.sh"),
    ], env=dict(os.environ, ABSD_CXX_BUILD=str(fake_cxx), ABSD_DOSBOX_BUILD_ROOT=str(Path(temporary) / "unused"),
                ABSD_DOSBOX_SOURCE=str(stage), ABSD_DOSBOX_OUT=str(occupied)),
       capture_output=True, text=True)
    assert refusal.returncode == 1, refusal
    assert "fresh build root" in refusal.stdout + refusal.stderr, refusal.stdout + refusal.stderr
print("DOSBOX SDL SOURCE AND CONFIG OK")
