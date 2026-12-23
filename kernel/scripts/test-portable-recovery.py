"""Exercise the two firmware payloads and the actual served-init prompt branch.

Supply the platform checkout, the Multiboot ELF and two host cargo output
directories (kernel --lib and platform -p absd-fs -p absd-fsd --lib).
"""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

K = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
for name in ("platform", "elf", "kernel_lib", "platform_lib"):
    parser.add_argument(name, type=Path)
args = parser.parse_args()
sys.path.insert(0, str(args.platform.resolve() / "scripts"))
import native_installer as pa

# Reuse the sparse installer disk and FSD's write-counting disk. Compile
# the actual init decision with a read-only checker and a counting console.
memory = (K / "src/native_installer_tests.rs").read_text().split("fn payload()", 1)[0]
memory = memory.split("fn install(", 1)[0] + "#[derive(Default)]" + memory.split("#[derive(Default)]", 1)[1]
guard = (args.platform / "fsd/src/write_guard.rs").read_text()
disk = guard.split("mod tests {", 1)[1].split("fn assessment(", 1)[0]
disk += "    fn stopped_boot(" + guard.split("    fn stopped_boot(", 1)[1].split("#[test]", 1)[0]
init = (K / "user/src/bin/init.rs").read_text()
local = init.split("LOCAL_FENCE = ", 1)[1].split(";", 1)[0]
decision = init.split("    let resume_local =", 1)[1].split("    let (server_child,", 1)[0]
test = (K / "scripts/portable-recovery.rs").read_text()
source = (test.replace("// INSTALL_DISK", memory).replace("// GUARD_DISK", disk)
          .replace("INIT_LOCAL", local).replace("INIT_DECISION;", decision))
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    src = work / "route.rs"
    src.write_text(source)
    cmd = ["rustc", "--edition=2024", "-O", "-Cpanic=abort", str(src), "-o", str(work / "route")]
    for name, target in [("absd_kernel", args.kernel_lib), ("absd_fs", args.platform_lib),
                         ("absd_fsd", args.platform_lib)]:
        cmd += ["--extern", f"{name}={target}/lib{name}.rlib", "-L", f"dependency={target}/deps"]
    subprocess.run(cmd, check=True)
    env = pa.media.clean_env(pa.EPOCH)
    profile = pa.layout.load_profile()
    cfg = pa.layout.grub_config(profile, pa.PORTABLE_ROOT)
    plan = dict(schema="absd-native-install-plan/2", boot_line="physical", policy="attended-only")
    esp, _, _ = pa.layout.build_esp(work, profile, args.elf, cfg, "0000-0000", "00000000",
                                    "{}\n", pa.EPOCH, env, boot_expectation={"plan": plan})
    state = work / "state"
    state.write_bytes(b"S" * 512)
    payload = work / "payload"
    payload.write_bytes(pa.portable_payload(esp, state, pa.bios_loader(work, env)))
    subprocess.run([work / "route", payload], check=True)
