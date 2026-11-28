"""absd-net's entropy and TCP ISNs: link entropy only, RFC 6528, no fallback.

absd-net fills smoltcp's generator seed and each stack's 128-bit ISN key
from `Link::fill_entropy` (RDRAND on ABSD) and refuses to open without
them; patches/smoltcp-0.14-absd-isn.patch makes every TCP ISN the
4-microsecond clock plus SipHash-2-4 of the tuple under that key, and a
socket without a key refuses to listen or connect. Each mutant below alters
a private copy of net/ or of the staged patched smoltcp
(scripts/stage-smoltcp.sh) and must be rejected by the named host test;
the unaltered copies must pass them all. A crate depending on absd-net (no
tests) must not be able to call the predictable test filler, and must when
the filler is ungated. The checkout itself is never modified.
"""
import argparse, hashlib, json, os, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = "net/src/lib.rs"
TCP = "smoltcp/src/socket/tcp.rs"
FILL = "    link.fill_entropy(&mut bytes).map_err(|_| NetError::Entropy)?;\n"
SEED = "    Ok(u64::from_le_bytes(bytes))\n"
DHCP = "config.random_seed = seed(&mut port.link).map_err(|_| Error::Entropy)?;"
ISN_SUM = "Some(TcpSeqNumber(clock.wrapping_add(hasher.finish() as u32) as i32))"
T = "tests::entropy::"
# (name, [(path, old, new)], cargo features, the test that must reject it)
MUTANTS = [
    # The pre-fix seed: the drawn value mixed with the clock.
    ("clock-seed", [(LIB, SEED, "    Ok(u64::from_le_bytes(bytes) ^ link.now_ms())\n")],
     [], T + "the_seed_is_the_drawn_bytes_alone"),
    # The pre-fix fallback: MAC XOR clock when there is no entropy.
    ("mac-clock-fallback", [(LIB, FILL,
     "    if link.fill_entropy(&mut bytes).is_err() {\n"
     "        let mut mac = [0u8; 8];\n"
     "        mac[..6].copy_from_slice(&link.mac());\n"
     "        bytes = (u64::from_le_bytes(mac) ^ link.now_ms()).to_le_bytes();\n"
     "    }\n")],
     [], T + "a_link_without_entropy_cannot_open_a_stack"),
    # A partial or failed fill accepted as a seed.
    ("ignore-fill-error", [(LIB, FILL, "    let _ = link.fill_entropy(&mut bytes);\n")],
     [], T + "a_link_without_entropy_cannot_open_a_stack"),
    # Half the seed width.
    ("half-width-seed", [(LIB, SEED, "    Ok(u64::from_le_bytes(bytes) & 0xffff_ffff)\n")],
     [], T + "the_seed_is_the_drawn_bytes_alone"),
    # The DHCP owner falling back to the clock.
    ("dhcp-clock-fallback", [("net/src/dhcp.rs", DHCP,
     "config.random_seed = seed(&mut port.link).unwrap_or(now);")],
     ["--features", "dhcpv4"], "dhcp::tests::acquisition_refuses_without_entropy_and_sends_nothing"),
    # A constant ISN key instead of the drawn one.
    ("constant-secret", [(LIB, "    Ok(secret)\n", "    let _ = secret;\n    Ok([0x42; 16])\n")],
     [], T + "the_isn_is_the_keyed_hash_of_the_tuple_plus_the_clock"),
    # The patch: the keyed hash term dropped (ISN = clock).
    ("drop-hash-term", [(TCP, ISN_SUM, "Some(TcpSeqNumber(clock as i32))")],
     [], T + "the_isn_is_the_keyed_hash_of_the_tuple_plus_the_clock"),
    # The patch: only the ports hashed.
    ("hash-ports-only", [
        (TCP, "        address(&mut hasher, tuple.local.addr);\n", ""),
        (TCP, "        address(&mut hasher, tuple.remote.addr);\n", "")],
     [], T + "isns_of_different_tuples_are_unrelated"),
    # The patch: no clock term.
    ("drop-clock-term", [(TCP, ISN_SUM,
     "Some(TcpSeqNumber({ let _ = clock; hasher.finish() as u32 } as i32))")],
     [], T + "the_same_tuple_advances_with_the_clock"),
    # The patch: a socket without a key takes smoltcp's generator (upstream).
    ("generator-fallback", [
        (TCP, "        if self.isn_secret.is_none() {\n            return Err(ListenError::InvalidState);\n        }\n", ""),
        (TCP, "        if self.is_open() || self.isn_secret.is_none() {", "        if self.is_open() {"),
        (TCP, "        let IsnSecret(k0, k1) = self.isn_secret?;\n",
         "        let Some(IsnSecret(k0, k1)) = self.isn_secret else {\n"
         "            return Some(TcpSeqNumber(cx.rand().rand_u32() as i32));\n"
         "        };\n")],
     [], T + "a_socket_without_a_secret_refuses_to_listen_or_connect"),
]
TESTS = sorted({m[3] for m in MUTANTS})

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
work.mkdir(parents=True, exist_ok=True)
STAGED = ROOT / ".staged-smoltcp/smoltcp"
if "pub fn set_isn_secret" not in (STAGED / "src/socket/tcp.rs").read_text():
    raise SystemExit("smoltcp is not staged with the ISN patch (scripts/stage-smoltcp.sh)")
sources = sorted({ROOT / "net/src/lib.rs", ROOT / "net/src/dhcp.rs",
                  ROOT / "patches/smoltcp-0.14-absd-isn.patch", Path(__file__).resolve()})
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "sha256": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
               for f in sources},
}, indent=2) + "\n")


PATCH_SECTION = '\n[workspace]\n\n[patch.crates-io]\nsmoltcp = {{ path = "{smoltcp}" }}\n'


def copy(name):
    # net/ is copied; every other top-level entry (runtime/, src/ that net
    # includes by relative path, ...) is the repository's own, linked.
    base = work / name
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir()
    for entry in ROOT.iterdir():
        if entry.name not in ("net", "target", ".git") and not entry.name.startswith(".host-target"):
            (base / entry.name).symlink_to(entry)
    crate = base / "net"
    shutil.copytree(ROOT / "net", crate, ignore=shutil.ignore_patterns("target"))
    shutil.copytree(STAGED, base / "smoltcp")
    # A standalone workspace on this copy of the patched smoltcp, pinned by
    # the repository's own lock.
    with open(crate / "Cargo.toml", "a") as manifest:
        manifest.write(PATCH_SECTION.format(smoltcp=base / "smoltcp"))
    shutil.copy(ROOT / "Cargo.lock", crate / "Cargo.lock")
    return crate


def run(crate, features, tests, log):
    env = dict(os.environ)
    env.pop("RUSTFLAGS", None)
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--release",
         "--target", "x86_64-unknown-linux-gnu",
         "--target-dir", str(work / "target")] + features + ["--"] + tests + ["--exact"],
        cwd=crate, env=env, capture_output=True, text=True, timeout=3000)
    log.write_text(result.stdout + result.stderr)
    return result


FILLER = "predictable_test_entropy"


def dependent_can_call_filler(crate, name):
    """Compiles a crate depending on absd-net as every dependent does (a
    normal dependency, every feature, no tests) that calls the predictable
    test filler; reports whether it compiled. (The name alone is no
    evidence: rustc records cfg-removed item names in the rlib.)"""
    probe = crate.parent / "filler-probe"
    (probe / "src").mkdir(parents=True, exist_ok=True)
    (probe / "Cargo.toml").write_text(
        '[package]\nname = "filler-probe"\nversion = "0.0.0"\nedition = "2024"\n\n'
        f'[dependencies]\nabsd-net = {{ path = "{crate}", features = ["dhcpv4"] }}\n'
        + PATCH_SECTION.format(smoltcp=crate.parent / "smoltcp"))
    (probe / "src/lib.rs").write_text(
        "pub fn fill(bytes: &mut [u8]) -> Result<(), i64> {\n"
        f"    absd_net::{FILLER}(bytes)\n}}\n")
    shutil.copy(crate / "Cargo.lock", probe / "Cargo.lock")
    env = dict(os.environ)
    env.pop("RUSTFLAGS", None)
    result = subprocess.run(
        ["cargo", "+1.95.0", "check", "--offline", "--release",
         "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(work / "probe-target")],
        cwd=probe, env=env, capture_output=True, text=True, timeout=3000)
    (work / f"probe-{name}.log").write_text(result.stdout + result.stderr)
    if result.returncode and "E0425" not in result.stderr:
        raise SystemExit(f"filler probe failed for another reason ({name}); see probe-{name}.log")
    return result.returncode == 0


crate = copy("production")
if dependent_can_call_filler(crate, "production"):
    raise SystemExit(f"a dependent of absd-net can call {FILLER}")
print(f"PASS no dependent of absd-net can call {FILLER}", flush=True)
for features in ([], ["--features", "dhcpv4"]):
    wanted = [t for t in TESTS if features or not t.startswith("dhcp::")]
    result = run(crate, features, wanted, work / f"production{'-dhcp' if features else ''}.log")
    if result.returncode or f"{len(wanted)} passed" not in result.stdout:
        raise SystemExit("production failed " + " ".join(wanted))
print(f"PASS production entropy and ISN tests ({len(TESTS)})", flush=True)

if a.mutants:
    for name, edits, features, test in MUTANTS:
        crate = copy(name)
        for path, old, new in edits:
            text = (crate.parent / path).read_text()
            assert text.count(old) == 1, (name, old)
            (crate.parent / path).write_text(text.replace(old, new, 1))
        result = run(crate, features, [test], work / f"{name}.log")
        output = result.stdout + result.stderr
        if result.returncode != 101 or "panicked at" not in output or "1 failed" not in output:
            raise SystemExit(f"SURVIVED {name}: {test} did not reject it (rc {result.returncode})")
        print(f"KILLED {name}: {test}", flush=True)
        shutil.rmtree(work / name)
    # The check itself: the filler ungated, as fd243f8d shipped it, is seen.
    crate = copy("ungated-filler")
    lib = crate / "src/lib.rs"
    text = lib.read_text()
    gate = "#[cfg(test)]\npub(crate) fn predictable_test_entropy("
    assert text.count(gate) == 1
    lib.write_text(text.replace(gate, "pub fn predictable_test_entropy(", 1))
    if not dependent_can_call_filler(crate, "ungated-filler"):
        raise SystemExit("SURVIVED ungated-filler: the dependent probe did not reach the filler")
    print("KILLED ungated-filler: dependent probe", flush=True)
    shutil.rmtree(work / "ungated-filler")
    print(f"MUTANTS {len(MUTANTS) + 1}/{len(MUTANTS) + 1} KILLED", flush=True)
