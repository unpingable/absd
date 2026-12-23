#!/usr/bin/env python3
"""Host checks of the base userland ports (userland/README.md, "Checks").

Run by scripts/build-userland.sh after both builds. For every port in
userland/Makefile's UTILS:

  gate     the kit's ELF gate, scripts/check-c-elf.py --map, on the ABSD ELF;
  demand   the names the port's ABSD objects and the libutil/libutf members
           they pull reference and do not define, classified as
           scripts/userland-demand.py classifies: every name must be defined
           by Picolibc, the kit or the adapter (no MISSING, no name refused
           at link time); names the adapter answers with a run-time refusal
           are listed. The set is compared with the port's rows in
           userland/DEMAND.tsv (the unpatched probe) and with the demand of
           the host REFERENCE objects (gcc, glibc); the differences are
           written to <build>/demand/<port>.txt and counted;
  host     every userland/cases.tsv case run on the REFERENCE binary
           (argv[0] /bin/<utility> as on ABSD, ruling D-21; empty
           environment, fresh directory of
           FIXTURES) must match its pin in userland/expected/ (status,
           stdout, stderr and, when the case created, changed or removed
           a file in its directory, a "--- files" section naming each
           with its new content). --update writes the pins instead.

The ABSD ELFs are not run: the kit has no host-run route. A passing check
says the ports are well-formed, reproducible, fully resolved, and that the
cases' expected outputs are pinned; it does not say the ABSD binaries behave
like the reference. That is the guest qualification's (T5) to show, with
userland/divergences.tsv naming the cases whose ABSD outcome must differ.

Prints `USERLAND BUILD OK ports=<n> reproducible=2 gate=<n> unresolved=0
host_cases=<n> guest=unverified`.
"""
import importlib.util, io, json, os, shlex, shutil, subprocess, sys, tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("userland_demand", ROOT / "scripts" / "userland-demand.py")
ud = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ud)
OUT = Path(os.environ.get("ABSD_USERLAND_BUILD", ud.CAMP / "userland-build"))
UPDATE = "--update" in sys.argv[1:]

# Every case's working directory. older.txt is older than words.txt
# (mtimes set explicitly: test -nt); dir/ is an empty directory.
FIXTURES = {
    "toolbox.txt": "abc  123\nété\n".encode(),
    "words.txt": b"b\na\na\nc\nc\nc\n",
    "words2.txt": b"b\na\nx\nc\nc\nc\n",
    "words-short.txt": b"b\na\na\n",
    "lines.txt": b"".join(b"line %d.%d\n" % (i, i) for i in range(1, 7)),
    "nums.txt": b"10\n9\n100\n-3\n9\n",
    "sort-stock.csv": b"card,12\ncups,48\npens,24\ncard,18\ntape,3\nmarkers,6\n",
    "passwd.txt": b"root:x:0:0:root:/root:/bin/sh\noperator:x:1000:1000:operator:/home/operator:/bin/absd-sh\n"
                  b"daemon:x:1:1:daemon:/:/bin/false\n",
    "bin.dat": bytes(range(0, 40)),
    "empty.txt": b"",
    "basic.ustar": (ROOT / "userland/tar-vectors/basic.ustar").read_bytes(),
    "bad.ustar": b"invalid archive",
    "zero48.dat": bytes(48),
    "high.dat": bytes([128,255]),
    "older.txt": b"old\n",
    # one entry per directory level, so a traversal's order is the same on
    # every filesystem (find; readdir order is the server's, CPA-032)
    "tree/sub/leaf.txt": b"leaf\n",
    # ed command scripts (fed as stdin)
    "ed-new.ed": b"a\n#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n.\nw hello.c\nq\n",
    "ed-new-file.ed": b"a\n#include <stdio.h>\nint main(void) { puts(\"preview4-native-c-ok\"); return 0; }\n.\nw\nq\n",
    "ed-edit.ed": b"2,3d\n1s/line/LINE/\n$a\nadded\n.\n,n\nw\nq\n",
    "ed-global.ed": b"g/c/s//C/\n,p\nQ\n",
    "ed-undo.ed": b"1d\nu\n1p\nQ\n",
    "ed-read.ed": b"r words-short.txt\n,p\nQ\n",
    "ed-shell.ed": b"!echo hi\nh\nQ\n",
    "find-ok.y": b"y\n",
    "ed-wshell.ed": b"a\nx\n.\nw !cat\nh\nQ\n",
    "ed-modified.ed": b"a\nx\n.\nq\nh\nQ\n",
    "ed-eof.ed": b"a\nunsaved\n.\n",
    "ed-help.ed": b"h\nq\n",
    # developer tranche (comm, strings)
    "sorted-a.txt": b"apple\nbanana\ncherry\n",
    "sorted-b.txt": b"banana\ncherry\ndate\n",
    "strings.dat": b"\x00\x01ELF\x02\x03hello world\x00ab\x00\xfftail-run\nxyz\x00",    # patch (userland/patch): targets, then patches; names prefixed pt-
    "pt-old.c": b"a\nb\nc\nd\ne\nf\ng\nh\n",
    "pt-patched.c": b"a\nb\nc\nD\ne\nf\ng\nh\nI\n",
    "pt-offset.c": b"X\nY\nZ\na\nb\nc\nd\ne\nf\ng\nh\n",
    "pt-fuzz.c": b"a\nB\nc\nd\ne\nf\ng\nh\n",
    "pt-del.c": b"q\nr\n",
    "pt-good.diff": b'--- "a/pt-old.c"\n+++ "b/pt-old.c"\n@@ -1,7 +1,7 @@\n a\n b\n c\n-d\n+D\n e\n f\n g\n@@ -8 +8,2 @@\n h\n+I\n',
    "pt-offset.diff": b'--- "a/pt-offset.c"\n+++ "b/pt-offset.c"\n@@ -1,7 +1,7 @@\n a\n b\n c\n-d\n+D\n e\n f\n g\n@@ -8 +8,2 @@\n h\n+I\n',
    "pt-fuzz.diff": b'--- a/pt-fuzz.c\n+++ b/pt-fuzz.c\n@@ -1,7 +1,7 @@\n a\n b\n c\n-d\n+D\n e\n f\n g\n',
    "pt-fail.diff": b"--- a/pt-old.c\n+++ b/pt-old.c\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n@@ -6,3 +6,3 @@\n f\n-QQ\n+R\n h\n",
    "pt-trav.diff": b"--- /dev/null\n+++ b/../evil.c\n@@ -0,0 +1 @@\n+pwn\n",
    "pt-abs.diff": b"--- /dev/null\n+++ /tmp/absd-patch-evil.c\n@@ -0,0 +1 @@\n+pwn\n",
    "pt-badhdr.diff": b"--- a/pt-old.c\n+++ b/pt-old.c\n@@ -1,x +1 @@\n a\n",
    "pt-short.diff": b"--- a/pt-old.c\n+++ b/pt-old.c\n@@ -1,3 +1,3 @@\n a\n-b\n",
    "pt-junk.diff": b"--- a/pt-old.c\n+++ b/pt-old.c\n@@ -1,2 +1,2 @@\n a\n*b\n",
    "pt-nofile.diff": b"@@ -1 +1 @@\n-a\n+b\n",
    "pt-create.diff": b"--- /dev/null\n+++ b/pt-new.c\n@@ -0,0 +1,2 @@\n+n1\n+n2\n",
    "pt-create-exists.diff": b"--- /dev/null\n+++ b/pt-old.c\n@@ -0,0 +1 @@\n+n1\n",
    "pt-delete.diff": b"--- a/pt-del.c\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-q\n-r\n",
    "pt-delete-mismatch.diff": b"--- a/pt-old.c\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n",
    "pt-noeol.diff": b"--- a/pt-old.c\n+++ b/pt-old.c\n@@ -6,3 +6,3 @@\n f\n g\n-h\n+h\n\\ No newline at end of file\n",
    "pt-missing.diff": b"--- a/pt-none.c\n+++ b/pt-none.c\n@@ -1 +1 @@\n-a\n+b\n",
    "pt-bin.diff": b"--- a/bin.dat\n+++ b/bin.dat\n@@ -1 +1 @@\n-a\n+b\n",
    "pt-interior.diff": b"--- a/pt-offset.c\n+++ b/pt-offset.c\n@@ -1,3 +1,3 @@\n-a\n+A\n b\n-c\n+C\n",
    "pt-alias-dot.diff": b"--- pt-old.c\n+++ pt-old.c\n@@ -1 +1 @@\n-a\n+A\n--- ./pt-old.c\n+++ ./pt-old.c\n@@ -2 +2 @@\n-b\n+B\n",
    "pt-alias-slash.diff": b"--- tree/sub/leaf.txt\n+++ tree/sub/leaf.txt\n@@ -1 +1 @@\n-leaf\n+LEAF\n--- tree//sub/./leaf.txt\n+++ tree//sub/./leaf.txt\n@@ -1 +1 @@\n-leaf\n+Leaf\n",
    "pt-date-next-line.diff": b"--- a/pt-old.c\t\n1970\n+++ b/pt-old.c\n@@ -1 +1 @@\n-a\n+A\n",
    # expand / unexpand: tab-indented source, space-indented source
    "tabs.txt": b"\tint x;\n\t\ty = 1;\nab\tcd\tef\n",
    "spaces.txt": b"        int x;\n                y = 1;\nab      cd      ef\n",
    "stops.txt": b"a\tb\tc\td\n",
    "lead-stops.txt": b"\t\t\tx\n          y\n",
    "utf8-tabs.txt": "\u00e9\tx\nab\bc\td\n".encode(),
    # join: two build manifests (path, digest) sorted by path, and key edges
    "build-a.sha": b"bin/cat 1111\nbin/cc 2222\nbin/make 3333\nlib/libc.a 4444\n",
    "build-b.sha": b"bin/cat 1111\nbin/make 9999\nlib/libc.a 4444\nlib/libm.a 5555\n",
    "digest-names.txt": b"1111 cat\n4444 libc\n",
    "key-only.txt": b"bin/cat\nbin/make\n",
    "colon-a.txt": b"ab:1\nab0:2\n",
    "colon-b.txt": b"ab0:x\n",
    "dup-a.txt": b"k 1\nk 2\n",
    "dup-b.txt": b"k x\nk y\n",
    # xargs: quoting, a 40-argument batch (the runtime takes 32 counting
    # argv[0]), -I lines with blanks, an -E marker, one argument longer than
    # any startup record, and an unterminated quote
    "xargs-quoted.txt": b"a b\n'c d' \"e f\" g\\ h\n",
    "xargs-40.txt": b"".join(b"%d\n" % i for i in range(1, 41)),
    "xargs-lines.txt": b"one two\nthree\n",
    "xargs-eof.txt": b"a b STOP c\n",
    "xargs-tests.txt": b"1\n2\n1\n",
    "xargs-long.txt": b"x" * 8200 + b"\n",
    "xargs-open-quote.txt": b"a 'b c\n",
    # Beyond stdio's readahead: an inherited child stdin would consume items
    # that xargs has not parsed yet instead of seeing EOF.
    "xargs-many.txt": " ".join(f"item{i:04d}" for i in range(1000)).encode() + b"\n",
    "pt-date-epoch.diff": b"--- a/pt-epoch.c\t1970-01-01 00:00:00.000000000 +0000\n+++ b/pt-epoch.c\t2026-11-16 12:00:00.000000000 +0000\n@@ -0,0 +1 @@\n+x\n",
}
MTIMES = {"older.txt": 1_000_000_000, "words.txt": 1_500_000_000}
# make's cases only (run_case): a two-step plan with one source and a phony
# target, and a captured evaluation whose value names the goal's prerequisite
# (so the guest shows the captured text in its "don't know how to make").
MAKE_FIXTURES = {
    "plan.mk": b"OUT = out.txt\nall: $(OUT)\n$(OUT): in.txt\n\tcat in.txt > $(OUT)\n"
               b"clean:\n\trm -f $(OUT)\n.PHONY: all clean\n",
    "in.txt": b"in\n",
    "capture.mk": b"X != echo hi\nall: $(X)\n",
}


def utils():
    for line in (ROOT / "userland/Makefile").read_text().splitlines():
        if line.startswith("UTILS := "):
            return line.split()[2:]
    sys.exit("check-userland: no UTILS in userland/Makefile")


def lib_table(side):
    objs = sorted((OUT / "obj" / side / "libutf").glob("*.o")) + sorted((OUT / "obj" / side / "libutil").glob("*.o"))
    return ud.members(objs)


# Ports that link the shared spawn unit (userland/Makefile SPAWN_UTILS), and
# its objects there (SPAWN_OBJS).
SPAWN_PORTS = ("xargs", "env", "find", "ed")
SPAWN_OBJECTS = ("absd_spawn.o", "absd_spawn_path.o")


def port_objects(side, u):
    """The port's own objects: make's are the pdpmake sources, compiled
    separately (userland/Makefile); xargs and env add the spawn unit's two;
    every other port has one object. Missing objects (or, for make, xargs and
    env, any missing or extra object) return [], which the demand check
    refuses rather than counting zero names."""
    if u == "make":
        # Exactly the sources userland/Makefile compiles, each required: a
        # partial or stale object set would under- or over-count the demand.
        port = ROOT / "cports" / "pdpmake"
        sources = sorted(p.stem for p in (port / "upstream").glob("*.c")) + ["pd_metadata", "pd_process", "absd_spawn"]
        objs = [OUT / "obj" / side / "pdpmake" / f"{name}.o" for name in sources]
        present = sorted((OUT / "obj" / side / "pdpmake").glob("*.o"))
        return objs if all(o.is_file() for o in objs) and sorted(objs) == present else []
    if u in SPAWN_PORTS:
        # The port's object and exactly the spawn unit's two (userland/Makefile
        # SPAWN_OBJS), each required.
        spawn = [OUT / "obj" / side / "spawn" / name for name in SPAWN_OBJECTS]
        objs = [OUT / "obj" / side / f"{u}.o"] + spawn
        present = sorted((OUT / "obj" / side / "spawn").glob("*.o"))
        return objs if all(o.is_file() for o in objs) and sorted(spawn) == present else []
    obj = OUT / "obj" / side / f"{u}.o"
    return [obj] if obj.is_file() else []


def probe_rows():
    rows = {}
    for line in (ROOT / "userland/DEMAND.tsv").read_text().splitlines():
        if line.startswith("#"):
            continue
        f = line.split("\t")
        rows.setdefault(f[0], set()).add(f[1])
    return rows


def tree_directories(work):
    return {str(p.relative_to(work)) for p in work.rglob("*") if p.is_dir()}


def tree_files(work):
    return {str(p.relative_to(work)): p.read_bytes() for p in sorted(work.rglob("*")) if p.is_file()}


def run_case(cid, util, stdin, args):
    work = OUT / "cases" / cid
    if work.exists():
        shutil.rmtree(work)
    (work / "dir").mkdir(parents=True)
    if util == "rmdir":
        (work / "empty-tree/child").mkdir(parents=True)
    if util == "make":
        # make's own fixture, kept out of FIXTURES so directory listings in
        # other utilities' cases stay as pinned.
        for name, data in MAKE_FIXTURES.items():
            (work / name).write_bytes(data)
    for name, data in FIXTURES.items():
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_bytes(data)
    for name, t in MTIMES.items():
        os.utime(work / name, (t, t))
    binary = OUT / "linux" / util
    data = FIXTURES[stdin] if stdin != "-" else b""
    # argv[0] is /bin/<util>, the platform's form (controller ruling D-21:
    # absd-sh starts a bare name as /bin/<util>; compat-matrix.py and
    # cports-matrix.py run their Linux twins the same way).
    r = subprocess.run([f"/bin/{util}", *args], executable=str(binary), cwd=work, env={}, input=data,
                       capture_output=True, timeout=30)
    return format_result(r.returncode, r.stdout, r.stderr, tree_files(work), case_id=cid, directories=tree_directories(work))


def tar_create_contents(data):
    """Only tar-create's bounded contents/hierarchy comparison, not metadata.

    The raw archive stays in the owning case evidence. Strict ustar headers,
    end records and regular/directory types are required before projection.
    This fixture helper establishes no general archive validation guarantee.
    """
    if len(data)>131072:raise ValueError("tar-create fixture exceeds bound")
    rows=[];end=0
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        for member in archive:
            if len(rows)>=16:raise ValueError("tar-create too many fixture members")
            header=data[member.offset:member.offset+512]
            if header[257:265]!=b'ustar\x0000':raise ValueError("not native ustar")
            if member.offset != end:raise ValueError("noncontiguous native records")
            if header[156:157] not in (b'0',b'\x00',b'5'):raise ValueError("extension/non-native header")
            if member.offset_data != member.offset+512:raise ValueError("hidden extension header")
            if member.isfile():
                content=archive.extractfile(member).read()
                rows.append([member.name,'file',content.hex()])
            elif member.isdir():rows.append([member.name.rstrip('/'),'directory'])
            else:raise ValueError("unsupported tar-create member type")
            end=member.offset_data+((member.size+511)//512)*512
    if len(data)<end+1024 or any(data[end:]):raise ValueError("missing/nonzero end records")
    return (json.dumps(rows,separators=(',',':'))+'\n').encode()


def format_result(status, stdout, stderr, after, case_id=None, directories=None):
    """A case's pin bytes: status, stdout, stderr and, when the case
    created, changed or removed a file of its directory (`after`: every
    file below it, relative name -> bytes), the "--- files" section.
    Also the guest runner's (scripts/userland-matrix.py) formatting."""
    if case_id == "tar-create" and "made.ustar" in after:
        after = dict(after)
        after["made.ustar"] = tar_create_contents(after["made.ustar"])
    out = (b"status %d\n--- stdout\n" % status) + stdout + b"--- stderr\n" + stderr
    # Files the case created, changed or removed in its directory (none for
    # most cases, whose pins then end at stderr): a written file, or a
    # scratch file left behind, shows here.
    changed = sorted(n for n in set(after) | set(FIXTURES) if after.get(n) != FIXTURES.get(n))
    if changed:
        out += b"--- files\n"
        for n in changed:
            if n not in after:
                out += b"removed %s\n" % n.encode()
            else:
                out += b"file %s %d\n" % (n.encode(), len(after[n])) + after[n]
    # New rmdir cases include directory post-state; legacy file-only cases
    # keep their existing byte format. Missing observations fail closed.
    if case_id and case_id.startswith("rmdir-"):
        if directories is None:
            raise ValueError("rmdir requires observed directory post-state")
        out += b"--- directories\n" + b"".join(name.encode() + b"\n" for name in sorted(directories))
    return out


def main():
    ports = utils()
    posix_a = ud.CPORTS / "lib" / "libabsd-posix.a"
    classify = ud.classifier(posix_a)
    probe = probe_rows()
    abs_lib, lin_lib = lib_table("absd"), lib_table("linux")
    (OUT / "demand").mkdir(exist_ok=True)
    gates = unresolved = 0
    failures = []
    for u in ports:
        elf = OUT / "absd" / u
        g = subprocess.run([sys.executable, "-I", ROOT / "scripts/check-c-elf.py", elf, "--map", f"{elf}.map"],
                           capture_output=True, text=True)
        print(g.stdout.strip().replace(str(OUT) + "/", ""))
        if g.returncode == 0:
            gates += 1
        else:
            failures.append(f"{u}: gate")
        aobjs, lobjs = port_objects("absd", u), port_objects("linux", u)
        if not aobjs or not lobjs:
            failures.append(f"{u}: no objects for the demand check")
            continue
        standalone = u in {"diff", "hexdump", "make"}
        need, pulled = ud.closure(aobjs, {} if standalone else abs_lib)
        lneed, _ = ud.closure(lobjs, {} if standalone else lin_lib)
        lines, bad, runtime_refusals, counts = [], [], [], {}
        for name in sorted(need):
            b, links, note = classify(name)
            counts[b] = counts.get(b, 0) + 1
            lines.append(f"{name}\t{b}\t{'yes' if links else 'no'}\t{note}")
            if not links or b == "MISSING":
                bad.append(name)
            elif b == "REFUSED":
                runtime_refusals.append(name)
        unresolved += len(bad)
        if bad:
            failures.append(f"{u}: unresolved {' '.join(bad)}")
        vs_probe_add = sorted(need - probe.get(u, set()))
        vs_probe_drop = sorted(probe.get(u, set()) - need)
        only_absd = sorted(need - lneed)
        only_linux = sorted(lneed - need)
        report = [f"# {u}: ABSD demand (bucket, links, note); members pulled: "
                  + " ".join(sorted(Path(p).parent.name + "/" + Path(p).name for p in pulled))]
        report += lines
        if u not in probe:
            report.append("# no historical unpatched probe for this utility; direct compiled demand above is authoritative")
        report.append(f"# against userland/DEMAND.tsv (unpatched probe): +{' +'.join(vs_probe_add) or ''} -{' -'.join(vs_probe_drop) or ''}")
        report.append(f"# only in the ABSD demand: {' '.join(only_absd)}")
        report.append(f"# only in the REFERENCE (gcc, glibc) demand: {' '.join(only_linux)}")
        (OUT / "demand" / f"{u}.txt").write_text("\n".join(report) + "\n")
        print(f"DEMAND {u} names={len(need)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
              + f" unresolved={len(bad)} runtime_refusals={','.join(runtime_refusals) or '-'}"
              + f" vs_probe=+{len(vs_probe_add)}/-{len(vs_probe_drop)} vs_reference=+{len(only_absd)}/-{len(only_linux)}")
    exp_dir = ROOT / "userland" / "expected"
    cases = 0
    seen = set()
    for line in (ROOT / "userland/cases.tsv").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        f = line.split("\t")
        if len(f) != 4:
            sys.exit(f"check-userland: bad case row: {line!r}")
        cid, util, stdin, args = f
        if util not in ports:
            sys.exit(f"check-userland: {cid}: {util} is not a port")
        seen.add(cid)
        got = run_case(cid, util, stdin, shlex.split(args))
        pin = exp_dir / cid
        if UPDATE:
            pin.write_bytes(got)
        elif not pin.exists() or pin.read_bytes() != got:
            failures.append(f"case {cid}: differs from userland/expected/{cid}")
            sys.stdout.write(f"CASE {cid} DIFFERS\n" + got.decode(errors="replace"))
        cases += 1
    stale = sorted(p.name for p in exp_dir.iterdir() if p.name not in seen)
    if stale:
        failures.append("pins without a case: " + " ".join(stale))
    div = ROOT / "userland/divergences.tsv"
    for line in div.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.split("\t")[0] not in seen:
            failures.append(f"divergences.tsv names no case: {line.split(chr(9))[0]}")
    if failures:
        print("check-userland: " + "; ".join(failures), file=sys.stderr)
        sys.exit(1)
    print(f"USERLAND BUILD OK ports={len(ports)} reproducible=2 gate={gates} unresolved={unresolved} "
          f"host_cases={cases} guest=unverified")


if __name__ == "__main__":
    main()
