#!/usr/bin/env python3
"""Build an optional static ncurses developer archive for the C7 C kit."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile

PORT = Path(__file__).resolve().parent
ROOT = PORT.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import c_kit_source

TERMINALS = ("dumb", "absd-xterm")
HEADERS = ("curses.h", "ncurses_dll.h", "term.h", "termcap.h", "unctrl.h")


def tool(*args):
    return subprocess.check_output(args, text=True).strip()


def build(args):
    name, version, url, digest, licence = (PORT / "PIN").read_text().splitlines()[1].split("\t")
    blob = args.source.read_bytes()
    source_digest = hashlib.sha256(blob).hexdigest()
    if source_digest != digest:
        raise ValueError("ncurses source SHA-256 does not match PIN")

    kit = args.kit.resolve()
    receipt = (kit / "BUILT-FROM").read_text().splitlines()
    kit_identity = c_kit_source.kit_identity(ROOT, kit)
    if kit_identity["kit_dirty"] != "no":
        raise ValueError("a clean terminal-stack C kit is required")
    inputs = {}
    names = ("libabs.a", "libabs_builtins.a", "crt0.o", "libc.a", "libm.a")
    for filename in names:
        path = f"lib/{filename}"
        actual = c_kit_source.digest(kit / path)
        if [entry for entry in receipt if entry.startswith(path + " ")] != [f"{path} {actual}"]:
            raise ValueError(f"C kit {path} differs from BUILT-FROM")
        inputs[path] = actual

    output = args.output.resolve()
    output.mkdir()
    source = output / f"{name}-{version}"
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        archive.extractall(output, filter="data")
    # Expose the standard key code and name without enabling its signal handler.
    for path, old, new in (
        ("include/curses.h.in", "NCURSES_SIGWINCH @cf_cv_enable_sigwinch@", "NCURSES_SIGWINCH 1"),
        ("ncurses/Makefile.in", "USE_SIGWINCH=@cf_cv_enable_sigwinch@", "USE_SIGWINCH=1"),
    ):
        file = source / path
        body = file.read_text()
        if body.count(old) != 1:
            raise ValueError(f"upstream resize key insertion point changed in {path}")
        file.write_text(body.replace(old, new))
    getch = source / "ncurses/base/lib_getch.c"
    body = getch.read_text()
    include = "#include <curses.priv.h>"
    entry = "    if ((win->_delay >= 0) || (IsCbreak(sp) > 1)) {"
    if body.count(include) != 1 or body.count(entry) != 1:
        raise ValueError("upstream wgetch insertion points changed")
    body = body.replace(include, include + "\n" + (PORT / "absd-input.h").read_text())
    body = body.replace(entry, """    if (head == -1 && !sp->_notty && isatty(sp->_ifd)) {
        int rows = sp->_lines;
        int cell_columns = sp->_columns;
        int delay = IsCbreak(sp) > 1 ? (IsCbreak(sp) - 1) * 100 : win->_delay;
        switch (absd_wait_input(sp->_ifd, delay, &rows, &cell_columns)) {
        case ABSD_INPUT_RESIZE:
            if (NCURSES_SP_NAME(resizeterm)(NCURSES_SP_ARGx rows, cell_columns) == ERR)
                returnCode(ERR);
            *result = KEY_RESIZE;
            returnCode(KEY_CODE_YES);
        case ABSD_INPUT_READY:
            break;
        default:
            returnCode(ERR);
        }
    } else
""" + entry)
    getch.write_text(body)
    terminfo_source = source / "misc/terminfo.src"
    upstream_terminfo = terminfo_source.read_bytes()
    terminfo_source.write_bytes(upstream_terminfo + b"\n" + (PORT / "absd-xterm.terminfo").read_bytes())
    scratch = output / "build"
    scratch.mkdir()
    clang = os.environ.get("ABSD_CLANG", "clang-18")
    resource = Path(tool(clang, "-print-resource-dir")) / "include"
    if any(any(ch.isspace() for ch in str(path)) for path in (output, kit, resource)):
        raise ValueError("ncurses makefiles and absd-cc require build paths without whitespace")
    env = dict(os.environ, LC_ALL="C", TMPDIR=str(scratch),
               CC=str(kit / "bin/absd-cc"),
               CPP=shlex.join([clang, "--target=x86_64-unknown-none-elf", "-ffreestanding",
                               "-nostdinc", "-isystem", str(kit / "include"),
                               "-isystem", str(resource), "-E"]),
               BUILD_CC="cc", AR="llvm-ar-18", RANLIB="llvm-ranlib-18",
               CFLAGS="-O2 -Werror=constant-conversion",
               cf_cv_ar_flags="crD", cf_cv_have_tcgetattr="yes",
               ac_cv_func_poll="yes", cf_cv_working_poll="yes")
    # Autoconf's config.sub does not recognize absd. The compiler, headers,
    # startup and linker still come from the ABSD kit.
    options = [
        f"--build={tool('sh', source / 'config.guess')}", "--host=x86_64-unknown-none",
        "--without-cxx", "--without-cxx-binding", "--without-ada",
        "--without-progs", "--without-tests", "--without-manpages",
        "--disable-db-install", "--disable-database", "--disable-widec",
        "--without-debug", "--without-shared", "--without-gpm", "--without-dlsym",
        "--disable-sigwinch", "--disable-sigtstp",
        "--with-fallbacks=" + ",".join(TERMINALS),
    ]
    with (output / "configure.log").open("wb") as log:
        subprocess.run(["sh", source / "configure", *options], check=True, cwd=scratch,
                       env=env, stdout=log, stderr=subprocess.STDOUT)
    with (output / "make.log").open("wb") as log:
        for directory in ("include", "ncurses"):
            subprocess.run(["make", "-j3", "-C", directory], check=True, cwd=scratch,
                           env=env, stdout=log, stderr=subprocess.STDOUT)

    fallback = (scratch / "ncurses/fallback.c").read_bytes()
    for terminal in TERMINALS:
        if f'= "{terminal}|'.encode() not in fallback:
            raise ValueError(f"fallback generation did not produce {terminal}")
    files = {"lib/libncurses.a": (scratch / "lib/libncurses.a").read_bytes()}
    files.update((f"include/{header}", (scratch / "include" / header).read_bytes())
                 for header in HEADERS)
    files["share/ncurses/notices/COPYING"] = (source / "COPYING").read_bytes()
    # Retain the database attribution and original disclaimer up to the
    # first definition. The remainder of the database is excluded.
    terminfo = upstream_terminfo
    notice, delimiter, _ = terminfo.partition(b"\ndumb|80-column dumb tty,")
    if not delimiter:
        raise ValueError("upstream terminfo preamble boundary changed")
    files["share/ncurses/notices/terminfo-source-preamble.txt"] = notice + b"\n"
    files["share/ncurses/absd-xterm.terminfo"] = (PORT / "absd-xterm.terminfo").read_bytes()
    files["share/ncurses/README.md"] = (PORT / "README.md").read_bytes()
    files["ARTIFACT.json"] = (json.dumps({
        "schema": "absd-ncurses-experimental/1",
        "source": {"url": url, "sha256": digest, "licence": licence},
        "platform_commit": c_kit_source.source(ROOT)["commit"],
        "kit_commit": kit_identity["kit_commit"], "kit_archives": inputs, "configure": options,
        "host_generators": {"tic": tool("tic", "-V"), "infocmp": tool("infocmp", "-V")},
        "compiler": tool(clang, "--version").splitlines()[0],
        "fallbacks": TERMINALS,
        "requires": ["cfgetospeed", "tcgetattr", "tcsetattr", "ioctl", "poll"],
        "files": {path: hashlib.sha256(contents).hexdigest()
                  for path, contents in files.items()},
    }, indent=2, sort_keys=True) + "\n").encode()
    package = output / "ncurses-6.6-absd-experimental.tgz"
    with package.open("xb") as stream:
        with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for path, contents in sorted(files.items()):
                    entry = tarfile.TarInfo(path)
                    entry.size = len(contents)
                    archive.addfile(entry, io.BytesIO(contents))
    print(c_kit_source.digest(package), package)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--kit", type=Path, required=True, help="kit/ containing BUILT-FROM")
    parser.add_argument("--output", type=Path, required=True, help="fresh build directory")
    try:
        build(parser.parse_args())
    except (OSError, ValueError, subprocess.CalledProcessError, c_kit_source.Refused) as error:
        sys.exit(f"build-ncurses: {error}")


if __name__ == "__main__":
    main()
