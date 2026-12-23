#!/usr/bin/python3 -I
"""Record base Rust links while rustc's temporary inputs are still available."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_c_members
import optional_packages as policy
import provenance

ROOT = Path(__file__).resolve().parent.parent


def sidecar(path, suffix):
    return path.with_suffix(suffix)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def save(path, doc):
    write(path, encode(doc))


def load(path):
    return json.loads(path.read_bytes())


def fail(message):
    raise policy.InvalidPackage(message)


def deps(path):
    # Both rustc and Clang emit Make depfiles. Only the first dependency
    # rule is needed. Honor escaped spaces and continuations.
    rule = path.read_text().replace("\\\n", "").splitlines()[0]
    _, separator, inputs = rule.partition(": ")
    if not separator or not inputs:
        fail(f"{path}: missing compiler dependencies")
    return [Path(re.sub(r"\\(.)", r"\1", m).replace("$$", "$")).resolve()
            for m in re.findall(r"(?:\\.|[^\s\\])+", inputs)]


def sources(paths):
    return {str(path): sha(path) for path in sorted(set(paths))}


def manifest_sources(manifest):
    if not manifest.is_file():
        return []
    package = tomllib.loads(manifest.read_text()).get("package", {})
    build = package.get("build", "build.rs")
    return [manifest, *([manifest.parent / build]
                        if isinstance(build, str) and (manifest.parent / build).is_file() else [])]


def native_record(output, paths):
    directory = Path(os.environ["ABSD_LINK_NATIVE"]) / sha(output)
    directory.mkdir(parents=True, exist_ok=True)
    directory_name = os.environ.get("CARGO_MANIFEST_DIR")
    manifest = Path(directory_name).resolve() / "Cargo.toml" if directory_name else None
    data = encode({
        "sources": sources(paths + (manifest_sources(manifest) if manifest else [])),
        "manifest": str(manifest) if manifest else "",
        "generated": os.environ.get("OUT_DIR", ""),
        "resource": os.environ["ABSD_LINK_RESOURCE"],
    })
    # Different source files can compile into the same bytes. Retain and
    # judge every observed attribution for that digest.
    write(directory / (policy.digest(data) + ".json"), data)


def native_records(digest):
    directory = Path(os.environ["ABSD_LINK_NATIVE"]) / digest
    records = []
    for path in sorted(directory.glob("*.json")):
        data = path.read_bytes()
        if path.stem != policy.digest(data):
            fail(f"{path}: native compiler record digest differs")
        records.append(json.loads(data))
    return records


def compile_c(args):
    compiler = os.environ["ABSD_LINK_CC"]
    if "-c" not in args:
        return subprocess.call([compiler, *args], close_fds=False)
    output = Path(args[args.index("-o") + 1])
    with tempfile.TemporaryDirectory(prefix="base-cc-") as work:
        dep = Path(work) / "input.d"
        subprocess.run([compiler, *args, "-MD", "-MF", str(dep)], check=True, close_fds=False)
        native_record(output, deps(dep))
    return 0


def option(args, name):
    return args[args.index(name) + 1]


def crate_record(dep, manifest, generated):
    paths = deps(dep)
    binary = [p for p in paths if p.suffix == ".rlib"]
    source = [p for p in paths if p.suffix not in (".rlib", ".rmeta", ".so")]
    source.extend(manifest_sources(manifest))
    return {"sources": sources(source), "manifest": str(manifest),
            "generated": generated}, binary


def rustc(args):
    compiler, *args = args
    if "--crate-type" not in args or "--out-dir" not in args or not any(
            arg.startswith("--emit=") and "link" in arg.split("=", 1)[1].split(",") for arg in args):
        return subprocess.call([compiler, *args], close_fds=False)
    kind = option(args, "--crate-type")
    if kind not in ("bin", "rlib", "lib"):
        return subprocess.call([compiler, *args], close_fds=False)
    name = option(args, "--crate-name")
    extra = next((arg.split("=", 1)[1] for arg in args if arg.startswith("extra-filename=")), "")
    stem = name + extra
    out = Path(option(args, "--out-dir")).resolve()
    dep = out / (stem + ".d")
    manifest = Path(os.environ["CARGO_MANIFEST_DIR"]).resolve() / "Cargo.toml"
    env = dict(os.environ, ABSD_LINK_DEP=str(dep), ABSD_LINK_MANIFEST=str(manifest),
               ABSD_LINK_RUSTC=compiler)
    flags = ["-Zbinary-dep-depinfo", "-Csave-temps"]
    if kind == "bin":
        flags += ["-C", "linker=" + __file__]
    subprocess.run([compiler, *args, *flags], env=env, check=True, close_fds=False)
    if kind != "bin":
        archive = out / ("lib" + stem + ".rlib")
        record, _ = crate_record(dep, manifest, os.environ.get("OUT_DIR", ""))
        objects = {sha(path) for path in out.glob(stem + ".*.rcgu.o")
                   if path.with_suffix(".bc").is_file()}
        rust_members = {member: identity for member, identity in members(archive).items() if identity in objects}
        save(sidecar(archive, ".link-crate.json"), {"sha256": sha(archive), "rust_members": rust_members, **record})
    for intermediate in out.glob(stem + ".*.rcgu.*"):
        intermediate.unlink(missing_ok=True)
    return 0


def members(path):
    inputs = native_c_members.ar_members(path.read_bytes())
    recorded = {name: policy.digest(data) for name, data in inputs}
    if len(recorded) != len(inputs):
        fail(f"{path}: duplicate archive member")
    return recorded


def map_inputs(data):
    header, *rows = data.decode().splitlines()
    if header.split() != ["VMA", "LMA", "Size", "Align", "Out", "In", "Symbol"]:
        fail("expected an LLD input-section map")
    inputs = {match[1] for row in rows if (match := policy.LLD_INPUT.match(row))
              and match[1] != "<internal>"}
    if not inputs:
        fail("map has no external input sections")
    return inputs


def locate_rust_object(path, output, crate):
    if path.parent != output.parent or not path.with_suffix(".bc").is_file():
        return False
    return re.fullmatch(re.escape(output.name) + r"\." + re.escape(crate.replace("-", "_"))
                        + r"\.[0-9a-f]+-cgu\.\d+\.rcgu\.o", path.name) is not None


def rust_link(args):
    output = Path(option(args, "-o")).resolve()
    link_map = sidecar(output, ".map")
    receipt = sidecar(output, ".link.json")
    receipt.unlink(missing_ok=True)
    compiler = Path(os.environ["ABSD_LINK_RUSTC"]).resolve()
    linker = compiler.parent.parent / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([str(linker), *args, "-Map=" + str(link_map)], check=True)
    current, libraries = crate_record(Path(os.environ["ABSD_LINK_DEP"]),
                                      Path(os.environ["ABSD_LINK_MANIFEST"]), os.environ.get("OUT_DIR", ""))
    crates = {}
    for library in libraries:
        item = load(sidecar(library, ".link-crate.json"))
        if sha(library) != item["sha256"]:
            fail(f"{library}: archive differs from compiler provenance")
        crates[str(library)] = item
    native = {}
    mapped = {}
    archive_members = {}
    for name in sorted(map_inputs(link_map.read_bytes())):
        archive, separator, member = name.rpartition("(") if name.endswith(")") else ("", "", "")
        path = Path(archive if separator else name).resolve()
        if separator:
            if path not in archive_members:
                archive_members[path] = members(path)
            member = member[:-1]
            digest = archive_members[path][member]
            if str(path) in crates and crates[str(path)].get("rust_members", {}).get(member) == digest:
                mapped[name] = {"sha256": digest, "rust": str(path)}
                continue
        else:
            digest = sha(path)
            if locate_rust_object(path, output, os.environ["CARGO_CRATE_NAME"]):
                mapped[name] = {"sha256": digest, "rust": "current"}
                continue
        records = native_records(digest)
        if not records:
            fail(f"{name}: no compiler provenance for linked object {digest}")
        native[digest] = records
        mapped[name] = {"sha256": digest, "native": digest}
    save(receipt, {"schema": 1, "elf_sha256": sha(output), "map_sha256": sha(link_map),
                   "inputs": mapped, "current": current, "crates": crates, "native": native})


def copy_rust(source, dest):
    data = source.read_bytes()
    identity = policy.digest(data)
    if not sidecar(source, ".link.json").is_file():
        # Cargo usually publishes a hard link from deps. If it copied the
        # binary instead, require a unique byte-identical producer.
        candidates = [path.with_name(path.name.removesuffix(".link.json"))
                      for path in source.parent.joinpath("deps").glob(
                          source.name.replace("-", "_") + "-*.link.json")]
        matches = [path for path in candidates if path.is_file() and source.samefile(path)]
        if not matches:
            matches = [path for path in candidates if load(sidecar(path, ".link.json"))["elf_sha256"] == identity]
        if len(matches) != 1:
            fail(f"{source}: needs one matching Rust producer link")
        source = matches[0]
    record = load(sidecar(source, ".link.json"))
    link_map = sidecar(source, ".map").read_bytes()
    if identity != record["elf_sha256"] or policy.digest(link_map) != record["map_sha256"]:
        fail(f"{source}: Rust executable or map differs from the producer record")
    installed = dest.read_bytes()
    if data != installed:
        # The normal installed form is exactly llvm-strip's output.
        with tempfile.TemporaryDirectory(prefix="base-strip-", dir=dest.parent) as work:
            frozen = Path(work) / "input"
            frozen.write_bytes(data)
            output = Path(work) / "output"
            subprocess.run(["llvm-strip-18", "-o", str(output), str(frozen)], check=True)
            if output.read_bytes() != installed:
                fail(f"{dest}: differs from the recorded Rust link after stripping")
    record["elf_sha256"] = policy.digest(installed)
    write(sidecar(dest, ".map"), link_map)
    save(sidecar(dest, ".link.json"), record)


def c_check(root, name, elf, map_data, licence_policy):
    tables = [entry for entry in licence_policy["member_table"]
              if entry["path"] == "c/picolibc/PROVENANCE.tsv"]
    if len(tables) != 1:
        fail("missing canonical C-port provenance")
    table = tables[0]
    data = (root / table["receipt"]).read_bytes()
    if policy.digest(data) != table["receipt_sha256"]:
        fail("C-port provenance receipt digest differs")
    record = json.loads(data)
    if sha(root / table["path"]) != record["table_sha256"]:
        fail("C-port provenance table digest differs")
    for path, digest in record["bound_files"].items():
        if sha(root / policy.path_name(path)) != digest:
            fail(f"{path}: C-port provenance input differs")
    rows = [line.split("\t") for line in (root / "userland/PORTS.tsv").read_text().splitlines()
            if line.startswith(name + "\t")]
    if (len(rows) != 1 or rows[0][5] != policy.digest(elf)
            or rows[0][4] != record["inputs"]["port_elf_sha256"][name]
            or policy.digest(map_data) != record["inputs"]["relinked_map_sha256"][name]):
        fail(f"{name}: ELF or map differs from the audited C-port link")


def copy_c(source, dest, build, kit, posix):
    link_map = Path(str(source) + ".map").read_text()
    roots = {"<USERLAND_BUILD>": build, "<C_KIT>": kit, "<POSIX_ADAPTER>": posix}
    for token, path in sorted(roots.items(), key=lambda entry: -len(str(entry[1]))):
        link_map = link_map.replace(str(path.resolve()), token)
    data = link_map.encode()
    c_check(ROOT, dest.name, dest.read_bytes(), data, policy.base_policy(ROOT))
    write(sidecar(dest, ".map"), data)


def rust_check(root, binary, elf, map_data, rules, licence_policy, checked_compilations, *, fetch=False):
    record = load(sidecar(binary, ".link.json"))
    if (record["schema"] != 1 or record["elf_sha256"] != policy.digest(elf)
            or record["map_sha256"] != policy.digest(map_data)):
        fail(f"{binary.name}: producer record does not bind ELF and map bytes")
    if set(record["inputs"]) != map_inputs(map_data):
        fail(f"{binary.name}: map and producer inputs differ")
    by_rust = {"current": record["current"], **record["crates"]}
    for name, item in record["inputs"].items():
        if set(item) == {"sha256", "rust"} and item["rust"] in by_rust:
            continue
        if (set(item) != {"sha256", "native"} or item["sha256"] != item["native"]
                or item["native"] not in record["native"]):
            fail(f"{name}: no input provenance for linked bytes")
    if checked_compilations is None:
        checked_compilations = set()

    context = policy.digest(repr((root, licence_policy, [entry for _, entry in rules.entries])).encode())

    def check(item, fetch=False):
        # Many commands contain code from the same rlibs. Reuse a decision
        # only for the same compilation snapshot, inventory and policy.
        identity = (context, fetch, policy.digest(encode(item)))
        if identity not in checked_compilations:
            check_sources(root, item, rules, licence_policy, fetch=fetch)
            checked_compilations.add(identity)

    for item in by_rust.values():
        check(item, fetch=fetch)
    for observations in record["native"].values():
        if not isinstance(observations, list) or not observations:
            fail("native object is missing compiler sources")
        for item in observations:
            check(item)


def fetch_dataset(root, manifest, item, package, licence_policy):
    if (package["name"], package["version"], package.get("license")) != (
            "webpki-roots", "1.0.12", "CDLA-Permissive-2.0"):
        return []
    # The private fetch opt-in carries the existing dataset-specific
    # election only for the same locked archive and exact compiler inputs.
    import tarfile
    entries = [entry for entry in licence_policy.get("exception", [])
               if entry["id"] == "webpki-roots-ccadb-dataset"]
    locked, = [entry["checksum"] for entry in tomllib.loads((root / "tls/Cargo.lock").read_text())["package"]
               if (entry["name"], entry["version"]) == ("webpki-roots", "1.0.12")]
    if len(entries) != 1 or entries[0]["source"] != locked:
        fail("https-fetch dataset is outside the reviewed licence decision")
    directory = manifest.parent
    if directory.parent.parent.name != "src" or directory.parent.parent.parent.name != "registry":
        fail("https-fetch dataset must come from the pinned registry archive")
    archive = directory.parents[2] / "cache" / directory.parent.name / (directory.name + ".crate")
    if sha(archive) != locked:
        fail("https-fetch dataset archive differs from its pin")
    with tarfile.open(archive) as bundle:
        for name, expected in item["sources"].items():
            relative = Path(name).relative_to(directory)
            member = bundle.getmember(f"{directory.name}/{relative}")
            if not member.isfile() or policy.digest(bundle.extractfile(member).read()) != expected:
                fail(f"{name}: differs from the reviewed dataset archive")
    return [entries[0]["licence"]]


def getrandom_overlay(manifest, package, files):
    """Only the staged selector and its bridge may differ from registry bytes."""
    if package.get("name") != "getrandom":
        return None
    roots = {p.parent.parent for name in files
             if (p := Path(name)).name == "absd_entropy.rs"}
    if not roots:
        return None  # Unmodified upstream (QUIC ambient refusal).
    directory = manifest.parent
    version = package["version"]
    if (len(roots) != 1 or directory.name != f"getrandom-{version}" or
            directory.parent.parent.name != "src" or directory.parent.parent.parent.name != "registry"):
        fail(f"{manifest}: invalid getrandom overlay origin")
    target, = roots
    spec = importlib.util.spec_from_file_location("rustc_getrandom", ROOT / "scripts/rustc-getrandom.py")
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    try:
        adapter.verify_overlay(directory, version, target)
    except ValueError as error:
        fail(str(error))
    return target


def check_sources(root, item, rules, licence_policy, *, fetch=False):
    manifest = Path(item["manifest"])
    if str(manifest) in item["sources"] and sha(manifest) != item["sources"][str(manifest)]:
        fail(f"{manifest}: manifest differs from compiler provenance")
    if not item["sources"]:
        fail(f"{manifest}: missing compiler sources")
    package = {}
    if manifest.is_file():
        package = tomllib.loads(manifest.read_text())["package"]
        if expression := package.get("license"):
            extra = fetch_dataset(root, manifest, item, package, licence_policy) if fetch else []
            ok, taken, why = provenance.judge_licence(expression, licence_policy, [x for x in extra if x], cargo=True)
            if not ok or (why and not any(
                    entry["elected"] == " AND ".join(taken) for entry in provenance.recorded_elections(
                        licence_policy.get("election", []), package["name"], package["version"], expression))):
                fail(f"{manifest}: {expression}: {why}")
    scopes = [Path(p).parent for p in licence_policy.get("optional_packages", [])]
    library = (root / ".staged-sysroot/lib/rustlib/src/rust/library").resolve()
    std_inputs = manifest.is_relative_to(library)
    utils = root / "target/absd-utils-source"
    overlay = getrandom_overlay(manifest, package, item["sources"])
    for filename, expected in item["sources"].items():
        source = Path(filename).resolve(strict=True)
        data = source.read_bytes()
        if policy.digest(data) != expected:
            fail(f"{filename}: differs from compiler provenance")
        if overlay and source.is_relative_to(overlay):
            # Preserve the observed hash and tag scan. Apply registry policy
            # only to the exact files verified against the adapter recipe.
            source = manifest.parent / source.relative_to(overlay)
        if source.is_relative_to(root):
            relative = source.relative_to(root)
            if any(relative.is_relative_to(scope) for scope in scopes):
                fail(f"{filename}: belongs to an optional package")
            rule = rules.match(relative.as_posix()) or {}
            for expression in {rule.get("license"), rule.get("upstream-license")} - {None}:
                ok, _, why = provenance.judge_licence(expression, licence_policy)
                if not ok or why:
                    fail(f"{filename}: {expression}: {why}")
            staged = (std_inputs and source.is_relative_to(library)
                      or source.is_relative_to(utils))
            package_input = package.get("license") and source.is_relative_to(manifest.parent)
            generated = item.get("generated") and source.is_relative_to(Path(item["generated"]).resolve())
            if not (rule or staged or package_input or generated):
                fail(f"{filename}: source has no provenance rule")
        elif not any(base and source.is_relative_to(Path(base).resolve()) for base in
                     [str(manifest.parent) if package.get("license") else "", str(library) if std_inputs else "",
                      item.get("generated"), item.get("resource")]):
            fail(f"{filename}: source is outside recorded compiler provenance")
        if source.is_relative_to(library):
            tag_path = ".staged-sysroot/lib/rustlib/src/rust/library/" + source.relative_to(library).as_posix()
        elif source.is_relative_to(root):
            tag_path = source.relative_to(root).as_posix()
        elif (package and source.is_relative_to(manifest.parent)
              and manifest.parent.name == f"{package['name']}-{package['version']}"
              and manifest.parent.parent.parent.name == "src"
              and manifest.parent.parent.parent.parent.name == "registry"):
            tag_path = f"registry/{manifest.parent.name}/{source.relative_to(manifest.parent).as_posix()}"
        else:
            tag_path = filename
        policy.check_tags(tag_path, data, licence_policy)


def main():
    args = sys.argv[1:]
    try:
        if args[0] == "rustc":
            return rustc(args[1:])
        if args[0] == "copy":
            copy_rust(*map(Path, args[1:]))
            return 0
        if args[0] == "copy-c":
            copy_c(*map(Path, args[1:]))
            return 0
        if "ABSD_LINK_DEP" in os.environ:
            rust_link(args)
            return 0
        return compile_c(args)
    except subprocess.CalledProcessError as error:
        return error.returncode if error.returncode > 0 else 1
    except (policy.InvalidPackage, OSError, ValueError, KeyError, IndexError) as error:
        print(f"base link: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
