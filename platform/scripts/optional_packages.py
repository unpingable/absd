"""Check optional package declarations, package bytes and base composition inputs."""

import hashlib
from pathlib import Path, PurePosixPath
import re
import tarfile
import tomllib


class InvalidPackage(ValueError):
    pass


def path_name(value):
    if (not isinstance(value, str) or not value or not re.fullmatch(r"[A-Za-z0-9_.+*/-]+", value)
            or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
            or PurePosixPath(value).as_posix() != value or value == "."):
        raise InvalidPackage(f"invalid package path: {value!r}")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def declarations(root, policy):
    packages = []
    names = set()
    for path in policy.get("optional_packages", []):
        try:
            package = tomllib.loads((root / path_name(path)).read_text())
            if package["schema"] != 1 or package["distribution"] != "separate":
                raise InvalidPackage("expected a separate optional package")
            name = path_name(package["name"])
            if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or name in names:
                raise InvalidPackage("invalid or repeated package name")
            names.add(name)
            fields = ("notices", "relink", "base_names", "base_markers", "component")
            if any(not isinstance(package[f], list) or not package[f] for f in fields):
                raise InvalidPackage("empty package obligations")
            for f in ("notices", "relink", "base_names"):
                for item in package[f]:
                    path_name(item)
            path_name(package["payload"])
            for component in package["component"]:
                for field in ("archive", "member", "notice"):
                    path_name(component[field])
                if (not re.fullmatch(r"[0-9a-f]{64}", component["sha256"])
                        or component["notice"] not in package["notices"]):
                    raise InvalidPackage("component requires an archive digest and a package notice")
                for source in component.get("source_paths", []):
                    path_name(source)
                if component.get("source_paths"):
                    notice = root / path_name(component["source_notice"])
                    if not notice.is_file() or not notice.stat().st_size:
                        raise InvalidPackage(f"missing source notice {component['source_notice']}")
                    scope = str(PurePosixPath(path).parent) + "/"
                    if any(not source.startswith(scope) and not (
                            source.startswith("LICENSES/") and "*" not in source)
                           for source in component["source_paths"]):
                        raise InvalidPackage("optional source paths must stay in the package recipe or name a licence text")
            packages.append(package)
        except (OSError, KeyError, TypeError, ValueError) as error:
            raise InvalidPackage(f"{path}: {error}") from error
    return packages


def package_files(directory, package):
    required = {"package.toml", package["payload"], *package["relink"], *package["notices"]}
    required.update(c["archive"] for c in package["component"])
    files = {}
    for path in sorted(directory.rglob("*")):
        name = path_name(path.relative_to(directory).as_posix())
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise InvalidPackage(f"not a regular package entry: {name}")
        if path.is_file() and name != "SHA256SUMS":
            if name not in required and not name.startswith(("kit/include/", "cxx/include/")):
                raise InvalidPackage(f"unexpected package file: {name}")
            data = path.read_bytes()
            if not data:
                raise InvalidPackage(f"empty package file: {name}")
            files[name] = digest(data)
    if missing := required - files.keys():
        raise InvalidPackage("missing package files: " + ", ".join(sorted(missing)))
    for component in package["component"]:
        archive = component["archive"]
        if files[archive] != component["sha256"]:
            raise InvalidPackage(f"{archive}: source archive digest differs")
        with tarfile.open(directory / archive, "r:*") as tar:
            member = tar.getmember(component["member"])
            if not member.isfile() or files[component["notice"]] != digest(tar.extractfile(member).read()):
                raise InvalidPackage(f"{component['notice']}: differs from {archive}:{member.name}")
    for path, expected in package.get("notice_sha256", {}).items():
        if files.get(path) != expected:
            raise InvalidPackage(f"{path}: notice digest differs")
    with (directory / package["payload"]).open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise InvalidPackage("expected an ELF payload")
    return "".join(f"{sha}  {name}\n" for name, sha in files.items())


def base_policy(root):
    try:
        return tomllib.loads((root / "provenance/config.toml").read_text())["licence_policy"]
    except (OSError, KeyError, ValueError) as error:
        raise InvalidPackage(f"base image licence policy unavailable: {error}") from error


TAG_BYTES = re.compile(rb"SPDX-License-" rb"Identifier", re.I)


def check_tags(path, data, policy):
    # Use the shared tag reader for comment/quote handling. Look for directives
    # even in files containing NULs so a text import cannot hide a tag that way.
    if not TAG_BYTES.search(data):
        return
    import provenance

    identity = digest(data)
    for line in data.decode("utf-8", "replace").splitlines():
        if tag := provenance.licence_tag(line):
            if problem := provenance.base_licence_problem(tag[1], policy, f"file:{path}", identity):
                raise InvalidPackage(f"{path}: {problem}")


def base_files(root, files, *, native_digests=None):
    """Reject known optional payloads and ineligible explicit SPDX tags."""
    policy = base_policy(root)
    packages = declarations(root, policy)
    names = {name for p in packages for name in p["base_names"]}
    archives = {c["sha256"] for p in packages for c in p["component"]}
    names.update(PurePosixPath(c["archive"]).name.lower() for p in packages for c in p["component"])
    markers = {mark.encode() for p in packages for mark in p["base_markers"]}
    for path, data in files:
        if names.intersection(part.lower() for part in PurePosixPath(path).parts) \
                or any(mark in data for mark in markers) \
                or (data.startswith((b"\x1f\x8b", b"\xfd7zXZ\x00")) and digest(data) in archives):
            raise InvalidPackage(f"base image contains an optional-package file: {path}")
        # Only the tag decision is covered by the native C release review.
        # Optional-package exclusion still applies to every file.
        if native_digests and path in native_digests and digest(data) == native_digests[path]:
            continue
        try:
            check_tags(path, data, policy)
        except InvalidPackage as error:
            raise InvalidPackage(f"base image licence refused: {error}") from error


# LLD's input-section column attributes the emitted section to an object or
# archive member. The archive digest identifies the container in the record.
LLD_INPUT = re.compile(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+\d+\s+(.+?):\([^\r\n]*\)$")


def base_link(root, binary, elf, *, source_root=None, c_port=False, private_fetch=False,
              checked_compilations=None):
    """Require the sibling LLD map and verify the inputs of the recorded link."""
    import provenance

    link_map = binary.with_suffix(".map")
    try:
        if not link_map.is_file():
            raise InvalidPackage(f"{binary.name}: map required for base ELF")
        map_bytes = link_map.read_bytes()
        elf_sha, map_sha = digest(elf), digest(map_bytes)
        policy = base_policy(root)
        if c_port:
            import base_link as producers
            producers.c_check(root, binary.name, elf, map_bytes, policy)
            return
        if binary.with_suffix(".link.json").is_file():
            import base_link as producers
            source_root = (source_root or root).resolve()
            spdx = provenance.spdx_module(provenance.ROOT)
            rules, _ = spdx.load_inventory(root)
            producers.rust_check(source_root, binary, elf, map_bytes, rules, policy,
                                 checked_compilations, fetch=private_fetch)
            return
        records = [r for r in policy.get("link", []) if r.get("elf_sha256") == elf_sha
                   and r.get("map_sha256") == map_sha]
        if len(records) != 1:
            raise InvalidPackage(f"{binary.name}: needs one provenance record for these ELF and map bytes")
        header, *rows = map_bytes.decode("utf-8").splitlines()
        if header.split() != ["VMA", "LMA", "Size", "Align", "Out", "In", "Symbol"]:
            raise InvalidPackage("expected an LLD input-section map")
        inputs = {m[1].rsplit("(", 1)[0] if m[1].endswith(")") else m[1]
                  for line in rows if (m := LLD_INPUT.match(line))
                  and m[1] != "<internal>"}
        if not inputs:
            raise InvalidPackage("map has no external input sections")
        # Use the repository's ordinary source provenance rules, including
        # the upstream terms of adapted code.
        spdx = provenance.spdx_module(provenance.ROOT)
        try:
            rules, _ = spdx.load_inventory(root)
        except spdx.ConfigError as error:
            raise InvalidPackage(str(error)) from error
        scopes = [PurePosixPath(p).parent for p in policy.get("optional_packages", [])]
        recorded_inputs = records[0]["inputs"]
        if recorded_inputs.keys() - inputs:
            raise InvalidPackage("record names inputs absent from the map")
        for name in sorted(inputs):
            obj = Path(name)
            if not obj.is_absolute() or not obj.is_file():
                raise InvalidPackage(f"{name}: link input must be an available absolute file")
            if name not in recorded_inputs:
                raise InvalidPackage(f"{name}: no input provenance for linked bytes")
            record = recorded_inputs[name]
            data = obj.read_bytes()
            if not data.startswith((b"\x7fELF", b"!<arch>\n")):
                raise InvalidPackage(f"{name}: expected an ELF object or self-contained archive")
            if digest(data) != record["sha256"]:
                raise InvalidPackage(f"{name}: link input differs from provenance digest")
            sources = record["sources"]
            if not isinstance(sources, dict) or not sources:
                raise InvalidPackage(f"{name}: missing provenance sources")
            for source, expected in sources.items():
                path = root / path_name(source)
                if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
                    raise InvalidPackage(f"{name}: unavailable provenance source {source}")
                data = path.read_bytes()
                if digest(data) != expected:
                    raise InvalidPackage(f"{name}: {source} differs from provenance digest")
                if any(PurePosixPath(source).is_relative_to(scope) for scope in scopes):
                    raise InvalidPackage(f"{name}: {source} belongs to an optional package")
                rule = rules.match(source) or {}
                expressions = {rule.get("license", ""), rule.get("upstream-license", rule.get("license", ""))}
                for expression in sorted(expressions):
                    if problem := provenance.base_licence_problem(expression, policy, f"file:{source}", expected):
                        raise InvalidPackage(f"{name}: {source}: {problem}")
                check_tags(source, data, policy)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        raise InvalidPackage(f"base link refused: {link_map}: {error}") from error
