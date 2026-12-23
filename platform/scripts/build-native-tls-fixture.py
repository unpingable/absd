#!/usr/bin/env python3
"""Build only the admitted private HTTPS fixture in its isolated workspace.

Run on the admitted cloud builder, never on the shared development host.
The public fixture root is a separately sealed build input, not tracked source.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
# The one pinned staged-std identity and the worktree ring lock (python3 -I keeps scripts/ off sys.path).
_staged_std_spec = importlib.util.spec_from_file_location("staged_std", ROOT / "scripts/staged_std.py")
staged_std = importlib.util.module_from_spec(_staged_std_spec)
_staged_std_spec.loader.exec_module(staged_std)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


NO_GIT = ("the TLS build records its source as a Git commit and found none: build from a Git clone of the "
          "release tag, or commit the extracted source archive at its top directory first "
          "(git init && git add -A && git commit); see docs/NATIVE-HTTPS-FETCH.md")


def git(*args):
    try:
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True, stderr=subprocess.PIPE).strip()
    except OSError as error:
        raise SystemExit(f"git could not be run: {error}") from None
    except subprocess.CalledProcessError as error:
        if subprocess.run(["git", "rev-parse", "--verify", "-q", "HEAD"], cwd=ROOT, capture_output=True).returncode:
            raise SystemExit(NO_GIT) from None
        raise SystemExit(f"git {' '.join(args)} failed: {error.stderr.strip()}") from None


def document_dep_info(directory, binary="https_document"):
    """Bind compiler dependency outputs at the successful application build."""
    files = sorted(directory.glob("*.d"))
    if not files or not any(p.name.startswith(binary + "-") for p in files):
        raise SystemExit("application build lacks target dependency outputs")
    if any(p.is_symlink() or not p.is_file() for p in files):
        raise SystemExit("application dependency output is not a regular file")
    return {p.name: {"sha256": sha(p), "bytes": p.stat().st_size} for p in files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--client-only", action="store_true")
    mode.add_argument("--service-only", action="store_true")
    applications = parser.add_mutually_exclusive_group()
    applications.add_argument("--fetch-app", action="store_true", help="build the provisioned application-grant HTTPS fetch")
    applications.add_argument("--document-app", action="store_true", help="build the configured document command, without fixture selectors or compiled trust")
    parser.add_argument("--ipv6", action="store_true", help="private static on-link IPv6 actor")
    parser.add_argument("--ipv6-routed", action="store_true", help="private explicit routed IPv6 actor")
    parser.add_argument("--client-receipt", type=Path, help="exact child build receipt for routed service-only mode")
    parser.add_argument("--stage", required=True, type=Path)
    parser.add_argument("--cargo-home", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    application = args.document_app or args.fetch_app
    if application:
        if args.client_only or args.service_only or args.ipv6 or args.ipv6_routed or args.client_receipt:
            parser.error("an application cannot select a fixture actor")
        args.client_only = True
    if args.ipv6_routed:
        args.ipv6 = True
    if args.client_receipt is not None and not args.service_only:
        parser.error("--client-receipt requires --service-only")
    transport_profile = None
    if args.ipv6:
        transport_profile = {
            "family": 6, "scope": 1, "peer": "fd00:ab5d::2", "port": 4443,
            "local_port": 7401, "mtu": 1500, "route": "static on-link only",
            "parent_invocation_ms": 20000, "client_deadline_ms": 10000,
            "grant_lifetime_ms": 15000,
        }
        if args.ipv6_routed:
            transport_profile.update(local="fd00:ab5d:1::15", router="fd00:ab5d:1::2",
                                     peer="fd00:ab5d:2::9", prefix_len=64,
                                     route="explicit exact-peer /128", profile="routed")
    if args.fetch_app:
        client_name = "https_fetch"
    elif args.document_app:
        client_name = "https_document"
    else:
        client_name = "https_get_ipv6" if args.ipv6 else "https_get"
    service_name = "tls_ipv6_service_probe" if args.ipv6 else "tls_service_probe"
    output_prefix = "https-ipv6" if args.ipv6 else "https"
    if args.receipt.exists():
        raise SystemExit("build receipt already exists; preserve it and choose a new receipt")
    root_der = expected_root = None
    if not application:
        root_der = Path(os.environ["ABSD_TLS_ROOT_DER"])
        if not root_der.is_absolute() or root_der.is_symlink():
            raise SystemExit("public root must be an absolute regular file")
        root_der = root_der.resolve()
        if root_der.parent != ROOT / "fixtures/native-tls/pki" or root_der.suffix != ".der":
            raise SystemExit("public root must use the declared generated certificate directory")
        if not root_der.is_file() or not 0 < root_der.stat().st_size <= 4096:
            raise SystemExit("public root size is invalid")
        expected_root = os.environ["ABSD_TLS_ROOT_SHA256"]
        if sha(root_der) != expected_root:
            raise SystemExit("public root differs from the separately sealed PKI input")
    target = json.loads((ROOT / "targets/x86_64-unknown-absd.json").read_text())
    if target["cpu"] != "x86-64" or target["features"] != "+sse,+sse2":
        raise SystemExit("fixture requires the literal generic x86-64 compile target")
    # In a source release the Platform is one directory of the repository;
    # what lies beside it (other components, staging) is not this build's source.
    if git("status", "--porcelain", "--untracked-files=all", "--", "."):
        raise SystemExit("source is dirty or contains untracked inputs; build inputs must be sealed first")
    cargo_home = args.cargo_home.resolve()
    stage = args.stage.resolve()
    if not cargo_home.is_dir():
        raise SystemExit("private Cargo home is missing")
    # Refuse inherited compiler/CPU/optimization overrides by removing them.
    removed = sorted(key for key in os.environ if key in {
        "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTDOC", "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER", "CC", "CXX", "AR", "ARFLAGS", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
        "CRATE_CC_NO_DEFAULTS", "ABSD_TLS_IPV6_PROFILE",
        "ABSD_RESTRICTED_STD_ALL", "ABSD_RUST_REMAP", "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_TARGET",
        "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    } or key.startswith(("ABSD_LINK_", "CARGO_PROFILE_", "CARGO_TARGET_", "RUSTC_BOOTSTRAP", "CC_", "AR_", "ARFLAGS_", "CFLAGS_", "CPPFLAGS_", "CXX_", "CXXFLAGS_")))
    env = {key: value for key, value in os.environ.items() if key not in removed}
    toolchain = Path(env.get("ABSD_RUST_TOOLCHAIN", str(Path.home() / ".rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu")))
    env.update(CARGO_HOME=str(cargo_home), CARGO_BUILD_JOBS="1", ABSD_PROFILE="core",
               ABSD_REAL_RUSTC=str(toolchain / "bin/rustc"),
               ABSD_STAGED_SYSROOT=str(ROOT / ".staged-sysroot"),
               RUSTC=str(ROOT / "scripts/rustc-staged.sh"), RUSTC_BOOTSTRAP="1",
               RUST_TARGET_PATH=str(ROOT / "targets"), CARGO_TARGET_DIR=str(ROOT / "tls/target"),
               ABSD_TLS_ROOT_DER=str(root_der), ABSD_TLS_ROOT_SHA256=expected_root)
    if application:
        for key in ("ABSD_TLS_ROOT_DER", "ABSD_TLS_ROOT_SHA256", "ABSD_TLS_CLIENT_ELF",
                    "ABSD_TLS_CASE", "ABSD_TLS_UNIX_SECONDS"):
            env.pop(key, None)
    if args.ipv6:
        # Selection comes only from this explicit private build option, never
        # from an ambient environment value inherited by the builder.
        env["ABSD_TLS_IPV6_PROFILE"] = "routed" if args.ipv6_routed else "on-link"
    # Match the established native C profile used by build-ag-loopctl.sh.
    # A host C compiler otherwise imports hosted ABI assumptions into ring.
    cc = shutil.which("clang-18", path=env.get("PATH"))
    ar = shutil.which("llvm-ar-18", path=env.get("PATH"))
    if cc is None or ar is None:
        raise SystemExit("native TLS requires clang-18 and llvm-ar-18")
    clang_include = Path(subprocess.check_output([cc, "-print-resource-dir"], text=True).strip()) / "include"
    if not clang_include.is_absolute() or not clang_include.is_dir():
        raise SystemExit("Clang builtin headers are unavailable")
    cflags = ["--target=x86_64-unknown-none-elf", "-ffreestanding", "-nostdinc",
              "-isystem", str(clang_include), "-I" + str(ROOT / "sqlite/include"),
              "-mcmodel=large", "-fno-pic", "-O2", "-ffunction-sections", "-fdata-sections"]
    env.update(CC_x86_64_unknown_absd=cc, AR_x86_64_unknown_absd=ar,
               CRATE_CC_NO_DEFAULTS="1", CFLAGS_x86_64_unknown_absd=shlex.join(cflags))
    if application:
        link_driver = str(ROOT / "scripts/base_link.py")
        env.update(ABSD_LINK_DRIVER=link_driver, ABSD_LINK_CC=cc, ABSD_LINK_RESOURCE=str(clang_include),
                   ABSD_LINK_NATIVE=str(ROOT / "tls/target/base-native"),
                   CC_x86_64_unknown_absd=link_driver, CARGO_TARGET_X86_64_UNKNOWN_ABSD_LINKER=link_driver)
    c_toolchain = {"compiler": {"path": cc, "sha256": sha(Path(cc)),
                               "version": subprocess.check_output([cc, "--version"], text=True)},
                   "archiver": {"path": ar, "sha256": sha(Path(ar)),
                                "version": subprocess.check_output([ar, "--version"], text=True)},
                   "builtin_include": str(clang_include), "flags": cflags,
                   "platform_headers": {path.name: sha(path) for path in sorted((ROOT / "sqlite/include").iterdir()) if path.is_file()}}
    subprocess.run(["python3", str(ROOT / "scripts/check-native-tls-source.py")], cwd=ROOT, env=env, check=True)
    ring_lock = staged_std.hold_ring_lock(ROOT)  # held until exit, as the target-check-tls-pcm gate row does
    subprocess.run(["python3", str(ROOT / "scripts/stage-native-tls-fixture.py"), "--stage", str(stage),
                    "--cargo-home", str(cargo_home)], cwd=ROOT, env=env, check=True)
    library = ROOT / ".staged-sysroot/lib/rustlib/src/rust/library"
    if not library.exists():
        subprocess.run([str(ROOT / "scripts/stage-library.sh")], cwd=ROOT, env=env, check=True)
    # Reuse only the established pinned std source identity. Replacing it on every
    # service selector would cause needless std rebuilds and obscure correspondence.
    try:
        std_hash = staged_std.require_pinned(library)["sha256"]
    except staged_std.Mismatch as error:
        raise SystemExit(str(error))
    remaps = [f"--remap-path-prefix={ROOT}=/absd", f"--remap-path-prefix={cargo_home}/registry/src=/cargo/registry/src",
              f"--remap-path-prefix={stage}=/tls-fixture-stage"]
    remap_config = "target.x86_64-unknown-absd.rustflags=" + json.dumps(remaps)
    outputs = {}
    if not args.client_only:
        case = os.environ["ABSD_TLS_CASE"]
        seconds = os.environ["ABSD_TLS_UNIX_SECONDS"]
        cases = json.loads((ROOT / "scripts/native-tls-cases.json").read_text())
        if case not in {entry["id"] for entry in cases["native_occurrences"]} | {"P10"}:
            raise SystemExit("unknown fixture selector")
        if args.ipv6 and case not in {"P01", "P02", "L07"}:
            raise SystemExit("initial IPv6 actors support P01, P02 and L07 only")
        if not seconds.isascii() or not seconds.isdecimal() or seconds.startswith("0") or len(seconds) > 20:
            raise SystemExit("fixture time must be a canonical positive Unix seconds value")
        if int(seconds) > 2**64 - 16:
            raise SystemExit("fixture time would overflow the bounded provider")
        env["ABSD_TLS_CASE"] = case
        env["ABSD_TLS_UNIX_SECONDS"] = seconds
        if args.ipv6:
            env["ABSD_TLS_IPV6_CASE"] = case


    # Only https-fetch links the built-in root store (tls/src/roots.rs).
    features = ["--features", "root-store"] if args.fetch_app else []

    def build(name, output):
        selected = ["--features", "native-service"] if name == service_name else features
        subprocess.run(["cargo", "+1.95.0", "--config", remap_config, "build", "--manifest-path", str(ROOT / "tls/Cargo.toml"),
                        "-Z", "build-std=core,alloc,std,panic_abort", "--release", "--locked", "--offline",
                        "--target", "x86_64-unknown-absd", "--bin", name, *selected], cwd=ROOT, env=env, check=True)
        subprocess.run(["llvm-strip-18", "-o", str(output), str(ROOT / "tls/target/x86_64-unknown-absd/release" / name)],
                       cwd=ROOT, env=env, check=True)
        if application:
            subprocess.run([link_driver, "copy", str(ROOT / "tls/target/x86_64-unknown-absd/release" / name),
                            str(output)], check=True)
        outputs[name] = {"path": str(output), "sha256": sha(output), "bytes": output.stat().st_size}

    if args.service_only:
        client = Path(os.environ["ABSD_TLS_CLIENT_ELF"])
        if not client.is_absolute() or not client.is_file() or sha(client) != os.environ["ABSD_TLS_CLIENT_SHA256"]:
            raise SystemExit("service-only child differs from the sealed root-pinned executable")
        if args.ipv6_routed:
            prior = args.client_receipt
            if prior is None or not prior.is_absolute() or prior.is_symlink() or not prior.is_file() or not 0 < prior.stat().st_size <= 1 << 20:
                raise SystemExit("routed service-only requires the sealed child build receipt")
            child_receipt = json.loads(prior.read_bytes())
            child = child_receipt["outputs"][client_name]
            if (child_receipt["source_revision"] != git("rev-parse", "HEAD")
                    or child_receipt["source_tree"] != git("rev-parse", "HEAD^{tree}")
                    or child_receipt["transport_profile"] != transport_profile
                    or child_receipt["root_der"]["sha256"] != expected_root
                    or child["sha256"] != sha(client) or child["bytes"] != client.stat().st_size):
                raise SystemExit("reused child source/profile/root/executable differs")
        outputs[client_name] = {"path": str(client), "sha256": sha(client), "bytes": client.stat().st_size, "reused": True}
    else:
        if args.fetch_app:
            client = ROOT / "https-fetch.elf"
        elif args.document_app:
            client = ROOT / "commands/https-document"
        else:
            client = ROOT / (output_prefix + "-client.elf")
        client.parent.mkdir(parents=True, exist_ok=True)
        build(client_name, client)
    if not application:
        env["ABSD_TLS_CLIENT_ELF"] = str(client)
    if args.ipv6:
        env["ABSD_TLS_IPV6_CLIENT_ELF"] = str(client)
    if not args.client_only:
        build(service_name, ROOT / (output_prefix + "-service-probe.elf"))
    receipt = {"schema_version": 1, "source_revision": git("rev-parse", "HEAD"),
               "source_tree": git("rev-parse", "HEAD^{tree}"), "tracked_dirty": False, "untracked_source": False,
               "service_selectors": {key: env.get(key) for key in ["ABSD_TLS_CASE", "ABSD_TLS_UNIX_SECONDS"]} if not args.client_only else None,
               "reused_client_sha256": outputs[client_name]["sha256"] if args.service_only else None,
               "root_der": None if application else {"path": str(root_der), "sha256": expected_root, "bytes": root_der.stat().st_size, "generated_ignored_input": True},
               "cargo_lock_sha256": sha(ROOT / "tls/Cargo.lock"), "staged_std_source_sha256": std_hash, "target_sha256": sha(ROOT / "targets/x86_64-unknown-absd.json"),
               "ring_stage": json.loads((stage / "STAGE.json").read_text()), "removed_environment_names": removed,
               "explicit_environment": {key: env[key] for key in ["CARGO_HOME", "CARGO_TARGET_DIR", "RUSTC", "ABSD_REAL_RUSTC", "ABSD_STAGED_SYSROOT", "RUSTC_BOOTSTRAP", "RUST_TARGET_PATH", "ABSD_PROFILE", "ABSD_TLS_ROOT_DER", "ABSD_TLS_ROOT_SHA256", "ABSD_TLS_CLIENT_ELF", "CC_x86_64_unknown_absd", "AR_x86_64_unknown_absd", "CRATE_CC_NO_DEFAULTS", "CFLAGS_x86_64_unknown_absd"] if key in env},
               "native_c_toolchain": c_toolchain,
               **({"link_capture": {"path": link_driver, "sha256": sha(Path(link_driver))}} if application else {}),
               "remap_config": remap_config, "outputs": outputs}
    if args.document_app:
        receipt["application"] = {"schema": "absd-https-document-build/1", "config": "/etc/https-document.conf",
                                  "issuer": "/etc/https-issuer.der", "trust": "runtime direct issuer SPKI pin",
                                  "fixture_selectors": False,
                                  "target_dep_info": document_dep_info(
                                      ROOT / "tls/target/x86_64-unknown-absd/release/deps", client_name)}
    if args.fetch_app:
        receipt["application"] = {"schema": "absd-https-fetch-build/1", "config": "/etc/https-fetch.conf",
                                  "issuer": "/etc/https-issuer.der",
                                  "trust": "built-in root store; a provisioned profile selects a runtime direct issuer SPKI pin instead",
                                  "features": ["root-store"],
                                  "network": "application grant from the shell net prefix",
                                  "fixture_selectors": False,
                                  "target_dep_info": document_dep_info(
                                      ROOT / "tls/target/x86_64-unknown-absd/release/deps", client_name)}
    if args.ipv6:
        receipt["transport_profile"] = transport_profile
        receipt["explicit_environment"].update({
            "ABSD_TLS_IPV6_CLIENT_ELF": env["ABSD_TLS_IPV6_CLIENT_ELF"],
            "ABSD_TLS_IPV6_CASE": env.get("ABSD_TLS_IPV6_CASE"),
        })
        if args.ipv6_routed:
            receipt["explicit_environment"]["ABSD_TLS_IPV6_PROFILE"] = env["ABSD_TLS_IPV6_PROFILE"]
            receipt["reused_client_receipt"] = ({"path": str(args.client_receipt),
                                                  "sha256": sha(args.client_receipt)}
                                                 if args.service_only else None)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open("x") as output:
        output.write(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"result": "TLS fixture build completed", "receipt": str(args.receipt), "outputs": outputs}))


if __name__ == "__main__":
    main()
