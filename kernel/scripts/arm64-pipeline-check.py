#!/usr/bin/env python3
"""Structured ARM64 automated test & contract pipeline runner.

Modes:
  contracts  Run build-script, feature-matrix, clippy, and open-bug contract
             checks documented in kernel/docs/ARM64-REVIEW-NOTES.md.
  fast       Run the local developer fast gate (host tests, property tests,
             verdict controls, HVF/default QEMU boot & shell suites, contracts).
  full       Run `fast` plus TCG parity and `arm64-first-light-test`.

Writes a structured JSON summary to `--output` (default:
`kernel/build/arm64-pipeline/result.json`).
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time


KERNEL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = KERNEL_DIR.parent


def sanitize_text(text):
    """Strip host-specific absolute paths from captured logs and JSON reports."""
    out = text.replace(str(REPO_ROOT), "<repo>")
    home = str(Path.home())
    if home and home != "/":
        out = out.replace(home, "<home>")
    return out


def check_repo_hygiene():
    """Verify tracked files contain no secrets, private keys, or host home paths."""
    started = time.monotonic()
    print("Running repo_hygiene", flush=True)
    tracked = (
        subprocess.check_output(["git", "ls-files", "-z"], cwd=REPO_ROOT)
        .decode("utf-8", errors="replace")
        .split("\0")
    )
    forbidden_name = re.compile(
        r"(^|/)(\.DS_Store|\.env(\.|$)|\.(claude|codex|gemini|vscode|idea)(/|$))"
        r"|\.(pem|key|p12)$"
    )
    private_key = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
    secret_token = re.compile(
        r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}"
        r"|ghs_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}"
        r"|xox[baprs]-[0-9A-Za-z-]{10,}|sk-[A-Za-z0-9_-]{20,})\b"
    )
    macos_home = re.compile(r"/Users/[A-Za-z0-9_.-]+/")
    linux_home = re.compile(r"/home/[a-z_][a-z0-9_-]*/")

    key_fixture_allow = {
        "platform/scripts/test_app_a_vm_runner.py",
        "platform-kit/scripts/test_app_a_vm_runner.py",
    }
    path_scanner_allow = {
        "kernel/provenance/obligations.toml",
        "kernel/scripts/provenance.py",
        "kernel/scripts/test_provenance.py",
        "kernel/scripts/arm64-pipeline-check.py",
        "tools/assemble.py",
    }
    findings = []
    for rel in tracked:
        if not rel or rel.startswith(("platform/vendor/", "platform-kit/vendor/")):
            continue
        if forbidden_name.search(rel):
            findings.append(f"{rel}: forbidden local/secret filename")
            continue
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        if rel not in key_fixture_allow and private_key.search(text):
            findings.append(f"{rel}: private key block detected")
        if rel != "kernel/scripts/arm64-pipeline-check.py" and secret_token.search(text):
            findings.append(f"{rel}: secret token pattern detected")
        if rel not in path_scanner_allow:
            if macos_home.search(text):
                findings.append(f"{rel}: host /Users/<name>/ path detected")
            if rel.startswith(("kernel/", ".github/")) or "/" not in rel:
                for m in linux_home.finditer(text):
                    if m.group(0) != "/home/operator/":
                        findings.append(f"{rel}: non-guest home path {m.group(0)}")
                        break

    duration = round(time.monotonic() - started, 2)
    return {
        "name": "repo_hygiene",
        "ok": not findings,
        "returncode": 0 if not findings else 1,
        "duration_s": duration,
        "detail": "" if not findings else f"{len(findings)} hygiene finding(s)",
        "tail": "\n".join(findings[:12]),
    }


def default_accel():
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        return "hvf"
    return "tcg"


def run_step(name, cmd, cwd, env=None, expect_fail_contains=None, timeout=180):
    started = time.monotonic()
    print(f"Running {name}", flush=True)
    full_env = os.environ.copy()
    # The suite builds distinct images. A parent make override must not
    # redirect a baseline build while the checks read a stale default image.
    for key in ("ABSD_ARM_BUILD", "ABSD_ARM_FEATURES", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"):
        full_env.pop(key, None)
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=full_env,
            capture_output=True,
            text=True, errors="replace",
            timeout=timeout,
        )
        duration = round(time.monotonic() - started, 2)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if expect_fail_contains is not None:
            ok = proc.returncode != 0 and expect_fail_contains in combined
            detail = (
                f"expected failure containing {expect_fail_contains!r}"
                if not ok
                else f"refused as expected ({expect_fail_contains})"
            )
        else:
            ok = proc.returncode == 0
            detail = "" if ok else f"exit={proc.returncode}"
        tail = sanitize_text("\n".join(combined.splitlines()[-12:]))
        return {
            "name": name,
            "ok": ok,
            "returncode": proc.returncode,
            "duration_s": duration,
            "detail": sanitize_text(detail),
            "tail": tail,
        }
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - started, 2)
        return {
            "name": name,
            "ok": False,
            "returncode": None,
            "duration_s": duration,
            "detail": f"timeout after {timeout}s",
            "tail": sanitize_text(
                ((exc.stdout or b"") + (exc.stderr or b""))[-1200:].decode(errors="replace")
            ),
        }
    except OSError as exc:
        return {
            "name": name, "ok": False, "returncode": None,
            "duration_s": round(time.monotonic() - started, 2),
            "detail": sanitize_text(str(exc)), "tail": "",
        }


def arm64_default_elf_env(build_dir):
    bins = Path(build_dir) / "user/aarch64-unknown-none/release"
    return {
        "ABSD_ARM_INIT_ELF": str(bins / "portability"),
        "ABSD_ARM_EXIT7_ELF": str(bins / "exit7"),
        "ABSD_ARM_FAULT_ELF": str(bins / "fault"),
    }


def arm64_shell_elf_env(build_dir):
    bins = Path(build_dir) / "user/aarch64-unknown-none/release"
    return {
        "ABSD_ARM_INIT_ELF": str(bins / "init"),
        "ABSD_ARM_SHELL_ELF": str(bins / "shell"),
        "ABSD_ARM_HELLO_B_ELF": str(bins / "hello_b"),
        "ABSD_ARM_SLEEPER_ELF": str(bins / "sleeper"),
        "ABSD_ARM_TRAP_ELF": str(bins / "trap"),
        "ABSD_ARM_EXIT7_ELF": str(bins / "exit7"),
    }


def check_contracts(accel):
    results = []
    results.append(check_repo_hygiene())
    default_out = KERNEL_DIR / "build/arm64"
    shell_out = KERNEL_DIR / "build/arm64-shell"

    # Ensure baseline builds exist for clippy/QEMU checks.
    results.append(
        run_step(
            "baseline_arm64_build",
            ["make", "-C", str(KERNEL_DIR), "arm64-build"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            "baseline_arm64_shell_build",
            ["make", "-C", str(KERNEL_DIR), "arm64-shell-build"],
            cwd=REPO_ROOT,
        )
    )

    with tempfile.TemporaryDirectory(prefix="absd-arm64-contracts-") as tmp:
        tmp_path = Path(tmp)

        # Finding #1: build-arm64.sh must work when invoked from the repo root.
        results.append(
            run_step(
                "build_script_cwd_independent",
                ["sh", "kernel/scripts/build-arm64.sh"],
                cwd=REPO_ROOT,
                env={"ABSD_ARM_BUILD": str(tmp_path / "cwd-out")},
            )
        )

        # Finding #2: build-arm64.sh must accept comma-separated arm64,arm64-shell.
        results.append(
            run_step(
                "feature_comma_arm64_shell",
                ["sh", "scripts/build-arm64.sh"],
                cwd=KERNEL_DIR,
                env={
                    "ABSD_ARM_BUILD": str(tmp_path / "comma-shell"),
                    "ABSD_ARM_FEATURES": "arm64,arm64-shell",
                },
            )
        )

        # Finding #8: Makefile arm64-shell-build must honor ABSD_ARM_BUILD.
        custom_out = str(tmp_path / "custom-shell-out")
        dry = run_step(
            "makefile_shell_out_honors_env",
            ["make", "-C", str(KERNEL_DIR), "-n", "arm64-shell-build"],
            cwd=REPO_ROOT,
            env={"ABSD_ARM_BUILD": custom_out},
        )
        if dry["ok"] and custom_out not in dry["tail"]:
            dry["ok"] = False
            dry["detail"] = f"ABSD_ARM_BUILD={custom_out} ignored by arm64-shell-build"
        results.append(dry)

        # Valid feature-matrix builds: RK3568 first-light and serial-stall fixture.
        results.append(
            run_step(
                "feature_matrix_rk3568_first_light",
                ["sh", "scripts/build-arm64.sh"],
                cwd=KERNEL_DIR,
                env={
                    "ABSD_ARM_BUILD": str(tmp_path / "rk3568"),
                    "ABSD_ARM_FEATURES": "arm64,arm64-first-light,arm64-console-dwapb-rk3568",
                },
            )
        )
        results.append(
            run_step(
                "feature_matrix_serial_stall",
                ["sh", "scripts/build-arm64.sh"],
                cwd=KERNEL_DIR,
                env={
                    "ABSD_ARM_BUILD": str(tmp_path / "stall"),
                    "ABSD_ARM_FEATURES": "arm64,arm64-serial-stall-fixture",
                },
            )
        )

        # Keep a single matrix verdict with each compiler diagnostic available.
        guards = []
        for feature in ("arm64-first-light", "arm64-smp-qualification", "arm64-console-dwapb-rk3568"):
            guards.append(run_step(
                f"guard_{feature}",
                ["cargo", "check", "--target", "aarch64-unknown-none-softfloat",
                 "--target-dir", str(tmp_path / "guards"), "--features", f"arm64-shell,{feature}",
                 "--bin", "absd-arm64"],
                cwd=KERNEL_DIR,
                env=arm64_shell_elf_env(shell_out),
                expect_fail_contains=f"error: arm64-shell conflicts with {feature}",
            ))
        failed = [g for g in guards if not g["ok"]]
        results.append({
            "name": "incompatible_feature_guards", "ok": not failed,
            "duration_s": round(sum(g["duration_s"] for g in guards), 2),
            "detail": ", ".join(g["name"] for g in failed),
            "tail": "\n".join(g["tail"] for g in failed), "checks": guards,
        })

        # Finding #3: clippy -D warnings across arm64 kernel (default + shell) and user bins.
        results.append(
            run_step(
                "arm64_clippy_kernel_default",
                [
                    "cargo",
                    "clippy",
                    "--target",
                    "aarch64-unknown-none-softfloat",
                    "--target-dir",
                    str(default_out / "kernel"),
                    "--features",
                    "arm64",
                    "--bin",
                    "absd-arm64",
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=KERNEL_DIR,
                env=arm64_default_elf_env(default_out),
            )
        )
        results.append(
            run_step(
                "arm64_clippy_kernel_shell",
                [
                    "cargo",
                    "clippy",
                    "--target",
                    "aarch64-unknown-none-softfloat",
                    "--target-dir",
                    str(shell_out / "kernel"),
                    "--features",
                    "arm64-shell",
                    "--bin",
                    "absd-arm64",
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=KERNEL_DIR,
                env=arm64_shell_elf_env(shell_out),
            )
        )
        results.append(
            run_step(
                "arm64_clippy_user_bins",
                [
                    "cargo",
                    "clippy",
                    "--manifest-path",
                    "user/Cargo.toml",
                    "--target",
                    "aarch64-unknown-none",
                    "--target-dir",
                    str(shell_out / "user"),
                    "--release",
                    "--bin",
                    "init",
                    "--bin",
                    "shell",
                    "--bin",
                    "hello_b",
                    "--bin",
                    "sleeper",
                    "--bin",
                    "trap",
                    "--bin",
                    "exit7",
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=KERNEL_DIR,
                env={
                    "RUSTFLAGS": (
                        f"-C relocation-model=static -C code-model=large "
                        f"-C link-arg=-T{KERNEL_DIR}/user/arch-aarch64.ld"
                    )
                },
            )
        )

        # Finding #4: ESR_EL1 upper ISS2 bits must not corrupt EC decoding.
        if platform.machine() in ("arm64", "aarch64"):
            results.append(
                run_step(
                    "arm64_prop_esr_iss2",
                    [
                        "cargo",
                        "test",
                        "--lib",
                        "arm64_prop_tests::aarch64_memory_fault_ignores_upper_iss2_bits",
                    ],
                    cwd=KERNEL_DIR,
                    env=arm64_default_elf_env(default_out),
                )
            )

        # Finding #5: shell raw-terminal hygiene (ANSI escape sequences & post-CR LF).
        cpu = "host" if accel == "hvf" else "cortex-a72"
        qemu_cmd = [
            "qemu-system-aarch64",
            "-machine",
            "virt-8.2,gic-version=3",
            "-accel",
            accel,
            "-cpu",
            cpu,
            "-smp",
            "1",
            "-m",
            "512M",
            "-kernel",
            str(shell_out / "kernel.img"),
            "-display",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-no-reboot",
            "-serial",
            "stdio",
        ]
        results.append(
            run_step(
                "shell_terminal_hygiene",
                [
                    sys.executable,
                    "-I",
                    str(KERNEL_DIR / "scripts/arm64-shell-prop-test.py"),
                    "--check-terminal-hygiene",
                    "--log",
                    str(KERNEL_DIR / "build/arm64-pipeline/terminal-hygiene.serial.log"),
                    "--",
                    *qemu_cmd,
                ],
                cwd=KERNEL_DIR,
                timeout=60,
            )
        )

    return results


def check_fast(accel):
    results = []
    results.append(
        run_step("rustfmt_check", ["cargo", "fmt", "--all", "--", "--check"], cwd=KERNEL_DIR)
    )
    results.append(
        run_step("absd_abi_tests", ["cargo", "test", "-p", "absd-abi"], cwd=KERNEL_DIR)
    )
    results.append(
        run_step("absd_user_tests", ["cargo", "test", "-p", "absd-user", "--lib"], cwd=KERNEL_DIR)
    )
    results.append(
        run_step("absd_fbcon_tests", ["cargo", "test", "-p", "absd-fbcon"], cwd=KERNEL_DIR)
    )
    results.append(
        run_step(
            "portability_markers_controls",
            ["make", "-C", str(KERNEL_DIR), "portability-markers-test"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            "arm64_shell_verdict_controls",
            ["make", "-C", str(KERNEL_DIR), "arm64-shell-verdict-test"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            "arm64_weak_memory_model",
            ["make", "-C", str(KERNEL_DIR), "arm64-weak-memory-test"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            "arm64_host_test",
            ["make", "-C", str(KERNEL_DIR), "arm64-host-test"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            f"arm64_test_{accel}",
            ["make", "-C", str(KERNEL_DIR), "arm64-test", f"ARM64_ACCEL={accel}"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            f"arm64_shell_test_{accel}",
            ["make", "-C", str(KERNEL_DIR), "arm64-shell-test", f"ARM64_ACCEL={accel}"],
            cwd=REPO_ROOT,
        )
    )
    results.append(
        run_step(
            f"arm64_shell_prop_{accel}",
            ["make", "-C", str(KERNEL_DIR), "arm64-shell-prop-test", f"ARM64_ACCEL={accel}"],
            cwd=REPO_ROOT,
        )
    )
    results.extend(check_contracts(accel))
    return results


def check_full(accel):
    results = check_fast(accel)
    if accel != "tcg":
        results.append(
            run_step(
                "arm64_test_tcg",
                ["make", "-C", str(KERNEL_DIR), "arm64-test", "ARM64_ACCEL=tcg"],
                cwd=REPO_ROOT,
            )
        )
        results.append(
            run_step(
                "arm64_shell_test_tcg",
                ["make", "-C", str(KERNEL_DIR), "arm64-shell-test", "ARM64_ACCEL=tcg"],
                cwd=REPO_ROOT,
            )
        )
    results.append(
        run_step(
            "arm64_first_light_test",
            ["make", "-C", str(KERNEL_DIR), "arm64-first-light-test"],
            cwd=REPO_ROOT,
            timeout=240,
        )
    )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("contracts", "fast", "full"),
        default="contracts",
    )
    parser.add_argument("--accel", default=default_accel())
    parser.add_argument(
        "--output",
        default=str(KERNEL_DIR / "build/arm64-pipeline/result.json"),
    )
    args = parser.parse_args()

    started = time.monotonic()
    if args.mode == "contracts":
        steps = check_contracts(args.accel)
    elif args.mode == "fast":
        steps = check_fast(args.accel)
    else:
        steps = check_full(args.accel)

    passed = sum(1 for s in steps if s["ok"])
    failed = len(steps) - passed
    summary = {
        "mode": args.mode,
        "accel": args.accel,
        "host": f"{platform.system()}-{platform.machine()}",
        "duration_s": round(time.monotonic() - started, 2),
        "passed": passed,
        "failed": failed,
        "steps": steps,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n")

    print(f"ARM64 PIPELINE ({args.mode}, accel={args.accel}): {passed}/{len(steps)} passed")
    for s in steps:
        tag = "PASS" if s["ok"] else "FAIL"
        extra = f" [{s['detail']}]" if s["detail"] else ""
        print(f"  {tag:4s} {s['name']} ({s['duration_s']}s){extra}")
        if not s["ok"]:
            print(s["tail"])
    print(f"Report written to {out_path}")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
