#!/usr/bin/env python3
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def valid_entropy_source(source):
    return (
        "self.next_with(supported(), draw)" in source
        and "core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0" in source
        and 'asm!("rdrand {value}"' in source
        and "value != 0 && value != u64::MAX && earlier != Some(value)" in source
        and "&& plausible(drawn, earlier)" in source
        and ".any(|prior| words.iter().any(|word| prior.contains(word)))" in source
        # The checked per-child draw is the only way out of the module.
        and "pub fn fill_random_16" not in source
    )


def fresh_draw(span):
    """The draw belongs to this child: no loop or function starts after it."""
    _, found, tail = span.rpartition("children.next_child()")
    return bool(found) and not any(word in tail for word in ("for ", "while ", "loop ", "fn "))


def valid_entropy_producer(text):
    """Every child's AT_RANDOM is its own fresh draw from the one producer."""
    # The text between one child start and the next must hold a draw.
    spans = text.split("run_child(start, random")[:-1]
    return (
        "let mut children = absd_user::random::ChildRandom::new();" in text
        and text.count("ChildRandom::new()") == 1
        and len(spans) >= 2
        and all(fresh_draw(span) for span in spans)
        and "&random," in text
        and "let random = [" not in text
        and "fill_random_16" not in text
    )


def entropy_source_guard():
    for name in ("linux_l2.rs", "linux_l2_musl.rs"):
        text = (ROOT / "user/src/bin" / name).read_text()
        assert valid_entropy_producer(text), name
        mutant = text.replace("let mut encoded", "let random = [0_u8; 16];\n    let mut encoded")
        assert not valid_entropy_producer(mutant), f"stack-random mutant accepted: {name}"
        draw = '        let random = children.next_child().map_err(|_| "random")?;\n' if name == "linux_l2.rs" else '    let random = children.next_child().map_err(|_| "random")?;\n'
        assert draw in text, name
        assert not valid_entropy_producer(text.replace(draw, "", 1)), f"shared-random mutant accepted: {name}"
    source = (ROOT / "user/src/random.rs").read_text()
    assert valid_entropy_source(source)
    for old, new, name in (
        ('asm!("rdrand {value}"', 'asm!("nop"', "constant-draw"),
        ("value != 0 && value != u64::MAX && earlier", "value != 0 && earlier", "all-ones"),
        ("&& plausible(drawn, earlier)", "", "unchecked-draw"),
        ("prior.contains(word)", "false", "repeated-child"),
    ):
        assert old in source, name
        assert not valid_entropy_source(source.replace(old, new)), f"{name} mutant was accepted"
    print("LINUX L2 ENTROPY SOURCE GUARD OK sole-producer per-child constant-draw-mutant=refused stuck-draw-mutants=refused")


def bulk_copy_guard():
    for name in ("linux_l2.rs", "linux_l2_musl.rs"):
        text = (ROOT / "user/src/bin" / name).read_text()
        for required in (
            "ForeignSelector::v3(",
            "SupervisedMemory::new(child.raw(), request.request_id)",
            "linux_reply(&request, result)",
            "end_request(child, &request)",
            "if matches!(request.number, 60 | 231) {",
            "SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS",
            ".write_count(bytes)",
        ):
            assert required in text, (name, required)
        for removed in (
            "ForeignReplyV2",
            "ForeignRequestV2",
            "reply_v2",
            "read_memory",
            "payload_len",
            "service_payload",
        ):
            assert removed not in text, (name, removed)
        expected_once = 1 if name == "linux_l2.rs" else 0
        assert text.count(".write_once(") == expected_once, name
    for name in ("linux_l2_declared.rs", "linux_l2_transfer.rs"):
        text = (ROOT / "user/src/bin" / name).read_text()
        assert "ForeignReplyV2" in text, name
    source = (ROOT / "user/src/linux_syscalls.rs").read_text()
    assert "SUPERVISED_COPY_MAX_BYTES" in source
    assert "ForeignReplyV3::end(request, request.args[0] as i32)" in source
    assert "bounded_writev_length" not in source
    assert "gather_writev" not in source
    print("LINUX L2 BULK CONTRACT OK wire=v3 replies=registers-only copy=request-matched v2-fixtures=unchanged")


def foreign_loss_guard():
    source = (ROOT / "src/syscalls.rs").read_text()
    assert "Object::Process(pid) if rights & RIGHT_FOREIGN != 0" in source
    assert "reconcile_foreign_losses()" in source
    foreign = (ROOT / "src/foreign.rs").read_text()
    assert "parent.state != ProcessState::Terminating" in foreign
    assert "pub fn write_bound_supervisor_losses(" in foreign
    bound = (ROOT / "src/sched_session.rs").read_text()
    assert "absd_kernel::foreign::write_bound_supervisor_losses(" in bound
    transfer = (ROOT / "user/src/bin/linux_l2_transfer.rs").read_text()
    loss = transfer.index("if mode == 1 && request.request_id == 9")
    close = transfer.index("absd_user::close(child.raw())?", loss)
    kill = transfer.index("absd_user::kill(Child::from_raw(independent))?", close)
    transfer.index("break wait_timeout(Some(Child::from_raw(independent))", kill)
    print("LINUX L2 FOREIGN LOSS CONTRACT OK close-then-kill=reconciled bound-end=answered-doomed")


def valid_bulk_rollback(source):
    try:
        warmup = source.index(
            'if run_child(start).map_err(|_| "warmup")? != Outcome::Exited(0)'
        )
        baseline = source.index("let baseline = frame_stats()", warmup)
        measured = source.index(
            'if run_child(start).map_err(|_| "child")? != Outcome::Exited(0)', baseline
        )
        after = source.index("let after = frame_stats()", measured)
        counts = source.index("baseline={baseline} after={after}", after)
    except ValueError:
        return False
    return warmup < baseline < measured < after < counts


def bulk_rollback_guard():
    source = (ROOT / "user/src/bin/linux_l2_bulk.rs").read_text()
    assert valid_bulk_rollback(source)
    warmup = '    if run_child(start).map_err(|_| "warmup")? != Outcome::Exited(0) {\n        return Err(RunError::Stage("warmup-status"));\n    }\n'
    assert warmup in source
    assert not valid_bulk_rollback(source.replace(warmup, "", 1))
    assert not valid_bulk_rollback(source.replace("baseline={baseline} after={after}", "", 1))
    print("LINUX L2 BULK ROLLBACK CONTRACT OK warmup=before-baseline measured-child=exact counts=diagnostic")


def main():
    foreign_loss_guard()
    entropy_source_guard()
    bulk_copy_guard()
    bulk_rollback_guard()
    run("cargo", "test", "-p", "absd-user", "random::tests")
    run("cargo", "test", "-p", "absd-user", "console_write_count_crosses_the_kernel_ceiling_and_keeps_short_counts")
    run("cargo", "test", "-p", "absd-abi", "v2_request_and_reply_have_exact_bounded_codecs")
    run("cargo", "test", "-p", "absd-user", "serviced_request_blocks_duplicate_effects_until_commit")
    run("cargo", "test", "-p", "absd-kernel", "declared_capability_allows_only_lifecycle_attenuation")
    run("cargo", "test", "-p", "absd-kernel", "--features", "linux-l1", "lost_supervision_fails_pending")
    run("cargo", "test", "-p", "absd-kernel", "--features", "linux-l1", "v2_children_without_a_supervisor")
    run("cargo", "test", "-p", "absd-kernel", "--features", "linux-l1", "bound_children_record_supervisor_loss_and_subtree_end_once")
    print("LINUX L2 HOST CONTRACT OK codecs=bounded duplicate=guarded rights=attenuated controller-loss=ended")


if __name__ == "__main__":
    main()
