#!/usr/bin/env python3
import sys
from pathlib import Path


def one(lines, prefix, description):
    matches = [(number, line) for number, line in enumerate(lines) if line.startswith(prefix)]
    if len(matches) != 1:
        raise ValueError(f"expected one {description}, found {len(matches)}")
    return matches[0]


def fields(line, prefix):
    result = {}
    for word in line[len(prefix):].split():
        key, separator, value = word.partition("=")
        if not separator or not key or key in result:
            raise ValueError(f"malformed {prefix.strip()} record")
        result[key] = value
    return result


def require(record, *names):
    try:
        return tuple(record[name] for name in names)
    except KeyError as error:
        raise ValueError(f"missing {error.args[0]} identity") from error


def main():
    if len(sys.argv) != 2:
        raise ValueError("usage: check-runtime-memory-smp-order.py LOG")
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    _, create_line = one(lines, "MEM CREATE ", "MEM CREATE")
    pending, pending_line = one(lines, "MEM END PENDING ", "MEM END PENDING")
    end, end_line = one(lines, "MEM END reason=", "final MEM END")
    fault, fault_line = one(lines, "USER FAULT ", "mapper USER FAULT")
    create = fields(create_line, "MEM CREATE ")
    pending_fields = fields(pending_line, "MEM END PENDING ")
    end_fields = fields(end_line, "MEM END ")
    fault_fields = fields(fault_line, "USER FAULT ")
    object_id, custodian = require(create, "id", "custodian")
    mapper_spawns = []
    for line in lines:
        if not line.startswith("SPAWN OK "):
            continue
        spawn = fields(line, "SPAWN OK ")
        if spawn.get("parent") == custodian:
            mapper_spawns.append(spawn)
    if len(mapper_spawns) != 1:
        raise ValueError(f"expected one mapper spawned by custodian {custodian}, found {len(mapper_spawns)}")
    (mapper,) = require(mapper_spawns[0], "pid")
    if pending_fields.get("id") != object_id or end_fields.get("id") != object_id:
        raise ValueError("MEM END identity does not match MEM CREATE")
    if end_fields.get("custodian") != custodian:
        raise ValueError("MEM END custodian does not match MEM CREATE")
    completions = []
    for number, line in enumerate(lines):
        if not line.startswith("MEM TRANSITION COMPLETE "):
            continue
        complete = fields(line, "MEM TRANSITION COMPLETE ")
        if (
            complete.get("id") == object_id
            and complete.get("mapper") == mapper
            and complete.get("kind") == "revoke"
        ):
            completions.append(number)
    if len(completions) != 1:
        raise ValueError(
            "expected one identified revocation completion "
            f"for id={object_id} mapper={mapper}, found {len(completions)}"
        )
    complete = completions[0]
    if complete >= pending:
        raise ValueError("revocation completion does not precede MEM END PENDING")
    if not pending < end:
        raise ValueError("final MEM END precedes MEM END PENDING")
    if not pending < fault:
        raise ValueError("mapper fault precedes revocation pending")
    if fault_fields.get("pid") != mapper:
        raise ValueError(f"vector-14 fault PID does not match mapper {mapper}")
    if fault_fields.get("vector") != "14":
        raise ValueError("mapper fault is not vector 14")
    relation = "yes" if end < fault else "no"
    print(
        "RUNTIME S3 ORDER OK "
        f"complete={complete + 1} pending={pending + 1} "
        f"end={end + 1} fault={fault + 1} mapper={mapper} id={object_id} "
        f"end-before-fault={relation}"
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"RUNTIME S3 ORDER REFUSED {error}", file=sys.stderr)
        sys.exit(1)
