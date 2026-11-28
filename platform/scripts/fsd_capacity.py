"""Named-field reader for ssh/src/fsd_server.rs::report_capacity.

The original eight fields are required. Later counters are optional for old
captures; unknown named fields are retained. Never reuse an older sample when
the newest record is malformed or an unresolved console fragment.

Boot identity has a separate view: every complete record must validate and
agree, while a still-incomplete sample does not establish a new boot.
"""
import re

PREFIX = "FSD CAPACITY"
REQUIRED = ("settled_releases", "fs_objects", "rotated_logs", "bound", "opens",
            "draining", "heap_pages_peak")
OPTIONAL = ("logger_opens", "heap_free_pages")


def parse(line):
    if not isinstance(line, str) or "\n" in line or "\r" in line.rstrip("\r"):
        raise ValueError("not one capacity line")
    words = line.rstrip("\r").split()
    if words[:2] != ["FSD", "CAPACITY"]:
        raise ValueError("wrong capacity prefix")
    fields = {}
    for word in words[2:]:
        key, sep, value = word.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", key) or not value or "=" in value:
            raise ValueError("malformed capacity field")
        if key in fields:
            raise ValueError("duplicate capacity field: " + key)
        fields[key] = value
    if not re.fullmatch(r"[0-9a-f]{32}", fields.get("boot", "")):
        raise ValueError("invalid capacity boot")
    for key in REQUIRED + OPTIONAL:
        if key not in fields:
            if key in REQUIRED:
                raise ValueError("missing capacity field: " + key)
            fields[key] = None
        elif not re.fullmatch(r"[0-9]+", fields[key]):
            raise ValueError("invalid capacity counter: " + key)
        else:
            fields[key] = int(fields[key])
    return fields


def valid(line):
    try:
        parse(line)
        return True
    except ValueError:
        return False


def complete_for_join(line):
    """Current-emitter completeness; whole-line parse remains additive/open."""
    try:
        fields = parse(line)
    except ValueError:
        return False
    return all(fields[key] is not None for key in REQUIRED + OPTIONAL)


def _scan(text):
    # Lazy import: console_join uses valid() to recognize split records.
    import console_join
    for line, raw in console_join.scan(text, [PREFIX]):
        if line is None:
            yield None, raw
        elif re.match(r"^FSD CAPACITY(?:\s|$)", line):
            yield line, raw


def _candidate_lines(text):
    # Candidates after the last newline are records still being written: unavailable (None), never parsed,
    # because a cut inside a number reads as a smaller value. Steward decision 20261121T0450 (guest-wait-lines).
    complete = list(_scan(text[:text.rfind("\n") + 1]))
    yield from complete
    for _line, raw in list(_scan(text))[len(complete):]:
        yield None, raw


def raw_records(text):
    return [line if line is not None and valid(line) else None for line, _raw in _candidate_lines(text)]


def raw_candidates(text):
    """Exact displayed first lines, including malformed/unresolved candidates."""
    return [raw for _line, raw in _candidate_lines(text)]


def records(text):
    return [parse(line) if line is not None else None for line in raw_records(text)]


def latest(text):
    rows = records(text)
    return rows[-1] if rows else None


def latest_line(text):
    rows = raw_records(text)
    return rows[-1] if rows else None


def boot_identity(text):
    """One coherent boot across complete records, not a latest counter sample."""
    # A log being appended may end midway through a line without a marker.
    # Only newline-terminated display lines can complete a source record.
    terminated = text[:text.rfind("\n") + 1]
    boots = set()
    for line, _raw in _candidate_lines(terminated):
        if line is not None:
            boots.add(parse(line)["boot"])
    if not boots:
        raise ValueError("no complete FSD boot record")
    if len(boots) != 1:
        raise ValueError("complete FSD records disagree on boot identity")
    return next(iter(boots))
