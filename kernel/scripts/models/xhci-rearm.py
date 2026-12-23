#!/usr/bin/env python3
"""Timing model for xHCI event-ring re-arm and interrupt waits.

Part one is the accepted initialization-wait model (4c1a8b4f). Part two is
a tick-level model of every interrupt-credited event consumer: the
initialization wait, the runtime keyboard report pump and the recovery
transaction poll. It compares their former per-site transitions with the
shared `xhci_irq::Credit` gate. Part three checks the source wiring so no
consumer can again bypass that gate. See docs/NATIVE-USB-STAGE1.md.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]


PROGRESS = "progress"
LATE = "late-progress"
TIMEOUT = "CompletedWithoutInterrupt"


def legacy_rearm(schedule):
    if schedule == "between-ack-erdp":
        return TIMEOUT
    if schedule == "before-block":
        return PROGRESS
    if schedule == "during-check":
        return PROGRESS
    if schedule == "timeout-without-irq":
        return TIMEOUT
    raise ValueError(schedule)


def rearm(schedule, mutant=None):
    count = 0
    ring = []
    snapshot = count
    if schedule == "between-ack-erdp":
        ring.append("event")
    if ring and mutant != "drop-recheck":
        return PROGRESS

    if schedule == "before-block":
        ring.append("event")
        count += 1
    if mutant == "snapshot-after-rescan":
        snapshot = count

    observed = count
    if schedule == "during-check":
        ring.append("event")
        count += 1
        if mutant != "non-atomic-check-halt":
            observed = count
    if observed != snapshot and ring:
        return PROGRESS

    if schedule == "timeout-without-irq":
        ring.append("event")
    if mutant == "no-final-rescan" or mutant == "drop-recheck" or not ring:
        return TIMEOUT
    return PROGRESS if mutant is None else LATE


# Part two: every credited consumer, one poll pass per PIT tick.
LIMIT = 20          # IRQ_WAIT_TICKS
STREAK = 2          # the aa6f2ab6 refusal bound, kept only as a mutant
GAP = 3             # doorbell to the next completion
PUMP = 8            # PUMP_EVENTS
EMPTY, CONSUME, WAIT, REFUSE = "empty", "consume", "wait", "refuse"
GATE_MUTANTS = ("no-rearm-bypass", "no-final-rescan", "stale-baseline",
                "keep-generation", "excuse-unproven", "streak-refusal")


class Credit:
    """Mirror of xhci_irq::Credit. `count` is sampled before `available`."""

    def __init__(self, mutant=None):
        self.mutant = mutant
        self.generation = None
        self.reset(None)

    def reset(self, generation):
        self.generation = generation
        self.rearmed = False
        self.since = None
        self.streak = 0
        self.proven = False
        self.fixed = None

    def gate(self, generation, count, acknowledged, available, now):
        if generation != self.generation:
            if self.mutant == "keep-generation" and self.generation is not None:
                self.generation = generation
                self.fixed = None
            else:
                self.reset(generation)
        if not available:
            self.rearmed = False
            self.since = None
            return EMPTY
        baseline = acknowledged
        if self.mutant == "stale-baseline":
            if self.fixed is None:
                self.fixed = acknowledged
            baseline = self.fixed
        if count != baseline:
            self.streak = 0
            self.proven = True
            self.since = None
            return CONSUME
        if self.rearmed and self.mutant != "no-rearm-bypass":
            self.since = None
            return CONSUME
        if self.since is None:
            self.since = now
        if now - self.since <= LIMIT:
            return WAIT
        # Final rescan: `available` was sampled after this timeout.
        if self.mutant == "no-final-rescan":
            return REFUSE
        # Nothing is excused until a credited event proves this generation.
        if not self.proven and self.mutant != "excuse-unproven":
            return REFUSE
        # On a proven route lost or late edges degrade latency, never refuse.
        if self.streak >= STREAK and self.mutant == "streak-refusal":
            return REFUSE
        self.streak += 1
        self.since = None
        return CONSUME

    def consumed(self):
        self.rearmed = True


class LegacyPump:
    """Former runtime (xhci_keyboard.rs) and recovery (xhci_keyboard_recovery.rs)
    sites: an uncredited event past the bound is refused outright; the pump
    then consumes without further checks. Baseline is taken at post."""

    def __init__(self, mutant=None):
        self.since = None
        self.baseline = 0
        self.armed = False

    def gate(self, generation, count, acknowledged, available, now):
        if not self.armed:
            self.baseline, self.armed = acknowledged, True
        if self.since == "pump":
            return CONSUME if available else EMPTY
        if available and count == self.baseline:
            if self.since is None:
                self.since = now
            return REFUSE if now - self.since > LIMIT else WAIT
        self.since = "pump" if available else None
        return CONSUME if available else EMPTY

    def consumed(self):
        pass

    def pass_done(self, acknowledged):
        if self.since == "pump":
            self.since = None
        self.baseline = acknowledged


class LegacyInit:
    """4c1a8b4f wait_event: one-shot re-arm bypass; the timeout's final
    rescan always consumes an available event, so it never refuses."""

    def __init__(self, mutant=None):
        self.rearmed = False
        self.since = None
        self.before = None

    def gate(self, generation, count, acknowledged, available, now):
        if self.before is None:
            self.before = acknowledged
        rearmed, self.rearmed = self.rearmed, False
        if not available:
            self.since = None
            return EMPTY
        if rearmed or count != self.before:
            self.since = None
            return CONSUME
        if self.since is None:
            self.since = now
        return CONSUME if now - self.since > LIMIT else WAIT

    def consumed(self):
        self.rearmed = True
        self.before = None


SITES = {"shared": Credit, "legacy-runtime": LegacyPump,
         "legacy-recovery": LegacyPump, "legacy-init": LegacyInit}


def simulate(site, edges, mutant=None, rearm_at=()):
    """edges[i] is event i's interrupt: "pre" (counted when visible), "lost",
    ("late", k) (counted k ticks after visible), "window" (visible in the
    previous event's ack-to-ERDP gap with its edge suppressed) or "queued"
    (already on the ring at tick 0, no edge: no Empty between events).
    Other events are posted only after event i-1 is consumed, as in the
    report pump.
    Returns (outcome, consumed, tick, same_pass_window_consumptions)."""
    gate = SITES[site](mutant)
    count = acknowledged = 0
    generation = 1
    visible = {0: 0}
    for n, edge in enumerate(edges):
        if edge == "queued":
            visible[n] = 0
    irq = {}
    if edges:
        irq[0] = 0 if edges[0] == "pre" else (edges[0][1] if isinstance(edges[0], tuple) else None)
    nxt = 0
    window_fast = 0
    for now in range(0, 40 * (len(edges) + 2) * (LIMIT + GAP)):
        for event, at in list(irq.items()):
            if at is not None and at <= now:
                count += 1
                del irq[event]
        for _ in range(PUMP):
            if nxt == len(edges):
                return "progress", nxt, now, window_fast
            available = visible.get(nxt, now + 1) <= now
            verdict = gate.gate(generation, count, acknowledged, available, now)
            if verdict == REFUSE:
                return "refused", nxt, now, window_fast
            if verdict != CONSUME:
                break
            if edges[nxt] == "window" and nxt and visible[nxt] == now:
                window_fast += 1
            # take_event: acknowledge snapshots the count, then ERDP/EHB.
            acknowledged = count
            gate.consumed()
            nxt += 1
            if nxt in rearm_at:
                generation += 1
                count = acknowledged = 0
            if nxt == len(edges):
                continue
            edge = edges[nxt]
            if edge == "queued":
                continue
            if edge == "window":
                visible[nxt] = now
                continue
            visible[nxt] = now + GAP
            if edge == "pre":
                irq[nxt] = now + GAP
            elif isinstance(edge, tuple):
                irq[nxt] = now + GAP + edge[1]
            break
        if hasattr(gate, "pass_done"):
            gate.pass_done(acknowledged)
    return "stalled", nxt, now, window_fast


def sustained():
    edges = []
    for n in range(600):
        if n and n % 40 == 0:
            edges.append("lost")
        elif n and n % 97 == 0:
            edges.append(("late", 25))
        elif n and n % 13 == 0:
            edges.append("window")
        else:
            edges.append("pre")
    return edges


SCENARIOS = {
    # run25: READY, 86 credited reports, then one completion without an edge.
    "run25-lost-edge": (["pre"] * 86 + ["lost"] + ["pre"] * 10, (), "progress"),
    "late-edge": (["pre"] * 5 + [("late", 30)] + ["pre"] * 5, (), "progress"),
    "ack-erdp-window": (["pre", "window"] * 6, (), "progress"),
    "adjacent-lost": (["pre"] * 3 + ["lost", "lost"] + ["pre"] * 3, (), "progress"),
    "sustained-600": (sustained(), (), "progress"),
    "masked-route": (["lost"] * 10, (), "refused"),
    # A proven route that stops delivering keeps working at the bound.
    "route-dies": (["pre"] * 20 + ["lost"] * 10, (), "progress"),
    # Kimi #3: edges delayed past several later events (moderation, host
    # latency) on a healthy route; aa6f2ab6 refused the third.
    "repeated-late": (["pre"] + [("late", 100)] * 12 + ["pre"] * 3, (), "progress"),
    # Kimi #4: masked events already queued, no Empty between them.
    "masked-queued": (["queued"] * 3, (), "refused"),
    "masked-queued-long": (["queued"] * 40, (), "refused"),
    "recovery-generation": (["pre", "lost", "lost", "pre", "lost", "pre"], (3,), "progress"),
    # A recovery re-arm must prove its route again before excusing anything.
    "recovery-unproven": (["pre", "lost", "pre", "lost", "pre"], (3,), "refused"),
    # native r5/r6/r7 at 651138ab: the masked vector's first command times
    # out, and every later QEMU completion is already visible at the rescan
    # after the previous re-arm, so the bypass carried init to READY.
    "masked-init-sync": (["lost"] + ["window"] * 17, (), "refused"),
}


def check_shared(mutant=None):
    """Returns the first violated expectation, or None."""
    for name, (edges, rearm_at, expected) in SCENARIOS.items():
        outcome, consumed, tick, fast = simulate("shared", edges, mutant, rearm_at)
        if outcome != expected:
            return f"{name}: {outcome} at event {consumed} tick {tick}"
        windows = sum(1 for e in edges[1:] if e == "window")
        if expected == "progress" and fast != windows:
            return f"{name}: window event waited for an edge"
        if name.startswith("masked") and consumed != 0:
            return f"{name}: masked route consumed {consumed} events before refusal"
        if name == "route-dies" and tick < 10 * LIMIT:
            return f"{name}: dead-route events credited by stale deliveries"
        if name.startswith("masked") and tick > LIMIT + GAP + 2:
            return f"{name}: refusal later than the first bound"
    return None


# Part three: source wiring. Bypass of the shared consumer is a compile
# error (module privacy; behavioural mutants in
# scripts/test-xhci-credit-privacy.py). This part pins the two things
# privacy cannot: that the privacy itself stays in place, and that every
# ready point demands route proof.
CONSUMER_FILES = ("src/xhci.rs", "src/xhci_events.rs", "src/xhci_irq.rs",
                  "src/xhci_keyboard.rs", "src/xhci_keyboard_recovery.rs", "src/xhci_iso_out.rs",
                  "src/xhci_portable.rs")
PRIVATE = (
    ("src/xhci_events.rs", r"\n(pub[^ ]* )?fn take\(", "fn take("),
    ("src/xhci_events.rs", r"\n    (pub[^ ]* )?consumer: Consumer,", "    consumer: Consumer,"),
    ("src/xhci_events.rs", r"\n(?:pub\(super\) )?struct RingPage\((pub[^ ]* )?bool\);", "RingPage(bool)"),
    ("src/xhci_events.rs", r"\n(pub[^ ]* )?static mut CREDIT: ", "static mut CREDIT: "),
    ("src/xhci_irq.rs", r"\n    (pub[^ ]* )?const fn new\(\) -> Self \{\n        Self \{\n            generation: 0,", "Credit::new"),
    ("src/xhci_events.rs", r"\n    (pub[^ ]* )?fn ring_write32\(", "    fn ring_write32("),
    ("src/xhci_events.rs", r"\n    (pub[^ ]* )?fn pointer\(", "    fn pointer("),
    ("src/xhci_events.rs", r"\n(pub[^ ]* )?const IR_ERDP: u64", "const IR_ERDP: u64"),
    ("src/xhci_irq.rs", r"\n    (pub[^ ]* )?fn credit_baseline\(", "    fn credit_baseline("),
    ("src/xhci_irq.rs", r"\n    (pub[^ ]* )?fn acknowledge\(", "    fn acknowledge("),
    ("src/xhci_irq.rs", r"\n    (pub[^ ]* )?count: u64,", "    count: u64,"),
)
READY = (
    ("src/xhci.rs", "for _ in 0..NOOPS {", 'serial::write("XHCI COMMAND RING OK round=");'),
    ("src/xhci_keyboard.rs", "let selection = (|| -> Result<Bindings, XhciError> {",
     "Ok(bound)"),
    ("src/xhci_portable.rs", "self.portable_disable_slot(slot)?;\n        }\n        if self.polled_console {",
     "return Ok(self.first_input());"),
    ("src/xhci_keyboard_recovery.rs", "fn finish_binding(&self, r: &mut Runtime)", "r.set_phase(Phase::Running);"),
)


def wiring(sources):
    problems = []
    for path, pattern, plain in PRIVATE:
        found = re.search(pattern, sources[path])
        if not found:
            problems.append(f"{path}: {plain.strip()} missing")
        elif found.group(1):
            problems.append(f"{path}: {plain.strip()} is {found.group(1).strip()}")
    if re.search(r"^\s*(pub[^ ]* )?mod \w+", sources["src/xhci_events.rs"], re.M):
        problems.append("src/xhci_events.rs: not a leaf module (a descendant could name its privates)")
    if sources["src/xhci.rs"].count("!events::ring_register(self, offset)") != 2:
        problems.append("src/xhci.rs: read32/write32 do not both refuse event-ring registers")
    if re.search(r"\bIR_(ERDP|ERSTBA|ERSTSZ)\b", sources["src/xhci.rs"] + sources["src/xhci_keyboard.rs"]
                 + sources["src/xhci_keyboard_recovery.rs"] + sources["src/xhci_iso_out.rs"]):
        problems.append("event-ring register named outside src/xhci_events.rs")
    for path, needle, ready in READY:
        text = sources[path]
        if needle not in text or ready not in text[text.index(needle):]:
            problems.append(f"{path}: ready site not found")
            continue
        span = text[text.index(needle):]
        span = span[:span.index(ready)]
        # Calling it is not enough. A refusal must leave before the ready point.
        if not re.search(r"route_proven\(\)\?;|if let Err\(error\) = self\.route_proven\(\) \{", span):
            problems.append(f"{path}: declares ready without route_proven")
    return problems


def dma_set_wiring(sources):
    driver = sources["src/xhci.rs"]
    if len(re.findall(r"\breserve_set\s*\(", driver)) != 3:
        return "expected one reserve_set call each in probe and recovery"
    if len(re.findall(r"\bDMA_BUDGET\s*\.\s*reserve\s*\(", driver)) != 1:
        return "expected one budget reservation in reserve_set"
    if not re.search(r"self\.pool\.quarantine\(\);\s*let set = reserve_set\(self\.polled_console\)\?;", driver):
        return "recovery must quarantine before reserving a successor"
    if any(re.search(r"\.\s*free\s*\(|\bimpl\s+Drop\b", sources[path])
           for path in CONSUMER_FILES):
        return "xHCI must keep its retired frames out of the allocator"
    return None


SITE_MUTANTS = {
    "ready-unproven-init": ("src/xhci_keyboard.rs", "let selection = (|| -> Result<Bindings, XhciError> {",
                            "c.route_proven()?;", ""),
    "ready-proof-ignored": ("src/xhci_keyboard.rs", "let selection = (|| -> Result<Bindings, XhciError> {",
                            "c.route_proven()?;", "let _ = c.route_proven();"),
    "ready-unproven-polled": ("src/xhci_portable.rs",
                              "self.portable_disable_slot(slot)?;\n        }\n        if self.polled_console {",
                              "self.route_proven()?;", ""),
    "ready-unproven-recovery": ("src/xhci_keyboard_recovery.rs", "fn finish_binding(&self, r: &mut Runtime)",
                                "r.controller.route_proven()?;", ""),
    "ready-unproven-controller": ("src/xhci.rs", "for _ in 0..NOOPS {",
                                  "if let Err(error) = self.route_proven() {",
                                  "if let Err(error) = Ok::<(), XhciError>(()) {"),
    "take-published": ("src/xhci_events.rs", "/// through `next`", "\nfn take(", "\npub(super) fn take("),
    "count-published": ("src/xhci_irq.rs", "pub struct Snapshot {", "    count: u64,", "    pub count: u64,"),
    "event-role-published": ("src/xhci_events.rs", "pub(super) struct RingPage", "RingPage(bool)", "RingPage(pub(super) bool)"),
    "credit-new-published": ("src/xhci_irq.rs", "pub struct Credit {", "    const fn new() -> Self {", "    pub const fn new() -> Self {"),
    "events-not-leaf": ("src/xhci_events.rs", "use absd_kernel", "\npub(super) const DMA_PAGES:", "\nmod inner {}\npub(super) const DMA_PAGES:"),
    "write-guard-dropped": ("src/xhci.rs", "    fn write32(&self, offset: u64, value: u32) {",
                            "!events::ring_register(self, offset)", "true"),
    "ring-writer-published": ("src/xhci_events.rs", "impl Controller {", "    fn ring_write32(", "    pub(super) fn ring_write32("),
    "acknowledge-published": ("src/xhci_irq.rs", "pub fn snapshot(", "    fn acknowledge(", "    pub fn acknowledge("),
}

DMA_SET_MUTANTS = {
    "probe-double-reservation": ("src/xhci.rs", "reserve_set(controller.polled_console).map_err",
                                 "reserve_set(controller.polled_console).map_err",
                                 "reserve_set(controller.polled_console)?;\n    let set = reserve_set(controller.polled_console).map_err"),
    "recovery-double-reservation": ("src/xhci.rs", "self.pool.quarantine();",
                                    "let set = reserve_set(self.polled_console)?;",
                                    "let set = reserve_set(self.polled_console)?;\n            let set = reserve_set(self.polled_console)?;"),
    "recovery-frees-retired-frame": (
        "src/xhci.rs", "let set = reserve_set(self.polled_console)?;", "let set = reserve_set(self.polled_console)?;",
        "let set = reserve_set(self.polled_console)?;\n"
        "            let _ = unsafe { crate::vm::frames() }.free(Frame(self.set().base), FrameOwner::Kernel);",
    ),
}


def mutate(sources, path, anchor, old, new):
    text = sources[path]
    at = text.index(anchor)
    hit = text.index(old, at)
    out = dict(sources)
    out[path] = text[:hit] + new + text[hit + len(old):]
    return out


def main():
    if sys.argv[1:] not in ([], ["--self-test"]):
        raise SystemExit("usage: xhci-rearm.py [--self-test]")
    scenarios = ("between-ack-erdp", "before-block", "during-check", "timeout-without-irq")
    for scenario in scenarios:
        result = rearm(scenario)
        if result != PROGRESS:
            raise SystemExit(f"xHCI re-arm model FAIL {scenario}: {result}")
    for scenario, mutant in (
        ("between-ack-erdp", "drop-recheck"),
        ("before-block", "snapshot-after-rescan"),
        ("during-check", "non-atomic-check-halt"),
        ("timeout-without-irq", "no-final-rescan"),
    ):
        result = rearm(scenario, mutant)
        if result == PROGRESS:
            raise SystemExit(f"xHCI re-arm model mutant survived {mutant}")
    assert legacy_rearm("between-ack-erdp") == TIMEOUT
    assert legacy_rearm("timeout-without-irq") == TIMEOUT
    print("xHCI re-arm model: four timing cases progress; four omitted guards fail")

    problem = check_shared()
    if problem:
        raise SystemExit(f"xHCI credited-consumer model FAIL {problem}")
    for mutant in GATE_MUTANTS:
        if check_shared(mutant) is None:
            raise SystemExit(f"xHCI credited-consumer gate mutant survived {mutant}")
    # The former sites are RED on the scenarios the shared gate passes.
    run25, _, _ = SCENARIOS["run25-lost-edge"]
    for site in ("legacy-runtime", "legacy-recovery"):
        outcome, consumed, _, _ = simulate(site, run25)
        if (outcome, consumed) != ("refused", 86):
            raise SystemExit(f"{site} model no longer reproduces run25: {outcome} {consumed}")
    for name in ("masked-route", "route-dies", "masked-init-sync"):
        edges, rearm_at, _ = SCENARIOS[name]
        if simulate("legacy-init", edges, None, rearm_at)[0] != "progress":
            raise SystemExit(f"legacy-init model no longer accepts {name}")
    # 651138ab's gate is this one without the proof rule: RED on native r5-r7.
    for name in ("masked-init-sync", "masked-queued", "recovery-unproven"):
        edges, rearm_at, _ = SCENARIOS[name]
        if simulate("shared", edges, "excuse-unproven", rearm_at)[0] != "progress":
            raise SystemExit(f"651138ab gate model no longer accepts {name}")
    # aa6f2ab6's gate refused the third excused event on a proven route.
    edges, rearm_at, _ = SCENARIOS["repeated-late"]
    if simulate("shared", edges, "streak-refusal", rearm_at)[0] != "refused":
        raise SystemExit("aa6f2ab6 gate model no longer refuses repeated-late")
    print(f"xHCI credited-consumer model: {len(SCENARIOS)} schedules hold; "
          f"{len(GATE_MUTANTS)} gate mutants fail; former runtime/recovery refuse run25 "
          "at report 86; former init and 651138ab accept a masked route; "
          "aa6f2ab6 refuses repeated late edges")

    sources = {path: (ROOT / path).read_text() for path in CONSUMER_FILES}
    problems = wiring(sources)
    if problems:
        raise SystemExit("xHCI credited-consumer wiring FAIL\n" + "\n".join(problems))
    for name, (path, anchor, old, new) in SITE_MUTANTS.items():
        if not wiring(mutate(sources, path, anchor, old, new)):
            raise SystemExit(f"xHCI credited-consumer wiring mutant survived {name}")
    print(f"xHCI credited-consumer wiring: consumer privacy held, four ready sites need proof; "
          f"{len(SITE_MUTANTS)} per-site mutants fail")

    problem = dma_set_wiring(sources)
    if problem:
        raise SystemExit(f"xHCI DMA-set wiring FAIL {problem}")
    for name, (path, anchor, old, new) in DMA_SET_MUTANTS.items():
        problem = dma_set_wiring(mutate(sources, path, anchor, old, new))
        if problem is None:
            raise SystemExit(f"xHCI DMA-set wiring mutant survived {name}")
        print(f"xHCI DMA-set wiring rejected {name}: {problem}")


if __name__ == "__main__":
    main()
