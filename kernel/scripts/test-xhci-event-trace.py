#!/usr/bin/env python3
"""Require complete observation-gated tracing in the shared xHCI consumer."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
events = (ROOT / "src/xhci_events.rs").read_text()
keyboard = (ROOT / "src/xhci_keyboard.rs").read_text()

assert "trace: bool" in events
assert "pub(super) fn set_trace(&mut self, enabled: bool)" in events
assert "c.events.set_trace(observe);" in keyboard
assert "fn trace_event(trb: [u32; 4])" in events
for field in ("type=", " slot=", " dci=", " trb=", " code="):
    assert field in events, field
call = events.index("trace_event(trb);")
decoded = events.index("let event = match rules::decode(trb)")
routed = events.index("if let Event::Transfer { slot, endpoint, .. } = event")
assert call < decoded < routed
assert events.rfind("if c.events.trace", 0, call) > 0
print("xHCI event trace contract OK")
