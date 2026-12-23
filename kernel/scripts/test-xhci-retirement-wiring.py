#!/usr/bin/env python3
"""Pin the runtime wiring for generation-safe secondary-slot retirement."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "src/xhci_keyboard.rs").read_text()
complete = source.index("    fn complete_slot_command(")
quarantine = source.index("    fn quarantine_mouse(", complete)
command = source[complete:quarantine]
assert "retire_transfer(" in command
assert "plan.command() == Some(slots::Command::Stop(mouse.endpoint.dci()))" in command
assert "&& slot == pending.target.handle.id()" in command
assert "pending.kind == rules::TRB_STOP_ENDPOINT" in command
assert "command_fault(" in command
assert "mouse.stopped" in command
assert "mouse.halted" in command
assert 'return self.quarantine_mouse(target, "command-completion");' in command

running = source.index("    fn running(")
stop = source.index("    fn stop_step(", running)
body = source[running:stop]
stale = body.index("take_stale_transfer(")
route = body.index("let route = self.controller.slots.route", stale)
complete_mouse = body.index("mouse.complete(", route)
assert stale < route < complete_mouse
assert 'self.quarantine_mouse(target, "transfer-event")?' in body
portable = (ROOT / "src/xhci_portable.rs").read_text()
classification = portable.split("pub(super) fn device_failure", 1)[1].split("fn retire_failed_device", 1)[0]
assert "XhciError::Descriptor(_)" in classification
retire = portable.split("fn retire_failed_device", 1)[1].split("fn select_keyboard", 1)[0]
assert retire.index("self.ownership_holds()?") < retire.index("self.portable_disable_slot")
assert "self.retire_inputs(hub.root, None)?" in retire
assert "self.hubs[usize::from(self.active_slot - 1)] = None" in retire

address = (ROOT / "src/xhci.rs").read_text().split("fn address_console", 1)[1].split("fn reject_descriptor", 1)[0]
assert "Err(error) if Self::device_failure(&error) => self.reject_descriptor(handle, error)" in address
assert address.count("self.command(address_device(slot_id), true)?") == 1
assert address.count("self.command(evaluate, true)?") == 1

selection = source.split("let selection =", 1)[1].split("let chosen =", 1)[0]
for call in ("c.console_scan_hub(handle, port, speed)", "c.bind_iso_out(handle, port, address, selection)"):
    arm = selection.split(call, 1)[1]
    assert "Err(error) if Controller::device_failure(&error)" in arm

control_out = (ROOT / "src/xhci_iso_out.rs").read_text().split("fn control_out", 1)[1].split("impl IsoOut", 1)[0]
assert "if Self::device_failure(&error)" in control_out
assert "XhciError::Short" in control_out
print("xHCI retirement runtime and device-local selection wiring OK")
