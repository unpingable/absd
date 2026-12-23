"""Check boot and scheduler boundaries in the freestanding x86 binary."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1] / "src"


def source(file):
    return re.sub(r"//[^\n]*|\s+", "", (ROOT / file).read_text())


class Installed(unittest.TestCase):
    def test_running_recovery_belongs_only_to_local_input(self):
        keyboard = source("xhci_keyboard.rs")
        put_back = keyboard.split("runtime.max_events=runtime.max_events.max(eventsasusize);", 1)[1]
        self.assertTrue(put_back.startswith(
            "ifmatches!(runtime.phase,Phase::Recovering|Phase::Watching)"
            "||(runtime.local.is_some()&&runtime.phase==Phase::Running)"
            "{runtime.recovery=Some(recovery);}"))

    def test_order(self):
        main = source("main.rs")
        activate = "kernel_lock::activate_on_bsp();"
        # The early fixture path must exclude both keyboard activation paths.
        self.assertRegex(main, r"ifusb_input\.is_some\(\)&&\(kernel_only_ap\|\|[^{}]+\)"
                         r"\{[^{}]*exit_qemu\(1\);\}")
        boot = main.split("letmutoperator=smp_operator::request(", 1)[1]
        early, keyboards = boot.split("letmutinstaller_xhci=xhci::InstallerDiscovery::default();", 1)
        self.assertEqual(early.count(activate), 1)
        self.assertIn(f"ifkernel_only_ap{{{activate}}}", early)
        self.assertIn(
            "letconsole_profile=absd_kernel::native_installer::keyboard_profile("
            "boot_words(multiboot_info,total_sizeasusize,)).filter(|_|!kernel_only_ap);",
            early,
        )
        keyboards, tail = keyboards.split('ifhas_option(multiboot_info,total_sizeasusize,b"batch-import"){', 1)
        # The portable and legacy console paths each initialize before activation.
        portable, alternate, legacy = keyboards.partition("}elseifletSome(primary)=usb_input{")
        self.assertTrue(alternate, "the two keyboard paths must be mutually exclusive")
        self.assertTrue(portable.startswith("ifletSome(profile)=console_profile{"))
        self.assertIn("xhci::initialize_installer_keyboards(profile)", portable)
        self.assertEqual(portable.count(activate), 1)
        self.assertTrue(portable.endswith(activate))
        self.assertIn("xhci::initialize_keyboard(", legacy)
        self.assertEqual(legacy.count(activate), 1)
        self.assertTrue(legacy.endswith(activate + "}"))

        self.assertEqual(tail.count(activate), 1)
        points = ["console_admission(request.automatic,plan.apic()[0],xhci::keyboard_console(),)",
                  f"if!kernel_lock::active(){{{activate}}}",
                  "smp_operator::configure(", "start_mapped_aps(page,lapic);"]
        for point in points:
            _, found, tail = tail.partition(point)
            self.assertEqual(found, point)
        start = main.split("fnstart_mapped_aps(", 1)[1].split("ap::start_kernel_only();", 1)
        self.assertEqual(len(start), 2)
        self.assertIn("mmio::freeze();", start[0])

    def test_usb_irq_and_recovery_ownership(self):
        irq = source("xhci_interrupt.rs")
        guard = "crate::kernel_lock::assert_bsp_device_access();"
        self.assertTrue(irq.split("fnxhci_interrupt(){", 1)[1].startswith(guard))
        pump = source("xhci_keyboard.rs").split("pub(super)fnprogress(){", 1)[1]
        self.assertLess(pump.index(guard), pump.index("addr_of_mut!(RUNTIME)"))
        self.assertLess(pump.index("assert_held(crate::kernel_lock::BSP)"),
                        pump.index("recovery::poll_successor("))
        rearm = irq.split("pubfnruntime_rearm(", 1)[1].split("pubfnenable(", 1)[0]
        self.assertLess(rearm.index(guard), rearm.index("self.configure(generation)"))
        self.assertNotIn("mmio::map(", source("xhci_keyboard_recovery.rs"))

    def test_bsp_only(self):
        poll = source("contain.rs").split("pubfnpoll(){", 1)[1]
        self.assertTrue(poll.startswith("ifcrate::kernel_lock::active()&&!crate::cpu::is_bootstrap_processor(){return;}"))
        sched = source("sched.rs")
        self.assertEqual(sched.count("crate::hda::service();"), 2)
        self.assertEqual(sched.count("ifcpu::is_bootstrap_processor(){crate::contain::poll();crate::hda::service();}"), 2)

    def test_processor_start_failures_reach_the_screen(self):
        # These ends never return to terminal_halt, which draws the advice.
        operator = source("smp_operator.rs")
        retire = operator.split("pubfnretire(){", 1)[1].split("pubfnwait_ready(", 1)[0]
        self.assertIn('crate::serial::write("reason=missing-ack\\n");'
                      "crate::serial::hold_stop_reason();"
                      "crate::serial::fatal_restart_advice();halt();", retire)
        fatal = operator.split("fnfatal_refusal(", 1)[1].split("pubstructRequest{", 1)[0]
        self.assertTrue(fatal.endswith(
            'ifreason=="ap-failed"{'
            "crate::serial::fatal_processor_advice();}"
            "crate::serial::fatal_restart_advice();halt()}"), fatal[-300:])

    def test_installer_has_no_smp_escape(self):
        request = source("smp_operator.rs").split("pubfnrequest(", 1)[1].split("pubfnconfigure(", 1)[0]
        self.assertNotIn('b"native-install"', request)
        self.assertIn('Err("up-only")ifautomatic=>{fallback(', request)


if __name__ == '__main__':
    unittest.main()
