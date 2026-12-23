import importlib.util
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("mwm_console_run", "scripts/mwm-console-run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


SUCCESS = ["terminal-file", "operator-tick", "focus-isolation", "move", "shell-exit", "quit",
           "console-ready", "relaunched", "held-key", "revoked", "console-ready"]
RECOVERY_SUCCESS = ["terminal-file", "operator-tick", "focus-isolation", "move", "manager-stalled",
                    "manager-restarted", "editor-buffer-preserved", "shell-state-preserved",
                    "saved-file-preserved", "shell-exit", "quit", "console-ready", "relaunched",
                    "held-key", "revoked", "console-ready"]


class CompletionTests(unittest.TestCase):
    def test_revoked_session_requires_console_relaunch(self):
        self.assertFalse(runner.complete(["revoked", "console-ready", "relaunched"]))

    def test_completion_requires_the_whole_session_journey(self):
        self.assertTrue(runner.complete(SUCCESS))
        for name in ("terminal-file", "operator-tick", "focus-isolation", "move", "shell-exit",
                     "quit", "relaunched", "held-key", "revoked"):
            with self.subTest(missing=name):
                self.assertFalse(runner.complete([event for event in SUCCESS if event != name]))
        self.assertFalse(runner.complete(SUCCESS[:-2]))

    def test_manager_recovery_requires_restart_and_application_continuity(self):
        self.assertTrue(runner.complete(RECOVERY_SUCCESS, recovery=True))
        self.assertFalse(runner.complete(SUCCESS, recovery=True))
        for name in ("manager-stalled", "manager-restarted", "editor-buffer-preserved",
                     "shell-state-preserved", "saved-file-preserved"):
            with self.subTest(missing=name):
                self.assertFalse(runner.complete([event for event in RECOVERY_SUCCESS if event != name],
                                                 recovery=True))

    def test_recovery_exit_is_required_when_requested(self):
        events = ["recovery-exit"] + RECOVERY_SUCCESS
        self.assertTrue(runner.complete(events, recovery=True, recovery_exit=True))
        self.assertTrue(runner.complete(events, recovery_exit=True))
        self.assertFalse(runner.complete(RECOVERY_SUCCESS, recovery=True, recovery_exit=True))

    def test_completion_rejects_out_of_order_and_duplicate_quit(self):
        self.assertFalse(runner.complete(["quit", "terminal-file", "operator-tick", "move", "console-ready"]))
        self.assertFalse(runner.complete(["terminal-file", "operator-tick", "move", "quit", "quit", "console-ready"]))

    def test_distress_is_never_a_witness(self):
        self.assertFalse(runner.complete(["terminal-file", "operator-tick", "move", "quit", "console-ready", "panic"]))

    def test_launch_does_not_wait_for_parent_prompt(self):
        console = Mock()
        with patch.object(runner, "wait_screen", return_value=b"frame"):
            runner.start_desktop(console, None, None, "initial.ppm")
        console.send.assert_called_once_with(b"graphical mwm\r")
        console.expect.assert_not_called()
        console.command.assert_not_called()

    def test_recovery_launch_uses_only_the_disposable_test_hook(self):
        console = Mock()
        with patch.object(runner, "wait_screen", return_value=b"frame"):
            try:
                runner.start_desktop(console, None, None, "initial.ppm", recovery=True)
            except TypeError as error:
                self.fail(f"recovery launch is not supported: {error}")
        console.send.assert_called_once_with(b"graphical mwm --check-recovery\r")

    def test_bad_pixels_cannot_prove_isolation(self):
        for image in [b"P6\n8 13\n255\n", b"P6\n8 13\n255\n" + bytes(8*13*3)]:
            with self.assertRaises(RuntimeError):
                runner.assert_no_text(image, 0, 0, b"a")

    def test_tick_requires_increasing_digits(self):
        def frame(text):
            glyphs = [runner.glyphs()[ord(char) - 32] for char in text]
            pixels = b"".join(runner.rgb332(0xe0 if glyph[y] & (128 >> x) else 0x10)
                              for y in range(13) for glyph in glyphs for x in range(8))
            return f"P6\n{len(text)*8} 13\n255\n".encode() + pixels
        self.assertEqual(runner.tick(frame("ticks: 123 "), 0, 0), 123)
        with self.assertRaises(RuntimeError):
            runner.tick(frame("ticks: 1x "), 0, 0)

    def test_pressed_key_is_a_real_qcode(self):
        qmp = Mock()
        runner.key(qmp, "a", True)
        self.assertEqual(qmp.call.call_args.args[1]["events"][0]["data"]["key"],
                         {"type": "qcode", "data": "a"})

    def test_stale_key_after_console_return_is_rejected(self):
        for prefix in (b"", b"a"):
            console = Mock()
            console.expect.side_effect = [prefix + b"echo $?\r\n", b"130\r\nabsd$ "]
            if prefix:
                with self.assertRaises(RuntimeError):
                    runner.Console.check_return(console, b"echo $?", b"130")
            else:
                runner.Console.check_return(console, b"echo $?", b"130")

    def test_console_restoration_skips_replayed_prompt(self):
        console = runner.Console.__new__(runner.Console)
        console.pending = (b"absd$ graphical mwm\r\nabsd$ echo mwm-status=$?\r\n"
                           b"\r\nConsole 1. Press Ctrl-] then ? for console options.\r\n"
                           b"absd$ a")
        console.restored_prompt()
        self.assertEqual(console.pending, b"a")

    def test_font_and_pixel_witness(self):
        self.assertEqual(len(runner.glyphs()), 95)
        glyph = runner.glyphs()[ord("A") - 0x20]
        pixels = bytearray()
        for bits in glyph:
            for x in range(8):
                pixels += runner.rgb332(0xE0 if bits & (0x80 >> x) else 0x10)
        image = b"P6\n8 13\n255\n" + bytes(pixels)
        runner.assert_cell(image, 0, 0, ord("A"))
        self.assertTrue(hasattr(runner, "assert_no_text"), "missing negative pixel oracle")
        runner.assert_no_text(image, 0, 0, b"B", columns=1, rows=1)
        with self.assertRaises(RuntimeError):
            runner.assert_no_text(image, 0, 0, b"A", columns=1, rows=1)


if __name__ == "__main__":
    unittest.main()
