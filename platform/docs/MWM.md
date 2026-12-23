# MWM native graphical session

From the local console run `graphical mwm`. The shell and operator task list
start together. Press **F2** to launch the installed **ed** editor as a
separate process. The editor starts in `/home/operator` and needs space there
for its scratch file. Its shell escapes are disabled. Use the terminal to run
commands.

## Edit and check a note

Choose a new filename. Press **F2** and type these lines, pressing Enter
after each one. Wait for the byte count after writing.

```text
a
A note from the desktop
.
w note
```

Press **F3** and type `cat /home/operator/note`. Press **F2** to return to
the same buffer. Use `1,$p` to print the buffer or `q` at the editor command
prompt to close. A single period ends append mode. Use `h` to explain an
editor error. The last line of the window shows your pending input.
Backspace deletes one character and Ctrl-U clears the line. A line over
512 bytes must be cleared and retyped. The display retains the most recent
8 KiB of transcript. Saving uses ed's buffer, independent of the transcript.

| Key | Action |
| --- | --- |
| F2 / F3 | Launch, restore or focus the editor / terminal. Only one of each runs. |
| F4 | Hide the focused client and show the task list. Work continues. |
| F5 | Show the task list, boot clock and last client exit or error. |
| F6 | Cycle among visible clients, including the task list. |
| F7 | Toggle floating and monocle layouts. Monocle centers the focused client. |
| F8 | Toggle editor size within the screen bounds, keeping the draft. |
| Ctrl+Alt+arrow | Move the focused floating window by 16 pixels. |

Use `exit` in the shell to close it. The last terminal contents remain visible
in floating mode until relaunch. Press **F5** then **q** to end MWM and
the shell. If the editor is still open this shows it first so you can save
and close it. If it will not close, release **q**, then repeat **F5** then
**q** to discard its unsaved edits and end the session.
The task list warns when the next **q** will discard edits. Typing in the
editor or restarting the scene manager cancels that confirmation.
If the editor stalls, focus it with F2 and use Ctrl-Alt-F11 to terminate it.
Unsaved edits will be lost. A new editor starts with an empty buffer.
Use `e note` to load the saved file.

## Recovery and limits

A client exit or pipe failure retires that client. The manager polls bounded
amounts of input and output. A client that stops reading cannot block input to
other clients. Only the manager holds the foreground display and input lease.
Window changes repaint overlapping windows in stacking order. Focus changes
clear unforwarded keystrokes. Submitted editor lines belong to that process.

For a disposable test run `graphical mwm --check-recovery`. **F11** with
the editor focused terminates the editor without saving. Check that the
terminal can read a saved note and that F2 starts a fresh editor. A forced
exit can leave an ed scratch file. **F10** interrupts scene composition to
simulate a stalled manager. Release the keys and tap **F9** at the recovery
view to start a replacement scene manager. The terminal and editor processes,
their saved files and their current buffers remain attached. If the replacement
cannot start or compose its first scene, the session returns status 2. **F12**
abruptly exits the whole graphical session with status 70, including from the
recovery view. F10, F11 and F12 are disposable-test shortcuts. F9 remains
available whenever the recovery view appears, including an ordinary session.

A voluntary return has status 0, confirmed revocation 130 and startup or
presentation failure 2. After F12 or another whole-session return, use
`why graphical` at the restored console and launch a fresh session. That is
a new foreground lease. It does not reattach live clients or resume partially
submitted frames. Unsaved work can be lost on whole-session exit.

Keyboard input uses US HID keys. The launcher covers the shell and editor.
There is no package enumeration, pointer placement, general VT100 emulation
or widget toolkit. Virtual display tests establish no physical device claim.
