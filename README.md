# ABSD Developer Preview 5

ABSD is an experimental operating system with a local console, a
keyboard-driven desktop and a native C toolchain. Start with an empty
virtual disk. Set up an operator account, work offline, write and run a
program, then shut down and reopen it from the same disk.

**Candidate guide for x86-64.** The capability inventory identifies
the earlier installation used for the examples. Check the release
identifier and matching materials before using them. This source tree alone does not supply a bootable
installer or third-party packages.

| Where to start | What you'll do |
| --- | --- |
| [Installation](INSTALLATION.md) | Prepare a disposable UEFI guest, identify its target disk and sign in. |
| [Quickstart](QUICKSTART.md) | Find commands, process text, open a window and keep your work. |
| [Operator handbook](OPERATOR.md) | Check connections, acquire source and packages, recover files and handle startup trouble. |
| [Developer guide](DEVELOPER.md) | Compile, edit, rebuild and archive a native program. |
| [Capability inventory](CAPABILITIES.md) | See what ran on the installed disk and explore other included tools. |
| [Known limitations](LIMITATIONS.md) | Check compatibility, recovery and hardware boundaries. |
| [Changes since Preview 4](CHANGELOG.md) | See what changed in setup, networking, programming, graphics and everyday use. |

At the prompt type `help`. For the built-in guides read `man afterboot`,
`man software` and `man local-console`. Space advances the page and q
leaves it. Use `shutdown` to turn off the guest.

Read the [source license and acknowledgements](LICENSING.md).
See the [Awk and Rust port notices](NOTICES/README.md) for upstream texts, change history and exact source identities.

## Inspect the source snapshot

Check the download digest before extraction. Use a new empty directory
named `work` and keep the entire tree together. The root
`SOURCE-MANIFEST.toml` records the component identities and export
edits. The snapshot contains no upstream history. From inside `work`,
run `python3 -B tools/check_inputs.py` to check literal dependencies.
For tools that verify the committed component trees, first record the
unchanged extraction in a fresh local repository with your Git identity.

```sh
git init
git add -f -- .
git commit -m "Record extracted source snapshot"
```

Keep any staging marker. A local commit records your copy and confers
no publication approval. Use `platform/` beside `kernel/` and
`absd-utils/`. The top-level guides apply to this preview. Historical notes
inside the components refer to earlier versions and to development
records outside this snapshot. The component build notes describe
additional downloads and host tools. The release assembler is included for inspection.
Running it requires the original repositories and the release overlay.
Private guest launchers that require build-host admission refuse
execution in this snapshot. Offline checks remain separate from guest
qualification.
