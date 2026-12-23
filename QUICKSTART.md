# Your first session on ABSD Preview 5

Start with the [installation guide](INSTALLATION.md) if you don't have
a running system. Sign in at the local console as the operator with the
password you chose. These activities work without an SSH key or Internet
connection.

## Explore

Run one line at a time. Up recalls an earlier command. Left and Right
move within it. Use Backspace to correct a character.

```sh
help
release
hostname
health
ls /bin
man -k archive
man software
```

Press Space for another page or q to return. A fresh `pkg list` can be
empty even when `ls /bin` shows dozens of programs. The latter are the
base system. Use `help shell` for commands built into the shell.

## Count something

Pick a new directory name if you have already done this. Stop if the
first line fails, so you don't replace an earlier file.

```sh
cd /home/operator && mkdir first && cd first
echo apples > basket
echo pears >> basket
echo apples >> basket
sort basket | uniq -c
awk 'END {print NR}' basket
```

Look for two apples, one pears entry and three lines. Now try
`echo pears >> basket`, recall the pipeline and compare the result.
Use [the developer guide](DEVELOPER.md) to build a C program of your own.

## Write a note in a window

Type `graphical mwm` at the local console. Press F2 for the editor.
With a fresh buffer, enter these five lines, including the single period.
Choose a new filename if you already have a file named first-note.

```text
a
I made this on ABSD.
.
w first-note
q
```

The period ends input. The last two commands save in the operator home
and close the editor. Press F3 for the terminal and try
`cat /home/operator/first-note`. Press F5 and then q to leave MWM.
If the editor comes forward, finish saving and close it before quitting.
A second quit request can discard unsaved edits.

## See what survives

At the text console run these commands after saving work in every session.

```sh
why graphical
sync
shutdown
```

Wait for power-off. Boot the installed disk again, sign in and run

```sh
cd /home/operator
cat first-note
sort first/basket | uniq -c
```

Next, [inspect file history or install a package](OPERATOR.md) and
[explore the available tools](CAPABILITIES.md). If startup stalls or
you see a recovery prompt, follow [recovery instructions](OPERATOR.md#recover-a-session).
