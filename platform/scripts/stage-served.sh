#!/bin/sh
# Stage the served worker's dependencies through neutral source paths. SSH-only
# staging remains under ssh/tree; these links keep /ssh/ out of no-SSH ELFs.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
"$root/scripts/stage-ssh.sh"
rm -rf "$root/tree"
mkdir -p "$root/tree"
for crate in runtime broker fs fsd release net netstack; do
    ln -sfn "../$crate" "$root/tree/$crate"
done
ln -sfn ../ssh/terminal "$root/tree/terminal"
# Rebase the links made by the crate stagers for the served Cargo workspace.
python3 -I - "$root/ssh/tree" "$root/tree" <<'PY'
import os
import sys

ssh_tree, served_tree = sys.argv[1:]
staged = os.path.join(ssh_tree, os.readlink(os.path.join(ssh_tree, "sunset")))
os.symlink(os.path.relpath(staged, served_tree), os.path.join(served_tree, "sunset"))
PY
mkdir -p "$root/tree/target"
ln -sfn ../../target/absd-utils-source "$root/tree/target/absd-utils-source"
printf '%s\n' 'ABSD SERVED INPUT STAGE OK'
