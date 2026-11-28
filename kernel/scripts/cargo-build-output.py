#!/usr/bin/env python3
"""Select the root build-script OUT_DIR from one completed Cargo JSON stream."""
import argparse
import json
from pathlib import Path
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def messages(path):
    records = []
    with path.open() as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            record = json.loads(line)
            require(isinstance(record, dict), f'non-object Cargo message at line {number}')
            if record.get('reason') == 'compiler-message':
                rendered = record.get('message', {}).get('rendered')
                if isinstance(rendered, str):
                    print(rendered, end='' if rendered.endswith('\n') else '\n', file=sys.stderr)
            records.append(record)
    return records


def select(metadata, records, manifest, target):
    manifest = manifest.resolve(strict=True)
    packages = [package for package in metadata['packages']
                if Path(package['manifest_path']).resolve() == manifest]
    require(len(packages) == 1 and isinstance(packages[0].get('id'), str),
            'metadata does not identify exactly one root manifest package')
    finished = [record for record in records if record.get('reason') == 'build-finished']
    require(len(finished) == 1 and finished[0].get('success') is True,
            'current Cargo invocation did not finish successfully')
    outputs = [record.get('out_dir') for record in records
               if record.get('reason') == 'build-script-executed'
               and record.get('package_id') == packages[0]['id']]
    require(len(outputs) == 1 and isinstance(outputs[0], str),
            'current Cargo invocation has no unique root build-script output')
    out = Path(outputs[0])
    require(out.is_absolute(), 'Cargo build-script output is not absolute')
    out = out.resolve(strict=True)
    require(out.is_dir() and out.is_relative_to(target.resolve(strict=True)),
            'Cargo build-script output is outside the selected target')
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--messages', type=Path, required=True)
    parser.add_argument('--metadata', type=Path)
    parser.add_argument('--manifest-path', type=Path)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--diagnostics-only', action='store_true')
    args = parser.parse_args()
    records = messages(args.messages)
    if not args.diagnostics_only:
        require(all((args.metadata, args.manifest_path, args.target_dir)), 'selection requires metadata, manifest and target')
        print(select(json.loads(args.metadata.read_text()), records, args.manifest_path, args.target_dir))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'cargo-build-output: {error}', file=sys.stderr)
        raise SystemExit(1)
