#!/usr/bin/env python3
"""Persisted selection media retains its own original across later builds."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_artifacts as artifacts
import packaging_fixture
import release


class SelectionArtifacts(unittest.TestCase):
    def test_next_step4_build_cannot_replace_retained_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel = root / 'kernel'
            (kernel / 'scripts').mkdir(parents=True)
            (kernel / 'scripts/durable-boot.sh').write_text('#!/bin/sh\nexit 0\n')
            output = kernel / 'build/step4.iso'
            output.parent.mkdir(parents=True)
            fixture = Path(__file__).resolve().parents[1] / 'tests/boot-artifacts-v1/kernel.debug'
            target = SimpleNamespace(out=root / 'target', image=root / 'absent.img')
            for label in ('release-a', 'release-b'):
                source = root / label
                source.mkdir()
                importer = source / 'fixture-import.elf'
                importer.write_bytes(b'importer')
                selected = SimpleNamespace(id=label, path=source, fields={'fsd_protocol': 3},
                                           kernel_commit=lambda: 'a' * 40, verified_tree_files=lambda: [],
                                           artifact_digests=lambda: {
                                               release.ISO: 'a' * 64,
                                               importer.name: release.sha256_file(importer),
                                           })
                selected.verified_copy = lambda name, dest, source=source: Path(shutil.copyfile(source / name, dest))
                work = root / ('work-' + label)
                work.mkdir()
                # A real ELF/objcopy/ISO fixture, with a distinct linked payload
                # for each producer invocation. No guest or product build.
                debug, manifest = artifacts.sidecars(output)
                shutil.copyfile(fixture, debug)
                payload = root / 'payload'
                payload.write_bytes(label.encode())
                subprocess.run(['objcopy', '--add-section', f'.selection={payload}', str(debug)], check=True)
                boot = root / 'boot.elf'
                subprocess.run(['objcopy', '--strip-debug', str(debug), str(boot)], check=True)
                manifest.write_text(json.dumps(dict(schema=artifacts.SCHEMA,
                    transformation=['objcopy', '--strip-debug'], original=artifacts.identity(debug),
                    debug=artifacts.identity(debug), boot=artifacts.identity(boot))))
                packaging_fixture.pack_iso(output, boot, 4, "", packaging_fixture.SELECTION_ISO_SHA256[label])
                with patch.object(release.oi, 'kernel_iso', return_value=output):
                    built = release.build_select_cache(kernel, selected, work)
                release.install_select_cache(target, built)
                cache = target.out / 'releases' / label / release.SELECT_ISO
                cached_debug, cached_manifest = artifacts.sidecars(cache)
                self.assertTrue(cached_debug.is_file(), 'selection cache dropped original full ELF')
                expected = artifacts.identity(cached_debug)
                if label == 'release-a':
                    first_cache, first_identity = cache, expected
                else:
                    self.assertNotEqual(first_identity, expected)
                    self.assertEqual(artifacts.identity(artifacts.sidecars(first_cache)[0]), first_identity)
                    extracted = root / 'extracted.elf'
                    subprocess.run(['xorriso', '-osirrox', 'on', '-indev', str(first_cache),
                                    '-extract', '/boot/absd-kernel', str(extracted)], capture_output=True, check=True)
                    artifacts.verify(extracted, *artifacts.sidecars(first_cache))
                fields = release.read_toml_flat(cache.parent / release.SELECT_RECORD)['select_cache']
                self.assertEqual(fields['kernel_debug_sha256'], expected['sha256'])
                self.assertEqual(fields['kernel_correspondence_sha256'], release.sha256_file(cached_manifest))
                target.release_iso = lambda _, cache=cache: cache
                target.tree = lambda: {}
                with patch.object(release, 'configuration_selection', return_value=release.rr.selected_bytes(label)), \
                        patch.object(release, 'check_staged_slot'):
                    release.select_cache(target, label)
                    saved = root / 'temporarily-missing.debug'
                    cached_debug.rename(saved)
                    with self.assertRaisesRegex(release.Failed, 'select_cache_missing'):
                        release.select_cache(target, label)
                    saved.rename(cached_debug)
                    original_record = cached_manifest.read_bytes()
                    cached_manifest.write_bytes(b'substituted')
                    with self.assertRaisesRegex(release.Failed, 'select_cache_mismatch'):
                        release.select_cache(target, label)
                    cached_manifest.write_bytes(original_record)
                    release.select_cache(target, label)



if __name__ == '__main__':
    unittest.main()
