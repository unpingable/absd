"""Host sizing control for the native SSH wrapper's measured import footprint."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ssh_absd as target
spec=importlib.util.spec_from_file_location('ssh_sizing_matrix',Path(__file__).resolve().parents[1]/'ssh-matrix.py')
matrix=importlib.util.module_from_spec(spec);spec.loader.exec_module(matrix)

class Headroom(unittest.TestCase):
    def test_wrapper_import_and_real_sftp_payload_leave_log_headroom(self):
        # Native-01 observed 1,163 resident blocks before its 303,776-byte
        # backpressure ELF; the resulting resident count is 1,238 blocks.
        files=[(f'/bin/base-{i}',bytes(blocks*4096)) for i,blocks in enumerate((256,256,256,256,139))]
        files.append(('/bin/overlap',bytes(303776)))
        plan=target.em.import_plan(files)
        records=target.em.import_plan_records(plan)
        resident=records[-1]['resident_extra_blocks']
        self.assertEqual(resident,1238)
        fitted=target.em.fitted_image_bytes(plan,target.IMAGE_BYTES)
        sectors=fitted//target.absd_fs.SECTOR
        free=target.absd_fs.geometry(sectors-sectors//2)['data_blocks']-resident
        # Reach the actual transfer's first allocation; stop before any
        # local file, key, endpoint or guest is needed.
        requested=[]
        class PayloadObserved(Exception):pass
        def observe(count):requested.append(count);raise PayloadObserved()
        with patch.object(matrix.os,'urandom',side_effect=observe):
            with self.assertRaises(PayloadObserved):matrix.Matrix.__new__(matrix.Matrix).transfer()
        payload,=requested
        blocks=-(-payload//target.absd_fs.BLOCK)
        self.assertEqual(blocks,772)
        self.assertGreater(free,blocks+256, f'free_blocks={free} payload_blocks={blocks} log_headroom=256')

if __name__=='__main__':unittest.main()
