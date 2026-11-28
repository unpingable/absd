#!/usr/bin/env python3
"""Compile and run the actual shared NIC decoder/CLI presentation host tests."""
import argparse
from pathlib import Path
import subprocess
ROOT=Path(__file__).resolve().parent.parent
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--work',type=Path,required=True)
a=p.parse_args();a.work.mkdir(parents=True,exist_ok=False)
binary=a.work/'network-inspection-tests'
subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(ROOT/'tests/network_inspect.rs'),'-o',str(binary)],check=True)
subprocess.run([str(binary)],check=True)
