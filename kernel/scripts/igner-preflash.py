#!/usr/bin/env python3
"""Foreground, bounded exact-ISO rehearsal. Requires an admitted VM window.

No disk attachment, flashing, route changes, private key upload or authentication.
The caller records source pins, resource admission and credential custody first.
"""
import argparse
import datetime
import importlib.util
import json
import ipaddress
import os
from pathlib import Path
import selectors
import subprocess
import time

spec = importlib.util.spec_from_file_location('igner_iso', Path(__file__).with_name('igner-ram-iso.py'))
iso_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iso_tool)


def scan_matches(stdout, public):
    return any(' '.join(line.split()[1:3]) == public
               for line in stdout.splitlines() if line and not line.startswith('#'))


def ready_for_keyscan(text):
    return any(line.startswith('sshd: host key 256 ') and line.rstrip('\r').endswith('(ED25519)')
               for line in text.split('\n')[:-1])


def rehearsal_network(guest, gateway, port):
    address = ipaddress.IPv4Interface(guest)
    net = address.network
    host = ipaddress.IPv4Address(gateway)
    invalid = (net.network_address, net.broadcast_address)
    if address.ip in invalid or host in invalid or host not in net or host == address.ip:
        raise ValueError('expected distinct guest and gateway on the same subnet')
    return f'user,id=n0,net={net},host={host},hostfwd=tcp:127.0.0.1:{port}-{address.ip}:22'


def run(media, receipt_path, out, port, cpus, guest, gateway, ram, vcpus):
    receipt = json.loads(receipt_path.read_text())
    out.mkdir(mode=0o700)
    iso_tool.write_private(out / 'PRIVATE-NEVER-PUBLISH', b'Private rehearsal evidence. ISO remains in original custody.\n')
    iso_tool.inspect(media, receipt, out)
    command = ['taskset', '-c', cpus, 'nice', '-n', '10', 'qemu-system-x86_64',
               '-accel', 'kvm', '-cpu', 'max,vendor=GenuineIntel,+rdrand',
               '-rtc', 'base=utc', '-m', str(ram), '-smp', str(vcpus), '-display', 'none',
               '-monitor', 'none', '-no-reboot', '-serial', 'stdio',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
               '-netdev', rehearsal_network(guest, gateway, port),
               '-device', 'e1000,netdev=n0', '-cdrom', str(media.resolve())]
    checkpoint = {'schema': 1, 'iso_sha256': receipt['iso_sha256'],
                  'command': command, 'host': os.uname().nodename,
                  'cwd': str(Path.cwd()), 'mode': 'foreground bounded producer',
                  'supervisor_loss': 'Not durable: interrupted outcome remains indeterminate; reconcile the recorded PID before any successor.',
                  'next': 'observe terminal; never repeat automatically'}
    iso_tool.write_private(out / 'checkpoint.json', (json.dumps(checkpoint, indent=2) + '\n').encode())
    if iso_tool.digest(media) != receipt['iso_sha256']:
        raise ValueError('ISO changed before launch')
    result = dict(schema=1, disposition='FAIL', iso_sha256=receipt['iso_sha256'],
                  kernel_sha256=receipt['kernel_sha256'], host_fingerprint=receipt['host_fingerprint'],
                  difference=receipt['rehearsal_difference'])
    process = None
    try:
        with (out / 'qemu.log').open('xb') as err, (out / 'console.log').open('xb') as log:
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
            iso_tool.write_private(out / 'producer.json', json.dumps({'pid': process.pid, 'command': command}).encode())
            deadline = time.monotonic() + 240
            selected = False
            text = ''
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            try:
                while time.monotonic() < deadline:
                    for key, _ in selector.select(timeout=0.25):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            raise ValueError('serial closed before proof')
                        log.write(chunk)
                        log.flush()
                        text += chunk.decode(errors='replace')
                    if not selected and 'QEMU rehearsal' in text:
                        process.stdin.write(b'r')
                        process.stdin.flush()
                        selected = True
                    if ready_for_keyscan(text):
                        iso_tool.check_boot_log(text, receipt)
                        scan = subprocess.run(['ssh-keyscan', '-T', '5', '-p', str(port), '-t', 'ed25519', '127.0.0.1'],
                                              capture_output=True, text=True, timeout=10)
                        if scan.returncode == 0 and scan_matches(scan.stdout, receipt['host_public_key']):
                            iso_tool.write_private(out / 'host-keyscan.txt', scan.stdout.encode())
                            result['disposition'] = 'PASS'
                            result['claim'] = 'Exact ISO QEMU entry booted; RAM backend, kernel identity, and SSH host public key matched. No physical NIC or hardware acceptance.'
                            break
                    if process.poll() is not None:
                        raise ValueError('QEMU exited before proof')
                else:
                    raise ValueError('rehearsal deadline expired')
            finally:
                selector.close()
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
            process.stdin.close()
            process.stdout.close()
            result['qemu_exit'] = process.returncode
            result['producer_reaped'] = True
        result['time_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        result['iso_unchanged'] = iso_tool.digest(media) == receipt['iso_sha256']
        if not result['iso_unchanged']:
            result['disposition'] = 'FAIL'
        iso_tool.write_private(out / 'terminal.json', (json.dumps(result, indent=2) + '\n').encode())
    if result['disposition'] != 'PASS':
        raise ValueError('rehearsal failed')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--port', type=int, default=22708)
    parser.add_argument('--cpus', required=True)
    parser.add_argument('--guest', required=True, help='address/prefix configured on the image')
    parser.add_argument('--gateway', required=True)
    parser.add_argument('--memory-mib', type=int, required=True)
    parser.add_argument('--vcpus', type=int, required=True)
    args = parser.parse_args()
    result = run(args.iso, args.receipt, args.output_dir, args.port, args.cpus, args.guest, args.gateway, args.memory_mib, args.vcpus)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
