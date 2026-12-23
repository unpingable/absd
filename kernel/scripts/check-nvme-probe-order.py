#!/usr/bin/env python3
"""Guard actual probe source ordering; no register/device behavior is modeled.

The guard ties the early PCI calls to the propagated disable handshake,
queue initialization and final enable. Independent source substitutions must
be refused. Guest NVMe gates and physical qualification remain separate.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")


def _require(condition, message):
    """Keep verdict predicates active and preserve negative-control exceptions."""
    if not condition:
        raise AssertionError(message)

from pathlib import Path
import argparse
import re


def block(source, marker):
    if source.count(marker) != 1:
        raise ValueError(f'expected one block: {marker}')
    start = source.index(marker) + len(marker)
    depth = 1
    for end in range(start, len(source)):
        depth += (source[end] == '{') - (source[end] == '}')
        if depth == 0:
            return source[start:end], start, end
    raise ValueError(f'unclosed block: {marker}')


def check(source, block_source):
    source = re.sub(r'/\*.*?\*/|//[^\n]*', '', source, flags=re.S)
    header = re.search(r'fn probe_controller\([^)]*\) -> Result<Identity, NvmeError> \{', source)
    if not header:
        raise ValueError('missing controller probe')
    probe, _, _ = block(source, header.group())
    patterns = [
        ('interrupt admission', r'let interrupt_mask = polled_interrupts\(function\)\?;'),
        ('memory decode', r'pci::enable_memory\(function\);'),
        ('capability read', r'found\.read64\(REG_CAP\)'),
        ('ready timeout rules', r'nvme_ready::Timeouts::from_registers\(found\.identity\.version, capabilities, crto\)'),
        ('new enable timeout binding', r'let ready_limit = limits\.with_media;'),
        ('withdrawal timeout binding', r'found\.ready_limit = ready_limit;'),
        # bind-migrate r6 (56ae9ec7): Bus Master Enable is cleared inside
        # the handoff, after the inherited controller's shutdown.
        ('propagate settled disable failure', r'found\.disable_before_probe\(limits, function\)\?;'),
        # Lane nvme-contain-20261203: the operator takes a contained function
        # only once the controller is disabled.
        ('contained take after the disable', r'crate::contain::take_result\(Driver::Nvme, function\)'),
        ('clear owned queues and bounce in shared preparation',
         r'let prepare = \|found: &Controller\| \{\s*'
         r'for index in \[ADMIN_SQ, ADMIN_CQ, IO_SQ, IO_CQ, BOUNCE\] \{\s*'
         r'zero\(page\(set, index\)\);\s*\}'),
        ('admin queue size', r'found\.write32\(REG_AQA, \(size << 16\) \| size\);'),
        ('admin submission address', r'found\.write64\(REG_ASQ, found\.admin\.submission\);'),
        ('admin completion address', r'found\.write64\(REG_ACQ, found\.admin\.completion\);'),
        ('prepare before DMA', r'prepare\(&found\);'),
        ('contained grant exposed', r'crate::contain::expose_result\(Driver::Nvme, function, grant\.pages\(\)\)'),
        ('contained admission', r'crate::contain::admit_result\(Driver::Nvme, function\)'),
        ('no arm without the sequence', r'if !sequence\.advance\(Step::Armed\) \{'),
        ('bus-master on', r'crate::dma::arm\(function, &dma_policy::NVME\)\.map_err\(dma_refused\)\?;'),
        ('enable controller', r'found\.write32\(REG_CC, CC_QUEUE_ENTRY_SIZES \| CC_ENABLE\);'),
        ('propagate enable failure', r'found\.wait_ready\(true, ready_limit\)\?;'),
        ('initial Identify', r'let first = found\.identify_media\(\)\?;'),
        ('credit only from reset', r'found\.identity\.reset_checked =\s*found\.confirm_local\(limits, recovery_clock\.unwrap_or\(0\), prepare, first\)\?;'),
        ('create I/O queues last', r'create\[0\] = u32::from\(ADMIN_CREATE_CQ\);'),
    ]
    last = -1
    for name, pattern in patterns:
        found = list(re.finditer(pattern, probe))
        if len(found) != 1:
            raise ValueError(f'{name}: expected exactly one source site, got {len(found)}')
        position = found[0].start()
        if position <= last:
            raise ValueError(f'{name}: violates required probe ordering')
        last = position
    if len(re.findall(r'found\.identity\.reset_checked\s*=', probe)) != 1:
        raise ValueError('unexpected reset credit assignment')
    identify, _, _ = block(source, 'fn identify_media(&mut self) -> Result<nvme_ready::Media, NvmeError> {')
    if not re.search(r'let cmic = controller_data\[76\];.*?self\.identify\(IDENTIFY_ACTIVE_NAMESPACES, 0\).*?'
                     r'let data = self\.identify\(IDENTIFY_NAMESPACE, namespace\)\?;.*?'
                     r'sharing: nvme_ready::sharing\(cmic, data\[30\]\)', identify, re.S):
        raise ValueError('capture CMIC before Identify page reuse and NMIC from namespace')
    if 'if !self.local || self.identity.version < 0x0001_0100 =>' not in identify:
        raise ValueError('no modern local NSID fallback')
    command, _, _ = block(source, "    ) -> Result<&'static [u8; PAGE], NvmeError> {")
    if not re.search(r'zero\(page\(self.set, IDENTIFY\)\);.*?self\.execute\(false, command\)\?;', command, re.S):
        raise ValueError('clear the Identify page before submission')
    if not re.search(r'\|action\| \{\s*if \(stalled && action\.is_none\(\)\) \|\| !self\.path_live\(\) \{\s*return None;', source):
        raise ValueError('require a live path before each reset action')
    adapter, adapter_start, adapter_end = block(source, 'impl ConfigSpaceWrite for Config {')
    if not re.fullmatch(r'\s*fn write32\(&mut self, offset: u8, value: u32\) {\s*pci::write32\(self\.0, offset, value\);\s*}\s*', adapter):
        raise ValueError('interrupt config adapter must only forward the selected function write')
    outside_adapter = source[:adapter_start] + source[adapter_end:]
    if source.count('dma::arm(') != 1 or any(
        token in outside_adapter for token in ('COMMAND_BUS_MASTER', 'pci::write32')
    ):
        raise ValueError('unreviewed bus-master token outside the one enable site')
    if source.count('write32(REG_CC, 0)') != 1:
        raise ValueError('CC clear must occur only in the cleanup block (the inherited disable is device_stop::nvme)')
    mask, _, _ = block(probe, 'if interrupt_mask == NvmePolledMask::Intms {')
    if not re.fullmatch(r'\s*found\.write32\(REG_INTMS, u32::MAX\);\s*', mask) or source.count('write32(REG_INTMS,') != 1:
        raise ValueError('INTMS must only be written outside MSI-X mode')
    admission, _, _ = block(source, 'fn polled_interrupts(function: pci::Function) -> Result<NvmePolledMask, NvmeError> {')
    for required in ('pci_interrupt::discover(&mut Config(function))',
                     '.map_err(Refusal::InterruptCapabilities)',
                     'caps.prepare_nvme_polled(&mut Config(function))',
                     'NvmePolledError::Discovery(error) => Refusal::InterruptCapabilities(error)',
                     'NvmePolledError::Mode(reason) => Refusal::InterruptMode(reason)',
                     'decision.map_err(NvmeError::Refused)'):
        if admission.count(required) != 1:
            raise ValueError(f'interrupt admission must propagate discovery and policy: {required}')
    crto, _, _ = block(probe, 'let crto = if nvme_ready::uses_crto(found.identity.version, capabilities) {')
    if not re.fullmatch(r'\s*Some\(found\.read32\(REG_CRTO\)\)\s*', crto) or source.count('read32(REG_CRTO)') != 1:
        raise ValueError('CRTO read must be gated by supported version and ready mode')
    reset, _, _ = block(source, 'fn disable_before_probe(\n        &self,\n        limits: nvme_ready::Timeouts,\n        function: pci::Function,\n    ) -> Result<(), NvmeError> {')
    # bind-migrate r5/r6 (4863e044, 56ae9ec7): device_stop::nvme_handoff
    # shuts an inherited enable down (RDY wait, CC.SHN, SHST, EN clear),
    # refuses a fatal status, and only then clears Bus Master Enable; its
    # failure is propagated, never swallowed; then the disable is awaited.
    if not re.fullmatch(
        # Lane generic-contain-consolidate-20261204: the BME clear is the
        # takeover's, through its permission, never a bare disable_dma.
        r'(?:\s*//[^\n]*)*'
        r'\s*let takeover = crate::contain::takeover\(\s*authority::TakeoverPath::NvmeHandoff,\s*function,'
        r'\s*Some\(absd_kernel::dma_contain::Name::Nvme\),(?:\s*//[^\n]*)*\s*true,\s*\)'
        r'\s*\.ok_or\(NvmeError::Refused\(Refusal::NotContained\)\)\?;'
        r'\s*absd_kernel::device_stop::nvme_handoff\(&mut StopRegs\(self\), \|\| \{'
        r'\s*if let Some\(quiet\) = takeover\.quiet\(true\) \{'
        r'\s*pci::clear_bus_master\(function, quiet\);\s*\}\s*\}\)'
        r'\s*\.map_err\(\|failure\| match failure {'
        r'\s*absd_kernel::device_stop::Failure::FirmwareOwned\(why\)'
        r'\s*\| absd_kernel::device_stop::Failure::Unconfirmed\(why\) => NvmeError::Timeout\(why\),'
        r'\s*}\)\?;'
        r'\s*self\.wait_ready\(false, limits\.with_media\)\s*', reset
    ):
        raise ValueError('the inherited controller must reach device_stop::nvme_handoff, BME cleared inside it, failure propagated, then the disable awaited')
    initialized, start, end = block(probe, 'let initialized = (|| -> Result<(), NvmeError> {')
    if 'crate::dma::arm(function, &dma_policy::NVME).map_err(dma_refused)?;' not in initialized:
        raise ValueError('DMA enable must be inside captured initialization')
    suffix = probe[end + 1:]
    error, error_start, error_end = block(suffix, 'if let Err(error) = initialized {')
    if not re.fullmatch(r'\s*found\.abandon\(Path::NvmeAbandon, ready_limit\);\s*return Err\(error\);\s*', error):
        raise ValueError('every captured refusal must clean up and preserve the original error')
    outside_error = suffix[:error_start - len('if let Err(error) = initialized {')] + suffix[error_end + 1:]
    if '?' in outside_error or 'return' in outside_error:
        raise ValueError('post-enable error bypasses captured cleanup')
    if any(token in outside_error for token in ('unwrap', 'expect', 'panic!', 'let _ =')) or re.search(r'\bfound\s*\.\s*\w+\s*\(', outside_error):
        raise ValueError('unreviewed post-closure panic or command bypasses cleanup')
    if any(re.search(r'CONTROLLER[^;]*=\s*Some\s*\(\s*found\b', part) for part in (probe[:start], initialized, suffix[:error_end + 1])):
        raise ValueError('controller published before initialization error handling completes')
    # Lane generic-contain-consolidate-20261204: every end asks the one stop
    # authority, and R4 (the bounded disable, then BME through the token)
    # runs only inside its `run`, bound to the physical set being stopped.
    cleanup, _, _ = block(source, 'fn abandon(&self, path: Path, ready_limit: u64) -> bool {')
    if not re.fullmatch(r'\s*self\.stop_with\(crate::contain::stop\(path, self\.identity\.pci\), ready_limit\)\s*', cleanup):
        raise ValueError('cleanup must ask the stop authority')
    stopping, _, _ = block(source, '    ) -> bool {\n        let pci = self.identity.pci;')
    run, _, _ = block(stopping, 'Ok(token) => crate::contain::run(token.for_set(self.set_id()), pci, || {')
    if not re.fullmatch(r'\s*status = self\.read32\(REG_CSTS\);\s*status & CSTS_READY != 0 && {\s*self\.write32\(REG_CC, 0\);\s*self\.wait_ready\(false, ready_limit\)\.is_ok\(\)\s*}\s*', run):
        raise ValueError('ready controller must get a bounded stop before DMA disable')
    if 'pci::disable_dma(' in stopping or 'clear_bus_master' in stopping:
        raise ValueError('BME is cleared only by the token in contain::run')
    if '?' in stopping or 'return' in stopping:
        raise ValueError('cleanup can return before the stop authority decides')
    withdrawn, _, _ = block(source, 'pub fn withdraw_failed_probe() {')
    if withdrawn.count('CONTROLLER)).take()') != 1 or withdrawn.count('found.abandon(Path::NvmeAbandon, found.ready_limit);') != 1:
        raise ValueError('published controller must be taken once and contained once')
    if withdrawn.index('CONTROLLER)).take()') > withdrawn.index('found.abandon(Path::NvmeAbandon, found.ready_limit);'):
        raise ValueError('controller withdrawal must precede containment')
    if '?' in withdrawn or 'return' in withdrawn or withdrawn.count('addr_of_mut!(CONTROLLER)') != 1:
        raise ValueError('withdrawal must not bypass containment or republish')
    taken, taken_start, taken_end = block(withdrawn, 'if let Some(found) = previous {')
    if not re.fullmatch(r'\s*crate::kernel_lock::assert_bsp_device_access\(\);\s*let previous = unsafe { \(\*core::ptr::addr_of_mut!\(CONTROLLER\)\)\.take\(\) };\s*', withdrawn[:taken_start - len('if let Some(found) = previous {')]):
        raise ValueError('withdrawal must directly take the published controller')
    if not re.fullmatch(r'\s*found\.abandon\(Path::NvmeAbandon, found\.ready_limit\);\s*crate::serial::write\("NVME CONTROLLER WITHDRAWN reason=first-read\\n"\);\s*', taken) or withdrawn[taken_end + 1:].strip():
        raise ValueError('taken controller must be contained without a conditional bypass')
    block_source = re.sub(r'/\*.*?\*/|//[^\n]*', '', block_source, flags=re.S)
    block_probe, _, _ = block(block_source, 'pub fn probe(\n    nvme_write: Option<&[u8]>,\n    ahci: AhciOptions,\n    virtio: VirtioOptions,\n    declaration: Declaration,\n    partition: Option<&[u8]>,\n    module: Option<ram_block::Module>,\n    probe: &mut Probe,\n) -> Result<u64, BlockError> {')
    if not re.search(
        r'let installed = partition\.is_some_and\(\|id\| id != gpt::Guid::ZERO\)\s*'
        r'&& declaration == Declaration::None\s*&& nvme_write\.is_some\(\);\s*'
        r'let selection = nvme::Selection \{\s*write_serial: nvme_write,\s*'
        r'recovery_clock: installed\.then_some\(cycles_per_ms\.unwrap_or\(0\)\),\s*\};\s*'
        r'match nvme::probe\(selection, refusals\) \{', block_probe
    ) or block_probe.count('let installed =') != 1:
        raise ValueError('exclude fence declarations before granting an installed NVMe probe')
    if not re.search(r'fence: if installed && identity\.writable && identity\.reset_checked \{\s*Fence::LocalNvme\s*\}', block_probe):
        raise ValueError('local NVMe publication requires the installed selection and checked reset')
    read, _, _ = block(block_probe, 'match nvme::read_sector(0, &mut sector) {')
    failed_read, _, _ = block(read, 'Err(error) => {')
    if block_probe.count('nvme::withdraw_failed_probe();') != 1 or failed_read.count('return') != 1:
        raise ValueError('first-read failure must contain its published controller exactly once')
    if not re.search(r'nvme::withdraw_failed_probe\(\);\s*return Err\(nvme_error\(error\)\);\s*$', failed_read):
        raise ValueError('first-read failure must clean up before preserving the read error')
    if 'DEVICE' in failed_read or 'pci::disable_dma' in failed_read:
        raise ValueError('first-read failure must not publish or bypass ordered containment')
    if not re.search(r'let found = match gpt::locate\(.*?let writable = publication == Publication::Ram && whole\.writable;'
                     r'.*?let selected = Device \{[^}]*fence: if writable \{\s*whole\.fence\s*\} else \{\s*'
                     r'Fence::NotEstablished\(storage_fence::Reason::ReadOnly\)\s*\}.*?registry\.publish_ram\(selected\)',
                     block_source, re.S):
        raise ValueError('publish fence only on a writable selected GPT partition')
    return len(patterns) + 20


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    source = (Path(__file__).resolve().parents[1]/'src/nvme.rs').read_text()
    block_source = (Path(__file__).resolve().parents[1]/'src/block.rs').read_text()
    sites = check(source, block_source)
    if args.self_test:
        enable = 'crate::dma::arm(function, &dma_policy::NVME).map_err(dma_refused)?;'
        disable = 'pci::clear_bus_master(function, quiet)'
        wait = 'found.disable_before_probe(limits, function)?;'
        _require((source.count(enable) == source.count(disable) == source.count(wait) == 1), ('scripts/check-nvme-probe-order.py: source.count(enable) == source.count(disable) == source.count(wait) == 1'))
        mutants = {
            'sample without path': source.replace(' || !self.path_live()', ''),
            'Identify buffer reused': source.replace('zero(page(self.set, IDENTIFY));', ''),
            'modern namespace fallback': source.replace('if !self.local || self.identity.version', 'if true || self.identity.version'),
            'wrong CMIC byte': source.replace('controller_data[76]', 'controller_data[75]'),
            'wrong NMIC byte': source.replace('sharing(cmic, data[30])', 'sharing(cmic, data[31])'),
            'queue preparation skipped': source.replace('prepare(&found);', ''),
            'bounce reused at preparation': source.replace(
                '[ADMIN_SQ, ADMIN_CQ, IO_SQ, IO_CQ, BOUNCE]',
                '[ADMIN_SQ, ADMIN_CQ, IO_SQ, IO_CQ]',
            ),
            'reset result ignored': source.replace('found.confirm_local(limits, recovery_clock.unwrap_or(0), prepare, first)?;', 'let _ = found.confirm_local(limits, recovery_clock.unwrap_or(0), prepare, first);'),
            'credit before reset': source.replace('let first = found.identify_media()?;', 'found.identity.reset_checked = true; let first = found.identify_media()?;'),
            'interrupt admission omitted': source.replace('let interrupt_mask = polled_interrupts(function)?;', 'let interrupt_mask = NvmePolledMask::Intms;'),
            'interrupt admission after memory decode': source.replace('let interrupt_mask = polled_interrupts(function)?;', '').replace('pci::enable_memory(function);', 'pci::enable_memory(function);\nlet interrupt_mask = polled_interrupts(function)?;'),
            'INTMS in MSI-X mode': source.replace('if interrupt_mask == NvmePolledMask::Intms {', 'if true {'),
            'masking policy bypassed': source.replace('caps.prepare_nvme_polled(&mut Config(function))', 'Ok(NvmePolledMask::Intms)'),
            'mask adapter write omitted': source.replace('pci::write32(self.0, offset, value);', ''),
            'mask adapter changes command register': source.replace('pci::write32(self.0, offset, value);', 'pci::write32(self.0, 4, value);'),
            'capability discovery bypassed': source.replace('pci_interrupt::discover(&mut Config(function))', 'Ok(pci_interrupt::Capabilities::default())'),
            'original early DMA': source.replace(enable, '').replace(disable, enable+'\n'+disable),
            'omitted bus-master off': source.replace(disable, ''),
            'omitted disable wait': source.replace(wait, ''),
            'contained take before the disable': source.replace('crate::contain::take_result(Driver::Nvme, function)', 'Ok(())').replace(wait, 'let _ = crate::contain::take_result(Driver::Nvme, function);\n'+wait),
            'contained grant after bus mastering': source.replace('if let Err(reason) = crate::contain::expose_result(Driver::Nvme, function, grant.pages()) {', 'if false {').replace(enable, enable+'\nlet _ = crate::contain::expose_result(Driver::Nvme, function, grant.pages());'),
            'arm without the sequence': source.replace('if !sequence.advance(Step::Armed) {', 'if false {'),
            'swallowed disable refusal': source.replace(wait, 'let _ = found.disable_before_probe(limits);'),
            'DMA before queues configured': source.replace(enable, '').replace('found.write32(REG_AQA,', enable+'\nfound.write32(REG_AQA,'),
            'uncaptured post-enable refusal': source.replace('if let Err(error) = initialized {', 'return Err(NvmeError::Fatal);\nif let Err(error) = initialized {'),
            'cleanup omitted': source.replace('found.abandon(Path::NvmeAbandon, ready_limit);', ''),
            'cleanup token bypassed': source.replace('Ok(token) => crate::contain::run(token.for_set(self.set_id()), pci, || {', 'Ok(token) => crate::contain::run_unchecked(token.for_set(self.set_id()), pci, || {'),
            'cleanup set binding omitted': source.replace('token.for_set(self.set_id())', 'token'),
            'cleanup bound to another set': source.replace('token.for_set(self.set_id())', 'token.for_set(set_id(0))'),
            'cleanup wait omitted': source.replace('self.wait_ready(false, ready_limit).is_ok()', 'true'),
            'cleanup original error lost': source.replace('return Err(error);', 'return Err(NvmeError::Fatal);'),
            'publication before error handling': source.replace('if let Err(error) = initialized {', 'unsafe { *core::ptr::addr_of_mut!(CONTROLLER) = Some(found); }\nif let Err(error) = initialized {'),
            'cleanup DMA off before reset': source.replace('fn abandon(&self, path: Path, ready_limit: u64) -> bool {', 'fn abandon(&self, path: Path, ready_limit: u64) -> bool {\npci::disable_dma(self.identity.pci);'),
            'uncaptured unwrap': source.replace('if let Err(error) = initialized {', 'initialized.unwrap();\nif let Err(error) = initialized {'),
            'uncaptured swallowed command': source.replace('if let Err(error) = initialized {', 'let _ = found.identify(IDENTIFY_CONTROLLER, 0);\nif let Err(error) = initialized {'),
            'publication through clone': source.replace(enable, 'unsafe { *core::ptr::addr_of_mut!(CONTROLLER) = Some(found.clone()); }\n'+enable),
            'alternate DMA call': source.replace(disable, 'crate::dma::arm(function, &dma_policy::NVME);\n'+disable),
            'raw PCI command write': source.replace(disable, 'pci::write32(function, 4, 4);\n'+disable),
            'raw BME bit': source.replace(disable, 'let _ = COMMAND_BUS_MASTER;\n'+disable),
            'unconditional inherited CC clear': source.replace(wait, 'found.write32(REG_CC, 0);\nfound.wait_ready(false, ready_limit)?;'),
            'swallowed inherited stop failure': source.replace('=> NvmeError::Timeout(why),', '=> return Ok(()),'),
            'inherited stop bypassed': source.replace('absd_kernel::device_stop::nvme_handoff(&mut StopRegs(self), || {', 'absd_kernel::device_stop::nvme_skipped(&mut StopRegs(self), || {'),
            'takeover permission bypassed': source.replace('if let Some(quiet) = takeover.quiet(true) {', 'if let Some(quiet) = Some(()) {'),
            'ungated CRTO read': source.replace('if nvme_ready::uses_crto(found.identity.version, capabilities)', 'if true'),
            'legacy-only timeout': source.replace('nvme_ready::Timeouts::from_registers(found.identity.version, capabilities, crto)', 'legacy_limits'),
            'fixed new enable timeout': source.replace('let ready_limit = limits.with_media;', 'let ready_limit = 500;'),
            'fixed withdrawal timeout': source.replace('found.ready_limit = ready_limit;', 'found.ready_limit = 500;'),
            'withdrawal omitted': source.replace('let previous = unsafe { (*core::ptr::addr_of_mut!(CONTROLLER)).take() };', 'let previous = None;'),
            'published controller not contained': source.replace('found.abandon(Path::NvmeAbandon, found.ready_limit);', ''),
        }
        for name, mutant in mutants.items():
            if mutant == source:
                raise RuntimeError(f'negative not applied: {name}')
            try:
                check(mutant, block_source)
            except ValueError as error:
                print(f'negative refused: {name}: {error}')
            else:
                raise RuntimeError(f'negative survived: {name}')
        block_mutants = {
            'credit on read-only partition': block_source.replace('fence: if writable {', 'fence: if true {'),
            'installed declaration ignored': block_source.replace('&& declaration == Declaration::None', '', 1),
            'installed selection ignored': block_source.replace('fence: if installed && identity.writable', 'fence: if identity.writable'),
            'first-read cleanup omitted': block_source.replace('nvme::withdraw_failed_probe();', ''),
            'first-read cleanup after return': block_source.replace('nvme::withdraw_failed_probe();\n                    return Err(nvme_error(error));', 'return Err(nvme_error(error));\n                    nvme::withdraw_failed_probe();'),
            'first-read error swallowed': block_source.replace('return Err(nvme_error(error));', 'return Err(BlockError::Absent);'),
        }
        for name, mutant in block_mutants.items():
            if mutant == block_source:
                raise RuntimeError(f'negative not applied: {name}')
            try:
                check(source, mutant)
            except ValueError as error:
                print(f'negative refused: {name}: {error}')
            else:
                raise RuntimeError(f'negative survived: {name}')
        print(f'NVME PROBE ORDER CONTROLS OK cases={len(mutants) + len(block_mutants)}')
    print(f'NVME PROBE ORDER OK sites={sites}')


if __name__ == '__main__':
    main()
