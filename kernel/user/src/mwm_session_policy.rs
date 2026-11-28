use crate::mwm_successor::End;
use absd_abi::syscall::SPAWN_NO_SPAWN;

pub fn should_reap_orderly(end: Option<End>, queued: usize, retired: bool) -> bool {
    !retired && end == Some(End::Orderly) && queued == 0
}

pub fn should_decorate(retired: bool) -> bool {
    !retired
}

pub fn operator_frame_wait_ticks(next_frame: u64, now: u64) -> u64 {
    next_frame.saturating_sub(now).max(1)
}

pub fn client_spawn_flags(role: u64) -> u64 {
    if role == 1 { 0 } else { SPAWN_NO_SPAWN }
}

pub fn pending_console_read(
    mut wait_ready: impl FnMut() -> Option<u64>,
    mut read: impl FnMut(&mut [u8]) -> Option<usize>,
) -> Option<usize> {
    if wait_ready()? == 0 {
        return None;
    }
    let mut bytes = [0; 256];
    read(&mut bytes)
}

pub fn drain_pending_console(mut read: impl FnMut(&mut [u8]) -> Option<usize>) -> usize {
    let mut drained = 0;
    let mut bytes = [0; 256];
    while drained < bytes.len() {
        let Some(count) = read(&mut bytes) else {
            break;
        };
        if count == 0 {
            break;
        }
        drained += count.min(bytes.len());
    }
    drained
}
