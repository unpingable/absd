//! One current pipeline construction and its one possible failed published
//! start. This is process-local custody, not a process credit or another
//! endpoint reference. Like the existing next-child contexts it is single-threaded.
use core::cell::Cell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    handle: u64,
    error: i64,
}
#[derive(Clone, Copy)]
struct State {
    active: bool,
    failed: bool,
    pending: Option<Pending>,
    intent: bool,
}
const EMPTY: State = State {
    active: false,
    failed: false,
    pending: None,
    intent: false,
};
struct Global(Cell<State>);
unsafe impl Sync for Global {}
static STATE: Global = Global(Cell::new(EMPTY));

/// Select strict cleanup only from the current kernel-owned association.
/// Closing/stale state refuses; only explicit absence or an older kernel is legacy.
pub fn account_mode() -> Result<bool, i64> {
    match unsafe { crate::syscall3(58, 0, 0, 0) } {
        0 | -38 => Ok(false),
        0x465344410001 => Ok(true),
        error if error < 0 => Err(error),
        _ => Err(-38),
    }
}

/// The kernel's `FSD_ACCOUNT_USAGE_V1` selector of `fsd_account_mode`.
const ACCOUNT_USAGE_V1: u64 = 0x465341550001;

/// This process's own account occupancy (kernel `fsd_account_mode(address,
/// FSD_ACCOUNT_USAGE_V1, 0)`): each pair is `(used, limit)`. Read only to
/// explain a refusal; it reserves nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountUsage {
    pub records: (u64, u64),
    pub leases: (u64, u64),
    pub ordinary_pipes: (u64, u64),
    pub fsd_pipes: (u64, u64),
    pub startup_pipes: (u64, u64),
}

impl AccountUsage {
    pub fn from_words(w: [u64; 10]) -> Self {
        Self { records: (w[0], w[1]), leases: (w[2], w[3]), ordinary_pipes: (w[4], w[5]), fsd_pipes: (w[6], w[7]), startup_pipes: (w[8], w[9]) }
    }
}

/// `Ok(None)` without an association; an older kernel refuses the selector
/// (`-22`), and that error is returned, never a guessed count.
pub fn account_usage() -> Result<Option<AccountUsage>, i64> {
    let mut bytes = [0u8; 80];
    match unsafe { crate::syscall3(58, bytes.as_mut_ptr() as u64, ACCOUNT_USAGE_V1, 0) } {
        0 => Ok(None),
        0x465344410001 => {
            let mut words = [0u64; 10];
            for (index, word) in words.iter_mut().enumerate() {
                *word = u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
            }
            Ok(Some(AccountUsage::from_words(words)))
        }
        error if error < 0 => Err(error),
        _ => Err(-38),
    }
}

#[must_use]
pub struct ConstructionScope {
    open: bool,
}
impl ConstructionScope {
    pub fn begin() -> Result<Self, i64> {
        let mut state = STATE.0.get();
        if state.active || state.pending.is_some() || state.intent {
            return Err(-11);
        }
        state.active = true;
        state.failed = false;
        STATE.0.set(state);
        Ok(Self { open: true })
    }
    /// End publication. An outstanding failed child remains in runtime custody
    /// until its exact successful wait, even if this returned view is dropped.
    pub fn finish(mut self) -> Option<FailedStart> {
        self.open = false;
        let mut state = STATE.0.get();
        state.active = false;
        STATE.0.set(state);
        pending_failed_start()
    }
}
impl Drop for ConstructionScope {
    fn drop(&mut self) {
        if self.open {
            let mut state = STATE.0.get();
            state.active = false;
            STATE.0.set(state);
        }
    }
}
/// Whether a publication scope is open (#234: a resumable start needs one,
/// so a child published and then refused always has a non-blocking owner).
#[allow(dead_code)]
pub(crate) fn scope_active() -> bool {
    STATE.0.get().active
}
pub(crate) fn admit() -> Result<(), i64> {
    let state = STATE.0.get();
    if state.pending.is_some() || state.intent || (state.active && state.failed) {
        Err(-11)
    } else {
        Ok(())
    }
}
pub(crate) fn refused() {
    let mut state = STATE.0.get();
    if state.active {
        state.failed = true;
        STATE.0.set(state);
    }
}
pub(crate) fn retain_failed_start(handle: u64, error: i64) -> bool {
    let mut state = STATE.0.get();
    if !state.active {
        return false;
    }
    // admit() forbids another publication once the first failure is recorded.
    assert!(state.pending.is_none());
    state.failed = true;
    state.pending = Some(Pending { handle, error });
    STATE.0.set(state);
    true
}
#[must_use]
pub struct FailedStart {
    pending: Pending,
}
pub fn pending_failed_start() -> Option<FailedStart> {
    STATE.0.get().pending.map(|pending| FailedStart { pending })
}
impl FailedStart {
    pub fn error(&self) -> i64 {
        self.pending.error
    }
    fn current(&self) -> bool {
        STATE.0.get().pending == Some(self.pending)
    }
    pub fn request_end(&self) -> Result<(), i64> {
        if !self.current() {
            return Err(-116);
        }
        request_end_owned(self.pending.handle)
    }
    pub fn try_reap(&mut self) -> Result<Option<[u64; 4]>, i64> {
        if intent_mode() {
            return Err(-22);
        }
        if !self.current() {
            return Err(-116);
        }
        let mut record = [0; 4];
        let result = crate::process::wait(
            crate::process::IMAGE_CHILD | self.pending.handle,
            true,
            &mut record,
        );
        if result == 0 {
            return Ok(None);
        }
        if result != 1 {
            return Err(if result < 0 { result } else { -5 });
        }
        let mut state = STATE.0.get();
        if state.pending != Some(self.pending) {
            return Err(-116);
        }
        state.pending = None;
        STATE.0.set(state);
        Ok(Some(record))
    }
}
pub(crate) fn request_end_owned(handle: u64) -> Result<(), i64> {
    let result = if intent_mode() {
        kill_owned_image(handle)
    } else {
        with_end_intents(|| kill_owned_image(handle))?
    };
    if result == 0 { Ok(()) } else { Err(result) }
}
pub(crate) fn intent_mode() -> bool {
    STATE.0.get().intent
}
pub(crate) fn kill_owned_image(handle: u64) -> i64 {
    unsafe { crate::syscall3(20, handle, u64::from(intent_mode()), 0) }
}
struct IntentGuard;
impl Drop for IntentGuard {
    fn drop(&mut self) {
        let mut state = STATE.0.get();
        state.intent = false;
        STATE.0.set(state);
    }
}
/// In this pass Child::kill submits only the negotiated owned bound-child
/// intent. Refusal stays visible; no synchronous fallback or wait is allowed.
pub fn with_end_intents<R>(body: impl FnOnce() -> R) -> Result<R, i64> {
    if intent_mode() {
        return Err(-22);
    }
    match unsafe { crate::syscall3(20, 0, 2, 0) } {
        0x4b494c4c0001 => {}
        error if error < 0 => return Err(error),
        _ => return Err(-38),
    }
    let mut state = STATE.0.get();
    state.intent = true;
    STATE.0.set(state);
    let _guard = IntentGuard;
    Ok(body())
}
// C retains the same Rust guard across its begin/finish calls. This optional
// process-local guard creates no process credit, handle or failed-start copy.
struct CScope(core::cell::UnsafeCell<Option<ConstructionScope>>);
unsafe impl Sync for CScope {}
static C_SCOPE: CScope = CScope(core::cell::UnsafeCell::new(None));

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_account_mode() -> i64 {
    match account_mode() { Ok(mode)=>i64::from(mode),Err(error)=>error }
}
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_construction_begin() -> i64 {
    match ConstructionScope::begin() {
        Ok(scope)=>{unsafe{*C_SCOPE.0.get()=Some(scope)};0},Err(error)=>error,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_construction_finish() -> i64 {
    let Some(scope)=(unsafe{&mut *C_SCOPE.0.get()}).take() else{return -22;};
    // Dropping this view does not release the actual pending obligation.
    let _=scope.finish();0
}
/// # Safety
/// A nonnull output must be writable for two u64 words.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_process_failed_start(out:*mut [u64;2]) -> i64 {
    if out.is_null(){return -22;}
    let Some(failed)=pending_failed_start() else{unsafe{*out=[0;2]};return 0;};
    unsafe{*out=[crate::process::IMAGE_CHILD|failed.pending.handle,failed.pending.error as u64]};1
}
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_failed_start_end(token:u64) -> i64 {
    let Some(failed)=pending_failed_start() else{return -116;};
    if token!=(crate::process::IMAGE_CHILD|failed.pending.handle){return -116;}
    match failed.request_end(){Ok(())=>0,Err(error)=>error}
}
/// # Safety
/// A nonnull output must be writable for four u64 words. This is exit-only,
/// nonblocking observation, and only successful reap clears runtime custody.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_process_failed_start_reap(token:u64,out:*mut [u64;4]) -> i64 {
    if out.is_null(){return -22;}
    let Some(mut failed)=pending_failed_start() else{return -116;};
    if token!=(crate::process::IMAGE_CHILD|failed.pending.handle){return -116;}
    match failed.try_reap(){
        Ok(Some(record))=>{unsafe{*out=record};1},Ok(None)=>0,Err(error)=>error,
    }
}

#[cfg(test)]
// Standalone consumers include this module; the library test target does not.
#[allow(dead_code)]
pub(crate) fn reset_for_test() {
    let _=(unsafe{&mut *C_SCOPE.0.get()}).take();
    STATE.0.set(EMPTY);
}
