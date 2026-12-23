// Keep private MWM selection out of stock init and the shared user library:
// even inactive additions there change embedded ELF identities.
#[cfg(not(feature = "mwm-successor"))]
#[path = "mwm_coordinator_g1.rs"]
mod selected;
#[cfg(all(feature = "mwm-successor", not(feature = "mwm-session")))]
#[path = "mwm_successor_guest.rs"]
mod selected;
#[cfg(feature = "mwm-session")]
#[path = "mwm_session_guest.rs"]
mod selected;

#[cfg(not(test))]
pub(crate) use selected::UNREAPED;
pub use selected::run;
