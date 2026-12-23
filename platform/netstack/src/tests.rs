//! Native tests always run. The optional host comparison supplies the
//! independent frame builders and the historical implementation.

mod common;
#[cfg(absd_reference_tests)]
mod contract;
#[cfg(absd_reference_tests)]
mod contract6;
mod dhcp;
#[cfg(absd_reference_tests)]
mod dns;
#[cfg(absd_reference_tests)]
mod engine;
#[cfg(absd_reference_tests)]
mod engine6;
#[cfg(absd_reference_tests)]
mod fuzz;
#[cfg(absd_reference_tests)]
mod fuzz6;
mod lab;
mod link;
#[cfg(absd_reference_tests)]
mod route6_contract;
mod secret;
mod services;
#[cfg(absd_reference_tests)]
mod server6_contract;
#[cfg(absd_reference_tests)]
mod stream6_contract;
#[cfg(absd_reference_tests)]
mod stream_contract;
#[cfg_attr(not(absd_reference_tests), path = "tests/native.rs")]
mod support;
#[cfg(absd_reference_tests)]
mod support6;
#[cfg(absd_reference_tests)]
mod tcp;
#[cfg(absd_reference_tests)]
mod tcp6;
#[cfg(absd_reference_tests)]
mod tcp_diff;
#[cfg(absd_reference_tests)]
mod tcp_loop;
mod tcp_sched;
mod wire;
#[cfg(absd_reference_tests)]
mod wire6;

#[cfg(absd_reference_tests)]
#[path = "../../src/ipv6_echo_guard.rs"]
mod echo_guard;
#[cfg(absd_reference_tests)]
use crate::wire6 as native_wire6;
#[cfg(absd_reference_tests)]
mod echo_guard_tests;
