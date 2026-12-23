//! The installer-facing diagnosis from the boot block probe.

use crate::bind_admit::{self, Bdf, Why};
use crate::dma_policy;
use crate::pci_selection::Function;
use core::fmt::{self, Write};

pub struct Refusal<R> {
    pub driver: &'static str,
    pub at: Option<Function>,
    pub cause: Cause<R>,
}

pub enum Cause<R> {
    Binding { why: Why, experimental: bool },
    Containment(&'static str),
    Dma(dma_policy::Refusal),
    Controller(R),
    OutsideVm,
}

impl<R: fmt::Display> Refusal<R> {
    pub fn write_terminal(&self, out: &mut impl Write) -> fmt::Result {
        write!(out, "INSTALL REFUSED storage driver={}", self.driver)?;
        if let Some(at) = self.at {
            write!(out, " pci={}", Bdf(at))?;
        }
        out.write_str(" reason=")?;
        match &self.cause {
            Cause::Binding { why, experimental } => {
                out.write_str(why.name())?;
                if let Some(at) = self.at
                    && let Some(grant) = bind_admit::grant(self.driver, at, *why, *experimental)
                {
                    write!(out, " grant=\"{grant}\"")?;
                    if matches!(grant, bind_admit::Grant::Vm) {
                        out.write_str(" requires=vm")?;
                    }
                }
            }
            Cause::Containment(why) => out.write_str(why)?,
            Cause::Dma(why) => out.write_str(why.word())?,
            Cause::Controller(why) => write!(out, "{why}")?,
            Cause::OutsideVm => out.write_str("OutsideVm")?,
        }
        out.write_char('\n')
    }
}

/// The first cause recorded by a single probe.
pub struct Refusals<R>(Option<Refusal<R>>);

impl<R> Default for Refusals<R> {
    fn default() -> Self {
        Self(None)
    }
}

impl<R> Refusals<R> {
    pub fn into_refusal(self) -> Option<Refusal<R>> {
        self.0
    }

    pub fn retain_first(&mut self, other: Self) {
        self.0 = self.0.take().or(other.0);
    }

    pub fn record(&mut self, driver: &'static str, at: Function, cause: Cause<R>) {
        self.0.get_or_insert(Refusal {
            driver,
            at: Some(at),
            cause,
        });
    }
}

/// Record the AHCI admission gate before any controller can be probed. The
/// multi-controller path has no function to name at this gate.
pub fn ahci_probe_admitted<R>(
    admitted: bool,
    at: Option<Function>,
    refusals: &mut Refusals<R>,
) -> bool {
    if !admitted {
        refusals.0.get_or_insert(Refusal {
            driver: "ahci",
            at,
            cause: Cause::OutsideVm,
        });
    }
    admitted
}

/// Select the causal refusal from an ordered AHCI search. Each probe
/// reports its result, whether it reached disk search, and its own causes.
/// A clean disk search makes other controllers' refusals incidental.
pub fn search_ahci_controllers<T, E, R>(
    functions: impl IntoIterator<Item = Function>,
    preferred: Option<Function>,
    refusals: &mut Refusals<R>,
    mut probe: impl FnMut(Function) -> (Result<Option<T>, E>, bool, Refusals<R>),
) -> Result<Option<T>, E> {
    let mut tried_disk = false;
    let mut rejected = Refusals::default();
    let mut preferred_refusal = Refusals::default();
    for function in functions {
        let (result, reached_disk_search, candidate) = probe(function);
        match result {
            Ok(Some(identity)) => return Ok(Some(identity)),
            Ok(None) => {
                tried_disk |= reached_disk_search && candidate.0.is_none();
                if preferred == Some(function) {
                    preferred_refusal = candidate;
                } else {
                    rejected.retain_first(candidate);
                }
            }
            Err(error) => {
                refusals.retain_first(candidate);
                return Err(error);
            }
        }
    }
    if !tried_disk {
        preferred_refusal.retain_first(rejected);
        refusals.retain_first(preferred_refusal);
    }
    Ok(None)
}

/// Use the controller refusal before entering the installer planner. A live
/// block backend, including a fallback, leaves the regular installer checks
/// to decide the outcome.
pub fn terminal_refusal<R>(has_block: bool, refusal: Option<Refusal<R>>) -> Option<Refusal<R>> {
    if has_block { None } else { refusal }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_plan::Reason;
    use std::string::String;

    const AHCI: Function = Function {
        bus: 5,
        device: 0,
        function: 1,
    };
    const SECOND_AHCI: Function = Function {
        bus: 5,
        device: 0,
        function: 2,
    };

    struct Probe {
        disk: Result<Option<Function>, &'static str>,
        reached_disk_search: bool,
        refusal: Option<&'static str>,
    }

    fn search(
        preferred: Option<Function>,
        probes: [Probe; 2],
    ) -> (Result<Option<Function>, &'static str>, String) {
        let mut probes = probes.into_iter();
        let mut refusals = Refusals::default();
        let disk = search_ahci_controllers([AHCI, SECOND_AHCI], preferred, &mut refusals, |at| {
            let probe = probes.next().unwrap();
            let mut candidate = Refusals::default();
            if let Some(reason) = probe.refusal {
                candidate.record("ahci", at, Cause::Controller(reason));
            }
            (probe.disk, probe.reached_disk_search, candidate)
        });
        (disk, refusal_line(refusals))
    }

    fn refusal_line(refusals: Refusals<&str>) -> String {
        let mut line = String::new();
        if let Some(refusal) = terminal_refusal(false, refusals.into_refusal()) {
            refusal.write_terminal(&mut line).unwrap();
        }
        line
    }

    const REFUSED: Probe = Probe {
        disk: Ok(None),
        reached_disk_search: false,
        refusal: Some("controller refused"),
    };

    #[test]
    fn healthy_controller_without_disk_suppresses_preferred_refusal() {
        let (disk, line) = search(
            Some(AHCI),
            [
                REFUSED,
                Probe {
                    disk: Ok(None),
                    reached_disk_search: true,
                    refusal: None,
                },
            ],
        );
        assert_eq!(disk, Ok(None));
        assert!(line.is_empty(), "{line}");
    }

    #[test]
    fn healthy_controller_with_disk_discards_other_refusal() {
        let (disk, line) = search(
            Some(AHCI),
            [
                REFUSED,
                Probe {
                    disk: Ok(Some(SECOND_AHCI)),
                    reached_disk_search: true,
                    refusal: None,
                },
            ],
        );
        assert_eq!(disk, Ok(Some(SECOND_AHCI)));
        // The search report stays clear even if disk publication fails later.
        assert!(line.is_empty(), "{line}");
    }

    #[test]
    fn two_refusals_keep_first_unless_the_planner_prefers_the_second() {
        let probes = || {
            [
                REFUSED,
                Probe {
                    refusal: Some("second refused"),
                    ..REFUSED
                },
            ]
        };
        let (disk, line) = search(None, probes());
        assert_eq!(disk, Ok(None));
        assert_eq!(
            line,
            "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=controller refused\n"
        );
        let (disk, line) = search(Some(SECOND_AHCI), probes());
        assert_eq!(disk, Ok(None));
        assert_eq!(
            line,
            "INSTALL REFUSED storage driver=ahci pci=05:00.2 reason=second refused\n"
        );
    }

    #[test]
    fn partially_searched_controller_preserves_its_refusal() {
        let (disk, line) = search(
            None,
            [
                Probe {
                    disk: Ok(None),
                    reached_disk_search: false,
                    refusal: None,
                },
                Probe {
                    disk: Ok(None),
                    reached_disk_search: true,
                    refusal: Some("no-set-left"),
                },
            ],
        );
        assert_eq!(disk, Ok(None));
        assert_eq!(
            line,
            "INSTALL REFUSED storage driver=ahci pci=05:00.2 reason=no-set-left\n"
        );
    }

    #[test]
    fn fatal_probe_contributes_its_own_cause() {
        let (disk, line) = search(
            Some(AHCI),
            [
                REFUSED,
                Probe {
                    disk: Err("probe stopped"),
                    reached_disk_search: true,
                    refusal: Some("selected disk refused"),
                },
            ],
        );
        assert_eq!(disk, Err("probe stopped"));
        assert_eq!(
            line,
            "INSTALL REFUSED storage driver=ahci pci=05:00.2 reason=selected disk refused\n"
        );
    }

    #[test]
    fn outside_vm_gate_records_only_an_already_known_function() {
        for (at, address) in [(None, ""), (Some(AHCI), " pci=05:00.1")] {
            let mut refusals = Refusals::default();
            assert!(!ahci_probe_admitted(false, at, &mut refusals));
            assert_eq!(
                refusal_line(refusals),
                std::format!("INSTALL REFUSED storage driver=ahci{address} reason=OutsideVm\n")
            );
            let mut refusals = Refusals::default();
            assert!(ahci_probe_admitted(true, at, &mut refusals));
            assert!(refusal_line(refusals).is_empty());
        }
    }

    fn verdict(has_block: bool, cause: Option<Cause<&str>>, other: &str) -> String {
        let refusal = cause.map(|cause| Refusal {
            driver: "ahci",
            at: Some(AHCI),
            cause,
        });
        let mut line = String::new();
        if let Some(refusal) = terminal_refusal(has_block, refusal) {
            refusal.write_terminal(&mut line).unwrap();
        } else {
            writeln!(line, "INSTALL REFUSED {other}").unwrap();
        }
        line
    }

    #[test]
    fn refused_binding_beats_both_installer_paths() {
        for other in ["token-word", "unsupported-target"] {
            assert_eq!(
                verdict(
                    false,
                    Some(Cause::Binding {
                        why: Why::DomainNotLive,
                        experimental: false
                    }),
                    other
                ),
                "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=contained-path-not-live\n"
            );
        }
        assert_eq!(
            verdict(false, None, "unsupported-target"),
            "INSTALL REFUSED unsupported-target\n"
        );
        assert_eq!(
            verdict(
                true,
                Some(Cause::Binding {
                    why: Why::DomainNotLive,
                    experimental: false
                }),
                "token-word"
            ),
            "INSTALL REFUSED token-word\n"
        );
    }

    #[test]
    fn append_only_the_exact_grant_the_binding_decision_offers() {
        for (experimental, words) in [
            (false, "dma-experimental dma-uncontained=ahci@05:00.1"),
            (true, "dma-uncontained=ahci@05:00.1"),
        ] {
            assert_eq!(
                verdict(
                    false,
                    Some(Cause::Binding {
                        why: Why::Plan(Reason::NotSelected),
                        experimental
                    }),
                    "token-word"
                ),
                std::format!(
                    "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=not-selected grant=\"{words}\"\n"
                )
            );
        }
        assert!(
            verdict(
                false,
                Some(Cause::Binding {
                    why: Why::Plan(Reason::VmOnly),
                    experimental: false
                }),
                "token-word"
            )
            .ends_with("grant=\"dev-vm\" requires=vm\n")
        );
    }

    #[test]
    fn reports_a_containment_gate_refusal_without_offering_a_bypass() {
        assert_eq!(
            verdict(
                false,
                Some(Cause::Containment("unit-unavailable")),
                "unsupported-target"
            ),
            "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=unit-unavailable\n"
        );
        assert_eq!(
            verdict(
                false,
                Some(Cause::Dma(dma_policy::Refusal::NotRegistered)),
                "unsupported-target"
            ),
            "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=not-registered\n"
        );
    }

    #[test]
    fn names_the_driver_refusal_and_the_function_that_refused() {
        assert_eq!(
            verdict(
                false,
                Some(Cause::Controller("firmware owns the HBA (BOHC.BOS)")),
                "unsupported-target"
            ),
            "INSTALL REFUSED storage driver=ahci pci=05:00.1 reason=firmware owns the HBA (BOHC.BOS)\n"
        );
    }
}
