//! Host pins for the accounted session-start permit lifecycle.
const SOURCE: &str = include_str!("absd.rs");

#[test]
fn construction_owns_permit_until_definitive_retirement_and_publication() {
    assert!(SOURCE.contains("struct NativeConstruction(PendingChild, absd_fsd::session::Permit)"));
    assert!(SOURCE.contains("self.1.cancel();"));
    assert!(SOURCE.contains("matches!(state, Some(Retirement::NothingStarted | Retirement::Aborted))"));
    assert!(SOURCE.contains("binding.permit.commit()"));
    let drop = SOURCE.split("impl Drop for Binding").nth(1).expect("Binding drop");
    let end = drop.find("fn bind(").unwrap_or(drop.len());
    assert!(!drop[..end].contains("process_ended"));
}

#[test]
fn transport_activation_and_fault_injection_preserve_native_lifecycle_controls() {
    assert!(!SOURCE.contains("session_pool::session_permit"));
    assert!(SOURCE.contains("configuration_listening && !starting && transport.as_ref().is_some_and(|link|link.ready())"));
    assert!(SOURCE.contains("ssh_transport::activate(&mut stack,replacement,settings.port"));
    assert!(SOURCE.contains("fault.inject_read_error(&frame)"));
    assert!(SOURCE.contains("run_local_only(config, slots, true)"));
    assert!(SOURCE.contains("listener: absd_fsd::net_status::Listener::Absent"));
    assert_eq!(SOURCE.matches("publish_ready(&boot").count(), 3);
    assert!(SOURCE.contains("configuration_listening=false;\n                                if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!(\"listener policy activation failed: {error:?}\"))"));
}

#[test]
fn document_process_end_is_recorded_in_the_sealed_inventory() {
    let generation = absd_fsd::generation::Generation {
        boot: [1; 32],
        service: 1,
        number: 1,
    };
    let mut owner = absd_fsd::session::Owner::new(Some(generation));
    let permit = owner.remote().unwrap();
    permit.legacy(&[7]).unwrap();
    crate::document::settle_process_end(&permit);
    let mut ledger = owner
        .seal(absd_fsd::generation::Peer {
            endpoint: 1,
            handle: 1,
            pid: 1,
            issuer: [1, 1],
        })
        .unwrap();
    ledger.collect_processes();
    assert_eq!(ledger.witnesses(), (false, true));
}
