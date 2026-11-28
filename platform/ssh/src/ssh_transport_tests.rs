use super::*;
use std::cell::Cell;

#[test]
fn startup_refusals_keep_the_nic_and_engine_diagnostics_distinct() {
    let touched_engine = Cell::new(false);
    let absent: Result<(_, Option<()>), _> = start_with(
        Err::<(), _>(NetError::NoNic),
        true,
        |_| panic!("no link to filter"),
        |_| {
            touched_engine.set(true);
            Ok::<(), NetError>(())
        },
    );
    assert_eq!(absent, Err("nic: NoNic".into()));
    assert!(!touched_engine.get());

    let refused = start_with(
        Ok(7_u8),
        true,
        |link| (link + 1, ()),
        |link| {
            assert_eq!(link, 8);
            Err::<(), _>(NetError::Nic(-5))
        },
    );
    assert_eq!(refused, Err("stack: Nic(-5)".into()));
}

#[test]
fn startup_installs_only_the_selected_filter_before_opening_the_engine() {
    for enabled in [false, true] {
        let installed = Cell::new(false);
        let result = start_with(
            Ok(false),
            enabled,
            |filtered| {
                assert!(!filtered);
                assert!(!installed.replace(true));
                (true, "same filter observer")
            },
            |filtered| {
                assert_eq!(filtered, enabled);
                assert_eq!(installed.get(), enabled);
                Ok::<_, NetError>("engine")
            },
        );
        assert_eq!(
            result,
            Ok(("engine", enabled.then_some("same filter observer")))
        );
    }
}

#[test]
fn stream_read_keeps_no_progress_fin_and_transport_failure_distinct() {
    assert!(matches!(read_result(Ok(0)), Ok(0)));
    assert!(matches!(read_result(Ok(17)), Ok(17)));
    assert!(matches!(
        read_result(Err(NetError::Finished)),
        Err(InputClose::Eof)
    ));
    assert!(matches!(
        read_result(Err(NetError::Closed)),
        Err(InputClose::Failure)
    ));
}
