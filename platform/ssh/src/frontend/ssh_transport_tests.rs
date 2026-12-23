use super::*;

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
