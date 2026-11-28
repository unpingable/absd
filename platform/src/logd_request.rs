//! One logd request on its private FSD channel, shared by `absd-logd` and
//! the hosted runtime fixture (tests/fixtures/logs_startup.rs), so the
//! fixture drives exactly this through the real runtime transport.
pub fn request(frame: Vec<u8>, deadline: u64) -> Result<(i64, Vec<u8>), i64> {
    let opcode = frame.get(absd_fsd::proto::HEADER).copied().unwrap_or(0);
    let (result, late) = absd_fsd::journal_rpc::settled_request(
        frame,
        absd_runtime::ticks,
        deadline,
        |frame, ticks| absd_runtime::fsd::request_on_within(0, frame, ticks),
        absd_runtime::fsd::reconcile_own_channel,
    );
    if let Some(waited) = late {
        // One console line per settled late reply: how long FSD took
        // beyond the 100-tick allowance (the served-boot check records it).
        eprintln!("LOGD LATE REPLY opcode={opcode} waited_ticks={waited} settled=yes");
    }
    result
}
