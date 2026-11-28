use absd_utils::authpath::Observation;

pub fn check_with(loss: bool, overwrite_observed: bool, collect: impl FnOnce() -> Observation) -> Observation {
    let mut observation = collect();
    if loss {
        observation.complete = false;
        if observation.reason.is_none() {
            observation.reason = Some(if overwrite_observed {
                "fixture events overwritten".into()
            } else {
                "fixture overwrite not observed".into()
            });
        }
    }
    observation
}
