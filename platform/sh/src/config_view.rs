//! Render only a recognized status header. Component contents pass through.
pub(super) fn render(text: &str) -> Option<String> {
    let (line, rest) = text.split_once('\n').unwrap_or((text, ""));
    let (status, storage) = line
        .strip_prefix("configuration ")?
        .split_once(" storage=")?;
    let mut fields = status.split_ascii_whitespace();
    let rev = fields
        .next()?
        .strip_prefix("revision=")?
        .parse::<u64>()
        .ok()?;
    let good = fields
        .next()?
        .strip_prefix("stored-good=")?
        .parse::<u64>()
        .ok()?;
    let pending = fields
        .next()?
        .strip_prefix("stored-pending=")?
        .parse::<u64>()
        .ok()?;
    fields
        .next()?
        .strip_prefix("previous=")?
        .parse::<u64>()
        .ok()?;
    let active = fields.next()?.strip_prefix("observed-active=")?;
    let next = fields.next()?;
    let (runtime, phase) = if next == "runtime=live" {
        let state = if active == "unavailable" {
            "unknown"
        } else if active.parse::<u64>().ok()? == good && good != 0 {
            "confirmed"
        } else {
            "differs from confirmed"
        };
        (state, fields.next()?)
    } else if active == "unavailable" {
        ("unavailable", next)
    } else {
        return None;
    };
    let phase = phase.strip_prefix("phase=")?;
    let time = fields
        .next()?
        .strip_prefix("remaining-ms=")?
        .parse::<u64>()
        .ok()?;
    if fields.next().is_some() {
        return None;
    }
    let mut result = format!(
        "Configuration: {phase}\n  Active      {runtime}\n  Revision    {rev}\n  Storage     {storage}\n"
    );
    if pending != 0 || time != 0 {
        result.push_str(&format!(
            "\nPending change\n  ID          {pending}\n  Remaining   {time} ms\n"
        ));
    }
    if !rest.is_empty() {
        result.push('\n');
        result.push_str(rest);
    }
    Some(result)
}

#[test]
fn keeps_decision_inputs_and_literal_contents() {
    let s = "configuration revision=4 stored-good=1 stored-pending=7 previous=0 observed-active=7 runtime=live phase=Trial remaining-ms=72 storage=read failed\nhostname desired input:\n  retain spaces  \n";
    let output = render(s).unwrap();
    assert!(output.contains("  Storage     read failed\n\nPending change\n  ID          7"));
    assert!(output.ends_with("\n\nhostname desired input:\n  retain spaces  \n"));
    assert!(output.lines().all(|line| line.len() <= 40));
    assert!(render(&s.replace("phase=", "extra=1 phase=")).is_none());
    assert!(
        render(&s.replace("7 runtime=live", "unavailable"))
            .unwrap()
            .contains("Active      unavailable")
    );
}
