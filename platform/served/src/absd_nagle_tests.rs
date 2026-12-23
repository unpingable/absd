//! Host pin on the ABSD backend's source, which no host build compiles:
//! the session's Nagle opt-out (`absd.rs`, `service`) must stay after
//! authentication and nowhere else. Native evidence: absd-coord #199.
const SOURCE: &str = include_str!("absd.rs");

/// The body of `fn service<S: Service>(`, up to the next top-level item.
fn service_body(source: &str) -> &str {
    let start = source.find("\nfn service<S: Service>(").expect("service is present");
    let body = &source[start + 1..];
    let end = body.find("\n}\n").expect("service ends");
    &body[..end]
}

fn check(source: &str) -> Result<(), &'static str> {
    if source.matches(".disable_nagle(").count() != 1 {
        return Err("exactly one Nagle opt-out, in service");
    }
    let body = service_body(source);
    let pump = body
        .find("conn.pump(")
        .ok_or("service pumps the connection")?;
    let guard = body
        .find("if !slot.nagle_off && conn.is_authenticated() {")
        .ok_or("the opt-out waits for authentication")?;
    let call = body
        .find("slot.nagle_off = stack.disable_nagle(slot.tcp).is_ok();")
        .ok_or("the opt-out is made in service")?;
    let send = body.find("stack.send(").ok_or("service sends")?;
    if !(pump < guard && guard < call && call < send) {
        return Err("order: pump, authenticated guard, opt-out, send");
    }
    if body[guard..call].matches('\n').count() != 1 {
        return Err("the opt-out is the guard's first statement");
    }
    Ok(())
}

#[test]
fn absd_backend_turns_nagle_off_only_after_authentication() {
    assert_eq!(check(SOURCE), Ok(()));
}

#[test]
fn the_pin_refuses_a_removed_or_early_opt_out() {
    let call = "slot.nagle_off = stack.disable_nagle(slot.tcp).is_ok();";
    let removed = SOURCE.replace(call, "");
    assert!(check(&removed).is_err());
    let unguarded = SOURCE.replace(
        "if !slot.nagle_off && conn.is_authenticated() {",
        "if !slot.nagle_off {",
    );
    assert!(check(&unguarded).is_err());
    // Linux-style: opted out at accept as well.
    let at_accept = SOURCE.replace(
        ".expect(\"accepted SSH timeout opt-out\");",
        ".expect(\"accepted SSH timeout opt-out\"); let _ = stack.disable_nagle(tcp);",
    );
    assert_ne!(at_accept, SOURCE);
    assert!(check(&at_accept).is_err());
}
