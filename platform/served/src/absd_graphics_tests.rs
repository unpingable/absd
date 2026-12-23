//! Host pin for the ABSD-only display handoff to graphical children.
const SOURCES: &[&str] = &[include_str!("absd.rs"), include_str!("../../ssh/src/absd.rs")];

#[test]
fn foreground_children_receive_a_display_supervisor_grant() {
    for source in SOURCES {
        let start = source
            .find("if local_terminal && (prepared.control_ticket.is_some()")
            .expect("local display grant condition");
        let condition = source[start..]
            .lines()
            .next()
            .expect("grant condition line");
        assert!(condition.contains("prepared.foreground_ticket.is_some()"), "{condition}");
        assert!(condition.contains("prepared.foreground.is_some()"), "{condition}");
    }
}
