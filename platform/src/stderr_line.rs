pub fn line(text: String) {
    if let Err(error) = write_line(&mut std::io::stderr().lock(), text) {
        panic!("failed printing to stderr: {error}");
    }
}

/// One write per diagnostic line, newline included. Stderr is unbuffered,
/// and `eprintln!` writes the text and its newline separately: init's
/// console projection then holds an unterminated line until its next prompt
/// flush, so the line can appear far from where it was written.
pub(crate) fn write_line(out: &mut impl std::io::Write, text: String) -> std::io::Result<()> {
    let mut bytes = text.into_bytes();
    bytes.push(b'\n');
    out.write_all(&bytes)
}
