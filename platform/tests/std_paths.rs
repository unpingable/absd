// Included after the real ABSD PAL items by scripts/test-std-paths.py.
// Dropping empty fields, decoding lossily, or splitting on a non-colon
// separator must change these observable results.
use std::os::unix::ffi::OsStrExt;

fn paths(bytes: &[u8]) -> Vec<Vec<u8>> {
    split_paths(OsStr::from_bytes(bytes))
        .map(|path| path.as_os_str().as_bytes().to_vec())
        .collect()
}

#[test]
fn unix_colon_separates_absolute_and_relative_entries() {
    assert_eq!(
        paths(b"/bin:relative:/usr/bin"),
        [b"/bin".to_vec(), b"relative".to_vec(), b"/usr/bin".to_vec()]
    );
}

#[test]
fn empty_input_is_one_empty_path() {
    assert_eq!(paths(b""), [Vec::<u8>::new()]);
}

#[test]
fn all_empty_components_survive() {
    assert_eq!(
        paths(b":/bin::"),
        [vec![], b"/bin".to_vec(), vec![], vec![]]
    );
    assert_eq!(paths(b":"), [Vec::<u8>::new(), vec![]]);
}

#[test]
fn unicode_and_non_utf8_bytes_are_preserved() {
    assert_eq!(
        paths("/café:東京".as_bytes()),
        ["/café".as_bytes().to_vec(), "東京".as_bytes().to_vec()]
    );
    assert_eq!(
        paths(b"/\xff:\xfe/x"),
        [b"/\xff".to_vec(), b"\xfe/x".to_vec()]
    );
}

#[test]
fn quotes_spaces_semicolons_and_nuls_are_literal() {
    assert_eq!(
        paths(b"\"a:b\"; c:\0"),
        [b"\"a".to_vec(), b"b\"; c".to_vec(), vec![0]]
    );
}

#[test]
fn iterator_stays_exhausted_after_last_entry() {
    let mut iter = split_paths(OsStr::new("a:"));
    assert_eq!(iter.next(), Some(PathBuf::from("a")));
    assert_eq!(iter.next(), Some(PathBuf::new()));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
}

#[test]
fn join_paths_remains_an_explicit_unsupported_result() {
    assert!(join_paths(split_paths(OsStr::new("/bin:relative"))).is_err());
}

#[test]
fn temp_dir_matches_the_supplied_environment() {
    assert_eq!(
        temp_dir(),
        PathBuf::from(std::env::var_os("ABSD_EXPECT_TEMP").unwrap())
    );
}
