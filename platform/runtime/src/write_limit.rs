pub fn write_limit(is_pipe: bool, length: usize) -> usize {
    if is_pipe { length.min(1024) } else { length.min(256) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn console_is_bounded_to_256_while_pipes_allow_1024() {
        for length in [257, 1024, 2048] {
            assert_eq!(super::write_limit(false, length), 256);
            assert_eq!(super::write_limit(true, length), length.min(1024));
        }
    }
}
