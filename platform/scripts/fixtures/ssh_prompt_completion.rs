// Exercise the matrix's editing steps through the actual terminal. Only
// the shell's replies for the fixture's /bin command names are supplied.
#[allow(dead_code)]
#[path = "../../ssh/terminal/src/tty.rs"]
mod tty;

use std::io::{self, Write};
use tty::completion::{Answer, Matches};

fn main() {
    let mut terminal = tty::LineDiscipline::new();
    terminal.enable_path_completion();
    terminal.set_prompt_mode(1);
    for keys in std::env::args().skip(1) {
        let mut child = Vec::new();
        let mut echo = Vec::new();
        let mut pending = keys.into_bytes();
        loop {
            let events = terminal.input(&pending, &mut child, &mut echo);
            assert_eq!(events, tty::Events::default());
            assert!(child.is_empty(), "editing submitted a command");
            let Some(query) = terminal.take_completion_query() else {
                break;
            };
            let matches = match query.prefix.as_str() {
                "ifc" => Matches::Unique {
                    start: 0,
                    word: "ifconfig".into(),
                },
                "p" => Matches::Multiple {
                    names: vec!["printenv".into(), "pwd".into()],
                    more: false,
                    extension: None,
                },
                other => panic!("unexpected lookup {other:?}"),
            };
            let answer = Answer {
                id: query.id,
                matches,
            };
            pending = terminal.complete_reply(answer, &mut echo);
        }
        io::stdout().write_all(&echo).unwrap();
        io::stdout().write_all(&[0]).unwrap();
    }
}
