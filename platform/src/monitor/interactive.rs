#[path = "../monitor/screen.rs"]
mod screen;
#[path = "../monitor/terminal.rs"]
mod terminal;

use absd_monitor::{ExactQueries, Model, Reader};
use absd_runtime::foreground::{self, DataIntent};
use self::screen::Screen;
use std::io::{self, Write};
use self::terminal::{Escape, Event, Grid, Keys, Size, Terminal, Theme};

const REFRESH_TICKS: u64 = 1000;
const USAGE: &str = "usage: absd-top [--account-local] [--mono | --theme default|light|high-contrast] [--dump | --dump-sgr]\n? or F1 for key help. --dump prints one custody grid.\nSystem observation is read-only. Interactive changes can write your UI preferences.";

struct Console<W> {
    display: Escape<W>,
    input: foreground::Client,
    keys: Keys,
}

impl<W: Write> Terminal for Console<W> {
    fn size(&self) -> Size {
        terminal_size()
    }

    fn event(&mut self, ticks: u64) -> Result<Event, String> {
        if let Some(key) = self.keys.take(false) {
            return Ok(Event::Key(key));
        }
        let partial = self.keys.pending();
        let wait = if partial { ticks.min(35) } else { ticks };
        if !self.input.wait_key_ready(wait).map_err(key_error)? {
            return Ok(if partial && wait == 35 {
                self.keys.take(true).map_or(Event::Refresh, Event::Key)
            } else {
                Event::Refresh
            });
        }
        let Some(key) = self.input.next_key().map_err(key_error)? else {
            return Ok(Event::Closed);
        };
        self.keys.push(key.as_bytes());
        Ok(self.keys.take(false).map_or(Event::Refresh, Event::Key))
    }

    fn draw(&mut self, grid: Grid) -> io::Result<usize> {
        self.display.draw(grid)
    }
}

fn terminal_size() -> Size {
    absd_runtime::terminal::size().map_or(Size::new(80, 24), |s| Size::observed(s.columns, s.rows))
}

fn key_error(error: foreground::Error) -> String {
    format!("foreground keys unavailable ({error:?}); use absd-top --dump for a text snapshot")
}

fn run(
    terminal: &mut impl Terminal,
    reader: &mut Reader,
    queries: &ExactQueries,
    initial: absd_monitor::View,
) -> Result<(), String> {
    let mut screen = Screen::default();
    let config = Screen::config_path();
    if let Some(path) = &config {
        screen.load_preferences(path);
    }
    screen.switch_view(initial);
    let mut saved = screen.preferences();
    let mut model = Model::default();
    let mut refresh = 0;
    loop {
        let now = absd_runtime::ticks();
        if now >= refresh {
            reader.sample(&mut model);
            screen.refreshed();
            screen.select_initial(&mut model);
            refresh = now.saturating_add(REFRESH_TICKS);
        }
        terminal
            .draw(screen.render(&model, queries, terminal.size()))
            .map_err(|error| format!("write screen: {error}"))?;
        let wait = refresh.saturating_sub(absd_runtime::ticks()).max(1);
        match terminal.event(wait)? {
            Event::Key(key) => {
                if !screen.key(&mut model, terminal.size(), key) {
                    return Ok(());
                }
                let preferences = screen.preferences();
                if saved != preferences
                    && let Some(path) = &config
                {
                    screen.save_preferences(path, &preferences);
                    saved = preferences;
                }
            }
            Event::Closed => return Ok(()),
            _ => {}
        }
    }
}

/// Return false only when the caller requested batch fallback and the
/// process has no interactive terminal. Never fall back after acquiring it.
pub fn execute(args: &[String], allow_batch: bool) -> Result<bool, String> {
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(true);
    }
    let mut account_local = false;
    let mut theme = Theme::Default;
    let mut dump = None;
    let mut mono = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        match flag {
            "--account-local" => account_local = true,
            "--mono" => mono = true,
            "--theme" => {
                theme = match args.next() {
                    Some("default") => Theme::Default,
                    Some("light" | "light-background") => Theme::Light,
                    Some("high-contrast") => Theme::HighContrast,
                    _ => return Err(USAGE.into()),
                }
            }
            "--dump" | "--dump-sgr" if dump.is_none() => dump = Some(flag),
            _ => return Err(USAGE.into()),
        }
    }
    if mono || std::env::var_os("NO_COLOR").is_some() {
        theme = Theme::Mono;
    }
    let handle = if account_local {
        0
    } else {
        absd_runtime::diagnostics_handle()
    };
    let mut reader = Reader::new(handle);
    let queries = ExactQueries::new(handle);
    let stdout = io::stdout();
    if let Some(flag) = dump {
        let mut model = Model::default();
        let mut screen = Screen::default();
        reader.sample(&mut model);
        screen.select_initial(&mut model);
        let grid = screen.render(&model, &queries, terminal_size());
        let snapshot = if flag == "--dump-sgr" {
            grid.dump_sgr(theme)
        } else {
            grid.dump()
        };
        stdout
            .lock()
            .write_all(snapshot.as_bytes())
            .map_err(|error| format!("write snapshot: {error}"))?;
        return model.accounting.map(|_| true);
    }
    let mut input = match foreground::Client::connect() {
        Ok(client) => client,
        Err(foreground::Error::Unavailable) if allow_batch => return Ok(false),
        Err(error) => return Err(key_error(error)),
    };
    if allow_batch && (!input.provenance().stdout_terminal || input.provenance().stdin != foreground::InputKind::Terminal) {
        return Ok(false);
    }
    if !input.provenance().stdout_terminal {
        return Err("standard output has no terminal attestation; use --dump".into());
    }
    input.acquire(DataIntent::Unused).map_err(key_error)?;
    let mut terminal = Console {
        display: Escape::new(stdout.lock(), theme),
        input,
        keys: Keys::default(),
    };
    let initial = if allow_batch { absd_monitor::View::Processes } else { absd_monitor::View::Custody };
    let result = terminal
        .display
        .enter()
        .map_err(|error| format!("enter screen: {error}"))
        .and_then(|()| run(&mut terminal, &mut reader, &queries, initial));
    let leave = terminal
        .display
        .leave()
        .map_err(|error| format!("restore screen: {error}"));
    let release = terminal.input.release().map_err(key_error);
    result.and(leave).and(release).map(|_| true)
}
