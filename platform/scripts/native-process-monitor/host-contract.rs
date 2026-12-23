//! Render contract for a deterministic held-retention observation on the host.
use absd_monitor::*;
use absd_runtime::observation::item;
use screen::Screen;
use terminal::{Grid, Key, Size, Theme};

#[allow(dead_code)]
#[path = "../src/monitor/screen.rs"]
mod screen;
#[allow(dead_code)]
#[path = "../src/monitor/terminal.rs"]
mod terminal;

const OLD: Incarnation = Incarnation {
    boot: [7; 16],
    number: 75,
};
const RESOURCE: Resource = Resource::FsdEscrow(12);
const PAYER: Payer = Payer::FsdAccount {
    root_pid: 9,
    slot: 2,
    issue: 10,
};
const EDGE: Authority = Authority::FsdEscrow {
    issue: 12,
    issuer_pid: 2,
    issuer_issue: 1,
    source_pid: 19,
    source: EscrowSource::Lease { slot: 0, issue: 11 },
};

struct Retained {
    held: bool,
}

impl ItemQueries for Retained {
    fn query(&self, question: Question, target: Target) -> Answer {
        assert_eq!(target, Target::Resource(OLD, RESOURCE));
        let finding = if self.held {
            match question {
                Question::Why => Finding::Why {
                    process_state: None,
                    class: 3,
                    blocker: Some(2),
                },
                Question::Owe => Finding::Owe {
                    class: 3,
                    blocker: Some(2),
                    charged_frames: None,
                    frame_bytes: 4096,
                },
                Question::Alibi => Finding::Alibi(Exclusion::NotExcluded),
                Question::Who => Finding::Who {
                    payer: ItemPayer::Provider(PAYER),
                    authority: Some(EDGE),
                },
            }
        } else {
            Finding::Unavailable
        };
        Answer::Exact(item::Answer {
            key: item::ItemKey {
                incarnation: OLD,
                kind: item::ItemKind::FsdEscrow(12),
            },
            question,
            observed_tick: self.held.then_some(19),
            finding,
        })
    }
}

fn sample(system: bool, held: bool) -> Accounting {
    let holdings = held.then_some(Holding {
        id: Some(OLD),
        pid: 7,
        resource: RESOURCE,
        payer: CustodyPayer::Provider(PAYER),
        class: Class::Unsettled,
        blocker: Blocker::RetireEscrow,
        account: Some((9, 74)),
        charged_bytes: None,
        authority: RecordedAuthority::Edge(EDGE),
    });
    Accounting {
        boot: Some(OLD.boot),
        system,
        tick: if held { 17 } else { 20 },
        exact: None,
        uptime_seconds: None,
        load_milli: None,
        processes: Vec::new(),
        holdings: holdings.into_iter().collect(),
    }
}

fn capture(name: &str, grid: &Grid) {
    if let Some(path) = std::env::var_os("MONITOR_HOST_GRIDS") {
        let dir = std::path::PathBuf::from(path);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.txt")), grid.dump()).unwrap();
        std::fs::write(
            dir.join(format!("{name}.sgr.txt")),
            grid.dump_sgr(Theme::Default),
        )
        .unwrap();
    }
}

#[test]
fn held_questions_render_exact_answers_in_their_custody_context() {
    let size = Size::new(80, 24);
    for (system, scope) in [(true, "system"), (false, "account-local")] {
        let mut screen = Screen::default();
        let mut model = Model::default();
        model.observe(Ok(sample(system, true)));
        screen.select_initial(&mut model);
        assert_eq!(model.selection.as_ref().unwrap().presence, Presence::Exited);
        let query = Retained { held: true };
        for (key, action, claims) in [
            (
                b'y',
                "why",
                &[
                    "Observed state: unsettled.",
                    "Blocking step: retire FSD escrow.",
                    "Cause undetermined",
                ][..],
            ),
            (
                b'o',
                "owe",
                &[
                    "Obligation: unsettled. Recorded charge unknown.",
                    "Still due: retire FSD escrow.",
                ][..],
            ),
            (
                b'a',
                "alibi",
                &["Exact item observed. Cannot exclude a cause."][..],
            ),
            (
                b'w',
                "who",
                &[
                    "Known payer: FSD 2/10 (account PID 9)",
                    "Authority: FSD lease #12, issuer PID 2 #1",
                    "Source: parent lease 0/11, actor PID 19",
                ][..],
            ),
        ] {
            screen.key(&mut model, size, Key::Char(key));
            let grid = screen.render(&model, &query, size);
            capture(&format!("{scope}-{action}"), &grid);
            let text = grid.dump();
            assert!(
                text.contains(&format!("Custody > FSD escrow (inc 75) > {action}")),
                "{text}"
            );
            assert!(
                text.lines()
                    .any(|line| line.starts_with(">!") && line.contains("retire FSD escrow")),
                "{text}"
            );
            assert!(
                text.contains("Evidence: item tick 19; table tick 17."),
                "{text}"
            );
            assert!(text.contains("Exited inc 75"), "{text}");
            for claim in claims {
                assert!(text.contains(claim), "missing {claim:?} in {text}");
            }
            assert!(
                !text.contains("CPU%") && !text.contains("Nothing outstanding"),
                "{text}"
            );
        }

        // The operator is still inspecting the old incarnation after the row
        // retires. Reopen Who against the new sample and keep the same target.
        model.observe(Ok(sample(system, false)));
        screen.key(&mut model, size, Key::Char(b'w'));
        let grid = screen.render(&model, &Retained { held: false }, size);
        capture(&format!("{scope}-retired"), &grid);
        let text = grid.dump();
        assert!(text.contains("Inspecting exited inc 75"), "{text}");
        assert!(
            text.contains("Payer and authority unknown: no exact item row"),
            "{text}"
        );
        assert!(!text.contains("Nothing outstanding"), "{text}");
        assert!(!text.contains("FSD lease #12"), "{text}");
    }
}

#[test]
fn pressure_keeps_unobserved_counts_unknown() {
    let size = Size::new(80, 24);
    let mut screen = Screen::default();
    let mut model = Model::default();
    model.observe(Ok(sample(true, true)));
    screen.key(&mut model, size, Key::Char(b'4'));
    let grid = screen.render(&model, &Retained { held: true }, size);
    capture("system-pressure", &grid);
    let text = grid.dump();
    for (name, expected) in [
        ("Physical frames", ["0", "?", "0"]),
        ("Pipes / FSD escrow", ["0", "?", "1"]),
        ("Device backing / DMA", ["?", "?", "?"]),
        ("Handles", ["?", "?", "?"]),
    ] {
        let row = text.lines().find(|line| line.contains(name)).unwrap();
        let counts = row.split_whitespace().rev().take(3).collect::<Vec<_>>();
        assert_eq!(
            counts,
            expected.into_iter().rev().collect::<Vec<_>>(),
            "{row}"
        );
    }
}

#[test]
fn custody_has_an_unbroken_blocker_at_supported_widths() {
    let mut model = Model::default();
    let mut screen = Screen::default();
    model.observe(Ok(sample(true, true)));
    screen.select_initial(&mut model);
    for (width, blocker) in [(44, "escrow"), (79, "escrow"), (80, "retire FSD escrow")] {
        let grid = screen.render(&model, &Retained { held: true }, Size::new(width, 24));
        capture(&format!("custody-{width}"), &grid);
        let text = grid.dump();
        assert!(
            text.contains("SIZE") && text.contains("AGE") && text.contains("WAITS ON"),
            "{text}"
        );
        let row = text.lines().find(|line| line.starts_with(">!")).unwrap();
        assert!(
            row.contains("? no source") && row.ends_with(blocker),
            "{row}"
        );
        assert!(text.contains("Known: FSD escrow / unsettled"), "{text}");
        assert!(text.contains("Blocking step: retire FSD escrow."), "{text}");
        assert!(!text.contains("accounting tick"), "{text}");
        assert!(!text.contains("Tasks") && !text.contains("CPU"), "{text}");
    }
}

fn process(id: Incarnation, name: &str) -> Process {
    Process {
        id: Some(id),
        pid: 7,
        parent_pid_hint: 0,
        parent: None,
        personality: Some(0),
        authority: RecordedAuthority::Absent,
        slot: 5,
        name: name.into(),
        label: None,
        account: None,
        state: "waiting",
        wait: "pipe",
        exited: false,
        memory: Default::default(),
        handles: 1,
        cpu_ticks: None,
        cpu_tenths: Some(42),
        service: None,
    }
}

#[test]
fn retained_holder_name_stays_with_its_incarnation() {
    let mut model = Model::default();
    let mut live = sample(true, true);
    live.processes.push(process(OLD, "old-program"));
    live.holdings[0].class = Class::Productive;
    model.observe(Ok(live));
    model.observe(Err("read unavailable".into()));

    let size = Size::new(80, 24);
    let query = Retained { held: true };
    let mut next = sample(true, true);
    next.processes
        .push(process(Incarnation { number: 76, ..OLD }, "new-program"));
    model.observe(Ok(next.clone()));
    let mut screen = Screen::default();
    screen.select_initial(&mut model);
    for (key, name, item) in [
        (b'1', "custody", "retire FSD escrow"),
        (b'5', "resources", "FSD lease #12"),
        (b'6', "authority", "FSD lease #12"),
    ] {
        screen.key(&mut model, size, Key::Char(key));
        let grid = screen.render(&model, &query, size);
        capture(&format!("reuse-{name}"), &grid);
        let text = grid.dump();
        let row = text
            .lines()
            .find(|line| line.starts_with('>') && line.contains(item))
            .unwrap();
        assert!(row.contains("old-program PID 7"), "{row}");
        assert!(!row.contains("new-program"), "{row}");
    }

    let mut fresh = Model::default();
    fresh.observe(Ok(next.clone()));
    screen.key(&mut fresh, size, Key::Char(b'1'));
    screen.select_initial(&mut fresh);
    let expected = "inc 75 (name not retained)";
    assert!(
        screen
            .render(&fresh, &query, size)
            .dump()
            .contains(expected)
    );

    let mut another_boot = next.clone();
    let id = Incarnation {
        boot: [8; 16],
        ..OLD
    };
    another_boot.boot = Some(id.boot);
    another_boot.holdings[0].id = Some(id);
    another_boot.processes[0].id.as_mut().unwrap().boot = id.boot;
    let mut stale_boot = Model::default();
    let mut live = sample(true, true);
    live.processes.push(process(OLD, "old-program"));
    stale_boot.observe(Ok(live));
    stale_boot.observe(Ok(another_boot));
    screen.key(&mut stale_boot, size, Key::Char(b'1'));
    screen.select_initial(&mut stale_boot);
    let text = screen.render(&stale_boot, &query, size).dump();
    assert!(
        text.contains(expected) && !text.contains("old-program"),
        "{text}"
    );

    next.system = false;
    model.observe(Ok(next));
    screen.key(&mut model, size, Key::Char(b'1'));
    let text = screen.render(&model, &query, size).dump();
    assert!(
        text.contains(expected) && !text.contains("old-program"),
        "{text}"
    );
}

#[test]
fn pressure_meters_round_and_reservations_remain_visible() {
    let mut model = Model::default();
    let mut account = sample(true, true);
    let mut reserved = account.holdings[0].clone();
    reserved.class = Class::Reservation;
    reserved.blocker = Blocker::None;
    reserved.resource = Resource::ChargedFrames;
    let mut holder = process(OLD, "first-worker");
    holder.exited = true;
    account.processes.extend([
        holder,
        process(Incarnation { number: 76, ..OLD }, "second-worker"),
    ]);
    account.holdings.push(reserved);
    model.observe(Ok(account));
    model.frames = Ok(absd_runtime::FrameStats {
        free_frames: 516_764,
        allocated_frames: 2_336,
        allocation_limit: Some(519_100),
        frame_bytes: 4096,
    });
    let query = Retained { held: true };
    let width = Size::new(112, 24);
    let mut screen = Screen::default();
    screen.key(&mut model, width, Key::Char(b'4'));
    let grid = screen.render(&model, &query, width);
    capture("pressure-reservation", &grid);
    let usage = "0.45% 9.13 MiB/1.98 GiB [|";
    let text = grid.dump();
    assert!(text.contains(usage), "{text}");
    assert!(grid.dump_sgr(Theme::Default).contains("\x1b[0;1;36m"));
    assert!(grid.dump_sgr(Theme::Light).contains("\x1b[0;1;34m"));
    let row = text
        .lines()
        .find(|line| line.contains("Physical frames"))
        .unwrap();
    assert!(row.ends_with("1         0"), "{row}");
    screen.key(&mut model, width, Key::Enter);
    let text = screen.render(&model, &query, width).dump();
    assert!(text.contains("PID/INC") && text.contains("7/75"), "{text}");
    screen.key(&mut model, width, Key::Char(b'2'));
    let text = screen.render(&model, &query, width).dump();
    assert!(
        text.contains(usage) && !text.contains("[+meters]"),
        "{text}"
    );
    let narrow = Size::new(44, 24);
    let text = screen.render(&model, &query, narrow).dump();
    assert!(text.contains("[+meters]"), "{text}");
}

#[test]
fn unreadable_authority_has_a_table_row() {
    let mut model = Model::default();
    let mut account = sample(true, true);
    account.holdings[0].authority = RecordedAuthority::Unreadable;
    model.observe(Ok(account));
    let mut screen = Screen::default();
    let size = Size::new(80, 24);
    screen.key(&mut model, size, Key::Char(b'6'));
    let text = screen.render(&model, &Retained { held: true }, size).dump();
    let row = text
        .lines()
        .find(|line| line.contains("unreadable record"))
        .unwrap();
    assert!(row.contains("FSD escrow") && row.contains("75"), "{row}");
}

#[test]
fn a_clean_headline_names_its_sample_tick() {
    let mut model = Model::default();
    let mut screen = Screen::default();
    model.observe(Ok(sample(false, false)));
    let grid = screen.render(&model, &Retained { held: false }, Size::new(80, 24));
    capture("account-local-clean", &grid);
    assert!(grid.dump().contains("Nothing outstanding at tick 20"));
}

#[test]
fn services_label_the_selected_worker_without_changing_its_topic() {
    let report = absd_runtime::observation::ServiceCustody {
        state: 1,
        pid: 7,
        generation: 2,
        incarnation: 9,
    };
    let mut model = Model::default();
    model.accounting = Ok(sample(true, false));
    model.services = Ok(absd_runtime::observation::InitStatus {
        boot: [1; 16],
        reported_tick: 5,
        sampled_tick: 6,
        sshd: report,
        fsd: report,
        logd: report,
    }
    .into());
    let rows = model.rows(View::Services, None, &ProcessView::default());
    let worker = if cfg!(feature = "no-ssh") {
        "served"
    } else {
        "sshd"
    };
    assert_eq!(
        rows.iter().copied().map(ViewRow::label).collect::<Vec<_>>(),
        [worker, "fsd", "logd"]
    );
    assert!(matches!(
        rows[0].target(),
        Some(Target::Service(ServiceTopic::Sshd, Some(_)))
    ));

    let size = Size::new(80, 24);
    let mut screen = Screen::default();
    assert!(screen.key(&mut model, size, Key::Char(b'3')));
    let grid = screen.render(&model, &Retained { held: false }, size);
    capture(worker, &grid);
    let text = grid.dump();
    assert!(
        text.lines()
            .any(|line| line.split_whitespace().any(|word| word == worker)
                && line.contains("running")),
        "{text}"
    );
}
