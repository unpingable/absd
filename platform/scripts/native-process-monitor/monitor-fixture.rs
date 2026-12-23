#![feature(restricted_std)]
//! Bob-only workload derived from the accepted #162 busy/idle and reap/reuse fixture.
use absd_monitor::{
    Answer, ExactQueries, Exclusion, Finding, Model, Presence, Question, Reader, Resource, Target,
};
use absd_runtime::observation::item;
use absd_runtime::sleep_ticks;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};

use absd_monitor::{Blocker, Class, CustodyPayer, Holding, Incarnation, ItemQueries, Payer};

#[allow(dead_code)]
#[path = "../monitor/screen.rs"]
mod screen;
#[allow(dead_code)]
#[path = "../monitor/terminal.rs"]
mod terminal;

use screen::Screen;
use terminal::{Escape, Key, Size, Theme};

const PATH: &str = "/bin/monitor-fixture";
const SUCCESSOR: &str = "/bin/monitor-next";
// These paths are the control messages understood by the accepted #162
// incarnation-query fixture issuer. They are ordinary directories to ABSD.
const HOLD: &str = "/home/operator/incarnation-hold";
const RELEASE: &str = "/home/operator/incarnation-release";
const SCOPES: [&str; 2] = ["system", "account-local"];

fn barrier_child(cwd: Option<&str>) -> Child {
    absd_runtime::fsd::set_next_child(absd_runtime::fsd::ChildFs::Inherit);
    let mut command = Command::new(if cwd.is_some() { PATH } else { SUCCESSOR });
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command
        .arg("barrier-idle")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("launch barrier child")
}

fn finish(mut child: Child) {
    child.stdin.take().unwrap().write_all(b"x").unwrap();
    assert!(child.wait().unwrap().success());
}

fn child(role: &str) -> Child {
    Command::new(PATH)
        .arg(role)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("launch observed workload")
}

fn draw(name: &str, screen: &mut Screen, model: &Model, queries: &ExactQueries) {
    let grid = screen.render(model, queries, Size::new(80, 24));
    println!("MONITOR GRID {name} BEGIN");
    print!("{}", grid.dump());
    println!("MONITOR GRID {name} END");
    println!("MONITOR SGR {name} BEGIN");
    print!("{}", grid.dump_sgr(Theme::Default));
    println!("MONITOR SGR {name} END");
}

fn key(screen: &mut Screen, model: &mut Model, key: Key) {
    assert!(screen.key(model, Size::new(80, 24), key));
}

fn living(reader: &mut Reader, queries: &ExactQueries, mut busy: Child, mut blocked: Child) {
    let mut model = Model::default();
    let mut screen = Screen::default();
    reader.sample(&mut model);
    sleep_ticks(1000);
    reader.sample(&mut model);
    let old = {
        let a = model.accounting.as_ref().unwrap();
        let b = a
            .processes
            .iter()
            .find(|p| p.pid == u64::from(busy.id()))
            .unwrap();
        let idle = a
            .processes
            .iter()
            .find(|p| p.pid == u64::from(blocked.id()))
            .unwrap();
        assert!(b.cpu_tenths.unwrap() > 50);
        assert!(idle.cpu_tenths.unwrap() < 20);
        assert_eq!(idle.state, "waiting");
        println!(
            "MONITOR WORKLOAD busy_pid={} busy_cpu_tenths={} blocked_pid={} blocked_cpu_tenths={}",
            b.pid,
            b.cpu_tenths.unwrap(),
            idle.pid,
            idle.cpu_tenths.unwrap()
        );
        idle.id.unwrap()
    };
    key(&mut screen, &mut model, Key::Char(b'2'));
    model.select(Target::Process(old), "blocked fixture".into());
    draw("processes", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Char(b't'));
    draw("tree", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Char(b'f'));
    key(&mut screen, &mut model, Key::Char(b'p'));
    draw("filters", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Char(b'0'));
    key(&mut screen, &mut model, Key::Back);
    key(&mut screen, &mut model, Key::Char(b'c'));
    draw("columns", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Back);

    for child in [&mut busy, &mut blocked] {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let mut idle = Model::default();
    reader.sample(&mut idle);
    sleep_ticks(1000);
    reader.sample(&mut idle);
    let mut screen = Screen::default();
    key(&mut screen, &mut idle, Key::Char(b'2'));
    draw("idle-processes", &mut screen, &idle, queries);
}

fn retained(reader: &mut Reader, old: Incarnation, live: &Holding) -> absd_monitor::Accounting {
    let snapshot = reader.accounting(Some(old)).unwrap();
    assert!(
        snapshot.processes.is_empty(),
        "old process still present after reap"
    );
    assert_eq!(snapshot.holdings.len(), 1, "expected only the held escrow");
    let row = &snapshot.holdings[0];
    assert_eq!(row.id, Some(old));
    assert_eq!(row.pid, live.pid);
    assert_eq!(row.resource, live.resource);
    assert_eq!(row.payer, live.payer);
    assert_eq!(row.class, Class::Unsettled);
    assert_eq!(row.blocker, Blocker::RetireEscrow);
    snapshot
}

struct Observation {
    old: Incarnation,
    slot: u64,
    live: Holding,
    live_who: Finding,
}

fn observe_after_reuse(
    reader: &mut Reader,
    queries: &ExactQueries,
    mut model: Model,
    obs: &Observation,
    successor: &Child,
) {
    let Observation {
        old,
        slot,
        live: h,
        live_who,
    } = obs;
    let (old, slot) = (*old, *slot);
    let mut screen = Screen::default();
    key(&mut screen, &mut model, Key::Char(b'2'));
    assert_eq!(model.selection.as_ref().unwrap().presence, Presence::Exited);
    retained(reader, old, h);
    reader.sample(&mut model);
    let a = model.accounting.as_ref().unwrap();
    let next = a
        .processes
        .iter()
        .find(|p| p.pid == u64::from(successor.id()))
        .expect("missing successor");
    let next_id = next.id.unwrap();
    assert_eq!(next.name(), "monitor-next");
    assert_eq!(old.boot, next_id.boot);
    assert_ne!(old.number, next_id.number);
    assert_eq!(next.slot, slot);
    assert!(a.process(old).is_none());
    assert!(
        model
            .custody()
            .any(|row| row.id == Some(old) && row.resource == h.resource)
    );
    let held = a.holding(old, h.resource).unwrap();
    assert_eq!(model.holder_name(held), Some(("monitor-fixture", h.pid)));
    println!(
        "MONITOR HOLDER name=monitor-fixture pid={} successor=monitor-next",
        h.pid
    );
    let selected = model.selection.as_ref().unwrap();
    assert_eq!(selected.target, Target::Process(old));
    assert_eq!(selected.presence, Presence::Exited);
    let boot = old.boot.map(|b| format!("{b:02x}")).concat();
    let Resource::FsdEscrow(issue) = h.resource else {
        unreachable!()
    };
    println!(
        "MONITOR REUSE boot={boot} old={} successor={} slot={slot} issue={issue}",
        old.number, next_id.number
    );
    draw("exited-selection", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Char(b'1'));
    model.select(Target::Resource(old, h.resource), "FSD escrow".into());
    assert_eq!(model.selection.as_ref().unwrap().presence, Presence::Exited);
    for (button, question) in [
        (b'y', Question::Why),
        (b'o', Question::Owe),
        (b'a', Question::Alibi),
        (b'w', Question::Who),
    ] {
        let Some(Answer::Exact(answer)) = model.ask(queries, question) else {
            panic!("exact item transport failed");
        };
        assert_eq!(
            answer.key,
            item::ItemKey {
                incarnation: old,
                kind: item::ItemKind::FsdEscrow(issue)
            }
        );
        assert_eq!(answer.question, question);
        assert!(match (question, answer.finding) {
            (
                Question::Why,
                Finding::Why {
                    class: 3,
                    blocker: Some(2),
                    ..
                },
            ) => true,
            (
                Question::Owe,
                Finding::Owe {
                    class: 3,
                    blocker: Some(2),
                    ..
                },
            ) => true,
            (Question::Alibi, Finding::Alibi(Exclusion::NotExcluded)) => true,
            (Question::Who, finding) => &finding == live_who,
            _ => false,
        });
        println!(
            "MONITOR EXACT {} boot={boot} inc={} issue={issue} finding={:?}",
            question.name(),
            old.number,
            answer.finding
        );
        key(&mut screen, &mut model, Key::Char(button));
        draw(question.name(), &mut screen, &model, queries);
        key(&mut screen, &mut model, Key::Back);
    }
    draw("custody", &mut Screen::default(), &model, queries);
    key(&mut screen, &mut model, Key::Char(b'3'));
    key(&mut screen, &mut model, Key::Home);
    draw("services", &mut screen, &model, queries);
    if model.services.is_ok() {
        key(&mut screen, &mut model, Key::Char(b'a'));
        draw("service-alibi", &mut screen, &model, queries);
        key(&mut screen, &mut model, Key::Back);
    }
    key(&mut screen, &mut model, Key::Char(b'4'));
    key(&mut screen, &mut model, Key::Home);
    draw("pressure", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Enter);
    draw("pressure-holders", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Enter);
    draw("holder-details", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Back);
    key(&mut screen, &mut model, Key::Char(b'5'));
    draw("resources", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Char(b'6'));
    key(&mut screen, &mut model, Key::Home);
    draw("authority", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Enter);
    draw("authority-evidence", &mut screen, &model, queries);
    key(&mut screen, &mut model, Key::Back);

    key(&mut screen, &mut model, Key::Char(b'2'));
    // Isolate rendering/diff cost and emitted bytes from measurement
    // acquisition. The containing exec channel carries the write sample.
    let size = Size::new(80, 24);
    let mut encode = Escape::new(io::sink(), Theme::Default);
    let first = encode.draw(screen.render(&model, queries, size)).unwrap();
    let start = absd_runtime::ticks();
    let mut stable = 0;
    for _ in 0..128 {
        stable += encode.draw(screen.render(&model, queries, size)).unwrap();
    }
    println!(
        "MONITOR REDRAW first_bytes={first} equal_grids=128 equal_grid_bytes={stable} guest_ticks={}",
        absd_runtime::ticks() - start
    );
    assert_eq!(stable, 0);
    io::stdout().flush().unwrap();
}

fn exercise() {
    assert!(absd_runtime::fsd::active());
    assert_eq!(absd_runtime::process::account_mode(), Ok(true));
    let system = absd_runtime::diagnostics_handle();
    assert_ne!(system, 0);
    let mut readers = [Reader::new(system), Reader::new(0)];
    let queries = [ExactQueries::new(system), ExactQueries::new(0)];
    let mut models = [Model::default(), Model::default()];
    for path in [HOLD, RELEASE] {
        std::fs::create_dir(path).unwrap();
    }

    let original = barrier_child(Some(HOLD));
    readers[0].sample(&mut models[0]);
    let snapshot = models[0].accounting.as_ref().unwrap();
    let row = snapshot
        .processes
        .iter()
        .find(|p| p.pid == u64::from(original.id()))
        .unwrap();
    let (old, slot) = (row.id.unwrap(), row.slot);
    let live = snapshot
        .holdings
        .iter()
        .find(|row| row.id == Some(old) && matches!(row.resource, Resource::FsdEscrow(_)))
        .expect("the issuer must have committed the original lease")
        .clone();
    let Resource::FsdEscrow(issue) = live.resource else {
        unreachable!()
    };
    let target = Target::Resource(old, live.resource);
    let Answer::Exact(who) = queries[0].query(Question::Who, target) else {
        panic!("live escrow authority unavailable");
    };
    let Finding::Who {
        payer: item::ItemPayer::Provider(payer @ Payer::FsdAccount { .. }),
        authority:
            Some(item::Authority::FsdEscrow {
                issue: edge,
                source: item::EscrowSource::Lease { .. },
                ..
            }),
    } = who.finding
    else {
        panic!("expected live FSD payer and parent lease authority");
    };
    assert_eq!(who.key.incarnation, old);
    assert_eq!(who.key.kind, item::ItemKind::FsdEscrow(issue));
    assert_eq!(live.payer, CustodyPayer::Provider(payer));
    assert_eq!(edge, issue);
    let obs = Observation {
        old,
        slot,
        live,
        live_who: who.finding,
    };

    readers[1].sample(&mut models[1]);
    for (index, model) in models.iter_mut().enumerate() {
        let snapshot = model.accounting.as_ref().unwrap();
        assert_eq!(snapshot.system, index == 0);
        assert_eq!(
            snapshot.holding(old, obs.live.resource).unwrap().payer,
            obs.live.payer
        );
        assert!(snapshot.process(old).is_some());
        model.select(Target::Process(old), "blocked fixture".into());
        assert_eq!(
            model.selection.as_ref().unwrap().presence,
            Presence::Observed
        );
    }
    finish(original);
    for (reader, model) in readers.iter_mut().zip(&mut models) {
        model.observe(Ok(retained(reader, old, &obs.live)));
        assert_eq!(model.selection.as_ref().unwrap().presence, Presence::Exited);
    }

    // Use the slot immediately after reap. Keep its successor live while
    // both scopes render and query the same original occurrence.
    let successor = barrier_child(None);
    for (index, model) in models.into_iter().enumerate() {
        let reader = &mut readers[index];
        let query = &queries[index];
        println!("MONITOR SCOPE {}", SCOPES[index]);
        living(reader, query, child("busy"), child("idle"));
        observe_after_reuse(reader, query, model, &obs, &successor);
        println!("MONITOR SCOPE OK {}", SCOPES[index]);
    }

    println!("MONITOR RELEASE inc={} issue={issue}", old.number);
    finish(barrier_child(Some(RELEASE)));
    let deadline = absd_runtime::ticks() + 2_000;
    loop {
        let scopes = readers.each_mut().map(|reader| {
            let exact = reader.accounting(Some(old)).unwrap();
            assert!(exact.processes.is_empty());
            exact.holdings.is_empty()
        });
        if scopes == [true; 2] {
            break;
        }
        assert!(
            absd_runtime::ticks() < deadline,
            "held escrow did not retire"
        );
        sleep_ticks(10);
    }
    for scope in SCOPES {
        println!("MONITOR RETIRED {scope} inc={} issue={issue}", old.number);
    }
    finish(successor);
    for path in [HOLD, RELEASE] {
        std::fs::remove_dir(path).unwrap();
    }
    println!("MONITOR FIXTURE OK");
}

fn console_cost() {
    let queries = &ExactQueries::new(absd_runtime::diagnostics_handle());
    let mut model = Model::default();
    Reader::new(absd_runtime::diagnostics_handle()).sample(&mut model);
    let size = Size::new(80, 24);
    let mut grid = Screen::default().render(&model, queries, size);
    println!("MONITOR CONSOLE BEGIN");
    let mut out = Escape::new(io::stdout().lock(), Theme::Default);
    let start = absd_runtime::ticks();
    out.enter().unwrap();
    let first = out.draw(grid.clone()).unwrap();
    let initial_ticks = absd_runtime::ticks() - start;
    let start = absd_runtime::ticks();
    let stable: usize = (0..128).map(|_| out.draw(grid.clone()).unwrap()).sum();
    let idle_ticks = absd_runtime::ticks() - start;
    let start = absd_runtime::ticks();
    let mut delta = 0;
    for i in 0..64 {
        grid.line(
            3,
            &format!("   refresh sample {i:02}"),
            terminal::Style::Header,
        );
        delta += out.draw(grid.clone()).unwrap();
    }
    let delta_ticks = absd_runtime::ticks() - start;
    out.leave().unwrap();
    drop(out);
    assert_eq!(stable, 0);
    println!(
        "MONITOR CONSOLE first_bytes={first} first_ticks={initial_ticks} equal_grids=128 equal_grid_bytes={stable} equal_grid_ticks={idle_ticks} delta_frames=64 delta_bytes={delta} delta_ticks={delta_ticks}"
    );
}

fn main() {
    absd_runtime::link_anchor();
    match std::env::args().nth(1).as_deref() {
        Some("busy") => {
            let memory = vec![1u8; 64 * 1024];
            let end = absd_runtime::ticks() + 20_000;
            while absd_runtime::ticks() < end {
                for _ in 0..65536 {
                    std::hint::black_box(&memory);
                    std::hint::spin_loop();
                }
            }
        }
        Some("console") => console_cost(),
        Some("idle") => sleep_ticks(20_000),
        Some("barrier-idle") => {
            let mut signal = [0];
            io::stdin().read_exact(&mut signal).unwrap();
            assert_eq!(&signal, b"x");
        }
        None => exercise(),
        _ => std::process::exit(2),
    }
}
