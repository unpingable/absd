//! Finite ordering projection: two roots, five descendants, two CPUs,
//! one staged child and one slot with two incarnations. Resource-capacity
//! arithmetic is explored separately at the real eight-record limit.
use std::collections::{HashMap, VecDeque};
const N: usize = 7;
const ABSENT: u8 = 0;
const CREATED: u8 = 1;
const RUNNABLE: u8 = 2;
const CLOSING: u8 = 3;
const DRAINED: u8 = 4;
const TERMINAL: u8 = 5;
const PARENT: [usize; N] = [N, N, 0, 2, 1, 4, 0];
const ACCOUNT: [u8; N] = [0, 1, 0, 0, 1, 1, 0];
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Node {
    phase: u8,
    owner: u8,
    generation: u8,
    account: u8,
    outcome: u8,
    first: u8,
    requested: bool,
    observed: bool,
    drains: u8,
    release_proof: u8,
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    nodes: [Node; N],
    caller_alive: bool,
    stale_callback: bool,
}
impl State {
    fn initial() -> Self {
        let nodes = std::array::from_fn(|i| Node {
            phase: if i == 6 { CREATED } else { RUNNABLE },
            owner: match i {
                2 => 1,
                3 => 2,
                _ => 0,
            },
            generation: 1,
            account: ACCOUNT[i],
            outcome: 0,
            first: 0,
            requested: false,
            observed: false,
            drains: 0,
            release_proof: 0,
        });
        Self {
            nodes,
            caller_alive: true,
            stale_callback: false,
        }
    }
    fn descendants_present(&self, parent: usize) -> bool {
        (0..N).any(|i| i != parent && descendant(i, parent) && self.nodes[i].phase != ABSENT)
    }
    fn invariant(&self) -> Result<(), &'static str> {
        for (i, p) in self.nodes.iter().enumerate() {
            if p.phase >= CLOSING && p.first == 0 {
                return Err("caller loss canceled end intent");
            }
            if (p.phase >= DRAINED || p.phase == ABSENT) && p.owner != 0 {
                return Err("free before physical departure");
            }
            if p.phase == ABSENT && p.release_proof != p.generation {
                return Err("stale callback freed successor");
            }
            if p.drains > 1 {
                return Err("double drain");
            }
            if p.first != p.outcome {
                return Err("first outcome overwritten");
            }
            if p.first != 0 && matches!(p.phase, CREATED | RUNNABLE) {
                return Err("post-seal publication");
            }
            if p.phase != ABSENT && p.account != ACCOUNT[i] {
                return Err("account escape");
            }
            if p.phase == TERMINAL && self.descendants_present(i) {
                return Err("terminal before descendant retirement");
            }
        }
        Ok(())
    }
}
fn descendant(mut child: usize, ancestor: usize) -> bool {
    while PARENT[child] != N {
        child = PARENT[child];
        if child == ancestor {
            return true;
        }
    }
    false
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mutation {
    None,
    Publish,
    Depart,
    DoubleDrain,
    Terminal,
    Account,
    Stale,
    Outcome,
    Caller,
    Reservation,
}
const MUTANTS: [Mutation; 9] = [
    Mutation::Publish,
    Mutation::Depart,
    Mutation::DoubleDrain,
    Mutation::Terminal,
    Mutation::Account,
    Mutation::Stale,
    Mutation::Outcome,
    Mutation::Caller,
    Mutation::Reservation,
];
fn successors(s: State, mutation: Mutation) -> Vec<(State, String)> {
    let mut out = Vec::new();
    if s.caller_alive {
        let mut next = s;
        next.caller_alive = false;
        if mutation == Mutation::Caller {
            for p in &mut next.nodes {
                if p.phase == CLOSING {
                    p.first = 0;
                    p.outcome = 0;
                }
            }
        }
        out.push((next, "caller-death".into()));
    }
    for target in [0, 2, 3] {
        if matches!(s.nodes[target].phase, CREATED | RUNNABLE) {
            for outcome in [1, 2] {
                let mut next = s;
                for i in 0..N {
                    if (i == target || descendant(i, target))
                        && matches!(next.nodes[i].phase, CREATED | RUNNABLE)
                    {
                        let p = &mut next.nodes[i];
                        p.phase = CLOSING;
                        p.first = outcome;
                        p.outcome = outcome;
                    }
                }
                out.push((next, format!("end({target},{outcome})")));
            }
        } else if s.nodes[target].phase == CLOSING && mutation == Mutation::Outcome {
            let mut next = s;
            next.nodes[target].outcome = 3 - next.nodes[target].first;
            out.push((next, format!("second-intent({target})")));
        }
    }
    if s.nodes[6].phase == CREATED || mutation == Mutation::Publish && s.nodes[6].phase == CLOSING {
        let mut next = s;
        next.nodes[6].phase = RUNNABLE;
        out.push((next, "publish-staged(6)".into()));
    }
    for i in 0..N {
        let p = s.nodes[i];
        if p.phase == CLOSING && p.owner != 0 {
            let mut next = s;
            if !p.requested {
                next.nodes[i].requested = true;
                out.push((next, format!("request-stop({i})")));
            } else if !p.observed {
                next.nodes[i].observed = true;
                out.push((next, format!("observe-stop({i})")));
            } else {
                next.nodes[i].owner = 0;
                out.push((next, format!("depart({i},generation={})", p.generation)));
            }
        }
        if p.phase == CLOSING && (p.owner == 0 || mutation == Mutation::Depart)
            || p.phase == DRAINED && mutation == Mutation::DoubleDrain
        {
            let mut next = s;
            next.nodes[i].phase = DRAINED;
            next.nodes[i].drains += 1;
            out.push((next, format!("drain({i})")));
        }
        if p.phase == DRAINED && (!s.descendants_present(i) || mutation == Mutation::Terminal) {
            let mut next = s;
            next.nodes[i].phase = TERMINAL;
            out.push((next, format!("terminal({i})")));
        }
        if p.phase == TERMINAL {
            let mut next = s;
            next.nodes[i].phase = ABSENT;
            next.nodes[i].release_proof = p.generation;
            out.push((next, format!("reap({i})")));
        }
    }
    if s.nodes[3].phase == ABSENT && s.nodes[3].generation == 1 && s.nodes[2].phase == RUNNABLE {
        let mut next = s;
        next.nodes[3] = Node {
            generation: 2,
            owner: 0,
            phase: RUNNABLE,
            first: 0,
            outcome: 0,
            drains: 0,
            requested: false,
            observed: false,
            release_proof: 0,
            account: if mutation == Mutation::Account { 1 } else { 0 },
        };
        out.push((next, "construct-successor(3,generation=2)".into()));
    }
    if s.nodes[3].generation == 2
        && s.nodes[3].phase == RUNNABLE
        && s.nodes[3].owner == 0
        && !s.nodes.iter().any(|p| p.owner == 2)
    {
        let mut next = s;
        next.nodes[3].owner = 2;
        out.push((next, "claim-successor(3,cpu=1)".into()));
    }
    if !s.stale_callback && s.nodes[3].generation == 2 && s.nodes[3].phase != ABSENT {
        let mut next = s;
        next.stale_callback = true;
        if mutation == Mutation::Stale {
            next.nodes[3].phase = ABSENT;
            next.nodes[3].release_proof = 1;
        }
        out.push((next, "delayed-callback(3,generation=1)".into()));
    }
    out
}
fn capacity(mutation: Mutation) -> Result<usize, String> {
    let mut states = 0;
    for a in 1..=8usize {
        for b in 1..=8usize {
            for unbound in 0..=64usize {
                let free = 64usize.saturating_sub(a + b + unbound);
                if a + b + unbound > 64 || free < (8 - a) + (8 - b) {
                    continue;
                }
                states += 1;
                let admitted = free
                    > if mutation == Mutation::Reservation {
                        8 - a
                    } else {
                        (8 - a) + (8 - b)
                    };
                if admitted && free - 1 < (8 - a) + (8 - b) {
                    return Err(format!(
                        "unbound claim stole reservation: A={a} B={b} U={unbound} free={free}"
                    ));
                }
            }
        }
    }
    Ok(states)
}
fn explore(mutation: Mutation) -> Result<(usize, usize, usize, usize), String> {
    capacity(mutation)?;
    let start = State::initial();
    let mut seen = HashMap::from([(start, 0usize)]);
    let mut records = vec![(start, 0usize, None::<(usize, String)>)];
    let mut queue = VecDeque::from([0usize]);
    let mut edges = 0;
    while let Some(index) = queue.pop_front() {
        let (state, depth, _) = records[index];
        if depth == 24 {
            continue;
        }
        for (next, action) in successors(state, mutation) {
            edges += 1;
            if let Err(reason) = next.invariant() {
                let mut trace = vec![action];
                let mut at = index;
                while let Some((parent, action)) = &records[at].2 {
                    trace.push(action.clone());
                    at = *parent;
                }
                trace.reverse();
                return Err(format!("{reason}: {}", trace.join(" -> ")));
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = seen.entry(next) {
                let id = records.len();
                entry.insert(id);
                records.push((next, depth + 1, Some((index, action))));
                queue.push_back(id);
            }
        }
    }
    let frontier = records.iter().filter(|(_, depth, _)| *depth == 24).count();
    let after_loss = records
        .iter()
        .filter(|(s, _, _)| !s.caller_alive && s.nodes[0].phase == TERMINAL)
        .count();
    Ok((seen.len(), edges, frontier, after_loss))
}
fn main() {
    let (states, edges, frontier, after_loss) =
        explore(Mutation::None).expect("production projection");
    assert!(states > 100, "explorer must exercise real transitions");
    println!(
        "MODEL depth=24 states={states} transitions={edges} depth_frontier={frontier} terminal_after_caller_loss={after_loss} capacity_states={}",
        capacity(Mutation::None).unwrap()
    );
    for mutation in MUTANTS {
        match explore(mutation) {
            Err(trace) => println!("COUNTEREXAMPLE {mutation:?}: {trace}"),
            Ok(_) => panic!("mutation {mutation:?} survived"),
        }
    }
}
