use super::*;
use std::collections::VecDeque;

const MAX: usize = 4;
fn view(class: Option<Class>, secs: u64) -> View { View { class, age: Duration::from_secs(secs), refused: false } }
fn refused(secs: u64) -> View { View { class: Some(Class::Ordinary), age: Duration::from_secs(secs), refused: true } }

#[test]
fn ordinary_sessions_never_take_the_management_socket() {
    let ordinary: Vec<View> = (0..MAX).map(|_| view(Some(Class::Ordinary), 60)).collect();
    assert_eq!(admit(&ordinary, MAX), Admit::Accept, "the fifth socket is free for pre-auth");
    assert_eq!(authenticated(&ordinary, Class::Ordinary, MAX), Verdict::OrdinaryFull);
    assert_eq!(authenticated(&ordinary, Class::Management, MAX), Verdict::Keep);
    let mut full = ordinary.clone(); full.push(view(Some(Class::Management), 1));
    assert_eq!(admit(&full, MAX), Admit::Refuse, "every socket authenticated");
    assert_eq!(authenticated(&full, Class::Management, MAX), Verdict::ManagementFull);
    assert_eq!(authenticated(&ordinary[..3], Class::Ordinary, MAX), Verdict::Keep);
}

#[test]
fn a_preauth_connection_keeps_its_socket_for_the_allowance_then_yields_oldest_first() {
    let mut live: Vec<View> = (0..MAX).map(|_| view(Some(Class::Ordinary), 60)).collect();
    live.push(view(None, 4));
    assert_eq!(admit(&live, MAX), Admit::Wait, "a young pre-auth connection is not evicted");
    live[MAX] = view(None, 5);
    assert_eq!(admit(&live, MAX), Admit::Evict(MAX));
    let mut mixed: Vec<View> = vec![view(None, 9), view(None, 30), view(None, 2), view(Some(Class::Ordinary), 99), view(None, 6)];
    assert_eq!(admit(&mixed, MAX), Admit::Evict(1), "oldest eligible pre-auth first");
    mixed[1] = view(Some(Class::Management), 30);
    assert_eq!(admit(&mixed, MAX), Admit::Evict(0));
}

/// A flood of pre-auth connections that never authenticate, and ordinary
/// clients that authenticate while ordinary capacity is full, arriving
/// every 100 ms into a 4-entry listener backlog. An administrator queued
/// behind them is admitted within the declared bound and authenticates.
#[test]
// Indexed: each connection's verdict reads every other connection's view.
#[allow(clippy::needless_range_loop)]
fn a_preauth_and_ordinary_flood_does_not_starve_a_management_login() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Who { Stall, Ordinary, Admin }
    struct Live { who: Who, class: Option<Class>, since: u64, refused_at: Option<u64> }
    let step = 100; // ms
    let auth_ms = 1_000; // a client's handshake and signature
    let mut live: Vec<Live> = (0..MAX).map(|_| Live { who: Who::Ordinary, class: Some(Class::Ordinary), since: 0, refused_at: None }).collect();
    let mut backlog: VecDeque<(Who, u64)> = VecDeque::new();
    let backlog_limit = 4;
    let mut admin_queued = None; let mut admin_admitted = None; let mut admin_authenticated = None;
    for tick in 0..2_000u64 {
        let now = tick * step;
        // Arrivals: the flood keeps the backlog full; the admin joins once at 10 s.
        // (A backlog entry, not a dropped SYN: the first free entry after 10 s.)
        if now >= 10_000 && admin_queued.is_none() && backlog.len() < backlog_limit { backlog.push_back((Who::Admin, now)); admin_queued = Some(now); }
        while backlog.len() < backlog_limit { backlog.push_back((if tick % 2 == 0 { Who::Stall } else { Who::Ordinary }, now)); }
        // Authentication completes after auth_ms for every client except a staller.
        let views: Vec<View> = live.iter().map(|l| View { class: l.class, age: Duration::from_millis(now - l.since), refused: l.refused_at.is_some() }).collect();
        let ended = vec![false; live.len()];
        for index in 0..live.len() {
            if live[index].class.is_none() && live[index].who != Who::Stall && now - live[index].since >= auth_ms {
                let class = if live[index].who == Who::Admin { Class::Management } else { Class::Ordinary };
                let others: Vec<View> = views.iter().enumerate().filter(|(i, v)| *i != index && !ended[*i] && !v.refused).map(|(_, v)| *v).collect();
                live[index].class = Some(class);
                match authenticated(&others, class, MAX) {
                    Verdict::Keep => { if live[index].who == Who::Admin { admin_authenticated = Some(now); } }
                    // Refused at capacity: the socket is kept for the real
                    // 5 s linger unless an arrival takes it.
                    _ => live[index].refused_at = Some(now),
                }
            }
        }
        let mut index = 0; live.retain(|l| { let keep = !ended[index] && l.refused_at.is_none_or(|at| now - at < 5_000); index += 1; keep });
        // One accept decision per pass, as the native loop makes.
        let views: Vec<View> = live.iter().map(|l| View { class: l.class, age: Duration::from_millis(now - l.since), refused: l.refused_at.is_some() }).collect();
        match admit(&views, MAX) {
            Admit::Accept | Admit::Evict(_) => {
                if let Admit::Evict(victim) = admit(&views, MAX) {
                    assert_ne!(live[victim].who, Who::Admin, "the administrator was evicted inside its allowance");
                    live.remove(victim);
                }
                let (who, _) = backlog.pop_front().unwrap();
                if who == Who::Admin { admin_admitted = Some(now); }
                live.push(Live { who, class: None, since: now, refused_at: None });
            }
            Admit::Wait => {}
            Admit::Refuse => { backlog.pop_front(); }
        }
        assert!(live.len() <= sockets(MAX));
        assert!(live.iter().filter(|l| l.class == Some(Class::Ordinary) && l.refused_at.is_none()).count() <= MAX);
        if admin_authenticated.is_some() { break; }
    }
    let (queued, admitted, authenticated) = (admin_queued.unwrap(), admin_admitted.expect("administrator never admitted"), admin_authenticated.expect("administrator never authenticated"));
    let bound = backlog_limit as u64 * HANDSHAKE_ALLOWANCE.as_millis() as u64 + step;
    assert!(admitted - queued <= bound, "admitted after {} ms, bound {bound}", admitted - queued);
    assert!(authenticated - admitted <= auth_ms + step);
}

#[test]
fn the_ledger_admits_four_ordinary_and_one_management_and_releases_on_end() {
    let mut ledger = Ledger::new(MAX);
    for id in 1..=4 { assert_eq!(ledger.claim(id, Class::Ordinary), Verdict::Keep); }
    assert_eq!(ledger.claim(5, Class::Ordinary), Verdict::OrdinaryFull, "a fifth ordinary session");
    assert_eq!(ledger.claim(6, Class::Management), Verdict::Keep, "management is not taken by ordinary sessions");
    assert_eq!(ledger.claim(7, Class::Management), Verdict::ManagementFull);
    assert_eq!((ledger.holding(Class::Ordinary), ledger.holding(Class::Management)), (4, 1));
    ledger.release(2);
    assert_eq!(ledger.claim(5, Class::Ordinary), Verdict::Keep, "a released ordinary slot is reusable");
    assert_eq!(ledger.claim(5, Class::Ordinary), Verdict::Keep); assert_eq!(ledger.holding(Class::Ordinary), 4, "a repeated claim is not double-counted");
}

#[test]
fn a_source_at_its_limit_replaces_only_its_own_expired_preauth_connection() {
    assert_eq!(source_victim(&[view(None, 9)], 2), None, "under the limit nothing is replaced");
    assert_eq!(source_victim(&[view(None, 4), view(None, 3)], 2), None, "both still inside their allowance");
    assert_eq!(source_victim(&[view(None, 4), view(None, 7), view(None, 6)], 2), Some(1));
}


#[test]
fn a_login_refused_at_capacity_yields_its_socket_at_once() {
    let mut live: Vec<View> = (0..MAX).map(|_| view(Some(Class::Ordinary), 60)).collect();
    live.push(refused(0));
    assert_eq!(admit(&live, MAX), Admit::Evict(MAX), "a capacity-refused login holds the protected socket");
    live.push(view(None, 9));
    assert_eq!(admit(&live, MAX), Admit::Evict(MAX), "the refused login yields before any pre-auth connection");
}

#[test]
fn one_arrival_evicts_at_most_one_connection() {
    assert_eq!(one_victim(Some(3), Some(3)), Some(3));
    assert_eq!(one_victim(Some(3), Some(5)), Some(5), "the source's own connection frees the socket the arrival needs");
    assert_eq!(one_victim(Some(3), None), Some(3));
    assert_eq!(one_victim(None, Some(5)), Some(5));
    assert_eq!(one_victim(None, None), None);
}

/// Four ordinary sessions, and ordinary clients that authenticate over
/// capacity again and again on the fifth socket (each kept for the real
/// capacity linger unless an arrival takes its socket). The administrator
/// still authenticates within the bound.
#[test]
fn cycling_over_capacity_ordinary_logins_do_not_starve_a_management_login() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Who { Ordinary, Admin }
    struct Live { who: Who, class: Option<Class>, refused_at: Option<u64>, since: u64 }
    let (step, auth_ms, linger_ms) = (100u64, 1_000u64, 5_000u64);
    let mut ledger = Ledger::new(MAX);
    let mut live: Vec<Live> = (0..MAX as u64).map(|id| { ledger.claim(id, Class::Ordinary); Live { who: Who::Ordinary, class: Some(Class::Ordinary), refused_at: None, since: 0 } }).collect();
    let mut backlog: VecDeque<Who> = VecDeque::new();
    let (mut queued, mut admitted, mut authenticated) = (None, None, None);
    for tick in 0..3_000u64 {
        let now = tick * step;
        if now >= 10_000 && queued.is_none() && backlog.len() < 4 { backlog.push_back(Who::Admin); queued = Some(now); }
        while backlog.len() < 4 { backlog.push_back(Who::Ordinary); }
        for (index, l) in live.iter_mut().enumerate() {
            if l.class.is_none() && now - l.since >= auth_ms {
                let class = if l.who == Who::Admin { Class::Management } else { Class::Ordinary };
                l.class = Some(class);
                if ledger.claim(1_000 + index as u64 + tick * 10, class) != Verdict::Keep { l.refused_at = Some(now); }
                else if l.who == Who::Admin { authenticated = Some(now); }
            }
        }
        live.retain(|l| l.refused_at.is_none_or(|at| now - at < linger_ms));
        let views: Vec<View> = live.iter().map(|l| View { class: l.class, age: Duration::from_millis(now - l.since), refused: l.refused_at.is_some() }).collect();
        match admit(&views, MAX) {
            decision @ (Admit::Accept | Admit::Evict(_)) => {
                if let Admit::Evict(victim) = decision { assert_ne!(live[victim].who, Who::Admin, "the administrator was evicted"); live.remove(victim); }
                let who = backlog.pop_front().unwrap();
                if who == Who::Admin { admitted = Some(now); }
                live.push(Live { who, class: None, refused_at: None, since: now });
            }
            Admit::Wait => {}
            Admit::Refuse => { backlog.pop_front(); }
        }
        assert!(live.len() <= sockets(MAX));
        if authenticated.is_some() { break; }
    }
    let (queued, admitted, authenticated) = (queued.unwrap(), admitted.expect("administrator never admitted"), authenticated.expect("administrator never authenticated"));
    let bound = 4 * HANDSHAKE_ALLOWANCE.as_millis() as u64 + step;
    assert!(admitted - queued <= bound, "admitted after {} ms, bound {bound}", admitted - queued);
    assert!(authenticated - admitted <= auth_ms + step);
}
