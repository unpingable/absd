use super::*;

struct Fake { id: u64, incarnation: u32, class: Option<Class>, ending: bool, request: Option<Request>, answer: Option<(String, u32)>, reclaimed: usize }
impl Fake { fn new(id: u64, class: Option<Class>) -> Self { Fake { id, incarnation: 0x1000 + id as u32, class, ending: false, request: None, answer: None, reclaimed: 0 } } }
impl Managed for Fake {
    fn id(&self) -> u64 { self.id }
    fn incarnation(&self) -> u32 { self.incarnation }
    fn class(&self) -> Option<Class> { self.class }
    fn ending(&self) -> bool { self.ending }
    fn describe(&mut self, _: Instant) -> String { format!("{} {:08x} {:?}", self.id, self.incarnation, self.class) }
    fn take_request(&mut self) -> Option<Request> { self.request.take() }
    fn answer(&mut self, text: String, code: u32) { assert!(self.answer.is_none(), "answered twice"); self.answer = Some((text, code)); }
    fn reclaim(&mut self) { self.reclaimed += 1; self.ending = true; }
}
fn census() -> Census { Census { max_connections: 4, starts: "idle".into(), endings: 0 } }
fn run(fakes: &mut [Fake]) { let mut views: Vec<&mut dyn Managed> = fakes.iter_mut().map(|f| f as &mut dyn Managed).collect(); serve(&mut views, &census(), Instant::now()); }

#[test]
fn words_parse_exactly_and_anything_else_gets_usage() {
    assert_eq!(parse("status"), Ok(Request::Status));
    assert_eq!(parse(" sessions "), Ok(Request::Sessions));
    assert_eq!(parse("reclaim 7 0000100a"), Ok(Request::Reclaim { id: 7, incarnation: 0x100a }));
    for bad in ["", "sh", "status now", "reclaim 7", "reclaim x 1", "reclaim 7 zz", "halt"] { assert!(parse(bad).is_err(), "{bad:?}"); }
}

#[test]
fn status_and_sessions_count_by_class_and_list_every_connection() {
    let mut fakes = vec![Fake::new(1, Some(Class::Management)), Fake::new(2, Some(Class::Ordinary)), Fake::new(3, None)];
    fakes[0].request = Some(Request::Status); run(&mut fakes);
    let (text, code) = fakes[0].answer.take().unwrap();
    assert_eq!(code, 0); assert!(text.starts_with("ordinary 1/4 management 1/1 pre-auth 1 sockets 3/5\n"), "{text}");
    fakes[0].request = Some(Request::Sessions); run(&mut fakes);
    let (text, _) = fakes[0].answer.take().unwrap();
    for id in ["1 00001001", "2 00001002", "3 00001003"] { assert!(text.contains(id), "{text}"); }
}

#[test]
fn reclaim_ends_only_the_exact_ordinary_incarnation() {
    let mut fakes = vec![Fake::new(1, Some(Class::Management)), Fake::new(2, Some(Class::Ordinary)), Fake::new(3, Some(Class::Management)), Fake::new(4, None)];
    for (request, want_code, want) in [
        (Request::Reclaim { id: 9, incarnation: 0 }, 1, "no session 9"),
        (Request::Reclaim { id: 2, incarnation: 0x1003 }, 1, "is not incarnation"),
        (Request::Reclaim { id: 1, incarnation: 0x1001 }, 1, "this management session"),
        (Request::Reclaim { id: 3, incarnation: 0x1003 }, 1, "a management session"),
    ] {
        fakes[0].request = Some(request); run(&mut fakes);
        let (text, code) = fakes[0].answer.take().unwrap();
        assert_eq!(code, want_code); assert!(text.contains(want), "{text}");
    }
    assert!(fakes.iter().all(|f| f.reclaimed == 0), "a refused reclaim ended something");
    fakes[0].request = Some(Request::Reclaim { id: 2, incarnation: 0x1002 }); run(&mut fakes);
    let (text, code) = fakes[0].answer.take().unwrap();
    assert_eq!(code, 0); assert!(text.contains("end requested") && !text.contains("reclaimed"), "{text}");
    assert_eq!(fakes[1].reclaimed, 1);
    fakes[0].request = Some(Request::Reclaim { id: 2, incarnation: 0x1002 }); run(&mut fakes);
    assert!(fakes[0].answer.take().unwrap().0.contains("already ending")); assert_eq!(fakes[1].reclaimed, 1);
    fakes[0].request = Some(Request::Reclaim { id: 4, incarnation: 0x1004 }); run(&mut fakes);
    assert_eq!(fakes[3].reclaimed, 1, "a wedged pre-auth connection can be reclaimed");
}

#[test]
fn only_a_management_session_is_answered() {
    let mut fakes = vec![Fake::new(1, Some(Class::Ordinary)), Fake::new(2, Some(Class::Ordinary))];
    fakes[0].request = Some(Request::Reclaim { id: 2, incarnation: 0x1002 }); run(&mut fakes);
    let (text, code) = fakes[0].answer.take().unwrap();
    assert_eq!(code, 1); assert!(text.contains("not a management session")); assert_eq!(fakes[1].reclaimed, 0);
}

// lane fsd-release-20261120: `fsd-rebind` reaches only the start owner, and
// only from a management session.
#[test]
fn fsd_rebind_is_a_management_word_answered_by_the_start_owner() {
    assert_eq!(parse("fsd-rebind"), Ok(Request::FsdRebind));
    assert!(parse("fsd-rebind now").is_err());
    let mut fakes = [Fake::new(1, Some(Class::Management)), Fake::new(2, Some(Class::Ordinary))];
    fakes[0].request = Some(Request::FsdRebind); fakes[1].request = Some(Request::FsdRebind);
    let mut calls = 0;
    {
        let mut views: Vec<&mut dyn Managed> = fakes.iter_mut().map(|f| f as &mut dyn Managed).collect();
        serve_with(&mut views, &census(), Instant::now(), &mut || { calls += 1; ("fsd-rebind: done\n".into(), 0) });
    }
    assert_eq!(calls, 1, "only the management session's request reached the owner");
    assert_eq!(fakes[0].answer, Some(("fsd-rebind: done\n".into(), 0)));
    assert_eq!(fakes[1].answer.as_ref().map(|a| a.1), Some(1));
    // Without an owner wired in, it is refused, never silently accepted.
    let mut fake = [Fake::new(1, Some(Class::Management))]; fake[0].request = Some(Request::FsdRebind); run(&mut fake);
    assert_eq!(fake[0].answer.as_ref().map(|a| a.1), Some(1));
}
