//! What a server does with a command between accepting it and telling the client how it ended,
//! driven through [`Acsi`] and [`Controls`] with pinned clocks.

#![cfg(all(feature = "server", feature = "client"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use iec61850_kit::client::Unsolicited;
use iec61850_kit::common::{Clock, Instant, Limits, ManualClock, Now, TimeQuality, UtcTime};
use iec61850_kit::proto::data::{Dbpos, Typed, Value};
use iec61850_kit::proto::mms::control::{AddCause, CommandTermination, ControlRequest};
use iec61850_kit::server::{Controls, Execution, Ied, ServerConfig, Stage};

const POS: &str = "IED1LD0/CSWI1$CO$Pos";
const STATUS: &str = "IED1LD0/CSWI1$ST$Pos$stVal";
const WALL: u32 = 1_700_000_000;
const DENIED: Result<(), i64> = Err(3);

/// The relay with its breaker's `ctlModel` set to `code`, and `extra` attributes beside it.
fn ied(code: u8, extra: &str) -> Ied {
    let xml = include_str!("fixtures/relay.icd")
        .replace(r#"<EnumVal ord="1">direct-with"#, &format!(r#"<EnumVal ord="{code}">direct-with"#))
        .replace(r#"<DA name="SBO" "#, &format!(r#"{extra}<DA name="SBO" "#));
    Ied::from_scl(&xml, None).unwrap()
}

const DIRECT: u8 = 1;
const SBO: u8 = 2;
const DIRECT_ENHANCED: u8 = 3;
const SBO_ENHANCED: u8 = 4;

fn wall(offset_secs: i64) -> UtcTime {
    UtcTime::from_unix(u32::try_from(i64::from(WALL) + offset_secs).unwrap(), 0, TimeQuality::SYNCHRONIZED)
}

fn request(t: UtcTime) -> ControlRequest {
    ControlRequest::new(Value::dbpos(Dbpos::On), 1, t)
}

/// A breaker, and what its application hook was asked.
struct Bench {
    ied: Ied,
    controls: Controls,
    clock: ManualClock,
    asked: Arc<Mutex<Vec<(u64, Stage)>>>,
}

impl Bench {
    /// A bench whose hook answers every operate with `answer`.
    fn new(ied: Ied, answer: Execution) -> Bench {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut controls = Controls::new();
        let log = Arc::clone(&asked);
        controls.on_control(Box::new(move |event| {
            log.lock().unwrap().push((event.id, event.stage));
            Ok(answer)
        }));
        Bench { ied, controls, clock: ManualClock::new(wall(0)), asked }
    }

    fn write(&mut self, client: u64, ms: u64, attribute: &str, request: &ControlRequest) -> Result<(), i64> {
        let value = if attribute == "Cancel" { request.to_cancel_value() } else { request.to_value() };
        self.controls.write(client, &mut self.ied, POS, attribute, &value, Now::new(at(ms), self.clock.now()))
    }

    fn position(&self) -> Option<Dbpos> {
        self.ied.value(STATUS).and_then(Typed::as_dbpos)
    }

    /// The terminations and refusals waiting to be sent: who gets it, and the cause of a
    /// negative one.
    fn told(&mut self) -> Vec<(u64, Option<AddCause>)> {
        self.controls
            .take_pending()
            .into_iter()
            .map(|t| match Unsolicited::from_pdu(&t.pdu, &Limits::DEFAULT) {
                Some(Unsolicited::CommandTermination(c)) => match *c {
                    CommandTermination::Positive { .. } => (t.assoc, None),
                    CommandTermination::Negative { error, .. } => (t.assoc, Some(error.add_cause)),
                },
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn last_id(&self) -> u64 {
        self.asked.lock().unwrap().last().unwrap().0
    }

    fn asked(&self) -> Vec<Stage> {
        self.asked.lock().unwrap().iter().map(|(_, s)| *s).collect()
    }
}

fn at(ms: u64) -> Instant {
    Instant::ZERO.plus_millis(ms)
}

#[test]
fn a_pending_command_claims_nothing_until_the_application_says_how_it_ended() {
    for (outcome, told) in [(Ok(()), None), (Err(AddCause::BlockedByProcess), Some(AddCause::BlockedByProcess))] {
        let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Pending);
        assert_eq!(b.write(1, 0, "Oper", &request(wall(0))), Ok(()));
        assert_eq!(b.position(), Some(Dbpos::Intermediate), "the breaker has not moved");
        assert_eq!(b.told(), []);
        let id = b.last_id();
        assert!(b.controls.complete(id, outcome));
        assert_eq!(b.told(), [(1, told)]);
        assert_eq!(b.position(), Some(Dbpos::Intermediate), "the status is the application's to commit");
        assert!(!b.controls.complete(id, Ok(())), "it ended already");
        assert_eq!(b.told(), []);
    }
}

#[test]
fn a_command_that_is_done_at_once_is_applied_and_confirmed() {
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Done);
    assert_eq!(b.write(1, 0, "Oper", &request(wall(0))), Ok(()));
    assert_eq!((b.position(), b.told()), (Some(Dbpos::On), vec![(1, None)]));
}

#[test]
fn a_command_nobody_ends_is_given_up() {
    let engineered = r#"<DA name="operTimeout" fc="CF" bType="INT32U"><Val>500</Val></DA>"#;
    for (extra, limit) in [("", 10_000), (engineered, 500)] {
        let mut b = Bench::new(ied(DIRECT_ENHANCED, extra), Execution::Pending);
        b.write(1, 0, "Oper", &request(wall(0))).unwrap();
        assert_eq!(b.controls.next_timeout(), Some(at(limit)));
        b.controls.on_timeout(&mut b.ied, at(limit - 1));
        assert_eq!(b.told(), []);
        b.controls.on_timeout(&mut b.ied, at(limit));
        assert_eq!(b.told(), [(1, Some(AddCause::TimeLimitOver))]);
        assert!(!b.controls.complete(b.last_id(), Ok(())), "too late");
    }
}

#[test]
fn an_object_carries_out_one_command_at_a_time() {
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Pending);
    b.write(1, 0, "Oper", &request(wall(0))).unwrap();
    for client in [1, 2] {
        // Enhanced security answers a refused operate with a termination.
        assert_eq!(b.write(client, 1, "Oper", &request(wall(0))), Ok(()));
        assert_eq!(b.told(), [(client, Some(AddCause::CommandAlreadyInExecution))]);
    }
    assert_eq!(b.asked(), [Stage::Operate], "the application was not asked again");
    b.controls.complete(b.last_id(), Ok(()));
    b.told();
    b.write(2, 2, "Oper", &request(wall(0))).unwrap();
    assert_eq!(b.asked().len(), 2, "the object is free again");
}

#[test]
fn a_running_command_blocks_a_select() {
    let mut b = Bench::new(ied(SBO_ENHANCED, ""), Execution::Pending);
    b.write(1, 0, "SBOw", &request(wall(0))).unwrap();
    b.write(1, 1, "Oper", &request(wall(0))).unwrap();
    assert_eq!(b.write(2, 2, "SBOw", &request(wall(0))), DENIED);
    assert_eq!(b.told(), [(2, Some(AddCause::CommandAlreadyInExecution))]);

    let mut b = Bench::new(ied(SBO, ""), Execution::Pending);
    let now = Now::new(at(0), wall(0));
    assert_eq!(b.controls.select(1, &b.ied, POS, now).as_str(), Some(POS));
    b.write(1, 1, "Oper", &request(wall(0))).unwrap();
    assert_eq!(b.controls.select(2, &b.ied, POS, now).as_str(), Some(""));
}

#[test]
fn a_running_command_is_cancelled_by_its_own_client() {
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Pending);
    b.write(1, 0, "Oper", &request(wall(0))).unwrap();
    let id = b.last_id();
    assert_eq!(b.write(2, 1, "Cancel", &request(wall(0))), DENIED);
    assert_eq!(b.told(), [(2, Some(AddCause::ObjectNotSelected))]);
    assert_eq!(b.asked(), [Stage::Operate], "somebody else's Cancel does not reach the application");
    assert_eq!(b.write(1, 2, "Cancel", &request(wall(0))), Ok(()));
    assert_eq!(b.last_id(), id, "the application learns which command to stop");
    assert_eq!(b.told(), [(1, Some(AddCause::AbortionByCancel))]);
    assert!(!b.controls.complete(id, Ok(())));
}

#[test]
fn a_running_command_outlives_its_association() {
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Pending);
    b.write(1, 0, "Oper", &request(wall(0))).unwrap();
    b.controls.on_association_closed(1);
    b.write(2, 1, "Oper", &request(wall(0))).unwrap();
    assert_eq!(b.told(), [(2, Some(AddCause::CommandAlreadyInExecution))], "the breaker is still moving");
}

#[test]
fn a_normal_security_command_has_no_termination() {
    let mut b = Bench::new(ied(DIRECT, ""), Execution::Pending);
    b.write(1, 0, "Oper", &request(wall(0))).unwrap();
    assert!(b.controls.complete(b.last_id(), Ok(())));
    assert_eq!(b.told(), []);
}

#[test]
fn a_selection_is_held_as_long_as_the_model_says() {
    let mut b = Bench::new(ied(SBO_ENHANCED, r#"<DA name="sboTimeout" fc="CF" bType="INT32U"><Val>200</Val></DA>"#), Execution::Done);
    b.write(1, 0, "SBOw", &request(wall(0))).unwrap();
    assert_eq!(b.controls.next_timeout(), Some(at(200)));
    b.write(1, 200, "Oper", &request(wall(0))).unwrap();
    assert_eq!(b.told(), [(1, Some(AddCause::ObjectNotSelected))]);
}

// ---- the age of a command -------------------------------------------------------------

const LIMIT: Duration = Duration::from_secs(5);

/// What the client is told about an `Oper` with this request, or `None` when it ran.
fn operate(limit: Option<Duration>, clock: UtcTime, request: &ControlRequest) -> Option<AddCause> {
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Done);
    b.controls.set_max_command_age(limit);
    b.clock.set(clock);
    assert_eq!(b.write(1, 0, "Oper", request), Ok(()));
    let told = b.told();
    assert_eq!(told.len(), 1);
    let ran = told[0].1.is_none();
    assert_eq!(b.asked().is_empty(), !ran, "a refused command does not reach the application");
    assert_eq!(b.position() == Some(Dbpos::On), ran);
    told[0].1
}

#[test]
fn the_age_of_a_command_is_not_looked_at_by_default() {
    assert_eq!(ServerConfig::default().max_command_age, None);
    let failed = TimeQuality { clock_failure: true, ..TimeQuality::UNSYNCHRONIZED };
    for t in [wall(-48 * 3600), wall(48 * 3600), UtcTime { quality: failed, ..wall(0) }] {
        assert_eq!(operate(None, wall(0), &request(t)), None);
    }
}

#[test]
fn a_command_outside_the_age_limit_is_refused_and_one_at_the_limit_is_not() {
    let late = Some(AddCause::TimeLimitOver);
    for (offset, told) in [(0, None), (-5, None), (5, None), (-6, late), (6, late)] {
        assert_eq!(operate(Some(LIMIT), wall(0), &request(wall(offset))), told, "{offset} s");
    }
}

#[test]
fn a_command_whose_age_cannot_be_judged_is_refused() {
    let failed = TimeQuality { clock_failure: true, ..TimeQuality::SYNCHRONIZED };
    for quality in [TimeQuality::UNSYNCHRONIZED, failed] {
        let doubtful = UtcTime { quality, ..wall(0) };
        assert_eq!(operate(Some(LIMIT), wall(0), &request(doubtful)), Some(AddCause::TimeLimitOver), "the client's clock");
        assert_eq!(operate(Some(LIMIT), doubtful, &request(wall(0))), Some(AddCause::TimeLimitOver), "the server's clock");
    }
}

#[test]
fn an_activation_time_that_passed_too_long_ago_is_refused_only_with_a_limit() {
    let past = |secs: i64| ControlRequest { oper_tm: Some(wall(-secs)), ..request(wall(0)) };
    assert_eq!(operate(None, wall(0), &past(3600)), None);
    assert_eq!(operate(Some(LIMIT), wall(0), &past(5)), None);
    assert_eq!(operate(Some(LIMIT), wall(0), &past(6)), Some(AddCause::TimeLimitOver));
    // One in the future is what a time-activated command is for, however far ahead.
    let mut b = Bench::new(ied(DIRECT_ENHANCED, ""), Execution::Done);
    b.controls.set_max_command_age(Some(LIMIT));
    b.write(1, 0, "Oper", &past(-3600)).unwrap();
    assert_eq!(b.told(), []);
    b.controls.on_timeout(&mut b.ied, at(3_600_000));
    assert_eq!((b.told(), b.position()), (vec![(1, None)], Some(Dbpos::On)));
}

#[test]
fn a_late_select_is_refused_and_a_late_cancel_is_honoured() {
    let mut b = Bench::new(ied(SBO_ENHANCED, ""), Execution::Done);
    b.controls.set_max_command_age(Some(LIMIT));
    assert_eq!(b.write(1, 0, "SBOw", &request(wall(-6))), DENIED);
    assert_eq!(b.told(), [(1, Some(AddCause::TimeLimitOver))]);
    assert_eq!(b.asked(), []);
    b.write(1, 1, "SBOw", &request(wall(0))).unwrap();
    assert_eq!(b.write(1, 2, "Cancel", &request(wall(-6))), Ok(()));
    assert_eq!(b.write(2, 3, "SBOw", &request(wall(0))), Ok(()), "the object is free");
}
