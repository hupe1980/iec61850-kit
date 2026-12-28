//! What an MMS association must survive: a peer that skips the handshake, floods, stalls,
//! hangs up at the wrong moment, or answers a different question from the one asked.
#![cfg(all(feature = "client", feature = "server", feature = "scl"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant as StdInstant};

use iec61850_kit::client::{Backoff, Client, ClientConfig};
use iec61850_kit::common::{ControlModel, Instant, Limits, OptFlds, UtcTime};
use iec61850_kit::proto::data::{DataView, Dbpos, Typed, Value};
use iec61850_kit::proto::mms::association::{Association, AssociationConfig, AssociationEvent, State};
use iec61850_kit::proto::mms::control::ControlRequest;
use iec61850_kit::proto::mms::report::{Report, ReportEntry};
use iec61850_kit::proto::mms::{
    AccessResult, ConfirmedRequest, ConfirmedResponse, Mms, ObjectName, Unconfirmed, VariableAccess, VariableSpecification, WriteResult,
};
use iec61850_kit::proto::osi::{
    cotp::Tpdu,
    presentation::{Pdv, Ppdu},
    session::Spdu,
    tpkt,
};
use iec61850_kit::server::{Ied, Server, ServerConfig, ServerHandle};
use iec61850_kit::{Error, Fc};

const RELAY: &str = include_str!("fixtures/relay.icd");

/// One MMS PDU in all the layers under it, as a peer that skips the state machine sends it.
fn wrap(mms: &[u8]) -> Vec<u8> {
    let ppdu = Ppdu::UserData(vec![Pdv::single(3, mms)]).to_vec().unwrap();
    let mut spdu = Vec::new();
    Spdu::DataTransfer(&ppdu).write(&mut spdu).unwrap();
    let mut tpdu = Vec::new();
    Tpdu::Data { eot: true, payload: &spdu }.write(&mut tpdu).unwrap();
    let mut out = tpkt::header(tpdu.len()).unwrap().to_vec();
    out.extend(tpdu);
    out
}

fn serve(cfg: &ServerConfig) -> (String, ServerHandle) {
    let server = Server::bind_with("127.0.0.1:0", Ied::from_scl(RELAY, Some("IED1")).unwrap(), cfg).unwrap();
    let (addr, handle) = (server.local_addr().unwrap().to_string(), server.handle());
    std::thread::spawn(move || server.run());
    (addr, handle)
}

/// A server whose handshake is the crate's and whose every answer is `answer`'s; it hangs up
/// when that returns `false`.
fn scripted(answer: impl Fn(&mut Association, i64, &[u8]) -> bool + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut a = Association::server(AssociationConfig::default());
        let mut buf = vec![0; 65_536];
        loop {
            let n = match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            a.on_bytes(Instant::ZERO, &buf[..n]);
            let mut stay = true;
            while let Some(event) = a.poll_event() {
                if let AssociationEvent::Request { invoke_id, pdu } = event {
                    stay &= answer(&mut a, invoke_id, &pdu);
                }
            }
            let mut out = Vec::new();
            while let Some(packet) = a.poll_transmit() {
                out.extend_from_slice(packet);
            }
            let _ = stream.write_all(&out);
            if !stay {
                return;
            }
        }
    });
    addr
}

/// Accept one client, complete its handshake, and hand over the socket.
fn associated(then: impl FnOnce(TcpStream) + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut a = Association::server(AssociationConfig::default());
        let mut buf = [0; 4096];
        while !a.is_established() {
            let n = stream.read(&mut buf).unwrap();
            a.on_bytes(Instant::ZERO, &buf[..n]);
            while let Some(packet) = a.poll_transmit() {
                stream.write_all(packet).unwrap();
            }
        }
        then(stream);
    });
    addr
}

fn pair(client: AssociationConfig, server: AssociationConfig) -> (Association, Association) {
    let (mut c, mut s) = (Association::client(client), Association::server(server));
    c.start(Instant::ZERO).unwrap();
    exchange(&mut c, &mut s);
    (c, s)
}

fn exchange(a: &mut Association, b: &mut Association) {
    for _ in 0..16 {
        while let Some(packet) = a.poll_transmit() {
            let packet = packet.to_vec();
            b.on_bytes(Instant::ZERO, &packet);
        }
        while let Some(packet) = b.poll_transmit() {
            let packet = packet.to_vec();
            a.on_bytes(Instant::ZERO, &packet);
        }
    }
}

fn report(seq_num: u32) -> Vec<u8> {
    let report = Report {
        rpt_id: "IED1LD0/LLN0$BR$brcb01".into(),
        opt_flds: OptFlds::NONE.with_sequence_number(true),
        seq_num: Some(seq_num),
        time_of_entry: None,
        data_set: None,
        buf_ovfl: None,
        entry_id: None,
        conf_rev: None,
        sub_seq_num: None,
        more_segments_follow: false,
        inclusion: (7, vec![0x80]),
        entries: vec![ReportEntry { index: 0, reference: None, value: Value::Boolean(true), reason: None }],
    };
    let encoded: Vec<Vec<u8>> = report.to_values().unwrap().iter().map(|v| Value::encode_all(std::slice::from_ref(v)).unwrap()).collect();
    let results = encoded.iter().map(|b| AccessResult::Success(iec61850_kit::ber::Cursor::new(b).next_required().unwrap())).collect();
    Mms::Unconfirmed(Unconfirmed::InformationReport { access: VariableAccess::VariableListName(ObjectName::VmdSpecific("RPT")), results }).to_vec().unwrap()
}

/// A positive command termination: the `Oper` value, echoed under `item`.
fn terminate(a: &mut Association, item: &str, oper: &Value) {
    let encoded = Value::encode_all(std::slice::from_ref(oper)).unwrap();
    let element = iec61850_kit::ber::Cursor::new(&encoded).next_required().unwrap();
    let access = VariableAccess::ListOfVariable(vec![VariableSpecification::Name(ObjectName::DomainSpecific { domain: "LD0", item })]);
    a.send(&Mms::Unconfirmed(Unconfirmed::InformationReport { access, results: vec![AccessResult::Success(element)] })).unwrap();
}

fn written(pdu: &[u8]) -> Option<Value> {
    match Mms::parse(pdu, &Limits::DEFAULT).unwrap() {
        Mms::ConfirmedRequest { service: ConfirmedRequest::Write { values, .. }, .. } => {
            Some(DataView::from_tlv(values[0]).unwrap().to_owned(&Limits::DEFAULT).unwrap())
        }
        _ => None,
    }
}

fn with_request_timeout(ms: u64) -> ClientConfig {
    ClientConfig { association: AssociationConfig { request_timeout_ms: ms, ..AssociationConfig::default() }, ..ClientConfig::default() }
}

#[test]
fn a_command_sent_without_associating_is_not_executed() {
    let association = AssociationConfig { password: Some("s3cret".into()), ..AssociationConfig::default() };
    let (addr, ied) = serve(&ServerConfig { association, ..ServerConfig::default() });
    let position = || ied.read("IED1LD0/CSWI1$ST$Pos$stVal");
    let before = position();
    assert_ne!(before.as_ref().and_then(Value::as_dbpos), Some(Dbpos::On));

    let oper = ControlRequest::new(Value::dbpos(Dbpos::On), 1, UtcTime::default()).to_value();
    let encoded = Value::encode_all(&[oper]).unwrap();
    let element = iec61850_kit::ber::Cursor::new(&encoded).next_required().unwrap();
    let name = ObjectName::DomainSpecific { domain: "IED1LD0", item: "CSWI1$CO$Pos$Oper" };
    let service = ConfirmedRequest::Write { access: VariableAccess::ListOfVariable(vec![VariableSpecification::Name(name)]), values: vec![element] };
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(&wrap(&Mms::ConfirmedRequest { invoke_id: 1, service }.to_vec().unwrap())).unwrap();

    // The server hangs up; once it has, whatever it was going to do is done.
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert_eq!(position(), before);
}

#[test]
fn a_connect_request_is_taken_once_and_cannot_renew_the_handshake_deadline() {
    let mut c = Association::client(AssociationConfig::default());
    c.start(Instant::ZERO).unwrap();
    let cr = c.poll_transmit().unwrap().to_vec();

    let mut s = Association::server(AssociationConfig::default());
    for i in 0..10 {
        let now = Instant::ZERO.plus_millis(i * 9_000);
        s.on_timeout(now);
        s.on_bytes(now, &cr);
    }
    assert_eq!(s.state(), State::Closed);
}

#[test]
fn a_silent_connection_expires_before_any_connect_request() {
    let mut s = Association::server(AssociationConfig::default());
    s.on_timeout(Instant::ZERO);
    let deadline = s.next_timeout().expect("the handshake has a deadline from the start");
    s.on_timeout(deadline);
    assert_eq!(s.state(), State::Closed);
}

#[test]
fn both_ends_hold_the_smaller_pdu_size() {
    let cfg = |max_pdu| AssociationConfig { max_pdu, ..AssociationConfig::default() };
    let (c, s) = pair(cfg(1_000_000), cfg(16_000));
    assert_eq!((c.negotiated().unwrap().max_pdu, s.negotiated().unwrap().max_pdu), (16_000, 16_000));
}

#[test]
fn a_pdu_size_too_small_for_an_answer_refuses_the_association() {
    for stated in [0, 1, 127] {
        let tiny = AssociationConfig { max_pdu: stated, ..AssociationConfig::default() };
        let (c, s) = pair(tiny, AssociationConfig::default());
        assert!(!c.is_established() && !s.is_established(), "{stated}");
    }
    let (c, _) = pair(AssociationConfig { max_pdu: 128, ..AssociationConfig::default() }, AssociationConfig::default());
    assert!(c.is_established());
}

#[test]
fn a_budget_of_no_requests_still_allows_one() {
    let (mut c, _) = pair(AssociationConfig { max_outstanding: 0, ..AssociationConfig::default() }, AssociationConfig::default());
    assert!(c.call(Instant::ZERO, &ConfirmedRequest::Identify).is_ok());
}

#[test]
fn a_burst_of_reports_does_not_push_out_the_answer() {
    let (mut c, mut s) = pair(AssociationConfig::default(), AssociationConfig::default());
    while c.poll_event().is_some() {}
    let id = c.call(Instant::ZERO, &ConfirmedRequest::Identify).unwrap();
    exchange(&mut c, &mut s);
    s.respond(id, &ConfirmedResponse::Identify { vendor: "a", model: "b", revision: "c" }).unwrap();
    let mut wire = s.poll_transmit().unwrap().to_vec();
    for i in 0..500 {
        wire.extend(wrap(&report(i)));
    }
    c.on_bytes(Instant::ZERO, &wire);
    let (mut answers, mut reports) = (0, 0);
    while let Some(event) = c.poll_event() {
        match event {
            AssociationEvent::Response { .. } => answers += 1,
            AssociationEvent::Unconfirmed { .. } => reports += 1,
            _ => {}
        }
    }
    assert_eq!((answers, reports), (1, 500));
}

#[test]
fn a_request_that_does_not_decode_is_rejected_rather_than_ignored() {
    let (mut c, mut s) = pair(AssociationConfig::default(), AssociationConfig::default());
    while c.poll_event().is_some() {}
    let id = c.call(Instant::ZERO, &ConfirmedRequest::Identify).unwrap();
    while c.poll_transmit().is_some() {}
    // An empty `Read`, under the number the client is waiting for.
    let garbled = wrap(&[0xA0, 0x05, 0x02, 0x01, u8::try_from(id).unwrap(), 0xA4, 0x00]);
    s.on_bytes(Instant::ZERO, &garbled);
    exchange(&mut s, &mut c);
    assert!(matches!(c.poll_event(), Some(AssociationEvent::Rejected { invoke_id: Some(n), .. }) if n == id));
}

#[test]
fn reports_kept_during_a_call_are_bounded_and_the_loss_is_counted() {
    let addr = associated(|mut stream| {
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        for i in 0..100 {
            stream.write_all(&wrap(&report(i))).unwrap();
        }
        std::thread::sleep(Duration::from_secs(2));
    });
    let mut c = Client::connect_with(&addr, &ClientConfig { unsolicited_capacity: 10, ..with_request_timeout(500) }).unwrap();
    assert!(c.identify().is_err(), "nothing answers it");
    assert_eq!((c.buffered_unsolicited(), c.unsolicited_dropped()), (10, 90));
    assert_eq!(c.next_report(Duration::ZERO).unwrap().unwrap().seq_num, Some(90));
}

#[test]
fn an_unanswered_call_gives_its_slot_back_even_while_reports_keep_coming() {
    let addr = associated(|mut stream| {
        let frame = wrap(&report(1));
        while stream.write_all(&frame).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let mut cfg = with_request_timeout(50);
    cfg.association.max_outstanding = 2;
    let mut c = Client::connect_with(&addr, &cfg).unwrap();
    for i in 0..5 {
        let e = c.identify().unwrap_err();
        assert!(matches!(&e, Error::Io(m) if m.contains("timed out")), "call {i}: {e:?}");
    }
}

#[test]
fn waiting_on_a_dead_association_is_an_error_rather_than_a_quiet_nothing() {
    let addr = scripted(|_, _, _| false);
    let mut c = Client::connect(&addr).unwrap();
    assert!(c.identify().is_err());
    assert!(c.next_report(Duration::from_secs(5)).is_err());
    assert!(c.next_termination(Duration::from_secs(5)).is_err());
}

#[test]
fn an_answer_followed_by_a_hang_up_is_still_the_answer() {
    let addr = scripted(|a, id, _| {
        a.respond(id, &ConfirmedResponse::Write(vec![WriteResult::Success])).unwrap();
        a.release(Instant::ZERO).unwrap();
        true
    });
    let mut c = Client::connect(&addr).unwrap();
    c.write("LD0/A1.B.c", Fc::SP, &Value::Boolean(true)).unwrap();
}

#[test]
fn a_peer_that_stops_reading_cannot_block_a_call_for_ever() {
    let addr = associated(|_stream| std::thread::sleep(Duration::from_secs(30)));
    let mut c = Client::connect_with(&addr, &with_request_timeout(100)).unwrap();
    let started = StdInstant::now();
    for _ in 0..60 {
        assert!(c.write("LD0/A1.B.c", Fc::SP, &Value::OctetString(vec![0; 60_000])).is_err());
    }
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn no_limit_is_a_timeout_like_any_other() {
    let addr = associated(|mut stream| stream.write_all(&wrap(&report(7))).unwrap());
    let mut cfg = ClientConfig::default();
    cfg.association.connect_timeout_ms = 0;
    let mut c = Client::connect_with(&addr, &cfg).unwrap();
    assert_eq!(c.next_report(Duration::MAX).unwrap().unwrap().seq_num, Some(7));
}

#[test]
fn reconnecting_gives_up_the_old_slot_first() {
    let (addr, _ied) = serve(&ServerConfig { max_associations: 1, ..ServerConfig::default() });
    let mut c = Client::connect(&addr).unwrap();
    let backoff = Backoff { first: Duration::from_millis(50), max: Duration::from_millis(50), factor: 1, attempts: 20 };
    c.reconnect(&backoff).unwrap();
    c.identify().unwrap();
}

#[test]
fn a_termination_for_another_object_with_the_same_number_is_not_this_ones() {
    let addr = scripted(|a, id, pdu| {
        let oper = written(pdu).unwrap();
        terminate(a, "CSWI9$CO$Pos$Oper", &oper);
        a.respond(id, &ConfirmedResponse::Write(vec![WriteResult::Success])).unwrap();
        terminate(a, "CSWI1$CO$Pos$Oper", &oper);
        true
    });
    let mut c = Client::connect(&addr).unwrap();
    let mine = c.control("LD0/CSWI1.Pos").model(ControlModel::DirectEnhanced).execute(&Value::dbpos(Dbpos::On)).unwrap().unwrap();
    assert!(mine.control_object().contains("CSWI1"), "{}", mine.control_object());
    let other = c.next_termination(Duration::ZERO).unwrap().unwrap();
    assert!(other.control_object().contains("CSWI9"), "{}", other.control_object());
}

#[test]
fn a_control_model_that_cannot_be_read_is_an_error_and_not_a_guess() {
    let addr = scripted(|a, id, pdu| {
        assert!(written(pdu).is_none(), "nothing may be operated");
        a.respond(id, &ConfirmedResponse::Read { access: None, results: vec![AccessResult::Failure(2)] }).unwrap();
        true
    });
    let mut c = Client::connect(&addr).unwrap();
    assert!(matches!(c.control("LD0/CSWI1.Pos").execute(&Value::dbpos(Dbpos::On)), Err(Error::DataAccess(2))));
}

#[test]
fn an_array_index_reaches_the_wire_in_data_sets_and_settings() {
    let (tx, rx) = std::sync::mpsc::channel();
    let addr = scripted(move |a, id, pdu| {
        let Mms::ConfirmedRequest { service, .. } = Mms::parse(pdu, &Limits::DEFAULT).unwrap() else { return false };
        tx.send(format!("{service:?}")).unwrap();
        let answer = match service {
            ConfirmedRequest::DefineNamedVariableList { .. } => ConfirmedResponse::DefineNamedVariableList,
            _ => ConfirmedResponse::Write(vec![WriteResult::Success]),
        };
        a.respond(id, &answer).unwrap();
        true
    });
    let mut c = Client::connect(&addr).unwrap();
    c.create_data_set("LD0/LLN0$ds", &[("LD0/MHAI1.HA.phsAHar(2).cVal.mag.f", Fc::MX)]).unwrap();
    assert!(rx.recv().unwrap().contains("Index(2)"));
    c.edit_setting_group("LD0/LLN0", 2, &[("LD0/PTOC1.Arr(3).setMag.f", Value::Float32(1.0))]).unwrap();
    assert!(rx.try_iter().any(|request| request.contains("Index(3)")));
}

#[test]
fn a_write_answer_with_a_result_missing_is_not_success() {
    let addr = scripted(|a, id, _| {
        a.respond(id, &ConfirmedResponse::Write(vec![WriteResult::Success])).unwrap();
        true
    });
    let mut c = Client::connect(&addr).unwrap();
    let on = Value::Boolean(true);
    assert!(c.write_many(&[("LD0/A1.B.c", Fc::SP, &on), ("LD0/A1.B.d", Fc::SP, &on)]).is_err());
}
