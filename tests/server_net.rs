//! What only shows with a socket, a slow client and a clock that runs.

#![cfg(all(feature = "server", feature = "client"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use iec61850_kit::client::{Client, ClientConfig, RcbSettings, TrgOps};
use iec61850_kit::common::Fc;
use iec61850_kit::proto::data::{Dbpos, Typed, Value};
use iec61850_kit::server::{Execution, Ied, Server, ServerConfig, ServerHandle, Stage};

const RELAY: &str = include_str!("fixtures/relay.icd");
const URCB: &str = "IED1LD0/LLN0$RP$urcb";
const BRCB: &str = "IED1LD0/LLN0$BR$brcb";
const TEXTS: usize = 120;

/// A model whose data set is `TEXTS` strings of up to 255 octets, in an unbuffered and a
/// buffered block.
fn texts() -> String {
    let (mut members, mut objects) = (String::new(), String::new());
    for i in 0..TEXTS {
        write!(members, r#"<FCDA ldInst="LD0" lnClass="GGIO" lnInst="1" doName="T{i}" daName="stVal" fc="ST"/>"#).unwrap();
        write!(objects, r#"<DO name="T{i}" type="VSS_T"/>"#).unwrap();
    }
    let block = |name, buffered| {
        format!(
            r#"<ReportControl name="{name}" datSet="ds" confRev="1" buffered="{buffered}" indexed="false" bufTime="0">
               <TrgOps dchg="true"/><OptFields seqNum="true" entryID="true" bufOvfl="true"/></ReportControl>"#
        )
    };
    format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"><Header id="t"/>
        <IED name="IED1"><AccessPoint name="P1"><Server><LDevice inst="LD0">
        <LN0 lnClass="LLN0" inst="" lnType="LLN0_T"><DataSet name="ds">{members}</DataSet>{}{}</LN0>
        <LN lnClass="GGIO" inst="1" lnType="GGIO_T"/></LDevice></Server></AccessPoint></IED>
        <DataTypeTemplates><LNodeType id="LLN0_T" lnClass="LLN0"/><LNodeType id="GGIO_T" lnClass="GGIO">{objects}</LNodeType>
        <DOType id="VSS_T" cdc="VSS"><DA name="stVal" fc="ST" bType="VisString255" dchg="true"/></DOType></DataTypeTemplates></SCL>"#,
        block("urcb", false),
        block("brcb", true),
    )
}

/// Change every string.
fn change(handle: &ServerHandle, n: usize) {
    let mut txn = handle.txn();
    for i in 0..TEXTS {
        txn.set(&format!("IED1LD0/GGIO1$ST$T{i}$stVal"), Value::VisibleString(format!("{n:0255}")));
    }
    assert!(txn.commit().iter().all(Result::is_ok));
}

/// Run `server` for as long as the test process lives.
fn run(server: Server) -> (String, ServerHandle) {
    let (addr, handle) = (server.local_addr().unwrap().to_string(), server.handle());
    std::thread::spawn(move || server.run());
    (addr, handle)
}

fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn a_client_that_stops_reading_is_disconnected() {
    let cfg = ServerConfig { write_timeout: Duration::from_millis(300), outbound_queue: 100_000, ..ServerConfig::default() };
    let (addr, handle) = run(Server::bind_with("127.0.0.1:0", Ied::from_scl(&texts(), None).unwrap(), &cfg).unwrap());
    let mut c = Client::connect(&addr).unwrap();
    c.enable_rcb(URCB, Fc::RP, &RcbSettings::new().with_trg_ops(TrgOps::EVENTS)).unwrap();
    assert_eq!(handle.associations(), 1);
    let mut n = 0;
    // Each change is some 30 KB; the system's own buffers have to fill before a write blocks.
    let gone = wait_for(Duration::from_secs(20), || {
        n += 1;
        change(&handle, n);
        handle.associations() == 0
    });
    assert!(gone, "the association of a client that reads nothing is still open");
    drop(c);
}

/// A client that takes an octet at a time never lets one write time out.
#[test]
fn a_client_that_reads_an_octet_at_a_time_is_disconnected() {
    struct Trickle(TcpStream, bool);
    impl std::io::Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl std::io::Write for Trickle {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            // Slow from the first large packet on, so that the association is up by then.
            self.1 |= buf.len() > 5_000;
            if !self.1 {
                return self.0.write(buf);
            }
            std::thread::sleep(Duration::from_millis(10));
            self.0.write(&buf[..1])
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    let cfg = ServerConfig { write_timeout: Duration::from_millis(300), ..ServerConfig::default() };
    let server = Server::new(Ied::from_scl(&texts(), None).unwrap(), &cfg);
    let handle = server.handle();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (ended, when) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, peer) = listener.accept().unwrap();
        let result = server.serve_stream(Trickle(stream, false), peer.ip(), |s, t| s.0.set_read_timeout(Some(t.read)));
        ended.send(result).unwrap();
    });
    let mut c = Client::connect(&addr).unwrap();
    c.enable_rcb(URCB, Fc::RP, &RcbSettings::new().with_trg_ops(TrgOps::EVENTS)).unwrap();
    change(&handle, 1);
    assert!(when.recv_timeout(Duration::from_secs(5)).expect("the session ends").is_err());
}

#[test]
fn a_client_that_loses_its_connection_during_the_replay_misses_nothing() {
    let (addr, handle) = run(Server::bind("127.0.0.1:0", Ied::from_scl(&texts(), None).unwrap()).unwrap());
    let mut cfg = ClientConfig::default();
    // Every report takes some forty segments.
    cfg.association.max_pdu = 1024;
    for n in 1..=60 {
        change(&handle, n);
    }
    let mut seen: Vec<u8> = Vec::new();
    for _ in 0..40 {
        let mut c = Client::connect_with(&addr, &cfg).unwrap();
        let resume = seen.last().map(|id| vec![0, 0, 0, 0, 0, 0, 0, *id]);
        let settings = match resume {
            Some(id) => RcbSettings::new().resume_after(id),
            None => RcbSettings::new(),
        };
        assert!(wait_for(Duration::from_secs(5), || c.enable_rcb(BRCB, Fc::BR, &settings).is_ok()), "the block is free again");
        for _ in 0..7 {
            let Some(r) = c.next_report(Duration::from_secs(2)).unwrap() else { break };
            assert_eq!(r.entries.len(), TEXTS);
            assert_ne!(r.buf_ovfl, Some(true));
            seen.push(r.entry_id.unwrap()[7]);
            if seen.last() == Some(&60) {
                break;
            }
        }
        // Dropped, not released, with the rest of the replay on its way.
        drop(c);
        if seen.last() == Some(&60) {
            break;
        }
    }
    assert_eq!(seen, (1..=60).collect::<Vec<u8>>());
}

#[test]
fn an_answer_the_client_cannot_hold_is_an_error_at_once() {
    let (addr, handle) = run(Server::bind("127.0.0.1:0", Ied::from_scl(&texts(), None).unwrap()).unwrap());
    change(&handle, 1);
    let mut cfg = ClientConfig::default();
    cfg.association.max_pdu = 1024;
    let mut c = Client::connect_with(&addr, &cfg).unwrap();
    let start = Instant::now();
    c.read_data_set("IED1LD0/LLN0$ds").unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(2), "refused, not timed out");
    c.identify().expect("and the association goes on");
}

/// The timers belong to the server and not to whoever happens to be connected.
#[test]
fn a_log_keeps_its_integrity_period_with_no_client_connected() {
    let xml =
        RELAY.replace(r#"logName="GeneralLog"><TrgOps dchg="true"/>"#, r#"logName="GeneralLog" logEna="true" intgPd="20"><TrgOps dchg="true" period="true"/>"#);
    let (_, handle) = run(Server::bind("127.0.0.1:0", Ied::from_scl(&xml, None).unwrap()).unwrap());
    let newest = || handle.read("IED1LD0/LLN0$LG$lcb01$NewEnt").unwrap();
    let first = newest();
    assert!(wait_for(Duration::from_secs(5), || newest() != first), "nothing was logged");
    assert_eq!(handle.associations(), 0);
}

#[test]
fn a_client_sees_the_new_position_before_it_is_told_the_command_ended() {
    const STATUS: &str = "IED1LD0/CSWI1$ST$Pos$stVal";
    for (block, fc) in [(URCB, Fc::RP), (BRCB, Fc::BR)] {
        let xml = RELAY
            .replace(r#"<EnumVal ord="1">direct-with"#, r#"<EnumVal ord="3">direct-with"#)
            .replace(r#"<ReportControl name="urcb" "#, r#"<ReportControl name="brcb" datSet="dsPos" confRev="1" buffered="true" indexed="false"><TrgOps dchg="true"/><OptFields/></ReportControl><ReportControl name="urcb" "#)
            .replace(r#"<DataSet name="dsTrip">"#, r#"<DataSet name="dsPos"><FCDA ldInst="LD0" lnClass="CSWI" lnInst="1" doName="Pos" daName="stVal" fc="ST"/></DataSet><DataSet name="dsTrip">"#);
        let mut server = Server::bind("127.0.0.1:0", Ied::from_scl(&xml, None).unwrap()).unwrap();
        let (tx, commands) = mpsc::channel();
        server.on_control(Box::new(move |event| {
            if event.stage == Stage::Operate {
                tx.send(event.id).unwrap();
            }
            Ok(Execution::Pending)
        }));
        let (addr, handle) = run(server);
        let process = handle.clone();
        std::thread::spawn(move || {
            for id in commands {
                std::thread::sleep(Duration::from_millis(30));
                process.txn().set(STATUS, Value::dbpos(Dbpos::On)).commit();
                assert!(process.complete_control(id, Ok(())));
            }
        });
        let mut c = Client::connect(&addr).unwrap();
        c.write(&format!("{block}$DatSet"), fc, &Value::VisibleString("IED1LD0/LLN0$dsPos".into())).unwrap();
        c.enable_rcb(block, fc, &RcbSettings::new().with_trg_ops(TrgOps::EVENTS)).unwrap();
        let started = Instant::now();
        let end = c.control("IED1LD0/CSWI1.Pos").execute(&Value::dbpos(Dbpos::On)).unwrap();
        assert!(end.is_some() && started.elapsed() >= Duration::from_millis(30), "the termination waited for the process");
        assert!(c.buffered_unsolicited() > 0, "{block}: the status report came first");
        let r = c.next_report(Duration::ZERO).unwrap().unwrap();
        assert_eq!(r.entries[0].value.as_dbpos(), Some(Dbpos::On));
        c.release().unwrap();
    }
}
