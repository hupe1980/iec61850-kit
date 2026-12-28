//! Interop against the five stacks OT Fabric publishes as container images: one command line,
//! one JSON Lines contract and one SCL fixture for all of them, so every stack runs the same
//! table of scenarios and a difference between two rows is a difference between two stacks.
//!
//! `tests/interop.rs` builds its peers from source and drives their own example programs; this
//! suite pulls released images **by digest**, so it needs a registry but no compiler. It skips
//! and fails on the same variables. Where a peer deviates is in `tests/interop/PEERS.md`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

#[path = "interop/harness.rs"]
mod harness;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use harness::{HOST, docker, exec, read_file, retry};
use iec61850_kit::client::{Client, ControlModel, RcbSettings, TrgOps};
use iec61850_kit::proto::data::{Dbpos, Typed, Value};
use iec61850_kit::server::{Ied, Server, ServerHandle};
use iec61850_kit::{Error, Fc};
use testcontainers::core::{Host, IntoContainerPort, WaitFor};
use testcontainers::runners::SyncRunner;
use testcontainers::{Container, GenericImage, ImageExt};

/// One published image.
struct Stack {
    name: &'static str,
    digest: &'static str,
    /// Whether its server serves `SBOw`. `IEC61850bean`'s lists the attribute and refuses the
    /// write with `object-access-unsupported`.
    select_with_value: bool,
    /// Whether its server answers an MMS `Conclude`.
    concludes: bool,
}

/// Release v1.8.1, from its `manifest.json`.
const LIBIEC61850: Stack =
    Stack { name: "libiec61850", digest: "2a35e19e9ca10f62e79abd0ebec3048ca124219708464456aa8b814c92b0a251", select_with_value: true, concludes: true };
const IEC61850BEAN: Stack =
    Stack { name: "iec61850bean", digest: "941a405fbd000779046ea1ce91e0ba8bf5bdfd0e5c00f072a734cb4f5d91c09c", select_with_value: false, concludes: false };
const DSCSYSTEMS: Stack =
    Stack { name: "dscsystems", digest: "689844136d86e3f97602a5a688eb90cd9c19142894718c3b2d3d56043f0a6c50", select_with_value: true, concludes: true };
const CSP0924: Stack =
    Stack { name: "iec61850-rust", digest: "3ae42049a6dfe5b6513a1d74321947087903e5663a92dbeac93965e1a027d1ad", select_with_value: true, concludes: true };
const CBSIGMA: Stack =
    Stack { name: "cbsigma", digest: "c0beb83c6638679dbfeb86d367f725a2316db50a5df802ddcad863152bdf4cb7", select_with_value: true, concludes: true };

/// The logical device every fixture is about.
const LD: &str = "InteropIEDInteropLD";
/// Where the servers listen inside their containers.
const PORT: u16 = 1102;

impl Stack {
    fn image(&self) -> GenericImage {
        // `name@sha256` with the digest as the tag spells the reference `name@sha256:<digest>`.
        GenericImage::new(format!("ghcr.io/otfabric/iec61850-interop-{}@sha256", self.name), self.digest.to_string())
    }

    fn command(&self, role: &str) -> String {
        format!("{}-{role}", self.name)
    }

    /// Their server, on the host address that reaches it.
    fn server(&self) -> (Container<GenericImage>, SocketAddr) {
        let container = self
            .image()
            .with_exposed_port(PORT.tcp())
            .with_wait_for(WaitFor::message_on_stdout("\"ready\""))
            .with_entrypoint(&self.command("ied-server"))
            .start()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.name));
        let port = container.get_host_port_ipv4(PORT.tcp()).expect("the mapped port");
        (container, SocketAddr::from(([127, 0, 0, 1], port)))
    }

    /// A container their client commands run in.
    fn tools(&self) -> Container<GenericImage> {
        self.image()
            .with_entrypoint("sleep")
            .with_cmd(["infinity"])
            .with_host(HOST, Host::HostGateway)
            .start()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.name))
    }

    /// Run one of their fixed-sequence clients against this crate's server and return its lines.
    fn run(&self, tools: &Container<GenericImage>, role: &str, port: u16, args: &[&str]) -> Operations {
        let (command, port) = (self.command(role), port.to_string());
        let (out, err, code) = exec(tools, &[&[command.as_str(), "--host", HOST, "--port", &port], args].concat());
        assert!(code != 1 && code != 2, "{command} {args:?} exited {code}: {out}{err}");
        eprintln!("--- {command} {args:?} -> {code}\n{out}");
        Operations(out)
    }
}

/// The JSON Lines a client printed, one per operation.
struct Operations(String);

impl Operations {
    /// The first line of `operation` whose target contains `target`.
    fn line(&self, operation: &str, target: &str) -> &str {
        let name = format!("\"operation\":\"{operation}\"");
        self.0
            .lines()
            .find(|l| l.replace("\": ", "\":").contains(&name) && l.contains(target))
            .unwrap_or_else(|| panic!("no `{operation}` of `{target}`: {}", self.0))
    }

    fn ok(&self, operation: &str, target: &str) -> &str {
        let line = self.line(operation, target);
        assert!(line.replace("\": ", "\":").contains("\"ok\":true"), "{line}\n{}", self.0);
        line
    }

    fn value(&self, operation: &str, target: &str, value: &str) {
        let line = self.ok(operation, target).replace("\": ", "\":");
        assert!(line.contains(&format!("\"value\":{value}")), "expected {value}: {line}");
    }
}

/// This crate's server with the shared fixture and the values the contract gives it.
fn serve(xml: &str) -> (u16, ServerHandle) {
    let ied = Ied::from_scl(xml, None).expect("load the fixture");
    let server = Server::bind(&SocketAddr::new(harness::bind_addr(), 0).to_string(), ied).expect("bind");
    let port = server.local_addr().expect("addr").port();
    let handle = server.handle();
    handle
        .txn()
        .set(&format!("{LD}/LLN0$ST$Mod$stVal"), Value::Integer(1))
        .set(&format!("{LD}/LLN0$CF$Mod$ctlModel"), Value::Integer(1))
        .set(&format!("{LD}/LLN0$DC$Mod$d"), Value::VisibleString("mode".into()))
        .set(&format!("{LD}/GGIO1$ST$SPS1$stVal"), Value::Boolean(false))
        .set(&format!("{LD}/GGIO1$ST$DPS1$stVal"), Value::dbpos(Dbpos::On))
        .set(&format!("{LD}/MMXU1$MX$TotW$mag$f"), Value::Float32(1234.5))
        .set(&format!("{LD}/MMTR1$ST$TotVAh$actVal"), Value::Unsigned(42))
        .commit();
    std::thread::spawn(move || server.run());
    (port, handle)
}

/// **Their client, our server**: browse and read, the three control models, a report.
fn drives_this_server(stack: &Stack) {
    if !docker() {
        return;
    }
    let tools = stack.tools();
    let (port, handle) = serve(&read_file(&tools, "/fixtures/iec61850/interop.icd"));

    let read = stack.run(&tools, "ied-client", port, &[]);
    read.ok("associate", "");
    read.value("read", "SPS1.stVal", "false");
    read.value("read", "TotW.mag.f", "1234.5");
    read.value("read", "DPS1.stVal", "2");
    read.value("read", "TotVAh.actVal", "42");
    read.value("read", "Mod.ctlModel", "1");
    read.value("read", "Mod.d", "\"mode\"");
    read.ok("conclude", "");

    for object in ["SPCSO1", "SPCSO2", "SPCSO3"] {
        let control = stack.run(&tools, "ied-controller", port, &["--do", object, "--ctlval", "1"]);
        control.ok("operate", object);
        assert!(!control.0.replace("\": ", "\":").contains("\"ok\":false"), "{object}: {}", control.0);
        assert_eq!(handle.read(&format!("{LD}/GGIO1$ST${object}$stVal")).and_then(|v| v.as_bool()), Some(true), "{object}");
    }

    let report = stack.run(&tools, "ied-reporter", port, &["--trigger", "gi"]);
    let line = report.ok("receive-report", "");
    assert!(line.contains("\"gi\""), "{line}");
}

/// **Our client, their server**: browse, read, the three control models, a report.
fn is_driven_by_this_client(stack: &Stack) {
    if !docker() {
        return;
    }
    let (_server, addr) = stack.server();
    let mut c = retry("associate with the peer", Duration::from_secs(30), || Client::connect(&addr.to_string()).ok());

    let devices = c.server_directory().expect("the server directory");
    assert!(devices.iter().any(|d| d == LD), "{devices:?}");
    let names = c.logical_device_directory(LD).expect("the logical device directory");
    for name in ["LLN0$ST$Mod$stVal", "GGIO1$ST$SPS1$stVal", "MMXU1$MX$TotW$mag$f"] {
        assert!(names.iter().any(|n| n == name), "{name}: {names:?}");
    }

    let mut read = |reference: &str, fc| c.read(&format!("{LD}/{reference}"), fc).unwrap_or_else(|e| panic!("{reference}: {e}"));
    assert_eq!(read("GGIO1.SPS1.stVal", Fc::ST).as_bool(), Some(false));
    assert_eq!(read("MMXU1.TotW.mag.f", Fc::MX).as_f64(), Some(1234.5));
    assert_eq!(read("GGIO1.DPS1.stVal", Fc::ST).as_dbpos(), Some(Dbpos::On));
    assert_eq!(read("LLN0.Mod.d", Fc::DC).as_str(), Some("mode"));

    let set = format!("{LD}/GGIO1.SetInt1.setVal");
    c.write(&set, Fc::SP, &Value::Integer(7)).expect("write a setting");
    assert_eq!(c.read(&set, Fc::SP).expect("read it back").as_i64(), Some(7));

    for (object, model) in [("SPCSO1", ControlModel::DirectNormal), ("SPCSO2", ControlModel::SboNormal), ("SPCSO3", ControlModel::SboEnhanced)] {
        let reference = format!("{LD}/GGIO1.{object}");
        assert_eq!(c.read_control_model(&reference).expect("ctlModel"), model, "{object}");
        if model == ControlModel::SboEnhanced && !stack.select_with_value {
            let refused = c.control(&reference).execute(&Value::Boolean(true)).expect_err("a peer that learned SBOw needs this exception removed");
            assert!(matches!(refused, Error::DataAccess(9)), "{refused:?}");
            continue;
        }
        let termination = c.control(&reference).execute(&Value::Boolean(true)).unwrap_or_else(|e| panic!("{object}: {e}"));
        assert_eq!(termination.is_some(), model == ControlModel::SboEnhanced, "{object}");
        let state = retry("the position to follow", Duration::from_secs(5), || {
            c.read(&format!("{reference}.stVal"), Fc::ST).ok().and_then(|v| v.as_bool()).filter(|on| *on)
        });
        assert!(state, "{object}");
    }

    // A server may publish the block bare or as its first instance (IEC 61850-6 `indexed`).
    let block = ["LLN0$RP$urcb01", "LLN0$RP$urcb0101"].into_iter().find(|b| names.iter().any(|n| n == b)).expect("the report control block");
    let block = format!("{LD}/{block}");
    let dat_set = c.read(&format!("{block}$DatSet"), Fc::RP).expect("DatSet");
    let data_set = dat_set.as_str().expect("a reference");
    let settings = RcbSettings::new().with_useful_fields().with_trg_ops(TrgOps::EVENTS);
    c.enable_rcb(&block, Fc::RP, &settings).expect("enable");
    c.general_interrogation(&block, Fc::RP).expect("GI");
    let report = c.next_report(Duration::from_secs(10)).expect("poll").expect("a GI answers with a report");
    assert_eq!(report.entries.len(), 2, "{report:?}");
    assert_ne!(c.data_set_members(data_set).expect("the data set's members").len(), 0);
    assert_eq!(c.read_data_set(data_set).expect("the data set's values").len(), 2);

    // Left enabled on purpose: the release alone has to give the block back.
    let released = Instant::now();
    c.release().expect("orderly release");
    // `IEC61850bean` cannot decode an element of length zero at the end of a PDU, which is all a
    // Conclude is, so a release costs the whole wait there and ends with the connection.
    let answered = released.elapsed() < Duration::from_millis(1500);
    assert_eq!(answered, stack.concludes, "{:?}", released.elapsed());
    let mut c = Client::connect(&addr.to_string()).expect("associate again");
    // Without `OptFlds`: `IEC61850bean` checks the value it holds rather than the one written, so
    // one write naming a field it lacks makes it refuse every later one.
    let again = RcbSettings::new().with_trg_ops(TrgOps::EVENTS);
    retry("the block the first association held", Duration::from_secs(5), || c.enable_rcb(&block, Fc::RP, &again).ok());
    c.disable_rcb(&block, Fc::RP).expect("disable");
    c.release().expect("orderly release");
}

macro_rules! peers {
    ($($module:ident: $stack:expr,)*) => {$(
        mod $module {
            #[test]
            fn drives_this_server() {
                super::drives_this_server(&$stack);
            }

            #[test]
            fn is_driven_by_this_client() {
                super::is_driven_by_this_client(&$stack);
            }
        }
    )*};
}

peers! {
    libiec61850: super::LIBIEC61850,
    iec61850bean: super::IEC61850BEAN,
    dscsystems: super::DSCSYSTEMS,
    csp0924: super::CSP0924,
    cbsigma: super::CBSIGMA,
}

/// GOOSE and Sampled Values on Ethernet: their command and this crate's `ied` on one Docker
/// network, each with a raw socket of its own.
mod ethernet {
    use super::harness::{IED, Network, ied_container, listen_while, on_network, read_file};
    use super::*;

    const GOCB: &str = "InteropIEDInteropLD/LLN0$GO$gcbBool";
    const GOOSE_FILE: &str = "/fixtures/goose/interop-goose.cid";
    const SV_FILE: &str = "/fixtures/sv/interop-sv.cid";

    /// Their container and ours, with one of their engineering files copied into ours. Bind the
    /// network first: bindings drop in reverse, and Docker keeps a network that is still in use.
    fn bus(stack: &Stack, test: &str, file: &str) -> (Network, Container<GenericImage>, Container<GenericImage>) {
        let net = Network::new(&format!("{}-{test}", stack.name));
        let theirs = on_network(stack.image().with_entrypoint("sleep").with_cmd(["infinity"]), &net, "peer");
        let ours = ied_container(&net, &[("/tmp/interop.cid", &read_file(&theirs, file))]);
        (net, theirs, ours)
    }

    fn goose_reaches_this_subscriber(stack: &Stack) {
        if !docker() {
            return;
        }
        let (_net, theirs, ours) = bus(stack, "goose-in", GOOSE_FILE);
        let publish = format!(
            r#"timeout 4 {} --iface eth0 --gocb-ref '{GOCB}' --app-id 0x1002 --dst 01:0c:cd:01:00:02 --values '[{{"type":"boolean","value":true}},{{"type":"bit-string","value":"0100000000000"}}]'"#,
            stack.command("goose-publisher")
        );
        let (heard, said) = listen_while(&ours, &format!("{IED} goose sniff --iface eth0 --duration 6 --json"), &theirs, &publish);
        assert!(heard.contains(GOCB), "we heard:\n{heard}\nthey said:\n{said}");
        assert!(!heard.contains("malformed\",") && heard.contains("\"malformed\":0"), "{heard}");
    }

    fn this_goose_reaches(stack: &Stack) {
        if !docker() {
            return;
        }
        let (_net, theirs, ours) = bus(stack, "goose-out", GOOSE_FILE);
        let publish = format!("{IED} goose publish --iface eth0 --scd /tmp/interop.cid --gocb InteropIEDInteropLD/LLN0.gcbAll --duration 3");
        let listen = format!("timeout -s INT 6 {} --iface eth0 --app-id 0x1001", stack.command("goose-subscriber"));
        let (heard, said) = listen_while(&theirs, &listen, &ours, &publish);
        let first = heard.lines().find(|l| l.contains("\"goose\"")).unwrap_or_else(|| panic!("they heard:\n{heard}\nwe said:\n{said}"));
        for expected in ["LLN0$GO$gcbAll", "LLN0$dsGooseAll", "InteropGooseAll", "structure"] {
            assert!(first.contains(expected), "{expected}: {first}");
        }
    }

    fn sv_reaches_this_subscriber(stack: &Stack) {
        if !docker() {
            return;
        }
        let (_net, theirs, ours) = bus(stack, "sv-in", SV_FILE);
        // The first channel is invalid, the second questionable and in test: a reader that numbers
        // the quality word from the wrong end sees neither.
        let quality = |i: usize| ["0100000000000", "1100000000010"].get(i).copied().unwrap_or("0000000000000");
        let values = (0..8).map(|i| format!(r#"{{"type":"integer","value":{}}},{{"type":"bit-string","value":"{}"}}"#, 1000 + i, quality(i)));
        let publish = format!(
            "timeout 3 {} --iface eth0 --sv-id InteropSv92LE --app-id 0x4000 --dst 01:0c:cd:04:00:00 --smp-rate 80 --smp-mod samples-per-period --values '[{}]'",
            stack.command("sv-publisher"),
            values.collect::<Vec<_>>().join(",")
        );
        let (heard, said) = listen_while(&ours, &format!("{IED} sv monitor --iface eth0 --duration 5 --scd /tmp/interop.cid --json"), &theirs, &publish);
        assert!(heard.contains("InteropSv92LE"), "we heard:\n{heard}\nthey said:\n{said}");
        for quality in [r#"{"validity":"invalid","flags":[]}"#, r#"{"validity":"questionable","flags":["test"]}"#, r#"{"validity":"good","flags":[]}"#] {
            assert!(heard.contains(quality), "{quality}: {heard}");
        }
    }

    fn this_sv_reaches(stack: &Stack) {
        if !docker() {
            return;
        }
        let (_net, theirs, ours) = bus(stack, "sv-out", SV_FILE);
        let listen = format!("timeout -s INT 6 {} --iface eth0 --app-id 0x4000 --sample-every 500", stack.command("sv-subscriber"));
        let publish = format!("{IED} mu --iface eth0 --profile le80-50 --frames 8000 --sv-id InteropSv92LE");
        let (heard, said) = listen_while(&theirs, &listen, &ours, &publish);
        assert!(heard.contains("InteropSv92LE") && heard.contains("smpCnt"), "they heard:\n{heard}\nwe said:\n{said}");
    }

    macro_rules! peers {
        ($($test:ident: $run:ident($stack:expr),)*) => {$(
            #[test]
            fn $test() {
                $run(&$stack);
            }
        )*};
    }

    peers! {
        dscsystems_goose_reaches_this_subscriber: goose_reaches_this_subscriber(DSCSYSTEMS),
        csp0924_goose_reaches_this_subscriber: goose_reaches_this_subscriber(CSP0924),
        cbsigma_goose_reaches_this_subscriber: goose_reaches_this_subscriber(CBSIGMA),
        this_goose_reaches_dscsystems: this_goose_reaches(DSCSYSTEMS),
        this_goose_reaches_csp0924: this_goose_reaches(CSP0924),
        this_goose_reaches_cbsigma: this_goose_reaches(CBSIGMA),
        dscsystems_sv_reaches_this_subscriber: sv_reaches_this_subscriber(DSCSYSTEMS),
        csp0924_sv_reaches_this_subscriber: sv_reaches_this_subscriber(CSP0924),
        this_sv_reaches_dscsystems: this_sv_reaches(DSCSYSTEMS),
        this_sv_reaches_csp0924: this_sv_reaches(CSP0924),
    }
}

/// R-GOOSE and R-SV over UDP, with the two stacks that speak it. No container needs a raw
/// socket, and neither does this test.
#[cfg(feature = "routable")]
mod routable {
    use std::net::UdpSocket;
    use std::time::Instant as StdInstant;

    use iec61850_kit::common::{Instant, Limits, MacAddr, UtcTime};
    use iec61850_kit::proto::ethernet::{ETHERTYPE_GOOSE, ETHERTYPE_SV, FrameHeader};
    use iec61850_kit::proto::rsession::{Key, Mac, Payload, PayloadKind, Receiver, Refusal, Sender, Version};
    use iec61850_kit::proto::{goose, sv};

    use super::*;

    const SECRET: [u8; 16] = [0x42; 16];
    const SECRET_HEX: &str = "42424242424242424242424242424242";
    const GOCB: &str = "InteropIEDInteropLD/LLN0$GO$gcbBool";
    const SV_ID: &str = "InteropSv92LE";

    fn key(secret: [u8; 16]) -> Key {
        Key::new(1, Mac::HmacSha256_128, secret).unwrap()
    }

    fn header(ethertype: u16, appid: u16) -> FrameHeader {
        FrameHeader { dst: MacAddr([0; 6]), src: MacAddr([0; 6]), vlan: None, ethertype, appid, reserved1: 0, reserved2: 0 }
    }

    /// The first `n` datagrams `stack`'s publisher sends, as this crate's receiver admits them.
    fn receive(stack: &Stack, role: &str, version: &str, publisher: &[&str], n: usize, mut check: impl FnMut(&Payload<'_>)) {
        let socket = UdpSocket::bind((harness::bind_addr(), 0)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let remote = format!("{HOST}:{}", socket.local_addr().unwrap().port());
        let common = ["--transport", "udp", "--remote", &remote, "--session-version", version, "--key-id", "1", "--key", SECRET_HEX];
        let _publisher = stack
            .image()
            .with_entrypoint(&stack.command(role))
            .with_cmd([&common, publisher].concat())
            .with_host(HOST, Host::HostGateway)
            .start()
            .unwrap_or_else(|e| panic!("start {role}: {e}"));

        let mut receiver = Receiver::new().with_key(key(SECRET));
        let mut wrong = Receiver::new().with_key(key([0; 16]));
        let mut buffer = vec![0; 65_535];
        for _ in 0..n {
            let (len, _) = socket.recv_from(&mut buffer).expect("their publisher sends");
            let datagram = &buffer[..len];
            assert_eq!(wrong.admit(Instant::ZERO, datagram), Err(Refusal::Authentication));
            let spdu = receiver.admit(Instant::ZERO, datagram).unwrap_or_else(|e| panic!("{e}: {datagram:02x?}"));
            spdu.payloads().iter().for_each(&mut check);
            assert!(matches!(receiver.admit(Instant::ZERO, datagram), Err(Refusal::Replay(_))));
        }
    }

    fn goose_from(stack: &Stack, version: &str) {
        if !docker() {
            return;
        }
        let args = ["--gocb-ref", GOCB, "--app-id", "0x1002", "--dst", "01:0c:cd:01:00:02", "--values", r#"[{"type":"boolean","value":true}]"#];
        let mut numbers = Vec::new();
        receive(stack, "goose-publisher", version, &args, 3, |payload| {
            assert_eq!((payload.kind, payload.appid), (PayloadKind::Goose, 0x1002));
            let pdu = goose::GoosePduView::parse(payload.apdu).unwrap();
            assert_eq!(pdu.gocb_ref, GOCB);
            assert_eq!(pdu.all_data_owned(&Limits::DEFAULT).unwrap(), [Value::Boolean(true)]);
            numbers.push(pdu.sq_num);
        });
        assert_eq!(numbers, [0, 1, 2]);
    }

    fn sv_from(stack: &Stack, version: &str) {
        if !docker() {
            return;
        }
        let values = (0..8).map(|i| format!(r#"{{"type":"integer","value":{i}}},{{"type":"bit-string","value":"0000000000000"}}"#)).collect::<Vec<_>>();
        let values = format!("[{}]", values.join(","));
        let args = ["--sv-id", SV_ID, "--app-id", "0x4000", "--dst", "01:0c:cd:04:00:00", "--smp-rate", "2", "--values", &values];
        receive(stack, "sv-publisher", version, &args, 3, |payload| {
            assert_eq!((payload.kind, payload.appid), (PayloadKind::Sv, 0x4000));
            let pdu = sv::SavPduView::parse(payload.apdu, &Limits::DEFAULT).unwrap();
            let asdu = pdu.asdus().next().unwrap().unwrap();
            assert_eq!((asdu.sv_id, asdu.sample.len()), (SV_ID, 64));
        });
    }

    /// Send `datagrams` to `stack`'s subscriber until it has reported each of `expected`.
    fn send(stack: &Stack, role: &str, expected: &[&str], mut datagram: impl FnMut() -> Vec<u8>) {
        let container = stack
            .image()
            .with_exposed_port(PORT.udp())
            .with_wait_for(WaitFor::message_on_stdout("\"ready\""))
            .with_entrypoint(&stack.command(role))
            .with_cmd(["--transport", "udp", "--listen", &format!(":{PORT}"), "--key-id", "1", "--key", SECRET_HEX])
            .start()
            .unwrap_or_else(|e| panic!("start {role}: {e}"));
        let port = container.get_host_port_ipv4(PORT.udp()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let until = StdInstant::now() + Duration::from_secs(20);
        loop {
            for _ in 0..10 {
                socket.send_to(&datagram(), ("127.0.0.1", port)).unwrap();
                std::thread::sleep(Duration::from_millis(10));
            }
            let out = String::from_utf8_lossy(&container.stdout_to_vec().unwrap()).replace("\": ", "\":");
            if expected.iter().all(|e| out.contains(e)) {
                return;
            }
            assert!(StdInstant::now() < until, "expected {expected:?}: {}", out.lines().take(5).collect::<Vec<_>>().join("\n"));
        }
    }

    /// Every second SPDU is signed with other key material, which they must refuse.
    fn alternating(mut frame: impl FnMut() -> Vec<u8>) -> impl FnMut() -> Vec<u8> {
        let mut senders = [Sender::new(Version::V2, Some(key(SECRET)), 0), Sender::new(Version::V2, Some(key([9; 16])), 0)];
        let mut turn = 0;
        move || {
            turn += 1;
            let frame = frame();
            senders[turn % 2].wrap(&[Payload::from_frame(&frame).unwrap()]).unwrap()
        }
    }

    fn goose_to(stack: &Stack) {
        if !docker() {
            return;
        }
        let config = goose::PublisherConfig::new(header(ETHERTYPE_GOOSE, 0x1002), GOCB, "InteropIEDInteropLD/LLN0$dsGooseBool").with_go_id("InteropGooseBool");
        let mut publisher = goose::Publisher::new(config, &[Value::Boolean(false)], UtcTime::default()).unwrap();
        let (mut now, mut on) = (Instant::ZERO, false);
        let frames = move || {
            now = now.plus_millis(10_000);
            on = !on;
            publisher.publish(now, &[Value::Boolean(on)], UtcTime::default()).unwrap();
            publisher.poll_transmit().unwrap().to_vec()
        };
        let state = format!("\"gocbRef\":\"{GOCB}\"");
        send(
            stack,
            "goose-subscriber",
            &[&state, "\"goID\":\"InteropGooseBool\"", "\"appID\":\"0x1002\"", "\"reject\"", "\"authentication\""],
            alternating(frames),
        );
    }

    fn sv_to(stack: &Stack) {
        if !docker() {
            return;
        }
        let config = sv::PublisherConfig::new(header(ETHERTYPE_SV, 0x4000), SV_ID, sv::SvProfile::LE_80_50HZ);
        let mut publisher = sv::Publisher::new(config).unwrap();
        let mut now = Instant::ZERO;
        let frames = move || {
            now = now.plus_millis(1);
            publisher.publish(now, &[&[0; 64]]).unwrap();
            publisher.poll_transmit().unwrap().to_vec()
        };
        send(stack, "sv-subscriber", &[&format!("\"svID\":\"{SV_ID}\""), "\"reject\"", "\"authentication\""], alternating(frames));
    }

    #[test]
    fn libiec61850_goose_reaches_this_receiver() {
        goose_from(&LIBIEC61850, "2");
    }

    #[test]
    fn dscsystems_goose_reaches_this_receiver_in_both_versions() {
        goose_from(&DSCSYSTEMS, "1");
        goose_from(&DSCSYSTEMS, "2");
    }

    #[test]
    fn libiec61850_sv_reaches_this_receiver() {
        sv_from(&LIBIEC61850, "2");
    }

    #[test]
    fn dscsystems_sv_reaches_this_receiver_in_both_versions() {
        sv_from(&DSCSYSTEMS, "1");
        sv_from(&DSCSYSTEMS, "2");
    }

    #[test]
    fn this_goose_reaches_libiec61850() {
        goose_to(&LIBIEC61850);
    }

    #[test]
    fn this_goose_reaches_dscsystems() {
        goose_to(&DSCSYSTEMS);
    }

    #[test]
    fn this_sv_reaches_libiec61850() {
        sv_to(&LIBIEC61850);
    }

    #[test]
    fn this_sv_reaches_dscsystems() {
        sv_to(&DSCSYSTEMS);
    }
}
