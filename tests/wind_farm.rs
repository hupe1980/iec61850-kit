//! A wind farm (IEC 61400-25) served from its SCL file and curtailed over MMS.
//!
//! The controller under test is the example's own, so the code a reader copies is the code
//! that passes these tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;
#[path = "../examples/wind_farm/controller.rs"]
mod controller;

use std::time::{Duration, Instant};

use iec61850_kit::client::{Client, ControlModel};
use iec61850_kit::common::Edition;
use iec61850_kit::proto::data::{Typed, Value};
use iec61850_kit::proto::mms::control::AddCause;
use iec61850_kit::scl::{self, LoadOptions, Scl};
use iec61850_kit::server::{Ied, Server, ServerHandle};
use iec61850_kit::{Error, Fc};

const FARM: &str = include_str!("../examples/wind_farm/farm.icd");

/// Serve `xml` with the example's controller and return its address and handle.
fn serve(xml: &str) -> (String, ServerHandle) {
    let mut server = Server::bind("127.0.0.1:0", Ied::from_scl(xml, Some("WPP")).unwrap()).unwrap();
    let _worker = controller::install(&mut server);
    let addr = server.local_addr().unwrap().to_string();
    let handle = server.handle();
    std::thread::spawn(move || server.run());
    (addr, handle)
}

fn output(c: &mut Client) -> Vec<f64> {
    let mut out = Vec::new();
    for ld in controller::TURBINES {
        for ln in ["WTUR1", "WGEN1"] {
            out.push(c.read(&format!("{ld}/{ln}.W.mag.f"), Fc::MX).unwrap().as_f64().unwrap());
        }
    }
    out
}

/// Poll until every turbine shows `expected` (in `WTUR` and `WGEN`), or fail after a second.
fn wait_for(c: &mut Client, expected: &[f64; 3]) {
    let want: Vec<f64> = expected.iter().flat_map(|w| [*w, *w]).collect();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let got = output(c);
        if got == want {
            return;
        }
        assert!(Instant::now() < deadline, "turbines read {got:?}, expected {want:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn setpoint(c: &mut Client, watts: f32) -> iec61850_kit::Result<()> {
    c.control("WPPPLANT/WAPC1.WSpt").execute(&Value::analogue(watts)).map(|_| ())
}

fn refused_with(result: iec61850_kit::Result<()>, cause: AddCause) {
    match result {
        Err(Error::ControlRejected { add_cause }) => assert_eq!(AddCause::from_code(add_cause), cause),
        other => panic!("expected {cause:?}, got {other:?}"),
    }
}

#[test]
fn the_farm_loads_strictly_and_validates() {
    let model = Scl::parse(FARM).unwrap().model_with(Some("WPP"), LoadOptions { strict: true }).unwrap();
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let report = scl::validate(FARM, 50, Edition::Ed2_1).unwrap();
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn a_client_browses_the_turbines_and_the_plant() {
    let (addr, _handle) = serve(FARM);
    let mut c = Client::connect(&addr).unwrap();
    assert_eq!(c.server_directory().unwrap(), ["WPPPLANT", "WPPWTG1", "WPPWTG2", "WPPWTG3"]);
    assert_eq!(output(&mut c), [3.0e6; 6]);
    assert_eq!(c.read("WPPWTG2/WMET1.HorWdSpd.mag.f", Fc::MX).unwrap().as_f64(), Some(12.0));
    assert_eq!(c.read_control_model("WPPPLANT/WAPC1.WSpt").unwrap(), ControlModel::DirectNormal);
}

#[test]
fn a_setpoint_curtails_every_turbine_to_its_share() {
    let (addr, _handle) = serve(FARM);
    let mut c = Client::connect(&addr).unwrap();
    setpoint(&mut c, 6.0e6).unwrap();
    wait_for(&mut c, &[2.0e6; 3]);
    // With no code of its own, the server publishes the accepted setpoint as `mxVal`.
    assert_eq!(c.read("WPPPLANT/WAPC1.WSpt.mxVal.f", Fc::MX).unwrap().as_f64(), Some(6.0e6));
    assert!(c.read("WPPPLANT/WAPC1.WSpt.t", Fc::MX).unwrap().as_utc_time().is_some_and(|t| t.seconds > 0));
}

#[test]
fn an_impossible_setpoint_is_refused_and_changes_nothing() {
    let (addr, _handle) = serve(FARM);
    let mut c = Client::connect(&addr).unwrap();
    for watts in [12.0e6, -1.0, f32::NAN, f32::INFINITY] {
        refused_with(setpoint(&mut c, watts), AddCause::InconsistentParameters);
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(output(&mut c), [3.0e6; 6]);
    assert_eq!(c.read("WPPPLANT/WAPC1.WSpt.mxVal.f", Fc::MX).unwrap().as_f64(), Some(9.0e6));
}

#[test]
fn a_plant_under_test_refuses_an_ordinary_setpoint() {
    let (addr, handle) = serve(FARM);
    handle.txn().set("WPPPLANT/WAPC1$ST$Beh$stVal", Value::Integer(3)).commit();
    let mut c = Client::connect(&addr).unwrap();
    refused_with(setpoint(&mut c, 6.0e6), AddCause::BlockedByMode);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(output(&mut c), [3.0e6; 6]);
}

#[test]
fn a_turbine_that_is_off_gets_no_share() {
    let (addr, handle) = serve(FARM);
    handle.txn().set("WPPWTG2/WTUR1$ST$Beh$stVal", Value::Integer(5)).commit();
    let mut c = Client::connect(&addr).unwrap();
    setpoint(&mut c, 4.0e6).unwrap();
    wait_for(&mut c, &[2.0e6, 0.0, 2.0e6]);
    // Two turbines cannot deliver 9 MW: each stops at its rating.
    setpoint(&mut c, 9.0e6).unwrap();
    wait_for(&mut c, &[3.0e6, 0.0, 3.0e6]);
}

#[test]
fn select_before_operate_with_enhanced_security_curtails_too() {
    let xml = FARM.replace("<Val>direct-with-normal-security</Val>", "<Val>sbo-with-enhanced-security</Val>");
    let (addr, _handle) = serve(&xml);
    let mut c = Client::connect(&addr).unwrap();
    assert_eq!(c.read_control_model("WPPPLANT/WAPC1.WSpt").unwrap(), ControlModel::SboEnhanced);
    let termination = c.control("WPPPLANT/WAPC1.WSpt").model(ControlModel::SboEnhanced).execute(&Value::analogue(3.0e6)).unwrap();
    assert!(termination.is_some(), "enhanced security ends with a command termination");
    wait_for(&mut c, &[1.0e6; 3]);
}

/// Wireshark reads the curtailment as what was sent, and a repeated setpoint is no change.
#[test]
fn the_curtailment_dissects_in_wireshark() {
    if common::tshark().is_none() {
        assert!(std::env::var_os("IEC61850_REQUIRE_TSHARK").is_none(), "tshark is required");
        return;
    }
    let (target, _handle) = serve(FARM);
    let (addr, log) = common::recording_proxy(target);
    let mut c = Client::connect(&addr).unwrap();
    c.server_directory().unwrap();
    c.enable_rcb("WPPWTG1/LLN0$RP$rpOutput01", Fc::RP, &iec61850_kit::client::RcbSettings::new().with_trg_ops(iec61850_kit::client::TrgOps::EVENTS)).unwrap();
    setpoint(&mut c, 6.0e6).unwrap();
    let report = c.next_report(Duration::from_secs(2)).unwrap().expect("the curtailment is reported");
    assert_eq!(report.rpt_id, "WTG1Output");
    setpoint(&mut c, 6.0e6).unwrap();
    assert!(c.next_report(Duration::from_millis(300)).unwrap().is_none(), "an unchanged setpoint is not a data change");
    c.release().unwrap();
    std::thread::sleep(Duration::from_millis(200));

    let text = common::dissect("wind-farm", &log.lock().unwrap());
    assert!(!text.contains("_ws.malformed"), "malformed PDU in the capture:\n{text}");
    assert!(!text.contains("\"_ws.expert.severity\": \"Error\""), "expert error in the capture:\n{text}");
    for needle in [
        "\"mms.domainId\": \"WPPPLANT\"",
        "\"mms.objectName_domain_specific_itemId\": \"WAPC1$CO$WSpt$Oper\"",
        // FLOAT32 with its exponent-width octet: 6 MW in the operate, 2 MW in the report.
        "\"mms.floating_point\": \"08:4a:b7:1b:00\"",
        "\"mms.floating_point\": \"08:49:f4:24:00\"",
        "\"mms.vmd_specific\": \"RPT\"",
        "\"mms.informationReport_element\"",
    ] {
        assert!(text.contains(needle), "missing {needle} in the dissection");
    }
}

#[test]
fn the_controller_shares_and_validates() {
    assert_eq!(controller::share(6.0e6, &[true; 3]), [2.0e6; 3]);
    assert_eq!(controller::share(9.0e6, &[true, false, true]), [3.0e6, 0.0, 3.0e6]);
    assert_eq!(controller::share(1.0e6, &[false; 3]), [0.0; 3]);
    assert_eq!(controller::validate(&Value::analogue(0.0)), Ok(0.0));
    assert_eq!(controller::validate(&Value::Float32(1.0)), Err(AddCause::InconsistentParameters));
}
