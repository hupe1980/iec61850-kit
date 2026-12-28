//! The plant controller of the wind farm example: check a setpoint, share it across turbines.
//!
//! A real farm controller ramps and balances; this one divides the setpoint equally among the
//! turbines that are available and caps each at its rating. Replace [`share`] with your own.

use std::sync::mpsc;
use std::thread::JoinHandle;

use iec61850_kit::common::{Clock, SystemClock};
use iec61850_kit::proto::data::{Typed, Value};
use iec61850_kit::proto::mms::control::AddCause;
use iec61850_kit::server::{CommandId, Execution, Server, ServerHandle, Stage};

/// The plant's active-power setpoint, in watts.
pub const SETPOINT: &str = "WPPPLANT/WAPC1$CO$WSpt";
/// The turbines' logical devices.
pub const TURBINES: [&str; 3] = ["WPPWTG1", "WPPWTG2", "WPPWTG3"];
/// One turbine's rated active power, in watts.
pub const RATED_W: f32 = 3.0e6;
/// The plant's rated active power, in watts.
pub const PLANT_W: f32 = RATED_W * 3.0;

/// The setpoint in watts, or why it is refused: it must be a finite number from 0 to
/// [`PLANT_W`].
pub fn validate(ctl_val: &Value) -> Result<f32, AddCause> {
    let watts = ctl_val.member(0).and_then(Typed::as_f64).ok_or(AddCause::InconsistentParameters)?;
    let watts = watts as f32;
    if watts.is_finite() && (0.0..=PLANT_W).contains(&watts) { Ok(watts) } else { Err(AddCause::InconsistentParameters) }
}

/// Each turbine's share of `setpoint`: equal among the available turbines, capped at
/// [`RATED_W`]. An unavailable turbine gets 0.
pub fn share(setpoint: f32, available: &[bool]) -> Vec<f32> {
    let running: f32 = available.iter().map(|a| f32::from(u8::from(*a))).sum();
    let each = if running == 0.0 { 0.0 } else { (setpoint / running).min(RATED_W) };
    available.iter().map(|a| if *a { each } else { 0.0 }).collect()
}

/// Install the controller: the hook checks every setpoint and a worker thread applies it.
///
/// The hook runs while the server holds its model, so it only checks and hands over. The
/// worker reads which turbines are available (`Beh` on or test) and commits every turbine's
/// new output and the plant's setpoint in one transaction, so no client sees half a curtailment.
pub fn install(server: &mut Server) -> JoinHandle<()> {
    let (tx, rx) = mpsc::channel::<(CommandId, f32)>();
    server.on_control(Box::new(move |event| {
        if event.object != SETPOINT || event.stage != Stage::Operate {
            return Ok(Execution::Done);
        }
        let watts = validate(&event.request.ctl_val)?;
        // The worker only stops when the server is gone, and then nobody is listening.
        let _ = tx.send((event.id, watts));
        Ok(Execution::Pending)
    }));
    let handle = server.handle();
    std::thread::spawn(move || {
        for (command, watts) in rx {
            apply(&handle, watts);
            // Only now is the command carried out, and the client told so.
            handle.complete_control(command, Ok(()));
        }
    })
}

/// Write each turbine's share into its `WTUR` and `WGEN`, and the setpoint now in force.
fn apply(handle: &ServerHandle, setpoint: f32) {
    let available: Vec<bool> =
        TURBINES.iter().map(|ld| matches!(handle.read(&format!("{ld}/WTUR1$ST$Beh$stVal")).and_then(|v| v.as_i64()), Some(1 | 3))).collect();
    let mut txn = handle.txn();
    for (ld, watts) in TURBINES.iter().zip(share(setpoint, &available)) {
        txn.set(&format!("{ld}/WTUR1$MX$W$mag"), Value::analogue(watts));
        txn.set(&format!("{ld}/WGEN1$MX$W$mag"), Value::analogue(watts));
    }
    txn.set("WPPPLANT/WAPC1$MX$WSpt$mxVal", Value::analogue(setpoint));
    txn.set("WPPPLANT/WAPC1$MX$WSpt$t", Value::UtcTime(SystemClock.now()));
    txn.commit();
}
