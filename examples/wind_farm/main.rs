//! A wind farm on IEC 61850 MMS (IEC 61400-25-4): three turbines and a plant controller from
//! one SCL file, curtailed by an ordinary control.
//!
//! Run it with `cargo run --example wind_farm`. It serves on loopback only. A farm network
//! should reach the server through `Server::serve_stream` over TLS.

#![allow(clippy::print_stdout)]

mod controller;

use std::time::{Duration, Instant};

use iec61850_kit::Fc;
use iec61850_kit::client::Client;
use iec61850_kit::proto::data::{Typed, Value};
use iec61850_kit::server::{Ied, Server};

fn main() -> iec61850_kit::Result<()> {
    let ied = Ied::from_scl(include_str!("farm.icd"), Some("WPP"))?;
    let mut server = Server::bind("127.0.0.1:0", ied)?;
    let _controller = controller::install(&mut server);
    let addr = server.local_addr()?.to_string();
    std::thread::spawn(move || server.run());
    println!("serving the farm on {addr}");

    let mut c = Client::connect(&addr)?;
    println!("logical devices: {:?}", c.server_directory()?);
    print_output(&mut c)?;

    // Curtail the plant to 6 MW: each of the three turbines goes to 2 MW.
    c.control("WPPPLANT/WAPC1.WSpt").execute(&Value::analogue(6.0e6))?;
    wait_for(&mut c, 2.0e6)?;
    print_output(&mut c)?;

    // 12 MW is more than the plant can deliver, so the controller refuses it.
    match c.control("WPPPLANT/WAPC1.WSpt").execute(&Value::analogue(12.0e6)) {
        Err(e) => println!("12 MW refused: {e}"),
        Ok(_) => println!("12 MW accepted"),
    }
    c.release()
}

fn print_output(c: &mut Client) -> iec61850_kit::Result<()> {
    for ld in controller::TURBINES {
        let w = c.read(&format!("{ld}/WTUR1.W.mag.f"), Fc::MX)?.as_f64().unwrap_or(f64::NAN);
        let wind = c.read(&format!("{ld}/WMET1.HorWdSpd.mag.f"), Fc::MX)?.as_f64().unwrap_or(f64::NAN);
        println!("{ld}: {:.1} MW at {wind} m/s", w / 1e6);
    }
    Ok(())
}

/// The controller applies a setpoint on its own thread, so wait until turbine 1 shows it.
fn wait_for(c: &mut Client, watts: f64) -> iec61850_kit::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if c.read("WPPWTG1/WTUR1.W.mag.f", Fc::MX)?.as_f64() == Some(watts) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(iec61850_kit::Error::Io(String::from("the turbines did not follow the setpoint")))
}
