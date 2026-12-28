//! Routable GOOSE (IEC TR 61850-90-5): a trip carried over UDP, authenticated with an HMAC.
//!
//! Publisher and subscriber share a key and talk over loopback; a datagram that is replayed and
//! one that is altered are refused. Run it with
//! `cargo run --features routable --example routable_goose`.

use std::net::UdpSocket;
use std::time::Duration;

use iec61850_kit::common::{Clock, Instant, MacAddr, SystemClock};
use iec61850_kit::proto::data::Value;
use iec61850_kit::proto::ethernet::{ETHERTYPE_GOOSE, FrameHeader};
use iec61850_kit::proto::goose::{Publisher, PublisherConfig, Subscriber, SubscriberConfig, SubscriptionKey};
use iec61850_kit::proto::rsession::{Key, Mac, Payload, Receiver, Sender, Version};

const GOCB: &str = "IED1LD0/LLN0$GO$gcbTrip";
const APPID: u16 = 0x0001;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In a substation this comes from the key distribution centre or the engineering tool.
    let secret = [0x2A; 32];
    // The addresses a GOOSE subscription is matched by; over UDP no frame is sent with them.
    let header = FrameHeader {
        dst: MacAddr::GOOSE_BASE,
        src: MacAddr([2, 0, 0, 0, 0, 1]),
        vlan: None,
        ethertype: ETHERTYPE_GOOSE,
        appid: APPID,
        reserved1: 0,
        reserved2: 0,
    };

    // The IANA port is 102, which needs privileges; the example takes a free one.
    let inbound = UdpSocket::bind("127.0.0.1:0")?;
    inbound.set_read_timeout(Some(Duration::from_secs(2)))?;
    let outbound = UdpSocket::bind("127.0.0.1:0")?;

    let now = Instant::ZERO;
    let mut publisher = Publisher::new(PublisherConfig::new(header, GOCB, "IED1LD0/LLN0$dsTrip"), &[Value::Boolean(false)], SystemClock.now())?;
    // The clock gives the first number, so a restarted publisher never repeats one.
    let mut sender = Sender::new(Version::V2, Some(Key::new(1, Mac::HmacSha256_128, secret)?), SystemClock.now().seconds);
    publisher.publish(now, &[Value::Boolean(true)], SystemClock.now())?;
    while let Some(frame) = publisher.poll_transmit() {
        let datagram = sender.wrap(&[Payload::from_frame(frame)?])?;
        outbound.send_to(&datagram, inbound.local_addr()?)?;
    }

    let mut receiver = Receiver::new().with_key(Key::new(1, Mac::HmacSha256_128, secret)?);
    let mut subscriber = Subscriber::new(SubscriberConfig::new(SubscriptionKey { dst: header.dst, appid: APPID, gocb_ref: GOCB.into() }));
    let mut buffer = vec![0; 65_535];
    let (length, from) = inbound.recv_from(&mut buffer)?;
    buffer.truncate(length);

    let spdu = receiver.admit(now, &buffer)?;
    println!("SPDU {} from {from}, authenticated with key {:?}", spdu.number, spdu.key_id);
    for payload in spdu.payloads() {
        for event in subscriber.feed(now, &payload.to_frame(&header)?) {
            println!("  {event:?}");
        }
    }

    println!("replayed: {}", receiver.admit(now, &buffer).err().ok_or("a replay was admitted")?);
    if let Some(octet) = buffer.get_mut(40) {
        *octet ^= 1;
    }
    println!("altered:  {}", receiver.admit(now, &buffer).err().ok_or("an altered datagram was admitted")?);
    Ok(())
}
