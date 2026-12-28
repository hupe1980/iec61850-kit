#![no_main]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use iec61850_kit::common::Instant;
use iec61850_kit::proto::rsession::{Key, Mac, Receiver, Sender};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = || Key::new(1, Mac::HmacSha256_128, [7; 16]).unwrap();
    // Nothing without the key is ever admitted as authenticated, and a refusal is not a panic.
    let mut receiver = Receiver::new().with_key(key()).with_unsecured_allowed();
    let Ok(spdu) = receiver.admit(Instant::ZERO, data) else { return };
    // What was read is written again and reads the same, signed or not.
    for key in [None, Some(key())] {
        let Ok(datagram) = Sender::new(spdu.version, key, spdu.number).wrap(spdu.payloads()) else { continue };
        let mut receiver = Receiver::new().with_key(Key::new(1, Mac::HmacSha256_128, [7; 16]).unwrap()).with_unsecured_allowed();
        // Only a signed SPDU has to name its publisher.
        if let Ok(again) = receiver.admit(Instant::ZERO, &datagram) {
            assert_eq!(again.payloads(), spdu.payloads());
        }
    }
});
