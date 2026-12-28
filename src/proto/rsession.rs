//! R-GOOSE and R-SV: GOOSE and Sampled Values carried over UDP in the session protocol of
//! IEC TR 61850-90-5, authenticated with an HMAC.
//!
//! The APDUs are the ones the process bus carries, so the publishers and subscribers of
//! [`goose`](crate::proto::goose) and [`sv`](crate::proto::sv) are used as they are: a
//! [`Sender`] wraps the frames a publisher emits, and what a [`Receiver`] admits turns back into
//! frames for a subscriber. Like them it owns no socket; the UDP port is 102.
//!
//! ```
//! use iec61850_kit::common::Instant;
//! use iec61850_kit::proto::rsession::{Key, Mac, Payload, PayloadKind, Receiver, Sender, Version};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let goose_apdu = [0x61, 0x03, 0x80, 0x01, b'G'];
//! let key = || Key::new(1, Mac::HmacSha256_128, [0x5A; 16]);
//! let mut sender = Sender::new(Version::V2, Some(key()?), 0);
//! let mut receiver = Receiver::new().with_key(key()?);
//!
//! let payload = Payload { kind: PayloadKind::Goose, simulation: false, appid: 0x1002, apdu: &goose_apdu };
//! let datagram = sender.wrap(&[payload])?;
//!
//! let now = Instant::ZERO;
//! let spdu = receiver.admit(now, &datagram)?;
//! assert_eq!(spdu.payloads(), [payload]);
//! // The same datagram again is a replay.
//! assert!(receiver.admit(now, &datagram).is_err());
//! # Ok(()) }
//! ```
//!
//! **Two headers are in use.** Version 1 is the one the TR prints, with a
//! `SecurityAlgorithms` field; version 2 leaves the algorithm to the key and adds an
//! initialization vector. A receiver reads both. The length indicators and the SPDU length are
//! read but not relied on, because the stacks that emit them disagree about what they count.
//! An APDU length may count its own two octets, as deployed stacks send it, or not.
//!
//! **Not implemented:** AES-GCM and AES-GMAC, and key distribution (GDOI). An encrypted SPDU is
//! refused as [`Refusal::Encrypted`]; keys are the caller's.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use hmac::{Hmac, KeyInit, Mac as _};
use sha2::Sha256;

use crate::ber::{Cursor, Tag};
use crate::common::{Error, Instant, Result};
use crate::proto::ethernet::{ETHERTYPE_GOOSE, ETHERTYPE_SV, Frame, FrameHeader, RESERVED1_SIMULATION};

/// The UDP port of IEC TR 61850-90-5.
pub const PORT: u16 = 102;

/// The largest SPDU a UDP datagram carries, and the largest [`Sender::wrap`] produces.
pub const MAX_SPDU: usize = 65_507;

const CLTP: [u8; 2] = [0x01, 0x40];
const COMMON_HEADER: u8 = 0x80;
const SIGNATURE: u8 = 0x85;
/// Octets of the common header up to and including the version.
const COMMON_FIXED: usize = 10;

/// Which session header is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// The header of IEC TR 61850-90-5:2012: `SecurityAlgorithms`, then the key identifier.
    V1,
    /// The key identifier, then an initialization vector; the key implies the algorithm.
    V2,
}

/// The HMAC that authenticates an SPDU. The number is the bits of SHA-256 output kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum Mac {
    /// Ten octets.
    HmacSha256_80,
    /// Sixteen octets.
    HmacSha256_128,
    /// All thirty-two octets.
    HmacSha256_256,
}

impl Mac {
    /// Octets of the authentication value.
    pub const fn len(self) -> usize {
        match self {
            Mac::HmacSha256_80 => 10,
            Mac::HmacSha256_128 => 16,
            Mac::HmacSha256_256 => 32,
        }
    }

    /// Never: every algorithm produces a value.
    pub const fn is_empty(self) -> bool {
        false
    }

    /// The code of a version 1 header (TR Table 9).
    const fn code(self) -> u8 {
        match self {
            Mac::HmacSha256_80 => 1,
            Mac::HmacSha256_128 => 2,
            Mac::HmacSha256_256 => 3,
        }
    }
}

/// A shared key: its identifier on the wire, the algorithm it is for and the secret.
///
/// One key authenticates a whole group, so every receiver that can verify an SPDU could also
/// have made it.
#[derive(Clone)]
pub struct Key {
    id: u32,
    mac: Mac,
    hmac: Hmac<Sha256>,
    current_since: u32,
    minutes_to_next: i16,
}

impl Key {
    /// Identifier zero means "no key" on the wire, and a secret under sixteen octets is weaker
    /// than the shortest algorithm it could be used with; both are refused.
    pub fn new(id: u32, mac: Mac, secret: impl AsRef<[u8]>) -> Result<Key> {
        let secret = secret.as_ref();
        if id == 0 {
            return Err(Error::InvalidValue("key identifier 0 means unsecured"));
        }
        if secret.len() < 16 {
            return Err(Error::InvalidValue("a key needs at least 16 octets"));
        }
        let hmac = Hmac::new_from_slice(secret).map_err(|_| Error::InvalidValue("unusable key"))?;
        Ok(Key { id, mac, hmac, current_since: 0, minutes_to_next: 0 })
    }

    /// Announce when this key came into use (seconds since the epoch, not leap-adjusted) and
    /// in how many minutes the next one will; negative when none is scheduled.
    #[must_use]
    pub const fn with_schedule(mut self, current_since: u32, minutes_to_next: i16) -> Key {
        self.current_since = current_since;
        self.minutes_to_next = minutes_to_next;
        self
    }

    /// The identifier.
    pub const fn id(&self) -> u32 {
        self.id
    }

    fn sign(&self, covered: &[u8], out: &mut Vec<u8>) {
        let tag = self.hmac.clone().chain_update(covered).finalize().into_bytes();
        out.extend(tag.iter().take(self.mac.len()));
    }

    /// Compares in constant time.
    fn verifies(&self, covered: &[u8], given: &[u8]) -> bool {
        given.len() == self.mac.len() && self.hmac.clone().chain_update(covered).verify_truncated_left(given).is_ok()
    }
}

/// The secret is never printed.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("id", &self.id).field("mac", &self.mac).finish_non_exhaustive()
    }
}

/// What an SPDU carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// A `goosePdu`.
    Goose,
    /// A `savPdu`.
    Sv,
}

impl PayloadKind {
    const fn session(self) -> u8 {
        match self {
            PayloadKind::Goose => 0xA1,
            PayloadKind::Sv => 0xA2,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            PayloadKind::Goose => 0x81,
            PayloadKind::Sv => 0x82,
        }
    }

    const fn ethertype(self) -> u16 {
        match self {
            PayloadKind::Goose => ETHERTYPE_GOOSE,
            PayloadKind::Sv => ETHERTYPE_SV,
        }
    }
}

/// One GOOSE or SV APDU with the fields its Ethernet header would have carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payload<'a> {
    /// GOOSE or SV.
    pub kind: PayloadKind,
    /// Sent by a test set in place of the configured publisher.
    pub simulation: bool,
    /// The application identifier.
    pub appid: u16,
    /// The encoded APDU.
    pub apdu: &'a [u8],
}

impl<'a> Payload<'a> {
    /// The payload of an Ethernet frame, as a publisher emits it.
    pub fn from_frame(frame: &'a [u8]) -> Result<Payload<'a>> {
        let frame = Frame::parse(frame)?;
        let kind = match frame.ethertype {
            ETHERTYPE_GOOSE => PayloadKind::Goose,
            ETHERTYPE_SV => PayloadKind::Sv,
            _ => return Err(Error::InvalidValue("neither GOOSE nor SV")),
        };
        Ok(Payload { kind, simulation: frame.reserved1 & RESERVED1_SIMULATION != 0, appid: frame.appid, apdu: frame.apdu })
    }

    /// The name the publisher goes by: `gocbRef`, or the `svID` of the first ASDU.
    fn publisher(&self) -> Option<&'a [u8]> {
        let mut at = Cursor::new(self.apdu).next_required().ok()?.children();
        if self.kind == PayloadKind::Sv {
            // savPdu ::= { noASDU [0], …, seqASDU [2] { ASDU ::= SEQUENCE { svID [0], … } } }
            at = at.by_ref().find_map(|t| t.ok().filter(|t| t.tag == Tag::context_constructed(2)))?.children();
            at = at.next_required().ok()?.children();
        }
        let name = at.next_required().ok()?;
        (name.tag == Tag::context(0)).then_some(name.value)
    }

    /// The Ethernet frame this payload would have been, addressed by `header`, for a
    /// subscriber's `on_frame`. The kind, APPID and simulation flag are the payload's own.
    pub fn to_frame(&self, header: &FrameHeader) -> Result<Vec<u8>> {
        let mut header = *header;
        header.ethertype = self.kind.ethertype();
        header.appid = self.appid;
        header.reserved1 = if self.simulation { RESERVED1_SIMULATION } else { 0 };
        header.to_frame(self.apdu)
    }
}

/// Wraps payloads into SPDUs, numbering and signing them.
#[derive(Clone, Debug)]
pub struct Sender {
    version: Version,
    key: Option<Key>,
    number: u32,
}

impl Sender {
    /// `first_number` is the number of the first SPDU. A receiver with replay protection
    /// remembers the highest it has seen, so a sender that restarts must not start lower: take
    /// it from a clock, such as the seconds since the epoch, or from storage.
    ///
    /// Without a key the SPDUs are unsecured, and most receivers refuse them.
    pub const fn new(version: Version, key: Option<Key>, first_number: u32) -> Sender {
        Sender { version, key, number: first_number }
    }

    /// Sign with another key from the next SPDU on.
    pub fn set_key(&mut self, key: Key) {
        self.key = Some(key);
    }

    /// The number the next SPDU gets.
    pub const fn next_number(&self) -> u32 {
        self.number
    }

    /// One datagram carrying `payloads`, which are all of one kind.
    pub fn wrap(&mut self, payloads: &[Payload<'_>]) -> Result<Vec<u8>> {
        let kind = payloads.first().ok_or(Error::InvalidValue("an SPDU carries at least one payload"))?.kind;
        if payloads.iter().any(|p| p.kind != kind) {
            return Err(Error::InvalidValue("an SPDU carries GOOSE or SV, not both"));
        }
        let user_data = payloads.iter().map(|p| 6 + p.apdu.len()).sum::<usize>();
        let header = match self.version {
            Version::V1 => COMMON_FIXED + 12,
            Version::V2 => COMMON_FIXED + 11,
        };
        let signature = self.key.as_ref().map_or(0, |k| 2 + k.mac.len());
        let total = CLTP.len() + 4 + header + 4 + user_data + signature;
        if total > MAX_SPDU {
            return Err(Error::InvalidValue("the payloads do not fit one datagram"));
        }
        let narrow = |n: usize| u32::try_from(n).map_err(|_| Error::InvalidValue("length out of range"));

        let mut out = Vec::with_capacity(total);
        out.extend(CLTP);
        // Both indicators as the TR's fields add up: the session header is everything up to
        // the user data, the common header its part before the security fields.
        out.push(kind.session());
        out.push(u8::try_from(2 + header).map_err(|_| Error::InvalidValue("length out of range"))?);
        out.extend([COMMON_HEADER, 10]);
        // Every octet after this field.
        out.extend(narrow(header - 4 + 4 + user_data + signature)?.to_be_bytes());
        out.extend(self.number.to_be_bytes());
        out.extend(match self.version {
            Version::V1 => [0, 1],
            Version::V2 => [0, 2],
        });
        let (id, since, next, code) = self.key.as_ref().map_or((0, 0, 0, 0), |k| (k.id, k.current_since, k.minutes_to_next, k.mac.code()));
        out.extend(since.to_be_bytes());
        out.extend(next.to_be_bytes());
        if self.version == Version::V1 {
            out.extend([0, code]);
        }
        out.extend(id.to_be_bytes());
        if self.version == Version::V2 {
            out.push(0);
        }
        out.extend(narrow(user_data)?.to_be_bytes());
        for p in payloads {
            out.push(p.kind.tag());
            out.push(u8::from(p.simulation));
            out.extend(p.appid.to_be_bytes());
            // Counting its own two octets, the form deployed receivers insist on.
            out.extend(u16::try_from(p.apdu.len() + 2).map_err(|_| Error::InvalidValue("APDU too long"))?.to_be_bytes());
            out.extend(p.apdu);
        }
        if let Some(key) = &self.key {
            let mut tag = Vec::with_capacity(key.mac.len());
            key.sign(&out, &mut tag);
            out.push(SIGNATURE);
            out.push(u8::try_from(tag.len()).map_err(|_| Error::InvalidValue("length out of range"))?);
            out.extend(tag);
        }
        self.number = self.number.wrapping_add(1);
        Ok(out)
    }
}

/// Why a [`Receiver`] did not admit a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// It is not an SPDU this module reads.
    Malformed(&'static str),
    /// It names a key this receiver does not have.
    UnknownKey(u32),
    /// The authentication value is missing, of another algorithm, or wrong.
    Authentication,
    /// It carries no key, and the receiver was not told to allow that.
    Unsecured,
    /// The payload is encrypted, which this crate does not implement.
    Encrypted,
    /// This publisher's number was already received, or is too far behind the newest to tell.
    Replay(u32),
    /// More distinct publishers than the receiver keeps track of.
    TooManyPublishers,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Malformed(why) => write!(f, "malformed SPDU: {why}"),
            Refusal::UnknownKey(id) => write!(f, "no key with identifier {id}"),
            Refusal::Authentication => f.write_str("authentication failed"),
            Refusal::Unsecured => f.write_str("unsecured SPDU"),
            Refusal::Encrypted => f.write_str("encrypted SPDU"),
            Refusal::Replay(n) => write!(f, "SPDU {n} was already received or is too old"),
            Refusal::TooManyPublishers => f.write_str("too many publishers"),
        }
    }
}

impl core::error::Error for Refusal {}

/// An SPDU a [`Receiver`] admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spdu<'a> {
    /// Which header it had.
    pub version: Version,
    /// Its number in the sender's sequence.
    pub number: u32,
    /// The key that authenticated it; `None` when it was unsecured.
    pub key_id: Option<u32>,
    payloads: Vec<Payload<'a>>,
}

impl<'a> Spdu<'a> {
    /// The APDUs, in order. Never empty.
    pub fn payloads(&self) -> &[Payload<'a>] {
        &self.payloads
    }
}

/// How far behind the newest number a late datagram may be.
const REPLAY_WINDOW: u32 = 64;

/// How many publishers' windows are kept. Only the holder of a key can add one.
const MAX_PUBLISHERS: usize = 4096;

/// The numbers seen from one publisher: the highest, and which of the 64 up to it.
#[derive(Clone, Copy, Debug)]
struct Window {
    highest: u32,
    seen: u64,
    last: Instant,
}

impl Window {
    /// Record `number`, or refuse it. The sequence wraps, so distance is modular.
    fn admit(&mut self, number: u32) -> bool {
        let ahead = number.wrapping_sub(self.highest);
        if ahead != 0 && ahead < 1 << 31 {
            self.seen = if ahead >= REPLAY_WINDOW { 0 } else { self.seen << ahead };
            self.seen |= 1;
            self.highest = number;
            return true;
        }
        let behind = self.highest.wrapping_sub(number);
        if behind >= REPLAY_WINDOW {
            return false;
        }
        let bit = 1 << behind;
        let new = self.seen & bit == 0;
        self.seen |= bit;
        new
    }
}

/// Verifies SPDUs and keeps out replays.
///
/// Replay protection is per key and per publisher, named by its `gocbRef` or `svID`: unlike the
/// address a datagram came from, that name is authenticated. It covers authenticated SPDUs
/// only, and starts with the first one received; the GOOSE subscriber's own `stNum`/`sqNum`
/// check stands behind it.
///
/// **A publisher that restarts its numbers looks exactly like a replay**, and stays refused
/// until [`Receiver::forget`] or, when that is set, the
/// [silence limit](Receiver::with_restart_after). Publishers that take their first number from
/// a clock do not have the problem ([`Sender::new`]).
#[derive(Clone, Debug, Default)]
pub struct Receiver {
    keys: BTreeMap<u32, Key>,
    allow_unsecured: bool,
    restart_after_ms: Option<u64>,
    windows: BTreeMap<u32, BTreeMap<Vec<u8>, Window>>,
}

impl Receiver {
    /// A receiver with no keys, which admits nothing yet.
    pub const fn new() -> Receiver {
        Receiver { keys: BTreeMap::new(), allow_unsecured: false, restart_after_ms: None, windows: BTreeMap::new() }
    }

    /// Accept SPDUs signed with `key`. During a key change both keys are held.
    #[must_use]
    pub fn with_key(mut self, key: Key) -> Receiver {
        self.add_key(key);
        self
    }

    /// Accept SPDUs that carry no key, from anyone who can reach the port.
    #[must_use]
    pub const fn with_unsecured_allowed(mut self) -> Receiver {
        self.allow_unsecured = true;
        self
    }

    /// Let a publisher start its numbers again after `ms` without a valid SPDU from it.
    ///
    /// This trades protection for availability: whoever can silence a publisher for that long
    /// can then play back what it recorded.
    #[must_use]
    pub const fn with_restart_after(mut self, ms: u64) -> Receiver {
        self.restart_after_ms = Some(ms);
        self
    }

    /// Add a key, replacing one with the same identifier. A replacement starts a new sequence.
    pub fn add_key(&mut self, key: Key) {
        self.windows.remove(&key.id);
        self.keys.insert(key.id, key);
    }

    /// Stop accepting a key.
    pub fn remove_key(&mut self, id: u32) {
        self.keys.remove(&id);
        self.windows.remove(&id);
    }

    /// Forget the numbers seen from `publisher`, a `gocbRef` or `svID`, which is known to have
    /// restarted its sequence.
    ///
    /// Not for a retry loop: calling it on every [`Refusal::Replay`] turns the protection off.
    pub fn forget(&mut self, publisher: &str) {
        for windows in self.windows.values_mut() {
            windows.remove(publisher.as_bytes());
        }
    }

    /// Check one datagram and hand over what it carries.
    pub fn admit<'a>(&mut self, now: Instant, datagram: &'a [u8]) -> core::result::Result<Spdu<'a>, Refusal> {
        let raw = Raw::parse(datagram)?;
        let key_id = if raw.key_id == 0 {
            if raw.encrypted {
                return Err(Refusal::Encrypted);
            }
            if !self.allow_unsecured {
                return Err(Refusal::Unsecured);
            }
            None
        } else {
            let key = self.keys.get(&raw.key_id).ok_or(Refusal::UnknownKey(raw.key_id))?;
            if raw.encrypted {
                return Err(Refusal::Encrypted);
            }
            if raw.mac_code.is_some_and(|code| code != key.mac.code()) || !key.verifies(raw.covered, raw.signature) {
                return Err(Refusal::Authentication);
            }
            Some(raw.key_id)
        };
        let payloads = payloads(raw.session, raw.user_data)?;
        // Only now: a number nobody signed must not move the window.
        if let Some(id) = key_id {
            let publisher = payloads.first().and_then(Payload::publisher).ok_or(Refusal::Malformed("the APDU names no publisher"))?;
            let restart = self.restart_after_ms;
            let windows = self.windows.entry(id).or_default();
            let known = windows.len();
            match windows.get_mut(publisher) {
                Some(window) if restart.is_none_or(|ms| now < window.last.plus_millis(ms)) => {
                    if !window.admit(raw.number) {
                        return Err(Refusal::Replay(raw.number));
                    }
                    window.last = now;
                }
                Some(window) => *window = Window { highest: raw.number, seen: 1, last: now },
                None if known >= MAX_PUBLISHERS => return Err(Refusal::TooManyPublishers),
                None => {
                    windows.insert(publisher.to_vec(), Window { highest: raw.number, seen: 1, last: now });
                }
            }
        }
        Ok(Spdu { version: raw.version, number: raw.number, key_id, payloads })
    }
}

/// The fields of an SPDU before anything is known to be authentic.
struct Raw<'a> {
    session: u8,
    version: Version,
    number: u32,
    mac_code: Option<u8>,
    encrypted: bool,
    key_id: u32,
    user_data: &'a [u8],
    /// Everything the authentication value covers: the datagram up to the end of the user data.
    covered: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Raw<'a> {
    fn parse(datagram: &'a [u8]) -> core::result::Result<Raw<'a>, Refusal> {
        let mut rest = Octets(datagram);
        if rest.array()? != CLTP {
            return Err(Refusal::Malformed("not a CLTP unit data TPDU"));
        }
        let [session, _session_length, common, _common_length] = rest.array()?;
        if common != COMMON_HEADER {
            return Err(Refusal::Malformed("no common session header"));
        }
        let _spdu_length = rest.u32()?;
        let number = rest.u32()?;
        let version = match rest.array()? {
            [0, 1] => Version::V1,
            [0, 2] => Version::V2,
            _ => return Err(Refusal::Malformed("unknown session protocol version")),
        };
        let _time_of_current_key = rest.u32()?;
        let _time_to_next_key: [u8; 2] = rest.array()?;
        let (mac_code, mut encrypted) = match version {
            Version::V1 => {
                let [encryption, mac] = rest.array()?;
                (Some(mac), encryption != 0)
            }
            Version::V2 => (None, false),
        };
        let key_id = rest.u32()?;
        if version == Version::V2 {
            let [iv] = rest.array()?;
            encrypted = iv != 0;
            rest.take(usize::from(iv))?;
        }
        let length = usize::try_from(rest.u32()?).map_err(|_| Refusal::Malformed("truncated"))?;
        let user_data = rest.take(length)?;
        let covered = datagram.get(..datagram.len() - rest.0.len()).unwrap_or_default();
        let signature = if rest.0.is_empty() {
            &[][..]
        } else {
            let [tag, length] = rest.array()?;
            if tag != SIGNATURE {
                return Err(Refusal::Malformed("unknown production after the user data"));
            }
            rest.take(usize::from(length))?
        };
        if !rest.0.is_empty() && !encrypted {
            return Err(Refusal::Malformed("octets after the signature"));
        }
        Ok(Raw { session, version, number, mac_code, encrypted, key_id, user_data, covered, signature })
    }
}

fn payloads(session: u8, user_data: &[u8]) -> core::result::Result<Vec<Payload<'_>>, Refusal> {
    let kind = match session {
        0xA1 => PayloadKind::Goose,
        0xA2 => PayloadKind::Sv,
        _ => return Err(Refusal::Malformed("neither a GOOSE nor an SV session")),
    };
    let mut rest = Octets(user_data);
    let mut out = Vec::new();
    while !rest.0.is_empty() {
        let [tag, simulation] = rest.array()?;
        if tag != kind.tag() {
            return Err(Refusal::Malformed("payload type does not match the session"));
        }
        let appid = u16::from_be_bytes(rest.array()?);
        let stated = usize::from(u16::from_be_bytes(rest.array()?));
        // The APDU is one BER element and says itself how long it is, which tells the two
        // ways of counting apart.
        let mut element = Cursor::new(rest.0);
        element.next_required().map_err(|_| Refusal::Malformed("the APDU is not a BER element"))?;
        let length = rest.0.len() - element.remaining().len();
        if stated != length && stated != length + 2 {
            return Err(Refusal::Malformed("the APDU length does not match the APDU"));
        }
        out.push(Payload { kind, simulation: simulation != 0, appid, apdu: rest.take(length)? });
    }
    if out.is_empty() {
        return Err(Refusal::Malformed("no payload"));
    }
    Ok(out)
}

/// The octets not yet read.
struct Octets<'a>(&'a [u8]);

impl<'a> Octets<'a> {
    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], Refusal> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Refusal::Malformed("truncated"))?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> core::result::Result<[u8; N], Refusal> {
        self.take(N)?.try_into().map_err(|_| Refusal::Malformed("truncated"))
    }

    fn u32(&mut self) -> core::result::Result<u32, Refusal> {
        Ok(u32::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::common::MacAddr;

    // Recorded from the publishers of two unrelated stacks (libiec61850 1.6.3 and dscsystems
    // go-iec61850 0.12.0), each given key 1 = 00 01 … 0F.
    const LIB_V2: &str = "0140a11880120000008e00000000000200000000000000000001000000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101148224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ebebc6a70a8501018601008701008801018901008a0101ab0383010185101f66eaad212908758d79cf4830db509d";
    const LIB_V2_NEXT: &str = "0140a11880120000008e00000001000200000000000000000001000000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101288224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ebebc6a70a8501018601018701008801018901008a0101ab03830101851076b24b5739685581be7873ab1dd5645e";
    const DSC_V2: &str = "0140a117800a000000a100000000000200000000000000000001000000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101148224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ebac47b48a8501018601008701008801018901008a0101ab038301ff85100f13b9e5a2330d22ac6116caa92efdcb";
    const DSC_V1: &str = "0140a118800a000000a20000000000010000000000000002000000010000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101148224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ebfb53128a8501018601008701008801018901008a0101ab038301ff8510bd7b72765fec63136a2517ae0da29ff5";
    const DSC_V2_80: &str = "0140a117800a0000009b00000000000200000000000000000001000000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101148224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ec02c2c68a8501018601008701008801018901008a0101ab038301ff850a5b18d8ee6f0d6b3efa61";
    const DSC_V1_UNSECURED: &str = "0140a118800a000000900000000000010000000000000000000000000000007a81001002007661728023496e7465726f70494544496e7465726f704c442f4c4c4e3024474f24676362426f6f6c8101148224496e7465726f70494544496e7465726f704c442f4c4c4e30246473476f6f7365426f6f6c83014784086b3280ebf3cbd78a8501018601008701008801018901008a0101ab038301ff";

    const NOW: Instant = Instant::ZERO;
    const NAME: &str = "InteropIEDInteropLD/LLN0$GO$gcbBool";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn key(id: u32, mac: Mac) -> Key {
        Key::new(id, mac, core::array::from_fn::<u8, 16, _>(|i| u8::try_from(i).unwrap())).unwrap()
    }

    fn receiver(mac: Mac) -> Receiver {
        Receiver::new().with_key(key(1, mac))
    }

    fn goose(name: &str) -> Vec<u8> {
        let mut apdu = alloc::vec![0x61, u8::try_from(name.len() + 2).unwrap(), 0x80, u8::try_from(name.len()).unwrap()];
        apdu.extend(name.bytes());
        apdu
    }

    #[test]
    fn what_two_other_stacks_send_is_verified_and_read() {
        for (datagram, mac, version) in [
            (LIB_V2, Mac::HmacSha256_128, Version::V2),
            (DSC_V2, Mac::HmacSha256_128, Version::V2),
            (DSC_V1, Mac::HmacSha256_128, Version::V1),
            (DSC_V2_80, Mac::HmacSha256_80, Version::V2),
        ] {
            let datagram = hex(datagram);
            let spdu = receiver(mac).admit(NOW, &datagram).unwrap();
            assert_eq!((spdu.version, spdu.number, spdu.key_id), (version, 0, Some(1)));
            let [payload] = spdu.payloads() else { panic!("{spdu:?}") };
            assert_eq!((payload.kind, payload.appid, payload.simulation, payload.apdu[0]), (PayloadKind::Goose, 0x1002, false, 0x61));
            assert_eq!(payload.publisher(), Some(NAME.as_bytes()));
        }
    }

    #[test]
    fn this_sender_reproduces_what_they_sent() {
        for (datagram, mac, version) in
            [(DSC_V2, Mac::HmacSha256_128, Version::V2), (DSC_V1, Mac::HmacSha256_128, Version::V1), (DSC_V2_80, Mac::HmacSha256_80, Version::V2)]
        {
            let theirs = hex(datagram);
            let spdu = receiver(mac).admit(NOW, &theirs).unwrap();
            assert_eq!(Sender::new(version, Some(key(1, mac)), 0).wrap(spdu.payloads()).unwrap(), theirs);
        }
    }

    #[test]
    fn an_unsecured_spdu_needs_permission() {
        let datagram = hex(DSC_V1_UNSECURED);
        assert_eq!(receiver(Mac::HmacSha256_128).admit(NOW, &datagram), Err(Refusal::Unsecured));
        let mut open = Receiver::new().with_unsecured_allowed();
        assert_eq!(open.admit(NOW, &datagram).unwrap().key_id, None);
    }

    #[test]
    fn any_altered_octet_is_refused() {
        for original in [hex(LIB_V2), hex(DSC_V1)] {
            for i in 0..original.len() {
                let mut altered = original.clone();
                altered[i] ^= 1;
                assert!(receiver(Mac::HmacSha256_128).admit(NOW, &altered).is_err(), "octet {i}");
            }
            for n in 0..original.len() {
                assert!(receiver(Mac::HmacSha256_128).admit(NOW, &original[..n]).is_err(), "cut to {n}");
            }
        }
    }

    #[test]
    fn a_signature_of_another_algorithm_or_key_is_refused() {
        let datagram = hex(DSC_V2);
        assert_eq!(receiver(Mac::HmacSha256_80).admit(NOW, &datagram), Err(Refusal::Authentication));
        let mut other = Receiver::new().with_key(Key::new(1, Mac::HmacSha256_128, [7; 16]).unwrap());
        assert_eq!(other.admit(NOW, &datagram), Err(Refusal::Authentication));
        let mut unknown = Receiver::new().with_key(key(2, Mac::HmacSha256_128)).with_unsecured_allowed();
        assert_eq!(unknown.admit(NOW, &datagram), Err(Refusal::UnknownKey(1)));
    }

    #[test]
    fn a_replay_is_refused_and_a_late_datagram_is_not() {
        let mut r = receiver(Mac::HmacSha256_128);
        let (first, second) = (hex(LIB_V2), hex(LIB_V2_NEXT));
        assert_eq!(r.admit(NOW, &second).unwrap().number, 1);
        assert_eq!(r.admit(NOW, &first).unwrap().number, 0);
        assert_eq!(r.admit(NOW, &first), Err(Refusal::Replay(0)));
        assert_eq!(r.admit(NOW, &second), Err(Refusal::Replay(1)));
        r.forget(NAME);
        assert!(r.admit(NOW, &first).is_ok());
    }

    #[test]
    fn a_restarted_sequence_is_admitted_only_after_the_silence_that_was_allowed() {
        let datagram = hex(LIB_V2);
        let mut strict = receiver(Mac::HmacSha256_128);
        strict.admit(NOW, &datagram).unwrap();
        assert!(strict.admit(NOW.plus_millis(1 << 40), &datagram).is_err());
        let mut lenient = receiver(Mac::HmacSha256_128).with_restart_after(10_000);
        lenient.admit(NOW, &datagram).unwrap();
        assert!(lenient.admit(NOW.plus_millis(9_999), &datagram).is_err());
        assert!(lenient.admit(NOW.plus_millis(10_000), &datagram).is_ok());
    }

    #[test]
    fn publishers_that_share_a_key_have_a_sequence_each() {
        let (a, b) = (goose("A"), goose("B"));
        let payload = |apdu| Payload { kind: PayloadKind::Goose, simulation: false, appid: 1, apdu };
        let mut r = receiver(Mac::HmacSha256_128);
        for apdu in [&a, &b] {
            let datagram = Sender::new(Version::V2, Some(key(1, Mac::HmacSha256_128)), 5).wrap(&[payload(apdu)]).unwrap();
            assert!(r.admit(NOW, &datagram).is_ok());
            assert_eq!(r.admit(NOW, &datagram), Err(Refusal::Replay(5)));
        }
    }

    #[test]
    fn the_sequence_wraps() {
        let mut w = Window { highest: u32::MAX, seen: 1, last: NOW };
        assert!(w.admit(0) && w.admit(2) && w.admit(1));
        assert!(!w.admit(u32::MAX) && !w.admit(1) && !w.admit(u32::MAX - 100));
        assert!(w.admit(1000) && !w.admit(2));
    }

    #[test]
    fn an_apdu_length_is_read_with_or_without_its_own_octets() {
        let apdu = goose("A");
        for extra in [0, 2] {
            let mut user_data = alloc::vec![0x81, 1, 0, 9, 0, u8::try_from(apdu.len() + extra).unwrap()];
            user_data.extend(&apdu);
            user_data.extend(user_data.clone());
            let read = payloads(0xA1, &user_data).unwrap();
            assert_eq!(read.len(), 2);
            assert!(read.iter().all(|p| p.apdu == apdu && p.simulation && p.appid == 9));
        }
        let mut wrong = alloc::vec![0x81, 0, 0, 9, 0, u8::try_from(apdu.len() + 1).unwrap()];
        wrong.extend(&apdu);
        assert!(payloads(0xA1, &wrong).is_err());
    }

    #[test]
    fn a_payload_survives_the_trip_through_a_frame() {
        let apdu = goose("A");
        for kind in [PayloadKind::Goose, PayloadKind::Sv] {
            let payload = Payload { kind, simulation: true, appid: 0x4001, apdu: &apdu };
            let header = FrameHeader {
                dst: MacAddr([1, 0x0C, 0xCD, 1, 0, 1]),
                src: MacAddr([2; 6]),
                vlan: None,
                ethertype: ETHERTYPE_GOOSE,
                appid: 0,
                reserved1: 0,
                reserved2: 0,
            };
            assert_eq!(Payload::from_frame(&payload.to_frame(&header).unwrap()).unwrap(), payload);
        }
    }

    #[test]
    fn a_weak_or_unnamed_key_is_refused_and_a_secret_is_not_printed() {
        assert!(Key::new(0, Mac::HmacSha256_128, [1; 16]).is_err());
        assert!(Key::new(1, Mac::HmacSha256_128, [1; 15]).is_err());
        assert_eq!(alloc::format!("{:?}", key(1, Mac::HmacSha256_80)), "Key { id: 1, mac: HmacSha256_80, .. }");
    }
}
