//! The report engine: what a control block does when the model changes.
//!
//! A report control block is a *state machine over one client's subscription*, and almost
//! everything about it is a rule about ownership or timing rather than about encoding:
//!
//! - **A block belongs to one client.** `RptEna` is the reservation, and a second client that
//!   writes it while another has it gets `object-access-denied`. That is why an indexed block
//!   with `RptEnabled max="3"` is *three* blocks — one per client — and why the server has to
//!   know which association is asking.
//! - **A block cannot be reconfigured while it is enabled** (IEC 61850-7-2 §17.2). Every write
//!   but `RptEna`, `GI`, `PurgeBuf` and the reservation is refused while `RptEna` is true, which
//!   is the rule the client's "settings first, `RptEna` last" ordering exists for.
//! - **`BufTm` is a gathering window, not a delay.** Changes of *different* members that arrive
//!   inside it go into the same report, which is what stops a three-phase trip becoming three
//!   reports. A second change of the *same* member closes the window early, so a pulse shorter
//!   than the window is two reports and not one that shows nothing happened.
//! - **A buffered block keeps its entries when nobody is listening**, and a client that
//!   reconnects resumes after the `EntryID` it last saw. That is the whole difference between
//!   `BR` and `RP`, and it is why `EntryID` is writable.
//!
//! The engine is sans-IO like everything else, and the two kinds of block leave it differently.
//! An unbuffered report is *pushed*: [`Engine::commit`] and [`Engine::on_timeout`] return it. A
//! buffered entry waits in the block's buffer and is *pulled* with [`Engine::next_buffered`]
//! when the association has room for it, so a slow client costs entries (and is told so by
//! `BufOvfl`) rather than its association, and an entry counts as delivered only once it was
//! really taken.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::result::Result;

use super::acsi::AssocId;
use super::ied::{BlockKind, DATA_ACCESS_DENIED, DATA_ACCESS_NON_EXISTENT, DATA_ACCESS_VALUE_INVALID, Ied, ServedDataSet, unsigned_of};
use crate::common::{EntryTime, Fc, Instant, OptFlds, ReasonCode, TrgOps};
use crate::proto::data::{Typed, Value};
use crate::proto::mms::report::{Report, ReportEntry};
use crate::proto::mms::{AccessResult, Mms, ObjectName, Unconfirmed, VariableAccess};

/// How many entries a buffered control block keeps before it starts dropping the oldest.
///
/// SCL says nothing about buffer size — `bufTime` is a window and `RptEnabled max` is a count
/// of instances — so it is a server setting. Dropping an entry no client has received raises
/// `BufOvfl` on the next report, which is what tells a client that reconnected that it has a
/// hole rather than a gap it can resume across.
pub const DEFAULT_BUFFER: usize = 64;

/// The members a report carries, by their position in the data set, with the value each had
/// when it was included and why.
type Members = BTreeMap<usize, (ReasonCode, Value)>;

/// One control block's state.
#[derive(Debug, Default)]
struct Rcb {
    /// `Some` for a buffered block.
    buffer: Option<Buffer>,
    /// The association that has `RptEna` set, if any.
    owner: Option<AssocId>,
    /// Reserved by a client that set `Resv` (unbuffered) or `ResvTms` (buffered).
    reserved: Option<Reservation>,
    /// The open gathering window.
    window: Option<Window>,
    /// When the next integrity report is due.
    integrity_due: Option<Instant>,
    /// The client asked for a general interrogation that has not been answered yet.
    gi: bool,
    /// `SqNum` of the next report. Server-owned (a client may not write it) and **reset when the
    /// block is enabled** (IEC 61850-7-2 §17.2.2), so a client that re-enables a block sees a
    /// sequence that starts again rather than one that carries a previous client's count.
    seq: u32,
}

/// Changes gathered and not yet reported.
#[derive(Debug)]
struct Window {
    /// When `BufTm` runs out.
    due: Instant,
    /// When the first change arrived, which is the time the report carries.
    opened: EntryTime,
    members: Members,
}

/// A client's claim on a control block.
///
/// `Resv` is a boolean and lives only as long as the association that set it. `ResvTms` is a
/// **time in seconds** ⚠, and the reason it is a time rather than a flag is that it has to
/// survive the association: a client that loses its link and comes back within the window finds
/// its buffered block still its own. It comes back on a *new* association, so what identifies
/// it is its network address.
#[derive(Clone, Debug)]
struct Reservation {
    assoc: AssocId,
    identity: Vec<u8>,
    /// Seconds the claim outlives the association, from `ResvTms`; `None` for a `Resv`, which
    /// does not outlive it at all.
    linger_secs: Option<u32>,
    /// When it lapses. `None` while the association that made it is still open.
    until: Option<Instant>,
}

impl Rcb {
    /// Whether another client than `assoc`, calling from `identity`, holds this block.
    fn held_by_other(&self, assoc: AssocId, identity: &[u8]) -> bool {
        self.owner.is_some_and(|o| o != assoc)
            || self.reserved.as_ref().is_some_and(|r| r.assoc != assoc && (r.until.is_none() || identity.is_empty() || r.identity != identity))
    }

    /// Publish which client holds the block, enabled or only reserved, in its `Owner`: the
    /// first question asked when a second client cannot enable it.
    fn publish_owner(&self, ied: &mut Ied, block: &str, peers: &BTreeMap<AssocId, Peer>) {
        let holder = match (self.owner, &self.reserved) {
            (Some(owner), _) => peers.get(&owner).map(|p| p.identity.clone()),
            (None, reserved) => reserved.as_ref().map(|r| r.identity.clone()),
        };
        ied.put(block, "Owner", Value::OctetString(holder.unwrap_or_default()));
    }

    /// The client stopped listening. A buffered block keeps what it was gathering as an entry;
    /// an answer to an interrogation nobody waits for is dropped by both.
    fn stop(&mut self, capacity: usize) {
        self.owner = None;
        self.integrity_due = None;
        self.gi = false;
        let window = self.window.take();
        if let Some(buffer) = &mut self.buffer {
            if let Some(w) = window {
                buffer.push(w.opened, w.members, false, capacity);
            }
            buffer.entries.retain(|e| !e.gi);
        }
    }
}

/// What a buffered block holds: a ring its `EntryID`s index into, not a queue that empties on
/// read, so a client may resume from any entry still in it.
#[derive(Debug, Default)]
struct Buffer {
    entries: VecDeque<Entry>,
    /// The last `EntryID` given out. Zero is no entry.
    last: u64,
    /// The last entry delivered; the next one after it goes out next.
    delivered: u64,
    /// The newest entry dropped because the buffer was full.
    evicted: u64,
    /// Everything up to here was purged on purpose, so its absence is not a loss.
    purged: u64,
    /// An entry nobody received was dropped since the last report went out.
    overflowed: bool,
}

#[derive(Debug)]
struct Entry {
    id: u64,
    at: EntryTime,
    /// The answer to a general interrogation: it has its place in the order, but it is never
    /// replayed — the next client did not ask.
    gi: bool,
    members: Members,
}

impl Buffer {
    fn push(&mut self, at: EntryTime, members: Members, gi: bool, capacity: usize) {
        if gi {
            // Only the newest interrogation is worth answering.
            self.entries.retain(|e| !e.gi);
        } else if self.entries.iter().filter(|e| !e.gi).count() >= capacity.max(1)
            && let Some(oldest) = self.entries.iter().position(|e| !e.gi).and_then(|i| self.entries.remove(i))
        {
            self.evicted = oldest.id;
            self.overflowed |= oldest.id > self.delivered;
        }
        self.last += 1;
        self.entries.push_back(Entry { id: self.last, at, gi, members });
    }

    /// Send next what follows `after`, or everything there is for zero or an identifier this
    /// buffer never gave out.
    fn resume(&mut self, after: u64) {
        let known = after <= self.last;
        self.delivered = if known { after.max(self.purged) } else { self.purged };
        self.overflowed = !known || self.evicted > self.delivered;
    }

    fn purge(&mut self) {
        self.entries.clear();
        self.purged = self.last;
        self.delivered = self.last;
        self.overflowed = false;
    }
}

/// What the engine knows about one association.
#[derive(Debug, Default)]
struct Peer {
    /// Its network address, for `Owner` and for recognising it when it comes back.
    identity: Vec<u8>,
    /// What it said it would accept, from `Initiate`. A report larger than this is
    /// **segmented**, not dropped.
    max_pdu: Option<usize>,
}

/// The report engine over every control block of an [`Ied`].
#[derive(Debug)]
pub struct Engine {
    blocks: BTreeMap<String, Rcb>,
    capacity: usize,
    peers: BTreeMap<AssocId, Peer>,
    /// The budget for an association that has not said — the server's own configured size.
    default_pdu: usize,
    /// Blocks the engine released **itself** since the last time anyone asked: an association
    /// that ended, or a reservation that ran out. IEC 61850-7-2 §15.3.2.2.2 tracks exactly
    /// those two as `InternalChange`, and only the engine knows they happened.
    released: Vec<String>,
}

/// The PDU budget assumed for an association whose `Initiate` did not say.
///
/// ISO 9506 lets `localDetailCalling` be absent, which means "no limit stated"; a server that
/// then sends whatever it likes is one that works against every peer it was tested with. This
/// is the size the segmenter uses instead, and it is the conservative end of what stacks in
/// the field negotiate.
pub const DEFAULT_MAX_PDU: usize = 65_000;

/// One report to send, and the association to send it on.
#[derive(Clone, Debug, PartialEq)]
pub struct Outgoing {
    /// Who asked for it.
    pub assoc: AssocId,
    /// The encoded `unconfirmed-PDU`.
    pub pdu: Vec<u8>,
}

impl Engine {
    /// An engine over the control blocks `ied` defines.
    pub fn new(ied: &Ied) -> Engine {
        let blocks = ied
            .blocks()
            .iter()
            .filter(|b| matches!(b.kind, BlockKind::Unbuffered | BlockKind::Buffered))
            .map(|b| (b.reference.clone(), Rcb { buffer: (b.kind == BlockKind::Buffered).then(Buffer::default), ..Rcb::default() }))
            .collect();
        Engine { blocks, capacity: DEFAULT_BUFFER, peers: BTreeMap::new(), default_pdu: DEFAULT_MAX_PDU, released: Vec::new() }
    }

    /// An association opened from the network address `identity`.
    pub fn on_association_opened(&mut self, assoc: AssocId, identity: Vec<u8>) {
        self.peers.insert(assoc, Peer { identity, max_pdu: None });
    }

    /// What `assoc` negotiated as the largest MMS PDU it will accept.
    ///
    /// A report longer than this is split into segments rather than dropped, which is the
    /// difference between a client with a small buffer seeing a big data set and seeing
    /// nothing at all.
    pub fn set_max_pdu(&mut self, assoc: AssocId, max_pdu: usize) {
        self.peers.entry(assoc).or_default().max_pdu = Some(max_pdu);
    }

    /// The budget every association gets before it has negotiated one.
    pub fn set_default_max_pdu(&mut self, max_pdu: usize) {
        self.default_pdu = max_pdu.max(MIN_SEGMENT_BUDGET);
    }

    /// The blocks the engine released on its own since this was last called.
    ///
    /// Not "which blocks changed": a client that writes `RptEna = false` is a *service* and is
    /// tracked as one. These are the changes with no service behind them.
    pub fn take_released(&mut self) -> Vec<String> {
        core::mem::take(&mut self.released)
    }

    /// Whether `reference` names a report control block this engine owns.
    pub fn has(&self, reference: &str) -> bool {
        self.blocks.contains_key(reference)
    }

    /// The association that currently has a block enabled.
    pub fn owner(&self, reference: &str) -> Option<AssocId> {
        self.blocks.get(reference)?.owner
    }

    /// Entries a buffered block is holding.
    pub fn buffered(&self, reference: &str) -> usize {
        self.blocks.get(reference).and_then(|r| r.buffer.as_ref()).map_or(0, |b| b.entries.len())
    }

    /// A client's write of `attribute` of `block`: checked against who holds the block and
    /// whether it is running, then stored and acted on.
    ///
    /// Returns the `DataAccessError` code of a refusal, which changes nothing.
    pub fn on_write(&mut self, assoc: AssocId, ied: &mut Ied, block: &str, attribute: &str, value: &Value, now: Instant) -> Result<(), i64> {
        let rcb = self.blocks.get_mut(block).ok_or(DATA_ACCESS_NON_EXISTENT)?;
        let path = alloc::format!("{block}${attribute}");
        ied.check(&path, value)?;
        let identity = self.peers.get(&assoc).map_or(&[][..], |p| &p.identity);
        // Two clients cannot have the same block, and neither may one configure what another
        // has reserved.
        if rcb.held_by_other(assoc, identity) {
            return Err(DATA_ACCESS_DENIED);
        }
        // The client that reserved the block is back on a new association.
        if let Some(r) = &mut rcb.reserved {
            r.assoc = assoc;
            r.until = None;
        }
        match attribute {
            "RptEna" if value.as_bool() == Some(true) => {
                if rcb.owner.is_none() {
                    rcb.owner = Some(assoc);
                    rcb.seq = 0;
                    rcb.integrity_due = ied.integrity_ms(block).map(|ms| now.plus_millis(ms));
                    ied.put(block, "SqNum", Value::Unsigned(0));
                }
            }
            "RptEna" => rcb.stop(self.capacity),
            // A general interrogation and a purge are commands, not settings: the attribute
            // reads false before and after.
            "GI" => {
                // An answer needs somebody to go to.
                if rcb.owner.is_none() {
                    return Err(DATA_ACCESS_DENIED);
                }
                rcb.gi |= value.as_bool() == Some(true) && ied.trg_ops(block).general_interrogation();
                return Ok(());
            }
            "PurgeBuf" => {
                if value.as_bool() == Some(true) {
                    rcb.window = None;
                    if let Some(buffer) = &mut rcb.buffer {
                        buffer.purge();
                    }
                }
                return Ok(());
            }
            // Both mean "this block is mine even though I have not enabled it yet", and both are
            // released by writing the falsy value. `ResvTms` is an INT16 of seconds; its -1 is
            // the engineering tool's to say, not a client's.
            "Resv" | "ResvTms" => {
                let linger_secs =
                    if attribute == "ResvTms" { Some(unsigned_of(value).filter(|n| *n <= 0x7FFF).ok_or(DATA_ACCESS_VALUE_INVALID)?) } else { None };
                let reserve = linger_secs.map_or(value.as_bool() == Some(true), |n| n > 0);
                rcb.reserved = reserve.then(|| Reservation { assoc, identity: identity.to_vec(), linger_secs, until: None });
            }
            // Everything else is a *setting*, and IEC 61850-7-2 §17.2 forbids changing one while
            // the block is enabled. A server that allows it produces reports whose shape changes
            // halfway through a sequence, which is worse than a refusal.
            _ if rcb.owner.is_some() => return Err(DATA_ACCESS_DENIED),
            "EntryID" => {
                let after = match value {
                    Value::OctetString(b) if b.is_empty() => 0,
                    Value::OctetString(b) => <[u8; 8]>::try_from(b.as_slice()).map(u64::from_be_bytes).map_err(|_| DATA_ACCESS_VALUE_INVALID)?,
                    _ => return Err(DATA_ACCESS_VALUE_INVALID),
                };
                if let Some(buffer) = &mut rcb.buffer {
                    buffer.resume(after);
                }
            }
            _ => {
                let changed = match (attribute, ied.value(&path)) {
                    ("DatSet" | "RptID", Some(old)) => old.as_str() != value.as_str(),
                    ("BufTm" | "IntgPd", Some(old)) => unsigned_of(old) != unsigned_of(value),
                    ("TrgOps", Some(old)) => TrgOps::from_value(old) != TrgOps::from_value(value),
                    _ => false,
                };
                // A block pointing at a name nothing answers reports nothing and says nothing
                // about why, so it is refused. The empty name is a block with no data set.
                if attribute == "DatSet" && changed {
                    if value.as_str().is_some_and(|name| !name.is_empty() && ied.data_set(name).is_none()) {
                        return Err(DATA_ACCESS_VALUE_INVALID);
                    }
                    // A client caches the member list against `ConfRev`, and an inclusion bit
                    // string is only readable against the list it was built from.
                    ied.put(block, "ConfRev", Value::Unsigned(u64::from(ied.number(block, "ConfRev").wrapping_add(1))));
                }
                // The entries were made under the old settings and would be reported under the
                // new ones (IEC 61850-7-2 §17.2.3 purges the buffer for exactly these).
                if changed {
                    rcb.window = None;
                    if let Some(buffer) = &mut rcb.buffer {
                        buffer.purge();
                    }
                }
            }
        }
        rcb.publish_owner(ied, block, &self.peers);
        ied.set_internal(&path, value.clone())
    }

    /// An association ended: release everything it held.
    ///
    /// An **unbuffered** block simply stops. A **buffered** one keeps its entries — that is
    /// the whole difference between the two — so the client that comes back can resume after
    /// the `EntryID` it last saw.
    pub fn on_association_closed(&mut self, ied: &mut Ied, assoc: AssocId, now: Instant) {
        self.peers.remove(&assoc);
        for (reference, rcb) in &mut self.blocks {
            if rcb.owner != Some(assoc) && rcb.reserved.as_ref().is_none_or(|r| r.assoc != assoc) {
                continue;
            }
            if rcb.owner == Some(assoc) {
                rcb.stop(self.capacity);
                // The engine's `owner` and the model's `RptEna` are two views of one fact, and
                // the model is the one every *client* sees.
                ied.put(reference, "RptEna", Value::Boolean(false));
                self.released.push(reference.clone());
            }
            if let Some(r) = rcb.reserved.as_mut().filter(|r| r.assoc == assoc) {
                if let Some(secs) = r.linger_secs {
                    r.until = Some(now.plus_millis(u64::from(secs) * 1000));
                } else {
                    rcb.reserved = None;
                    release_reservation(ied, reference);
                }
            }
            rcb.publish_owner(ied, reference, &self.peers);
        }
    }

    /// Fold a batch of changes into every block that reports them, and return the unbuffered
    /// reports that are due.
    pub fn commit(&mut self, ied: &mut Ied, dirty: &BTreeMap<String, TrgOps>, wall: EntryTime, now: Instant) -> Vec<Outgoing> {
        self.run(ied, dirty, wall, now)
    }

    /// Time passed: close the gathering windows and take the integrity scans that are due.
    pub fn on_timeout(&mut self, ied: &mut Ied, wall: EntryTime, now: Instant) -> Vec<Outgoing> {
        for (reference, rcb) in &mut self.blocks {
            if rcb.reserved.as_ref().and_then(|r| r.until).is_some_and(|until| now >= until) {
                rcb.reserved = None;
                release_reservation(ied, reference);
                self.released.push(reference.clone());
            }
        }
        self.run(ied, &BTreeMap::new(), wall, now)
    }

    /// When the engine next needs [`Engine::on_timeout`].
    pub fn next_timeout(&self) -> Option<Instant> {
        self.blocks.values().flat_map(|r| [r.window.as_ref().map(|w| w.due), r.integrity_due, r.reserved.as_ref().and_then(|s| s.until)]).flatten().min()
    }

    fn run(&mut self, ied: &mut Ied, dirty: &BTreeMap<String, TrgOps>, wall: EntryTime, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        for (reference, rcb) in &mut self.blocks {
            let budget = rcb.owner.and_then(|o| self.peers.get(&o)?.max_pdu).unwrap_or(self.default_pdu).max(MIN_SEGMENT_BUDGET);
            let mut emit = |rcb: &mut Rcb, ied: &mut Ied, at: EntryTime, members: Members, gi: bool| {
                if members.is_empty() {
                    return;
                }
                if let Some(buffer) = &mut rcb.buffer {
                    buffer.push(at, members, gi, self.capacity);
                } else if let Some(assoc) = rcb.owner {
                    out.extend(encode_entry(ied, reference, &mut rcb.seq, at, &members, None, budget).into_iter().map(|pdu| Outgoing { assoc, pdu }));
                }
            };
            let closed = |rcb: &mut Rcb| rcb.window.take_if(|w| now >= w.due);

            // A window that ran out is a report of its own, even when the timer that should
            // have closed it is late: a change made after it does not belong in it.
            if let Some(w) = closed(rcb) {
                emit(rcb, ied, w.opened, w.members, false);
            }
            // A block nobody has enabled still gathers, if it is buffered.
            if (rcb.owner.is_some() || rcb.buffer.is_some()) && !dirty.is_empty() {
                let changed = changes(ied, reference, dirty);
                if !changed.is_empty() {
                    if let Some(w) = rcb.window.take_if(|w| repeats(ied, reference, &w.members, &changed)) {
                        emit(rcb, ied, w.opened, w.members, false);
                    }
                    let due = now.plus_millis(u64::from(ied.number(reference, "BufTm")));
                    let window = rcb.window.get_or_insert_with(|| Window { due, opened: wall, members: Members::new() });
                    for (i, (reason, value)) in changed {
                        let slot = window.members.entry(i).or_insert_with(|| (ReasonCode::NONE, value.clone()));
                        *slot = (either(slot.0, reason), value);
                    }
                }
            }
            let integrity = rcb.integrity_due.is_some_and(|due| now >= due);
            // What was gathered first is reported first, whatever the scan would find.
            let w = if integrity || rcb.gi { rcb.window.take() } else { closed(rcb) };
            if let Some(w) = w {
                emit(rcb, ied, w.opened, w.members, false);
            }
            if integrity {
                rcb.integrity_due = ied.integrity_ms(reference).map(|ms| now.plus_millis(ms));
                emit(rcb, ied, wall, everything(ied, reference, ReasonCode::NONE.with_integrity(true)), false);
            }
            if core::mem::take(&mut rcb.gi) {
                emit(rcb, ied, wall, everything(ied, reference, ReasonCode::NONE.with_general_interrogation(true)), true);
            }
        }
        out
    }

    /// The next entry a buffered block owes the client on `assoc`, as the PDUs that carry it;
    /// empty when there is none.
    ///
    /// Call it only when the PDUs can be sent: the entry counts as delivered, and the block's
    /// `EntryID` moves to it.
    pub fn next_buffered(&mut self, ied: &mut Ied, assoc: AssocId) -> Vec<Vec<u8>> {
        let budget = self.peers.get(&assoc).and_then(|p| p.max_pdu).unwrap_or(self.default_pdu).max(MIN_SEGMENT_BUDGET);
        for (reference, rcb) in self.blocks.iter_mut().filter(|(_, r)| r.owner == Some(assoc)) {
            let Some(buffer) = &mut rcb.buffer else { continue };
            // Ordered by identifier, so the first one not delivered is found by bisection.
            while let Some(i) = Some(buffer.entries.partition_point(|e| e.id <= buffer.delivered)).filter(|i| *i < buffer.entries.len()) {
                let Some(entry) = buffer.entries.get(i) else { break };
                buffer.delivered = entry.id;
                let pdus = encode_entry(ied, reference, &mut rcb.seq, entry.at, &entry.members, Some((entry.id, buffer.overflowed)), budget);
                if entry.gi {
                    buffer.entries.remove(i);
                }
                if !pdus.is_empty() {
                    buffer.overflowed = false;
                    return pdus;
                }
            }
        }
        Vec::new()
    }
}

/// The members of a block's data set that `dirty` changed in a way its `TrgOps` asks for.
///
/// A **member** is what a report is granular in, so the triggers of every leaf it covers are
/// folded into one reason code. A data set whose member is a data object reports the object
/// whole, with one inclusion bit and one `ReasonCode` (IEC 61850-8-1 §17.2.2, TISSUE 361 🌐).
fn changes(ied: &Ied, block: &str, dirty: &BTreeMap<String, TrgOps>) -> Members {
    let Some(ds) = ied.block_data_set(block) else { return Members::new() };
    let trg_ops = ied.trg_ops(block);
    changed_members(ied, ds, dirty, trg_ops).collect()
}

/// The members of `ds` that `dirty` changed in a way `trg_ops` asks for, with the value each has
/// now. A member with no value is not included: a placeholder in a report is a value the client
/// will act on.
///
/// The **log** engine uses this too. A client that configures a log control block and a report
/// control block with the same `TrgOps` must get the same events in both, and two
/// implementations of "did this change matter" is exactly how they stop agreeing.
pub(super) fn changed_members<'a>(
    ied: &'a Ied,
    ds: &'a ServedDataSet,
    dirty: &'a BTreeMap<String, TrgOps>,
    trg_ops: TrgOps,
) -> impl Iterator<Item = (usize, (ReasonCode, Value))> + 'a {
    ds.members.iter().enumerate().filter_map(move |(i, member)| {
        let hit = |raised: fn(TrgOps) -> bool| raised(trg_ops) && member.leaves.iter().any(|leaf| dirty.get(leaf).copied().is_some_and(raised));
        let reason = ReasonCode::NONE
            .with_data_change(hit(TrgOps::data_change))
            .with_quality_change(hit(TrgOps::quality_change))
            .with_data_update(hit(TrgOps::data_update));
        if reason.is_empty() { None } else { Some((i, (reason, ied.read_reference(&member.reference)?))) }
    })
}

/// Whether `changed` holds a second event of a member the window already has, which closes it
/// (IEC 61850-7-2 §17.2.2). A measured value is the exception the standard makes: its newer
/// value replaces the older one, or `BufTm` would thin out nothing.
fn repeats(ied: &Ied, block: &str, window: &Members, changed: &Members) -> bool {
    let measured = |i: usize| ied.block_data_set(block).and_then(|ds| ds.members.get(i)).and_then(|m| ied.node_at(&m.reference)?.fc) == Some(Fc::MX);
    changed.keys().any(|i| window.contains_key(i) && !measured(*i))
}

/// The change reasons of both.
pub(super) fn either(a: ReasonCode, b: ReasonCode) -> ReasonCode {
    a.with_data_change(a.data_change() || b.data_change())
        .with_quality_change(a.quality_change() || b.quality_change())
        .with_data_update(a.data_update() || b.data_update())
}

/// Every member of a block's data set, for the same reason: a general interrogation and an
/// integrity scan both report the whole of it.
fn everything(ied: &Ied, block: &str, reason: ReasonCode) -> Members {
    let Some(ds) = ied.block_data_set(block) else { return Members::new() };
    ds.members.iter().enumerate().filter_map(|(i, m)| Some((i, (reason, ied.read_reference(&m.reference)?)))).collect()
}

/// One entry as the PDUs that carry it, with the block's `SqNum` counted and what the block
/// publishes about its last report brought up to date.
///
/// `buffered` is the `EntryID` and `BufOvfl` of a buffered block's entry. Neither exists on an
/// unbuffered one (IEC 61850-7-2 §17.2), and SCL's `bufOvfl` attribute defaults to *true*, so a
/// perfectly ordinary `<OptFields/>` asks for a field that block cannot have: the report is
/// built from the flags that apply, and its header says the same thing.
fn encode_entry(ied: &mut Ied, block: &str, seq: &mut u32, at: EntryTime, members: &Members, buffered: Option<(u64, bool)>, budget: usize) -> Vec<Vec<u8>> {
    let Some(ds) = ied.block_data_set(block) else { return Vec::new() };
    let mut opt_flds = ied.value(&alloc::format!("{block}$OptFlds")).and_then(OptFlds::from_value).unwrap_or(OptFlds::NONE);
    if buffered.is_none() {
        opt_flds = opt_flds.with_buffer_overflow(false).with_entry_id(false);
    }
    // `segmentation` belongs to the **segmenter**, not to the configuration: a report that fits
    // in one PDU carries no `SubSeqNum`, and a flag promising a field that is not there is the
    // one thing a decoder may not forgive.
    let opt_flds = opt_flds.with_segmentation(false);
    let included: Vec<usize> = members.keys().copied().collect();
    let entries = members
        .iter()
        .filter_map(|(i, (reason, value))| {
            let member = ds.members.get(*i)?;
            Some(ReportEntry {
                index: *i,
                reference: opt_flds.data_reference().then(|| member.reference.clone()),
                value: value.clone(),
                reason: opt_flds.reason_for_inclusion().then_some(*reason),
            })
        })
        .collect();
    let report = Report {
        rpt_id: String::from(ied.text(block, "RptID").unwrap_or(block)),
        opt_flds,
        seq_num: opt_flds.sequence_number().then_some(*seq),
        time_of_entry: opt_flds.report_time_stamp().then_some(at),
        data_set: opt_flds.data_set_name().then(|| ds.reference.clone()),
        buf_ovfl: buffered.filter(|_| opt_flds.buffer_overflow()).map(|(_, overflowed)| overflowed),
        entry_id: buffered.filter(|_| opt_flds.entry_id()).map(|(id, _)| id.to_be_bytes().to_vec()),
        conf_rev: opt_flds.conf_revision().then(|| ied.number(block, "ConfRev")),
        sub_seq_num: None,
        more_segments_follow: false,
        inclusion: Report::inclusion_for(ds.members.len(), &included),
        entries,
    };
    let pdus = segments(&report, budget);
    if !pdus.is_empty() {
        // The attribute a client reads back is the `SqNum` of the report it has just been sent,
        // not the one after it — that is the number the report itself carries.
        ied.put(block, "SqNum", Value::Unsigned(u64::from(*seq)));
        *seq = (*seq + 1) % if buffered.is_some() { 0x1_0000 } else { 0x100 };
        if let Some((id, _)) = buffered {
            ied.put(block, "EntryID", Value::OctetString(id.to_be_bytes().to_vec()));
            ied.put(block, "TimeOfEntry", Value::BinaryTime(at.to_octets().to_vec()));
        }
    }
    pdus
}

/// The smallest PDU the segmenter will aim at.
///
/// A report's header alone — `RptID`, `OptFlds` and whichever of the eight optional fields
/// the block asks for — is a couple of hundred octets, so a budget below this cannot be met
/// by splitting and pretending otherwise would produce a segment per member and still not
/// fit. Peers do not negotiate anything this small; the floor exists so a nonsense
/// `localDetail` cannot turn one report into thousands.
pub const MIN_SEGMENT_BUDGET: usize = 512;

/// Encode `report`, splitting it into segments when it does not fit `budget`.
///
/// IEC 61850-8-1 §17.2.2: a report larger than the negotiated MMS PDU is sent as several
/// `InformationReport`s that share `RptID` and `SqNum`, each with its own `SubSeqNum`, its own
/// inclusion bit string naming only the members *it* carries, and `MoreSegmentsFollow` set on
/// all but the last. Nothing else distinguishes a segment from a whole report, which is why
/// the `segmentation` flag has to be set in the `OptFlds` the segments publish even when the
/// control block's own `OptFlds` does not ask for it: it is the only thing that tells the
/// client's decoder that the two values after `ConfRev` are a segment number and a flag
/// rather than the inclusion bit string.
///
/// Dropping a report that does not fit instead would be invisible: no error reaches the
/// client, and the data set simply never reports.
fn segments(report: &Report, budget: usize) -> Vec<Vec<u8>> {
    match encode(report) {
        Ok(whole) if whole.len() <= budget => return alloc::vec![whole],
        // A report with nothing in it cannot be split; if it does not encode at all there is
        // nothing to send and no segmentation would change that.
        _ if report.entries.is_empty() => return Vec::new(),
        _ => {}
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut sub = 0u32;
    while start < report.entries.len() {
        let remaining = report.entries.len() - start;
        // The largest number of entries that still fits, by bisection: `lo` always fits (one
        // entry is emitted whatever its size, because a single member cannot be split) and
        // `hi` is the first count known not to.
        let (mut lo, mut hi) = (1usize, remaining + 1);
        let mut best = encode(&segment(report, start, 1, sub, remaining > 1)).unwrap_or_default();
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            match encode(&segment(report, start, mid, sub, start + mid < report.entries.len())) {
                Ok(bytes) if bytes.len() <= budget => {
                    lo = mid;
                    best = bytes;
                }
                _ => hi = mid,
            }
        }
        if best.is_empty() {
            return out;
        }
        out.push(best);
        start += lo;
        sub = sub.wrapping_add(1);
    }
    out
}

/// One segment: `count` entries from `start`, with the inclusion bits of just those members.
fn segment(report: &Report, start: usize, count: usize, sub: u32, more: bool) -> Report {
    let entries: Vec<ReportEntry> = report.entries.get(start..start + count).unwrap_or_default().to_vec();
    let included: Vec<usize> = entries.iter().map(|e| e.index).collect();
    Report {
        opt_flds: report.opt_flds.with_segmentation(true),
        sub_seq_num: Some(sub),
        more_segments_follow: more,
        inclusion: Report::inclusion_for(inclusion_len(&report.inclusion), &included),
        entries,
        ..report.clone()
    }
}

/// How many members the report's own inclusion bit string describes.
fn inclusion_len((unused, bytes): &(u8, Vec<u8>)) -> usize {
    (bytes.len() * 8).saturating_sub(usize::from(*unused))
}

/// The `variableListName` every IEC 61850 report is reported under.
///
/// A report's `variableAccessSpecification` does **not** name the control block, the data set
/// or the `RptID`: IEC 61850-8-1 maps every `InformationReport` carrying a report onto the
/// VMD-specific name `RPT`, and libiec61850 writes exactly `a1 05 80 03 "RPT"` there
/// (`reporting.c`, `BerEncoder_encodeStringWithTag(0x80, "RPT", …)`) 🌐. What tells a client
/// *which* subscription a report belongs to is the `RptID` inside it, which is why `RptID` is
/// writable — and why the name may not be derived from it: `rptID` is a plain SCL attribute,
/// and a file that sets it to anything but a reference would yield an unparseable
/// `domain-specific` name.
pub const REPORT_LIST_NAME: &str = "RPT";

/// A report as the `unconfirmed-PDU` that carries it.
fn encode(report: &Report) -> crate::common::Result<Vec<u8>> {
    let values = report.to_values()?;
    let encoded: Vec<Vec<u8>> = values.iter().map(|v| Value::encode_all(core::slice::from_ref(v))).collect::<crate::common::Result<_>>()?;
    let mut results = Vec::with_capacity(encoded.len());
    for bytes in &encoded {
        results.push(AccessResult::Success(crate::ber::Cursor::new(bytes).next_required()?));
    }
    Mms::Unconfirmed(Unconfirmed::InformationReport { access: VariableAccess::VariableListName(ObjectName::VmdSpecific(REPORT_LIST_NAME)), results }).to_vec()
}

/// Say in the model that nobody is holding this block any more.
fn release_reservation(ied: &mut Ied, block: &str) {
    ied.put(block, "Resv", Value::Boolean(false));
    ied.put(block, "ResvTms", Value::Integer(0));
    ied.put(block, "Owner", Value::OctetString(Vec::new()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::mms::report::ReportEntry;

    fn report(members: usize, value: &Value) -> Report {
        let included: Vec<usize> = (0..members).collect();
        Report {
            rpt_id: String::from("IED1LD0/LLN0$RP$urcb"),
            opt_flds: OptFlds::NONE.with_sequence_number(true).with_data_reference(true).with_reason_for_inclusion(true),
            seq_num: Some(3),
            time_of_entry: None,
            data_set: None,
            buf_ovfl: None,
            entry_id: None,
            conf_rev: None,
            sub_seq_num: None,
            more_segments_follow: false,
            inclusion: Report::inclusion_for(members, &included),
            entries: included
                .iter()
                .map(|i| ReportEntry {
                    index: *i,
                    reference: Some(alloc::format!("IED1LD0/GGIO1$ST$Ind{i}$stVal")),
                    value: value.clone(),
                    reason: Some(ReasonCode::NONE.with_data_change(true)),
                })
                .collect(),
        }
    }

    /// The ordinary case: what fits goes out whole, and what does not is split into pieces
    /// that each fit, share the report's identity and between them carry every member once.
    #[test]
    fn a_report_is_split_only_as_far_as_the_budget_makes_necessary() {
        let r = report(40, &Value::Boolean(true));
        let whole = segments(&r, 60_000);
        assert_eq!(whole.len(), 1, "a report that fits is one PDU");
        assert!(!Report::from_values(&decode(&whole[0])).unwrap().opt_flds.segmentation(), "and claims no segmentation");

        let parts = segments(&r, MIN_SEGMENT_BUDGET);
        assert!(parts.len() > 1, "a report that does not fit is split");
        let mut seen: Vec<usize> = Vec::new();
        for (n, pdu) in parts.iter().enumerate() {
            assert!(pdu.len() <= MIN_SEGMENT_BUDGET, "segment {n} is {} octets", pdu.len());
            let seg = Report::from_values(&decode(pdu)).expect("each segment decodes on its own");
            assert!(seg.opt_flds.segmentation(), "a segment has to say it is one");
            assert_eq!(seg.sub_seq_num, Some(n as u32));
            assert_eq!(seg.more_segments_follow, n + 1 < parts.len());
            assert_eq!(seg.seq_num, r.seq_num, "every segment carries the report's own SqNum");
            seen.extend(seg.entries.iter().map(|e| e.index));
        }
        assert_eq!(seen, (0..40).collect::<Vec<_>>(), "every member exactly once, in order");
    }

    /// A single member larger than the whole budget cannot be split any further. Emitting it
    /// oversized is the honest answer — the alternative is a report the client never hears
    /// about at all, which is what this code was written to stop.
    #[test]
    fn a_member_that_cannot_be_split_is_sent_anyway() {
        let big = Value::OctetString(alloc::vec![0u8; 4096]);
        let parts = segments(&report(3, &big), MIN_SEGMENT_BUDGET);
        assert_eq!(parts.len(), 3, "one segment per member, and no more");
        assert!(parts.iter().all(|p| p.len() > MIN_SEGMENT_BUDGET), "each is over budget because it has to be");
    }

    /// A report with nothing in it is not a report, and no amount of splitting makes it one.
    #[test]
    fn an_empty_report_produces_nothing() {
        let v = segments(&report(0, &Value::Boolean(true)), 8);
        assert!(v.is_empty(), "{v:?}");
    }

    /// The `AccessResult`s of an encoded `InformationReport`, as values.
    fn decode(pdu: &[u8]) -> Vec<Value> {
        let limits = crate::common::Limits::DEFAULT;
        match Mms::parse(pdu, &limits).expect("the segment is an MMS PDU") {
            Mms::Unconfirmed(Unconfirmed::InformationReport { results, .. }) => results
                .iter()
                .map(|r| match r {
                    AccessResult::Success(t) => crate::proto::data::DataView::from_tlv(*t).expect("a value").to_owned(&limits).expect("owned"),
                    AccessResult::Failure(_) => panic!("a report carries no failures"),
                })
                .collect(),
            other => panic!("not an information report: {other:?}"),
        }
    }
}
