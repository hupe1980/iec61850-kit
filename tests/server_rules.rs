//! The server's rules about who may do what to a control block and what a client is told
//! afterwards, driven through [`Acsi`] with a pinned monotonic clock: no socket, no sleeping.

#![cfg(all(feature = "server", feature = "client"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use iec61850_kit::ber::Cursor;
use iec61850_kit::client::{Report, Unsolicited};
use iec61850_kit::common::{Instant, Limits, TimeQuality, TrgOps, UtcTime};
use iec61850_kit::proto::data::{Dbpos, Typed, Value};
use iec61850_kit::proto::mms::control::ControlRequest;
use iec61850_kit::proto::mms::journal::RangeStart;
use iec61850_kit::proto::mms::{ConfirmedRequest, ConfirmedResponse, Mms, ObjectName, ReadJournal, VariableAccess, VariableSpecification};
use iec61850_kit::server::{Acsi, Answer, DirectoryStore, Ied};

const RELAY: &str = include_str!("fixtures/relay.icd");
const GENERAL: &str = "IED1LD0/PTRC1$ST$Tr$general";
const QUALITY: &str = "IED1LD0/PTRC1$ST$Tr$q";
const TIME: &str = "IED1LD0/PTRC1$ST$Tr$t";
const BRCB: &str = "IED1LD0/LLN0$BR$brcb";
const URCB: &str = "IED1LD0/LLN0$RP$urcb";
const LCB: &str = "IED1LD0/LLN0$LG$lcb01";
const LOG: &str = "IED1LD0/LLN0$GeneralLog";
const SGCB: &str = "IED1LD0/LLN0$SP$SGCB";
const POS: &str = "IED1LD0/CSWI1$CO$Pos";

const DENIED: Result<(), i64> = Err(3);
const INVALID: Result<(), i64> = Err(11);

/// The relay with a buffered block beside its unbuffered one.
fn buffered_relay() -> String {
    RELAY.replace(
        r#"<ReportControl name="urcb" "#,
        r#"<ReportControl name="brcb" datSet="dsTrip" confRev="1" buffered="true" indexed="false" bufTime="0">
             <TrgOps dchg="true" qchg="true"/><OptFields seqNum="true" timeStamp="true" reasonCode="true" entryID="true" bufOvfl="true"/>
           </ReportControl><ReportControl name="urcb" "#,
    )
}

fn ms(n: u64) -> Instant {
    Instant(n * 1_000_000 + 1)
}

fn yes(on: bool) -> Value {
    Value::Boolean(on)
}

fn trg_ops(t: TrgOps) -> Value {
    let (unused, bytes) = t.to_bit_string();
    Value::BitString { unused, bytes }
}

fn at(block: &str, attribute: &str) -> String {
    format!("{block}${attribute}")
}

/// A server with four associations open, association `n` from address 10.0.0.`n`.
struct Bench {
    acsi: Acsi,
}

impl Bench {
    fn new(xml: &str) -> Bench {
        let mut acsi = Acsi::new(Ied::from_scl(xml, None).unwrap());
        for n in 1..=4u8 {
            acsi.on_association_opened(u64::from(n), vec![10, 0, 0, n]);
            acsi.set_association_max_pdu(u64::from(n), 60_000);
        }
        Bench { acsi }
    }

    /// One `Write` request with one item per pair.
    fn write(&mut self, client: u64, t: u64, items: &[(&str, Value)]) -> Vec<Result<(), i64>> {
        let encoded: Vec<Vec<u8>> = items.iter().map(|(_, v)| Value::encode_all(std::slice::from_ref(v)).unwrap()).collect();
        let values = encoded.iter().map(|b| Cursor::new(b).next_required().unwrap()).collect();
        let names = items
            .iter()
            .map(|(n, _)| {
                let (domain, item) = n.split_once('/').unwrap();
                VariableSpecification::Name(ObjectName::DomainSpecific { domain, item })
            })
            .collect();
        match self.acsi.request(client, ms(t), &ConfirmedRequest::Write { access: VariableAccess::ListOfVariable(names), values }) {
            Answer::Write(results) => results,
            other => panic!("{other:?}"),
        }
    }

    /// Everything the server wants to send at `t`: what it pushes, then what buffered blocks
    /// hold for each client.
    fn sent(&mut self, pushed: Vec<(u64, Vec<u8>)>) -> Vec<Report> {
        let mut pdus: Vec<Vec<u8>> = pushed.into_iter().map(|(_, p)| p).collect();
        for client in 1..=4 {
            loop {
                let entry = self.acsi.next_buffered(client);
                if entry.is_empty() {
                    break;
                }
                pdus.extend(entry);
            }
        }
        pdus.iter()
            .filter_map(|p| match Unsolicited::from_pdu(p, &Limits::DEFAULT) {
                Some(Unsolicited::Report(r)) => Some(*r),
                _ => None,
            })
            .collect()
    }

    fn commit(&mut self, t: u64) -> Vec<Report> {
        let pushed = self.acsi.commit(ms(t));
        self.sent(pushed)
    }

    fn tick(&mut self, t: u64) -> Vec<Report> {
        let pushed = self.acsi.on_timeout(ms(t));
        self.sent(pushed)
    }

    /// The application changes the model.
    fn set(&mut self, t: u64, items: &[(&str, Value)]) -> Vec<Report> {
        for (reference, value) in items {
            self.acsi.ied.write(reference, value.clone()).unwrap();
        }
        self.commit(t)
    }

    /// `n` changes of the trip, one millisecond apart from `t`, starting with `true`.
    fn toggle(&mut self, t: u64, n: u64) -> Vec<Report> {
        (0..n).flat_map(|i| self.set(t + i, &[(GENERAL, yes(i % 2 == 0))])).collect()
    }

    fn read(&self, reference: &str) -> Value {
        self.acsi.ied.read_reference(reference).unwrap()
    }
}

fn ids(reports: &[Report]) -> Vec<u8> {
    reports.iter().map(|r| r.entry_id.as_ref().unwrap()[7]).collect()
}

fn trips(reports: &[Report]) -> Vec<Option<bool>> {
    reports.iter().map(|r| r.entries[0].value.as_bool()).collect()
}

fn overflows(reports: &[Report]) -> Vec<bool> {
    reports.iter().map(|r| r.buf_ovfl.unwrap()).collect()
}

fn entry_id(n: u64) -> Value {
    Value::OctetString(n.to_be_bytes().to_vec())
}

// ---- reports: gathering -----------------------------------------------------------------

/// A pulse shorter than `BufTm` is two events of one member, so it is two reports: the
/// second one closes the window instead of overwriting the first.
#[test]
fn a_pulse_inside_the_gathering_window_is_not_lost() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(URCB, "BufTm"), Value::Unsigned(100)), (&at(URCB, "RptEna"), yes(true))]);
    let mut r = b.set(1, &[(GENERAL, yes(true))]);
    r.extend(b.set(10, &[(GENERAL, yes(false))]));
    r.extend(b.tick(200));
    assert_eq!(trips(&r), [Some(true), Some(false)]);
}

/// Two *different* members inside the window are still one report.
#[test]
fn two_members_inside_the_gathering_window_are_one_report() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(URCB, "BufTm"), Value::Unsigned(100)), (&at(URCB, "RptEna"), yes(true))]);
    let mut r = b.set(1, &[(GENERAL, yes(true))]);
    r.extend(b.set(10, &[(QUALITY, Value::quality(iec61850_kit::Quality { validity: iec61850_kit::Validity::Questionable, ..iec61850_kit::Quality::GOOD }))]));
    r.extend(b.tick(200));
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].entries.len(), 2);
}

/// Enabling, disabling and losing the client leave a buffered block's open window intact.
#[test]
fn a_buffered_block_keeps_the_open_window_when_its_client_comes_or_goes() {
    let mut b = Bench::new(&buffered_relay());
    b.write(1, 0, &[(&at(BRCB, "BufTm"), Value::Unsigned(1000))]);
    b.set(10, &[(GENERAL, yes(true))]);
    b.write(1, 20, &[(&at(BRCB, "RptEna"), yes(true))]);
    let mut r = b.commit(20);
    r.extend(b.tick(5000));
    assert_eq!(trips(&r), [Some(true)], "the event before the enable");

    b.set(6000, &[(GENERAL, yes(false))]);
    b.acsi.on_association_closed(1, ms(6010));
    b.write(2, 9000, &[(&at(BRCB, "RptEna"), yes(true))]);
    assert_eq!(trips(&b.commit(9000)), [Some(false)], "the event before the link loss");
}

/// Changes far apart are separate entries even when nothing ran the timers in between.
#[test]
fn a_window_that_has_closed_is_sent_before_the_next_change_is_gathered() {
    let mut b = Bench::new(&buffered_relay());
    b.write(1, 0, &[(&at(BRCB, "BufTm"), Value::Unsigned(50))]);
    b.set(1000, &[(GENERAL, yes(true))]);
    b.set(60_000, &[(QUALITY, Value::quality(iec61850_kit::Quality { test: true, ..iec61850_kit::Quality::GOOD }))]);
    b.set(120_000, &[(GENERAL, yes(false))]);
    b.write(1, 200_000, &[(&at(BRCB, "RptEna"), yes(true))]);
    assert_eq!(b.tick(200_000).len(), 3);
}

// ---- reports: the buffer ----------------------------------------------------------------

#[test]
fn overflow_is_not_claimed_for_entries_the_client_received() {
    let mut b = Bench::new(&buffered_relay());
    b.write(1, 0, &[(&at(BRCB, "RptEna"), yes(true))]);
    let r = b.toggle(1, 100);
    assert_eq!(r.len(), 100);
    assert!(!overflows(&r).contains(&true), "a connected client lost nothing");
}

#[test]
fn overflow_is_claimed_once_when_an_undelivered_entry_was_dropped() {
    let mut b = Bench::new(&buffered_relay());
    b.toggle(1, 70);
    b.write(1, 100, &[(&at(BRCB, "RptEna"), yes(true))]);
    let r = b.commit(100);
    assert_eq!(r.len(), 64);
    assert_eq!(overflows(&r).iter().filter(|o| **o).count(), 1);
    assert!(overflows(&r)[0], "on the first report after the hole");
}

#[test]
fn a_client_resumes_after_an_entry_id_even_one_that_named_an_interrogation() {
    let mut b = Bench::new(&buffered_relay());
    b.write(1, 0, &[(&at(BRCB, "RptEna"), yes(true))]);
    b.toggle(1, 5);
    b.write(1, 10, &[(&at(BRCB, "GI"), yes(true))]);
    let gi = b.commit(10);
    assert_eq!(ids(&gi), [6]);
    b.acsi.on_association_closed(1, ms(20));

    b.write(2, 30, &[(&at(BRCB, "EntryID"), entry_id(6)), (&at(BRCB, "RptEna"), yes(true))]);
    assert_eq!(b.commit(30), [], "nothing happened since, and nothing was lost");
    b.write(2, 40, &[(&at(BRCB, "RptEna"), yes(false)), (&at(BRCB, "EntryID"), entry_id(3)), (&at(BRCB, "RptEna"), yes(true))]);
    let r = b.commit(40);
    assert_eq!(ids(&r), [4, 5], "the interrogation is an answer and is not replayed");
    assert!(!overflows(&r).contains(&true));
}

#[test]
fn a_zero_entry_id_starts_from_the_oldest_entry_and_an_interrogation_follows_the_replay() {
    let mut b = Bench::new(&buffered_relay());
    b.toggle(1, 3);
    b.write(1, 10, &[(&at(BRCB, "EntryID"), entry_id(0)), (&at(BRCB, "RptEna"), yes(true)), (&at(BRCB, "GI"), yes(true))]);
    let r = b.commit(10);
    assert_eq!(ids(&r), [1, 2, 3, 4]);
    assert!(r[3].entries[0].reason.unwrap().general_interrogation());
    assert!(!overflows(&r).contains(&true), "nothing was dropped");
}

#[test]
fn a_change_after_the_enable_does_not_overtake_the_replay() {
    let mut b = Bench::new(&buffered_relay());
    b.toggle(1, 3);
    b.write(1, 10, &[(&at(BRCB, "RptEna"), yes(true))]);
    let r = b.set(11, &[(GENERAL, yes(false))]);
    assert_eq!(ids(&r), [1, 2, 3, 4]);
}

#[test]
fn a_general_interrogation_needs_its_trigger() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(URCB, "TrgOps"), trg_ops(TrgOps::NONE.with_data_change(true))), (&at(URCB, "RptEna"), yes(true))]);
    b.write(1, 1, &[(&at(URCB, "GI"), yes(true))]);
    assert_eq!(b.commit(1), []);
}

#[test]
fn a_buffer_is_purged_by_the_client_that_has_not_enabled_it_and_by_a_change_of_meaning() {
    let mut b = Bench::new(&buffered_relay());
    b.toggle(1, 3);
    assert_eq!(b.write(1, 5, &[(&at(BRCB, "PurgeBuf"), yes(true))]), [Ok(())]);
    assert_eq!(b.acsi.reports().buffered(BRCB), 0);
    for (attribute, value) in [
        ("RptID", Value::VisibleString("x".into())),
        ("BufTm", Value::Unsigned(5)),
        ("TrgOps", trg_ops(TrgOps::NONE.with_data_change(true))),
        ("IntgPd", Value::Unsigned(1000)),
    ] {
        b.write(1, 9, &[(&at(BRCB, "BufTm"), Value::Unsigned(0))]);
        b.toggle(10, 3);
        assert_ne!(b.acsi.reports().buffered(BRCB), 0);
        assert_eq!(b.write(1, 20, &[(&at(BRCB, attribute), value.clone())]), [Ok(())]);
        assert_eq!(b.acsi.reports().buffered(BRCB), 0, "{attribute} changed");
    }
    // Writing the value it already has changes nothing.
    b.write(1, 21, &[(&at(BRCB, "BufTm"), Value::Unsigned(0))]);
    b.toggle(30, 3);
    let held = b.acsi.reports().buffered(BRCB);
    b.write(1, 40, &[(&at(BRCB, "IntgPd"), Value::Unsigned(1000))]);
    assert!(held > 0 && b.acsi.reports().buffered(BRCB) == held);
}

// ---- reports: reservations --------------------------------------------------------------

#[test]
fn a_reservation_waits_for_the_client_and_not_for_the_connection() {
    let mut b = Bench::new(&buffered_relay());
    assert_eq!(b.write(1, 0, &[(&at(BRCB, "ResvTms"), Value::Integer(60)), (&at(BRCB, "RptEna"), yes(true))]), [Ok(()), Ok(())]);
    b.acsi.on_association_closed(1, ms(10));
    assert_eq!(b.write(3, 20, &[(&at(BRCB, "RptEna"), yes(true))]), [DENIED], "another address");
    b.acsi.on_association_opened(9, vec![10, 0, 0, 1]);
    assert_eq!(b.write(9, 30, &[(&at(BRCB, "RptEna"), yes(true))]), [Ok(())], "the same client on a new connection");
    assert_eq!(b.read(&at(BRCB, "Owner")), Value::OctetString(vec![10, 0, 0, 1]));
}

#[test]
fn a_reservation_time_outside_the_attribute_is_refused_without_side_effects() {
    let mut b = Bench::new(&buffered_relay());
    for bad in [4_000_000_000, 32_768, -1] {
        assert_eq!(b.write(1, 0, &[(&at(BRCB, "ResvTms"), Value::Integer(bad))]), [INVALID], "{bad}");
    }
    assert_eq!(b.write(3, 1, &[(&at(BRCB, "RptEna"), yes(true))]), [Ok(())], "nothing was reserved");
    assert_eq!(b.write(1, 2, &[(&at(URCB, "ResvTms"), Value::Integer(100))]), [Err(10)], "an unbuffered block has none");
    assert_eq!(b.write(3, 3, &[(&at(URCB, "RptEna"), yes(true))]), [Ok(())], "and was not reserved by asking");
    assert_eq!(b.write(3, 4, &[(&at(URCB, "RptEna"), Value::Unsigned(0))]), [Err(7)], "a value of the wrong type");
    assert_eq!(b.acsi.reports().owner(URCB), Some(3), "does not disable the block on its way out");
}

// ---- whole structures -------------------------------------------------------------------

/// A structure that is, contains or lies inside a control block is refused: its attributes
/// each have their own rule, and a structure write would apply none of them.
#[test]
fn a_control_block_cannot_be_written_as_a_structure() {
    let publisher = include_str!("fixtures/publisher.icd");
    for (xml, targets) in [
        (RELAY, vec!["IED1LD0/LLN0$SP$SGCB", "IED1LD0/LLN0$SP", "IED1LD0/LLN0$RP$urcb", "IED1LD0/LLN0$RP", "IED1LD0/LLN0$LG$lcb01", "IED1LD0/LLN0$LG"]),
        (publisher, vec!["IED1LD0/LLN0$GO$gcbTrip", "IED1LD0/LLN0$GO", "IED1LD0/LLN0$GO$gcbTrip$DstAddress"]),
    ] {
        let mut b = Bench::new(xml);
        for target in targets {
            let Some(before) = b.acsi.ied.read_reference(target) else { panic!("{target} is not in the model") };
            assert_eq!(b.write(1, 0, &[(target, before.clone())]), [DENIED], "{target}");
        }
    }
    let mut b = Bench::new(publisher);
    assert_eq!(b.write(1, 0, &[("IED1LD0/LLN0$GO$gcbTrip$DstAddress$VID", Value::Unsigned(9))]), [DENIED]);
}

/// What other servers were attacked through: a text without a bound, and a data set written with
/// fewer values than members.
#[test]
fn a_write_is_bounded_by_its_type_and_its_member_count() {
    let mut b = Bench::new(&buffered_relay());
    for block in [BRCB, URCB] {
        let id = at(block, "RptID");
        assert!(b.write(1, 0, &[(&id, Value::VisibleString("x".repeat(130)))])[0].is_err(), "{id}");
        assert_eq!(b.write(1, 0, &[(&id, Value::VisibleString("x".repeat(129)))]), [Ok(())], "{id}");
    }

    let list = VariableAccess::VariableListName(ObjectName::DomainSpecific { domain: "IED1LD0", item: "LLN0$dsTrip" });
    let answer = b.acsi.request(1, ms(0), &ConfirmedRequest::Write { access: list, values: vec![] });
    assert!(matches!(answer, Answer::Error { .. }), "{answer:?}");
}

// ---- setting groups ---------------------------------------------------------------------

fn settings() -> String {
    RELAY
        .replace(r#"<LN lnClass="PTRC""#, r#"<LN lnClass="PTOC" inst="1" prefix="" lnType="PTOC_T"/><LN lnClass="PTRC""#)
        .replace(r#"<LNodeType id="PTRC_T""#, r#"<LNodeType id="PTOC_T" lnClass="PTOC"><DO name="StrVal" type="ASG_T"/></LNodeType><LNodeType id="PTRC_T""#)
        .replace(
            r#"<DOType id="MV_T""#,
            r#"<DOType id="ASG_T" cdc="ASG"><DA name="setMag" fc="SG" bType="Struct" type="AnalogueValue_T"/></DOType><DOType id="MV_T""#,
        )
}

const EDIT: &str = "IED1LD0/PTOC1$SE$StrVal$setMag$f";
const ACTIVE: &str = "IED1LD0/PTOC1$SG$StrVal$setMag$f";

#[test]
fn an_abandoned_edit_cannot_be_confirmed_by_somebody_else() {
    let mut b = Bench::new(&settings());
    assert_eq!(b.write(1, 0, &[(&at(SGCB, "EditSG"), Value::Unsigned(1)), (EDIT, Value::Float32(99.0))]), [Ok(()), Ok(())]);
    b.acsi.on_association_closed(1, ms(1));
    assert_eq!(b.read(&at(SGCB, "EditSG")).as_u64(), Some(0), "no group is selected any more");
    assert_eq!(b.write(2, 2, &[(&at(SGCB, "CnfEdit"), yes(true)), (EDIT, Value::Float32(1.0))]), [DENIED, DENIED]);
    assert_eq!(b.read(ACTIVE).as_f64(), Some(0.0));
}

/// The reservation runs out while no timer runs: the write that notices resets the block too.
#[test]
fn an_edit_that_ran_out_of_time_cannot_be_confirmed() {
    let mut b = Bench::new(&settings());
    b.write(1, 0, &[(&at(SGCB, "ResvTms"), Value::Unsigned(1)), (&at(SGCB, "EditSG"), Value::Unsigned(1)), (EDIT, Value::Float32(99.0))]);
    assert_eq!(b.write(2, 5000, &[(&at(SGCB, "CnfEdit"), yes(true))]), [DENIED]);
    assert_eq!(b.write(1, 5000, &[(&at(SGCB, "CnfEdit"), yes(true))]), [DENIED]);
    assert_eq!(b.read(&at(SGCB, "EditSG")).as_u64(), Some(0));
}

#[test]
fn a_setting_is_edited_as_a_whole_structure() {
    let mut b = Bench::new(&settings());
    let whole = ("IED1LD0/PTOC1$SE$StrVal$setMag", Value::Structure(vec![Value::Float32(1.5)]));
    assert_eq!(b.write(1, 0, &[(&at(SGCB, "EditSG"), Value::Unsigned(2)), whole]), [Ok(()), Ok(())]);
    assert_eq!(b.read(EDIT).as_f64(), Some(1.5));
}

// ---- triggers ---------------------------------------------------------------------------

/// A timestamp declares no trigger, so refreshing it is not an event of the member it is in.
#[test]
fn only_an_attribute_that_declares_a_trigger_causes_a_report() {
    let whole = RELAY.replace(r#"doName="Tr" daName="general" fc="ST""#, r#"doName="Tr" fc="ST""#);
    let mut b = Bench::new(&whole);
    b.write(1, 0, &[(&at(URCB, "RptEna"), yes(true))]);
    let stamp = Value::UtcTime(UtcTime::from_unix(1_700_000_000, 0, TimeQuality::SYNCHRONIZED));
    assert_eq!(b.set(1, &[(GENERAL, yes(false)), (TIME, stamp)]), []);
    assert_eq!(b.set(2, &[(GENERAL, yes(true))]).len(), 1);
}

/// `dupd` is a trigger of its own: an update to the same value reports only where the file
/// declares it and the client asked for it.
#[test]
fn a_data_update_is_reported_where_it_is_declared() {
    let xml = RELAY.replace(r#"lnClass="PTRC" lnInst="1" doName="Tr" daName="general" fc="ST""#, r#"lnClass="MMXU" lnInst="1" doName="TotW" fc="MX""#);
    let mut b = Bench::new(&xml);
    b.write(1, 0, &[(&at(URCB, "TrgOps"), trg_ops(TrgOps::NONE.with_data_update(true))), (&at(URCB, "RptEna"), yes(true))]);
    let r = b.set(1, &[("IED1LD0/MMXU1$MX$TotW$mag$f", Value::Float32(0.0))]);
    assert_eq!(r.len(), 1);
    assert!(r[0].entries[0].reason.unwrap().data_update());
    assert_eq!(b.set(2, &[(GENERAL, yes(false))]), []);
}

// ---- data sets --------------------------------------------------------------------------

#[test]
fn a_data_set_in_use_by_a_block_is_not_deleted() {
    let mut b = Bench::new(RELAY);
    let name = ObjectName::DomainSpecific { domain: "IED1LD0", item: "LLN0$dyn" };
    let member = VariableSpecification::Name(ObjectName::DomainSpecific { domain: "IED1LD0", item: "PTRC1$ST$Tr$general" });
    assert_eq!(b.acsi.request(1, ms(0), &ConfirmedRequest::DefineNamedVariableList { name, variables: vec![member] }), Answer::DataSetCreated);
    let delete = ConfirmedRequest::DeleteNamedVariableList { scope: 0, names: vec![name], domain: None };
    for block in [URCB, LCB] {
        let dyn_ref = Value::VisibleString("IED1LD0/LLN0$dyn".into());
        b.write(1, 1, &[(&at(LCB, "LogEna"), yes(false))]);
        assert_eq!(b.write(1, 1, &[(&at(block, "DatSet"), dyn_ref)]), [Ok(())]);
        assert_eq!(b.acsi.request(2, ms(2), &delete), Answer::DataSetDeleted { matched: 1, deleted: 0 }, "{block}");
        assert_eq!(b.write(1, 3, &[(&at(block, "DatSet"), Value::VisibleString("IED1LD0/LLN0$dsTrip".into()))]), [Ok(())]);
    }
    assert_eq!(b.acsi.request(2, ms(4), &delete), Answer::DataSetDeleted { matched: 1, deleted: 1 });
}

// ---- logs -------------------------------------------------------------------------------

#[test]
fn a_log_control_block_names_its_log_by_ld_inst() {
    let xml = RELAY.replace(r#"logName="GeneralLog">"#, r#"logName="GeneralLog" ldInst="LD0">"#);
    let mut b = Bench::new(&xml);
    assert_eq!(b.read(&at(LCB, "LogRef")).as_str(), Some(LOG));
    b.set(1, &[(GENERAL, yes(true))]);
    assert_eq!(b.acsi.logs().len(LOG), 1);
}

#[test]
fn a_log_records_its_integrity_period() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(LCB, "LogEna"), yes(false))]);
    b.write(
        1,
        0,
        &[(&at(LCB, "TrgOps"), trg_ops(TrgOps::NONE.with_integrity(true))), (&at(LCB, "IntgPd"), Value::Unsigned(100)), (&at(LCB, "LogEna"), yes(true))],
    );
    b.commit(0);
    assert!(b.acsi.next_timeout().is_some_and(|t| t <= ms(100)));
    for i in 0..=100 {
        b.tick(i * 10);
    }
    assert_eq!(b.acsi.logs().len(LOG), 10);
}

#[test]
fn a_running_log_control_block_is_not_reconfigured_and_its_data_set_must_exist() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(LCB, "LogEna"), yes(true))]);
    let nope = Value::VisibleString("nope".into());
    assert_eq!(b.write(1, 1, &[(&at(LCB, "DatSet"), nope.clone())]), [DENIED]);
    assert_eq!(b.write(1, 2, &[(&at(LCB, "LogEna"), yes(false)), (&at(LCB, "DatSet"), nope)]), [Ok(()), INVALID]);
    assert_eq!(b.write(1, 3, &[(&at(LCB, "DatSet"), Value::VisibleString(String::new())), (&at(LCB, "LogEna"), yes(true))]), [Ok(()), INVALID]);
}

/// A page of a log is sized for the client, not for the server.
#[test]
fn a_log_answer_fits_the_pdu_the_client_agreed_to() {
    let mut b = Bench::new(RELAY);
    b.write(1, 0, &[(&at(LCB, "LogEna"), yes(true))]);
    b.toggle(1, 60);
    b.acsi.set_association_max_pdu(1, 1024);
    let name = Some(ObjectName::DomainSpecific { domain: "IED1LD0", item: "LLN0$GeneralLog" });
    let (mut seen, mut after): (Vec<u64>, u64) = (Vec::new(), 0);
    loop {
        let id = after.to_be_bytes();
        let request = ReadJournal { name, start: Some(RangeStart::Entry(&id)), ..ReadJournal::default() };
        let answer = b.acsi.request(1, ms(100), &ConfirmedRequest::ReadJournal(request));
        assert!(answer.encode(1).unwrap().len() <= 1024);
        let Answer::Journal { entries, more } = answer else { panic!("{answer:?}") };
        seen.extend(entries.iter().map(|e| e.entry_id));
        after = *seen.last().unwrap();
        if !more {
            break;
        }
    }
    assert_eq!(seen, (1..=60).collect::<Vec<_>>());
}

// ---- controls ---------------------------------------------------------------------------

fn oper(position: Dbpos, at: Option<u32>) -> Value {
    let time = |s| UtcTime::from_unix(s, 0, TimeQuality::SYNCHRONIZED);
    let mut r = ControlRequest::new(Value::dbpos(position), 1, time(1_700_000_000));
    r.oper_tm = at.map(time);
    r.to_value()
}

#[derive(Debug)]
struct Noon;
impl iec61850_kit::common::Clock for Noon {
    fn now(&self) -> UtcTime {
        UtcTime::from_unix(1_700_000_000, 0, TimeQuality::SYNCHRONIZED)
    }
}

/// An armed command holds its object: nobody operates underneath it, and only the client that
/// armed it may withdraw it.
#[test]
fn an_armed_command_blocks_other_commands_until_it_is_cancelled() {
    let mut b = Bench::new(RELAY);
    b.acsi.set_clock(Box::new(Noon));
    let status = "IED1LD0/CSWI1$ST$Pos$stVal";
    assert_eq!(b.write(1, 0, &[(&at(POS, "Oper"), oper(Dbpos::On, Some(1_700_000_060)))]), [Ok(())]);
    assert_eq!(b.write(2, 1000, &[(&at(POS, "Oper"), oper(Dbpos::Off, None))]), [DENIED]);
    assert_eq!(b.write(1, 1000, &[(&at(POS, "Oper"), oper(Dbpos::Off, None))]), [DENIED]);
    assert_eq!(b.write(2, 2000, &[(&at(POS, "Cancel"), oper(Dbpos::On, None))]), [DENIED]);
    assert_eq!(b.write(1, 2000, &[(&at(POS, "Cancel"), oper(Dbpos::On, None))]), [Ok(())]);
    assert_eq!(b.write(2, 3000, &[(&at(POS, "Oper"), oper(Dbpos::Off, None))]), [Ok(())]);
    b.tick(61_000);
    assert_eq!(b.read(status).as_dbpos(), Some(Dbpos::Off));
}

// ---- files ------------------------------------------------------------------------------

/// An open file stays the file that was opened: replacing it must not splice two versions.
#[test]
fn a_file_replaced_while_it_is_read_is_not_spliced() {
    let dir = std::env::temp_dir().join(format!("iec61850-kit-splice-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("r.dat"), vec![1u8; 3000]).unwrap();
    let mut b = Bench::new(RELAY);
    b.acsi.set_file_store(Box::new(DirectoryStore::new(&dir)));
    let name = iec61850_kit::proto::mms::file::FileNameBuf::from_path("r.dat").unwrap();
    let Answer::FileOpen { frsm_id, size, .. } = b.acsi.request(1, ms(0), &ConfirmedRequest::FileOpen { name: name.as_name(), position: 0 }) else {
        panic!("open")
    };
    let mut content = Vec::new();
    for n in 0.. {
        let Answer::FileRead { data, more } = b.acsi.request(1, ms(0), &ConfirmedRequest::FileRead(frsm_id)) else { panic!("read") };
        content.extend(data);
        if n == 0 {
            std::fs::write(dir.join("new"), vec![2u8; 3000]).unwrap();
            std::fs::rename(dir.join("new"), dir.join("r.dat")).unwrap();
        }
        if !more {
            break;
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(content, vec![1u8; 3000]);
    assert_eq!(size, 3000);
}

/// A file cut short under an open handle ends in an error, not in a short file that looks whole.
#[test]
fn a_file_truncated_while_it_is_read_is_an_error() {
    let dir = std::env::temp_dir().join(format!("iec61850-kit-truncate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("r.dat"), vec![1u8; 3000]).unwrap();
    let mut b = Bench::new(RELAY);
    b.acsi.set_file_store(Box::new(DirectoryStore::new(&dir)));
    let name = iec61850_kit::proto::mms::file::FileNameBuf::from_path("r.dat").unwrap();
    let Answer::FileOpen { frsm_id, .. } = b.acsi.request(1, ms(0), &ConfirmedRequest::FileOpen { name: name.as_name(), position: 0 }) else { panic!("open") };
    b.acsi.request(1, ms(0), &ConfirmedRequest::FileRead(frsm_id));
    std::fs::write(dir.join("r.dat"), vec![2u8; 1100]).unwrap();
    let answer = b.acsi.request(1, ms(0), &ConfirmedRequest::FileRead(frsm_id));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(matches!(answer, Answer::Error { class: 11, .. }), "{answer:?}");
}

/// `specificationWithResult` (ISO 9506-2) asks the server to name what it returns.
#[test]
fn a_read_names_what_it_returns_when_it_is_asked_to() {
    let mut b = Bench::new(RELAY);
    let list = VariableAccess::VariableListName(ObjectName::DomainSpecific { domain: "IED1LD0", item: "LLN0$dsTrip" });
    let variable =
        VariableAccess::ListOfVariable(vec![VariableSpecification::Name(ObjectName::DomainSpecific { domain: "IED1LD0", item: "PTRC1$ST$Tr$general" })]);
    for asked in [list, variable] {
        for specification_with_result in [true, false] {
            let request = ConfirmedRequest::Read { specification_with_result, access: asked.clone() };
            let pdu = b.acsi.request(1, ms(0), &request).encode(7).unwrap();
            let Ok(Mms::ConfirmedResponse { service: ConfirmedResponse::Read { access, results }, .. }) = Mms::parse(&pdu, &Limits::DEFAULT) else {
                panic!("not a read")
            };
            assert_eq!(access, specification_with_result.then(|| asked.clone()));
            assert_ne!(results.len(), 0);
        }
    }
}
