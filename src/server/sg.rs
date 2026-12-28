//! Setting groups, server side.
//!
//! A setting has one value **per group**, and two functional constraints reach it:
//!
//! - `SG` is the **active** group's value. It is read-only: what is in force changes only by
//!   activating a group, never by writing a setting.
//! - `SE` is the **edit** group's value. Writing it changes nothing until `CnfEdit`.
//!
//! Everything else is the `SGCB`: `ActSG` puts a group into force, `EditSG` reserves one for
//! editing, and `CnfEdit` applies the edit. The rules the server enforces are the ones that
//! stop a half-written protection group being activated:
//!
//! - **`SE` is unreadable and unwritable until a group is selected for editing.** IEC
//!   61850-7-2 §11: with `EditSG = 0` there is no edit copy, and a server that invents one
//!   lets a client write settings into nowhere.
//! - **The edit belongs to one client.** A second client that writes `EditSG` while another
//!   holds it is refused.
//! - **`CnfEdit` applies the whole group or none of it**, which is why the edit copy exists
//!   at all rather than writing `SG` directly.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::result::Result;

use super::acsi::AssocId;
use super::ied::{BlockKind, DATA_ACCESS_DENIED, DATA_ACCESS_NON_EXISTENT, DATA_ACCESS_VALUE_INVALID, Ied, unsigned_of};
use crate::common::{Fc, Instant, Now};
use crate::proto::data::{Typed, Value};

/// One logical device's setting groups.
#[derive(Debug)]
struct Groups {
    /// The setting group control block, `IED1LD0/LLN0$SP$SGCB`.
    block: String,
    /// The logical device the settings live in.
    domain: String,
    /// How many groups the device has.
    count: u32,
    /// Values per group: `group → (setting reference under SG → value)`. The reference is the
    /// **`SG`** form, which is the one the model publishes; the `SE` form differs only in its
    /// functional constraint.
    values: BTreeMap<u32, BTreeMap<String, Value>>,
    /// The client that selected a group for editing. Everything the edit service does hangs off
    /// this one field: with nobody in it there is no edit copy to read, write or confirm.
    editor: Option<Editor>,
}

/// Who is editing which group, and until when.
#[derive(Clone, Copy, Debug)]
struct Editor {
    assoc: AssocId,
    group: u32,
    /// From the `SGCB`'s `ResvTms`. A client that selects a group and then goes quiet without
    /// closing its association would otherwise hold the whole logical device's settings for
    /// ever.
    until: Option<Instant>,
}

/// The setting-group engine over every logical device of an [`Ied`].
#[derive(Debug, Default)]
pub struct SettingGroups {
    devices: Vec<Groups>,
}

impl SettingGroups {
    /// Build the engine from the model, seeding every group from the engineered values.
    ///
    /// A setting whose `DAI` carries one `Val` per `sGroup` gets each group's own value; one
    /// with a single ungrouped `Val` gets that value in *every* group, which is what a file
    /// that engineers one setting set means.
    pub fn new(ied: &Ied) -> SettingGroups {
        let mut devices = Vec::new();
        for block in ied.blocks().iter().filter(|b| b.kind == BlockKind::SettingGroup) {
            let count = ied.number(&block.reference, "NumOfSG").max(1);
            let mut values: BTreeMap<u32, BTreeMap<String, Value>> = (1..=count).map(|g| (g, BTreeMap::new())).collect();
            for (reference, per_group, fallback) in settings_of(ied, &block.domain) {
                for group in 1..=count {
                    let value = per_group.iter().find(|(g, _)| *g == group).and_then(|(_, text)| ied.parse_text(&reference, text)).or_else(|| fallback.clone());
                    if let Some(v) = value
                        && let Some(slot) = values.get_mut(&group)
                    {
                        slot.insert(reference.clone(), v);
                    }
                }
            }
            devices.push(Groups { block: block.reference.clone(), domain: block.domain.clone(), count, values, editor: None });
        }
        SettingGroups { devices }
    }

    /// Whether `block` is a setting group control block this engine serves.
    pub fn has(&self, block: &str) -> bool {
        self.devices.iter().any(|g| g.block == block)
    }

    /// Put the engineered active group into force at start-up.
    pub fn activate_initial(&mut self, ied: &mut Ied) {
        for g in &self.devices {
            g.activate(ied, ied.number(&g.block, "ActSG").max(1));
        }
    }

    /// A client's write of an `SGCB` attribute: checked, stored and acted on.
    pub fn on_block_write(&mut self, assoc: AssocId, ied: &mut Ied, block: &str, attribute: &str, value: &Value, now: Now) -> Result<(), i64> {
        // An expired reservation is released before the write is judged, or a client would be
        // refused by a hold that has already run out.
        self.on_timeout(ied, now.mono);
        let g = self.devices.iter_mut().find(|g| g.block == block).ok_or(DATA_ACCESS_NON_EXISTENT)?;
        let path = alloc::format!("{block}${attribute}");
        ied.check(&path, value)?;
        let held_by_other = g.editor.is_some_and(|e| e.assoc != assoc);
        match attribute {
            "ActSG" => {
                let group = unsigned_of(value).filter(|n| (1..=g.count).contains(n)).ok_or(DATA_ACCESS_VALUE_INVALID)?;
                g.activate(ied, group);
                ied.put(block, "LActTm", Value::BinaryTime(now.wall.to_octets().to_vec()));
                return Ok(());
            }
            "EditSG" => {
                let group = unsigned_of(value).filter(|n| *n <= g.count).ok_or(DATA_ACCESS_VALUE_INVALID)?;
                if held_by_other {
                    return Err(DATA_ACCESS_DENIED);
                }
                if group == 0 {
                    // Releasing abandons whatever was written into the edit copy.
                    g.release(ied);
                    return Ok(());
                }
                g.editor = Some(Editor { assoc, group, until: deadline(ied.number(block, "ResvTms"), now.mono) });
                // Selecting a group for editing fills the edit copy with what that group
                // currently holds, so a client that changes one setting does not blank the
                // rest when it confirms. It is the *server* filling in a scratch copy, so it
                // goes in through `set_internal` and does not make a report claim the
                // settings changed — nothing in force has moved.
                for (reference, v) in g.values.get(&group).into_iter().flatten() {
                    let _ = ied.set_internal(&edit_reference(reference), v.clone());
                }
            }
            "CnfEdit" => {
                if value.as_bool() != Some(true) {
                    return Ok(());
                }
                // Only the client that selected the group may confirm it: anybody else would be
                // putting settings into force that somebody was still writing.
                let editor = g.editor.filter(|e| e.assoc == assoc).ok_or(DATA_ACCESS_DENIED)?;
                for (reference, held) in g.values.get_mut(&editor.group).into_iter().flatten() {
                    if let Some(v) = ied.value(&edit_reference(reference)) {
                        *held = v.clone();
                    }
                }
                // Confirming the group that is *in force* changes the settings the device is
                // protecting with, immediately. That is the standard's behaviour and it is
                // why a half-written group must never get this far.
                if ied.number(block, "ActSG") == editor.group {
                    g.activate(ied, editor.group);
                }
                // `CnfEdit` is a command, not a state: it reads false before and after.
                return Ok(());
            }
            // `ResvTms` is how long the *client* wants the edit reservation held for, so it
            // is the client's to write — and writing it re-arms a reservation already held.
            "ResvTms" => {
                let seconds = unsigned_of(value).filter(|n| u16::try_from(*n).is_ok()).ok_or(DATA_ACCESS_VALUE_INVALID)?;
                if held_by_other {
                    return Err(DATA_ACCESS_DENIED);
                }
                if let Some(e) = &mut g.editor {
                    e.until = deadline(seconds, now.mono);
                }
            }
            // `NumOfSG` and `LActTm` are the device's to say, not the client's.
            _ => return Err(DATA_ACCESS_DENIED),
        }
        ied.set_internal(&path, value.clone())
    }

    /// A **read** of a setting under `SE`.
    ///
    /// `GetEditSGValue` is rejected while `EditSG = 0` (IEC 61850-7-2 §11): with no group
    /// selected there is no edit copy, and answering with the scratch the model was seeded
    /// with would tell a client it is looking at a setting group when it is not.
    ///
    /// Who selected it is *not* checked. A second client may look at what the first is
    /// editing — that is an operator watching a change being made, and refusing it would hide
    /// the one thing an operator most wants to see.
    pub fn on_edit_read(&self, reference: &str) -> Result<(), i64> {
        self.editor_of(reference).map(|_| ())
    }

    /// A write to a setting under `SE`: only by the client that selected a group for editing.
    pub fn on_edit_write(&self, assoc: AssocId, reference: &str) -> Result<(), i64> {
        if self.editor_of(reference)?.assoc == assoc { Ok(()) } else { Err(DATA_ACCESS_DENIED) }
    }

    fn editor_of(&self, reference: &str) -> Result<Editor, i64> {
        let domain = reference.split_once('/').map(|(domain, _)| domain);
        self.devices.iter().find(|g| Some(g.domain.as_str()) == domain).and_then(|g| g.editor).ok_or(DATA_ACCESS_DENIED)
    }

    /// An association ended: release the edit reservation it held.
    ///
    /// Unlike a report control block's `ResvTms`, this one does **not** outlive the
    /// association. A report reservation exists so a client can come back to a subscription;
    /// an edit reservation holds a half-written protection group, and leaving a device's
    /// settings locked by a client that is gone is the opposite of what `CnfEdit` is for.
    pub fn on_association_closed(&mut self, ied: &mut Ied, assoc: AssocId) {
        for g in self.devices.iter_mut().filter(|g| g.editor.is_some_and(|e| e.assoc == assoc)) {
            g.release(ied);
        }
    }

    /// Release edit reservations whose `ResvTms` has run out.
    pub fn on_timeout(&mut self, ied: &mut Ied, now: Instant) {
        for g in self.devices.iter_mut().filter(|g| g.editor.and_then(|e| e.until).is_some_and(|until| now >= until)) {
            g.release(ied);
        }
    }

    /// When this layer next needs [`SettingGroups::on_timeout`].
    pub fn next_timeout(&self) -> Option<Instant> {
        self.devices.iter().filter_map(|g| g.editor?.until).min()
    }
}

impl Groups {
    /// Nobody is editing any more, and `EditSG` says so: a client reading the block has to see
    /// that no group is selected.
    fn release(&mut self, ied: &mut Ied) {
        self.editor = None;
        ied.put(&self.block, "EditSG", Value::Unsigned(0));
    }

    /// Put a group's values into force.
    fn activate(&self, ied: &mut Ied, group: u32) {
        let Some(values) = self.values.get(&group) else { return };
        for (reference, v) in values {
            let _ = ied.write_leaf(reference, v.clone());
        }
        let _ = ied.write_leaf(&alloc::format!("{}$ActSG", self.block), Value::Unsigned(u64::from(group)));
    }
}

/// When an edit reservation taken now lapses. Zero — the usual engineered value — means no
/// deadline: the reservation then lives exactly as long as the association does.
fn deadline(resv_tms: u32, now: Instant) -> Option<Instant> {
    (resv_tms > 0).then(|| now.plus_millis(u64::from(resv_tms) * 1000))
}

/// The `SE` form of a setting whose `SG` reference is given.
fn edit_reference(sg: &str) -> String {
    sg.replacen("$SG$", "$SE$", 1)
}

/// One setting: its `SG` reference, its per-group engineered texts, and the value the type
/// template gave it when the file engineers no groups at all.
type Setting = (String, Vec<(u32, String)>, Option<Value>);

/// Every setting of a logical device, with its per-group and ungrouped engineered values.
fn settings_of(ied: &Ied, domain: &str) -> Vec<Setting> {
    let mut out = Vec::new();
    let Some(ld) = ied.model.logical_devices.iter().find(|ld| ld.name == domain) else { return out };
    for ln in &ld.logical_nodes {
        for object in &ln.data_objects {
            walk(ied, domain, &ln.name, &object.name, object, &mut out);
        }
    }
    out
}

fn walk(ied: &Ied, domain: &str, ln: &str, do_path: &str, object: &crate::model::DataObject, out: &mut Vec<Setting>) {
    fn attribute(ied: &Ied, prefix: &str, a: &crate::model::DataAttribute, out: &mut Vec<Setting>) {
        let path = alloc::format!("{prefix}${}", a.name);
        if a.fc == Fc::SG || a.fc == Fc::SE {
            let fallback = ied.value(&path).cloned();
            out.push((path.clone(), a.group_values.clone(), fallback));
        }
        for c in &a.children {
            attribute(ied, &path, c, out);
        }
    }
    for a in &object.attributes {
        // Only the settings: `SG` is what is in force and `SE` is the edit copy of it, and the
        // engine stores them under the `SG` name.
        if a.fc == Fc::SG {
            attribute(ied, &alloc::format!("{domain}/{ln}$SG${do_path}"), a, out);
        }
    }
    for s in &object.sub_objects {
        walk(ied, domain, ln, &alloc::format!("{do_path}${}", s.name), s, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_edit_copy_of_a_setting_is_the_same_name_under_a_different_constraint() {
        assert_eq!(edit_reference("IED1LD0/PTOC1$SG$StrVal$setMag$f"), "IED1LD0/PTOC1$SE$StrVal$setMag$f");
        // Only the constraint changes, and only the first occurrence of it: a data object
        // called `SG` further down the path is not a functional constraint.
        assert_eq!(edit_reference("IED1LD0/PTOC1$SG$SGx$SG$f"), "IED1LD0/PTOC1$SE$SGx$SG$f");
    }
}
