//! Controls, server side: the four models of IEC 61850-7-2 §20 as a state machine.
//!
//! Operating a breaker is a `Read` of `SBO` or a `Write` of `SBOw`/`Oper`/`Cancel` on a
//! structured variable under `CO`. What differs between the models is which of those are
//! legal, in what order, and whether the client's answer is the write response or an
//! unsolicited [`CommandTermination`](crate::proto::mms::control::CommandTermination) that arrives afterwards:
//!
//! | `ctlModel` | The sequence the server enforces |
//! |---|---|
//! | 1 direct, normal | `Oper` → the write response *is* the answer |
//! | 2 SBO, normal | read `SBO` (reserve), then `Oper` |
//! | 3 direct, enhanced | `Oper` → response, then a `CommandTermination` |
//! | 4 SBO, enhanced | `SBOw` (reserve *with* the value), then `Oper`, then a termination |
//!
//! Four rules carry most of the weight, and each is a way a real substation refuses a
//! command that a naive server would accept:
//!
//! - **A selection belongs to one client and one value.** An `Oper` from another association is
//!   `ObjectNotSelected`, and one with a `ctlVal` the `SBOw` did not select is
//!   `InconsistentParameters` — not a silent operate.
//! - **A selection expires.** `sboTimeout` is what stops an abandoned select holding a
//!   breaker for ever; an `Oper` after it is `ObjectNotSelected`, like one with no select.
//! - **One command at a time.** While a command is armed or being carried out, every other
//!   command on its object is `CommandAlreadyInExecution`.
//! - **A refusal is an `AddCause`, never a success.** For an enhanced-security control the
//!   write succeeds and the *command* fails later, which is precisely the case a thin server
//!   reports as "operated".
//!
//! What "operated" means is the application's to say. With no [`ControlHook`] a command is
//! carried out by writing its value to the object's status, which is a simulator. A hook answers
//! [`Execution::Pending`] for a process that takes time: nothing is claimed until
//! [`Controls::complete`] says how the command ended, or its time runs out.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::result::Result;
use core::time::Duration;

use super::acsi::AssocId;
use super::ied::{DATA_ACCESS_DENIED, DATA_ACCESS_VALUE_INVALID, Ied, unsigned_of};
use crate::common::{Fc, Instant, Now, UtcTime};
use crate::proto::data::Value;
use crate::proto::mms::control::{AddCause, ControlError, ControlModel, ControlRequest, LastApplError};
use crate::proto::mms::{AccessResult, Mms, ObjectName, Unconfirmed, VariableAccess, VariableSpecification};

/// How long a selection is held before it expires, when the model does not say.
///
/// IEC 61850-7-3 puts `sboTimeout` on the controllable object; a file that leaves it out gets
/// this, which is libiec61850's default too 🌐. Zero would mean "never expires", which is a
/// breaker one client can hold for ever.
pub const DEFAULT_SBO_TIMEOUT_MS: u64 = 30_000;

/// How long a command answered [`Execution::Pending`] may take, when the model does not say
/// (`operTimeout`, IEC 61850-7-3).
pub const DEFAULT_OPER_TIMEOUT_MS: u64 = 10_000;

/// Names one command, from the [`ControlEvent`] that announced it to [`Controls::complete`].
pub type CommandId = u64;

/// What the application is asked before a control is applied.
#[derive(Clone, Debug, PartialEq)]
pub struct ControlEvent {
    /// The command. A [`Stage::Cancel`] carries the one it withdraws, if that has started.
    pub id: CommandId,
    /// The controllable object, as `IED1LD0/CSWI1$CO$Pos`.
    pub object: String,
    /// Which stage this is.
    pub stage: Stage,
    /// The request the client sent.
    pub request: ControlRequest,
    /// The control model the object is engineered with.
    pub model: ControlModel,
}

/// Where in a control sequence a hook is being called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// A `Read` of `SBO` or a `Write` of `SBOw`: may this client reserve the object?
    Select,
    /// A `Write` of `Oper`: should the switchgear move?
    Operate,
    /// A `Write` of `Cancel`.
    Cancel,
}

/// How far a command the application accepted has got. Only [`Stage::Operate`] looks at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Execution {
    /// It is carried out. The server writes the value to the object's status and, on an
    /// enhanced-security object, sends the positive `CommandTermination`.
    Done,
    /// The process is on its way. The server writes nothing: the application commits the status
    /// as the process reports it, then ends the command with `ServerHandle::complete_control`.
    /// A command nobody ends within `operTimeout` (or [`DEFAULT_OPER_TIMEOUT_MS`]) ends with
    /// `AddCause::TimeLimitOver`.
    Pending,
}

/// The application's answer to a [`ControlEvent`]: how far the command has got, or the
/// `AddCause` that refuses it and is what the client is told — the difference between "the
/// breaker did not close" and a diagnosis.
pub type ControlHook = Box<dyn Fn(&ControlEvent) -> Result<Execution, AddCause> + Send + Sync>;

/// One outstanding selection.
#[derive(Clone, Debug)]
struct Selection {
    assoc: AssocId,
    /// The value and `ctlNum` the client selected, for `SBOw`. A bare `SBO` has neither.
    chosen: Option<(Value, Option<u8>)>,
    expires: Instant,
}

/// What a control sequence produced besides its write response.
#[derive(Clone, Debug, PartialEq)]
pub struct Termination {
    /// Who to send it to.
    pub assoc: AssocId,
    /// The encoded `unconfirmed-PDU`.
    pub pdu: Vec<u8>,
}

/// A command that was accepted and has not ended.
#[derive(Clone, Debug)]
struct Command {
    id: CommandId,
    assoc: AssocId,
    object: String,
    request: ControlRequest,
    model: ControlModel,
    /// When the state ends: the moment an armed command runs, or a running one is given up.
    /// `operTm` is an **absolute** time and this is a **monotonic** one, so the wait is computed
    /// once, at acceptance.
    due: Instant,
    /// IEC 61850-7-2's *time-activated operate*, waiting for its `operTm`.
    armed: bool,
}

/// The control state machine over every controllable object of an [`Ied`].
pub struct Controls {
    selections: BTreeMap<String, Selection>,
    /// At most one per object.
    commands: Vec<Command>,
    next_id: CommandId,
    hook: Option<ControlHook>,
    sbo_timeout_ms: u64,
    max_age: Option<Duration>,
    pending: Vec<Termination>,
    /// The `AddCause` of the most recent refusal, for the tracking object to publish as
    /// `respAddCause`. It is taken rather than read, because it describes *one* command and a
    /// second reader would be told about a command that had already been reported.
    last_cause: Option<AddCause>,
}

/// Hand-written because a [`ControlHook`] is a closure and closures have no `Debug`; the
/// count of pending terminations is what a reader of a `{:?}` actually wants anyway.
impl core::fmt::Debug for Controls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Controls")
            .field("selections", &self.selections.len())
            .field("commands", &self.commands.len())
            .field("hook", &self.hook.is_some())
            .field("sbo_timeout_ms", &self.sbo_timeout_ms)
            .field("max_age", &self.max_age)
            .field("pending", &self.pending.len())
            .field("last_cause", &self.last_cause)
            .finish_non_exhaustive()
    }
}

impl Default for Controls {
    fn default() -> Controls {
        Controls {
            selections: BTreeMap::new(),
            commands: Vec::new(),
            next_id: 1,
            hook: None,
            sbo_timeout_ms: DEFAULT_SBO_TIMEOUT_MS,
            max_age: None,
            pending: Vec::new(),
            last_cause: None,
        }
    }
}

impl Controls {
    /// A control layer with no application hook: every command is accepted and applied to the
    /// object's `stVal` or `mxVal`, which is what a simulator wants and what a device replaces.
    pub fn new() -> Controls {
        Controls::default()
    }

    /// Ask `hook` before every select, operate and cancel.
    ///
    /// The hook runs while the server holds its model, so it must not call back into the server:
    /// it decides, answers [`Execution::Pending`] and hands the event to the thread that drives
    /// the process.
    pub fn on_control(&mut self, hook: ControlHook) {
        self.hook = Some(hook);
    }

    /// How long a selection is held on an object whose model has no `sboTimeout`.
    pub fn set_sbo_timeout_ms(&mut self, ms: u64) {
        self.sbo_timeout_ms = ms;
    }

    /// How far a command's `T` may lie from the server's clock, either way: what stops one that
    /// was held back on its way, or recorded and sent again, from moving anything. The default
    /// `None` does not look at it.
    ///
    /// With a limit, an `SBOw` or `Oper` beyond it is refused with `AddCause::TimeLimitOver`
    /// before the hook is asked. So is one that cannot be judged, because its `T` or the server's
    /// own clock says that it failed or is not synchronised, and one whose `operTm` passed longer
    /// ago than the limit. Without a limit, an `operTm` in the past runs at once.
    ///
    /// A late `Cancel` is honoured. It only ever withdraws what its own association selected or
    /// started, and refusing it would let that command run. A bare `SBO` carries no time; the
    /// `Oper` after it does.
    pub fn set_max_command_age(&mut self, limit: Option<Duration>) {
        self.max_age = limit;
    }

    fn is_stale(&self, request: &ControlRequest, now: Now) -> bool {
        let Some(limit) = self.max_age.map(|d| d.as_nanos()) else { return false };
        let unusable = |t: UtcTime| t.quality.clock_failure || t.quality.clock_not_synchronized;
        let clock = now.wall.to_unix_nanos();
        unusable(request.t)
            || unusable(now.wall)
            || u128::from(clock.abs_diff(request.t.to_unix_nanos())) > limit
            || request.oper_tm.is_some_and(|at| u128::from(clock.saturating_sub(at.to_unix_nanos())) > limit)
    }

    /// The `AddCause` of the most recent refusal, cleared by the read.
    ///
    /// `None` means the last command was not refused, which is what `respAddCause` publishes
    /// as `AddCause::Unknown` — the standard's own "nothing to say".
    pub fn take_last_cause(&mut self) -> Option<AddCause> {
        self.last_cause.take()
    }

    /// Terminations produced by the last request, to be sent after its response.
    pub fn take_pending(&mut self) -> Vec<Termination> {
        core::mem::take(&mut self.pending)
    }

    /// An association ended: drop the selections it held, so a client that disappears
    /// mid-sequence does not leave a breaker reserved.
    pub fn on_association_closed(&mut self, assoc: AssocId) {
        self.selections.retain(|_, s| s.assoc != assoc);
        // An armed command nobody is left to withdraw must not run. One that is running is a
        // process already moving, so it keeps its object busy until it ends.
        self.commands.retain(|c| c.assoc != assoc || !c.armed);
    }

    /// Expire selections that were never operated, run the commands whose `operTm` has arrived
    /// and give up on the ones that took too long.
    pub fn on_timeout(&mut self, ied: &mut Ied, now: Instant) {
        self.selections.retain(|_, s| now < s.expires);
        for command in self.commands.extract_if(.., |c| now >= c.due).collect::<Vec<_>>() {
            if !command.armed {
                self.finish(&command, Err(AddCause::TimeLimitOver));
                continue;
            }
            let at = command.request.oper_tm.unwrap_or(command.request.t);
            // The behaviour is checked **now** as well as when the command was accepted: a bay
            // that went to test or blocked between the `Oper` and its `operTm` is exactly the
            // case a time-activated operate has to notice.
            let started = match mode_refusal(behaviour_of(ied, &command.object), command.request.test) {
                Some(cause) => Err(cause),
                None => self.start(ied, command.clone(), at, now),
            };
            if let Err(cause) = started {
                self.pending.push(Termination { assoc: command.assoc, pdu: negative(&command.object, &command.request, cause) });
            }
        }
    }

    /// When this layer next needs [`Controls::on_timeout`]: the earliest selection expiry,
    /// armed command or command that takes too long.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.selections.values().map(|s| s.expires).chain(self.commands.iter().map(|c| c.due)).min()
    }

    /// The process answered: the command that was [`Execution::Pending`] succeeded, or failed
    /// for the reason given. An enhanced-security client gets its `CommandTermination`.
    ///
    /// False when no such command is running: it was cancelled or ran out of time, and the
    /// client has already been told.
    pub fn complete(&mut self, id: CommandId, outcome: Result<(), AddCause>) -> bool {
        let Some(i) = self.commands.iter().position(|c| c.id == id && !c.armed) else { return false };
        let command = self.commands.remove(i);
        self.finish(&command, outcome);
        true
    }

    /// Tell the client how a running command ended. With normal security the write response was
    /// the answer, and nothing follows it.
    fn finish(&mut self, c: &Command, outcome: Result<(), AddCause>) {
        if c.model.enhanced_security() {
            let pdu = match outcome {
                Ok(()) => positive(&c.object, &c.request),
                Err(cause) => negative(&c.object, &c.request, cause),
            };
            self.pending.push(Termination { assoc: c.assoc, pdu });
        }
    }

    /// Ask the application to carry `command` out, and record how far it got.
    fn start(&mut self, ied: &mut Ied, command: Command, at: UtcTime, now: Instant) -> Result<(), AddCause> {
        match self.ask(command.id, &command.object, Stage::Operate, &command.request, command.model)? {
            Execution::Done => {
                apply(ied, &command.object, &command.request, at);
                self.finish(&command, Ok(()));
            }
            Execution::Pending => {
                let due = now.plus_millis(timeout_of(ied, &command.object, "operTimeout").unwrap_or(DEFAULT_OPER_TIMEOUT_MS));
                self.commands.push(Command { due, armed: false, ..command });
            }
        }
        Ok(())
    }

    fn new_id(&mut self) -> CommandId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn busy(&self, object: &str) -> bool {
        self.commands.iter().any(|c| c.object == object)
    }

    fn select_until(&self, ied: &Ied, object: &str, now: Instant) -> Instant {
        now.plus_millis(timeout_of(ied, object, "sboTimeout").unwrap_or(self.sbo_timeout_ms))
    }

    /// Whether `reference` is a control attribute this layer owns.
    ///
    /// `IED1LD0/CSWI1$CO$Pos$Oper` → the object and `Oper`. Anything under `CO` that is not
    /// one of the four service attributes is an ordinary variable.
    pub fn split(reference: &str) -> Option<(&str, &str)> {
        let (object, attribute) = reference.rsplit_once('$')?;
        matches!(attribute, "Oper" | "SBOw" | "SBO" | "Cancel").then_some((object, attribute))
    }

    /// A `Read` of `SBO`: the select of a normal-security select-before-operate object.
    ///
    /// The answer is the object's own reference when the selection is granted, and an **empty
    /// string** when it is refused — which is the whole of IEC 61850-8-1's mapping for it, and
    /// is why a client cannot tell *why* a bare `SBO` was refused.
    pub fn select(&mut self, assoc: AssocId, ied: &Ied, object: &str, now: Now) -> Value {
        let model = model_of(ied, object);
        if model != Some(ControlModel::SboNormal) {
            return Value::VisibleString(String::new());
        }
        if self.busy(object) || self.held_by_other(object, assoc, now.mono) {
            return Value::VisibleString(String::new());
        }
        // A bare `SBO` carries no `Test` flag, so it is an ordinary command by definition and
        // a node under test, blocked or off must not hand out a selection for one.
        if mode_refusal(behaviour_of(ied, object), false).is_some() {
            return Value::VisibleString(String::new());
        }
        let request = ControlRequest::new(Value::Boolean(false), 0, now.wall);
        let id = self.new_id();
        if self.ask(id, object, Stage::Select, &request, ControlModel::SboNormal).is_err() {
            return Value::VisibleString(String::new());
        }
        self.selections.insert(String::from(object), Selection { assoc, chosen: None, expires: self.select_until(ied, object, now.mono) });
        Value::VisibleString(String::from(object))
    }

    /// A `Write` of `SBOw`, `Oper` or `Cancel`.
    ///
    /// Returns the `DataAccessError` code when the write itself is refused. A command that is
    /// *accepted* and then fails is not an error here: the write succeeds and the failure
    /// arrives as a negative [`CommandTermination`](crate::proto::mms::control::CommandTermination), which is the whole point of enhanced
    /// security and the case a thin server reports as success.
    pub fn write(&mut self, assoc: AssocId, ied: &mut Ied, object: &str, attribute: &str, value: &Value, now: Now) -> Result<(), i64> {
        let Some(model) = model_of(ied, object) else { return Err(DATA_ACCESS_DENIED) };
        let Ok(request) = ControlRequest::from_value(value) else { return Err(DATA_ACCESS_VALUE_INVALID) };
        self.on_timeout(ied, now.mono);

        let stage = if attribute == "Oper" { Stage::Operate } else { Stage::Select };
        if attribute != "Cancel" && self.is_stale(&request, now) {
            return self.refuse(assoc, object, &request, model, stage, AddCause::TimeLimitOver);
        }

        // The logical node's behaviour gates a select and an operate: a bay that is off,
        // blocked or under test does not take the command the client thinks it is sending.
        //
        // **`Cancel` is exempt.** It withdraws a command rather than issuing one, and a node
        // that went blocked while a client held a selection must still let that client let go
        // — otherwise the only way out is the selection timing out.
        if attribute != "Cancel"
            && let Some(cause) = mode_refusal(behaviour_of(ied, object), request.test)
        {
            return self.refuse(assoc, object, &request, model, stage, cause);
        }

        match attribute {
            "SBOw" => {
                if model != ControlModel::SboEnhanced {
                    return self.refuse(assoc, object, &request, model, Stage::Select, AddCause::NotSupported);
                }
                if self.busy(object) {
                    return self.refuse(assoc, object, &request, model, Stage::Select, AddCause::CommandAlreadyInExecution);
                }
                if self.held_by_other(object, assoc, now.mono) {
                    return self.refuse(assoc, object, &request, model, Stage::Select, AddCause::ObjectAlreadySelected);
                }
                let id = self.new_id();
                if let Err(cause) = self.ask(id, object, Stage::Select, &request, model) {
                    return self.refuse(assoc, object, &request, model, Stage::Select, cause);
                }
                let expires = self.select_until(ied, object, now.mono);
                self.selections.insert(String::from(object), Selection { assoc, chosen: Some((request.ctl_val.clone(), request.ctl_num)), expires });
                Ok(())
            }
            "Cancel" => {
                // Cancelling what somebody else holds, or what does not exist, is refused rather
                // than silently doing nothing.
                let selected = self.selections.get(object).is_some_and(|s| s.assoc == assoc);
                let command = self.commands.iter().position(|c| c.object == object && c.assoc == assoc);
                if !selected && command.is_none() {
                    return self.refuse(assoc, object, &request, model, Stage::Cancel, AddCause::ObjectNotSelected);
                }
                let started = command.and_then(|i| self.commands.get(i)).map(|c| c.id);
                let id = started.unwrap_or_else(|| self.new_id());
                if let Err(cause) = self.ask(id, object, Stage::Cancel, &request, model) {
                    return self.refuse(assoc, object, &request, model, Stage::Cancel, cause);
                }
                self.selections.remove(object);
                // It withdraws a command as well as a selection — for an armed one that is the
                // only way to stop it. A running one is still owed its termination.
                if let Some(command) = command.map(|i| self.commands.remove(i)).filter(|c| !c.armed) {
                    self.finish(&command, Err(AddCause::AbortionByCancel));
                }
                Ok(())
            }
            "Oper" => self.operate(assoc, ied, object, &request, model, now),
            _ => Err(DATA_ACCESS_DENIED),
        }
    }

    fn operate(&mut self, assoc: AssocId, ied: &mut Ied, object: &str, request: &ControlRequest, model: ControlModel, now: Now) -> Result<(), i64> {
        if model == ControlModel::StatusOnly {
            return self.refuse(assoc, object, request, model, Stage::Operate, AddCause::NotSupported);
        }
        if self.busy(object) {
            return self.refuse(assoc, object, request, model, Stage::Operate, AddCause::CommandAlreadyInExecution);
        }
        if model.needs_select() {
            match self.selections.get(object).filter(|s| s.assoc == assoc) {
                None => return self.refuse(assoc, object, request, model, Stage::Operate, AddCause::ObjectNotSelected),
                // An `SBOw` selects a *value*, and operating a different one is not the command
                // that was selected.
                Some(s) if s.chosen.as_ref().is_some_and(|(value, ctl_num)| *value != request.ctl_val || *ctl_num != request.ctl_num) => {
                    return self.refuse(assoc, object, request, model, Stage::Operate, AddCause::InconsistentParameters);
                }
                Some(_) => {}
            }
        }
        let id = self.new_id();
        let mut command = Command { id, assoc, object: String::from(object), request: request.clone(), model, due: now.mono, armed: false };
        // Time-activated operate (IEC 61850-7-2 §20): an `operTm` in the future arms the command.
        // The write succeeds; the application is asked, and the client gets its termination, when
        // the command actually runs.
        if let Some(wait) = request.oper_tm.and_then(|at| at.to_unix_nanos().checked_sub(now.wall.to_unix_nanos())).filter(|w| *w > 0) {
            command.due = now.mono.plus_nanos(wait);
            command.armed = true;
            self.commands.push(command);
        } else if let Err(cause) = self.start(ied, command, now.wall, now.mono) {
            return self.refuse(assoc, object, request, model, Stage::Operate, cause);
        }
        self.selections.remove(object);
        Ok(())
    }

    /// Refuse a command: a `LastApplError` to the client, and a write result that depends on
    /// *which* command it was.
    ///
    /// Only a refused **operate** on an enhanced-security object succeeds-and-then-fails —
    /// that is what a `CommandTermination` is for (IEC 61850-7-2 §20.4). A refused **select**
    /// is answered by its own response, whatever the security model, because
    /// `SelectWithValue` has no termination to carry the failure: a server that accepts the
    /// select and reports the refusal afterwards leaves the client believing it holds a
    /// breaker it does not.
    fn refuse(&mut self, assoc: AssocId, object: &str, request: &ControlRequest, model: ControlModel, stage: Stage, cause: AddCause) -> Result<(), i64> {
        self.last_cause = Some(cause);
        self.pending.push(Termination { assoc, pdu: negative(object, request, cause) });
        if model.enhanced_security() && stage == Stage::Operate {
            // The write is accepted and the command fails afterwards; the client is told by
            // the `LastApplError` above, which it is already waiting for.
            Ok(())
        } else {
            Err(DATA_ACCESS_DENIED)
        }
    }

    fn held_by_other(&self, object: &str, assoc: AssocId, now: Instant) -> bool {
        self.selections.get(object).is_some_and(|s| s.assoc != assoc && now < s.expires)
    }

    fn ask(&self, id: CommandId, object: &str, stage: Stage, request: &ControlRequest, model: ControlModel) -> Result<Execution, AddCause> {
        match &self.hook {
            Some(hook) => hook(&ControlEvent { id, object: String::from(object), stage, request: request.clone(), model }),
            None => Ok(Execution::Done),
        }
    }
}

/// The effective behaviour of a logical node (`Beh`, IEC 61850-7-4 §Beh / 7-1 §6.3).
///
/// It is what decides whether a command is allowed to reach the process at all, and it is the
/// half of the control model that a server built only from `ctlModel` gets wrong: an IED whose
/// bay is in **test** must refuse an ordinary command and accept a test one, and one whose
/// outputs are **blocked** must refuse both. Ignoring it makes `Test` a field that travels and
/// changes nothing, which is the opposite of what it is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    /// 1 — normal operation.
    On,
    /// 2 — the outputs are blocked; the node still reports.
    Blocked,
    /// 3 — test: only commands carrying `Test` are honoured.
    Test,
    /// 4 — test and blocked at once.
    TestBlocked,
    /// 5 — the node is off.
    Off,
}

impl Behaviour {
    /// From the `Beh`/`Mod` enumeration. Anything outside 1..=5 — including the zero a file
    /// that declares `Beh` without engineering a value leaves behind — is read as `On`,
    /// because a server that refused every command over an unset optional attribute would be
    /// unusable as the simulator it is meant to be.
    const fn from_code(code: u32) -> Behaviour {
        match code {
            2 => Behaviour::Blocked,
            3 => Behaviour::Test,
            4 => Behaviour::TestBlocked,
            5 => Behaviour::Off,
            _ => Behaviour::On,
        }
    }

    /// True when commands may reach the process.
    const fn accepts_commands(self) -> bool {
        matches!(self, Behaviour::On | Behaviour::Test)
    }

    /// True when the node is in one of the two test behaviours, which is what a command's
    /// `Test` flag has to agree with.
    const fn is_test(self) -> bool {
        matches!(self, Behaviour::Test | Behaviour::TestBlocked)
    }
}

/// The `Beh` of the logical node `object` lives in, falling back to `Mod` and then to `On`.
///
/// `Beh` is the *effective* behaviour and `Mod` the requested one; a file that models only
/// `Mod` (which is common) is read through it rather than treated as having neither.
fn behaviour_of(ied: &Ied, object: &str) -> Behaviour {
    let Some((domain, item)) = object.split_once('/') else { return Behaviour::On };
    let Some((ln, _)) = item.split_once('$') else { return Behaviour::On };
    for name in ["Beh", "Mod"] {
        if let Some(code) = ied.value(&alloc::format!("{domain}/{ln}$ST${name}$stVal")).and_then(unsigned_of) {
            return Behaviour::from_code(code);
        }
    }
    Behaviour::On
}

/// Why `request` may not be carried out in `behaviour`, if it may not.
///
/// Two rules, both from IEC 61850-7-2 §20 and 7-4: a node whose outputs are blocked or which
/// is off refuses everything, and a `Test` command is honoured **only** in a test behaviour —
/// in both directions, so an ordinary command in test mode is refused too. That symmetry is
/// the point: a bay under test must not act on the control room's commands, and the control
/// room's commands must not be silently swallowed as tests.
fn mode_refusal(behaviour: Behaviour, test: bool) -> Option<AddCause> {
    if !behaviour.accepts_commands() {
        return Some(AddCause::BlockedByMode);
    }
    (test != behaviour.is_test()).then_some(AddCause::BlockedByMode)
}

/// An attribute of a controllable object under `CF`: its `ctlModel` or one of its timeouts.
fn configured<'a>(ied: &'a Ied, object: &str, name: &str) -> Option<&'a Value> {
    // `IED1LD0/CSWI1$CO$Pos` → `IED1LD0/CSWI1$CF$Pos$ctlModel`.
    let (ln, path) = object.split_once("$CO$")?;
    ied.value(&alloc::format!("{ln}$CF${path}${name}"))
}

/// `sboTimeout` or `operTimeout` in milliseconds, when the model has one that is not zero.
fn timeout_of(ied: &Ied, object: &str, name: &str) -> Option<u64> {
    configured(ied, object, name).and_then(unsigned_of).filter(|ms| *ms > 0).map(u64::from)
}

/// The `ctlModel` of a controllable object, read out of the model the server serves.
fn model_of(ied: &Ied, object: &str) -> Option<ControlModel> {
    ControlModel::from_code(i64::from(configured(ied, object, "ctlModel").and_then(unsigned_of)?))
}

/// Apply a command to the model: the value becomes the object's status, stamped now.
///
/// The status is `ST$…$stVal` for a status-carrying control (`SPC`, `DPC`, `INC`, …) and
/// `MX$…$mxVal` for an analogue setpoint (`APC`, `BAC`). This is the default a simulator
/// wants and a device replaces with a [`ControlHook`] that drives the process and lets it
/// report back. Writing the status here rather than in the hook is what makes `ied sim` a
/// working IED with no code at all.
fn apply(ied: &mut Ied, object: &str, request: &ControlRequest, wall: UtcTime) {
    let Some((domain, item)) = object.split_once('/') else { return };
    let Some((ln, rest)) = item.split_once('$') else { return };
    let Some(path) = rest.strip_prefix("CO$") else { return };
    for (fc, attribute) in [(Fc::ST, "stVal"), (Fc::MX, "mxVal")] {
        let status = alloc::format!("{domain}/{ln}${fc}${path}${attribute}");
        if ied.node_at(&status).is_none() {
            continue;
        }
        // The status may be a different shape from `ctlVal` — a `DPC` selects a `Dbpos` and
        // reports one, an `SPC` a boolean — so the write goes through the same type check
        // every other write does and is simply dropped when it does not fit.
        if ied.write(&status, request.ctl_val.clone()).is_ok() {
            let _ = ied.write_leaf(&alloc::format!("{domain}/{ln}${fc}${path}$t"), Value::UtcTime(wall));
        }
        return;
    }
}

/// A positive `CommandTermination`: an `InformationReport` naming only the object's `Oper`,
/// carrying the `Oper` value the client sent (IEC 61850-8-1 §20.9).
fn positive(object: &str, request: &ControlRequest) -> Vec<u8> {
    termination(object, None, request)
}

/// A negative one: `LastApplError` first — VMD-specific, with no domain — then the `Oper`.
fn negative(object: &str, request: &ControlRequest, cause: AddCause) -> Vec<u8> {
    let error = LastApplError {
        control_object: alloc::format!("{object}$Oper"),
        error: ControlError::Unknown,
        origin: request.origin.clone(),
        ctl_num: request.ctl_num.unwrap_or(0),
        add_cause: cause,
    };
    termination(object, Some(&error), request)
}

fn termination(object: &str, error: Option<&LastApplError>, request: &ControlRequest) -> Vec<u8> {
    let (domain, item) = object.split_once('/').unwrap_or(("", object));
    let oper = alloc::format!("{item}$Oper");
    let mut names = Vec::with_capacity(2);
    let mut values = Vec::with_capacity(2);
    if let Some(error) = error {
        names.push(VariableSpecification::Name(ObjectName::VmdSpecific("LastApplError")));
        values.push(error.to_value());
    }
    names.push(VariableSpecification::Name(ObjectName::DomainSpecific { domain, item: &oper }));
    values.push(request.to_value());

    let encode = || {
        let encoded = values.iter().map(|v| Value::encode_all(core::slice::from_ref(v))).collect::<crate::common::Result<Vec<_>>>()?;
        let results =
            encoded.iter().map(|b| Ok(AccessResult::Success(crate::ber::Cursor::new(b).next_required()?))).collect::<crate::common::Result<Vec<_>>>()?;
        Mms::Unconfirmed(Unconfirmed::InformationReport { access: VariableAccess::ListOfVariable(names), results }).to_vec()
    };
    encode().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_four_service_attributes_are_controls() {
        assert_eq!(Controls::split("IED1LD0/CSWI1$CO$Pos$Oper"), Some(("IED1LD0/CSWI1$CO$Pos", "Oper")));
        assert_eq!(Controls::split("IED1LD0/CSWI1$CO$Pos$SBOw"), Some(("IED1LD0/CSWI1$CO$Pos", "SBOw")));
        assert_eq!(Controls::split("IED1LD0/CSWI1$CO$Pos$Cancel"), Some(("IED1LD0/CSWI1$CO$Pos", "Cancel")));
        // Anything else under `CO` is an ordinary variable — `ctlNum` inside an `Oper` most
        // of all, which is a component and not a service.
        assert_eq!(Controls::split("IED1LD0/CSWI1$CO$Pos$Oper$ctlNum"), None);
        assert_eq!(Controls::split("IED1LD0/CSWI1$ST$Pos$stVal"), None);
    }
}
