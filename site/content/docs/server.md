+++
title = "IEC 61850 server in Rust"
description = "Serve an IED or an IEC 61400-25 wind farm from an SCL file in Rust: reports, controls, setting groups, files, logs, GOOSE and Sampled Values."
weight = 47

[extra]
nav_title = "Server"
+++

An IEC 61850 server is a model plus a socket, and the model is the engineering file:

```rust
use iec61850_kit::server::{Ied, Server};

let ied = Ied::from_scl_file("relay.cid", None)?;
let server = Server::bind("0.0.0.0:102", ied)?;
server.run()?;
```

What a client can browse, read and write is exactly what the file declares. The same from the
command line:

```bash
$ ied sim relay.icd
IED1 on 127.0.0.1:102 — Edition 2.1 — logical device(s) IED1LD0
serving; ^C to stop
```

`run` goes on when a connection fails while it is being accepted, or when the system is out of
descriptors or threads for the moment.

## Slow, silent and vanished clients

`ServerConfig` bounds what one client can hold:

| Field | Default | Effect |
|---|---|---|
| `max_associations` | 16 | a further connection is closed at once |
| `write_timeout` | 10 s | the association of a client that leaves the server's data unread this long is closed |
| `keepalive` | 20 s | after this much silence TCP probes the peer, then every quarter of it; one that never answers is dropped |
| `outbound_queue` | 256 | unbuffered reports and command terminations waiting for one client; when it is full the association is closed |

An answer that does not fit the PDU size the client negotiated is a `resource` service error.
Name lists, file chunks, directories and log pages are cut to fit it.

## Serve an established TLS connection

Build one listener-free server with `Server::new(ied, &config)`. Share it across connection
workers so all clients see the same model, association limit and report queues. In each
worker, finish the TLS handshake under your application's certificate policy, then serve
one connection on the calling thread:

```rust
use std::io::Write;

// tls is an established rustls::StreamOwned<ServerConnection, TcpStream>.
let peer = tls.sock.peer_addr()?.ip();
server.serve_stream(&mut tls, peer, |stream, timeouts| {
    stream.sock.set_read_timeout(Some(timeouts.read))?;
    stream.sock.set_write_timeout(Some(timeouts.write))
})?;
tls.conn.send_close_notify();
tls.flush()?;
```

The read timeout lets the session deliver reports while the peer is idle, and the write timeout
ends it when the peer stops reading. TCP keepalive on this stream is yours to set. Supply
the peer IP from trusted transport metadata for the report control block's owner. TLS
peer authentication and MMS association authentication have separate configuration.
A full server returns `Error::LimitExceeded` before reading the stream. Bound the number
and duration of TLS handshakes in your acceptor as well.

## The namespace

IEC 61850-8-1 maps the model onto MMS named variables: the logical device is the domain, the
logical node is the variable, and the functional constraint, data object and attributes are the
levels below it.

```text
IED1LD0                        ← MMS domain      = logical device
└─ LLN0                        ← named variable  = logical node
   ├─ ST
   │  └─ Mod
   │     ├─ stVal   INTEGER(8)
   │     ├─ q       BIT STRING(-13)
   │     └─ t       UTC TIME
   └─ RP
      └─ urcb01                ← a control block is a named variable like any other
```

- **Every level is a name.** `GetNameList` returns `LLN0`, `LLN0$ST`, `LLN0$ST$Mod`,
  `LLN0$ST$Mod$stVal` — the flattened namespace.
- **The list is sorted**, and `continueAfter` is an exact match on a name in it.

The tree is built once at load; browse, read, write and `GetVariableAccessAttributes` all walk
it. The GOOSE and sampled-value control blocks are in it too, with the address from the file's
`Communication` section (`DstAddress` is a structure: `Addr`, `PRIORITY`, `VID`, `APPID`).

## Arrays

SCL's `count` makes a data attribute or sub data object an array. Both forms resolve at load:

```xml
<DOType id="HMV_T" cdc="HMV">
  <DA  name="numHar"  fc="MX" bType="INT16U"><Val>3</Val></DA>
  <SDO name="phsAHar" type="CMV_T" count="16"/>       <!-- a number… -->
  <SDO name="sqHar"   type="CMV_T" count="numHar"/>   <!-- …or a sibling that holds one -->
</DOType>
```

The length is published in the type: `GetVariableAccessAttributes` on `HA` answers
`array[16] of struct { cVal, q, t }`. Elements are addressed with an index in the reference:

```rust
updates.txn()
    .set("IED1LD0/MHAI1$MX$HA$phsAHar(2)$cVal$mag$f", Value::Float32(12.5))
    .commit();
```

A data set may name one element with `FCDA/@ix`; a report carries each member at its own depth:

```xml
<FCDA ldInst="LD0" lnClass="MHAI" lnInst="1" doName="HA" daName="phsAHar"          fc="MX" ix="0"/>
<FCDA ldInst="LD0" lnClass="MHAI" lnInst="1" doName="HA" daName="phsAHar.cVal.mag.f" fc="MX" ix="2"/>
```

The server refuses an index past the end, an index on a non-array, and an `alternateAccess`
naming a range or all elements. A `count` above `scl::MAX_ARRAY` (4096) is reported and loaded
as a scalar.

## What a client may write

IEC 61850-7-2 §5.7 decides which functional constraints a client may write:

| Writable by a client | Not writable as a value |
|---|---|
| `SP` `SV` `CF` `DC` `SE` `BL`, and the control blocks `RP` `BR` `LG` `GO` `GS` `MS` `US` | `ST` `MX` `SG` `SR` `OR` `EX` `CO` `XX` |

`CO` goes through the control state machine, not through writes. A structure is written whole
where its functional constraint allows it, a setting under `SE` included. A control block is
written one attribute at a time; a write of a whole block is refused.

Inside a control block the rule is per attribute: `RptEna`, `DatSet`, `OptFlds`, `BufTm`,
`TrgOps`, `IntgPd`, `GI`, `PurgeBuf` and `EntryID` are writable; `SqNum`, `ConfRev`,
`TimeOfEntry`, `BufOvfl` and `Owner` are not. `Owner` holds the network address of the client
holding the block.

The application is not bound by these rules: `handle.txn()` is the process interface and may
write `ST` and `MX`.

## Updating the model

Writes are staged in a transaction and become visible together:

```rust
let updates = server.handle();

let mut txn = updates.txn();
txn.set("IED1LD0/PTRC1$ST$Tr$general", Value::Boolean(true));
txn.set("IED1LD0/PTRC1$ST$Tr$q", Value::quality(Quality::GOOD));
txn.commit();                       // → log entries and reports, all from one state
```

At `commit` the log writes its entries and the report engine evaluates triggers. A structure is
written whole, `txn.set("…$MX$TotW$mag", Value::analogue(1234.5))`, or not at all. A value of
the wrong type, from a client or the application, is refused with `type-inconsistent`.

**The file declares what is an event.** A write raises a trigger only where the attribute's `DA`
says so: `dchg` and `qchg` when the value changed, `dupd` at every write. An attribute with none
of them, as a timestamp usually is, never causes a report or a log entry on its own:

```xml
<DA name="stVal" fc="ST" bType="Dbpos" dchg="true"/>
<DA name="q" fc="ST" bType="Quality" qchg="true"/>
<DA name="t" fc="ST" bType="Timestamp"/>
```

GOOSE does not look at them: a changed member of its data set is published.

## Reporting

| Rule | Detail |
|---|---|
| A block belongs to one client | `RptEna` is the reservation; a second client is refused. An indexed block with `RptEnabled max="3"` is three blocks. |
| No reconfiguration while enabled | Every setting but `RptEna`, `GI`, `PurgeBuf` and the reservation is refused. |
| `BufTm` gathers | Changes of different members inside the window go into one report. A second change of the same member closes the window early, so a pulse is two reports; a measured value (`MX`) is replaced by the newer one instead. |
| Buffered blocks replay | Entries go into a ring of 64. Enabling continues after the last entry delivered, or after the `EntryID` the client writes first; zero starts at the oldest. |
| `BufOvfl` | Set on the next report, once, when an entry nobody had received was dropped, or when the `EntryID` written is unknown. |
| What purges a buffer | `PurgeBuf`, and a changed `DatSet`, `RptID`, `BufTm`, `TrgOps` or `IntgPd`: the entries were made under the old settings. |
| `GI` | Needs the block enabled by this association and `TrgOps.gi`; without the trigger it is accepted and nothing is sent. The answer follows what was buffered before it. |
| `ResvTms` is a duration | 0 to 32767 seconds the reservation outlives its association. A client coming back from the same address within it finds the block still its own. |
| A closed association releases what it held | `RptEna` and `Resv` are reset in the model. `Owner` names the client that has the block enabled or reserved. |
| `SqNum` and `ConfRev` | `SqNum` is zeroed on enable; `ConfRev` moves when `DatSet` does. A `DatSet` naming an unknown data set is refused, and a data set any control block refers to cannot be deleted. |

`GI`, `PurgeBuf` and the setting group's `CnfEdit` are commands: they read false before and after.

`GI` and the integrity period both report every member; they differ in reason code. `IntgPd` is
how often and `TrgOps.integrity` is whether — a period without the trigger schedules nothing.

**A data-set member is the unit.** Each member contributes one inclusion bit, one value and one
`ReasonCode`. A member naming a data object (`<FCDA … doName="Pos" fc="ST"/>`) is carried as one
structure. Triggers are evaluated per attribute: a change to `Pos.q` includes the member with a
quality-change reason; changes to `Pos.stVal` and `Pos.q` together include it once, with both
reasons.

**Segmentation.** A report longer than the PDU size negotiated in `Initiate` is sent as several
`InformationReport`s with the same `RptID` and `SqNum`, ascending `SubSeqNum`, and
`MoreSegmentsFollow` on all but the last. The client joins them.

**Slow clients.** An entry of a buffered block stays in its ring until the connection has room
for it, so a client that is slow, or that loses its connection in the middle of a replay, comes
back to the entries it did not get. Unbuffered reports have nowhere to wait but the
[outbound queue](#slow-silent-and-vanished-clients).

Gathering windows, integrity periods and timeouts run in the server, whether or not a client is
connected.

Reports go out under the VMD-specific name `RPT`, so `rptID` in the SCD can be any string. SCL's
`bufOvfl` defaults to true, but `BufOvfl` and `EntryID` exist only on buffered blocks; on an
unbuffered block the server clears them from `OptFlds`.

## Setting groups

A setting has a value per group, seeded from the file's `<Val sGroup="n">` entries. SCL declares
it once, under `SG`; the server publishes it under two constraints:

- `SG` is what is in force. It is read-only; activating a group changes it.
- `SE` is the edit copy, present only while a group is selected for editing; writes take effect
  at `CnfEdit`. Without a selected group, a write to `SE` is `object-access-denied`.

The edit belongs to the client that wrote `EditSG`: only it may write `SE` or confirm. The edit
ends with its association or when the `SGCB`'s `ResvTms` runs out; `EditSG` is then 0 again and
what was written is discarded.

## Publisher control blocks

GoCBs and MSVCBs are served from the file with their `Communication` addresses; only
`GoEna`/`SvEna` are writable by a client. Enabling a block starts its publisher, built from the
file: GOOSE on every data-set change with the file's retransmission curve, SV every sample
period with the model's current values. A block the file does not describe well enough to
publish — no address, a data set with no fixed SV layout, a unicast `USVCB` (`multicast="false"`,
served under `US`) — is refused with `object-value-invalid`, and a data set a publishing block
uses cannot be deleted.

Frames go to a sink you register before serving:

```rust
let link = iec61850_kit::net::Link::open("eth1", &iec61850_kit::net::LinkOptions::process_bus())?;
server.publish_on(link)?;                 // or publish_to(|frame| …) for any other transport
iec61850_kit::net::drop_capabilities()?;   // before Server::run starts any thread
server.run()?;
```

The process-bus thread starts with `run` (or the first `accept_one`) and takes only the
publishers' lock, so a slow log write cannot delay a sample. Frames that could not be queued are
counted by `Server::frames_dropped`. `ied sim --iface eth1` does all of this.

## Service tracking

IEC 61850-7-2 §14 defines a data object per kind of service that records who did what — which
client enabled a block, which was refused and why. The server fills the objects the file
declares, and an ordinary report control block carries them:

```xml
<LNodeType id="LLN0_T" lnClass="LLN0">
  <DO name="UrcbTrk" type="UTS_T"/>          <!-- unbuffered report control block -->
  <DO name="CtlTrk"  type="CTS_T"/>          <!-- control services -->
</LNodeType>
<DOType id="UTS_T" cdc="UTS">
  <DA name="objRef" fc="SR" bType="ObjRef"/>
  <DA name="serviceType" fc="SR" bType="Enum" type="ServiceType_E"/>
  <DA name="errorCode"   fc="SR" bType="Enum" type="ServiceError_E"/>
  <DA name="originatorID" fc="SR" bType="Octet64"/>
  <DA name="t" fc="SR" bType="Timestamp" dupd="true"/>   <!-- one report per service -->
  <DA name="rptEna" fc="SR" bType="BOOLEAN"/>   <!-- the block's own RptEna -->
</DOType>
```

- **The `cdc` finds the object**, not the name.
- **The specific attributes mirror the control block's**, with a lower-case first letter
  (`rptEna`, `actSG`). Only the declared ones are written. `T`, `Test` and `Check` on the control
  tracker keep upper case.
- **`serviceType` and `errorCode` ordinals come from the file's `EnumType`**, falling back to
  the standard's order when there is none.

`CTS` takes its specific half (`ctlVal`, `origin`, `ctlNum`, `T`, `Test`, `Check`,
`respAddCause`) from the client's `Oper`. A logical device may hold several (`LTRK`'s `SpcTrk`,
`DpcTrk`, `IncTrk`, `BscTrk`, …); the one whose `ctlVal` type matches records the command.

`OTS` records the two log queries, with `rangeStartTime`, `rangeStopTime`, `entryID` and
`entryTime` where declared. `GetLogStatusValues` is not tracked: on the wire it is an ordinary
read of the log control block.

`ied sim` lists the trackers a file declares.

## Editions

The server takes its edition from the file's schema version: `2003` is Edition 1,
`2007A`/`2007B` up to release 3 Edition 2, `2007B4` and later Edition 2.1. An Edition 1 server's
report control blocks have no `ResvTms` and no `Owner`:

```text
Ed 2.1  RptID RptEna Resv DatSet ConfRev OptFlds BufTm SqNum TrgOps IntgPd GI Owner
Ed 1    RptID RptEna Resv DatSet ConfRev OptFlds BufTm SqNum TrgOps IntgPd GI
```

`--edition 1|2|2.1` or `Ied::with_edition` overrides the file. The edition also sets the
object-reference length limit. A refusal's `AddCause` goes out as it is at every edition, as
libiec61850 sends it: which values Edition 1 defines is not settled by a public source.
`AddCause::since` and `AddCause::for_edition` give the commonly assumed boundary (0–18) and a
fallback, for a caller that has to map for an Edition 1 client.

## Errors and rejects

A **service error** answers a service that ran and failed — object not found, access denied,
wrong type. A **reject** answers a PDU with no service in it: `confirmed-requestPDU:
unrecognized-service` for an unknown service, `pdu-error: invalid-pdu` for undecodable octets.

## The clock

A monotonic instant drives every timer (`BufTm`, integrity periods, select timeouts, request
deadlines). Absolute time — `TimeOfEntry`, log entries, `LActTm`, `QueryLogByTime` — comes from a
`Clock`:

```rust
use iec61850_kit::common::{Clock, UtcTime};

// The default is the system clock. Replace it to pin time in a test, or to report the
// time quality of a PTP- or SNTP-disciplined source.
server.set_clock(Box::new(my_disciplined_clock));
```

## Controls

Without a hook every command is accepted and applied to the object's status: `stVal`, or
`mxVal` and its `t` for an analogue setpoint (`APC`, `BAC`). That is a simulator. A device
installs a hook, which decides:

```rust
use iec61850_kit::server::{Execution, Stage};

server.on_control(Box::new(|event| match event.stage {
    Stage::Select => interlocking.check().map(|()| Execution::Done).map_err(|_| AddCause::BlockedByInterlocking),
    _ => Ok(Execution::Done),
}));
```

| Answer | What the server does |
|---|---|
| `Err(cause)` | refuses, and tells the client `cause` |
| `Ok(Execution::Done)` | writes the status and, with enhanced security, confirms with a `CommandTermination` |
| `Ok(Execution::Pending)` | writes nothing and waits for `ServerHandle::complete_control` |

`Pending` is for a process that takes time. The hook runs while the server holds its model, so it
must not call the `ServerHandle` (that deadlocks): hand the event to the thread that drives the
process, and let that thread commit the status and end the command.

```rust
let (tx, rx) = std::sync::mpsc::channel();
server.on_control(Box::new(move |event| {
    if event.stage == Stage::Operate {
        let _ = tx.send((event.id, event.request.ctl_val.clone()));
    }
    Ok(Execution::Pending)
}));
let device = server.handle();
std::thread::spawn(move || for (id, value) in rx {
    let outcome = breaker.drive(&value);                                // seconds, perhaps
    if outcome.is_ok() {
        device.txn().set("IED1LD0/CSWI1$ST$Pos$stVal", value).commit();
    }
    device.complete_control(id, outcome.map_err(|_| AddCause::BlockedByProcess));
});
```

The client gets the report of the new status first and the `CommandTermination` after it. A
command nobody ends within the object's `operTimeout` (10 s when the file has none) ends with
`TimeLimitOver`, and `complete_control` then returns false.

**Time-activated operate.** An `Oper` whose `operTm` is in the future is armed: the write
succeeds and the `CommandTermination` arrives when it runs. The hook is asked at execution time.
`Cancel` or the end of the association disarms it. One that has passed already runs at once,
unless a maximum age is set (below). The delay is computed once from `operTm` and
the wall clock, then held as a monotonic deadline.

Rules the server enforces:

- **A selection belongs to one client and one value.** An `Oper` from another association is
  `ObjectNotSelected`; one with a different `ctlVal` or `ctlNum` than the `SBOw` is
  `InconsistentParameters`.
- **A selection expires**, after the object's `sboTimeout` or `Server::set_sbo_timeout_ms`.
- **An object carries out one command at a time.** While one is armed or running, every other
  select or operate is `CommandAlreadyInExecution`. The client that sent it may `Cancel` it; the
  hook is asked with the same `id`, and a running command then ends with `AbortionByCancel`. A
  running command goes on when its association closes.
- **Only an enhanced-security operate succeeds-then-fails**; a refused select is answered in its
  own response.
- **`Beh` gates the command and `Test` must agree.** *Off*, *blocked* and *test/blocked* refuse
  with `AddCause::BlockedByMode`; *test* accepts only commands with `Test` set, other modes only
  without. `Beh` is read first, `Mod` as fallback; a value outside `1..=5` reads as *on*.
  `Cancel` is exempt.

**Old commands.** Somebody on the path can hold a command back and deliver it hours later.
`ServerConfig::max_command_age` (off by default) refuses an `SBOw` or `Oper` whose `T` lies
further from the server's clock than the limit, either way, with `TimeLimitOver` and before the
hook is asked. A command is refused as well when its `T` or the server's own clock says that it
failed or is not synchronised, and when its `operTm` passed longer ago than the limit. Set it
only where clients and server have synchronised clocks:

```rust
let cfg = ServerConfig { max_command_age: Some(Duration::from_secs(10)), ..ServerConfig::default() };
```

A late `Cancel` is honoured: it only withdraws what its own association selected or started, and
refusing it would let that command run.

## Wind farms (IEC 61400-25)

IEC 61400-25-4 maps the wind power plant model onto IEC 61850-8-1 MMS, so a wind farm is an
SCL file served like any other. The `wind_farm` example serves three 3 MW turbines and a plant
controller, and curtails them with an ordinary control:

```bash
cargo run --example wind_farm
```

```rust
c.control("WPPPLANT/WAPC1.WSpt").execute(&Value::analogue(6.0e6))?;  // each turbine → 2 MW
```

The same from the shell, against `ied sim examples/wind_farm/farm.icd`:

```bash
ied mms control 127.0.0.1 WPPPLANT/WAPC1.WSpt 6000000 --type analogue
```

The file uses the logical node classes of IEC 61400-25-2 Ed. 2 (2015): `WTUR`, `WGEN`, `WROT`,
`WCNV`, `WNAC`, `WMET` (nacelle wind, which Ed. 2 moved out of `WNAC`), `WAPC`, `WRPC` and
`WALM`. Its data objects take IEC 61850-7-3 CDC shapes, because the attribute tables of Ed. 2's
own wind CDCs are not public. The file's header says which object names are confirmed. The
classes are not checked against an NSD, because none is published for Ed. 2.

The example's controller shares a setpoint equally among turbines whose `Beh` is on, caps each
at its rating, and refuses a negative, non-finite or above-rated setpoint with
`InconsistentParameters`. Ramps and dispatch are yours to replace. The example listens on
loopback; on a farm network, serve each association over TLS with
[`serve_stream`](#serve-an-established-tls-connection).

## Files

```rust
use iec61850_kit::server::DirectoryStore;

server.set_file_store(Box::new(DirectoryStore::new("/var/lib/ied/records")));
```

`DirectoryStore` refuses absolute paths, drive letters, UNC prefixes, backslashes and `..`
components, and checks that the canonicalised path is still inside the root. Every refusal is
`object-non-existent`, indistinguishable from a missing file. Nothing whose path has a
component starting with `.` is ever listed, read or deleted, and `.hiding(path)` keeps a file
the server itself depends on — its log, its SCL file — out of reach even under the root. It is
read-only unless `.writable()`; even then only an association the file-write policy allows
(below) may receive, replace or delete a file.

A `FileOpen` opens the file once and every `FileRead` takes the next chunk from it, so a transfer
costs one chunk of memory whatever the file's size, and a file replaced meanwhile does not end up
spliced into it. One truncated meanwhile fails the transfer. Implement `FileStore` to serve
records from anywhere that reads and seeks:

```rust
impl FileStore for MyArchive {
    fn list(&self, spec: Option<&str>) -> Vec<FileInfo> { … }
    fn open(&self, path: &str) -> Option<(FileInfo, Box<dyn FileReader>)> { … }   // File, Cursor<Vec<u8>>, …
}
```

The default is `NoFiles`.

### Changing files (`SetFile`, `FileDelete`)

A client sends a file with ACSI `SetFile` (MMS `ObtainFile`); the server then reads it from the
client with `FileOpen`/`FileRead`/`FileClose` on the same association and stores it. Who may
send, replace or delete a file is one policy, `AcsiConfig::file_write`: `FileWritePolicy::Off`
(the default — nobody), `Authenticated` (only an association that presented the server's ACSE
password) or `Anyone`; the store must be writable as well.

```rust
use iec61850_kit::server::{AcsiConfig, DirectoryStore, ServerConfig, FileWritePolicy};

let mut cfg = ServerConfig { acsi: AcsiConfig { file_write: FileWritePolicy::Authenticated, ..AcsiConfig::default() }, ..ServerConfig::default() };
cfg.association.password = Some("s3cret".into());          // every association must present it
let mut server = Server::bind_with("0.0.0.0:102", ied, &cfg)?;
server.set_file_store(Box::new(DirectoryStore::new("/var/lib/ied/settings").writable()));
```

`DirectoryStore` applies the read rules to the destination and more: no component may start
with `.`, the directory must already exist inside the root after symlinks are resolved, and an
existing file is not replaced (`duplicate-filename`) unless `.allow_overwrite()`. The file is
written to a hidden temporary beside its destination and appears under its name only complete;
a refused, failed, timed-out or abandoned transfer leaves nothing. `.with_limits(file, total)`
bounds one file (default 16 MiB) and the whole store (256 MiB); the declared size is checked
before the first read and every chunk after it.

Transfers never hold up the server: the connection loop issues each request and goes on, one
transfer per association and `AcsiConfig::max_obtains` (2) in all, each finished within
`obtain_timeout_ms` (30 s) or answered with an error. A refusal carries the ISO 9506 `file`
error and says which side failed (`ObtainFile-Error`: source or destination). A request naming a
third-party `sourceFileServer` is refused.

A server with `AssociationConfig::password` refuses any association that does not present it,
at ACSE with `authentication-failure`; the comparison is constant-time.

## Logs

Log entries use the same trigger evaluation as reports. The log control block tracks
`OldEnt`/`NewEnt`; `OldEnt` moving tells a returning client its resume point is gone. With
`TrgOps.integrity` and an `IntgPd`, every member is logged each period. A running log control
block is not reconfigured, and it does not start without a data set the model has.

When the file's `reasonCode` asks for it (the SCL default), an entry records why it was made, as
a variable under the reserved name `ReasonCode`; the client returns it as `LogEntry::reason`.

Entries live in a `LogStore`. The default, `MemoryLog`, is a bounded in-memory ring. With the
`log-redb` feature, `RedbLog` keeps them in a file that survives a restart:

```rust
use iec61850_kit::server::RedbLog;

let logs = server.log_references();
server.set_log_store(Box::new(RedbLog::open("relay-log.redb", logs, 10_000)?));
```

Each append is one transaction — entry, counter and eviction together — and is on disk before it
returns (`SyncPolicy::Deferred` plus `RedbLog::sync` trades that for fewer flushes). A restarted
server publishes `OldEnt`/`NewEnt` from the file before it logs anything new, and `EntryID`s keep
counting up. The file is created readable by its owner only, and is locked to one store; a file
of another format version is refused, not migrated. `ied sim --log-db` does the same from the
command line.

A store of your own implements the trait (`append`, `by_time`, `after_entry`, `bounds`, `len`,
`purge`, all fallible) and should pass `check_log_store`, the contract both shipped stores pass.
A query the store cannot answer is refused with `resource`/`mass-storage-unavailable`; an entry
it cannot keep moves no bound and is counted in `Acsi::failed_log_appends`.

## Supervising what this IED subscribes to

IEC 61850-7-4's `LGOS` (per GOOSE subscription) and `LSVS` (per sampled-value subscription) are
filled from a live subscriber:

```rust
use iec61850_kit::server::SubscriptionStatus;

updates.txn().supervise("IED2LD0/LGOS1", &SubscriptionStatus::from_goose(&subscriber)).commit();
```

| Object | Meaning |
|---|---|
| `St` | the subscription is live — a frame was accepted and its `timeAllowedtoLive` has not run out |
| `NdsCom` | the publisher signals `ndsCom` |
| `SimSt` | simulated traffic is being accepted |
| `LastStNum` | the last `stNum` received (GOOSE only) |
| `ConfRevNum` / `RxConfRevNum` | the expected and the arriving `confRev` |

Only the objects the node's type declares are written, and an unchanged status writes nothing,
so calling it in a loop does not trigger reports. `GoCBRef`/`SvCBRef` come from the file and
are never written at runtime; `model.supervision()` reads the binding:

```rust
let node = model.supervision().into_iter().find(|n| n.watches(gocb_ref));
```

`cargo run --example supervised_subscriber` runs the whole thing with no network.

## Driving it yourself

`Server::run` is an accept loop with a thread per association. Driving `Acsi` directly (sans-IO)
requires waking at `Acsi::next_timeout` — the earliest gathering window, integrity period,
select expiry, time-activated or overdue command, file transfer deadline or publisher frame — and
sending what `Acsi::drain_frames` hands over. `Acsi::commit` and `Acsi::on_timeout` return the
unbuffered reports and terminations; take the buffered ones with `Acsi::next_buffered`, each when
the one before has been sent.

| Layer | Role |
|---|---|
| `tree` | what a name means |
| `Ied` | what a name holds, plus data sets and control blocks |
| `Acsi` | a request in, an owned answer out — sans-IO |
| `Server` | associations and threads |

The server is tested against this crate's client, Wireshark, and the clients of five other
stacks — see [Verification](@/docs/verification.md).
