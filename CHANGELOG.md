# Changelog

Notable changes to `iec61850-kit`. The format follows [Keep a Changelog], and the project uses
[Semantic Versioning] — with the pre-1.0 caveat that the API changes freely between minor
versions.

Changes that alter what goes **on the wire** are marked ⚠, because those are the ones that
matter to a device on the other end of a substation LAN rather than to a compiler.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html

## [Unreleased]

## [0.10.0] — 2026-12-28

### Security

- **The server carried out requests from a client that never associated.** A `Write` sent as the first octets of a TCP connection, including a control, was executed with no handshake and without the ACSE password. Affected: `iec61850-kit` 0.5.0 to 0.9.0 and, under its old name, `iec61850-rs` 0.1.0 to 0.4.1, which gets no fix. Until you update, let only trusted hosts reach the MMS port.
- A connection that never completes its handshake, or repeats its connect request, is closed after `connect_timeout_ms`.
- `ServerConfig::max_command_age` refuses a command that was held back or recorded and sent again. It is off by default because it needs synchronised clocks; see [SECURITY.md](SECURITY.md).
- A client that stops reading is disconnected after `ServerConfig::write_timeout`; before, it kept its slot for ever. TCP keepalive ends the association of a peer that is gone.
- A client can no longer write a whole control block as one structure, which skipped the rule of each attribute, or confirm a setting group that another client left half edited.
- A text or octet string longer than its declared type is refused. Before, one client could store a `RptID` that no report had room for.
- `ied` shows control characters in received names as `\u{1b}`. Before, a frame on the LAN could rewrite the operator's terminal.
- A peer that states an MMS PDU size below 128 octets is refused, in both roles.

### Added

- A control hook can answer `Execution::Pending` for a process that takes time; `ServerHandle::complete_control` then ends the command. A command nobody ends within `operTimeout` ends with `TimeLimitOver`.
- Routable GOOSE and Sampled Values over UDP (IEC TR 61850-90-5) with the `routable` feature: both session versions, HMAC-SHA256 and replay protection. Start with `cargo run --features routable --example routable_goose`.
- `Client::write_many` writes several attributes in one request, with a result for each.
- `ClientConfig::unsolicited_capacity` sets how many reports are kept while the application is busy; `Client::unsolicited_dropped` counts the ones that did not fit.
- `TypeSpec::select` finds the type of an array element or a component.
- `ied --json` prints one JSON object per line for `mms browse|read|report`, `goose sniff`, `sv monitor` and `scl validate`.
- `Quality::to_sv_word` and `from_sv_word` convert the quality word of a sampled value.
- `scl::validate` warns about what a control block asks for and the crate does not send (`fixedOffs`, `SmvOpts`), and refuses two IEDs with one name.
- `goose::SubscriberConfig::max_time_allowed_to_live_ms` (120 s) limits how long one frame can keep a state alive.

### Changed

Behaviour:

- ⚠ **Only an attribute whose SCL type declares `dchg`, `qchg` or `dupd` causes a report or a log entry.** Before, every change did. If reports stop, the type template lacks the flag. A general interrogation needs `TrgOps.gi`.
- ⚠ **The quality of a sampled value was sent and read mirrored.** An invalid sample left as `0x40000000` instead of `0x00000002`, and an invalid sample from another device read as good. Update both ends if both run this crate.
- ⚠ A second command on an object that is still being operated is refused with `CommandAlreadyInExecution`, and an `Oper` that differs from its `SBOw` with `InconsistentParameters`.
- ⚠ Each `Control::execute` uses a new `ctlNum` unless you set one with `Control::ctl_num`.
- ⚠ Both ends use the smaller of the two PDU sizes. Before, the server kept the size the client asked for.
- `Control::execute` fails when it cannot read `ctlModel`. Before, it assumed direct control and could report success for a refused command. If the server does not publish the attribute, set the model with `Control::model`.
- A late or repeated sample is dropped and counted in `sv::StreamState`; before, it was reported as a gap of thousands.
- `scl` refuses a file whose type templates expand to more than 1,000,000 nodes per IED, and a VLAN identifier or priority that is out of range.
- `ied` exits with 2 on a wrong command line and names the argument; `ied mu --iface` claims no synchronisation unless you pass `--synch`.

API:

- `ControlHook` returns `Result<Execution, AddCause>`. Answer `Execution::Done` where you answered `Ok(())`.
- `Server::serve_stream` hands `StreamTimeouts { read, write }` to its callback; set both on your stream.
- `FileStore::open` returns a `FileReader` and replaces `info` and `read_at`.
- `Acsi::next_buffered` hands out buffered reports one at a time; `commit` and `on_timeout` no longer return them.
- `Client::data_set_members` and `read_data_set` take one reference, `LD/LN$name`, as `create_data_set` does.
- `Client::next_termination_for` takes the object as well as the `ctlNum`. `ControlRequest::ctl_num` and `CommandTermination::ctl_num()` are `Option<u8>`.
- `Client::next_report`, `next_termination` and `next_unsolicited` return an error on a closed association instead of `Ok(None)`.
- `goose::Publisher::sq_num` is the number of the last frame sent, not of the next one.
- `AssociationStats::events_dropped` is gone: at `event_capacity` the association stops reading until events are taken.

### Fixed

Server:

- ⚠ Buffered reports survive a lost connection: an entry counts as sent only after it was written. `BufOvfl` is set once, and only when an entry was really lost.
- ⚠ `ResvTms`, `PurgeBuf` and resume by `EntryID` follow IEC 61850-7-2; the reserving client is recognised by its address after it reconnects.
- A change shorter than `BufTm` is reported instead of lost, and integrity periods, logs and timeouts run while no client is connected.
- ⚠ A request that cannot be decoded is answered with a reject, and an answer that does not fit the client's PDU with an error. Before, the client waited for its timeout. Logs, directories and files are cut into pages that fit.
- ⚠ A `Read` with `specificationWithResult` is answered with the specification, and `servicesSupported` includes `obtainFile`, `conclude` and `cancel`.
- A file that is replaced during a transfer is no longer spliced, and one received with `SetFile` survives a crash right after the answer.
- A data set that a control block uses cannot be deleted.
- `Server::run` goes on after a failed `accept` or thread start.

Client:

- ⚠ `Client::release` sends the MMS `Conclude` that IEC 61850-8-1 asks for before it closes the session.
- ⚠ `read_data_set` sets `specificationWithResult`, without which IEC61850bean refuses the read.
- An answer is no longer lost when many reports arrive with it, or when the server hangs up right after sending it.
- A command termination for another object with the same `ctlNum` is no longer taken for this command's.
- `edit_setting_group` no longer confirms the group when the answer to a write lacks results.
- `create_data_set`, `edit_setting_group` and `variable_type` keep an array index instead of dropping it.
- Timeouts hold when the peer stops reading or keeps sending reports.
- `reconnect` closes the old connection before it dials, and `enable_rcb` can take over an unbuffered block that a server freed but left enabled.
- A refusal inside a session REFUSE is reported with its ACSE or presentation reason.

GOOSE, Sampled Values, SCL and `ied`:

- A sampled-value data set may name whole data objects (`doName="Amp" fc="MX"`), as 9-2LE files do. Before, such a stream could be neither decoded nor served.
- ⚠ A sampled-value publisher stamps `refrTm` in every ASDU. A served control block sends `datSet` and `smpRate` when `SmvOpts` asks for them, and states in `OptFlds` what it sends.
- A failed GOOSE `publish` leaves the running state on the wire. Before, the next retransmission carried the refused data.
- A simulated GOOSE or SV message takes a stream over only after it passes every check.
- Frames with two VLAN tags are read.
- SCL: `1` and `0` are read as booleans, `iedName="@"` means the IED itself, and editing `MinTime` or `MaxTime` rewrites the unit with the number.
- `ied mms sniff` follows each TCP connection on its own, with retransmissions and gaps. The sniffers count what they could not read, and a closed pipe no longer panics.

## [0.9.0] — 2026-12-05

### Added

- Serve a wind farm (IEC 61400-25-2 Ed. 2 over 61850-8-1) and curtail it: `cargo run --example wind_farm`.
- `Ied::write` writes a leaf or a whole structure; `Txn::set` accepts structures too.
- `Value::analogue(f)` builds an `AnalogueValue`; `ied mms write|control --type analogue` sends one.

### Changed

- ⚠ An accepted operate on an analogue setpoint (`APC`, `BAC`) now updates its `mxVal` and `t`, which can trigger a report.
- A structure write that does not fit the model now writes nothing; before, the members ahead of the misfit were kept.
- `Error::ControlRejected` names the `AddCause` in its message.

## [0.8.1] — 2026-11-30

### Fixed

- Corrected the documented Rust requirement (1.90) and the scope of the capture and allocation guarantees.

## [0.8.0] — 2026-11-24

### Added

- FSCH schedules expose the verified start timestamp and its clock quality in `TariffSchedule::start`.
- Drive an FSCH read on an existing async MMS association with `TariffRead`.

### Changed

- ⚠ Both readers keep the smaller batch size after an MMS request exceeds the peer's PDU limit.
- Code that constructs or exhaustively destructures `TariffSchedule` must include the new `start` field or use a rest pattern when destructuring.

## [0.7.0] — 2026-11-23

### Added

- Read fixed-start daily FSCH tariffs with `Client::read_tariff_schedule` or `ied mms tariff`.

### Fixed

- MMS reads reject replies with a different number of results than requested variables.

## [0.6.0] — 2026-11-23

### Added

- Serve a single MMS association on an application-owned stream with `Server::serve_stream`,
  or connect through an existing TLS tunnel with `Client::with_transport`.

### Fixed

- Silent peers now time out during the server handshake and release their association slots.

## [0.5.0] — 2026-11-22

The crate is renamed from `iec61850-rs` to **`iec61850-kit`**; the code is otherwise 0.4.0.

### Changed

- **Renamed.** The package is `iec61850-kit` and the library `iec61850_kit`. Update the
  dependency and every path: `iec61850-rs = "0.4"` becomes `iec61850-kit = "0.5"`, and
  `use iec61850_rs::…` becomes `use iec61850_kit::…`. The repository moved to
  `hupe1980/iec61850-kit` (GitHub redirects the old URL) and the guide to
  <https://hupe1980.github.io/iec61850-kit/>. `iec61850-rs` 0.4.1 re-exports this crate, so
  an existing build keeps compiling until it is migrated; it receives no further releases.
  The `ied` binary keeps its name.

## [0.4.0] — 2026-11-09

GOOSE and SV leave the capture file, the server sends what its control blocks describe and
receives files, the log survives a restart, and SCL can be edited without being reformatted.

### Added

- ⚠ **GOOSE and SV on a live interface** (feature `net`, in `cli`): `net::Link` over the new
  [`rawether`](https://crates.io/crates/rawether) crate — Linux `AF_PACKET` with a `TPACKET_V3`
  ring, macOS/FreeBSD BPF — with GOOSE/SV presets (`LinkOptions::{goose, sv, process_bus}`), a
  kernel filter on EtherType **and** destination, monotonic receive instants with the kernel or
  NIC timestamp beside them (`Received::wire_time`), launch-time send on `CLOCK_TAI`
  (`send_at`), drop counters and `net::drop_capabilities()`.
- ⚠ **The server publishes its GoCBs and MSVCBs.** Enabling `GoEna`/`SvEna` starts the block's
  publisher from the SCL file: GOOSE on change with the file's retransmission curve, SV every
  sample period. `Server::{publish_on, publish_to, set_source_mac, set_nominal_hz,
  frames_dropped}`, `ServerHandle::frames_dropped`, `Acsi::{drain_frames, set_source_mac,
  publishing, frames_dropped}`. Frames wait in a bounded outbox and the process-bus thread takes
  only the publishers' lock, so a slow log append never delays a sampled value. The thread
  starts with `Server::run`: open and register the link, call `net::drop_capabilities()`, then
  run.
- ⚠ **ACSI `SetFile` (MMS `ObtainFile`)** on both sides, **off by default**:
  `Client::{set_file, set_file_path}`; a sans-IO transfer engine on the server
  (`server::Obtains`) that never blocks other associations; `FileWritePolicy`
  (`Off`/`Authenticated`/`Anyone`), which governs receiving, replacing **and deleting** files,
  `AcsiConfig::{file_write, max_obtains, obtain_timeout_ms}`;
  `FileStore::create`, `FileWriter`, `DirectoryStore::{allow_overwrite, with_limits}` with size
  and quota limits, hidden temporaries published only when complete, unsafe paths refused, and
  `DirectoryStore::hiding` for files the server itself depends on.
- ⚠ **Server-side ACSE password**: a server with `AssociationConfig::password` refuses an
  association without it (constant-time comparison); `Negotiated::authenticated`.
- **`RedbLog`** (feature `log-redb`, in `cli`): the server's log in a redb file that survives a
  restart — one transaction per append, owner-only files, a locked or foreign file refused.
  `server::check_log_store` is the `LogStore` contract as a reusable check.
- **`scl::Document` — edit SCL without reformatting it.** An unedited file is its input byte for
  byte; an edit changes only the bytes it is about and is refused if the result is not
  well-formed; `undo`/`redo` restore exact bytes. Typed operations keep references consistent
  (`rename_ied`, `remove_ied`, logical nodes, data sets and members, GOOSE/SV/report/log control
  blocks, `ExtRef` bind/unbind, GSE/SMV/access-point addresses, history items); `Document::edit`
  and `Document::read` give raw access.
- `AddCause::{since, for_edition}`: the edition a cause was introduced in, and a fallback for
  an older edition. Both are ⚠ (the IEC 61850-8-1 table is not public); the server does not
  apply them and sends every cause as it is, as libiec61850 does.
- `net::LaunchErrors`: launch-time drops by reason (`missed`, `invalid`); `ied mu --iface
  --launch-time` reports both.
- CLI: `ied goose sniff --iface`, `ied sv monitor --iface`, `ied mu --iface [--launch-time]`,
  `ied goose publish`, `ied sim --iface/--freq/--log-db/--password`, `ied mms put`,
  `ied scl edit` (dry-run diff, atomic write, refuses an edit that adds a validation error unless
  `--force`, records who and why in the header history). Every subcommand answers `--help`.
- `ied goose sniff` / `ied sv monitor`: `--group <MAC>` receives one engineered multicast group
  (repeatable), including one outside the IEC range.
- Fuzz targets `log_record`, `obtain_engine`, `scl_edit`.
- **Interop against three other stacks in both roles**, each a container image built by the
  test from a pinned, checksum-verified release (testcontainers; Docker is the only
  prerequisite): libiec61850 1.6.2.1 on the station bus and — GOOSE and SV, both directions —
  the process bus; IEC61850bean 1.9.0 and csp0924's crates 0.4.0 on the station bus.
- Tests: live GOOSE/SV over a veth pair on Linux (both receive paths), SetFile against
  libiec61850's `file-tool` and through the Wireshark oracle, `RedbLog` against `MemoryLog` by
  proptest and across a killed process, every OpenSCD file round-tripping byte for byte.

### Changed

- ⚠ Enabling a GoCB/MSVCB the server cannot publish (no address, no fixed SV layout, a unicast
  USVCB) is refused with `object-value-invalid`; deleting a data set a publishing block uses is
  refused.
- ⚠ The client answers every confirmed request a server sends it instead of ignoring it.
- ⚠ A `FileRead` response is bounded by the negotiated PDU and the TSDU limit, not by
  `Limits::max_primitive_len`.
- ⚠ `FileDelete` obeys the server's file-write policy; a writable store alone no longer lets a
  client delete.
- `ied sim` refuses a `--files` directory that holds the served SCL file or the `--log-db` path,
  hides both from the store besides, and reports dropped GOOSE/SV frames when there are any.
- ⚠ A log query the store cannot answer is refused with `resource` / `mass-storage-unavailable`.
- `DirectoryStore` never lists, reads or deletes a dot-file.
- `MemoryLog` evicts in O(1).
- `Error::Service` names its class ("definition (class 2)").
- `scripts/fetch-specs.sh` is now `scripts/fetch-references.sh`, writing to
  `$IEC61850_REFERENCE`; it also fetches `SCL_BaseSimpleTypes.xsd`.
- The interop tests no longer read a libiec61850 checkout (`IEC61850_LIBIEC61850` is gone);
  `IEC61850_REQUIRE_INTEROP=1` makes a skip a failure, `IEC61850_SKIP_INTEROP=1` skips the peers.
- Releases publish through crates.io Trusted Publishing, and `ied` is released to the
  `hupe1980/tap` Homebrew tap.

### Fixed

- ⚠ An empty session selector is left out of the session CONNECT/ACCEPT instead of being sent
  with length zero; IEC61850bean refused every association with this crate because of it.
- ⚠ `ServiceError` answers used the wrong `errorClass` tags: `definition` is 2 and `service` 4
  (they went out as 4 and 5); `resource` (3) and `file` (11) added.
- ⚠ A deeply nested SCL file overflowed the loader's stack; `roxmltree` ≥ 0.21.2 parses
  iteratively, and a 200 000-level document is tested.
- `ied mu --help` wrote a capture called `--help`; no option is taken for a file name.

### Breaking

- MSRV is **1.90**.
- Every `LogStore` method is fallible (`Result<_, LogError>`); `by_time`/`after_entry` return
  `LogPage`; `purge` and `bounds` are required; `Logs::set_store` takes the `Ied`.
- `Negotiated`, `ServiceError` and `AcsiConfig` gain fields; `FileStore` gains `create`.

## [0.3.0] — 2026-09-06

### Added

- ⚠ **Arrays.** SCL `count` (a number or the name of a sibling attribute) builds an MMS
  `array`; `GetVariableAccessAttributes` answers `array[n] of …`; references such as
  `phsAHar(2).cVal.mag.f` carry an ISO 9506 `AlternateAccess` selection on both client and
  server (`proto::mms::alternate`); a data set may name one element via `FCDA/@ix`. New:
  `ObjectReference::selection`, `common::{Selector, split_index}`,
  `VariableSpecification::Element`, `VarKind::Array`, `Variable::at`,
  `IedModel::fcda_resolves`, `scl::MAX_ARRAY`,
  `DiagnosticCode::{UnresolvedArrayCount, ArrayTooLarge}`.
- ⚠ **Service tracking** (IEC 61850-7-2 §14): all ten classes, filled from the services the
  server answers, found by `cdc` with ordinals from the file's `EnumType`, carried by an
  ordinary report control block. One `CTS` per kind of controlled object, chosen by the
  `ctlVal` type; `OTS` records `QueryLogByTime` and `QueryLogAfter`. New:
  `common::{ServiceType, ServiceError, TrackingCdc, Tracked}`, `server::Tracking`,
  `Ied::enum_ordinal`, `Acsi::tracking`.
- ⚠ **Server-side report segmentation**: a report larger than the negotiated PDU is split
  across `InformationReport`s with `SubSeqNum` and `MoreSegmentsFollow`
  (`Engine::set_max_pdu`, `Acsi::set_association_max_pdu`).
- ⚠ **MMS `Status`, `GetCapabilityList` and `Cancel`** on both sides: `Client::status`,
  `Client::is_alive`, `Client::capabilities`, `ServerStatus`,
  `AcsiConfig::{vmd_logical_status, vmd_physical_status, capabilities}`,
  `Association::cancel`, `AssociationEvent::{Cancelled, CancelRefused}`; `ied mms status`.
- **Client reconnection** with `Backoff`, `Client::connect_retrying` and `Client::reconnect`.
  Nothing is restored implicitly; resume a buffered block with `RcbSettings::resume_after`.
- ⚠ **GOOSE and SV control blocks served** with their `DstAddress` (`PhyComAddr`) from the
  file; a unicast SV stream is a `USVCB` under `US`.
- **`LGOS`/`LSVS` supervision**: `SubscriptionStatus::from_goose`/`from_sv` and
  `Txn::supervise` publish a subscriber's state into the logical node the file declares
  (`IedModel::supervision`, `examples/supervised_subscriber.rs`).
- **`LogStore` trait** with `MemoryLog` as the default and `Server::set_log_store`.
- **Write policy**: `Fc::is_client_writable`, `server::writable_block_attribute`; `Owner`
  carries the holder's address; `Beh`/`Mod` gate controls (`AddCause::BlockedByMode`).
- `LogEntry::reason` (and `ied mms log` prints it); `BType::{Octet6, Octet16, LogOptFlds}`.
- SCL findings: `DuplicateTypeMember`, `IndexedReportControl`, `MissingLog`, `ReportTriggers`.
- `ObjectReference::to_mms_under`, `Mms::peek_invoke_id`, `EntryTime::MAX`,
  `Limits::max_list_items`, `Ied::read_reference`, `ServedDataSet::{references, len, is_empty}`,
  `DataSetMember`, `common::data_access_reason`.
- Feature badges in the API documentation (`--cfg docsrs`).
- Tests: interop against libiec61850 in both roles (`tests/interop.rs`, CI job `interop`);
  a Wireshark oracle for the whole MMS association, including segmented reports
  (`tests/tshark_mms.rs`).

### Changed

- ⚠ A report is granular in data-set **members**: a member naming a data object is one
  inclusion bit, one value and one reason code, carried as a structure.
- ⚠ A setting-group setting is served under both `SG` and `SE`; `ResvTms` expires an edit
  reservation; `CnfEdit` returns to false after an edit.
- ⚠ `SqNum` is zeroed when a report control block is enabled; `ConfRev` changes with `DatSet`;
  a `DatSet` naming an unknown data set is refused.
- ⚠ `IntgPd` reports only when `TrgOps.integrity` is set.
- `RptEna`, `GI`, `PurgeBuf` and `Resv` are cleared when the owning association ends; a
  `ResvTms` reservation outlives it by the seconds it names.
- A client whose outbound queue fills (`ServerConfig::outbound_queue`, 256 PDUs) is
  disconnected.
- `GetNameList` pages and reports are sized by the association's negotiated PDU.
- ⚠ A client may not write `ST`, `MX` or control-block counters; `EntryID` stays writable.
- `Control::execute` reads `ctlModel` from the server unless a model is stated.
- `QueryLogByTime` without an end time sends `EntryTime::MAX`.
- `read_lcb` accepts `OldEntr`/`NewEntr` as well as `OldEnt`/`NewEnt`.
- `Client::write_many` requires a functional constraint per reference; `ied mms write`
  requires `--fc`.
- `Logs` is built on `LogStore`; `DEFAULT_LOG_CAPACITY` is the default store's capacity.

### Fixed

- ⚠ A `Read` of one array element was answered with the whole array; unservable selections
  are now refused (`object-non-existent`, `object-access-unsupported`).
- ⚠ `floating-point` in a `TypeSpecification` used context tags instead of universal INTEGERs,
  breaking `GetVariableAccessAttributes` against other stacks (the old form still decodes).
- ⚠ `AARE` lacked the mandatory `result-source-diagnostic`; `JournalEntry` lacked
  `originatingApplication`; `FileDirectory`'s `listOfDirectoryEntry` was implicitly tagged.
- Data-set members naming array elements did not resolve; `ObjectReference` accepted `(`/`)`
  as name characters.
- A `GetNameList` page was capped at the data-set member limit (512).
- A response that failed to decode left its invoke id outstanding until timeout.
- The tracking mirror missed `GI`.
- `ServiceError::from_data_access` used wrong ISO 9506 codes.
- `GI`/`PurgeBuf` on a block not enabled by the caller produced orphan reports.
- A `BR` buffer was a queue drained on enable; it is now a ring, and a lost `EntryID` raises
  `BufOvfl`.
- A data-set member with no value was reported as `false`; it is now excluded.
- `LogControl/@reasonCode` was ignored.
- An `ExtRef` naming a data object did not match a data set of its attributes.
- Selecting a setting group marked it changed.

### Breaking

- `VariableSpecification` has a third variant and is no longer `Copy`; `DataAttribute`,
  `DataObject` and `Fcda` gained a field; `VarKind` gained a variant.
- `AssociationEvent::Malformed(Error)` is `Malformed { invoke_id, error }`.
- The default control model is no longer `ControlModel::DirectNormal`.
- `ServedDataSet::members` is `Vec<DataSetMember>`; `ServedDataSet::leaves` is removed.
- `Engine::on_write` and `Acsi::on_association_closed` changed signature; `Engine::commit`
  may return several `Outgoing`.

## [0.2.0] — 2026-09-06

### Added

- **Server-side time-activated operate.** An `Oper` with a future `operTm` arms the command;
  `Cancel` or a lost association disarms it, and the `ControlHook` is asked when it fires.
- **Edition-aware server.** The edition comes from the SCL file's own schema version
  (`Edition::from_scl_version`, `IedModel::edition`) and decides the report control block's
  attribute set — an Edition 1 block has no `ResvTms` and no `Owner`. `Ied::with_edition` and
  `ied sim --edition` override it; `ied sim` prints the edition it chose.
- **A pluggable wall clock on the server** (`Clock`, `SystemClock`, `Server::set_clock`,
  `Acsi::set_clock`), and `common::Now`, which carries the monotonic and absolute readings
  together so a signature cannot let one stand in for the other.
- **A typed MMS `reject-PDU`** (`proto::mms::reject`): `Reject`, `RejectReason` with the
  per-PDU-type reason tables of ISO 9506-2, and `Error::Rejected`.
- ⚠ **`Extended User Data` on a session CONNECT**, so an AARQ may reach 10 240 octets
  (X.225 §7.1.1 e), §8.3.1.21). It is a CONNECT-only parameter; an ACCEPT above 512 octets is
  still an error.
- `Ied::set_internal`, for writes the server makes while publishing.
- `Controls::next_timeout`, and `Acsi::next_timeout` now includes it.
- `ReportAssembler::with_max_entries` and `AssemblerStats::oversized`.
- `AssociationStats::rejected`.

### Changed

- ⚠ **`FileStore` reads ranges.** `read` is replaced by `info` + `read_at(path, offset, len)`,
  so a `FileOpen` costs a path and two integers rather than the whole file.
- **`Answer::UNSUPPORTED` is a reject**, not a service error, and a PDU that is not a confirmed
  request is answered with `Answer::INVALID_PDU`.
- `Publisher::set_smp_synch` (sampled values) returns `Result`: crossing the one-octet boundary
  re-encodes the frame template.
- `Initiate::request` takes the outstanding-call budget as an argument.
- `AsduOffsets` carries a `Field { at, len }` per patchable field rather than a bare offset.
- `Clock` requires `Debug`, as `FileStore` already did.
- `Engine`, `Logs`, `SettingGroups` and `Controls` take the wall-clock reading as a value.
- The `server` feature is on by default and documented as built.

### Fixed

- ⚠ **Sampled-value integers could go negative on the wire** (e.g. `smpSynch = 200` encoded
  as `C8`, −56). `smpSynch`, `smpCnt`, `confRev` and `smpRate` now widen by one octet when the
  value would otherwise read as negative.
- **Server timestamps** (`TimeOfEntry`, log times, `LActTm`, `t`) came from the monotonic
  clock, so they read 1970/1984 and `QueryLogByTime` matched nothing.
- **Publishing a report could discard uncommitted application writes** from the report and
  the log.
- ⚠ **Reports used the wrong variable name**; IEC 61850-8-1 maps every report onto `RPT`.
- **A rejected request hung until its timeout** instead of returning the reject reason.
- ⚠ **The outstanding-call budget did not negotiate**; both ends now use the minimum.
- ⚠ **A COTP disconnect request carried a hard-coded reference** instead of the peer's.
- **The report assembler did not bound one run's size** and let a broken run restart
  mid-report; a run now starts at `SubSeqNum` 0.
- **`FileOpen` allocated the whole file per handle.**
- **`invokeID` and `originalInvokeID` are enforced as `Unsigned32`**; a negative one made the
  server's answer unencodable.
- **A `reject-PDU` did not round-trip** (reason read from a constructed `[0]`).
- Two `RejectReason` tables named the wrong codes: `conclude-response` 1 is `invalid-result`
  and `conclude-error` 1 is `invalid-serviceError`.
- `ied sim` and `Ied::new` no longer publish Edition 2 attributes for an Edition 1 file.

### Internal

- `tests/allocation.rs` counts **octets** as well as allocations, and its counters are
  thread-local so tests in that file may run in parallel.
- Two fuzz crashes are committed as named regression inputs under `fuzz/regressions/`.
- The fuzz smoke job discovers targets with `cargo fuzz list`.
- The `sv_publisher` target drives `smpSynch` from the fuzzer's bytes, covering both sides of
  the width boundary and the template re-encode that crossing it triggers.

## [0.1.0] — 2026-09-06

First release. GOOSE and Sampled Values with sans-IO publishers and subscribers, the OSI stack
and MMS PDUs, the association state machine in both roles, a blocking MMS client and server,
SCL loading and validation, pcap tooling and the `ied` command line.

[Unreleased]: https://github.com/hupe1980/iec61850-kit/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/hupe1980/iec61850-kit/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/iec61850-kit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/iec61850-kit/releases/tag/v0.1.0
