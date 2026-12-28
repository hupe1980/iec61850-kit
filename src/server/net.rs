//! Blocking MMS sessions over TCP or an application-owned stream.
//!
//! [`Server::accept_one`] spawns a TCP worker. [`Server::serve_stream`] drives one session
//! on the calling thread. Both use the same IED model and association limits.
//!
//! ```no_run
//! use iec61850_kit::server::{Ied, Server};
//!
//! # fn main() -> iec61850_kit::Result<()> {
//! let ied = Ied::from_scl(&std::fs::read_to_string("relay.cid")?, None)?;
//! let server = Server::bind("0.0.0.0:102", ied)?;
//!
//! // The application updates the model through a transaction; the commit is what makes the
//! // change visible to every client at once.
//! let updates = server.handle();
//! std::thread::spawn(move || {
//!     use iec61850_kit::proto::data::Value;
//!     updates.txn().set("IED1LD0/PTRC1$ST$Tr$general", Value::Boolean(true)).commit();
//! });
//!
//! server.run()?;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::acsi::{Acsi, AcsiConfig, Answer, AssocId, error_class};
use super::control::CommandId;
use super::ied::Ied;
use crate::common::{Error, Instant, Result};
use crate::proto::data::Value;
use crate::proto::mms::Mms;
use crate::proto::mms::association::{Association, AssociationConfig, AssociationEvent, PORT};
use crate::proto::mms::control::AddCause;

/// How the server behaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    /// Association parameters — selectors, sizes, timeouts.
    pub association: AssociationConfig,
    /// ACSI parameters — what `Identify` answers, page budgets.
    pub acsi: AcsiConfig,
    /// Associations the server will hold open at once. Beyond this an accepted socket is
    /// closed immediately: an IED has a small, fixed number of association slots, and
    /// pretending otherwise is how one runs out of memory instead of refusing a connection.
    pub max_associations: usize,
    /// How long a connection thread waits on the socket before it looks at its outbound
    /// queue. It bounds how late a report can be, not how fast a response is.
    pub poll_interval: Duration,
    /// PDUs queued for one client before the server gives up on it.
    ///
    /// Unbuffered reports and command terminations are queued by whichever thread committed the
    /// change and sent by the connection thread. When the queue of a client that is not keeping
    /// up is full, the **association is closed**: dropping reports silently would leave it
    /// believing it had seen everything. Buffered reports are not queued; they wait in their
    /// control block until the connection has room for them.
    pub outbound_queue: usize,
    /// How long a client may leave the server's data unread before its association is closed.
    pub write_timeout: Duration,
    /// After this much silence the system starts asking whether the peer is still there (TCP
    /// keepalive), and then every quarter of it; the association of one that never answers is
    /// closed, which frees its reports and its slot. `None` leaves it to the clients. It does
    /// not apply to [`Server::serve_stream`], whose stream is the application's.
    pub keepalive: Option<Duration>,
    /// How far the time of a command may lie from the server's clock, either way (default
    /// `None`: not checked). It refuses commands that were held back on their way or recorded
    /// and sent again, and needs clients and server to have synchronised clocks. What exactly is
    /// refused: [`Controls::set_max_command_age`](super::Controls::set_max_command_age).
    pub max_command_age: Option<Duration>,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            association: AssociationConfig::default(),
            acsi: AcsiConfig::default(),
            max_associations: 16,
            poll_interval: Duration::from_millis(20),
            outbound_queue: 256,
            write_timeout: Duration::from_secs(10),
            keepalive: Some(Duration::from_secs(20)),
            max_command_age: None,
        }
    }
}

impl ServerConfig {
    fn stream_timeouts(&self) -> StreamTimeouts {
        let read = match self.association.connect_timeout_ms {
            0 => self.poll_interval,
            ms => self.poll_interval.min(Duration::from_millis(ms)),
        };
        StreamTimeouts { read, write: self.write_timeout }
    }
}

/// What [`Server::serve_stream`] needs a stream to be set to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTimeouts {
    /// How long one read may block: it is how often the session looks for reports to send.
    pub read: Duration,
    /// How long one write may block: [`ServerConfig::write_timeout`].
    pub write: Duration,
}

/// The model behind its lock, and what wakes the timer thread that also needs it.
#[derive(Debug)]
struct Core {
    shared: Mutex<Shared>,
    rearm: Condvar,
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Turn whatever is dirty into reports, hand each to the association that asked for it, and
    /// see to it that the timers know what is due next.
    fn publish(&self, shared: &mut Shared, now: Instant) {
        let due = shared.acsi.commit(now);
        shared.dispatch(due);
        if shared.acsi.next_model_timeout().is_some_and(|next| next < shared.sleeping_until) {
            self.rearm.notify_one();
        }
    }

    /// The timer thread: gathering windows, integrity periods, control and reservation timeouts,
    /// whether or not a client is connected.
    fn run_timers(&self) {
        let mut shared = self.lock();
        while !shared.closed {
            let now = Instant(now_nanos());
            let wait = shared.acsi.next_model_timeout().map(|next| next.0.saturating_sub(now.0));
            if wait == Some(0) {
                let due = shared.acsi.on_model_timeout(now);
                shared.dispatch(due);
                drop(shared);
                shared = self.lock();
                continue;
            }
            shared.sleeping_until = Instant(wait.map_or(u64::MAX, |ns| now.0.saturating_add(ns)));
            shared = match wait {
                Some(ns) => self.rearm.wait_timeout(shared, Duration::from_nanos(ns)).unwrap_or_else(PoisonError::into_inner).0,
                None => self.rearm.wait(shared).unwrap_or_else(PoisonError::into_inner),
            };
            shared.sleeping_until = Instant::ZERO;
        }
    }
}

/// The core as the server, its handles and its sessions hold it. The background threads hold
/// only the [`Core`], and end when the last of these is gone.
#[derive(Debug)]
struct Owner(Arc<Core>);

impl core::ops::Deref for Owner {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.0
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        let mut shared = self.lock();
        shared.closed = true;
        if let Some(wake) = &shared.wake {
            wake.stop();
        }
        self.rearm.notify_one();
    }
}

/// What the connections and the application share: the model, and a way to reach each client.
#[derive(Debug)]
struct Shared {
    acsi: Acsi,
    /// One outbound queue per open association, for the PDUs the server sends unasked —
    /// reports and command terminations. Bounded; see [`ServerConfig::outbound_queue`].
    outbound: BTreeMap<AssocId, Outbound>,
    next_assoc: AssocId,
    /// Wakes the process-bus publisher thread when a commit may have produced a frame.
    wake: Option<Arc<Wake>>,
    /// The timer thread was started.
    timing: bool,
    /// When the timer thread wakes by itself; zero while it is not asleep.
    sleeping_until: Instant,
    /// Nobody is left to serve or to be served.
    closed: bool,
}

impl Shared {
    /// Hand each PDU to the association it belongs to, and wake the process bus for the frames
    /// the same change produced.
    fn dispatch(&self, due: Vec<(AssocId, Vec<u8>)>) {
        for (assoc, pdu) in due {
            if let Some(out) = self.outbound.get(&assoc) {
                out.send(pdu);
            }
        }
        if let Some(wake) = &self.wake {
            wake.notify();
        }
    }
}

/// A flag and the condition variable the publisher thread sleeps on.
#[derive(Debug, Default)]
struct Wake {
    pending: Mutex<bool>,
    cv: Condvar,
    stopped: AtomicBool,
}

impl Wake {
    fn notify(&self) {
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.cv.notify_one();
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.notify();
    }

    /// Sleep until notified or until `timeout` (`None`: until notified) has passed.
    fn wait(&self, timeout: Option<Duration>) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if !*pending {
            pending = match timeout {
                Some(t) if t.is_zero() => pending,
                Some(t) => self.cv.wait_timeout(pending, t).unwrap_or_else(PoisonError::into_inner).0,
                None => self.cv.wait(pending).unwrap_or_else(PoisonError::into_inner),
            };
        }
        *pending = false;
    }
}

/// One association's outbound queue, and the flag that says it overflowed.
#[derive(Clone, Debug)]
struct Outbound {
    tx: SyncSender<Vec<u8>>,
    /// Set when a PDU could not be queued. The connection thread reads it and closes, which
    /// is the only honest answer: the client is not reading, and pretending it saw a report
    /// it never received is worse than telling it the association is gone.
    stalled: Arc<AtomicBool>,
}

impl Outbound {
    /// Queue one PDU, or record that the client is not keeping up.
    fn send(&self, pdu: Vec<u8>) {
        if self.tx.try_send(pdu).is_err() {
            self.stalled.store(true, Ordering::Relaxed);
        }
    }
}

/// Nanoseconds on a monotonic origin shared by every association of this process, so that a
/// report's gathering window means the same thing whichever thread closes it.
fn now_nanos() -> u64 {
    crate::common::monotonic_now().0
}

/// A blocking IEC 61850 server.
#[derive(Debug)]
pub struct Server<L = TcpListener> {
    listener: L,
    core: Arc<Owner>,
    cfg: ServerConfig,
    /// A process-bus sink registered with [`Server::publish_to`], waiting for the server to
    /// start serving: its thread is spawned then, not when it is registered.
    process_bus: Mutex<Option<ProcessBusStart>>,
}

/// Where the process-bus thread hands its frames.
type FrameSink = Box<dyn FnMut(&[u8]) + Send>;

/// What the process-bus thread needs, held until [`Server::run`] or [`Server::accept_one`].
struct ProcessBusStart {
    sink: FrameSink,
}

impl core::fmt::Debug for ProcessBusStart {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProcessBusStart")
    }
}

/// A handle the application updates the model through, and asks what the server is doing.
///
/// Cloneable and `Send`: an application usually has one thread reading its process interface
/// and another serving clients, and this is the seam between them.
#[derive(Clone, Debug)]
pub struct ServerHandle {
    core: Arc<Owner>,
}

impl Server {
    /// Bind and serve `ied`, with the defaults.
    ///
    /// `addr` may omit the port, in which case 102 is used — which needs privileges on most
    /// systems, so a test or a simulator usually asks for `127.0.0.1:0` and reads
    /// [`Server::local_addr`] back.
    pub fn bind(addr: &str, ied: Ied) -> Result<Server> {
        Server::bind_with(addr, ied, &ServerConfig::default())
    }

    /// Bind and serve `ied` with an explicit configuration.
    pub fn bind_with(addr: &str, ied: Ied, cfg: &ServerConfig) -> Result<Server> {
        let with_port = if addr.rfind(':').is_some_and(|i| addr[i + 1..].chars().all(|c| c.is_ascii_digit()) && i + 1 < addr.len()) {
            String::from(addr)
        } else {
            format!("{addr}:{PORT}")
        };
        let target =
            with_port.to_socket_addrs().map_err(|e| Error::Io(format!("{addr}: {e}")))?.next().ok_or_else(|| Error::Io(format!("{addr}: no address")))?;
        let listener = TcpListener::bind(target).map_err(|e| Error::Io(format!("{addr}: {e}")))?;
        Ok(Server::with_listener(listener, ied, cfg))
    }

    /// The address the server is listening on, which is how a caller learns the port it got
    /// when it asked for zero.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener.local_addr().map_err(|e| io_error(&e))
    }

    /// Accept associations for ever, one thread each.
    ///
    /// A connection that fails while it is being accepted, or a system that is out of
    /// descriptors or threads for the moment, does not end it: it goes on with the next.
    ///
    /// # Errors
    /// When a background thread cannot be started, or the listener itself is unusable.
    pub fn run(&self) -> Result<()> {
        self.start()?;
        loop {
            match self.accept() {
                Ok(()) => {}
                Err(e) if matches!(e.kind(), ErrorKind::ConnectionAborted | ErrorKind::Interrupted) => {}
                Err(e) if e.kind() == ErrorKind::InvalidInput => return Err(io_error(&e)),
                // What is missing comes back when a client leaves, not at once.
                Err(_) => std::thread::sleep(ACCEPT_BACKOFF),
            }
        }
    }

    /// Accept one association and serve it on a new thread.
    ///
    /// Returns as soon as the connection is handed over, so a test can accept a known number
    /// of clients without a background accept loop it then has to stop.
    pub fn accept_one(&self) -> Result<()> {
        self.start()?;
        self.accept().map_err(|e| io_error(&e))
    }

    fn accept(&self) -> std::io::Result<()> {
        let (stream, peer) = self.listener.accept()?;
        let Some(session) = self.reserve(peer.ip()) else { return Ok(()) };
        let cfg = self.cfg.clone();
        std::thread::Builder::new().spawn(move || {
            let _ = session.serve(stream, &cfg, |tcp, timeouts| configure_tcp(tcp, timeouts, cfg.keepalive));
        })?;
        Ok(())
    }
}

impl Server<()> {
    /// Create an IED server for application-owned streams without binding a socket.
    pub fn new(ied: Ied, cfg: &ServerConfig) -> Self {
        Self::with_listener((), ied, cfg)
    }
}

impl<L> Server<L> {
    fn with_listener(listener: L, ied: Ied, cfg: &ServerConfig) -> Self {
        let mut acsi = Acsi::with_config(ied, cfg.acsi.clone());
        acsi.set_max_pdu(cfg.association.max_pdu as usize);
        acsi.set_max_command_age(cfg.max_command_age);
        Server {
            listener,
            core: Arc::new(Owner(Arc::new(Core {
                shared: Mutex::new(Shared {
                    acsi,
                    outbound: BTreeMap::new(),
                    next_assoc: 1,
                    wake: None,
                    timing: false,
                    sleeping_until: Instant::ZERO,
                    closed: false,
                }),
                rearm: Condvar::new(),
            }))),
            cfg: cfg.clone(),
            process_bus: Mutex::new(None),
        }
    }

    /// A handle for the application to update the model through.
    pub fn handle(&self) -> ServerHandle {
        ServerHandle { core: Arc::clone(&self.core) }
    }

    /// Ask `hook` before every select, operate and cancel.
    ///
    /// Without one every command is accepted and applied to the object's status (`stVal`, or
    /// `mxVal` for an analogue setpoint), which is what a simulator wants.
    ///
    /// The hook decides, it does not drive: it runs while the server holds its model, so calling
    /// the [`ServerHandle`] from it deadlocks. For a process that takes time, hand the event to
    /// another thread and answer [`Execution::Pending`](super::Execution::Pending). That thread
    /// commits the status as it changes, then ends the command with
    /// [`ServerHandle::complete_control`].
    pub fn on_control(&mut self, hook: super::control::ControlHook) {
        self.core.lock().acsi.on_control(hook);
    }

    /// How long a select-before-operate selection is held on an object whose model does not say.
    pub fn set_sbo_timeout_ms(&mut self, ms: u64) {
        self.core.lock().acsi.set_sbo_timeout_ms(ms);
    }

    /// Serve files from `store` — a [`DirectoryStore`](super::DirectoryStore) over a
    /// directory, or an application's own. Without one the server has no files.
    pub fn set_file_store(&mut self, store: Box<dyn super::files::FileStore>) {
        self.core.lock().acsi.set_file_store(store);
    }

    /// Keep the log entries in `store` instead of the default bounded in-memory one — e.g. a
    /// `RedbLog` (feature `log-redb`) to survive a restart. What the store already holds is
    /// published in the log control blocks at once.
    pub fn set_log_store(&mut self, store: Box<dyn super::LogStore>) {
        self.core.lock().acsi.set_log_store(store);
    }

    /// The logs the model declares, as full references — the list a store is opened for.
    pub fn log_references(&self) -> Vec<String> {
        self.core.lock().acsi.log_references().to_vec()
    }

    /// Replace the wall clock every absolute timestamp is read from.
    ///
    /// The default is [`SystemClock`](crate::common::SystemClock). A report's `TimeOfEntry`,
    /// a log entry's time and an `SGCB`'s `LActTm` come from here; a test pins it, and a
    /// device with a PTP- or SNTP-disciplined source supplies one whose readings carry the
    /// real time quality.
    pub fn set_clock(&mut self, clock: Box<dyn crate::common::Clock + Send + Sync>) {
        self.core.lock().acsi.set_clock(clock);
    }

    /// Publish this IED's GOOSE and sampled values on `link` (feature `net`).
    ///
    /// The `GoCB`s and `MSVCB`s the file declares publish once a client — or the application, with
    /// [`Txn::set`] — writes `GoEna`/`SvEna`. Frames go out from one thread that wakes on the
    /// publishers' deadlines and whenever a frame is queued, so a state change is on the wire
    /// without waiting for a timer. The source address is the link's.
    ///
    /// No thread is started here: the process-bus thread starts on the first call to [`Server::run`],
    /// [`Server::accept_one`] or [`Server::serve_stream`]. Open every link, register it, call
    /// [`crate::net::drop_capabilities`], then serve — Linux capabilities are per thread, and a
    /// thread spawned before the drop would keep them.
    #[cfg(feature = "net")]
    pub fn publish_on(&mut self, link: crate::net::Link) -> Result<()> {
        self.core.lock().acsi.set_source_mac(link.mac());
        self.publish_to(move |frame| {
            let _ = link.send(frame);
        })
    }

    /// Hand this IED's GOOSE and sampled-value frames to `sink` as they become due, from one
    /// thread — the same seam [`Server::publish_on`] uses for a live interface, for anything
    /// else that takes frames: a capture file, a test, another transport. Frames carry the
    /// source address set with [`Server::set_source_mac`] (all zeros by default).
    ///
    /// Like [`Server::publish_on`], the thread starts when the server starts serving.
    pub fn publish_to(&mut self, sink: impl FnMut(&[u8]) + Send + 'static) -> Result<()> {
        *self.process_bus.lock().unwrap_or_else(PoisonError::into_inner) = Some(ProcessBusStart { sink: Box::new(sink) });
        Ok(())
    }

    /// Start the background threads, each once.
    fn start(&self) -> Result<()> {
        self.start_process_bus()?;
        let mut shared = self.core.lock();
        if !shared.timing {
            let core = Arc::clone(&self.core.0);
            std::thread::Builder::new().name(String::from("mms-timers")).spawn(move || core.run_timers()).map_err(|e| io_error(&e))?;
            shared.timing = true;
        }
        Ok(())
    }

    /// Start the process-bus thread for a registered sink, once.
    fn start_process_bus(&self) -> Result<()> {
        let Some(ProcessBusStart { mut sink }) = self.process_bus.lock().unwrap_or_else(PoisonError::into_inner).take() else { return Ok(()) };
        let wake = Arc::new(Wake::default());
        let bus = {
            let mut guard = self.core.lock();
            guard.wake = Some(Arc::clone(&wake));
            guard.acsi.process_bus()
        };
        {
            let notify = Arc::clone(&wake);
            bus.lock().unwrap_or_else(PoisonError::into_inner).set_notify(super::process_bus::Notify(Arc::new(move || notify.notify())));
        }
        std::thread::Builder::new().name(String::from("process-bus")).spawn(move || publish_loop(&bus, &wake, &mut *sink)).map_err(|e| io_error(&e))?;
        Ok(())
    }

    /// GOOSE and sampled-value frames lost because the publishing thread could not keep up —
    /// zero on a healthy server.
    pub fn frames_dropped(&self) -> u64 {
        self.core.lock().acsi.frames_dropped()
    }

    /// The source address of published GOOSE and sampled-value frames.
    pub fn set_source_mac(&mut self, mac: crate::common::MacAddr) {
        self.core.lock().acsi.set_source_mac(mac);
    }

    /// The system frequency for sampled-value blocks whose `smpRate` counts samples per period.
    pub fn set_nominal_hz(&mut self, hz: u32) {
        self.core.lock().acsi.set_nominal_hz(hz);
    }

    /// Serve one application-supplied blocking stream until MMS release, EOF or error.
    ///
    /// Pass the peer IP from trusted transport metadata for report ownership. The caller
    /// completes TLS verification before handoff. `configure` sets both timeouts on the stream:
    /// without the read one an idle session delivers no reports, without the write one a client
    /// that stops reading holds its session for ever. A full server returns
    /// [`Error::LimitExceeded`] before accessing the stream.
    pub fn serve_stream<S: Read + Write>(&self, stream: S, peer: IpAddr, configure: impl FnOnce(&mut S, StreamTimeouts) -> std::io::Result<()>) -> Result<()> {
        self.start()?;
        let session = self.reserve(peer).ok_or(Error::LimitExceeded { limit: "MMS associations", value: self.cfg.max_associations.saturating_add(1) })?;
        session.serve(stream, &self.cfg, configure)
    }

    fn reserve(&self, peer: IpAddr) -> Option<Session> {
        let mut guard = self.core.lock();
        if guard.outbound.len() >= self.cfg.max_associations {
            return None;
        }
        let id = guard.next_assoc;
        guard.next_assoc += 1;
        let (tx, outbound) = sync_channel(self.cfg.outbound_queue.max(1));
        let stalled = Arc::new(AtomicBool::new(false));
        guard.outbound.insert(id, Outbound { tx, stalled: Arc::clone(&stalled) });
        let owner = match peer {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        guard.acsi.on_association_opened(id, owner);
        Some(Session { id, core: Arc::clone(&self.core), outbound, stalled })
    }
}

struct Session {
    id: AssocId,
    core: Arc<Owner>,
    outbound: Receiver<Vec<u8>>,
    stalled: Arc<AtomicBool>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut guard = self.core.lock();
        guard.outbound.remove(&self.id);
        let now = Instant(now_nanos());
        guard.acsi.on_association_closed(self.id, now);
        self.core.publish(&mut guard, now);
    }
}

impl ServerHandle {
    /// GOOSE and sampled-value frames lost because the publishing thread could not keep up —
    /// zero on a healthy server.
    pub fn frames_dropped(&self) -> u64 {
        self.core.lock().acsi.frames_dropped()
    }

    /// Begin a transaction. Nothing is visible to a client until [`Txn::commit`].
    pub fn txn(&self) -> Txn<'_> {
        Txn { handle: self, writes: Vec::new() }
    }

    /// Read a value out of the model, as a client would see it.
    pub fn read(&self, reference: &str) -> Option<Value> {
        let guard = self.core.lock();
        let (domain, item) = reference.split_once('/')?;
        guard.acsi.ied.read(domain, item)
    }

    /// The process finished the command `id`, which the control hook answered with
    /// [`Execution::Pending`](super::Execution::Pending): it succeeded, or failed for the reason
    /// given. Commit the status it ended in first; the client then sees that status before the
    /// `CommandTermination`.
    ///
    /// False when no such command is running: the client cancelled it or it ran out of time.
    pub fn complete_control(&self, id: CommandId, outcome: core::result::Result<(), AddCause>) -> bool {
        let mut guard = self.core.lock();
        let running = guard.acsi.complete_control(id, outcome);
        self.core.publish(&mut guard, Instant(now_nanos()));
        running
    }

    /// Associations currently open.
    pub fn associations(&self) -> usize {
        self.core.lock().outbound.len()
    }

    /// Apply a batch of writes and publish what they trigger.
    fn commit(&self, writes: Vec<(String, Value)>) -> Vec<core::result::Result<(), i64>> {
        let mut guard = self.core.lock();
        let mut out = Vec::with_capacity(writes.len());
        for (reference, value) in writes {
            out.push(guard.acsi.ied.write(&reference, value));
        }
        self.core.publish(&mut guard, Instant(now_nanos()));
        out
    }

    /// Keep only the supervision writes that would actually *change* something, and give each
    /// changed data object its `q` and `t`.
    ///
    /// One lock for the whole set. Two things are decided here and both matter for a call
    /// that runs in a loop: an attribute the model does not declare is dropped rather than
    /// failed, because the SCL file decides which supervision objects exist; and a value that
    /// has not moved is dropped too, so a supervision poll is not a data change once a second
    /// on every report control block watching the logical node.
    fn supervision_writes(&self, candidates: Vec<(String, Value)>) -> Vec<(String, Value)> {
        let guard = self.core.lock();
        let ied = &guard.acsi.ied;
        let now = guard.acsi.wall_clock();
        let mut out = Vec::with_capacity(candidates.len() * 3);
        for (reference, value) in candidates {
            match ied.value(&reference) {
                Some(current) if *current == value => {}
                Some(_) => {
                    for pair in super::supervision::quality_and_time(&reference, now) {
                        if ied.value(&pair.0).is_some() {
                            out.push(pair);
                        }
                    }
                    out.push((reference, value));
                }
                // Not in the model: this logical node's type does not declare the object.
                None => {}
            }
        }
        out
    }
}

/// A batch of model updates that becomes visible all at once.
///
/// The application never locks anything: writes are collected here and [`Txn::commit`]
/// publishes them to reporting and logging together, so a report never straddles two states
/// of the model — which a lock-and-unlock discipline allows the moment a caller forgets it.
#[derive(Debug)]
pub struct Txn<'a> {
    handle: &'a ServerHandle,
    writes: Vec<(String, Value)>,
}

impl Txn<'_> {
    /// Stage a write of a data attribute, by full MMS reference.
    ///
    /// A structure is written whole: `set("…$MX$W$mag", Value::analogue(2.0e6))`.
    pub fn set(&mut self, reference: &str, value: Value) -> &mut Self {
        self.writes.push((String::from(reference), value));
        self
    }

    /// Stage the status of one subscription into its supervision logical node.
    ///
    /// `node` is the `LGOS` or `LSVS` — `IED1LD0/LGOS1`. This is how the numbers a GOOSE or
    /// sampled-value subscriber already holds become something a SCADA client can read and a
    /// report control block can carry ([`SubscriptionStatus`](super::SubscriptionStatus)).
    ///
    /// It is safe to call in a loop. Only the objects this IED's own `LGOS`/`LSVS` type
    /// declares are written, and only when a value has actually changed — with `q` and `t`
    /// beside it, `t` stamped at the change rather than at the poll.
    ///
    /// ```no_run
    /// # // Gated: `supervise` is a `server` feature and the subscriber it takes is a `goose` one.
    /// # #[cfg(feature = "goose")]
    /// # mod example {
    /// # use iec61850_kit::server::{ServerHandle, SubscriptionStatus};
    /// # pub fn run(updates: &ServerHandle, sub: &iec61850_kit::proto::goose::Subscriber) {
    /// updates.txn().supervise("IED1LD0/LGOS1", &SubscriptionStatus::from_goose(sub)).commit();
    /// # }
    /// # }
    /// ```
    pub fn supervise(&mut self, node: &str, status: &super::SubscriptionStatus) -> &mut Self {
        self.writes.extend(self.handle.supervision_writes(status.writes(node)));
        self
    }

    /// Apply everything staged. The result is one entry per write, in order.
    pub fn commit(&mut self) -> Vec<core::result::Result<(), i64>> {
        let writes = core::mem::take(&mut self.writes);
        if writes.is_empty() {
            return Vec::new();
        }
        self.handle.commit(writes)
    }
}

/// The process-bus thread: run the publishers' timers, hand what they produced to `sink`
/// outside the lock, and sleep until the next deadline or until a commit queues a frame.
///
/// It takes only the publishers' own lock, never the server's: a commit that is appending to
/// a durable log (an `fsync`) cannot delay a sampled value that is due.
fn publish_loop(bus: &Arc<Mutex<super::process_bus::Publishers>>, wake: &Wake, sink: &mut dyn FnMut(&[u8])) {
    // One reusable buffer per frame of a tick: after the first ticks nothing is allocated.
    let mut frames: Vec<Vec<u8>> = Vec::new();
    while !wake.stopped.load(Ordering::Relaxed) {
        let (count, next) = {
            let mut pubs = bus.lock().unwrap_or_else(PoisonError::into_inner);
            pubs.on_timeout(Instant(now_nanos()));
            let mut count = 0;
            pubs.drain(|f| {
                if let Some(buf) = frames.get_mut(count) {
                    buf.clear();
                    buf.extend_from_slice(f);
                } else {
                    frames.push(f.to_vec());
                }
                count += 1;
            });
            (count, pubs.next_timeout())
        };
        for frame in frames.iter().take(count) {
            sink(frame);
        }
        let wait = next.map(|t| Duration::from_nanos(t.0.saturating_sub(now_nanos())));
        wake.wait(wait);
    }
}

fn configure_tcp(tcp: &mut TcpStream, timeouts: StreamTimeouts, keepalive: Option<Duration>) -> std::io::Result<()> {
    tcp.set_nodelay(true)?;
    if let Some(idle) = keepalive {
        let probes = socket2::TcpKeepalive::new().with_time(idle);
        // These have no interval per socket; the system's applies.
        #[cfg(not(any(target_os = "openbsd", target_os = "haiku", target_os = "solaris", target_os = "aix")))]
        let probes = probes.with_interval((idle / 4).max(Duration::from_secs(1)));
        socket2::SockRef::from(&*tcp).set_tcp_keepalive(&probes)?;
    }
    tcp.set_read_timeout(Some(timeouts.read))?;
    tcp.set_write_timeout(Some(timeouts.write))
}

/// How long [`Server::run`] waits before it accepts again when the system could not.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Buffered reports sent in a row before a session looks at its client's requests again.
const REPORTS_IN_A_ROW: usize = 256;

fn io_error(e: &std::io::Error) -> Error {
    Error::Io(e.to_string())
}

/// Send what the association has produced. Each packet has to be taken within `limit`: the
/// socket's own timeout starts again with every octet a client reads, so it alone would let one
/// that reads an octet at a time hold the session for ever.
fn flush<S: Write>(stream: &mut S, assoc: &mut Association, limit: Duration) -> Result<()> {
    while let Some(mut packet) = assoc.poll_transmit() {
        let started = std::time::Instant::now();
        while !packet.is_empty() {
            match stream.write(packet) {
                Ok(0) => return Err(io_error(&ErrorKind::WriteZero.into())),
                Ok(n) => packet = packet.get(n..).unwrap_or_default(),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(&e)),
            }
            if !packet.is_empty() && started.elapsed() >= limit {
                return Err(Error::Io(String::from("the client does not read what it is sent")));
            }
        }
    }
    stream.flush().map_err(|e| io_error(&e))
}

/// Answer a request. An answer the client's PDU does not hold is a service error, not silence:
/// the client would wait for it until its own timeout.
fn respond(assoc: &mut Association, invoke_id: i64, answer: &Answer) {
    let sent = answer.encode(invoke_id).and_then(|bytes| if bytes.is_empty() { Ok(()) } else { assoc.send_encoded(&bytes) });
    if sent.is_err()
        && let Ok(bytes) = (Answer::Error { class: error_class::RESOURCE, code: 0 }).encode(invoke_id)
    {
        let _ = assoc.send_encoded(&bytes);
    }
}

/// Issue the next request of a transfer toward the client (an `ObtainFile`'s `FileOpen`,
/// `FileRead` or `FileClose`), if one is due. It is issued and the loop goes on: the answer
/// arrives as an event like any other, so a client that answers slowly holds its own transfer
/// and nothing else.
fn issue_transfer_calls(core: &Core, assoc: &mut Association, id: AssocId, now: Instant) {
    let mut guard = core.lock();
    loop {
        let issued = match guard.acsi.obtain_call(id) {
            None => return,
            Some(call) => assoc.call(now, &call),
        };
        if let Ok(invoke) = issued {
            guard.acsi.obtain_issued(id, invoke);
        } else {
            if let Some(bytes) = guard.acsi.obtain_failed(id, None) {
                let _ = assoc.send_encoded(&bytes);
            }
            return;
        }
    }
}

impl Session {
    /// One association, from the COTP connection request to the release.
    fn serve<S: Read + Write>(&self, mut stream: S, cfg: &ServerConfig, configure: impl FnOnce(&mut S, StreamTimeouts) -> std::io::Result<()>) -> Result<()> {
        configure(&mut stream, cfg.stream_timeouts()).map_err(|e| io_error(&e))?;
        let id = self.id;
        let handshake_deadline = Instant(now_nanos()).plus_millis(cfg.association.connect_timeout_ms);
        let mut assoc = Association::server(cfg.association.clone());
        let mut buf = vec![0u8; 8192];
        let limits = cfg.association.limits;

        loop {
            let read = stream.read(&mut buf);
            let now = Instant(now_nanos());
            if cfg.association.connect_timeout_ms != 0 && assoc.negotiated().is_none() && now >= handshake_deadline {
                return Err(Error::Io(String::from("MMS handshake timed out")));
            }
            assoc.on_timeout(now);
            match read {
                Ok(0) => return Ok(()),
                Ok(n) => assoc.on_bytes(now, buf.get(..n).unwrap_or(&[])),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) => return Err(io_error(&e)),
            }

            let mut requests: Vec<(i64, Vec<u8>)> = Vec::new();
            let mut closed = false;
            while let Some(event) = assoc.poll_event() {
                match event {
                    AssociationEvent::Request { invoke_id, pdu } => requests.push((invoke_id, pdu)),
                    AssociationEvent::Closed(_) => closed = true,
                    // The answers to the requests this server issued toward the client — the
                    // `FileOpen`/`FileRead`/`FileClose` of an `ObtainFile`. The last one ends the
                    // transfer and answers the client's `ObtainFile`.
                    AssociationEvent::Response { invoke_id, pdu } => {
                        let mut guard = self.core.lock();
                        let answer = match Mms::parse(&pdu, &limits) {
                            Ok(mms) => guard.acsi.obtain_response(id, invoke_id, &mms),
                            Err(_) => guard.acsi.obtain_failed(id, Some(invoke_id)),
                        };
                        drop(guard);
                        if let Some(bytes) = answer {
                            let _ = assoc.send_encoded(&bytes);
                        }
                    }
                    AssociationEvent::Timeout { invoke_id } | AssociationEvent::Malformed { invoke_id: Some(invoke_id), .. } => {
                        let answer = self.core.lock().acsi.obtain_failed(id, Some(invoke_id));
                        if let Some(bytes) = answer {
                            let _ = assoc.send_encoded(&bytes);
                        }
                    }
                    // What the peer agreed to accept sizes two things the ACSI layer would
                    // otherwise guess at: a `GetNameList` page and a report. ISO 9506 negotiates
                    // *down*, so the server's own configured size is an upper bound, not an
                    // agreement, and a report larger than this is segmented rather than dropped.
                    AssociationEvent::Established(n) => {
                        let mut guard = self.core.lock();
                        guard.acsi.set_association_max_pdu(id, n.max_pdu);
                        guard.acsi.set_authenticated(id, n.authenticated);
                    }
                    // A response, a timeout or an undecodable PDU on a server association: none
                    // of them is a request, and none of them is a reason to drop the client.
                    _ => {}
                }
            }

            for (invoke_id, pdu) in requests {
                let answer = {
                    let mut guard = self.core.lock();
                    let answer = match Mms::parse(&pdu, &limits) {
                        Ok(Mms::ConfirmedRequest { service, .. }) => guard.acsi.request(id, now, &service),
                        // Not a confirmed request, or not a PDU at all — which ISO 9506 answers
                        // with a reject naming the *PDU*, not with a service error naming a
                        // service that was never called.
                        _ => Answer::INVALID_PDU,
                    };
                    // An `ObtainFile` is answered when the file has arrived, not now.
                    if matches!(answer, Answer::Deferred) {
                        guard.acsi.obtain_bind(id, invoke_id);
                    }
                    self.core.publish(&mut guard, now);
                    answer
                };
                respond(&mut assoc, invoke_id, &answer);
                self.deliver(&mut stream, &mut assoc, cfg.write_timeout)?;
            }

            issue_transfer_calls(&self.core, &mut assoc, id, now);
            self.deliver(&mut stream, &mut assoc, cfg.write_timeout)?;
            // A client that does not keep up with its unbuffered reports has lost some, and the
            // only honest way to say so is to end the association.
            if closed || self.stalled.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
    }

    /// Send the answers, then the reports and terminations waiting for this client.
    fn deliver<S: Write>(&self, stream: &mut S, assoc: &mut Association, limit: Duration) -> Result<()> {
        // Taken before the buffered reports and sent after them: the status a termination
        // confirms is then always ahead of it.
        let queued: Vec<Vec<u8>> = self.outbound.try_iter().collect();
        flush(stream, assoc, limit)?;
        // One at a time, each only when the one before has left: what is not sent when the
        // connection breaks stays in the control block for the client's return.
        for _ in 0..REPORTS_IN_A_ROW {
            let report = self.core.lock().acsi.next_buffered(self.id);
            if report.is_empty() {
                break;
            }
            for pdu in &report {
                let _ = assoc.send_encoded(pdu);
            }
            flush(stream, assoc, limit)?;
        }
        for pdu in &queued {
            let _ = assoc.send_encoded(pdu);
        }
        flush(stream, assoc, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL"><Header id="e"/>
        <IED name="IED1"><AccessPoint name="P1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="L"/></LDevice></Server></AccessPoint></IED>
        <DataTypeTemplates><LNodeType id="L" lnClass="LLN0"/></DataTypeTemplates></SCL>"#;

    /// An accept that fails for now is what running out of descriptors looks like; a listener
    /// that would have to block and may not is the same error path without the exhaustion.
    #[test]
    fn an_accept_that_fails_does_not_end_the_server() {
        let server = Server::bind("127.0.0.1:0", Ied::from_scl(EMPTY, None).unwrap()).unwrap();
        let (addr, handle) = (server.local_addr().unwrap(), server.handle());
        let listener = server.listener.try_clone().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(server.accept_one().is_err());
        let running = std::thread::spawn(move || server.run());
        std::thread::sleep(Duration::from_millis(50));
        listener.set_nonblocking(false).unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        for _ in 0..200 {
            if handle.associations() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!running.is_finished());
        assert_eq!(handle.associations(), 1);
    }

    /// The background threads end with the last thing that could use them.
    #[test]
    fn the_timer_thread_ends_with_the_server() {
        let server = Server::new(Ied::from_scl(EMPTY, None).unwrap(), &ServerConfig::default());
        server.start().unwrap();
        let core = Arc::downgrade(&server.core.0);
        let handle = server.handle();
        drop(server);
        std::thread::sleep(Duration::from_millis(20));
        assert!(core.upgrade().is_some(), "a handle still needs it");
        drop(handle);
        for _ in 0..200 {
            if core.strong_count() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the timer thread is still running");
    }

    /// A peer that vanished without closing is found by the system, which has to be asked to.
    #[test]
    fn an_accepted_connection_is_probed() {
        assert_eq!(ServerConfig::default().keepalive, Some(Duration::from_secs(20)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let cfg = ServerConfig::default();
        configure_tcp(&mut stream, cfg.stream_timeouts(), cfg.keepalive).unwrap();
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
        assert_eq!(stream.write_timeout().unwrap(), Some(cfg.write_timeout));
    }
}
