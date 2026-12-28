# Security policy

## Report a vulnerability

Report privately through [GitHub security advisories](https://github.com/hupe1980/iec61850-kit/security/advisories/new). Do not open a public issue.

Include the version, the enabled features, the role (client, server, publisher or subscriber) and the octets, SCL file or steps that trigger the problem. You get a first answer within 7 days and an assessment within 14. A confirmed problem is fixed in a new release and published as a GitHub advisory with a CVE; the aim is 30 days, or 7 for one that is being exploited. If you want credit, say how.

## Supported versions

Before 1.0, only the latest minor release gets fixes.

## What the crate defends

In scope, whatever a peer, a frame, a capture or an SCL file contains:

- a panic, unbounded memory or a hang in a decoder, a state machine, the client or the server;
- one MMS client stopping the server from serving the others, below `ServerConfig::max_associations`;
- a file service that reads or writes outside the directory it was given;
- a service of any kind for a client that has not associated, or not given the password the server asks for;
- a control that reaches your `ControlHook` without the select its control model requires;
- with `ServerConfig::max_command_age` set, a select or operate that is older than the limit (see below);
- a GOOSE message that the subscriber accepts as new although it repeats or precedes one it has accepted, while the subscription is live;
- a routable (`rsession`) message that is taken as authenticated without the key, or a second time.

## What it does not defend

- **GOOSE and Sampled Values on Ethernet are not authenticated.** The IEC 62351-6 authentication extension is not implemented. Whoever can send on the process bus can forge a message with a higher `stNum`. Isolate the network.
- **Plain MMS is neither encrypted nor authenticated.** The ACSE password travels in clear text. Serve and connect over TLS with [`Server::serve_stream`](https://hupe1980.github.io/iec61850-kit/docs/server/#serve-an-established-tls-connection); certificate policy, handshake limits and write timeouts belong to your application.
- **No role-based access (IEC 62351-8).** Every associated client can write what the model lets a client write and operate every control your `ControlHook` accepts.
- **A routable key authenticates a group, not a sender.** Every holder of the key can send as any publisher.
- Floods that exhaust the network or the host.

## Commands that arrive late

Someone on the path can hold a command back and deliver it hours later, or record it and send it again. By default the server does not notice. Set `ServerConfig::max_command_age` where clients and server have synchronised clocks: an `SBOw` or `Oper` whose time `T` is further from the server's clock than the limit, in either direction, is refused with `TimeLimitOver` before your hook is asked. So is one whose activation time `operTm` passed longer ago than the limit. Without a limit, an `operTm` in the past runs at once.

What holds when a clock is wrong:

- **A clock that says so** (failed or not synchronised, in the command's `T` or in your server's `Clock`): every select and operate is refused. The protection fails closed, so an outage of time synchronisation also stops remote control.
- **A clock that is wrong and does not know it**: honest commands are refused once the error exceeds the limit. An old command passes if the error happens to cancel its age, so protect the time source as well.
- **`SystemClock` always claims to be synchronised.** If the host can lose synchronisation, implement `Clock` over what `chrony` or `ptp4l` reports.
- **A command repeated within the limit is not detected** by its age, and `T` is not authenticated: whoever can change a command can also change its time. Only TLS prevents both.
- A bare `SBO` select carries no time; the `Oper` after it does. A late `Cancel` is honoured, because it only withdraws what its own association selected or started.
