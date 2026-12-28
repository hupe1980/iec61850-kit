# Interop peers

The stacks this crate is tested against, and where each deviates from IEC 61850 or from its own
documentation. The results per peer are in the
[verification guide](https://hupe1980.github.io/iec61850-kit/docs/verification/#five-other-stacks-in-both-roles).

| Peer | Version | `tests/interop.rs` (built here) | `tests/interop_fabric.rs` ([iec61850-interop](https://github.com/otfabric/iec61850-interop) v1.8.1 images) |
|---|---|---|---|
| libiec61850 (C) | 1.6.3 | `libiec61850/Dockerfile` | yes |
| IEC61850bean (Java) | 1.9.0 | `iec61850bean/Dockerfile` | yes |
| csp0924 `iec61850-*` (Rust) | 0.4.0; the image has 1 commit more | `csp0924/Dockerfile` | yes |
| dscsystems go-iec61850 (Go) | 0.12.0 | no | yes |
| cB-Sigma iec61850 and iec61850-sim (Go) | 0.1.0 | no | yes |

## Known deviations

When a scenario fails, find out which side is wrong. Fix this crate, or add the peer's deviation
here with the evidence and what the test does about it.

| Peer | Where | What it does | What the test does |
|---|---|---|---|
| IEC61850bean | server, `Identify` | Sends neither a response nor a reject, so a client waits for its timeout. | Does not call it. |
| IEC61850bean | server, `SBOw` | Lists it in the namespace and refuses the write with `object-access-unsupported`. | Asserts the refusal. |
| IEC61850bean | server, `Conclude` | Cannot decode it: its BER reader fails on an empty element at the end of a PDU (`BerAny.decode`). The release ends with the connection. | Asserts it (`concludes: false`). |
| IEC61850bean | server, a report block whose client left | Frees the block but leaves `RptEna` true, which only an owner may clear. | Takes the block over; the client reserves it and tries again. |
| IEC61850bean | server, `OptFlds` | Checks the stored value instead of the written one, so after a write that names a field it lacks, every later write is refused. | Leaves `OptFlds` alone the second time. |
| libiec61850 | SV publisher example | Sends to the GOOSE default address `01-0C-CD-01-00-01`, outside the SV range. | Joins that group with `--group`. |
| libiec61850 | GOOSE examples | Its SCL file says `APPID` `1000`, which is hexadecimal; its programs use decimal 1000 (`03E8`). | Engineers the block at `03E8`. |
| libiec61850 | log control block | Names the cursor `OldEntr`/`NewEntr`; IEC 61850-7-2 says `OldEnt`/`NewEnt`. | The client asks for both. |
| libiec61850 before 1.6.3 | R-GOOSE and R-SV | Counts the APDU length field's own two octets when it sends and not when it reads. | The receiver reads both forms. |
| libiec61850, dscsystems | R-GOOSE and R-SV | Fill the session header's length indicators differently; the example in IEC TR 61850-90-5 Annex G allows both. | The receiver does not rely on them. |
| csp0924 | server | Registers report control blocks and controls in code, not from the SCL file. | `tests/interop.rs` covers directories, reads and type discovery only. |
