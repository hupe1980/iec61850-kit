+++
title = "Documentation"
description = "Guide to iec61850-kit: publish and subscribe to GOOSE and Sampled Values, run an MMS client or server on the station bus, load an IED model from SCL, and drive it all from the ied command line."
sort_by = "weight"
template = "section.html"
page_template = "page.html"
+++

`iec61850-kit` is a Rust library and command line for **IEC 61850**: the **GOOSE** messages
that carry protection signals between IEDs, the **Sampled Values** that carry
instrument-transformer measurements to them, and the **MMS** station bus above both.

These pages are the guide. The per-item API reference lives on
[docs.rs](https://docs.rs/iec61850-kit).

## Where to start

| If you want to | Read |
|---|---|
| Install it, decode a frame, run an example | [Getting started](@/docs/getting-started.md) |
| Understand GOOSE, SV, APPIDs and the process bus | [How GOOSE and Sampled Values work](@/docs/protocols.md) |
| Publish or subscribe to protection signals | [GOOSE](@/docs/goose.md) |
| Build a merging unit, or consume one | [Sampled Values](@/docs/sampled-values.md) |
| Browse, read, report and control over the station bus | [MMS](@/docs/mms.md) |
| Read a daily grid tariff | [FSCH schedules](@/docs/mms.md#daily-grid-tariffs) |
| Serve a model from an SCL file — be the IED | [Server](@/docs/server.md) |
| Serve a wind farm (IEC 61400-25) and curtail it | [Wind farms](@/docs/server.md#wind-farms-iec-61400-25) |
| Configure any of it from an ICD or SCD file | [SCL and the IED model](@/docs/scl.md) |
| Do all of that from a shell | [Command line](@/docs/cli.md) |
| Know what is actually proven, and what is not | [Verification](@/docs/verification.md) |
