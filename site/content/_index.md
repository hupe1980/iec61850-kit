+++
title = "iec61850-kit — IEC 61850 library for Rust"
description = "Open-source IEC 61850 in Rust: GOOSE, Sampled Values, R-GOOSE, an MMS client and server, SCL files and an IED simulator. MIT or Apache-2.0."
template = "index.html"

[extra]
hero_code = """
```rust
use iec61850_kit::client::Client;

let mut client = Client::connect("127.0.0.1:8102")?;
for device in client.server_directory()? {
    println!("{device}");
}
client.release()?;
```
"""

[[extra.faq]]
q = "What is iec61850-kit?"
a = "An open-source Rust library and command-line tool for IEC 61850. It publishes and subscribes to GOOSE and Sampled Values, talks MMS as a client or a server, and loads, validates and edits SCL files."

[[extra.faq]]
q = "Can I simulate an IED without hardware?"
a = "Yes. `ied sim relay.icd` serves any ICD, CID or SCD file as an IED over MMS, and `ied mu` generates a merging unit's Sampled Values stream."

[[extra.faq]]
q = "Which other IEC 61850 stacks is it tested with?"
a = "CI runs it against libiec61850, IEC61850bean, dscsystems go-iec61850, csp0924's Rust crates and cB-Sigma's Go stack, and checks its frames with Wireshark. It has no IEC conformance certificate."

[[extra.faq]]
q = "Does it support routable GOOSE and Sampled Values?"
a = "Yes. The `routable` feature carries both over UDP (R-GOOSE and R-SV, IEC TR 61850-90-5), authenticated with HMAC-SHA256. Your application supplies the keys; GDOI and encryption are not implemented."

[[extra.faq]]
q = "Does it support IEC 61400-25 wind turbines?"
a = "Yes. IEC 61400-25-4 maps the wind power plant model onto MMS, so the server serves a wind farm from its SCL file. The `wind_farm` example curtails three turbines with an active-power setpoint."

[[extra.faq]]
q = "Is the traffic authenticated or encrypted?"
a = "GOOSE and Sampled Values on Ethernet are not authenticated; subscribers check for replay. Routable messages carry an HMAC. MMS supports ACSE passwords and runs over the TLS connection your application provides."

[[extra.faq]]
q = "Does it run on a microcontroller?"
a = "The protocol cores build with `no_std` and an allocator; CI builds them for `thumbv7em-none-eabihf`. Files, sockets and the blocking client and server need `std`."

[[extra.faq]]
q = "Can I use it in a commercial product?"
a = "Yes. It is licensed under MIT or Apache-2.0, at your choice."
+++

<section class="band soft">
<div class="wrap">

## Work with an engineering file

Load the IED model from an ICD, CID or SCD file. Use it to configure a server, resolve a
subscriber’s inputs or decode the named channels in a sampled-value stream.
[SCL guide](@/docs/scl.md) · [Server guide](@/docs/server.md)

```sh
ied scl validate relay.icd
ied sim relay.icd
```

</div>
</section>

<section class="band">
<div class="wrap">

## Inspect a capture

```sh
ied goose sniff bay.pcap
ied sv monitor stream.pcap --scd bay.scd
ied mms sniff station.pcap
```

The same GOOSE and Sampled Values subscribers accept live Ethernet frames with the `net`
feature. [CLI reference](@/docs/cli.md)

</div>
</section>

<section class="band soft">
<div class="wrap">

## Read station data

Browse logical devices, read measurements, receive reports and read fixed-start daily FSCH
schedules. Use the blocking MMS client or drive a tariff read on an existing async association.
[MMS guide](@/docs/mms.md) · [Tariff schedules](@/docs/mms.md#daily-grid-tariffs)

</div>
</section>

<section class="band">
<div class="wrap">

## Serve a wind farm

IEC 61400-25 wind turbines speak the same MMS. Serve three turbines and a plant controller from
one SCL file and curtail them with an active-power setpoint.
[Wind farms](@/docs/server.md#wind-farms-iec-61400-25)

```sh
cargo run --example wind_farm
```

</div>
</section>
