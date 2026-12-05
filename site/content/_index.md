+++
title = "iec61850-kit — IEC 61850 for Rust"
description = "GOOSE and Sampled Values over Ethernet, an MMS client and server, and SCL model loading and editing. Rust protocol cores support no_std with alloc."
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
q = "Which targets can run the protocol cores?"
a = "GOOSE, Sampled Values and MMS build with `no_std` and an allocator. CI builds them for `thumbv7em-none-eabihf`. File and socket adapters require `std`."

[[extra.faq]]
q = "How is interoperability tested?"
a = "CI checks vendor captures, Wireshark dissection, and exchanges with libiec61850, IEC61850bean and csp0924’s Rust crates. The library has no IEC conformance certificate."

[[extra.faq]]
q = "Does it support IEC 61400-25 wind turbines?"
a = "Yes. IEC 61400-25-4 maps the wind power plant model onto MMS, so the server serves a wind farm from its SCL file. The `wind_farm` example has three turbines and a plant controller, curtailed by a `WAPC` active-power setpoint."

[[extra.faq]]
q = "What security features are available?"
a = "GOOSE subscribers check for replay. MMS supports ACSE passwords and application-managed TLS. Your TLS provider handles certificates and peer verification."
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
