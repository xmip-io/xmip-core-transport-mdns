# xmip-core-transport-mdns

mDNS transport: multicast DNS (Domain Name System, RFC 6762) with DNS-SD (DNS-based Service Discovery, RFC 6763) over UDP (User Datagram Protocol), how devices on a link say what they offer without a server. One service instance found is one Stream: its TXT strings, one `key=value` line each, the instance, kind, port and host in the origin, `mdns://peer/Printer._ipp._tcp.local?port=631&host=printer.local.`. A Receive Location takes what the link announces, or asks for a kind first and takes the answers; a Send Location announces a service of its own. The DNS message codec is the dns technology's, and mDNS adds only the size it sends. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Receiving and sending

A Receive Location's address is where it listens: the group
`224.0.0.251:5353` for what the link announces, the socket bound on every
interface and joined to the group, or a unicast address for answers to its
own query. It binds as it is opened (`Configured::listening`) and keeps the
socket (`transport::kept::Kept`), so a datagram that arrives between two
receives waits in its buffer for the next.

A Send Location's target is its whole address (`Configured::own_target`),
`mdns://host:port/<instance>.<kind>.local?port=8080`, read by `net::Target`:
the service it announces, the Stream's lines its TXT strings. A bare
`host:port` names no service and is refused. It sends from one socket per
address family, bound on its first send and kept by the transport and its
clones (`transport::sender::Sender`), so an IPv6 (Internet Protocol version
6) target is reached too.

## Acknowledgement

An announcement is multicast to the link and answered by nobody, so acceptance
is at-most-once there: its responder is never told how the receive cycle ended,
and a crash before the Stream is durable loses it. A Location built browsing a
kind asks before every receive, and taking an answer consumes nothing at the
responder (the next receive asks again and is answered again), so its
acknowledgement waits for the verdict with nothing to do on either. Each
service arrives whole.

## Security

- **The wire.** Clear on receive and on send: UDP multicast on the link,
  nothing protecting it.
- **What it presents.** Nothing: an announcement carries no identity, and
  an mDNS Location naming a secret is refused as its node starts.
- **Not spoken yet.** Nothing: mDNS's standard defines no protection of its
  own (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `mdns`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). It names no setting of the dns technology's, whose messages the code alone reads and writes.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `browsing` | receive | optional | the service kind asked for first, `_ipp._tcp` |
| `host` | send | optional | the announced service's host, in `local.`; else `xmip.local.` |
| `host_address` | send | optional | the IP address announced for the host |
| `timeout` | receive | optional | the wait for a message; unbounded when unset |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
