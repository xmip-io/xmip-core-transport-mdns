//! Both ends of one mDNS exchange on this machine (ADR-0051): a browser at
//! an ephemeral local port, and a responder that announces a service to it
//! and holds the Stream. mDNS says what a device offers rather than what it
//! sends, and a Stream arrives as what it says it in: the browser queries
//! for the Stream chunk by chunk, each the instance `chunk-N` of one
//! service type, and the responder answers each query with that instance's
//! records, its TXT strings [`STRING`] bytes in hex each; a query past the
//! end is answered with no strings, and that closes it. Every chunk is
//! asked for: announcing them unasked lost the tail of a mebibyte on
//! loopback (2026-09-09), because nobody acknowledges an announcement and
//! the socket buffer was the only flow control there was.

use std::net::UdpSocket;

use codec::hex;
use transport::ArrivalIdentity;
use transport::arrived::next_arrival;
use transport::bound::{Bound, Reading};
use transport::destination::peer_of;
use transport::error::{Result, classify, protocol_error};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::socket;
use transport::{Configured, Taken};

use crate::message::{self, MAX_MESSAGE};
use crate::{MdnsTransport, Service, TTL};
use dns::message::Message;

/// What one TXT string carries: twice this in hex fits the 255 bytes a
/// string holds.
const STRING: usize = 125;
/// What one response carries: this many strings and the three records
/// stay inside the message mDNS sends.
const CHUNK: usize = STRING * 32;
/// The service type every chunk is an instance of, instance `chunk-N`.
const KIND: &str = "_xmip._udp";
/// The instance the responder announces itself as.
const INSTANCE: &str = "stream";

impl MdnsTransport {
    /// Both ends on this machine: a browser at an ephemeral local port,
    /// the loopback timeout on both.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0").timing_out_after(LOOPBACK_TIMEOUT)
    }

    /// The service `instance` of [`KIND`] on this host, its TXT being
    /// `txt`.
    fn service(&self, instance: &str, txt: Vec<String>) -> Service {
        Service {
            instance: instance.to_string(),
            kind: KIND.to_string(),
            port: 1,
            txt,
            host: self.host.clone(),
            addresses: self.addresses.clone(),
        }
    }
}

impl Reading for MdnsTransport {
    /// A bound browser waiting for a responder to announce itself.
    ///
    /// Take the announcement, then query the responder that made it for
    /// the Stream, a chunk per query.
    fn take_one(self, socket: &UdpSocket) -> Result<Taken> {
        let announced = next_arrival(
            self.receive_datagram(socket)?,
            "an announcement naming no service",
        )?
        .taken()?;
        let responder = peer_of(
            <MdnsTransport as Configured>::SCHEMES,
            &announced.origin_uri,
        )?;
        let mut bytes = Vec::new();
        for n in 0..usize::MAX {
            let name = format!("chunk-{n}.{KIND}.local.");
            let query = Message::query(name, dns::record::TYPE_ANY);
            socket
                .send_to(&message::encode(&query)?, &responder)
                .map_err(|e| classify("querying", &e))?;
            for arrived in self.receive_datagram(socket)? {
                let arrived = arrived.taken()?;
                if arrived.bytes.is_empty() {
                    let mut taken = Taken::new(announced.origin_uri, bytes);
                    taken.observed = announced.observed;
                    return Ok(taken);
                }
                let text = str::from_utf8(&arrived.bytes).map_err(|refused| {
                    protocol_error(format!("TXT strings that are not text: {refused}"))
                })?;
                for line in text.lines() {
                    bytes.extend(hex::decode(line)?);
                }
            }
        }
        Err(protocol_error("a Stream that never ends"))
    }
}

impl Loopback for MdnsTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::PEER
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Bound::new(self.clone(), self.bind_udp()?)))
    }

    /// A responder announces a service to the browser at `address`, then
    /// answers its queries until one asks past the end.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let (responder, _) = socket::bind_udp("127.0.0.1:0", self.timeout)?;
        let records = self.service(INSTANCE, Vec::new()).records(TTL);
        responder
            .send_to(
                &message::encode(&Message::authoritative(0, records))?,
                address,
            )
            .map_err(|e| classify("announcing", &e))?;
        let chunks = payload.chunks(CHUNK).count();
        let mut buffer = vec![0u8; MAX_MESSAGE];
        loop {
            let (read, peer) = responder
                .recv_from(&mut buffer)
                .map_err(|e| classify("awaiting a query", &e))?;
            let query = dns::message::decode(buffer.get(..read).unwrap_or_default())?;
            let asked = query.questions.first().map_or_default(|q| q.name.as_str());
            let n = chunk_asked(asked)?;
            let txt = payload
                .chunks(CHUNK)
                .nth(n)
                .map_or_default(|chunk| chunk.chunks(STRING).map(hex::encode).collect());
            let records = self.service(&format!("chunk-{n}"), txt).records(TTL);
            let response = Message::authoritative(query.id, records);
            responder
                .send_to(&message::encode(&response)?, peer)
                .map_err(|e| classify("answering a query", &e))?;
            if n >= chunks {
                return Ok(());
            }
        }
    }
}

/// The chunk a query name asks for, `chunk-N.…`, where it asks for one.
fn chunk_asked(name: &str) -> Result<usize> {
    name.strip_prefix("chunk-")
        .and_then(|rest| rest.split('.').next()?.parse().ok())
        .ok_or_else(|| protocol_error(format!("a query for something else: {name:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_query_names_its_chunk_and_an_origin_its_peer() {
        assert_eq!(
            chunk_asked("chunk-12._xmip._udp.local.").expect("asked"),
            12
        );
        assert_matches!(chunk_asked("_ipp._tcp.local."), Err(_));
        assert_eq!(
            peer_of(
                <MdnsTransport as Configured>::SCHEMES,
                "mdns://127.0.0.1:5353/stream._xmip._udp.local?port=1&host=xmip.local."
            )
            .expect("peer"),
            "127.0.0.1:5353"
        );
        assert_matches!(
            peer_of(<MdnsTransport as Configured>::SCHEMES, "mdns:///x"),
            Err(_)
        );
        assert_matches!(
            peer_of(
                <MdnsTransport as Configured>::SCHEMES,
                "http://127.0.0.1:5353/x"
            ),
            Err(_)
        );
    }
}
