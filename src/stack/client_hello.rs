//! Reading the server name from the first bytes of a TLS connection,
//! without terminating TLS: the records that carry a ClientHello, which may
//! arrive in pieces and span several records.

use std::fmt;

/// The most bytes read for a ClientHello, record headers included. Real
/// ClientHellos, post-quantum key shares and Encrypted Client Hello
/// included, take a few kilobytes.
pub const MAX_HELLO: usize = 16 * 1024;

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const MAX_FRAGMENT: usize = 1 << 14;
const SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// What the bytes so far hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// The start of a ClientHello; more bytes are needed.
    Partial,
    /// A whole ClientHello, with its `host_name` when it names one. Under
    /// Encrypted Client Hello this is the outer, public name.
    Complete { server_name: Option<Vec<u8>> },
}

/// Why the bytes cannot be a ClientHello the proxy routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The first record is not a TLS handshake record.
    NotTls,
    /// A handshake record that does not hold a well-formed ClientHello.
    Malformed(&'static str),
    /// No whole ClientHello within [`MAX_HELLO`] bytes.
    TooLarge,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Refusal::NotTls => f.write_str("not TLS"),
            Refusal::Malformed(why) => write!(f, "a malformed ClientHello: {why}"),
            Refusal::TooLarge => write!(f, "no ClientHello within {MAX_HELLO} bytes"),
        }
    }
}

/// A cursor over a byte slice whose reads fail past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        if self.0.len() < n {
            return Err(Refusal::Malformed("a length runs past its end"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Refusal> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Refusal> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// A vector with a `width`-byte length prefix, as a reader of its own.
    fn vector(&mut self, width: usize) -> Result<Reader<'a>, Refusal> {
        let len = match width {
            1 => usize::from(self.u8()?),
            _ => usize::from(self.u16()?),
        };
        Ok(Reader(self.take(len)?))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Reads `bytes`, everything received so far, as a ClientHello: its
/// records' fragments are joined and parsed once whole. Bytes after the
/// ClientHello, such as early data, are left for the server.
// [spec:ars:req:stack.network.tls]
pub fn parse(bytes: &[u8]) -> Result<Hello, Refusal> {
    let mut handshake = Vec::new();
    let mut at = 0;
    loop {
        let header = &bytes[at..bytes.len().min(at + 5)];
        if header.first().is_some_and(|&t| t != HANDSHAKE) {
            return Err(if at == 0 {
                Refusal::NotTls
            } else {
                Refusal::Malformed("another record before the ClientHello ended")
            });
        }
        if header.get(1).is_some_and(|&major| major != 3) {
            return Err(Refusal::NotTls);
        }
        if header.len() < 5 {
            return partial(bytes);
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len == 0 || len > MAX_FRAGMENT {
            return Err(Refusal::Malformed(
                "a record of no bytes or more than 16 KiB",
            ));
        }
        if at + 5 + len > MAX_HELLO {
            return Err(Refusal::TooLarge);
        }
        let end = bytes.len().min(at + 5 + len);
        handshake.extend_from_slice(&bytes[at + 5..end]);
        if end < at + 5 + len {
            check_header(&handshake)?;
            return partial(bytes);
        }
        at = end;
        if let Some(hello) = whole_message(&handshake)? {
            return Ok(Hello::Complete {
                server_name: server_name(hello)?,
            });
        }
    }
}

fn partial(bytes: &[u8]) -> Result<Hello, Refusal> {
    if bytes.len() >= MAX_HELLO {
        return Err(Refusal::TooLarge);
    }
    Ok(Hello::Partial)
}

/// Refuses handshake bytes that begin anything but a ClientHello, or one
/// longer than [`MAX_HELLO`], as soon as they show it.
fn check_header(handshake: &[u8]) -> Result<(), Refusal> {
    if handshake.first().is_some_and(|&t| t != CLIENT_HELLO) {
        return Err(Refusal::Malformed(
            "the first handshake message is not a ClientHello",
        ));
    }
    if let [_, a, b, c, ..] = *handshake {
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        if 4 + len > MAX_HELLO {
            return Err(Refusal::TooLarge);
        }
    }
    Ok(())
}

/// The ClientHello's body once the handshake bytes hold all of it.
fn whole_message(handshake: &[u8]) -> Result<Option<&[u8]>, Refusal> {
    check_header(handshake)?;
    let [_, a, b, c, ..] = *handshake else {
        return Ok(None);
    };
    let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
    Ok(handshake.get(4..4 + len))
}

/// The ClientHello's `host_name`: the one in its `server_name` extension,
/// or none without one. An extension twice, or a `server_name` that is
/// empty or names two hosts, is malformed, so that no server can read a
/// name other than the one the proxy routed by.
fn server_name(body: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
    let mut hello = Reader(body);
    hello.take(2 + 32)?;
    let session_id = hello.vector(1)?;
    if session_id.0.len() > 32 {
        return Err(Refusal::Malformed("a session id longer than 32 bytes"));
    }
    let suites = hello.vector(2)?;
    if suites.is_empty() || suites.0.len() % 2 != 0 {
        return Err(Refusal::Malformed("no cipher suites"));
    }
    if hello.vector(1)?.is_empty() {
        return Err(Refusal::Malformed("no compression methods"));
    }
    if hello.is_empty() {
        return Ok(None);
    }
    let mut extensions = hello.vector(2)?;
    if !hello.is_empty() {
        return Err(Refusal::Malformed("bytes after the extensions"));
    }
    let mut seen = Vec::new();
    let mut name = None;
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector(2)?;
        if seen.contains(&kind) {
            return Err(Refusal::Malformed("an extension twice"));
        }
        seen.push(kind);
        if kind == SERVER_NAME {
            name = Some(host_name(data)?);
        }
    }
    Ok(name.flatten())
}

fn host_name(mut data: Reader) -> Result<Option<Vec<u8>>, Refusal> {
    let mut list = data.vector(2)?;
    if !data.is_empty() || list.is_empty() {
        return Err(Refusal::Malformed(
            "a server_name extension that is not one list",
        ));
    }
    let mut host = None;
    while !list.is_empty() {
        let kind = list.u8()?;
        let name = list.vector(2)?;
        if kind != HOST_NAME {
            continue;
        }
        if host.is_some() || name.is_empty() {
            return Err(Refusal::Malformed("two host names, or an empty one"));
        }
        host = Some(name.0.to_vec());
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::{EchConfig, EchMode};
    use rustls::crypto::aws_lc_rs::{self, hpke};
    use rustls::pki_types::{EchConfigListBytes, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore};

    use super::*;
    use crate::stack::testing::Rng;

    /// The first flight of a rustls client for `name`, offering `alpn`.
    fn rustls_hello(name: &str, alpn: &[u8], ech: Option<EchMode>) -> Vec<u8> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider);
        let builder = match ech {
            Some(mode) => builder.with_ech(mode).unwrap(),
            None => builder.with_safe_default_protocol_versions().unwrap(),
        };
        let mut config = builder
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let name = ServerName::try_from(name.to_string()).unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut out = vec![];
        client.write_tls(&mut out).unwrap();
        out
    }

    /// An ECHConfigList of one X25519 configuration whose public name is
    /// `public_name`, as a server would publish in DNS.
    fn ech_config(public_name: &str) -> EchConfig {
        let suite = hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (public_key, _) = rustls::crypto::hpke::Hpke::generate_key_pair(suite).unwrap();
        let mut contents = vec![7, 0x00, 0x20];
        contents.extend((public_key.0.len() as u16).to_be_bytes());
        contents.extend(&public_key.0);
        contents.extend([0, 4, 0, 1, 0, 1, 64]);
        contents.push(public_name.len() as u8);
        contents.extend(public_name.as_bytes());
        contents.extend([0, 0]);
        let mut config = vec![0xfe, 0x0d];
        config.extend((contents.len() as u16).to_be_bytes());
        config.extend(contents);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend(config);
        EchConfig::new(EchConfigListBytes::from(list), hpke::ALL_SUPPORTED_SUITES).unwrap()
    }

    fn named(name: &[u8]) -> Hello {
        Hello::Complete {
            server_name: Some(name.to_vec()),
        }
    }

    /// The handshake message inside the records of `flight`.
    fn message(flight: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        let mut at = 0;
        while at + 5 <= flight.len() && flight[at] == HANDSHAKE {
            let len = usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
            out.extend(&flight[at + 5..at + 5 + len]);
            at += 5 + len;
        }
        out
    }

    /// `message` split into records of the sizes `size` gives.
    fn records(message: &[u8], mut size: impl FnMut() -> usize) -> Vec<u8> {
        let mut out = vec![];
        let mut rest = message;
        while !rest.is_empty() {
            let (chunk, after) = rest.split_at(size().clamp(1, MAX_FRAGMENT).min(rest.len()));
            out.extend([HANDSHAKE, 3, 1]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
            rest = after;
        }
        out
    }

    /// A ClientHello message with `extensions`, each (type, data).
    fn hello_with(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0x5a; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        if !extensions.is_empty() {
            let mut all = vec![];
            for (kind, data) in extensions {
                all.extend(kind.to_be_bytes());
                all.extend((data.len() as u16).to_be_bytes());
                all.extend(data);
            }
            body.extend((all.len() as u16).to_be_bytes());
            body.extend(all);
        }
        let mut message = vec![CLIENT_HELLO];
        message.extend(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend(body);
        message
    }

    /// A `server_name` extension's data naming each of `names` as host_name.
    fn sni(names: &[&[u8]]) -> Vec<u8> {
        let mut list = vec![];
        for name in names {
            list.push(HOST_NAME);
            list.extend((name.len() as u16).to_be_bytes());
            list.extend(*name);
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend(list);
        data
    }

    fn one_record(message: &[u8]) -> Vec<u8> {
        let mut out = vec![HANDSHAKE, 3, 1];
        out.extend((message.len() as u16).to_be_bytes());
        out.extend(message);
        out
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn real_client_hellos_give_their_server_name() {
        let flight = rustls_hello("relay.ci.example.com", b"acme-tls/1", None);
        assert_eq!(parse(&flight), Ok(named(b"relay.ci.example.com")));
        // Post-quantum key shares make it over a kilobyte.
        assert!(flight.len() > 1024, "{}", flight.len());
        let mut with_early_data = flight.clone();
        with_early_data.extend([23, 3, 3, 0, 2, 0xaa, 0xbb]);
        assert_eq!(parse(&with_early_data), Ok(named(b"relay.ci.example.com")));
        let upper = rustls_hello("CI.Example.COM", b"h2", None);
        let Ok(Hello::Complete {
            server_name: Some(name),
        }) = parse(&upper)
        else {
            panic!("no name in {upper:?}");
        };
        assert!(name.eq_ignore_ascii_case(b"ci.example.com"), "{name:?}");
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn ech_routes_by_the_outer_public_name() {
        let mode = EchMode::Enable(ech_config("public.example.com"));
        let flight = rustls_hello("secret.example.com", b"h2", Some(mode));
        assert_eq!(parse(&flight), Ok(named(b"public.example.com")));
        let hidden = b"secret.example.com";
        assert!(!flight.windows(hidden.len()).any(|w| w == hidden));
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn a_hello_in_pieces_is_partial_until_whole() {
        let mut rng = Rng::new(29);
        let hello = message(&rustls_hello("ci.example.com", b"acme-tls/1", None));
        for round in 0..300 {
            let max = [1, 7, 100, 16384][round % 4];
            let flight = records(&hello, || 1 + rng.below(max) as usize);
            assert_eq!(parse(&flight), Ok(named(b"ci.example.com")), "{max}");
            let mut cut = 0;
            while cut < flight.len() {
                assert_eq!(parse(&flight[..cut]), Ok(Hello::Partial), "{max} {cut}");
                cut += 1 + rng.below(40) as usize;
            }
        }
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn hellos_without_a_name_route_to_the_default() {
        let none = Ok(Hello::Complete { server_name: None });
        assert_eq!(parse(&one_record(&hello_with(&[]))), none);
        assert_eq!(
            parse(&one_record(&hello_with(&[(16, vec![0, 3, 2, b'h', b'2'])]))),
            none
        );
        let other_type = vec![0, 4, 7, 0, 1, b'x'];
        assert_eq!(parse(&one_record(&hello_with(&[(0, other_type)]))), none);
        let ip = sni(&[b"192.0.2.1"]);
        assert_eq!(
            parse(&one_record(&hello_with(&[(0, ip)]))),
            Ok(named(b"192.0.2.1"))
        );
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn what_is_not_a_client_hello_is_refused() {
        let not_tls: [&[u8]; 5] = [
            b"GET / HTTP/1.1\r\n",
            b"\x80\x2e\x01\x03\x01",
            b"SSH-2.0-OpenSSH_9.9\r\n",
            b"\x16\x02\x01\x00\x05",
            b"\x17\x03\x03\x00\x05hello",
        ];
        for bytes in not_tls {
            assert_eq!(parse(bytes), Err(Refusal::NotTls), "{bytes:?}");
            if bytes[0] != HANDSHAKE {
                assert_eq!(parse(&bytes[..1]), Err(Refusal::NotTls), "{bytes:?}");
            }
        }
        let good = hello_with(&[(0, sni(&[b"a.example"]))]);
        let mut server_hello = good.clone();
        server_hello[0] = 2;
        let two = hello_with(&[(0, sni(&[b"a.example", b"b.example"]))]);
        let twice = hello_with(&[(0, sni(&[b"a.example"])), (0, sni(&[b"b.example"]))]);
        let empty = hello_with(&[(0, vec![])]);
        let empty_name = hello_with(&[(0, sni(&[b""]))]);
        let mut long_session = good.clone();
        long_session[4 + 34] = 33;
        let relength = |mut m: Vec<u8>| {
            let len = ((m.len() - 4) as u32).to_be_bytes();
            m[1..4].copy_from_slice(&len[1..]);
            m
        };
        let truncated = relength(good[..good.len() - 3].to_vec());
        let mut trailing = good.clone();
        trailing.push(0);
        let trailing = relength(trailing);
        for (what, message) in [
            ("server hello", server_hello),
            ("two host names", two),
            ("server_name twice", twice),
            ("empty server_name", empty),
            ("empty host name", empty_name),
            ("long session id", long_session),
            ("truncated", truncated),
            ("trailing bytes", trailing),
        ] {
            assert!(
                matches!(parse(&one_record(&message)), Err(Refusal::Malformed(_))),
                "{what}"
            );
        }
        let mut then_data = one_record(&good[..10]);
        then_data.extend([23, 3, 3, 0, 1, 0]);
        assert!(matches!(parse(&then_data), Err(Refusal::Malformed(_))));
        assert!(matches!(
            parse(&[22, 3, 1, 0, 0]),
            Err(Refusal::Malformed(_))
        ));
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn hellos_past_sixteen_kib_are_refused() {
        let padded = |pad: usize| hello_with(&[(0, sni(&[b"a.example"])), (21, vec![0; pad])]);
        let fits = records(&padded(15_000), || 8_000);
        assert!(fits.len() < MAX_HELLO);
        assert_eq!(parse(&fits), Ok(named(b"a.example")));
        let big = records(&padded(17_000), || MAX_FRAGMENT);
        assert_eq!(parse(&big), Err(Refusal::TooLarge));
        assert_eq!(
            parse(&big[..9]),
            Err(Refusal::TooLarge),
            "the length says so"
        );
        let mut server_hello = fits.clone();
        server_hello[5] = 2;
        assert!(matches!(
            parse(&server_hello[..6]),
            Err(Refusal::Malformed(_))
        ));
        // One byte a record: the headers alone outgrow the bound.
        let tiny = records(&padded(4_000), || 1);
        assert_eq!(parse(&tiny[..MAX_HELLO]), Err(Refusal::TooLarge));
        assert_eq!(parse(&tiny[..MAX_HELLO - 1]), Ok(Hello::Partial));
    }
}
