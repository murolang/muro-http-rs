//! The RFC 6455 section 4 opening handshake, server side.
//!
//! Whether a request is a valid upgrade is decided by the emitted
//! `ws/upgrade.muro` book ([`crate::protocol::ws_upgrade`]): method,
//! version, the `Upgrade` and `Connection` token lists, `Host`, one
//! `Sec-WebSocket-Version: 13`, and one 16-byte base64
//! `Sec-WebSocket-Key`. The host gathers the header values, computes
//! `Sec-WebSocket-Accept` (SHA-1 and base64), and renders the response.

use super::sha1::{base64_encode, sha1};
#[cfg(test)]
use crate::handler::Header;
use crate::handler::{Request, Response};
use crate::muro_rt::muro__slice_of;
use crate::protocol::ws_upgrade::{self as book, Upgrade};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Optional whitespace (RFC 9110 5.6.3), as the book reads it.
fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// `Sec-WebSocket-Accept` for a client's `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut s = trim_ows(key).as_bytes().to_vec();
    s.extend_from_slice(GUID.as_bytes());
    base64_encode(&sha1(&s))
}

fn header_values<'a>(req: &'a Request, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    req.headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// Every line of a field, joined with `,` (RFC 9110 5.3), and how many
/// lines there were.
fn joined(req: &Request, name: &str) -> (String, u64) {
    let mut out = String::new();
    let mut n = 0u64;
    for v in header_values(req, name) {
        if n > 0 {
            out.push(',');
        }
        out.push_str(v);
        n += 1;
    }
    (out, n)
}

/// Does this request ask for a WebSocket upgrade (`Upgrade` lists
/// `websocket`)? The book's `isUpgrade`.
pub fn is_upgrade(req: &Request) -> bool {
    let (upgrade, _) = joined(req, "upgrade");
    book::isUpgrade(muro__slice_of(upgrade.as_bytes()))
}

/// The subprotocols the client offered, in order.
pub fn offered_protocols(req: &Request) -> Vec<String> {
    header_values(req, "sec-websocket-protocol")
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The book's verdict on an upgrade request.
pub fn verdict(req: &Request) -> Upgrade {
    let (upgrade, _) = joined(req, "upgrade");
    let (connection, _) = joined(req, "connection");
    let (host, _) = joined(req, "host");
    let (version, n_version) = joined(req, "sec-websocket-version");
    let (key, n_key) = joined(req, "sec-websocket-key");
    book::upgradeCheck(
        muro__slice_of(req.method.as_bytes()),
        muro__slice_of(req.version.as_bytes()),
        muro__slice_of(upgrade.as_bytes()),
        muro__slice_of(connection.as_bytes()),
        muro__slice_of(host.as_bytes()),
        muro__slice_of(version.as_bytes()),
        n_version,
        muro__slice_of(key.as_bytes()),
        n_key,
    )
}

fn refuse(status: u16, why: &str) -> Response {
    let mut r = Response::text(status, format!("{why}\n"));
    r.close = true;
    r
}

/// Validate an upgrade request (RFC 6455 4.2.1) and return the
/// `Sec-WebSocket-Accept` value, or the response that refuses it.
pub fn validate(req: &Request) -> Result<String, Response> {
    let v = verdict(req);
    let status = u16::try_from(book::upgradeStatus(v)).unwrap_or(400);
    let why = match v {
        Upgrade::upOk => {
            // The book checked there is exactly one key line.
            let key = header_values(req, "sec-websocket-key").next().unwrap_or("");
            return Ok(accept_key(key));
        }
        Upgrade::upMethod => {
            return Err(refuse(status, "websocket upgrade must be GET").with_header("allow", "GET"));
        }
        Upgrade::upVersion => "websocket upgrade needs HTTP/1.1",
        Upgrade::upUpgrade => "missing Upgrade: websocket",
        Upgrade::upConnection => "missing Connection: Upgrade",
        Upgrade::upHost => "missing Host",
        Upgrade::upWsVersion => {
            return Err(refuse(status, "unsupported Sec-WebSocket-Version")
                .with_header("sec-websocket-version", "13"));
        }
        Upgrade::upKey => "Sec-WebSocket-Key must be 16 base64-encoded bytes",
    };
    Err(refuse(status, why))
}

/// The `101 Switching Protocols` response head.
pub fn switching_protocols(accept: &str, protocol: Option<&str>, date: &str) -> Vec<u8> {
    let mut s = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
    );
    s.push_str("Sec-WebSocket-Accept: ");
    s.push_str(accept);
    s.push_str("\r\n");
    if let Some(p) = protocol {
        s.push_str("Sec-WebSocket-Protocol: ");
        s.push_str(p);
        s.push_str("\r\n");
    }
    s.push_str("Date: ");
    s.push_str(date);
    s.push_str("\r\n\r\n");
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_accept_example() {
        // RFC 6455 1.3.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    fn upgrade_req(extra: &[(&str, &str)]) -> Request {
        let mut headers = vec![
            Header::new("Host", "t"),
            Header::new("Connection", "Upgrade"),
            Header::new("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            Header::new("Sec-WebSocket-Version", "13"),
        ];
        headers.extend(extra.iter().map(|(n, v)| Header::new(*n, *v)));
        Request {
            method: "GET".into(),
            target: "/".into(),
            path: "/".into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            scheme: "http".into(),
            headers,
            body: Vec::new(),
            peer: None,
            stream_id: 0,
        }
    }

    #[test]
    fn validate_requires_upgrade_websocket() {
        let ok = validate(&upgrade_req(&[("Upgrade", "WebSocket")]));
        assert_eq!(ok.unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert!(validate(&upgrade_req(&[("Upgrade", "h2c, websocket")])).is_ok());
        for extra in [
            &[][..],
            &[("Upgrade", "h2c")][..],
            &[("Upgrade", "websockets")][..],
            &[("Upgrade", "")][..],
        ] {
            let err = validate(&upgrade_req(extra)).unwrap_err();
            assert_eq!(err.status, 400, "{extra:?}");
            assert!(err.close);
        }
    }

    #[test]
    fn verdicts() {
        assert_eq!(
            verdict(&upgrade_req(&[("Upgrade", "websocket")])),
            Upgrade::upOk
        );
        let mut r = upgrade_req(&[("Upgrade", "websocket")]);
        r.method = "POST".into();
        assert_eq!(verdict(&r), Upgrade::upMethod);
        let r = upgrade_req(&[("Upgrade", "websocket"), ("Sec-WebSocket-Version", "13")]);
        assert_eq!(verdict(&r), Upgrade::upWsVersion);
        assert_eq!(validate(&r).unwrap_err().status, 426);
        let r = upgrade_req(&[("Upgrade", "websocket"), ("Sec-WebSocket-Key", "x")]);
        assert_eq!(verdict(&r), Upgrade::upKey);
        let mut r = upgrade_req(&[("Upgrade", "websocket")]);
        r.headers
            .retain(|h| !h.name.eq_ignore_ascii_case("connection"));
        r.headers.push(Header::new("Connection", "keep-alive"));
        r.headers.push(Header::new("Connection", "Upgrade"));
        assert_eq!(verdict(&r), Upgrade::upOk);
    }
}
