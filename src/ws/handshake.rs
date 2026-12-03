//! The RFC 6455 section 4 opening handshake, server side.

use super::sha1::{base64_decode, base64_encode, sha1};
#[cfg(test)]
use crate::handler::Header;
use crate::handler::{Request, Response};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a client's `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut s = key.trim().as_bytes().to_vec();
    s.extend_from_slice(GUID.as_bytes());
    base64_encode(&sha1(&s))
}

fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

fn header_values<'a>(req: &'a Request, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    req.headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// Does this request ask for a WebSocket upgrade (`Upgrade: websocket`)?
pub fn is_upgrade(req: &Request) -> bool {
    header_values(req, "upgrade").any(|v| has_token(v, "websocket"))
}

/// The subprotocols the client offered, in order.
pub fn offered_protocols(req: &Request) -> Vec<String> {
    header_values(req, "sec-websocket-protocol")
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

fn refuse(status: u16, why: &str) -> Response {
    let mut r = Response::text(status, format!("{why}\n"));
    r.close = true;
    r
}

/// Validate an upgrade request (RFC 6455 4.2.1) and return the
/// `Sec-WebSocket-Accept` value, or the response that refuses it.
pub fn validate(req: &Request) -> Result<String, Response> {
    if !req.method.eq_ignore_ascii_case("GET") {
        return Err(refuse(400, "websocket upgrade must be GET").with_header("allow", "GET"));
    }
    if req.version != "HTTP/1.1" {
        return Err(refuse(400, "websocket upgrade needs HTTP/1.1"));
    }
    if !is_upgrade(req) {
        return Err(refuse(400, "missing Upgrade: websocket"));
    }
    if !header_values(req, "connection").any(|v| has_token(v, "upgrade")) {
        return Err(refuse(400, "missing Connection: Upgrade"));
    }
    if req.header("host").is_none_or(|h| h.trim().is_empty()) {
        return Err(refuse(400, "missing Host"));
    }
    let versions: Vec<&str> = header_values(req, "sec-websocket-version").collect();
    if versions.len() != 1 || versions[0].trim() != "13" {
        return Err(refuse(426, "unsupported Sec-WebSocket-Version")
            .with_header("sec-websocket-version", "13"));
    }
    let keys: Vec<&str> = header_values(req, "sec-websocket-key").collect();
    if keys.len() != 1 {
        return Err(refuse(400, "need exactly one Sec-WebSocket-Key"));
    }
    let key = keys[0].trim();
    match base64_decode(key.as_bytes()) {
        Some(raw) if raw.len() == 16 => Ok(accept_key(key)),
        _ => Err(refuse(
            400,
            "Sec-WebSocket-Key must be 16 base64-encoded bytes",
        )),
    }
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
    fn tokens() {
        assert!(has_token("keep-alive, Upgrade", "upgrade"));
        assert!(!has_token("upgrades", "upgrade"));
    }
}
