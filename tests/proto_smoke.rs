//! Smoke tests: call the emitted Rust on real wire bytes. Expected
//! values come from the `evidence` blocks in the muro-http books and
//! RFC 7541 / 9113 vectors.
#![forbid(unsafe_code)]

use muro_http::muro_rt::muro__slice_of;
use muro_http::protocol::{h2, h2sem, hpack, render, request, session};

#[test]
fn h1_classify_and_header_end() {
    use request::*;
    let s = |b: &[u8]| muro__slice_of(b);
    assert_eq!(
        classify(s(b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")),
        classified(statuszdok(), keepzdyes())
    );
    assert_eq!(
        classify(s(b"GET /health HTTP/1.0\r\n\r\n")),
        classified(statuszdok(), keepzdno())
    );
    assert_eq!(
        classify(s(
            b"GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
        )),
        classified(statuszdok(), keepzdno())
    );
    assert_eq!(
        classify(s(
            b"POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nab"
        )),
        classified(statuszdok(), keepzdyes())
    );
    assert_eq!(headerEnd(s(b"GET /health HTTP/1.1\r\n\r\n")), 24);
    assert_eq!(statusOf(s(b"GET /health HT")), statuszdneedzdmore());
}

#[test]
fn h1_render() {
    use render::*;
    let s = |b: &[u8]| muro__slice_of(b);
    let date = b"Sun, 06 Nov 1994 08:49:37 GMT";
    let out = httpRender(
        200,
        s(b"OK"),
        s(date),
        s(b"Content-Type: text/plain; charset=utf-8\r\n"),
        s(b""),
        0,
        0,
    );
    assert_eq!(
        out.as_bytes(),
        &b"HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: keep-alive\r\nContent-Length: 0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"[..]
    );
    let out = httpMalformed(s(date));
    assert_eq!(
        out.as_bytes(),
        &b"HTTP/1.1 400 Bad Request\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: close\r\nContent-Length: 9\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nmalformed"[..]
    );
}

#[test]
fn hpack_integers() {
    use hpack::*;
    let s = |b: &[u8]| muro__slice_of(b);
    let r = decodeInt(s(&[0x0a]), 0, 5);
    assert_eq!((intSt(r), intVal(r), intNext(r)), (0, 10, 1));
    let r = decodeInt(s(&[0x1f, 0x9a, 0x0a]), 0, 5);
    assert_eq!((intSt(r), intVal(r), intNext(r)), (0, 1337, 3));
    let r = decodeInt(s(&[0xff, 0x2a]), 1, 8);
    assert_eq!((intSt(r), intVal(r), intNext(r)), (0, 42, 2));
    let r = decodeInt(s(&[0x1f, 0x9a]), 0, 5);
    assert_ne!(intSt(r), 0);
}

#[test]
fn hpack_huffman_c4() {
    use hpack::*;
    let s = |b: &[u8]| muro__slice_of(b);
    let d = huffDecode(s(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]));
    assert_eq!(d.as_bytes(), b"www.example.com");
    let d = huffDecode(s(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]));
    assert_eq!(d.as_bytes(), b"no-cache");
    let e = huffEncode(s(b"www.example.com"));
    assert_eq!(
        e.as_bytes(),
        &[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
        ]
    );
}

#[test]
fn hpack_fields_c2() {
    use hpack::*;
    let s = |b: &[u8]| muro__slice_of(b);
    let blk = [
        0x40, 0x0a, b'c', b'u', b's', b't', b'o', b'm', b'-', b'k', b'e', b'y', 0x0d, b'c', b'u',
        b's', b't', b'o', b'm', b'-', b'h', b'e', b'a', b'd', b'e', b'r',
    ];
    let f = parseField(s(&blk), 0, 0, 4096, false);
    assert_eq!(fldSt(f), 0);
    assert_eq!(fldName(s(&blk), f).as_bytes(), b"custom-key");
    assert_eq!(fldValueOf(s(&blk), f).as_bytes(), b"custom-header");
    assert_eq!(fldNext(f) as usize, blk.len());
    let f = parseField(s(&[0x82]), 0, 0, 4096, false);
    assert_eq!((fldSt(f), fldIdx(f), fldNext(f)), (0, 2, 1));
    let f = parseField(s(&[0x80]), 0, 0, 4096, false);
    assert_ne!(fldSt(f), 0);
}

#[test]
fn h2_preface_and_frame_header() {
    use h2::*;
    let s = |b: &[u8]| muro__slice_of(b);
    assert_eq!(checkPreface(prefaceBytes()), prefaceOk());
    assert_eq!(checkPreface(s(b"PRI * HTTP/2.0\r\n")), prefacePartial());
    assert_eq!(checkPreface(s(b"GET / HTTP/1.1\r\n")), prefaceBad());
    let f = s(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    assert_eq!(
        (
            hdrLen(f.clone()),
            hdrType(f.clone()),
            hdrFlags(f.clone()),
            hdrSid(f.clone())
        ),
        (0, 4, 0, 0)
    );
    assert_eq!(parseHeader(f), hdr(1, 0, 4, 0, 0, 0));
    let f = s(&[0, 1, 0x23, 1, 5, 0, 0, 0, 1]);
    assert_eq!(
        (
            hdrLen(f.clone()),
            hdrType(f.clone()),
            hdrFlags(f.clone()),
            hdrSid(f)
        ),
        (0x123, 1, 5, 1)
    );
    assert!(roundTrip(0x123, 1, 5, 1));
}

#[test]
fn h2_frame_classification() {
    use h2::*;
    let s = |b: &[u8]| muro__slice_of(b);
    assert_eq!(
        classAtDefault(s(&[0, 0, 0, 4, 0, 0, 0, 0]), roleServer()),
        clsMore()
    );
    assert_eq!(classAtDefault(s(b""), roleServer()), clsMore());
    assert_eq!(
        classAtDefault(s(&[0, 0x40, 0x01, 0, 0, 0, 0, 0, 1]), roleServer()),
        clsStream()
    );
    assert_eq!(
        classAtDefault(s(&[0, 0x40, 0x01, 1, 4, 0, 0, 0, 1]), roleServer()),
        clsConn()
    );
    let v = checkFrame(
        s(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 0xaa]),
        16384,
        roleServer(),
        0,
    );
    assert_eq!(classOf(v), clsConn());
}

#[test]
fn h2sem_request_block_validation() {
    use h2sem::*;
    let s = |b: &[u8]| muro__slice_of(b);
    let ok = b"\x07:method\x03GET\x07:scheme\x05https\x0a:authority\x0bexample.org\x05:path\x01/";
    assert_eq!(blockFault(mRequest(), s(ok)), fOk());
    let ws = b"\x07:method\x07CONNECT\x09:protocol\x09websocket\x0a:authority\x01h";
    assert_ne!(blockFault(mRequest(), s(ws)), fOk());
    let bad = b"\x07:method\x03GET\x07:scheme\x05https\x0aConnection\x05close\x05:path\x01/";
    assert_ne!(blockFault(mRequest(), s(bad)), fOk());
    assert!(!overflows(0, 1));
    assert!(overflows(maxWindow(), 1));
}

#[test]
fn session_conn_typestate() {
    use session::muro__sessions::*;
    let start = Conn::start();
    assert_eq!(Conn::from(Conn::start()).expected(), "choose");
    let s = match start.choose(Pick::Pick0) {
        ConnChoose1Next::Pick0(b) => b,
        ConnChoose1Next::Pick1(_) => unreachable!(),
    };
    let s = match s.branch(Pick::Pick0) {
        ConnBranch1Next::Pick0(r) => r,
        ConnBranch1Next::Pick1(_) => unreachable!(),
    };
    let s = match s.recv(&Piece::PieceReq) {
        ConnRecv1Next::PieceReq(send) => send,
        _ => unreachable!(),
    };
    let s = s.send(&Reply::ReplyOk);
    s.pick1().finish();
}

#[test]
fn slices_are_shared_across_books() {
    // Every book `use`s `crate::muro_rt::*`, so a slice is the same type
    // in hpack and render (and is not re-exported as a public item).
    let a = muro_http::muro_rt::muro__slice_of(b"hello");
    assert_eq!(
        hpack::huffDecode(hpack::huffEncode(a.clone())).as_bytes(),
        b"hello"
    );
    assert_eq!(render::httpCode(200).as_bytes(), b"200");
}

#[test]
fn huff_decode_is_linear_enough() {
    // After #371, concatenation of a uniquely owned buffer is in place.
    let plain = vec![b'a'; 20_000];
    let e = hpack::huffEncode(muro__slice_of(&plain));
    let t = std::time::Instant::now();
    let d = hpack::huffDecode(e);
    assert_eq!(d.as_bytes(), &plain[..]);
    assert!(
        t.elapsed().as_millis() < 500,
        "huffDecode(20k) took {:?}",
        t.elapsed()
    );
}

#[test]
fn host_class_one_host() {
    use request::*;
    let s = |b: &[u8]| muro__slice_of(b);
    // 0 valid and non-empty, 1 empty, 2 not a host.
    assert_eq!(hostClass(s(b"example.com")), 0);
    assert_eq!(hostClass(s(b"example.com:8080")), 0);
    assert_eq!(hostClass(s(b"127.0.0.1")), 0);
    assert_eq!(hostClass(s(b"[::1]")), 0);
    assert_eq!(hostClass(s(b"[::1]:443")), 0);
    assert_eq!(hostClass(s(b"example.com%2Cevil")), 0);
    assert_eq!(hostClass(s(b"")), 1);
    assert_eq!(hostClass(s(b"a,b")), 2);
    assert_eq!(hostClass(s(b"a, b")), 2);
    assert_eq!(hostClass(s(b"a b")), 2);
    assert_eq!(hostClass(s(b"a\tb")), 2);
    assert_eq!(
        statusOf(s(b"GET / HTTP/1.1\r\nHost: a,b\r\n\r\n")),
        statuszdmalformed()
    );
    assert_eq!(
        statusOf(s(b"GET / HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")),
        statuszdok()
    );
}
