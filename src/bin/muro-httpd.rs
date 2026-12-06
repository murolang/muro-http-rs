//! A small HTTP/1.1 + HTTP/2 server that answers `hello\n`.

use std::path::PathBuf;
use std::process::ExitCode;

use muro_http::{Config, MAX_STREAMS, Response, TlsConfig, recycling, serve};

/// An HTTP/2 stream limit: a whole number from 1 through `MAX_STREAMS`.
fn parse_streams(v: &str) -> Option<i32> {
    v.parse().ok().filter(|n| (1..=MAX_STREAMS).contains(n))
}

// Connections run on the server worker threads; main only waits on them.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut cfg = Config::default();
    let mut cert = None::<PathBuf>;
    let mut key = None::<PathBuf>;
    if let Ok(v) = std::env::var("MURO_HTTP_H2_MAX_STREAMS") {
        match parse_streams(&v) {
            Some(n) => cfg.max_streams = n,
            None => {
                eprintln!("muro-httpd: bad MURO_HTTP_H2_MAX_STREAMS {v}");
                return ExitCode::from(2);
            }
        }
    }
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                if let Some(v) = args.next() {
                    cfg.bind = v;
                }
            }
            "--port" => {
                if let Some(v) = args.next() {
                    cfg.port = v.parse().unwrap_or(cfg.port);
                }
            }
            "--idle-ms" => {
                if let Some(v) = args.next() {
                    cfg.idle_ms = v.parse().unwrap_or(cfg.idle_ms);
                }
            }
            "--max-body" => {
                if let Some(v) = args.next() {
                    cfg.max_body = v.parse().unwrap_or(cfg.max_body);
                }
            }
            "--h2-max-streams" => match args.next() {
                Some(v) => match parse_streams(&v) {
                    Some(n) => cfg.max_streams = n,
                    None => {
                        eprintln!("muro-httpd: bad --h2-max-streams {v}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("muro-httpd: --h2-max-streams needs a value");
                    return ExitCode::from(2);
                }
            },
            "--workers" => {
                if let Some(v) = args.next() {
                    cfg.workers = v.parse().unwrap_or(cfg.workers);
                }
            }
            "--no-http2" => cfg.http2 = false,
            "--tls-cert" => cert = args.next().map(PathBuf::from),
            "--tls-key" => key = args.next().map(PathBuf::from),
            "--help" => {
                eprintln!(
                    "muro-httpd [--bind HOST] [--port N] [--idle-ms N] [--max-body N]\n    [--h2-max-streams N] [--workers N] [--no-http2]\n    [--tls-cert PEM] [--tls-key PEM]\n\n--h2-max-streams N  HTTP/2 concurrent streams, 1 through 256 (default 100);\n    also MURO_HTTP_H2_MAX_STREAMS"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
        }
    }
    match (cert, key) {
        (Some(c), Some(k)) => match muro_http::ServerTls::from_pem_files(&c, &k) {
            Ok(tls) => cfg.tls = Some(TlsConfig { inner: tls }),
            Err(e) => {
                eprintln!("tls: {e}");
                return ExitCode::from(1);
            }
        },
        (None, None) => {}
        _ => {
            eprintln!("--tls-cert and --tls-key must be passed together");
            return ExitCode::from(2);
        }
    }
    if let Err(e) = serve(cfg, recycling(hello)).await {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn hello(req: &mut muro_http::Request) -> Response {
    if req.path == "/health" || req.path == "/" || req.path.is_empty() {
        Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
    } else if req.method.eq_ignore_ascii_case("POST") {
        Response::new(200, std::mem::take(&mut req.body))
            .with_header("content-type", "application/octet-stream")
    } else {
        Response::bytes(404, "text/plain; charset=utf-8", b"not found\n")
    }
}
