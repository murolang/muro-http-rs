//! RFC 6455 echo server for conformance testing (Autobahn
//! `fuzzingclient`, `scripts/autobahn.sh`).
//!
//! ```text
//! cargo run --release --example ws_echo -- --port 9001
//! cargo run --release --example ws_echo -- --port 9443 --tls-cert cert.pem --tls-key key.pem
//! ```
//!
//! Every WebSocket upgrade, on any path, is echoed. Plain HTTP requests
//! get `ws echo\n`.

use std::path::PathBuf;
use std::process::ExitCode;

use muro_http::ws::{Echo, Upgraded, WebSocket, WsConfig, WsHandler};
use muro_http::{Config, Request, Response, TlsConfig, serve_ws};

#[derive(Clone)]
struct EchoWith(WsConfig);

impl WsHandler for EchoWith {
    fn config(&self) -> WsConfig {
        self.0
    }

    async fn serve(&self, req: Request, ws: WebSocket<Upgraded>) {
        Echo.serve(req, ws).await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut cfg = Config {
        port: 9001,
        // Autobahn runs long cases on one connection; keep HTTP idle
        // generous (it does not apply once upgraded).
        idle_ms: 60_000,
        ..Config::default()
    };
    let mut ws = WsConfig::default();
    let mut cert = None::<PathBuf>;
    let mut key = None::<PathBuf>;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut val = || args.next().unwrap_or_default();
        match arg.as_str() {
            "--bind" => cfg.bind = val(),
            "--port" => cfg.port = val().parse().unwrap_or(cfg.port),
            "--max-message" => ws.max_message = val().parse().unwrap_or(ws.max_message),
            "--tls-cert" => cert = Some(PathBuf::from(val())),
            "--tls-key" => key = Some(PathBuf::from(val())),
            "--help" => {
                eprintln!(
                    "ws_echo [--bind HOST] [--port N] [--max-message BYTES] [--tls-cert PEM --tls-key PEM]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
        }
    }
    ws.max_frame = ws.max_message as u64;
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
    let http = |_req: Request| Response::text(200, "ws echo\n");
    if let Err(e) = serve_ws(cfg, http, EchoWith(ws)).await {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
