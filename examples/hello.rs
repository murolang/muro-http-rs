use muro_http::{Config, Response, serve};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut cfg = Config::default();
    if let Some(p) = std::env::args().nth(1) {
        cfg.port = p.parse().unwrap_or(cfg.port);
    }
    serve(cfg, |req: muro_http::Request| {
        Response::text(200, format!("hello {}\n", req.path))
    })
    .await
}
