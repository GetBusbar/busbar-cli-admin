use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn loopback_http_ignores_inherited_http_proxy() {
    let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway_addr = gateway.local_addr().unwrap();
    gateway.set_nonblocking(true).unwrap();

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    proxy.set_nonblocking(true).unwrap();

    let proxy_hit = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));

    let proxy_hit_bg = Arc::clone(&proxy_hit);
    let proxy_stop_bg = Arc::clone(&stop);
    let proxy_thread = std::thread::spawn(move || {
        while !proxy_stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = proxy.accept() {
                proxy_hit_bg.store(true, Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let gw_stop_bg = Arc::clone(&stop);
    let gw_thread = std::thread::spawn(move || {
        while !gw_stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = gateway.accept() {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).unwrap();
                let body = br#"{"version":"1.6.0","build":{}}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(body).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
        .args([
            "--endpoint",
            &format!("http://{gateway_addr}"),
            "--token",
            "canary-admin-token",
            "--json",
            "info",
        ])
        .env("HTTP_PROXY", format!("http://{proxy_addr}"))
        .env("http_proxy", format!("http://{proxy_addr}"))
        .env("ALL_PROXY", format!("http://{proxy_addr}"))
        .env("all_proxy", format!("http://{proxy_addr}"))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();

    stop.store(true, Ordering::Relaxed);
    gw_thread.join().unwrap();
    proxy_thread.join().unwrap();

    assert!(
        !proxy_hit.load(Ordering::SeqCst),
        "loopback HTTP request must never route credentials through HTTP_PROXY"
    );
    assert!(
        output.status.success(),
        "busbar-admin info failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
