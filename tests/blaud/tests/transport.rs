//! Exercise real TLS framing and concurrent stalled clients against the executable.
use anyhow::{Result, ensure};
use openssl::ssl::{SslConnector, SslMethod, SslStream};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn client(tls: &SslConnector, port: u16) -> Result<SslStream<TcpStream>> {
    let socket = TcpStream::connect(("127.0.0.1", port))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(tls.connect("login.microsoftonline.com", socket)?)
}
fn start(directory: &std::path::Path, stderr: Stdio) -> Result<(Server, u16)> {
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_blaud"))
            .args(["serve", directory.to_str().unwrap(), "0", "password"])
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let port = loop {
        ensure!(
            server.0.try_wait()?.is_none(),
            "fixture exited during startup"
        );
        if let Ok(address) = std::fs::read_to_string(directory.join("listen-address")) {
            break address.parse::<std::net::SocketAddr>()?.port();
        }
        ensure!(
            Instant::now() < deadline,
            "fixture did not publish its bound address"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    Ok((server, port))
}

#[test]
fn stalled_clients_do_not_block_continue_or_clean_tls_shutdown() -> Result<()> {
    let directory = tempfile::tempdir()?;
    blaud::adapter::fixtures::make_pki(directory.path())?;
    let (_server, port) = start(directory.path(), Stdio::null())?;
    let mut tls = SslConnector::builder(SslMethod::tls())?;
    tls.set_ca_file(directory.path().join("ca.pem"))?;
    let tls = tls.build();
    let mut stalled_tls = Vec::new();
    let mut stalled_headers = Vec::new();
    for index in 0..blaud::transport::WORKERS - 1 {
        if index % 2 == 0 {
            let mut socket = TcpStream::connect(("127.0.0.1", port))?;
            socket.write_all(&[0x16])?;
            stalled_tls.push(socket);
        } else {
            let mut stream = client(&tls, port)?;
            stream.write_all(b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\n")?;
            stalled_headers.push(stream);
        }
    }
    // Reading to EOF requires close_notify: an abrupt OpenSSL close is an error.
    let mut healthy = client(&tls, port)?;
    healthy.write_all(b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\nAccept: text/plain\r\nAccept: application/json\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n")?;
    let mut reply = vec![];
    healthy.read_to_end(&mut reply)?;
    ensure!(
        reply.starts_with(b"HTTP/1.1 200"),
        "healthy request failed behind stalled clients"
    );
    let mut expect = BufReader::new(client(&tls, port)?);
    expect.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n")?;
    let mut line = String::new();
    expect.read_line(&mut line)?;
    ensure!(
        line == "HTTP/1.1 100 Continue\r\n",
        "missing interim response"
    );
    line.clear();
    expect.read_line(&mut line)?;
    ensure!(line == "\r\n", "bad interim framing");
    expect.get_mut().write_all(b"a=b")?;
    let mut reply = vec![];
    expect.read_to_end(&mut reply)?;
    ensure!(
        reply.starts_with(b"HTTP/1.1 200"),
        "continue request failed"
    );
    drop(stalled_headers);
    drop(stalled_tls);
    Ok(())
}

#[test]
fn capture_failure_is_reported_and_stops_the_fixture() -> Result<()> {
    let directory = tempfile::tempdir()?;
    blaud::adapter::fixtures::make_pki(directory.path())?;
    std::os::unix::fs::symlink("/dev/full", directory.path().join("requests.jsonl"))?;
    let diagnostics = std::fs::File::create(directory.path().join("stderr"))?;
    let (mut server, port) = start(directory.path(), diagnostics.into())?;
    let mut tls = SslConnector::builder(SslMethod::tls())?;
    tls.set_ca_file(directory.path().join("ca.pem"))?;
    let mut stream = client(&tls.build(), port)?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\n\r\n")?;
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    ensure!(
        !reply.starts_with(b"HTTP/1.1 200"),
        "uncaptured reply was sent"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = server.0.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < deadline,
            "fixture continued after capture failure"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    ensure!(
        !status.success(),
        "capture failure did not fail the fixture"
    );
    let stderr = std::fs::read_to_string(directory.path().join("stderr"))?;
    ensure!(
        stderr.contains("requests.jsonl") && stderr.contains("os error 28"),
        "missing capture I/O context: {stderr}"
    );
    Ok(())
}
