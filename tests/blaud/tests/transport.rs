//! Exercise real TLS framing and concurrent stalled clients against the executable.
use anyhow::{Result, ensure};
use openssl::ssl::{SslConnector, SslMethod, SslStream};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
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
#[test]
fn stalled_clients_do_not_block_continue_or_clean_tls_shutdown() -> Result<()> {
    let directory = tempfile::tempdir()?;
    blaud::adapter::fixtures::make_pki(directory.path())?;
    let reserve = TcpListener::bind("127.0.0.1:0")?;
    let port = reserve.local_addr()?.port();
    drop(reserve);
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_blaud"))
            .args([
                "serve",
                directory.path().to_str().unwrap(),
                &port.to_string(),
                "password",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut tls = SslConnector::builder(SslMethod::tls())?;
    tls.set_ca_file(directory.path().join("ca.pem"))?;
    let tls = tls.build();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stalled_tls = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(socket) => break socket,
            Err(error) => {
                ensure!(
                    server.0.try_wait()?.is_none(),
                    "fixture exited during startup"
                );
                if Instant::now() >= deadline {
                    return Err(error.into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    stalled_tls.write_all(&[0x16])?;
    let mut stalled_header = client(&tls, port)?;
    stalled_header.write_all(b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\n")?;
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
    drop(stalled_header);
    drop(stalled_tls);
    Ok(())
}
