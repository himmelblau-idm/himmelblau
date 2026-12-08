//! Bounded HTTP/1 fixture transport. Each TLS connection serves one request;
//! dropping a rejected connection never drains an attacker-supplied body length.
use anyhow::{Result, ensure};
use mittelblau::server::{Reply, Request};
use openssl::ssl::{HandshakeError, SslAcceptor, SslStream};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
pub const WORKERS: usize = 8;
pub const TIMEOUT: Duration = Duration::from_secs(30);
struct DeadlineReader<'a> {
    stream: &'a mut SslStream<TcpStream>,
    deadline: Instant,
}
impl Read for DeadlineReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "fixture request deadline")
            })?;
        self.stream.get_ref().set_read_timeout(Some(remaining))?;
        self.stream.read(bytes)
    }
}
impl Write for DeadlineReader<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}
/// Drive the nonblocking TLS handshake against one total wall-clock deadline.
pub fn accept(tls: &SslAcceptor, socket: TcpStream) -> Result<SslStream<TcpStream>> {
    accept_before(tls, socket, TIMEOUT)
}
fn accept_before(
    tls: &SslAcceptor,
    socket: TcpStream,
    timeout: Duration,
) -> Result<SslStream<TcpStream>> {
    socket.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    let mut handshake = tls.accept(socket);
    loop {
        ensure!(Instant::now() < deadline, "fixture TLS handshake deadline");
        match handshake {
            Ok(stream) => {
                stream.get_ref().set_nonblocking(false)?;
                stream.get_ref().set_read_timeout(Some(TIMEOUT))?;
                stream.get_ref().set_write_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(HandshakeError::WouldBlock(mid)) => {
                std::thread::sleep(Duration::from_millis(5));
                handshake = mid.handshake();
            }
            Err(_) => anyhow::bail!("fixture TLS handshake failed"),
        }
    }
}
pub fn receive(stream: &mut SslStream<TcpStream>) -> std::result::Result<Request, u16> {
    parse(&mut DeadlineReader {
        stream,
        deadline: Instant::now() + TIMEOUT,
    })
}
fn parse(reader: &mut (impl Read + Write)) -> std::result::Result<Request, u16> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= MAX_HEADERS {
            return Err(431);
        }
        let mut byte = [0];
        reader.read_exact(&mut byte).map_err(|_| 408u16)?;
        header.push(byte[0]);
    }
    let text = std::str::from_utf8(&header).map_err(|_| 400u16)?;
    let mut lines = text.split("\r\n");
    let request: Vec<_> = lines.next().ok_or(400u16)?.split_whitespace().collect();
    if request.len() != 3
        || !matches!(request[2], "HTTP/1.1" | "HTTP/1.0")
        || !request[1].starts_with('/')
    {
        return Err(400);
    }
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or(400u16)?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if let Some(previous) = headers.get_mut(&key) {
            if matches!(
                key.as_str(),
                "content-length" | "host" | "transfer-encoding" | "expect"
            ) {
                return Err(400);
            }
            // Cookie uses semicolons; HTTP list fields use comma separation.
            previous.push_str(if key == "cookie" { "; " } else { ", " });
            previous.push_str(value);
        } else {
            headers.insert(key, value.to_owned());
        }
    }
    // Fixture clients send known-length form/JSON bodies. Never drain an
    // unsupported chunked request or allocate based on an unbounded length.
    if headers.contains_key("transfer-encoding") {
        return Err(400);
    }
    let length = headers
        .get("content-length")
        .map(|v| v.parse::<usize>())
        .transpose()
        .map_err(|_| 400u16)?
        .unwrap_or(0);
    if length > MAX_BODY {
        return Err(413);
    }
    if let Some(expect) = headers.get("expect") {
        if !expect.eq_ignore_ascii_case("100-continue") {
            return Err(417);
        }
        reader
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| 408u16)?;
        reader.flush().map_err(|_| 408u16)?;
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|_| 408u16)?;
    Ok(Request {
        method: request[0].into(),
        target: request[1].into(),
        headers,
        body,
    })
}
pub fn respond(stream: &mut impl Write, reply: Reply) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} Fixture response\r\nConnection: close\r\nContent-Length: {}\r\n",
        reply.status,
        reply.body.len()
    )?;
    for (key, value) in reply.headers {
        ensure!(
            !key.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "invalid fixture response header"
        );
        if !key.eq_ignore_ascii_case("content-length") && !key.eq_ignore_ascii_case("connection") {
            write!(stream, "{key}: {value}\r\n")?;
        }
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(&reply.body)?;
    stream.flush()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_body_is_rejected_before_reading_or_draining_it() {
        let bytes=b"POST /common/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999999\r\n\r\n";
        let mut reader = std::io::Cursor::new(bytes.to_vec());
        assert_eq!(parse(&mut reader).err(), Some(413));
        assert_eq!(reader.position(), bytes.len() as u64);
    }
    #[test]
    fn bounded_request_is_dispatched_unchanged() {
        let request = parse(&mut std::io::Cursor::new(
            b"POST /common/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\na=b"
                .to_vec(),
        ))
        .unwrap();
        assert_eq!(request.body, b"a=b");
        assert_eq!(request.headers["host"], "localhost");
        assert_eq!(
            parse(&mut std::io::Cursor::new(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()
            ))
            .err(),
            Some(400)
        );
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use std::io::Cursor;
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn repeated_list_and_cookie_headers_are_supported_but_framing_is_unique() {
        let mut request=Cursor::new(b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: text/html\r\nAccept: application/json\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n".to_vec());
        let parsed = parse(&mut request).unwrap();
        assert_eq!(parsed.headers["accept"], "text/html, application/json");
        assert_eq!(parsed.headers["cookie"], "a=1; b=2");
        for header in [
            "Host: a\r\nHost: b",
            "Content-Length: 0\r\nContent-Length: 0",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        ] {
            assert_eq!(
                parse(&mut Cursor::new(
                    format!("GET / HTTP/1.1\r\n{header}\r\n\r\n").into_bytes()
                ))
                .err(),
                Some(400)
            );
        }
    }
    #[test]
    fn continue_is_sent_before_reading_the_body_and_not_for_rejected_lengths() {
        let mut io = Duplex {
            input: Cursor::new(
                b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\na=b".to_vec(),
            ),
            output: vec![],
        };
        assert_eq!(parse(&mut io).unwrap().body, b"a=b");
        assert_eq!(io.output, b"HTTP/1.1 100 Continue\r\n\r\n");
        io.input = Cursor::new(
            b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 999999999\r\n\r\n"
                .to_vec(),
        );
        io.output.clear();
        assert_eq!(parse(&mut io).err(), Some(413));
        assert!(io.output.is_empty());
    }
    #[test]
    fn stalled_tls_handshake_has_a_total_deadline() -> Result<()> {
        let tls = openssl::ssl::SslAcceptor::mozilla_intermediate(openssl::ssl::SslMethod::tls())?
            .build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let _client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        let started = Instant::now();
        let error = accept_before(&tls, server, Duration::from_millis(50)).unwrap_err();
        assert!(error.to_string().contains("handshake deadline"));
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }
}
