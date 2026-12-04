//! Bounded HTTP/1 fixture transport. Each TLS connection serves one request;
//! dropping a rejected connection never drains an attacker-supplied body length.
use anyhow::{Result, ensure};
use mittelblau::server::{Reply, Request};
use openssl::ssl::SslStream;
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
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
pub fn receive(stream: &mut SslStream<TcpStream>) -> std::result::Result<Request, u16> {
    parse(&mut DeadlineReader {
        stream,
        deadline: Instant::now() + TIMEOUT,
    })
}
fn parse(reader: &mut impl Read) -> std::result::Result<Request, u16> {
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
    let mut headers = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or(400u16)?;
        if headers
            .insert(key.trim().to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err(400);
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
        let mut reader = std::io::Cursor::new(bytes);
        assert_eq!(parse(&mut reader).err(), Some(413));
        assert_eq!(reader.position(), bytes.len() as u64);
    }
    #[test]
    fn bounded_request_is_dispatched_unchanged() {
        let request = parse(
            &mut &b"POST /common/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\na=b"
                [..],
        )
        .unwrap();
        assert_eq!(request.body, b"a=b");
        assert_eq!(request.headers["host"], "localhost");
        assert_eq!(
            parse(&mut &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..]).err(),
            Some(400)
        );
    }
}
